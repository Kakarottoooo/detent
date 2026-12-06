"""Independent attacker-view checks of the guardian layer, written by the coordinator.

Each test states one claim of docs/06 and tries to violate it through the public API only.
A thief holds exactly the secrets named in the test, and nothing else.
"""

import secrets

from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Invalid, Params, Status, Tx
from prototype.guardian import P, GuardianNode, ReturnTickets
from prototype.primitives import ALGORITHMS
from prototype.wallet import (
    Lock, Wallet, Watchtower, announce, first_output, guardian_announce, immediate, migrate,
    sign_input,
)

SUITE = DEFAULT_SUITE
GUARDIAN_ALGS = ("ml-dsa-65", "slh-dsa-sha2-128s")
MAIN, COLD = 3, 1          # index of the guardian branch in the main lock and in the cold lock


def verdict(node, tx):
    try:
        node.preflight(tx)
    except Invalid as error:
        return str(error)
    return "accepted"


def mark(node, *names, status=Status.BROKEN):
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=tuple((n, status) for n in names)))
    node.mine(())


def held_by(*holders, families=None):
    """Secrets of the given wallets/guardians, optionally restricted to some families."""
    def secret_for(key):
        if families is not None and ALGORITHMS[key.alg_id].family not in families:
            return None
        for holder in holders:
            secret = holder.secret(key)
            if secret is not None:
                return secret
        return None
    return secret_for


def world(coins=1, **params):
    owner = Wallet()
    guardians = [GuardianNode(GUARDIAN_ALGS, ReturnTickets.issue(1)) for _ in range(5)]
    vault = owner.guardian_vault(SUITE, tuple(g.keys for g in guardians), 3)
    node = Node(Params(difficulty=0, **params), allocations=(vault.lock.output(1000),) * coins)
    return owner, guardians, vault, node


def loot(value=998):
    return (Wallet().single(SUITE).output(value),)


def test_full_committee_is_powerless_until_something_is_proven_broken():
    """Claim G4: with min_broken=1, even 5 of 5 colluding guardians cannot touch a healthy vault."""
    owner, guardians, vault, node = world()
    point = node.genesis_outpoints[0]
    grab, _ = guardian_announce(node, point, vault.lock, MAIN, loot(), held_by(*guardians))
    assert verdict(node, grab) == "guardian trigger inactive"
    # SUSPECT is not enough, whatever its source.
    mark(node, *vault.guardian.trigger_algs, status=Status.SUSPECT)
    grab, _ = guardian_announce(node, point, vault.lock, MAIN, loot(), held_by(*guardians))
    assert verdict(node, grab) in ("guardian trigger inactive", "guardian threshold not met")


def test_manufactured_alarms_do_not_freeze_anyone_by_default():
    """Found in review: under the old rule 6 fee units of self-cancels made algorithms SUSPECT,
    and SUSPECT freezes every branch that relies on them. The default rule ignores alarms."""
    outcome = {}
    for old_rule in (False, True):
        victim = Wallet()
        victim_vault = victim.ratchet_vault(SUITE)
        attackers = []
        for _ in range(3):
            wallet = Wallet()
            vault = wallet.ratchet_vault(SUITE)
            attackers.append((wallet, vault, Watchtower(vault.cancel_key, wallet.secret(vault.cancel_key))))
        node = Node(Params(difficulty=0, alarm_raises_suspect=old_rule), allocations=(
            victim_vault.lock.output(1000), *(vault.lock.output(1000) for _, vault, _ in attackers)))
        victim_point, *points = node.genesis_outpoints
        for (wallet, vault, tower), point in zip(attackers, points):
            tx, _ = announce(node, point, vault.lock, (vault.cold.output(998),), wallet.secret)
            node.mine((tx,))
            undo, = tower.cancellations(node)
            node.mine((undo,))
        spend, _ = announce(node, victim_point, victim_vault.lock, loot(), victim.secret)
        outcome[old_rule] = (verdict(node, spend),
                             {entry.status for entry in node.state.registry.values()})
        assert len(node.state.alarms) == 3            # recorded either way, for wallets to read
    assert outcome[False] == ("accepted", {Status.ACTIVE})
    assert outcome[True][0] == "branch frozen"        # the hole the default rule closes


def test_below_threshold_guardians_plus_every_owner_secret_cannot_use_the_branch():
    """Claim: the guardian branch needs t guardians; owner keys do not count towards it."""
    owner, guardians, vault, node = world()
    mark(node, "lamport-blake2b")
    tx, _ = guardian_announce(node, node.genesis_outpoints[0], vault.lock, MAIN, loot(),
                              held_by(owner, *guardians[:2]))
    assert verdict(node, tx) == "guardian threshold not met"


def test_one_broken_family_of_every_guardian_is_not_an_approval():
    """Claim: a guardian approves only with ALL its live keys; one secretly broken family is useless."""
    owner, guardians, vault, node = world()
    mark(node, "lamport-blake2b")
    point = node.genesis_outpoints[0]
    thief = held_by(*guardians, families=("LATTICE",))
    tx, _ = guardian_announce(node, point, vault.lock, MAIN, loot(), thief)
    assert verdict(node, tx) == "incomplete guardian signature"
    # Once that family is publicly broken its keys stop counting at all.
    mark(node, "ml-dsa-65")
    tx, _ = guardian_announce(node, point, vault.lock, MAIN, loot(), thief)
    assert verdict(node, tx) == "guardian threshold not met"
    honest, _ = guardian_announce(node, point, vault.lock, MAIN, loot(), held_by(*guardians[:3]))
    assert verdict(node, honest) == "accepted"


def test_colluding_guardians_cannot_skip_the_delay_or_pay_the_coin_out_as_fee():
    """Claim: after the trigger, t colluding guardians still face the delay and the fee cap."""
    owner, guardians, vault, node = world()
    mark(node, "lamport-blake2b")
    point = node.genesis_outpoints[0]
    gang = held_by(*guardians[:3])
    early, _ = guardian_announce(node, point, vault.lock, MAIN, loot(), gang,
                                 mature_height=node.height + 1)
    assert verdict(node, early) == "announce maturity too early"
    drain, _ = guardian_announce(node, point, vault.lock, MAIN, loot(1), gang, fee=999)
    assert verdict(node, drain) == "announce fee outside cap"
    destination = loot()
    tx, pending = guardian_announce(node, point, vault.lock, MAIN, destination, gang)
    node.mine((tx,))
    final = Tx((pending.input(first_output(SUITE, tx), 0),), destination)
    assert verdict(node, final) == "finalize immature"


def test_veto_only_ever_returns_the_coin_to_the_lock_it_came_from():
    """Claim: the veto key cannot redirect funds, strangers cannot veto, the owner can."""
    owner, guardians, vault, node = world()
    mark(node, "lamport-blake2b")
    point = node.genesis_outpoints[0]
    tx, pending = guardian_announce(node, point, vault.lock, MAIN, loot(), held_by(*guardians[:3]))
    node.mine((tx,))
    pending_point = first_output(SUITE, tx)
    thief_lock = Wallet().single(SUITE)
    redirect = sign_input(node, Tx((pending.input(pending_point, 1),), (thief_lock.output(998),)),
                          0, owner.secret)
    assert verdict(node, redirect) == "wrong destination"
    unsigned = Tx((pending.input(pending_point, 1),), (vault.lock.output(998),))
    assert verdict(node, unsigned) == "missing live signature"
    veto = sign_input(node, unsigned, 0, owner.secret)
    assert verdict(node, veto) == "accepted"
    node.mine((veto,))
    coin = node.state.utxos[first_output(SUITE, veto)]
    assert coin.output.lock_root == vault.lock.root and coin.output.value == 998
    assert coin.announce is None


def test_veto_dies_with_its_algorithm_so_a_broken_veto_key_cannot_block_a_rescue():
    """Claim (weakness 1 of docs/06): once the veto algorithm is publicly broken nobody can veto."""
    owner, guardians, vault, node = world()
    mark(node, vault.veto_key.alg_id)
    point = node.genesis_outpoints[0]
    destination = loot()
    tx, pending = guardian_announce(node, point, vault.lock, MAIN, destination, held_by(*guardians[:3]))
    node.mine((tx,))
    pending_point = first_output(SUITE, tx)
    veto = sign_input(node, Tx((pending.input(pending_point, 1),), (vault.lock.output(998),)),
                      0, owner.secret)
    assert verdict(node, veto) == "veto unavailable"
    while node.height < pending.branches[0].mature_height - 1:
        node.mine(())
    final = Tx((pending.input(pending_point, 0),), destination)
    assert verdict(node, final) == "accepted"


def test_guardian_branch_is_still_there_after_a_forced_migration_to_the_cold_lock():
    """Claim: migration (or a hot-path cancel) lands in a cold lock that keeps the guardian branch."""
    owner, guardians, vault, node = world()
    mark(node, "ml-dsa-44")
    moved = migrate(node, node.genesis_outpoints[0], vault.lock)
    assert verdict(node, moved) == "accepted"
    node.mine((moved,))
    cold_point = first_output(SUITE, moved)
    assert node.state.utxos[cold_point].output.lock_root == vault.cold.root
    rescue, _ = guardian_announce(node, cold_point, vault.cold, COLD, loot(996),
                                  held_by(*guardians[2:]))
    assert verdict(node, rescue) == "accepted"


def test_return_ticket_cannot_be_forged_replayed_or_reused_for_a_second_message():
    """Claim G3: without the ticket nobody passes; a ticket authenticates exactly one message."""
    book = ReturnTickets.issue(1)
    guardian = GuardianNode(("ml-dsa-65",), book)
    message, other = b"move coin X to lock A", b"move coin X to lock B"
    tag = book.tag(0, message)
    # An eavesdropper who saw (message, tag) tries related tags for a different message.
    guesses = [tag, (tag + 1) % P, (tag * 2) % P, (P - tag) % P, 0, 1]
    guesses += [secrets.randbelow(P) for _ in range(300)]
    assert not any(guardian.approve_return(0, other, guess) for guess in guesses)
    assert guardian.approve_return(0, message, tag)          # noise did not lock the owner out
    assert not guardian.approve_return(0, message, tag)      # replay
    # A second message under the same key would leak the key; the guardian never accepts one.
    assert not guardian.approve_return(0, other, book.tag(0, other))
