"""Independent attacker-view checks written by the coordinator (not by the implementer).

Each test states one security claim of docs/03 section 6 and tries to violate it through the
public API only. A thief is modelled as someone who holds the victim's secret keys for the
families declared broken, and nothing else.
"""

import random
from dataclasses import replace

from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Cancel, Invalid, Params, Status, Tx
from prototype.primitives import ALGORITHMS
from prototype.wallet import Wallet, Watchtower, announce, first_output, immediate, migrate

SUITE = DEFAULT_SUITE


def verdict(node, tx):
    try:
        node.preflight(tx)
    except Invalid as error:
        return str(error)
    return "accepted"


def thief_keys(owner, *families):
    """The thief knows exactly the owner's secrets of the listed families."""
    return lambda key: owner.secret(key) if ALGORITHMS[key.alg_id].family in families else None


def mark(node, *pairs):
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=pairs))
    node.mine(())


def fresh_vault(**params):
    owner = Wallet()
    vault = owner.ratchet_vault(SUITE)
    node = Node(Params(difficulty=0, **params), allocations=(vault.lock.output(1000),))
    return owner, vault, node, node.genesis_outpoints[0]


def test_one_broken_family_never_opens_any_branch():
    """Claim: breaking a single family (secretly) opens no branch of the vault."""
    for family in ("LATTICE", "HASH_SHA2", "HASH_KECCAK", "HASH_BLAKE2"):
        owner, vault, node, point = fresh_vault()
        loot = Wallet().single(SUITE).output(990)
        keys = thief_keys(owner, family)
        hot, _ = announce(node, point, vault.lock, (loot,), keys)
        cold = immediate(node, point, vault.lock, (loot,), keys, branch_index=1)
        assert verdict(node, hot) == "missing live signature", family
        assert verdict(node, cold) == "missing live signature", family
        assert verdict(node, migrate(node, point, vault.lock)) == "migration trigger inactive"


def test_secret_break_of_whole_hot_branch_is_stopped_by_tower_and_ends_in_cold_lock():
    """Claim: hot branch fully broken in secret + tower online => funds end in the owner's cold lock."""
    owner, vault, node, point = fresh_vault()
    thief_lock = Wallet().single(SUITE)
    forged, _ = announce(node, point, vault.lock, (thief_lock.output(990),),
                         thief_keys(owner, "LATTICE", "HASH_SHA2"))
    assert verdict(node, forged) == "accepted"          # the forgery itself is indistinguishable
    node.mine((forged,))
    tower = Watchtower(vault.cancel_key, owner.secret(vault.cancel_key))
    cancel, = tower.cancellations(node)
    node.mine((cancel,))
    rescued = node.state.utxos[first_output(SUITE, cancel)]
    assert rescued.output.lock_root == vault.cold.root
    # The thief still cannot open the cold lock: it needs KECCAK and BLAKE2 as well.
    steal = immediate(node, first_output(SUITE, cancel), vault.cold, (thief_lock.output(900),),
                      thief_keys(owner, "LATTICE", "HASH_SHA2"))
    assert verdict(node, steal) == "missing live signature"
    # The owner can.
    back = immediate(node, first_output(SUITE, cancel), vault.cold, (owner.single(SUITE).output(900),),
                     owner.secret)
    assert verdict(node, back) == "accepted"


def test_without_tower_the_secret_break_wins():
    """Honest negative (theorem 4): no tower, hot branch secretly broken => stolen."""
    owner, vault, node, point = fresh_vault()
    thief_lock = Wallet().single(SUITE)
    forged, pending = announce(node, point, vault.lock, (thief_lock.output(990),),
                               thief_keys(owner, "LATTICE", "HASH_SHA2"))
    node.mine((forged,))
    for _ in range(vault.lock.branches[0].delay):
        node.mine(())
    final = Tx((pending.input(first_output(SUITE, forged), 0),), (thief_lock.output(990),))
    assert verdict(node, final) == "accepted"


def test_cancel_capability_cannot_touch_an_unannounced_vault():
    """Claim: the watchtower key is useless unless someone announced a spend."""
    owner, vault, node, point = fresh_vault()
    hot = vault.lock.branches[0]
    fake = Cancel(hot.cancel_keys, hot.cancel_lock, ("ml-dsa-44", "slh-dsa-sha2-128s"), SUITE)
    tx = Tx((replace(vault.lock.input(point, 0), branch=fake),), (vault.cold.output(999),))
    assert verdict(node, tx) == "invalid Merkle proof"


def test_public_break_lets_a_stranger_migrate_but_only_into_the_owners_cold_lock():
    """Claim: third-party migration cannot change owner, destination or amount beyond the fee cap."""
    owner, vault, node, point = fresh_vault()
    mark(node, ("ml-dsa-44", Status.BROKEN))
    moved = migrate(node, point, vault.lock)
    stranger = Wallet().single(SUITE)
    assert verdict(node, replace(moved, outputs=(stranger.output(999),))) == "wrong destination"
    assert verdict(node, replace(moved, outputs=(vault.cold.output(900),))) == "fee outside cap"
    node.mine((moved,))
    coin = node.state.utxos[first_output(SUITE, moved)]
    assert coin.output.lock_root == vault.cold.root and coin.output.value == 999


def test_offline_horizon_all_committed_families_broken():
    """Theorem 2 in the prototype: if every committed family is broken the chain cannot tell owner from thief."""
    owner, vault, node, point = fresh_vault()
    everything = thief_keys(owner, "LATTICE", "HASH_SHA2", "HASH_KECCAK", "HASH_BLAKE2")
    loot = Wallet().single(SUITE).output(990)
    # Secret break: the thief's cold spend is accepted exactly like the owner's would be.
    assert verdict(node, immediate(node, point, vault.lock, (loot,), everything, branch_index=1)) == "accepted"
    # Public break: every algorithm of the vault marked BROKEN => frozen for thief AND owner.
    mark(node, *((name, Status.BROKEN) for name in (
        "ml-dsa-44", "slh-dsa-sha2-128s", "slh-dsa-sha2-192s", "slh-dsa-shake-192s", "lamport-blake2b")))
    for keys in (everything, owner.secret):
        assert verdict(node, immediate(node, point, vault.lock, (loot,), keys, branch_index=1)) == "branch frozen"


def test_ratchet_never_moves_backwards_under_random_upgrades():
    """Principle P3: no sequence of upgrades lowers a status; attempts to lower are rejected."""
    rng = random.Random(20261205)
    node = Node(Params(difficulty=0))
    names = sorted(node.state.registry)
    for _ in range(60):
        name, status = rng.choice(names), rng.choice(list(Status))
        before = {n: e.status for n, e in node.state.registry.items()}
        try:
            mark(node, (name, status))
            assert status >= before[name]
        except Invalid as error:
            assert str(error) == "status downgrade" and status < before[name]
        after = {n: e.status for n, e in node.state.registry.items()}
        assert all(after[n] >= before[n] for n in names)


def test_forged_announce_cannot_drain_the_coin_as_miner_fee():
    """Found by the implementer: an uncapped announce fee let a thief-miner take the coin before
    the tower could cancel. The announce fee is now capped by the same chain parameter as CANCEL."""
    owner, vault, node, point = fresh_vault()
    thief_lock = Wallet().single(SUITE)
    keys = thief_keys(owner, "LATTICE", "HASH_SHA2")
    drain, _ = announce(node, point, vault.lock, (thief_lock.output(1),), keys, fee=999)
    assert verdict(node, drain) == "announce fee outside cap"
    capped, _ = announce(node, point, vault.lock, (thief_lock.output(1),), keys,
                         fee=node.params.cancel_max_fee)
    assert verdict(node, capped) == "accepted"
