"""Guardian branch (docs/06): every consensus rejection, the off-chain tools, and one happy path."""

from dataclasses import replace
from os import urandom

import pytest

from prototype.backup import recover, split
from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import (
    Cancel, Finalize, Guardian, Invalid, Migrate, Params, SigAll, Status, Tx, Witness,
    guardian_keys, outputs_hash,
)
from prototype.guardian import (
    P, GuardianNode, ReturnTickets, handoff, mac_keygen, mac_tag, mac_verify, refresh,
)
from prototype.primitives import EC_ID
from prototype.wallet import (
    Lock, Wallet, Watchtower, announce, first_output, guardian_announce, immediate, sign_input,
)

SUITE = DEFAULT_SUITE
FAST = (EC_ID, "ml-dsa-65")


def verdict(node, tx):
    try:
        node.preflight(tx)
    except Invalid as error:
        return str(error)
    return "accepted"


def mark(node, *names, status=Status.BROKEN):
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=tuple((n, status) for n in names)))
    node.mine(())


def secrets_of(guardians):
    def secret_for(key):
        for guardian in guardians:
            secret = guardian.secret(key)
            if secret is not None:
                return secret
        return None
    return secret_for


def setup(*, threshold=3, min_broken=1, trigger=("ml-dsa-44",), delay=3, veto=True, members=None,
          coins=1):
    owner = Wallet()
    guardians = [GuardianNode(FAST, ReturnTickets.issue(2)) for _ in range(5)]
    veto_keys = (owner.key("ml-dsa-44"),) if veto else ()
    branch = Guardian(members if members is not None else tuple(g.keys for g in guardians),
                      threshold, trigger, min_broken, delay, veto_keys)
    lock = Lock(SUITE, (SigAll((owner.key(EC_ID),)), branch))
    node = Node(Params(difficulty=0), allocations=(lock.output(1000),) * coins)
    return owner, guardians, lock, node


def proposal(node, lock, guardians, *, fee=1, value=998, point=None, **kwargs):
    point = node.genesis_outpoints[0] if point is None else point
    dest = (Wallet().single(SUITE).output(value),)
    tx, pending = guardian_announce(node, point, lock, 1, dest, secrets_of(guardians), fee=fee, **kwargs)
    return tx, pending, dest


def unsigned(node, lock, branch):
    final = Finalize(outputs_hash(SUITE, (lock.output(1),)), node.height + 100)
    return Tx((lock.input(node.genesis_outpoints[0], 1),), (lock.output(999),), announce=final)


def test_structural_rejections():
    owner, guardians, lock, node = setup()
    keys = tuple(g.keys for g in guardians)
    lattice = Wallet().key("ml-dsa-44")
    cases = (
        ("invalid guardian members", replace(lock.branches[1], members=())),
        ("guardian keys share a family", replace(lock.branches[1],
                                                 members=((keys[0][1], lattice), *keys[1:]))),
        ("duplicate key", replace(lock.branches[1], members=(keys[0], keys[0], *keys[2:]))),
        ("invalid guardian threshold", replace(lock.branches[1], threshold=6)),
        ("invalid guardian threshold", replace(lock.branches[1], threshold=0)),
        ("guardian branch requires a delay", replace(lock.branches[1], delay=0)),
        ("invalid guardian trigger", replace(lock.branches[1], min_broken=2)),
        ("invalid guardian trigger", replace(lock.branches[1], trigger_algs=(), min_broken=1)),
    )
    for reason, branch in cases:
        bad = Lock(SUITE, (lock.branches[0], branch))
        node = Node(Params(difficulty=0), allocations=(bad.output(1000),))
        assert verdict(node, unsigned(node, bad, branch)) == reason


def test_trigger_counts_only_broken():
    owner, guardians, lock, node = setup()
    tx, _, _ = proposal(node, lock, guardians)
    assert verdict(node, tx) == "guardian trigger inactive"
    mark(node, "ml-dsa-44", status=Status.SUSPECT)
    tx, _, _ = proposal(node, lock, guardians)
    assert verdict(node, tx) == "guardian trigger inactive"
    mark(node, "ml-dsa-44")
    tx, _, _ = proposal(node, lock, guardians[:3])
    assert verdict(node, tx) == "accepted"


def test_min_broken_zero_is_social_recovery():
    owner, guardians, lock, node = setup(min_broken=0, trigger=())
    tx, _, _ = proposal(node, lock, guardians[:3])
    assert verdict(node, tx) == "accepted"


def test_signature_rejections():
    owner, guardians, lock, node = setup()
    mark(node, "ml-dsa-44")
    tx, _, _ = proposal(node, lock, guardians[:2])
    assert verdict(node, tx) == "guardian threshold not met"
    # Guardian 0 signs only one of its two live keys.
    half = guardians[0].keys[0]
    partial = lambda key: None if key == half else secrets_of(guardians[:4])(key)
    tx, pending = guardian_announce(node, node.genesis_outpoints[0], lock, 1,
                                    (Wallet().single(SUITE).output(998),), partial)
    assert verdict(node, tx) == "incomplete guardian signature"
    tx, _, _ = proposal(node, lock, guardians[:3])
    first = tx.inputs[0].witness[0]
    forged = replace(first, signature=bytes([first.signature[0] ^ 1]) + first.signature[1:])
    bad = replace(tx, inputs=(replace(tx.inputs[0], witness=(forged, *tx.inputs[0].witness[1:])),))
    assert verdict(node, bad) == "invalid signature"


def test_signature_on_broken_key_and_suspect_only_members():
    owner, guardians, lock, node = setup()
    mark(node, "ml-dsa-44", "ml-dsa-65")
    tx, _, _ = proposal(node, lock, guardians[:3])
    assert verdict(node, tx) == "accepted"          # members approve with the EC key alone
    keys = guardian_keys(lock.branches[1])
    broken = keys.index(guardians[0].keys[1])
    extra = Witness(broken, b"\x00" * 10)
    witness = tuple(sorted((*tx.inputs[0].witness, extra), key=lambda w: w.key_index))
    bad = replace(tx, inputs=(replace(tx.inputs[0], witness=witness),))
    assert verdict(node, bad) == "invalid witness indexes"
    # Every member left with only SUSPECT keys can no longer approve.
    mark(node, EC_ID, status=Status.SUSPECT)
    tx, _, _ = proposal(node, lock, guardians)
    assert verdict(node, tx) == "guardian threshold not met"


def test_announce_rules():
    owner, guardians, lock, node = setup()
    mark(node, "ml-dsa-44")
    tx, _, _ = proposal(node, lock, guardians[:3], fee=11, value=900)
    assert verdict(node, tx) == "announce fee outside cap"
    tx, _, _ = proposal(node, lock, guardians[:3], mature_height=node.height + 1)
    assert verdict(node, tx) == "announce maturity too early"
    tx, _, _ = proposal(node, lock, guardians[:3])
    no_commit = replace(tx, announce=None)
    assert verdict(node, no_commit) == "missing announce commitment"
    two = sign_input(node, replace(tx, outputs=(*tx.outputs, lock.output(1))), 0,
                     secrets_of(guardians[:3]))
    assert verdict(node, two) == "announce requires exactly one output"
    direct = Tx(tx.inputs, (Wallet().single(SUITE).output(999),), announce=tx.announce)
    direct = sign_input(node, direct, 0, secrets_of(guardians[:3]))
    assert verdict(node, direct) == "wrong announce lock"


def test_broken_veto_key_and_finalize_waits():
    owner, guardians, lock, node = setup()
    mark(node, "ml-dsa-44")
    # Veto key is ml-dsa-44 in this fixture and is now broken: veto unavailable.
    tx, pending, dest = proposal(node, lock, guardians[:3])
    node.mine((tx,))
    veto, = Watchtower(lock.branches[1].veto_keys[0], owner.secret(lock.branches[1].veto_keys[0])
                       ).cancellations(node)
    assert verdict(node, veto) == "veto unavailable"
    early = Tx((pending.input(first_output(SUITE, tx), 0),), dest)
    assert verdict(node, early) == "finalize immature"
    for _ in range(3):
        node.mine(())
    assert verdict(node, early) == "accepted"


def test_live_veto_and_empty_veto():
    owner, guardians, lock, node = setup(trigger=(EC_ID,), veto=True)
    mark(node, EC_ID)
    tx, pending, dest = proposal(node, lock, guardians[:3])
    assert pending.branches[1].need_live and pending.branches[1].cancel_lock == lock.root
    node.mine((tx,))
    veto_key = lock.branches[1].veto_keys[0]
    veto, = Watchtower(veto_key, owner.secret(veto_key)).cancellations(node)
    assert verdict(node, veto) == "accepted"
    node.mine((veto,))
    coin = node.state.utxos[first_output(SUITE, veto)]
    assert coin.output.lock_root == lock.root and coin.output.value == 998
    owner, guardians, lock, node = setup(trigger=(EC_ID,), veto=False)
    mark(node, EC_ID)
    tx, pending, dest = proposal(node, lock, guardians[:3])
    node.mine((tx,))
    cancel = Tx((pending.input(first_output(SUITE, tx), 1),), (lock.output(998),))
    assert verdict(node, cancel) == "veto unavailable"


def test_mac_and_tickets():
    key = mac_keygen()
    message = b"move to L'" * 20
    tag = mac_tag(key, message)
    assert mac_verify(key, message, tag)
    assert not mac_verify(key, message + b"\x00", tag)
    assert mac_tag(key, b"") != mac_tag(key, b"\x00")
    assert mac_tag(key, b"\x01") != mac_tag(key, b"\x00\x01")
    book = ReturnTickets.issue(2)
    guardian = GuardianNode((EC_ID,), book)
    assert not guardian.approve_return(0, message, (book.tag(0, message) + 1) % P)
    assert guardian.approve_return(0, message, book.tag(0, message))     # failure did not consume
    assert not guardian.approve_return(0, message, book.tag(0, message))  # replay
    assert not guardian.approve_return(1, b"other", book.tag(1, message))
    for _ in range(3):
        guardian.approve_return(1, b"other", 0)
    assert guardian.failures == 5
    assert guardian.approve_return(1, message, book.tag(1, message))  # garbage cannot lock the owner out
    old = guardian.keys
    assert guardian.rotate(("ml-dsa-65",)) != old and guardian.secret(guardian.keys[0])


def test_refresh_and_handoff():
    secret = urandom(32)
    shares = split(secret, 3, 5)
    fresh = refresh(shares, 3)
    assert recover(fresh[:3], 3) == secret and recover(fresh[2:], 3) == secret
    assert recover((fresh[0], fresh[1], shares[2]), 3) != secret
    successor = handoff((shares[1], shares[3], shares[4]), 3, 4, 7)
    assert recover(successor[:4], 4) == secret and recover(successor[3:], 4) == secret
    assert recover((shares[4], *successor[:3]), 4) != secret
    with pytest.raises(ValueError):
        handoff(shares[:2], 3, 4, 7)


def test_guardian_vault_layout():
    owner = Wallet()
    committee = tuple(GuardianNode(FAST, ReturnTickets.issue(1)).keys for _ in range(3))
    vault = owner.guardian_vault(SUITE, committee, 2)
    hot, cold, migration, guardian = vault.lock.branches
    assert isinstance(migration, Migrate) and migration.dest_lock == vault.cold.root
    assert hot.cancel_lock == vault.cold.root and vault.cold.branches == (cold, guardian)
    assert guardian.veto_keys == (vault.veto_key,) and vault.veto_key.alg_id == "slh-dsa-shake-128s"
    assert guardian.trigger_algs == tuple(sorted(set(guardian.trigger_algs)))
    assert {EC_ID, "ml-dsa-65", "ml-dsa-44", "lamport-blake2b"} <= set(guardian.trigger_algs)
    assert (guardian.threshold, guardian.min_broken, guardian.delay) == (2, 1, 6)


def test_owner_returns_through_guardians():
    owner = Wallet()
    books = [ReturnTickets.issue(1) for _ in range(5)]
    guardians = [GuardianNode(FAST, book) for book in books]
    vault = owner.guardian_vault(SUITE, tuple(g.keys for g in guardians), 3)
    node = Node(Params(difficulty=0), allocations=(vault.lock.output(1000),))
    point = node.genesis_outpoints[0]
    mark(node, "ml-dsa-44")
    returning = Wallet()
    fresh = returning.single(SUITE, "ml-dsa-65")
    message = encode(("guardian-return", point, fresh.root))
    approvers = [g for g, book in zip(guardians[1:4], books[1:4])
                 if g.approve_return(0, message, book.tag(0, message))]
    assert len(approvers) == 3
    home = (fresh.output(998),)
    tx, pending = guardian_announce(node, point, vault.lock, 3, home, secrets_of(approvers))
    node.mine((tx,))
    for _ in range(vault.guardian.delay - 1):
        node.mine(())
    final = Tx((pending.input(first_output(SUITE, tx), 0),), home)
    node.mine((final,))
    spend = immediate(node, first_output(SUITE, final), fresh,
                      (Wallet().single(SUITE).output(997),), returning.secret)
    assert verdict(node, spend) == "accepted"


def test_hot_cancel_without_live_key_unchanged():
    """need_live defaults to False: a hot-path cancel still works once every cancel key is broken."""
    owner = Wallet()
    cold = owner.single(SUITE, "ml-dsa-65")
    lock = Lock(SUITE, (SigAll((owner.key(EC_ID),), 1, 2, (owner.key("ml-dsa-44"),), cold.root),))
    node = Node(Params(difficulty=0), allocations=(lock.output(1000),))
    tx, pending = announce(node, node.genesis_outpoints[0], lock,
                           (Wallet().single(SUITE).output(998),), owner.secret)
    node.mine((tx,))
    assert pending.branches[1] == Cancel(pending.branches[1].cancel_keys, cold.root, (EC_ID,), SUITE)
    mark(node, "ml-dsa-44")
    anyone = Tx((pending.input(first_output(SUITE, tx), 1),), (cold.output(998),))
    assert verdict(node, anyone) == "accepted"
