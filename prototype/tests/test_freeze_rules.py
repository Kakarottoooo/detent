from collections import Counter
from dataclasses import replace

import pytest

from prototype import tripwire
from prototype.chain import Node, Upgrade, check_supply
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import (
    MAX_PACE_BLOCKS, Coin, CollisionClaim, Invalid, Output, Params, Status, Tx, WorkingState,
    check_outputs, claim_commitment, claim_is_mature, serial_coins, state_commitment,
)
from prototype.net import wire
from prototype.primitives import ALGORITHMS
from prototype.wallet import (
    Wallet, Watcher, Watchtower, announce, exit_point, first_output, knock_off, migrate,
)


SUITE = DEFAULT_SUITE
ROOT = bytes(64)
TRIPWIRE = "tripwire-sha256"


def ledger(output, *, standard=False):
    node = Node(Params(difficulty=0, tripwire_genesis=True), allocations=(output,))
    if standard:
        node.apply_upgrade(Upgrade(2, add_algorithms=("ml-dsa-87",)))
        node.mine(())
    return node, node.genesis_outpoints[0]


def mark(node, alg_id, *, status=Status.BROKEN, cascade=False, mine=True):
    family = node.state.registry[alg_id].algorithm.family
    siblings = tuple((name, Status.SUSPECT) for name, entry in node.state.registry.items()
                     if cascade and name != alg_id and entry.algorithm.family == family
                     and entry.status == Status.ACTIVE)
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=((alg_id, status), *siblings)))
    if mine:
        node.mine(())


def publish(node, point, lock, wallet):
    outputs = (Output(node.state.utxos[point].output.value - 2, ROOT),)
    tx, pending = announce(node, point, lock, outputs, wallet.secret)
    node.mine((tx,))
    point = exit_point(node, tx)
    assert point is not None
    return tx, point, pending, outputs


def finalize(node, tx, point, pending, outputs):
    while node.height + 1 < tx.announce.mature_height:
        node.mine(())
    spend = Tx((pending.input(point),), outputs)
    node.mine((spend,))
    assert point not in node.state.utxos
    paid = exit_point(node, spend) if tx.final_outputs else first_output(SUITE, spend)
    assert node.state.utxos[paid].output == outputs[0]
    assert check_supply(node)


def test_wired_cancel_requires_a_live_key_and_owner_finalizes():
    wallet = Wallet()
    vault = wallet.tripwire_vault(SUITE, (TRIPWIRE, TRIPWIRE))
    node, point = ledger(vault.output(100))
    tx, point, pending, outputs = publish(node, point, vault.stages[0], wallet)
    coin = node.state.utxos[point]
    unsigned = Tx((pending.input(point, 1),), (knock_off(coin.announce[2].origin, 98),))
    mark(node, vault.keys(0)[2].alg_id)
    with pytest.raises(Invalid, match="^cancel unavailable$"):
        node.preflight(unsigned)
    finalize(node, tx, point, pending, outputs)


def test_unwired_cancel_with_no_live_key_still_pays_the_cold_lock():
    wallet = Wallet()
    vault = wallet.ratchet_vault(SUITE)
    node, point = ledger(vault.lock.output(100))
    _, point, pending, _ = publish(node, point, vault.lock, wallet)
    mark(node, vault.cancel_key.alg_id)
    cancel = Tx((pending.input(point, 1),), (vault.cold.output(98),))
    node.mine((cancel,))
    assert node.state.utxos[first_output(SUITE, cancel)].output == vault.cold.output(98)


@pytest.mark.parametrize("pace", [
    (), ((2, 0), (3, 4)), [(2, 0)], ((2,),), ((2, 0, 1),), ([2, 0],),
    ((True, 0),), ((2, False),), ((2.0, 0),), ((1, 0),), ((MAX_PACE_BLOCKS + 1, 0),),
    ((2, -1),), ((2, MAX_PACE_BLOCKS + 1),),
])
def test_rejects_bad_pace(pace):
    with pytest.raises(Invalid, match="^invalid pace$"):
        check_outputs((Output(10, ROOT, (ROOT,), 2, pace),), SUITE)


def test_pace_requires_wiring_and_accepts_the_boundaries():
    with pytest.raises(Invalid, match="^invalid pace$"):
        check_outputs((Output(10, ROOT, pace=()),), SUITE)
    check_outputs((Output(10, ROOT, (ROOT,), 2, ((MAX_PACE_BLOCKS, MAX_PACE_BLOCKS),)),
                   Output(10, ROOT, (), 2, ())), SUITE)


def paced_setup():
    wallet = Wallet()
    vault = wallet.tripwire_vault(SUITE, (TRIPWIRE, "tripwire-sha3", "tripwire-blake2b"),
                                  delay=2, pace=((5, 4), (8, 6)))
    node, point = ledger(vault.output(100))
    publish(node, point, vault.stages[0], wallet)
    cancel_key = vault.keys(0)[2]
    cancel, = Watchtower(cancel_key, wallet.secret(cancel_key)).cancellations(node)
    return wallet, vault, node, cancel


def test_paced_cancel_destination_and_announce_at_not_before():
    wallet, vault, node, cancel = paced_setup()
    expected = Output(98, vault.stages[1].root, (vault.stages[2].root,), 5, ((8, 6),))
    assert cancel.outputs == (expected,)
    for wrong in (replace(expected, delay=4), replace(expected, pace=((8, 0),)),
                  replace(expected, lock_root=ROOT), replace(expected, fallback=(), pace=())):
        with pytest.raises(Invalid, match="^wrong destination$"):
            node.preflight(replace(cancel, outputs=(wrong,)))
    node.mine((cancel,))
    point = exit_point(node, cancel)
    coin = node.state.utxos[point]
    assert coin.not_before == node.height + 4
    spend, pending = announce(node, point, vault.stages[1], (Output(96, ROOT),), wallet.secret)
    assert spend.announce.mature_height == coin.not_before + 5
    while node.height + 1 < coin.not_before:
        with pytest.raises(Invalid, match="^coin cooling$"):
            node.preflight(spend)
        node.mine(())
    node.mine((spend,))
    assert node.height == coin.not_before
    finalize(node, spend, exit_point(node, spend), pending, spend.final_outputs)


def test_migration_during_cooldown_and_paced_freeze_keep_exact_outputs():
    wallet, vault, node, cancel = paced_setup()
    node.mine((cancel,))
    point = exit_point(node, cancel)
    cooldown = node.state.utxos[point].not_before
    movement = migrate(node, point, vault.stages[1], branch_index=1)
    mark(node, "tripwire-sha3", mine=False)
    node.mine((movement,))
    assert node.height < cooldown
    point = exit_point(node, movement)
    coin = node.state.utxos[point]
    assert coin.output == Output(97, vault.stages[2].root, (), 8, ())
    assert coin.not_before == node.height + 6
    while node.height + 1 < coin.not_before:
        node.mine(())
    publish(node, point, vault.stages[2], wallet)
    key = vault.keys(2)[2]
    last_cancel, = Watchtower(key, wallet.secret(key)).cancellations(node)
    node.mine((last_cancel,))
    frozen = node.state.utxos[exit_point(node, last_cancel)]
    assert frozen == Coin(replace(coin.output, value=95), SUITE, frozen=True)


def test_reorg_recomputes_cooldown_without_changing_the_signed_spent_pair():
    wallet, vault, node, cancel = paced_setup()
    fork, _ = ledger(vault.output(100))
    fork.add_block(node.blocks[-1])
    node.mine((cancel,))
    point = exit_point(node, cancel)
    old_coin = node.state.utxos[point]
    signed_pair = serial_coins(node.state.utxos, (point,))
    outputs = (Output(96, ROOT),)
    spend, _ = announce(node, point, vault.stages[1], outputs, wallet.secret,
                        mature_height=old_coin.not_before + 7)
    node.add_block(fork.mine(()))
    node.add_block(fork.mine((cancel,)))
    assert node.tip == fork.tip
    assert exit_point(node, cancel) == point
    assert node.state.utxos[point] == replace(old_coin, not_before=old_coin.not_before + 1)
    assert serial_coins(node.state.utxos, (point,)) == signed_pair
    with pytest.raises(Invalid, match="^coin cooling$"):
        node.preflight(spend)
    while node.height + 1 < old_coin.not_before + 1:
        node.mine(())
    node.mine((spend,))


@pytest.mark.parametrize(("claim", "reason"), [
    (42, "invalid collision claim"),
    (CollisionClaim([], b"", b""), "invalid collision claim"),
    (CollisionClaim("absent", b"", b""), "unknown claim algorithm"),
    (CollisionClaim("ml-dsa-44", b"", b""), "unknown claim algorithm"),
    (CollisionClaim(TRIPWIRE, b"a", b"b"), "invalid collision claim"),
    (CollisionClaim(TRIPWIRE, b"a" * 64, "b" * 64), "invalid collision claim"),
    (CollisionClaim(TRIPWIRE, b"a" * 64, b"a" * 64), "invalid collision claim"),
    (CollisionClaim(TRIPWIRE, b"a" * 64, b"b" * 64), "invalid collision claim"),
])
def test_rejects_malformed_or_noncolliding_claims(claim, reason):
    node, _ = ledger(Output(100, ROOT))
    with pytest.raises(Invalid, match=f"^{reason}$"):
        node.preflight(Tx((), (), claims=(claim,)))


def test_commitment_first_height_ordinary_relay_and_reorg():
    node, _ = ledger(Output(100, ROOT))
    # Ordinary distinct inputs with different hashes, solely to test the commitment predicate.
    claim = CollisionClaim(TRIPWIRE, b"a" * 64, b"b" * 64, ROOT)
    commitment = claim_commitment(SUITE, claim)
    tx = Tx((), (), commitments=(commitment,))
    assert not claim_is_mature(node.state, node.params, 20, claim)
    with pytest.raises(Invalid, match="^invalid claim commitment$"):
        node.preflight(Tx((), (), commitments=(b"",)))
    with pytest.raises(Invalid, match="^duplicate claim commitment$"):
        node.preflight(replace(tx, commitments=(commitment, commitment)))
    with pytest.raises(Invalid, match="^invalid claim transaction shape$"):
        node.preflight(replace(tx, outputs=(Output(1, ROOT),)))
    node.mempool_limit = 10_000
    node.relay_fee_rate = 1
    node.submit(tx)
    assert node.pooled_ordinary == (tx,) and not node.pooled_exits
    node.mine()
    original = node.state
    assert original.claim_commitments == {commitment: 1}
    assert not claim_is_mature(original, node.params, 1, claim)
    assert not claim_is_mature(original, node.params, 2, claim)
    assert claim_is_mature(original, node.params, 3, claim)
    assert not claim_is_mature(original, node.params, 3, replace(claim, payee=b"z" * 64))
    other = b"z" * 64
    node.mine((replace(tx, commitments=(commitment, other)),))
    assert node.state.claim_commitments == {commitment: 1, other: 2}
    assert original.claim_commitments == {commitment: 1}
    changed = WorkingState.from_snapshot(original)
    changed.claim_commitments[other] = 1
    assert state_commitment(original) != state_commitment(changed)
    fork, _ = ledger(Output(100, ROOT))
    node.add_block(fork.mine(()))
    node.add_block(fork.mine((tx,)))
    node.add_block(fork.mine(()))
    assert node.tip == fork.tip
    assert node.state.claim_commitments == {commitment: 2}
    assert not claim_is_mature(node.state, node.params, 3, claim)
    assert claim_is_mature(node.state, node.params, 4, claim)
    assert check_supply(node)


@pytest.fixture
def standard():
    wallet = Wallet()
    return wallet, wallet.standard_vault(SUITE, fast_delay=2, slow_delay=4, slow_rest=3)


@pytest.mark.parametrize(("family", "broken_alg"), [
    ("LATTICE", "ml-dsa-65"),
    ("HASH_SHA2", "tripwire-sha256"),
    ("HASH_KECCAK", "tripwire-sha3"),
    ("HASH_BLAKE2", "tripwire-blake2b"),
])
def test_standard_vault_can_advance_and_spend_after_one_family_mark(standard, family, broken_alg):
    wallet, vault = standard
    stage = next(i for i in range(5)
                 if family in {key_family(key) for key in vault.keys(i)[:2]})
    node, point = ledger(vault.output(100, stage), standard=True)
    mark(node, broken_alg, cascade=True)
    start = stage
    while any(node.state.registry[key.alg_id].status != Status.ACTIVE for key in vault.keys(stage)[:2]):
        move = migrate(node, point, vault.stages[stage], branch_index=1)
        node.mine((move,))
        stage += 1
        point = exit_point(node, move)
    assert start < stage < 6
    while node.height + 1 < node.state.utxos[point].not_before:
        node.mine(())
    tx, point, pending, outputs = publish(node, point, vault.stages[stage], wallet)
    finalize(node, tx, point, pending, outputs)


def key_family(key):
    return ALGORITHMS[key.alg_id].family


@pytest.mark.parametrize("status", [Status.BROKEN, Status.SUSPECT])
def test_standard_last_stage_needs_only_one_active_family(standard, status):
    wallet, vault = standard
    node, point = ledger(vault.output(100, 5), standard=True)
    mark(node, vault.keys(5)[0].alg_id, status=status)
    tx, point, pending, outputs = publish(node, point, vault.stages[5], wallet)
    # Both keys sign even when the first is no longer live: the ledger then checks the tripwire
    # signature alone, but the announce counts as evidence only if every key signed (T9.md F1).
    assert tuple(w.key_index for w in tx.inputs[0].witness) == (0, 1)
    finalize(node, tx, point, pending, outputs)


def test_standard_families_and_wire_roundtrip(standard):
    wallet, vault = standard
    touches = Counter()
    for index in range(6):
        signature, wire_family, cancel = map(key_family, vault.keys(index))
        assert signature != wire_family and cancel == wire_family
        touches.update({signature, wire_family, cancel})
    assert touches == {"LATTICE": 3, "HASH_SHA2": 3, "HASH_KECCAK": 3, "HASH_BLAKE2": 3}
    assert vault.output(100).pace == ((2, 0),) * 2 + ((4, 3),) * 3
    node, point = ledger(vault.output(100), standard=True)
    tx, point, _, _ = publish(node, point, vault.stages[0], wallet)
    key = vault.keys(0)[1]
    watch = tripwire.watch_key(key.alg_id, wallet.secret(key), (0, 4))
    assert Watcher(vault.stages, {key: watch}).claims((tx,)) == ()
    values = (vault.output(100), node.state.utxos[point], Coin(vault.output(100, 3), SUITE, not_before=50),
              tx, Tx((), (), commitments=(ROOT,)),
              Tx((), (), claims=(CollisionClaim(TRIPWIRE, b"one", b"two", ROOT),)),
              Params(claim_wait=3), node.state)
    for value in values:
        roundtrip = wire.loads(wire.dumps(value))
        assert roundtrip == value
        if value is not node.state:
            assert encode(roundtrip) == encode(value)
