from fractions import Fraction

import pytest

from prototype.chain import Node, PoolPolicy, Upgrade
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import Params, Status, Tx
from prototype.primitives import TRIPWIRE_ALGORITHMS
from prototype.wallet import Lock, Wallet, Watchtower, announce, exit_point, immediate, migrate


def chain(owner, count, *, ordinary=False, weight=4_000_000):
    vaults = [owner.tripwire_vault(DEFAULT_SUITE, TRIPWIRE_ALGORITHMS[:2]) for _ in range(count)]
    purse = owner.single(DEFAULT_SUITE)
    outputs = tuple(vault.output(1_000) for vault in vaults)
    if ordinary:
        outputs += (purse.output(100_000),)
    node = Node(Params(difficulty=0, weight_limit=weight, tripwire_genesis=True), allocations=outputs)
    return node, vaults, purse


def pending(node, owner, vault, point, purse):
    tx, _ = announce(node, point, vault.stages[0], (purse.output(998),), owner.secret)
    node.mine((tx,))
    return tx, exit_point(node, tx)


def cancel(node, owner, vault, *, fee=1):
    key = vault.keys(0)[2]
    tx, = Watchtower(key, owner.secret(key)).cancellations(node, fee=fee)
    return tx


def test_exit_admission_from_full_pool_protects_exit_bytes():
    owner = Wallet()
    node, (vault,), purse = chain(owner, 1, ordinary=True)
    wired, ordinary = node.genesis_outpoints
    pending(node, owner, vault, wired, purse)
    leave = cancel(node, owner, vault)
    high = immediate(node, ordinary, purse, (purse.output(1),) * 180, owner.secret)
    assert len(encode(high)) > len(encode(leave))
    node.mempool_limit = len(encode(high))
    node.exit_reserve_bytes = len(encode(leave))
    node.relay_fee_rate = Fraction(1, 10)
    node.submit(high)
    assert node.mempool_bytes == node.mempool_limit
    assert node.preflight(leave).fee == 1 and node.preflight(leave).exit
    node.submit(leave)
    assert node.mempool == (leave,)
    assert node.exit_bytes == node.mempool_bytes == node.exit_limit
    with pytest.raises(PoolPolicy, match="mempool full"):
        node.submit(high)
    assert node.mempool == (leave,) and node.exit_bytes == node.exit_limit


def test_first_seen_within_class_cancel_beats_finalize_and_the_cap_is_atomic():
    owner = Wallet()
    node, (first, second), purse = chain(owner, 2)
    original, point = pending(node, owner, first, node.genesis_outpoints[0], purse)
    pending(node, owner, second, node.genesis_outpoints[1], purse)
    while node.height + 1 < original.announce.mature_height:
        node.mine(())
    coin = node.state.utxos[point]
    final = Tx((Lock(coin.lock_suite, coin.announce).input(point),), original.final_outputs)
    safe = cancel(node, owner, first)
    competing = cancel(node, owner, first, fee=9)
    other = cancel(node, owner, second)
    node.exit_reserve_bytes = len(encode(safe))
    node.submit(final)
    node.submit(safe)
    node.submit(safe)  # An exact duplicate stays idempotent.
    for alternative in (final, competing):
        with pytest.raises(PoolPolicy, match="higher exit priority"):
            node.submit(alternative)
    with pytest.raises(PoolPolicy, match="exit mempool byte limit"):
        node.submit(other)
    assert node.pooled_exits == (safe,) and node.exit_bytes == len(encode(safe))
    assert node.mine().transactions[1:] == (safe,)
    assert node.mempool_bytes == node.exit_bytes == 0


def test_priority_pass_reserves_a_quarter_then_returns_to_fee_order():
    owner = Wallet()
    node, vaults, purse = chain(owner, 4, ordinary=True, weight=64_000)
    for vault, point in zip(vaults, node.genesis_outpoints):
        pending(node, owner, vault, point, purse)
    exits = tuple(cancel(node, owner, vault) for vault in vaults)
    high = immediate(node, node.genesis_outpoints[-1], purse, (purse.output(1),), owner.secret)
    node.submit(high)
    for tx in exits:
        node.submit(tx)
    cap = node.params.weight_limit // 4
    prefix = []
    for tx in exits:
        if sum(len(encode(item)) for item in (*prefix, tx)) <= cap:
            prefix.append(tx)
    assert 0 < len(prefix) < len(exits)
    picked = node.block_template().transactions[1:]
    assert picked[:len(prefix)] == tuple(prefix)
    assert picked[len(prefix)] == high
    assert all(tx in picked for tx in exits)


def test_broken_stage_migration_is_exit_and_ignores_the_relay_floor():
    owner = Wallet()
    node, (vault,), _ = chain(owner, 1)
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=((TRIPWIRE_ALGORITHMS[0], Status.BROKEN),)))
    node.mine(())
    tx = migrate(node, node.genesis_outpoints[0], vault.stages[0], branch_index=1)
    node.mempool_limit, node.relay_fee_rate = 1_000_000, Fraction(10)
    assert node.preflight(tx).exit
    node.submit(tx)
    assert node.mine().transactions[1:] == (tx,)
    assert node.state.utxos[exit_point(node, tx)].output == vault.output(999, 1)
