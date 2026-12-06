import pytest

from prototype.chain import Node, PoolPolicy, Upgrade
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import Params, Status
from prototype.primitives import TRIPWIRE_ALGORITHMS
from prototype.wallet import Wallet, Watchtower, announce, exit_point, immediate, veto


def ranked_exits(values):
    owner = Wallet()
    purse = owner.single(DEFAULT_SUITE)
    vaults = [owner.tripwire_vault(DEFAULT_SUITE, TRIPWIRE_ALGORITHMS[:2]) for _ in values]
    allocations = tuple(vault.output(value) for vault, value in zip(vaults, values))
    node = Node(Params(difficulty=0, tripwire_genesis=True), allocations=(*allocations, purse.output(1000)))
    announces = tuple(announce(node, point, vault.stages[0], (purse.output(value - 1),), owner.secret, fee=0)[0]
                      for point, vault, value in zip(node.genesis_outpoints, vaults, values))
    node.mine(announces)
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=((TRIPWIRE_ALGORITHMS[0], Status.BROKEN),)))
    node.mine(())
    cancels = []
    for vault in vaults[:-1]:
        key = vault.keys(0)[2]
        tx, = Watchtower(key, owner.secret(key)).cancellations(node, fee=0)
        cancels.append(tx)
    # All announces are from their owner. The registry change authorizes a witnessless veto.
    objection = veto(node, exit_point(node, announces[-1]), fee=0)
    ordinary = immediate(node, node.genesis_outpoints[-1], purse, (purse.output(1),), owner.secret)
    return node, cancels, objection, ordinary


def test_full_exit_budget_evicts_only_as_many_strictly_lower_ranks_as_needed():
    values = (106, 103, 105, 101, 104, 101, 110, 50)
    node, cancels, objection, _ = ranked_exits(values)
    initially_pooled, equal, larger = cancels[:5], cancels[5], cancels[6]
    node.exit_reserve_bytes = sum(len(encode(tx)) for tx in initially_pooled)
    for tx in initially_pooled:
        node.submit(tx)
    assert node.exit_bytes == node.exit_limit
    with pytest.raises(PoolPolicy, match="exit mempool byte limit exceeded"):
        node.submit(equal)
    assert node.pooled_exits == tuple(initially_pooled)
    assert node.exit_bytes == node.exit_limit

    node.submit(larger)
    retained = tuple(tx for value, tx in zip(values, initially_pooled) if value != 101)
    assert node.pooled_exits == (*retained, larger)
    assert node.exit_bytes == node.exit_limit

    node.submit(objection)
    by_value = sorted(zip((106, 103, 105, 104), retained))
    reclaimed = 0
    evicted = []
    for _, tx in by_value:
        evicted.append(tx)
        reclaimed += len(encode(tx))
        if reclaimed >= len(encode(objection)):
            break
    assert reclaimed >= len(encode(objection))
    assert node.pooled_exits == (*[tx for tx in retained if tx not in evicted], larger, objection)
    assert node.exit_bytes == node.exit_limit - reclaimed + len(encode(objection))
    assert node.mempool_bytes == node.exit_bytes <= node.exit_limit


def test_template_prioritizes_class_then_spent_value_over_arrival_and_fee_rate():
    node, (small, larger), objection, ordinary = ranked_exits((101, 110, 50))
    for tx in (ordinary, small, larger, objection):
        node.submit(tx)
    assert node.block_template().transactions[1:] == (objection, larger, small, ordinary)
