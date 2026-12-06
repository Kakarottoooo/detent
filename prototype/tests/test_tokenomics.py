from dataclasses import replace
import random

import pytest

from prototype.chain import Block, Node, Upgrade, check_supply, held_supply, issued_supply
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import (
    Invalid, Outpoint, Output, Params, Status, Tx, WorkingState, block_subsidy, state_commitment,
    subsidy_split, txid,
)
from prototype.experiments.common import BreakOracle, LATTICE, SHAKE, try_tx
from prototype.presets import COIN, detent_testnet_params, emission_table
from prototype.primitives import EC_ID
from prototype.wallet import Lock, Wallet, first_output, immediate, sign_input

SUITE = DEFAULT_SUITE


def node_with(canaries=(), allocations=(), **params):
    return Node(Params(**{"difficulty": 0, **params}), canaries=canaries, allocations=allocations)


def claim(node, oracle, recipient, alg_id, extra=0, *, index=0):
    """A claim signs only for the canary coin; the pool payout is added by consensus on inclusion."""
    points = [(p, c) for p, c in node.state.canaries.items() if c.key.alg_id == alg_id]
    point, canary = points[index]
    value = node.state.utxos[point].output.value + extra
    return immediate(node, point, Lock(SUITE, (canary,)), (recipient.output(value),),
                     lambda key: oracle.secret("T", key))


def payout(node, tx):
    """Value of the consensus-created payout coin of a mined claim, 0 if there is none."""
    coin = node.state.utxos.get(Outpoint(txid(SUITE, tx), len(tx.outputs)))
    return 0 if coin is None else coin.output.value


def miner_take(node, block):
    """What the miner got above its share of the subsidy: tx fees plus claim cuts."""
    subsidy, dev, pool = subsidy_split(node.params, block.header.height)
    return block.transactions[0].outputs[0].value - (subsidy - dev - pool)


def oracle_canaries(*alg_ids):
    oracle = BreakOracle()
    canaries = tuple(oracle.make_canary(alg_id) for alg_id in alg_ids)
    oracle.declare("T", *alg_ids)
    return oracle, canaries


def test_schedule_edges_and_tail_floor():
    params = Params(subsidy=100, halving_interval=10, tail_subsidy=7)
    assert [block_subsidy(params, h) for h in (1, 10, 11, 20, 21, 31, 41, 10_000)] == [
        100, 100, 50, 50, 25, 12, 7, 7]
    assert block_subsidy(Params(subsidy=100), 10**9) == 100  # default: constant subsidy
    interval_one = Params(subsidy=8, halving_interval=1, tail_subsidy=1)
    assert [block_subsidy(interval_one, h) for h in range(1, 6)] == [8, 4, 2, 1, 1]


def test_split_rounding_and_dev_boundary():
    lock = Wallet().single(SUITE).root
    params = Params(subsidy=999, dev_fund_bps=1000, dev_fund_blocks=3, dev_fund_lock=lock,
                    canary_pool_bps=500)
    assert subsidy_split(params, 1) == (999, 99, 49)
    assert subsidy_split(params, 3) == (999, 99, 49)
    assert subsidy_split(params, 4) == (999, 0, 49)
    assert subsidy_split(params, 0) == (999, 0, 49)
    node = Node(replace(params, difficulty=0))
    blocks = [node.mine(()) for _ in range(4)]
    assert [len(b.transactions[0].outputs) for b in blocks] == [2, 2, 2, 1]
    assert [b.transactions[0].outputs[0].value for b in blocks] == [851, 851, 851, 950]
    assert all(b.transactions[0].outputs[1] == Output(99, lock) for b in blocks[:3])
    check_supply(node)
    assert node.state.pool_unissued == 4 * 49  # no canaries: the pool share is never issued


@pytest.mark.parametrize("fields, reason", [
    ({"dev_fund_bps": 10_001}, "invalid issuance split"),
    ({"dev_fund_bps": -1}, "invalid issuance split"),
    ({"canary_pool_bps": 5000, "dev_fund_bps": 5000, "dev_fund_blocks": 1}, "invalid issuance split"),
    ({"halving_interval": 0, "tail_subsidy": 1}, "invalid halving interval"),
    ({"halving_interval": 10}, "halving requires a positive tail subsidy"),
    ({"tail_subsidy": 51}, "invalid tail subsidy"),
    ({"tail_subsidy": -1}, "invalid tail subsidy"),
    ({"dev_fund_bps": 100, "dev_fund_blocks": 5}, "invalid dev fund lock"),
    ({"dev_fund_bps": 100, "dev_fund_blocks": 5, "dev_fund_lock": b"short"}, "invalid dev fund lock"),
    ({"dev_fund_bps": 100, "dev_fund_lock": bytes(64)}, "invalid dev fund period"),
    ({"canary_weights": ((EC_ID, 0),)}, "invalid canary weights"),
    ({"canary_weights": ((EC_ID, True),)}, "invalid canary weights"),
    ({"canary_weights": ((EC_ID, 1), (EC_ID, 2))}, "duplicate canary weight"),
])
def test_issuance_params_validated(fields, reason):
    with pytest.raises(Invalid, match=reason):
        Node(Params(**fields))


def test_coinbase_rejections():
    dev = Wallet().single(SUITE)
    params = dict(subsidy=1000, dev_fund_bps=1000, dev_fund_blocks=1, dev_fund_lock=dev.root,
                  canary_pool_bps=500)
    node, peer = node_with(**params), node_with(**params)
    block = node.make_block(())
    miner, dev_out = block.transactions[0].outputs
    other = Wallet().single(SUITE).root

    def forged(*outputs):
        return Block(block.header, (replace(block.transactions[0], outputs=outputs),), block.upgrade)

    for outputs in ((replace(miner, value=miner.value - 1), replace(dev_out, value=101)),
                    (miner, replace(dev_out, lock_root=other)),
                    (replace(miner, value=miner.value + 100),),
                    (dev_out, miner)):
        with pytest.raises(Invalid, match="wrong dev fund output"):
            peer.add_block(forged(*outputs))
    with pytest.raises(Invalid, match="wrong coinbase subsidy"):
        peer.add_block(forged(replace(miner, value=miner.value + 50), dev_out))  # keeps pool share
    peer.add_block(block)
    node.add_block(block)
    late = node.make_block(())
    miner, = late.transactions[0].outputs
    with pytest.raises(Invalid, match="wrong coinbase subsidy"):
        peer.add_block(Block(late.header, (replace(late.transactions[0], outputs=(
            replace(miner, value=miner.value - 100), Output(100, dev.root))),), late.upgrade))
    peer.add_block(late)


def test_pool_crediting_weights_remainder_and_broken():
    _, canaries = oracle_canaries(EC_ID, LATTICE)
    node = node_with(canaries, subsidy=1000, canary_pool_bps=1000,
                     canary_weights=((LATTICE, 2),))
    node.mine(())
    assert dict(node.state.canary_pool) == {EC_ID: 33, LATTICE: 66}
    assert node.state.pool_unissued == 1
    node.mine(())
    assert dict(node.state.canary_pool) == {EC_ID: 66, LATTICE: 132}
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=((EC_ID, Status.BROKEN),)))
    node.mine(())
    assert dict(node.state.canary_pool) == {EC_ID: 66, LATTICE: 232}  # BROKEN stops accruing
    assert node.state.pool_unissued == 2
    check_supply(node)


def test_canary_added_by_upgrade_accrues_from_its_block():
    oracle = BreakOracle()
    node = node_with(subsidy=1000, canary_pool_bps=1000)
    node.mine(())
    assert node.state.pool_unissued == 100 and not node.state.canary_pool
    node.apply_upgrade(Upgrade(node.state.version, add_canaries=(oracle.make_canary(EC_ID),)))
    block = node.mine(())
    assert block.transactions[0].outputs[0].value == 1000 - 100 - 1
    assert dict(node.state.canary_pool) == {EC_ID: 100}
    check_supply(node)
    tight = node_with(subsidy=10, canary_pool_bps=5000)
    with pytest.raises(Invalid, match="canary funding exceeds subsidy"):
        tight.apply_upgrade(Upgrade(1, add_canaries=tuple(oracle.make_canary(EC_ID)
                                                          for _ in range(5))))


def test_claim_payout_preflight_mempool_and_block_agree():
    oracle, canaries = oracle_canaries(EC_ID, LATTICE)
    node = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    for _ in range(3):
        node.mine(())
    pool = node.state.canary_pool[EC_ID]
    assert pool == 150
    recipient = Wallet().single(SUITE)
    greedy = claim(node, oracle, recipient, EC_ID, extra=1)  # the pool is not an input any more
    assert try_tx(node, greedy) == "output value exceeds inputs"
    with pytest.raises(Invalid, match="output value exceeds inputs"):
        node.make_block((greedy,))
    tx = claim(node, oracle, recipient, EC_ID)
    effect = node.preflight(tx)
    assert effect.fee == node.params.cancel_max_fee == 10  # tx fee 0 + capped cut
    assert effect.outputs[-1].output == Output(pool - 10, recipient.root)
    node.submit(tx)
    block = node.mine()
    assert block.transactions[1:] == (tx,)
    assert node.state.utxos[first_output(SUITE, tx)].output.value == 1
    assert payout(node, tx) == pool - 10 and miner_take(node, block) == 10
    assert EC_ID not in node.state.canary_pool
    assert node.state.registry[EC_ID].status == Status.BROKEN
    assert node.state.canary_pool[LATTICE] == 3 * 100 // 2 + 100  # claim block: only LATTICE
    check_supply(node)


def test_delayed_inclusion_pays_the_claimer_not_the_miner():
    oracle, canaries = oracle_canaries(EC_ID, LATTICE)
    now = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    later = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    for _ in range(2):
        later.add_block(now.mine(()))
    tx = claim(now, oracle, Wallet().single(SUITE), EC_ID)
    now.submit(tx)
    later.submit(tx)
    immediate_block = now.mine()
    for _ in range(3):
        later.mine(())  # censor it for three blocks
        assert tx in later.mempool  # the claim stays valid while waiting
    delayed_block = later.mine()
    assert tx in immediate_block.transactions and tx in delayed_block.transactions
    assert miner_take(now, immediate_block) == miner_take(later, delayed_block) == 10
    assert payout(later, tx) - payout(now, tx) == 3 * 50
    check_supply(now)
    check_supply(later)


def test_first_claim_of_an_algorithm_takes_the_pool():
    oracle, canaries = oracle_canaries(EC_ID, EC_ID)
    node = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    node.mine(())
    recipient = Wallet().single(SUITE)
    first = claim(node, oracle, recipient, EC_ID, index=0)
    second = claim(node, oracle, recipient, EC_ID, index=1)
    node.submit(first)
    node.submit(second)
    block = node.mine()
    assert len(block.transactions) == 3 and node.mempool == ()
    assert sorted((payout(node, first), payout(node, second))) == [0, 100 - 10]
    assert miner_take(node, block) == 10  # one cut: the second claim found an empty pool
    assert EC_ID not in node.state.canary_pool
    check_supply(node)
    # Both canaries in one transaction: the pool is paid once.
    both_node = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    both_node.mine(())
    points = tuple(both_node.state.canaries.items())

    def both(total):
        tx = Tx(tuple(Lock(SUITE, (c,)).input(p) for p, c in points), (recipient.output(total),))
        for index in range(2):
            tx = sign_input(both_node, tx, index, lambda key: oracle.secret("T", key))
        return tx

    assert try_tx(both_node, both(3)) == "output value exceeds inputs"
    tx = both(2)
    both_node.mine((tx,))
    assert payout(both_node, tx) == 90


def test_two_algorithms_claimed_in_one_block_both_get_payouts():
    oracle, canaries = oracle_canaries(EC_ID, LATTICE)
    node = node_with(canaries, subsidy=1000, canary_pool_bps=1000, canary_weights=((LATTICE, 3),))
    node.mine(())
    assert dict(node.state.canary_pool) == {EC_ID: 25, LATTICE: 75}
    ec, lattice = (claim(node, oracle, Wallet().single(SUITE), alg) for alg in (EC_ID, LATTICE))
    block = node.mine((ec, lattice))
    assert (payout(node, ec), payout(node, lattice)) == (15, 65)
    assert miner_take(node, block) == 20 and not node.state.canary_pool
    assert node.state.pool_unissued == 100  # no eligible canary left in the claim block
    check_supply(node)


def test_payout_index_never_collides_and_only_claims_create_it():
    oracle, canaries = oracle_canaries(EC_ID)
    owner = Wallet()
    lock = owner.single(SUITE, LATTICE)
    node = node_with(canaries, allocations=(lock.output(100), lock.output(100)), subsidy=1000,
                     canary_pool_bps=1000)
    node.mine(())
    assert node.state.canary_pool[EC_ID] == 100
    a, b = Wallet().single(SUITE), Wallet().single(SUITE)
    ordinary = immediate(node, node.genesis_outpoints[0], lock, (a.output(50), b.output(49)),
                         owner.secret)
    assert len(node.preflight(ordinary).outputs) == 2
    node.mine((ordinary,))
    assert Outpoint(txid(SUITE, ordinary), 2) not in node.state.utxos
    point, canary = next(iter(node.state.canaries.items()))
    mixed = Tx((lock.input(node.genesis_outpoints[1]), Lock(SUITE, (canary,)).input(point)),
               (a.output(50), b.output(51)))
    mixed = sign_input(node, mixed, 0, owner.secret)
    mixed = sign_input(node, mixed, 1, lambda key: oracle.secret("T", key))
    node.mine((mixed,))
    identifier = txid(SUITE, mixed)
    assert [node.state.utxos[Outpoint(identifier, i)].output for i in range(3)] == [
        a.output(50), b.output(51), Output(200 - 10, a.root)]
    check_supply(node)


def test_ledger_is_committed_two_weight_tables_fork():
    _, canaries = oracle_canaries(EC_ID, LATTICE)
    node = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    peer = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    peer.params = replace(peer.params, canary_weights=((LATTICE, 3),))  # same genesis, other ledger
    block = node.make_block(())
    with pytest.raises(Invalid, match="wrong state commitment"):
        peer.add_block(block)
    node.add_block(block)
    with pytest.raises(Invalid, match="wrong state commitment"):
        node.add_block(peer.make_block(()))
    state = WorkingState.from_snapshot(node.state)
    before = state_commitment(state)
    state.canary_pool[EC_ID] += 1
    assert state_commitment(state) != before
    state.canary_pool[EC_ID] -= 1
    state.pool_unissued += 1
    assert state_commitment(state) != before


def test_reorg_across_claim_restores_and_reapplies_ledger():
    oracle, canaries = oracle_canaries(EC_ID, LATTICE)
    node = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    fork = node_with(canaries, subsidy=1000, canary_pool_bps=1000)
    for _ in range(2):
        fork.add_block(node.mine(()))
    before = dict(node.state.canary_pool)
    tx = claim(node, oracle, Wallet().single(SUITE), EC_ID)
    node.mine((tx,))
    assert EC_ID not in node.state.canary_pool and payout(node, tx) == before[EC_ID] - 10
    for _ in range(2):
        node.add_block(fork.mine(()))
        check_supply(node)
    assert node.tip == fork.tip and tx in node.mempool
    assert payout(node, tx) == 0 and first_output(SUITE, tx) not in node.state.utxos
    assert dict(node.state.canary_pool) == {EC_ID: before[EC_ID] + 100, LATTICE: before[LATTICE] + 100}
    assert node.state.registry[EC_ID].status == Status.ACTIVE
    block = node.mine()
    assert tx in block.transactions
    assert payout(node, tx) == before[EC_ID] + 100 - 10  # the growth went to the claimer
    assert miner_take(node, block) == 10
    assert EC_ID not in node.state.canary_pool
    check_supply(node)


def test_dev_fund_coin_survives_a_suite_switch():
    dev_wallet = Wallet()
    dev = dev_wallet.single(SUITE)
    node = node_with(subsidy=1000, dev_fund_bps=1000, dev_fund_blocks=5, dev_fund_lock=dev.root)
    new_suite = ("sha3_256", "blake2b_256")
    node.apply_upgrade(Upgrade(node.state.version, suite=new_suite))
    block = node.mine(())
    point = first_output(new_suite, block.transactions[0])
    dev_point = replace(point, index=1)
    assert node.state.utxos[dev_point].lock_suite == SUITE
    recipient = Wallet().single(new_suite)
    spend = immediate(node, dev_point, dev, (recipient.output(99),), dev_wallet.secret)
    assert try_tx(node, spend) == "accepted"


def test_supply_invariant_under_random_spends_and_claims():
    rng = random.Random(20261205)
    # Wallets use ML-DSA so that breaking ECDSA and SHAKE canaries does not freeze them.
    oracle, canaries = oracle_canaries(EC_ID, SHAKE, SHAKE)
    wallets = [Wallet() for _ in range(3)]
    locks = [w.single(SUITE, LATTICE) for w in wallets]
    dev_wallet = Wallet()
    params = Params(difficulty=0, subsidy=1000, halving_interval=5, tail_subsidy=30,
                    dev_fund_bps=1000, dev_fund_blocks=7, dev_fund_lock=dev_wallet.single(SUITE).root,
                    canary_pool_bps=700, canary_weights=((EC_ID, 3),))
    node = Node(params, canaries=canaries, allocations=tuple(lock.output(1000) for lock in locks))
    owners = {lock.root: (wallet, lock) for wallet, lock in zip(wallets, locks)}
    recipient = Wallet().single(SUITE)
    claimed, spends = [], 0
    for step in range(40):
        txs, spent = [], set()
        for point, coin in rng.sample(sorted(node.state.utxos.items()), len(node.state.utxos)):
            if len(txs) >= rng.randint(0, 3):
                break
            if coin.output.lock_root not in owners or point in spent:
                continue
            wallet, lock = owners[coin.output.lock_root]
            value = coin.output.value
            fee = rng.randint(0, min(5, value - 1))
            first = rng.randint(1, value - fee)
            outs = ((rng.choice(locks).output(first),) if first == value - fee else
                    (rng.choice(locks).output(first), rng.choice(locks).output(value - fee - first)))
            txs.append(immediate(node, point, lock, outs, wallet.secret))
            spent.add(point)
            spends += 1
        if step in (9, 23, 31):
            alg_id = EC_ID if step == 9 else SHAKE
            tx = claim(node, oracle, recipient, alg_id)
            txs.append(tx)
            claimed.append(tx)
        node.mine(tuple(txs), miner_lock=rng.choice(locks).root)
        assert held_supply(node.state) == issued_supply(node)
        if step in (9, 23, 31):
            claimed[-1] = payout(node, claimed[-1])
    assert spends >= 20 and node.height == 40 and not node.state.canaries and not node.state.canary_pool
    assert claimed[0] > 0 and claimed[1] > 0 and claimed[2] == 0  # 2nd SHAKE canary: no payout
    for identifier in (block.identifier for block in node.blocks):
        check_supply(node, identifier)


def test_docs_05_emission_numbers():
    params = detent_testnet_params(bytes(64))
    rows = emission_table(params, 8)
    coins = [row["cumulative"] / COIN for row in rows]
    assert coins[:7] == [10_500_000, 15_750_000, 18_375_000, 19_687_500, 20_343_750,
                         20_671_875, 20_835_937.5]
    assert rows[0]["issued"] == 10_500_000 * COIN
    assert rows[0]["dev"] == 1_050_000 * COIN and all(row["dev"] == 0 for row in rows[1:])
    assert rows[0]["pool"] == 525_000 * COIN
    assert rows[0]["miner"] == rows[0]["issued"] * 85 // 100
    assert rows[1]["miner"] == rows[1]["issued"] * 95 // 100
    assert rows[6]["per_block"] == 78_125_000 and rows[7]["per_block"] == 50_000_000
    assert sum(row["pool"] for row in rows[:7]) == 1_041_796_875 * COIN // 1000
    assert rows[7]["issued"] * 52_560 // 210_000 == 26_280 * COIN  # tail: coins per year
    assert sum(row["dev"] for row in rows) * 1000 // rows[6]["cumulative"] == 50  # ~5.04%
