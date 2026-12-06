"""Issuance schedule, dev fund, and the canary bounty pool on a time-compressed chain."""

from dataclasses import replace

from prototype.chain import Block, Node, check_supply
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Invalid, Outpoint, Output, Status, subsidy_split, txid
from prototype.experiments.common import BreakOracle, LATTICE, write_result
from prototype.presets import COIN, detent_testnet_params, emission_table
from prototype.primitives import EC_ID
from prototype.wallet import Lock, Wallet, first_output, immediate

INTERVAL = 12
ERAS = 9  # era 8 is the first tail era (50 >> 7 = 0.39 coin < 0.5 coin)
WEIGHTS = ((EC_ID, 1), (LATTICE, 2))
CLAIM_HEIGHT = 30  # mid era 3


class Run:
    """One main node, a peer that validates every block independently, and per-block accounting."""

    def __init__(self, params, canaries):
        self.main = Node(params, canaries=canaries)
        self.peer = Node(params, canaries=canaries)
        self.miner = Wallet().single(DEFAULT_SUITE)

    def accept(self, block):
        self.main.add_block(block)
        self.peer.add_block(block)
        assert self.peer.tip == self.main.tip and self.peer.state.canary_pool == self.main.state.canary_pool
        check_supply(self.main)
        check_supply(self.peer)
        return block

    def mine(self, transactions=None):
        return self.accept(self.main.make_block(transactions, miner_lock=self.miner.root))


def reject(node, block):
    try:
        node.add_block(block)
    except Invalid as error:
        return str(error)
    raise AssertionError("forged coinbase accepted")


def forged_coinbases(run):
    """Blocks that differ from a valid one only in the coinbase; the peer must reject each."""
    block = run.main.make_block((), miner_lock=run.miner.root)
    height = block.header.height
    subsidy, dev, pool = subsidy_split(run.main.params, height)
    miner, dev_out = block.transactions[0].outputs[:2]
    assert dev_out == Output(dev, run.main.params.dev_fund_lock) and miner.value == subsidy - dev - pool
    other = Wallet().single(DEFAULT_SUITE).root
    variants = {
        "dev_amount_plus_one": (replace(miner, value=miner.value - 1), replace(dev_out, value=dev + 1)),
        "dev_wrong_lock": (miner, replace(dev_out, lock_root=other)),
        "dev_missing_miner_keeps_it": (replace(miner, value=miner.value + dev),),
        "miner_keeps_pool_share": (replace(miner, value=miner.value + pool), dev_out),
    }
    results = {}
    for name, outputs in variants.items():
        coinbase = replace(block.transactions[0], outputs=outputs)
        results[name] = reject(run.peer, Block(block.header, (coinbase,), block.upgrade))
    run.accept(block)
    assert results["dev_amount_plus_one"] == results["dev_wrong_lock"] == "wrong dev fund output"
    assert results["dev_missing_miner_keeps_it"] == "wrong dev fund output"
    assert results["miner_keeps_pool_share"] == "wrong coinbase subsidy or canary allocation"
    return {"height": height, **results}


def late_dev_output(run):
    """After the dev period a block that still pays the dev fund is rejected."""
    block = run.main.make_block((), miner_lock=run.miner.root)
    height = block.header.height
    subsidy, dev, pool = subsidy_split(run.main.params, height)
    assert dev == 0 and len(block.transactions[0].outputs) == 1
    share = subsidy * run.main.params.dev_fund_bps // 10_000
    miner = block.transactions[0].outputs[0]
    coinbase = replace(block.transactions[0], outputs=(
        replace(miner, value=miner.value - share), Output(share, run.main.params.dev_fund_lock)))
    reason = reject(run.peer, Block(block.header, (coinbase,), block.upgrade))
    assert reason == "wrong coinbase subsidy or canary allocation"
    run.accept(block)
    return {"height": height, "rejection": reason}


def claim_tx(node, oracle, recipient, alg_id):
    """The claim signs only for the canary coin; consensus adds the pool payout on inclusion."""
    point, canary = next((p, c) for p, c in node.state.canaries.items() if c.key.alg_id == alg_id)
    value = node.state.utxos[point].output.value
    return immediate(node, point, Lock(node.state.utxos[point].lock_suite, (canary,)),
                     (recipient.output(value),), lambda key: oracle.secret("K", key))


def claim_outcome(node, block, tx):
    """(claimer total = signed output + payout coin, miner take above its subsidy share)."""
    suite = node.state.suite
    signed = node.state.utxos[first_output(suite, tx)].output.value
    payout = node.state.utxos.get(Outpoint(txid(suite, tx), len(tx.outputs)))
    subsidy, dev, pool = subsidy_split(node.params, block.header.height)
    take = block.transactions[0].outputs[0].value - (subsidy - dev - pool)
    return signed + (payout.output.value if payout else 0), take


def era_rows(run):
    """Per-era split read back from the accepted coinbases, checked against emission_table."""
    params = run.main.params
    blocks = run.main.blocks
    unissued = [run.main._states[block.identifier].pool_unissued for block in blocks]
    rows = []
    for era, expected in enumerate(emission_table(params, ERAS)):
        chunk = blocks[era * INTERVAL:(era + 1) * INTERVAL]
        miner = dev = fees = 0
        for block in chunk:
            coinbase = block.transactions[0]
            subsidy, dev_share, pool = subsidy_split(params, block.header.height)
            dev += coinbase.outputs[1].value if dev_share else 0
            fee = coinbase.outputs[0].value - (subsidy - dev_share - pool)
            fees += fee
            miner += coinbase.outputs[0].value - fee
        before = unissued[era * INTERVAL - 1] if era else 0
        not_issued = unissued[(era + 1) * INTERVAL - 1] - before
        row = {"era": era + 1, "per_block_coins": expected["per_block"] / COIN,
               "issued": expected["issued"], "miner": miner, "dev": dev,
               "pool_gross": expected["pool"], "pool_not_issued": not_issued, "fees": fees,
               "pool_balance_at_era_end": dict(run.main._states[chunk[-1].identifier].canary_pool)}
        assert (miner, dev) == (expected["miner"], expected["dev"])
        rows.append(row)
    return rows


def run():
    oracle = BreakOracle()
    dev_wallet = Wallet().single(DEFAULT_SUITE)
    params = detent_testnet_params(dev_wallet.root, halving_interval=INTERVAL, chain_id="K-issuance",
                                   canary_weights=WEIGHTS, difficulty=0)
    canaries = (oracle.make_canary(EC_ID), oracle.make_canary(LATTICE))
    run_ = Run(params, canaries)
    node = run_.main
    pool_after_block = []

    def mine(transactions=None):
        block = run_.mine(transactions)
        pool_after_block.append({"height": block.header.height, **dict(node.state.canary_pool)})
        return block

    for _ in range(4):
        mine(())
    forged = forged_coinbases(run_)
    pool_after_block.append({"height": node.height, **dict(node.state.canary_pool)})
    while node.height < INTERVAL:
        mine(())
    late = late_dev_output(run_)
    pool_after_block.append({"height": node.height, **dict(node.state.canary_pool)})
    while node.height < CLAIM_HEIGHT - 1:
        mine(())
    boundary = {height: len(node.blocks[height - 1].transactions[0].outputs)
                for height in (INTERVAL - 1, INTERVAL, INTERVAL + 1)}
    assert boundary == {INTERVAL - 1: 2, INTERVAL: 2, INTERVAL + 1: 1}
    ec_shares = [row.get(EC_ID, 0) for row in pool_after_block]
    lattice_shares = [row.get(LATTICE, 0) for row in pool_after_block]
    assert ec_shares == sorted(ec_shares) and lattice_shares == sorted(lattice_shares)

    # Claim the EC canary at once. The payout is fixed by consensus when the claim is applied.
    oracle.declare("K", EC_ID)
    recipient = Wallet().single(DEFAULT_SUITE)
    claim = claim_tx(node, oracle, recipient, EC_ID)
    pool_before_claim = dict(node.state.canary_pool)
    cut = min(pool_before_claim[EC_ID], params.cancel_max_fee)
    assert node.preflight(claim).fee == cut
    node.submit(claim)
    fork_base = node.tip
    claim_block = mine()
    assert claim in claim_block.transactions
    received, take = claim_outcome(node, claim_block, claim)
    assert received == 1 + pool_before_claim[EC_ID] - cut and take == cut
    assert EC_ID not in node.state.canary_pool
    assert node.state.registry[EC_ID].status == Status.BROKEN
    claim_record = {"height": claim_block.header.height, "canary_coin": 1,
                    "pool_before": pool_before_claim, "claimer_received": received,
                    "miner_take_from_claim": take}
    lattice_at_claim = node.state.canary_pool[LATTICE]

    # Reorg across the claim: a fork without it overtakes by one block, so the same signed claim
    # is mined two blocks later. Before the fix the growth went to the miner as fee.
    fork = Node(params, canaries=canaries)
    for block in node.blocks:
        if block.identifier == claim_block.identifier:
            break
        fork.add_block(block)
    assert fork.tip == fork_base
    fork_blocks = [fork.mine((), miner_lock=run_.miner.root) for _ in range(2)]
    for block in fork_blocks:
        check_supply(fork)
        run_.accept(block)
    restored = dict(node.state.canary_pool)
    assert node.tip == fork_blocks[-1].identifier and claim in node.mempool
    assert node.state.registry[EC_ID].status == Status.ACTIVE
    assert Outpoint(txid(node.state.suite, claim), 1) not in node.state.utxos
    _, _, pool = subsidy_split(params, CLAIM_HEIGHT)
    grown = restored[EC_ID] - pool_before_claim[EC_ID]
    assert grown == 2 * (pool * 1 // 3)
    reincluded = mine()
    assert claim in reincluded.transactions and EC_ID not in node.state.canary_pool
    delayed_received, delayed_take = claim_outcome(node, reincluded, claim)
    assert delayed_take == take and delayed_received - received == grown
    reorg = {"fork_point_height": fork.height - 2, "fork_length": 2,
             "ec_pool_before_claim": pool_before_claim[EC_ID], "ec_pool_after_reorg": restored[EC_ID],
             "ec_status_after_reorg": "ACTIVE", "claim_back_in_mempool": True,
             "payout_coin_after_reorg": "absent", "reincluded_height": reincluded.header.height}
    inclusion = {
        "immediate": {"height": claim_block.header.height, "claimer_received": received,
                      "miner_take": take},
        "delayed_2_blocks": {"height": reincluded.header.height, "claimer_received": delayed_received,
                             "miner_take": delayed_take},
        "pool_growth_while_waiting": grown,
        "growth_to_claimer": delayed_received - received,
        "growth_to_miner": delayed_take - take,
    }

    while node.height < ERAS * INTERVAL:
        mine(())
    assert EC_ID not in node.state.canary_pool
    lattice_end = node.state.canary_pool[LATTICE]
    assert lattice_end > lattice_at_claim
    tail_height = 7 * INTERVAL + 1
    assert subsidy_split(params, tail_height)[0] == params.tail_subsidy
    assert subsidy_split(params, tail_height - 1)[0] == 78_125_000
    rows = era_rows(run_)
    final_supply = check_supply(node)
    result = {
        "params": {"halving_interval": INTERVAL, "subsidy": params.subsidy,
                   "tail_subsidy": params.tail_subsidy, "dev_fund_bps": params.dev_fund_bps,
                   "dev_fund_blocks": params.dev_fund_blocks, "canary_pool_bps": params.canary_pool_bps,
                   "canary_weights": dict(WEIGHTS)},
        "eras": rows,
        "dev_fund_coinbase_outputs_by_height": boundary,
        "forged_coinbases_rejected_by_peer": forged,
        "dev_output_after_period_rejected": late,
        "claim": claim_record,
        "lattice_pool": {"at_claim": lattice_at_claim, "at_end": lattice_end},
        "reorg_across_claim": reorg,
        "immediate_vs_delayed_inclusion": inclusion,
        "supply": {"checked_heights": node.height, "final_held": final_supply,
                   "pool_not_issued_total": node.state.pool_unissued, "invariant": "held == issued"},
    }
    return write_result("k", result, (
        f"开发基金在第 {INTERVAL} 块后停发，伪造的币基都被拒；立即打包：领取者 {received}、矿工 {take}；"
        f"晚 2 块打包：领取者 {delayed_received}、矿工 {delayed_take}；每个高度供应恒等式成立。"))


if __name__ == "__main__":
    run()
