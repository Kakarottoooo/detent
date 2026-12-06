"""Mine real migration transactions at two block limits."""

from statistics import median
from time import perf_counter

from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import Params, Status
from prototype.experiments.common import VALUE, write_result
from prototype.primitives import EC_ID
from prototype.wallet import Wallet, immediate, migrate

COUNT = 12
LIMITS = (18_000, 4_000_000)
POPULATIONS = (50_000_000, 100_000_000, 190_000_000)
SECONDS_PER_BLOCK = 600
HEADER_RESERVE = 512
POLICIES = ("single-ec", "hybrid-ec-lattice", "hybrid-lattice-hash", "vault-migrate")


def scenario(policy, weight):
    suite = DEFAULT_SUITE
    owner = Wallet()
    destination = owner.single(suite)
    if policy == "single-ec":
        source = owner.single(suite)
    elif policy == "hybrid-ec-lattice":
        source = owner.hybrid(suite, EC_ID, "ml-dsa-65")
    elif policy == "hybrid-lattice-hash":
        source = owner.hybrid(suite, "ml-dsa-65", "slh-dsa-shake-128s")
    else:
        source = owner.ratchet_vault(suite).lock
    node = Node(
        Params(chain_id=f"E-{policy}-{weight}", difficulty=3, weight_limit=weight),
        allocations=(source.output(VALUE),) * COUNT,
    )
    # The emergency: one hot-branch algorithm is proven broken (stands in for a canary claim).
    # Vault migration only reacts to BROKEN; cancel alarms no longer change status.
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=(("ml-dsa-44", Status.BROKEN),)))
    trigger_height = node.mine(()).header.height
    start = perf_counter()
    if policy == "vault-migrate":
        txs = [migrate(node, point, source) for point in node.genesis_outpoints]
    else:
        txs = [immediate(node, point, source, (destination.output(VALUE - 1),), owner.secret)
               for point in node.genesis_outpoints]
    construction_seconds = perf_counter() - start
    sizes = [len(encode(tx)) for tx in txs]
    start = perf_counter()
    for tx in txs:
        node.submit(tx)
    blocks = []
    while node.mempool:
        block = node.mine()
        assert len(block.transactions) > 1, "migration transactions do not fit"
        blocks.append(block)
    validation_seconds = perf_counter() - start
    assert sum(len(block.transactions) - 1 for block in blocks) == COUNT
    capacity = (weight - HEADER_RESERVE) // max(sizes)
    extrapolation = []
    for population in POPULATIONS:
        count = (population + capacity - 1) // capacity
        extrapolation.append({"utxos": population, "blocks": count,
                              "days_600s_blocks": count * SECONDS_PER_BLOCK / 86400})
    return {
        "policy": policy, "weight_limit": weight, "measured_utxos": COUNT,
        "trigger_height": trigger_height, "measured_blocks": len(blocks),
        "per_block_transaction_counts": [len(block.transactions) - 1 for block in blocks],
        "per_block_weights": [block.weight for block in blocks],
        "schedule_seconds_600s_blocks": len(blocks) * SECONDS_PER_BLOCK,
        "tx_bytes_median": median(sizes), "tx_bytes_max": max(sizes),
        "construction_seconds_local": construction_seconds,
        "submission_mining_validation_seconds_local": validation_seconds,
        "arithmetic_capacity_per_block": capacity, "arithmetic_extrapolation": extrapolation,
    }


def run():
    rows = [scenario(policy, weight) for weight in LIMITS for policy in POLICIES]
    result = {
        "rows": rows, "seconds_per_block_assumption": SECONDS_PER_BLOCK,
        "assumed_header_and_coinbase_reserve_bytes": HEADER_RESERVE,
        "signature_source_key_reused_for_sampling": True,
    }
    small = [row["measured_blocks"] for row in rows if row["weight_limit"] == LIMITS[0]]
    return write_result("e", result, f"每组实挖 {COUNT} 笔，{LIMITS[0]:,} B 上限下各策略用块 {small}。")


if __name__ == "__main__":
    run()
