"""Observe activation incompatibility, genesis rules, and claim re-inclusion."""

from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Invalid, Params
from prototype.experiments.common import BreakOracle, LATTICE, canary_claims, write_result
from prototype.wallet import Wallet


def reject_block(node, block):
    try:
        node.add_block(block)
    except Invalid as error:
        return str(error)
    raise AssertionError("incompatible block accepted")


def version_conflict():
    params = Params(chain_id="G-version", difficulty=0)
    old = Node(params, rules_version=1)
    updated = Node(params, rules_version=2)
    legacy_unaware = Node(params, rules_version=1)
    upgrade = Upgrade(2, add_algorithms=("ml-dsa-87",))
    for node in (old, updated):
        node.apply_upgrade(upgrade)
    activated = updated.mine(())
    compat = reject_block(old, activated)
    old_block = legacy_unaware.mine(())
    back = reject_block(updated, old_block)
    assert compat == "unsupported protocol version"
    return {"common_genesis": old.genesis_id == updated.genesis_id,
            "upgraded_tip_height": updated.height, "unchanged_legacy_tip_height": old.height,
            "unaware_legacy_tip_height": legacy_unaware.height,
            "legacy_rejects_upgrade": compat, "upgraded_rejects_legacy_block": back,
            "new_algorithm_state": updated.state.registry["ml-dsa-87"].status.name}


def canary_forks():
    oracle = BreakOracle()
    params = Params(chain_id="G-canary", difficulty=0)
    canaries = (oracle.make_canary(LATTICE),)
    honest = Node(params, canaries=canaries)
    peer = Node(params, canaries=canaries)
    legacy = Node(params, canaries=canaries, canary_in_genesis=False)
    miner = Wallet().single(DEFAULT_SUITE)
    oracle.declare("G", LATTICE)
    claim, = canary_claims(honest, oracle, "G", miner, (LATTICE,))
    correct = honest.mine((claim,))
    peer.add_block(correct)
    faulty = legacy.mine((claim,))
    correct_vs_faulty = reject_block(honest, faulty)
    faulty_vs_correct = reject_block(legacy, correct)
    return {"equal_rules_tips_match": honest.tip == peer.tip,
            "both_honest_status": [node.state.registry[LATTICE].status.name for node in (honest, peer)],
            "misdesigned_variant_status": legacy.state.registry[LATTICE].status.name,
            "honest_rejects_misdesigned_block": correct_vs_faulty,
            "misdesigned_rejects_honest_block": faulty_vs_correct}


def reorganize():
    oracle = BreakOracle()
    canaries = (oracle.make_canary(LATTICE),)
    params = Params(chain_id="G-reorg", difficulty=0)
    node = Node(params, canaries=canaries)
    fork = Node(params, canaries=canaries)
    recipient = Wallet().single(DEFAULT_SUITE)
    oracle.declare("G", LATTICE)
    claim, = canary_claims(node, oracle, "G", recipient, (LATTICE,))
    node.mine((claim,))
    after_claim = node.state.registry[LATTICE].status.name
    node.add_block(fork.mine(()))
    tie_status = node.state.registry[LATTICE].status.name
    longest_tip = node.add_block(fork.mine(()))
    assert node.tip == longest_tip
    after_reorg = node.state.registry[LATTICE].status.name
    recovered_in_mempool = claim in node.mempool
    node.submit(claim)
    included = node.mine()
    assert claim in included.transactions
    after_rebroadcast = node.state.registry[LATTICE].status.name
    assert (after_claim, tie_status, after_reorg, after_rebroadcast) == (
        "BROKEN", "BROKEN", "ACTIVE", "BROKEN",
    )
    return {"after_claim": after_claim, "equal_height": tie_status, "after_longer_fork": after_reorg,
            "claim_recovered_in_mempool": recovered_in_mempool, "after_rebroadcast": after_rebroadcast,
            "re_inclusion_height": included.header.height}


def run():
    result = {"activation": version_conflict(), "genesis_rule": canary_forks(), "reorg": reorganize()}
    return write_result("g", result, "旧版拒绝新版本区块；同规则节点同步。重组后一笔原交易恢复 BROKEN。")


if __name__ == "__main__":
    run()
