"""Public LATTICE break with a pre-confirmation race."""

from prototype.experiments.common import (
    BreakOracle, canary_claims, outcome_table, population, steal_immediate, write_result,
)
from prototype.wallet import Wallet, migrate


def run():
    oracle = BreakOracle()
    names = ("ml-dsa-44", "ml-dsa-65")
    node, cases = population(oracle, names)
    thief = Wallet().single(node.state.suite)
    oracle.declare("A", "LATTICE")
    steals = steal_immediate(node, cases, oracle, "A", thief)
    claims = canary_claims(node, oracle, "A", thief, names)
    assert len(claims) == 2 and len(steals) == 2
    notice = node.mine((*claims, *(tx for _, tx in steals)))
    for case, tx in steals:
        case.update(node, tx, thief, stolen=True)
    vaults = [(case, migrate(node, case.point, case.lock)) for case in cases if case.vault]
    node.mine(tx for _, tx in vaults)
    for case, tx in vaults:
        case.update(node, tx, case.vault.cold)
    result = {
        "claim_height": notice.header.height, "transition_effective_height": notice.header.height + 1,
        "single_algorithm": names[0], "claims": len(claims), "same_block_thefts": len(steals),
        "permissionless_migrations": len(vaults),
        "registry": {name: node.state.registry[name].status.name for name in names},
        "policies": outcome_table(node, cases),
    }
    return write_result("a", result, f"同块被盗 {len(steals)} 笔，公示次块迁移 {len(vaults)} 笔。")


if __name__ == "__main__":
    run()
