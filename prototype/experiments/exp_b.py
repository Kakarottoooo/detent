"""Successive family breaks, owner rotation, and third-party migration."""

from prototype.experiments.common import (
    BreakOracle, canary_claims, outcome_table, population, steal_immediate, write_result,
)
from prototype.primitives import ALGORITHMS, EC_ID
from prototype.consensus import Tx
from prototype.wallet import Wallet, announce, immediate, migrate


def owner_rotate(node, case):
    new_lock = case.wallet.hybrid(node.state.suite, "slh-dsa-shake-128s", "lamport-blake2b")
    if case.vault is None:
        tx = immediate(node, case.point, case.lock, (new_lock.output(case.value - 1),),
                       case.wallet.secret)
        node.mine((tx,))
    else:
        outputs = (new_lock.output(case.value - 2),)
        tx, pending = announce(node, case.point, case.lock, outputs, case.wallet.secret)
        node.mine((tx,))
        from prototype.wallet import first_output

        pending_point = first_output(node.state.suite, tx)
        while node.height + 1 < pending.branches[0].mature_height:
            node.mine(())
        tx = Tx((pending.input(pending_point),), outputs)
        node.mine((tx,))
    case.update(node, tx, new_lock)


def run():
    phases = (
        ("EC", (EC_ID,)),
        ("LATTICE", ("ml-dsa-44", "ml-dsa-65")),
        ("HASH_SHA2", ("slh-dsa-sha2-128s", "slh-dsa-sha2-192s")),
    )
    oracle = BreakOracle()
    node, cases = population(oracle, tuple(name for _, names in phases for name in names),
                             single_alg=EC_ID)
    thief = Wallet().single(node.state.suite)
    events = []
    for family, names in phases:
        rotated = 0
        for case in cases:
            key_families = {ALGORITHMS[key.alg_id].family for key in case.lock.branches[0].keys}
            if case.online and family in key_families:
                owner_rotate(node, case)
                rotated += 1
        oracle.observe(node)
        oracle.declare("B", family)
        steals = steal_immediate(node, cases, oracle, "B", thief)
        claims = canary_claims(node, oracle, "B", thief, names)
        block = node.mine((*claims, *(tx for _, tx in steals)))
        for case, tx in steals:
            case.update(node, tx, thief, stolen=True)
        migrated = []
        if family == "LATTICE":
            for case in cases:
                if case.vault and not case.online:
                    migrated.append((case, migrate(node, case.point, case.lock)))
            node.mine(tx for _, tx in migrated)
            for case, tx in migrated:
                case.update(node, tx, case.vault.cold)
        events.append({
            "family": family, "claim_height": block.header.height, "claims": len(claims),
            "rotated_online_before_claim": rotated, "same_block_thefts": len(steals),
            "offline_vaults_migrated_by_third_party": len(migrated),
        })
    assert sum(event["offline_vaults_migrated_by_third_party"] for event in events) == 2
    result = {"single_algorithm": EC_ID, "events": events, "policies": outcome_table(node, cases)}
    return write_result("b", result, "依次公示三个家族失效，两位离线金库用户由第三方迁移。")


if __name__ == "__main__":
    run()
