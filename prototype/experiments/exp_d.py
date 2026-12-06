"""Secret total hot break, tower intervention, and a missed-window control."""

from dataclasses import replace

from prototype.chain import Node
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Params, Status, Tx
from prototype.experiments.common import (
    BreakOracle, LATTICE, SHA2, VALUE, outcome_table, population, steal_immediate, try_tx,
    write_result,
)
from prototype.wallet import Wallet, Watchtower, announce, first_output, migrate, sign_input


def compromised_cancel():
    oracle = BreakOracle()
    wallets = [Wallet(oracle.register) for _ in range(3)]
    vaults = [wallet.ratchet_vault(DEFAULT_SUITE) for wallet in wallets]
    for vault in vaults:
        oracle.publish(vault.lock)
    recipient = Wallet().single(DEFAULT_SUITE)
    node = Node(Params(chain_id="D-cancel-compromised"),
                allocations=tuple(vault.lock.output(VALUE) for vault in vaults))
    oracle.declare("D", "LATTICE", "HASH_SHA2", "HASH_KECCAK")
    forged = [announce(node, point, vault.lock, (recipient.output(amount),),
                       lambda key: oracle.secret("D", key), fee=fee)
              for point, vault, amount, fee in
              zip(node.genesis_outpoints, vaults, (VALUE - 2, VALUE - 2), (1, 1))]
    # Fee-drain attempt: announce with almost the whole coin paid as miner fee.
    drain, _ = announce(node, node.genesis_outpoints[2], vaults[2].lock, (recipient.output(1),),
                        lambda key: oracle.secret("D", key), fee=VALUE - 1)
    drain_reason = try_tx(node, drain)
    assert drain_reason == "announce fee outside cap"
    node.mine((tx for tx, _ in forged), miner_lock=recipient.root)
    tx, pending = forged[0]
    tower = Watchtower(vaults[0].cancel_key, wallets[0].secret(vaults[0].cancel_key))
    owner_cancel, = tower.cancellations(node)
    wrong = replace(owner_cancel, outputs=(recipient.output(VALUE - 2),))
    wrong = sign_input(node, wrong, 0, lambda key: oracle.secret("D", key))
    reason = try_tx(node, wrong)
    assert reason == "wrong destination"
    too_early = Tx((pending.input(first_output(DEFAULT_SUITE, tx)),), (recipient.output(VALUE - 2),))
    immature_reason = try_tx(node, too_early)
    assert immature_reason == "finalize immature"
    node.mine((owner_cancel,))
    tx, pending = forged[1]
    while node.height + 1 < pending.branches[0].mature_height:
        node.mine(())
    steal = Tx((pending.input(first_output(DEFAULT_SUITE, tx)),), (recipient.output(VALUE - 2),))
    final = node.mine((steal,))
    return {
        "timely_tower_value_saved": owner_cancel.outputs[0].value,
        "missed_tower_value_stolen": steal.outputs[0].value, "missed_finalize_height": final.header.height,
        "cancel_key_redirect": reason, "premature_finalize": immature_reason,
        "announce_fee_drain_attempt": drain_reason,
        "announce_fee_cap": node.params.cancel_max_fee,
    }


def run():
    oracle = BreakOracle()
    node, cases = population(oracle, extra_cohort=True)
    thief = Wallet().single(node.state.suite)
    oracle.declare("D", "EC", "LATTICE", "HASH_SHA2")
    steals = steal_immediate(node, cases, oracle, "D", thief)
    forged, hidden_rejections = [], []
    for case in cases:
        if not case.vault:
            continue
        tx, _ = announce(node, case.point, case.lock, (thief.output(VALUE - 2),),
                         lambda key: oracle.secret("D", key))
        verdict = try_tx(node, tx)
        if verdict == "accepted":
            forged.append((case, tx))
        else:
            hidden_rejections.append(verdict)
    node.mine((*(tx for _, tx in steals), *(tx for _, tx in forged)))
    oracle.observe(node)
    for case, tx in steals:
        case.update(node, tx, thief, stolen=True)
    cancellations = []
    for case, _ in forged:
        key = case.vault.cancel_key
        tower = Watchtower(key, case.wallet.secret(key))
        tx, = tower.cancellations(node)
        cancellations.append((case, tx))
    alert_block = node.mine(tx for _, tx in cancellations)
    for case, tx in cancellations:
        case.update(node, tx, case.vault.cold)
    # Default rule: the cancels are recorded as alarms for wallets to read, but they do not
    # change consensus status (anyone can manufacture them, see experiments F and J7).
    statuses = {name: node.state.registry[name].status.name for name in (LATTICE, SHA2)}
    assert set(statuses.values()) == {"ACTIVE"}
    untouched = [case for case in cases if case.vault and not case.exposed]
    assert all(try_tx(node, migrate(node, case.point, case.lock)) == "migration trigger inactive"
               for case in untouched)
    result = {
        "immediate_thefts": len(steals), "forged_announces": len(forged),
        "hidden_vault_attempts": hidden_rejections, "cancellations": len(cancellations),
        "alarm_height": alert_block.header.height, "alarms_recorded": len(node.state.alarms),
        "statuses_after_alarms": statuses, "unexposed_vaults_left_in_place": len(untouched),
        "policies": outcome_table(node, cases),
        "all_hot_and_cancel_control": compromised_cancel(),
    }
    return write_result("d", result, f"伪造 announce {len(forged)} 笔，取消 {len(cancellations)} 笔，"
                        f"记录警报 {len(node.state.alarms)} 条，共识状态不变。")


if __name__ == "__main__":
    run()
