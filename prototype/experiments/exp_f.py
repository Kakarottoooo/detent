"""Negative transaction cases and a funded Sybil cancel-alarm trace."""

from dataclasses import replace

from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Params, Status
from prototype.experiments.common import (
    LATTICE, SHA2, VALUE, alarm_vaults, raise_cancel_alarm, try_tx, write_result,
)
from prototype.wallet import Wallet, Watchtower, announce, first_output, migrate, sign_input


def abuse_attempts():
    suite = DEFAULT_SUITE
    owner = Wallet()
    vault = owner.ratchet_vault(suite)
    thief = Wallet().single(suite)
    node = Node(Params(chain_id="F-abuse", difficulty=0), allocations=(vault.lock.output(VALUE),) * 3)
    source, announce_point, extra = node.genesis_outpoints
    attempts = {}

    def reject(label, tx, reason):
        observed = try_tx(node, tx)
        assert observed == reason, (label, observed, reason)
        attempts[label] = observed

    movement = migrate(node, source, vault.lock)
    reject("migrate_trigger_inactive", movement, "migration trigger inactive")
    pending, pending_lock = announce(node, announce_point, vault.lock,
                                     (thief.output(VALUE - 2),), owner.secret)
    node.mine((pending,))
    node.apply_upgrade(Upgrade(1, raise_statuses=((LATTICE, Status.BROKEN),)))
    node.mine(())
    reject("migrate_wrong_destination", replace(movement, outputs=(thief.output(VALUE - 1),)),
           "wrong destination")
    reject("migrate_excess_output_value",
           replace(movement, outputs=(vault.cold.output(VALUE + 1),)), "fee outside cap")
    reject("migrate_fee_above_cap", replace(movement, outputs=(vault.cold.output(VALUE - 11),)),
           "fee outside cap")
    reject("migrate_extra_inputs", replace(movement, inputs=(*movement.inputs, vault.lock.input(extra, 2))),
           "branch requires exactly one input")
    reject("migrate_extra_outputs", replace(movement, outputs=(*movement.outputs, thief.output(1))),
           "branch requires exactly one output")
    node.mine((movement,))
    reject("migrate_replay", movement, "missing input")

    tower = Watchtower(vault.cancel_key, owner.secret(vault.cancel_key))
    cancellation, = tower.cancellations(node)
    redirect = replace(cancellation, outputs=(thief.output(VALUE - 2),))
    redirect = sign_input(node, redirect, 0, owner.secret)
    reject("cancel_key_holder_redirect", redirect, "wrong destination")
    reject("cancel_excess_output_value", replace(cancellation, outputs=(vault.cold.output(VALUE),)),
           "fee outside cap")
    reject("cancel_fee_above_cap", replace(cancellation, outputs=(vault.cold.output(VALUE - 12),)),
           "fee outside cap")
    reject("cancel_extra_inputs",
           replace(cancellation, inputs=(*cancellation.inputs, vault.lock.input(extra, 2))),
           "branch requires exactly one input")
    reject("cancel_extra_outputs",
           replace(cancellation, outputs=(*cancellation.outputs, thief.output(1))),
           "branch requires exactly one output")
    reject("cancel_without_live_key", replace(cancellation, inputs=(
        pending_lock.input(first_output(suite, pending), 1),)), "missing live signature")
    node.mine((cancellation,))
    reject("cancel_replay", cancellation, "missing input")
    return attempts


def griefing(old_rule=True):
    """old_rule=True: alarms raise SUSPECT (the rule this experiment broke). False: the default."""
    suite = DEFAULT_SUITE
    attackers = alarm_vaults(suite)
    victim_owner = Wallet()
    susceptible = victim_owner.ratchet_vault(suite, migrate_trigger=Status.SUSPECT)
    objective = victim_owner.ratchet_vault(suite)
    node = Node(Params(chain_id="F-sybil", difficulty=0, alarm_raises_suspect=old_rule),
                allocations=tuple(vault.lock.output(VALUE) for _, vault, _ in attackers)
                + (susceptible.lock.output(VALUE), objective.lock.output(VALUE)))
    suspect_point, objective_point = node.genesis_outpoints[-2:]
    first = migrate(node, suspect_point, susceptible.lock, fee=susceptible.lock.branches[2].max_fee)
    second = migrate(node, objective_point, objective.lock)
    assert try_tx(node, first) == try_tx(node, second) == "migration trigger inactive"
    heights = raise_cancel_alarm(node, attackers, node.genesis_outpoints[:3])
    paid_fees = sum(
        VALUE - node.blocks[height - 1].transactions[1].outputs[0].value for height in heights
    )
    if not old_rule:
        verdicts = (try_tx(node, first), try_tx(node, second))
        assert verdicts == ("migration trigger inactive",) * 2
        return {
            "attacker_vaults": len(attackers), "attacker_total_fees": paid_fees,
            "alarms_recorded": len(node.state.alarms),
            "algorithms": {name: node.state.registry[name].status.name for name in (LATTICE, SHA2)},
            "suspect_victim_verdict": verdicts[0], "broken_victim_verdict": verdicts[1],
        }
    assert try_tx(node, first) == "accepted"
    protected = try_tx(node, second)
    assert protected == "migration trigger inactive"
    node.mine((first,))
    assert node.state.utxos[objective_point].output.value == VALUE
    assert node.state.utxos[first_output(suite, first)].output.lock_root == susceptible.cold.root
    return {
        "attacker_vaults": len(attackers), "cancel_heights": heights,
        "attacker_total_fees": paid_fees, "attacker_capital_before_fees": len(attackers) * VALUE,
        "algorithms": {name: node.state.registry[name].status.name for name in (LATTICE, SHA2)},
        "suspect_victim_value_forced_to_cold": first.outputs[0].value,
        "suspect_victim_paid_migrate_fee": VALUE - first.outputs[0].value,
        "broken_victim_value_in_original_vault": VALUE, "broken_trigger_verdict": protected,
    }


def run():
    rejections = abuse_attempts()
    attack = griefing(old_rule=True)
    fixed = griefing(old_rule=False)
    return write_result("f", {"rejections": rejections, "alarm_griefing_old_rule": attack,
                              "alarm_griefing_default_rule": fixed},
                        f"{len(rejections)} 次滥用均被拒；旧规则下攻击者花费 "
                        f"{attack['attacker_total_fees']} 单位即可把算法推到可疑；"
                        f"默认规则下状态保持 {sorted(set(fixed['algorithms'].values()))}。")


if __name__ == "__main__":
    run()
