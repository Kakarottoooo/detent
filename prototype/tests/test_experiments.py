from prototype.experiments.exp_f import abuse_attempts, griefing
from prototype.experiments.exp_g import canary_forks, reorganize, version_conflict


def test_migrate_and_cancel_abuse():
    reasons = abuse_attempts()
    assert len(reasons) == 14 and "accepted" not in reasons.values()


def test_alarm_griefing_and_objective_trigger():
    attack = griefing(old_rule=True)
    assert attack["attacker_total_fees"] == 6
    assert attack["suspect_victim_value_forced_to_cold"] == 990
    assert attack["broken_victim_value_in_original_vault"] == 1000
    fixed = griefing(old_rule=False)
    assert set(fixed["algorithms"].values()) == {"ACTIVE"}
    assert fixed["suspect_victim_verdict"] == "migration trigger inactive"


def test_version_activation_and_canary_agreement():
    assert version_conflict()["legacy_rejects_upgrade"] == "unsupported protocol version"
    assert canary_forks()["equal_rules_tips_match"]


def test_canary_reinclusion_after_longest_fork():
    cycle = reorganize()
    assert cycle["after_longer_fork"] == "ACTIVE"
    assert cycle["claim_recovered_in_mempool"]
    assert cycle["after_rebroadcast"] == "BROKEN"
