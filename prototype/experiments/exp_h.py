"""Measure family/device leaks, backup threshold, and total-loss control."""

from os import urandom

from prototype.backup import interpolate, recover, split
from prototype.experiments.common import (
    BreakOracle, VALUE, outcome_table, population, try_tx, write_result,
)
from prototype.primitives import ALGORITHMS
from prototype.wallet import Wallet, Watchtower, announce, immediate


def backup_trial():
    threshold = 3
    shares = split(urandom(32), threshold, 5)
    original = recover(shares, threshold)
    assert len(original) == 32 and recover((shares[0], shares[2], shares[4]), threshold) == original
    try:
        recover(shares[:2], threshold)
    except ValueError as error:
        rejection = str(error)
    else:
        raise AssertionError("recovered with insufficient shares")
    observed = tuple((index, value[:1]) for index, value in shares[:2])
    consistent = 0
    for candidate in range(256):
        possible = bytes([candidate])
        missing = interpolate(((0, possible), *observed), 3)
        consistent += recover((*observed, (3, missing)), threshold) == possible
    assert consistent == 256
    return {
        "threshold": threshold, "share_count": len(shares), "leaked_shares": len(observed),
        "compatible_secret_byte_values": consistent, "recovery_rejection": rejection,
        "nonadjacent_threshold_shares_reconstructed": True,
    }


def mode_result(mode):
    node, cases = population(BreakOracle())
    thief = Wallet().single(node.state.suite)
    direct, announced, rejected = [], [], []
    for case in cases:
        if mode == "backup_shares_only":
            continue
        vault_index = 1 if mode == "all_material" and case.vault else 0
        leaked_keys = set(case.lock.branches[vault_index].keys)
        if mode == "one_family":
            leaked_keys = {key for key in leaked_keys if ALGORITHMS[key.alg_id].family == "LATTICE"}

        def leak(key):
            return case.wallet.secret(key) if key in leaked_keys else None

        if case.vault and mode != "all_material":
            tx, _ = announce(node, case.point, case.lock, (thief.output(VALUE - 2),), leak)
            verdict = try_tx(node, tx)
            if verdict == "accepted":
                announced.append((case, tx))
            else:
                rejected.append(verdict)
        else:
            tx = immediate(node, case.point, case.lock, (thief.output(VALUE - 1),), leak,
                           branch_index=vault_index)
            verdict = try_tx(node, tx)
            if verdict == "accepted":
                direct.append((case, tx))
            else:
                rejected.append(verdict)
    if direct or announced:
        node.mine(tx for _, tx in (*direct, *announced))
    for case, tx in direct:
        case.update(node, tx, thief, stolen=True)
    saved = []
    for case, _ in announced:
        key = case.vault.cancel_key
        tower = Watchtower(key, case.wallet.secret(key))
        cancel, = tower.cancellations(node)
        saved.append((case, cancel))
    if saved:
        node.mine(tx for _, tx in saved)
        for case, tx in saved:
            case.update(node, tx, case.vault.cold)
    assert len(saved) == len(announced)
    return {
        "wallets": len(cases), "direct_thefts": len(direct), "forged_announces": len(announced),
        "watchtower_cancellations": len(saved), "rejected_forgery_attempts": len(rejected),
        "policies": outcome_table(node, cases),
    }


def run():
    backup = backup_trial()
    modes = {mode: mode_result(mode) for mode in
             ("one_family", "hot_wallet", "backup_shares_only", "all_material")}
    assert modes["one_family"]["direct_thefts"] == 4
    assert modes["hot_wallet"]["watchtower_cancellations"] == 4
    assert modes["all_material"]["direct_thefts"] == 16
    return write_result("h", {"backup": backup, "modes": modes},
                        "两个碎片与 256 个候选字节都相容，热钱包泄露后撤回 4 笔，全泄露被盗 16 笔。")


if __name__ == "__main__":
    run()
