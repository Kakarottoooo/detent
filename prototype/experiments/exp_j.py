"""Guardian layer (docs/06): offline relay to future algorithms, authentication, collusion,
secret breaks, veto griefing, proactive shares, and an alarm-griefing freeze."""

from os import urandom
import secrets

from prototype.backup import interpolate, recover, split
from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE, encode
from prototype.consensus import Guardian, Params, SigAll, Status, Tx
from prototype.experiments.common import BreakOracle, VALUE, canary_claims, try_tx, write_result
from prototype.guardian import P, GuardianNode, ReturnTickets, handoff, refresh
from prototype.primitives import EC_ID, UPGRADE_ALGORITHMS
from prototype.wallet import Lock, Wallet, Watchtower, announce, first_output, guardian_announce, immediate

SUITE = DEFAULT_SUITE
GUARDIAN_ALGS = ("ml-dsa-65", "slh-dsa-sha2-128s")   # LATTICE + HASH_SHA2, no one-time keys
ROTATED_ALGS = UPGRADE_ALGORITHMS                      # ml-dsa-87 (LATTICE2) + slh-dsa-shake-256s
VETO_ALG = "slh-dsa-shake-128s"
COMMITTEE, THRESHOLD = 5, 3
GUARDIAN_INDEX = 3                                     # main lock = [hot, cold, migrate, guardian]


def expect(observed, wanted, label):
    if observed != wanted:
        raise AssertionError(f"{label}: expected {wanted!r}, observed {observed!r}")
    return observed


def committee(oracle=None, size=COMMITTEE, tickets=3):
    register = oracle.register if oracle else None
    books = [ReturnTickets.issue(tickets) for _ in range(size)]
    return [GuardianNode(GUARDIAN_ALGS, book, register=register) for book in books], books


def signer(*sources):
    def secret_for(key):
        for source in sources:
            secret = source(key)
            if secret is not None:
                return secret
        return None
    return secret_for


def guardian_secrets(guardians):
    return signer(*(guardian.secret for guardian in guardians))


def advance(node, height):
    while node.height < height:
        node.mine(())


def mark(node, *names, status=Status.BROKEN):
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=tuple((n, status) for n in names)))
    node.mine(())


def settle(node, tx, pending, outputs):
    """Mine until the announce matures, then finalize it (anyone may do this)."""
    advance(node, pending.branches[0].mature_height - 1)
    final = Tx((pending.input(first_output(node.state.suite, tx), 0),), tuple(outputs))
    node.mine((final,))
    return final


def offline_fifty_years():
    oracle = BreakOracle()
    guardians, books = committee(oracle)
    owner = Wallet(oracle.register)
    vault = owner.guardian_vault(SUITE, tuple(g.keys for g in guardians), THRESHOLD)
    control_owner = Wallet(oracle.register)
    control = control_owner.ratchet_vault(SUITE)
    breaks = (
        (10, "EC", (EC_ID,)),
        (20, "LATTICE", ("ml-dsa-44", "ml-dsa-65")),
        (40, "HASH_SHA2", ("slh-dsa-sha2-128s", "slh-dsa-sha2-192s")),
        (44, "HASH_KECCAK", ("slh-dsa-shake-128s", "slh-dsa-shake-192s")),
        (48, "HASH_BLAKE2", ("lamport-blake2b",)),
    )
    canaries = tuple(oracle.make_canary(name) for _, _, names in breaks for name in names)
    node = Node(Params(chain_id="J1-guardians"), allocations=(vault.lock.output(VALUE),
                control.lock.output(VALUE)), canaries=canaries)
    point, control_point = node.genesis_outpoints
    sink = Wallet().single(SUITE)
    events, reasons = [], {}

    def break_family(height, family, names):
        advance(node, height - 1)
        oracle.declare("C", family)
        block = node.mine(canary_claims(node, oracle, "C", sink, names))
        events.append({"height": block.header.height, "family": family, "algorithms": names})

    # Guardians try to act after EC breaks: EC is not watched by this vault, so no power.
    break_family(*breaks[0])
    early, _ = guardian_announce(node, point, vault.lock, GUARDIAN_INDEX,
                                 (sink.output(VALUE - 2),), guardian_secrets(guardians[:THRESHOLD]))
    reasons["guardians_after_unwatched_break"] = expect(try_tx(node, early),
                                                         "guardian trigger inactive", "J1 early")
    break_family(*breaks[1])
    advance(node, 24)
    node.apply_upgrade(Upgrade(2, ROTATED_ALGS))
    upgrade_height = node.mine(()).header.height
    for guardian in guardians:
        guardian.rotate(ROTATED_ALGS)
    # min_broken = 1: the relocked coin is again out of the guardians' reach until one of the
    # algorithms in the new lock is publicly broken (G4: the trust window opens only near expiry).
    watched = {key.alg_id for key in vault.cold.branches[0].keys} | {VETO_ALG, *ROTATED_ALGS}
    relay = Guardian(tuple(g.keys for g in guardians), THRESHOLD, tuple(sorted(watched)), 1,
                     vault.guardian.delay, (vault.veto_key,))
    relocked = Lock(SUITE, (vault.cold.branches[0], relay))
    outputs = (relocked.output(VALUE - 2),)
    move, pending = guardian_announce(node, point, vault.lock, GUARDIAN_INDEX, outputs,
                                      guardian_secrets(guardians[:THRESHOLD]))
    announce_height = node.mine((move,)).header.height
    final = settle(node, move, pending, outputs)
    point = first_output(SUITE, final)
    relay_height = node.height
    for args in breaks[2:]:
        break_family(*args)
    advance(node, 50)
    # The owner's own cold branch is now frozen, even when signed with all of the owner's keys.
    own = immediate(node, point, relocked, (sink.output(VALUE - 3),), owner.secret)
    reasons["owner_own_branch_at_return"] = expect(try_tx(node, own), "branch frozen", "J1 own")
    control_hot, _ = announce(node, control_point, control.lock, (sink.output(VALUE - 2),),
                              control_owner.secret)
    control_cold = immediate(node, control_point, control.lock, (sink.output(VALUE - 1),),
                             control_owner.secret, branch_index=1)
    reasons["control_hot"] = expect(try_tx(node, control_hot), "branch frozen", "J1 control hot")
    reasons["control_cold"] = expect(try_tx(node, control_cold), "branch frozen", "J1 control cold")
    # The owner returns with return tickets only and makes fresh keys in live algorithms.
    returning = Wallet(oracle.register)
    fresh = Lock(SUITE, (SigAll(tuple(returning.key(alg_id) for alg_id in ROTATED_ALGS)),))
    message = encode(("guardian-return", point, fresh.root))
    approvers = [guardian for guardian, book in zip(guardians[2:], books[2:])
                 if guardian.approve_return(0, message, book.tag(0, message))]
    expect(len(approvers), THRESHOLD, "J1 authenticated guardians")
    home = (fresh.output(VALUE - 4),)
    transfer, pending = guardian_announce(node, point, relocked, 1, home, guardian_secrets(approvers))
    node.mine((transfer,))
    veto = Watchtower(vault.veto_key, owner.secret(vault.veto_key)).cancellations(node)
    reasons["veto_after_veto_family_broken"] = expect(try_tx(node, veto[0]), "veto unavailable",
                                                       "J1 veto")
    final = settle(node, transfer, pending, home)
    spend = immediate(node, first_output(SUITE, final), fresh,
                      (returning.single(SUITE, "ml-dsa-87").output(VALUE - 5),), returning.secret)
    spend_height = node.mine((spend,)).header.height
    return {
        "breaks": events, "upgrade_height": upgrade_height, "rotated_algorithms": ROTATED_ALGS,
        "relay_announce_height": announce_height, "relay_finalize_height": relay_height,
        "relay_min_broken": 1, "owner_return_height": 50, "authenticated_guardians": len(approvers),
        "owner_spend_height": spend_height, "final_value_under_owner_control": spend.outputs[0].value,
        "fees_paid": VALUE - spend.outputs[0].value, "rejections": reasons,
        "control_ratchet_vault": {"outcome": "frozen", "value": VALUE},
    }


def authentication():
    guardians, books = committee(size=3)
    message = encode(("guardian-return", "coin", b"\x11" * 64))
    target, book = guardians[0], books[0]
    forged = [target.approve_return(0, message, secrets.randbelow(P)) for _ in range(1000)]
    expect(forged, [False] * 1000, "J2 impersonation")
    # Garbage tags must not shut the real owner out (an earlier draft locked out after 5 failures).
    after_noise = target.approve_return(0, message, book.tag(0, message))
    expect(after_noise, True, "J2 owner after noise")
    first = guardians[1].approve_return(0, message, books[1].tag(0, message))
    replay = guardians[1].approve_return(0, message, books[1].tag(0, message))
    altered = encode(("guardian-return", "coin", b"\x22" * 64))
    tampered = guardians[2].approve_return(0, altered, books[2].tag(0, message))
    expect((first, replay, tampered), (True, False, False), "J2 replay/tamper")
    return {
        "random_tags_tried": 1000, "random_tags_accepted": sum(forged),
        "failures_recorded": target.failures,
        "genuine_owner_after_noise_accepted": after_noise,
        "genuine_first_use_accepted": first, "replayed_ticket_accepted": replay,
        "valid_tag_altered_message_accepted": tampered,
        "forgery_bound_per_try": "(blocks+1)/(2^521-1)",
    }


def guarded_chain(chain_id, coins, oracle=None):
    guardians, books = committee(oracle)
    owner = Wallet(oracle.register if oracle else None)
    vault = owner.guardian_vault(SUITE, tuple(g.keys for g in guardians), THRESHOLD)
    node = Node(Params(chain_id=chain_id), allocations=(vault.lock.output(VALUE),) * coins)
    return node, owner, vault, guardians


def theft_race(node, owner, vault, points, secret_for, thief):
    """Two identical forged guardian announces: owner offline on one, online with veto on the other."""
    loot = (thief.output(VALUE - 2),)
    forged = [guardian_announce(node, point, vault.lock, GUARDIAN_INDEX, loot, secret_for)
              for point in points]
    expect(try_tx(node, forged[0][0]), "accepted", "forged announce")
    node.mine(tx for tx, _ in forged)
    veto, = (tx for tx in Watchtower(vault.veto_key, owner.secret(vault.veto_key)).cancellations(node)
             if tx.inputs[0].outpoint == first_output(SUITE, forged[1][0]))
    node.mine((veto,))
    returned = node.state.utxos[first_output(SUITE, veto)]
    expect(returned.output.lock_root, vault.lock.root, "veto returns to origin lock")
    stolen = settle(node, *forged[0], loot)
    return {"owner_offline": {"outcome": "stolen", "value": stolen.outputs[0].value},
            "owner_online_veto": {"outcome": "returned_to_origin_lock",
                                  "value": returned.output.value}}


def collusion():
    node, owner, vault, guardians = guarded_chain("J3-collusion", 2)
    thief = Wallet().single(SUITE)
    loot = (thief.output(VALUE - 2),)
    everyone, _ = guardian_announce(node, node.genesis_outpoints[0], vault.lock, GUARDIAN_INDEX, loot,
                                    guardian_secrets(guardians))
    before = expect(try_tx(node, everyone), "guardian trigger inactive", "J3 before trigger")
    mark(node, "ml-dsa-44")      # one watched algorithm is publicly broken
    two, _ = guardian_announce(node, node.genesis_outpoints[0], vault.lock, GUARDIAN_INDEX, loot,
                               guardian_secrets(guardians[:2]))
    below = expect(try_tx(node, two), "guardian threshold not met", "J3 two of five")
    race = theft_race(node, owner, vault, node.genesis_outpoints, guardian_secrets(guardians[:3]),
                      thief)
    return {"five_of_five_before_trigger": before, "two_of_five_after_trigger": below,
            "three_colluding_after_trigger": race}


def secret_break():
    oracle = BreakOracle()
    node, owner, vault, guardians = guarded_chain("J4-secret", 2, oracle)
    for guardian in guardians[:3]:
        oracle.expose(guardian.keys)
    oracle.declare("T", "LATTICE", "HASH_SHA2")
    mark(node, "ml-dsa-44")
    race = theft_race(node, owner, vault, node.genesis_outpoints,
                      lambda key: oracle.secret("T", key), Wallet().single(SUITE))
    return {"broken_guardians": 3, "families": ("LATTICE", "HASH_SHA2"), **race}


def veto_griefing():
    oracle = BreakOracle()
    node, owner, vault, guardians = guarded_chain("J5-veto-griefing", 1, oracle)
    oracle.expose((vault.veto_key,))
    oracle.declare("T", "HASH_KECCAK")
    griefer = Watchtower(vault.veto_key, oracle.secret("T", vault.veto_key))
    mark(node, "ml-dsa-44")
    point, rounds = node.genesis_outpoints[0], []
    cap = node.params.cancel_max_fee
    for _ in range(3):
        value = node.state.utxos[point].output.value
        rescue = (vault.cold.output(value - 2),)
        tx, _ = guardian_announce(node, point, vault.lock, GUARDIAN_INDEX, rescue,
                                  guardian_secrets(guardians[:3]))
        node.mine((tx,))
        veto, = griefer.cancellations(node, fee=cap)
        node.mine((veto,))
        point = first_output(SUITE, veto)
        expect(node.state.utxos[point].output.lock_root, vault.lock.root, "J5 veto destination")
        rounds.append({"value_before": value, "value_after": veto.outputs[0].value,
                       "lost_to_fees": value - veto.outputs[0].value})
    mark(node, VETO_ALG)
    value = node.state.utxos[point].output.value
    rescue = (vault.cold.output(value - 2),)
    tx, pending = guardian_announce(node, point, vault.lock, GUARDIAN_INDEX, rescue,
                                    guardian_secrets(guardians[:3]))
    node.mine((tx,))
    veto, = griefer.cancellations(node, fee=cap)
    blocked = expect(try_tx(node, veto), "veto unavailable", "J5 broken veto")
    final = settle(node, tx, pending, rescue)
    expect(final.outputs[0].lock_root, vault.cold.root, "J5 rescue destination")
    return {"rounds": rounds, "veto_after_public_break": blocked,
            "rescued_value": final.outputs[0].value, "total_lost": VALUE - final.outputs[0].value}


def shares():
    secret = urandom(32)
    original = split(secret, 3, 5)
    observed = original[:2]
    consistent = 0
    for position in range(32):
        pair = tuple((index, value[position:position + 1]) for index, value in observed)
        for candidate in range(256):
            guess = bytes([candidate])
            missing = interpolate(((0, guess), *pair), 3)
            consistent += recover((*pair, (3, missing)), 3) == guess
    expect(consistent, 32 * 256, "J6 two shares")
    fresh = refresh(original, 3)
    expect(recover(fresh[2:], 3), secret, "J6 refreshed recovery")
    mixed = recover((fresh[0], fresh[1], original[2]), 3)
    expect(mixed != secret, True, "J6 mixed epochs")
    successor = handoff((original[0], original[2], original[4]), 3, 4, 7)
    expect(recover(successor[3:], 4), secret, "J6 handoff recovery")
    cross = recover((original[4], *successor[:3]), 4)
    expect(cross != secret, True, "J6 old plus new committee")
    return {
        "threshold": 3, "count": 5, "two_shares_consistent_byte_values": consistent,
        "bytes_checked": 32, "refreshed_shares_all_changed": all(
            a[1] != b[1] for a, b in zip(original, fresh)),
        "refreshed_recovers_secret": True, "two_new_plus_one_old": "wrong value",
        "handoff_committee": "4-of-7", "handoff_recovers_secret": True,
        "old_share_plus_three_new": "wrong value",
    }


def alarm_freeze(old_rule):
    """Found while building this experiment: approvals need an ACTIVE key, and under the old
    rule SUSPECT could be bought with self-cancels. The default rule ignores alarms in consensus."""
    node_guardians, _ = committee()
    owner = Wallet()
    vault = owner.guardian_vault(SUITE, tuple(g.keys for g in node_guardians), THRESHOLD)
    attackers = []
    for _ in range(3):
        wallet = Wallet()
        cold = wallet.single(SUITE, "ml-dsa-44")
        cancel = wallet.key("ml-dsa-44")
        hot = SigAll(tuple(wallet.key(alg_id) for alg_id in GUARDIAN_ALGS), 1, 3, (cancel,), cold.root)
        attackers.append((wallet, Lock(SUITE, (hot,)), cold, cancel))
    node = Node(Params(chain_id="J7-alarm-freeze", alarm_raises_suspect=old_rule), allocations=(
        vault.lock.output(VALUE), *(lock.output(VALUE) for _, lock, _, _ in attackers)))
    victim, *points = node.genesis_outpoints
    mark(node, "ml-dsa-44")
    fees = 0
    for (wallet, lock, cold, cancel), point in zip(attackers, points):
        tx, _ = announce(node, point, lock, (cold.output(VALUE - 2),), wallet.secret)
        node.mine((tx,))
        undo, = Watchtower(cancel, wallet.secret(cancel)).cancellations(node)
        node.mine((undo,))
        fees += VALUE - undo.outputs[0].value
    statuses = {name: node.state.registry[name].status.name for name in GUARDIAN_ALGS}
    rescue, _ = guardian_announce(node, victim, vault.lock, GUARDIAN_INDEX,
                                  (vault.cold.output(VALUE - 2),), guardian_secrets(node_guardians))
    if old_rule:
        expect(set(statuses.values()), {"SUSPECT"}, "J7 statuses (old rule)")
        verdict = expect(try_tx(node, rescue), "guardian threshold not met", "J7 rescue (old rule)")
    else:
        # ml-dsa-65 is SUSPECT only because its sibling ml-dsa-44 was really broken (objective).
        expect(statuses["slh-dsa-sha2-128s"], "ACTIVE", "J7 statuses (default rule)")
        verdict = expect(try_tx(node, rescue), "accepted", "J7 rescue (default rule)")
    return {"attacker_self_cancels": 3, "attacker_total_fees": fees, "guardian_statuses": statuses,
            "honest_five_of_five_rescue": verdict}


def run():
    result = {
        "J1_offline_fifty_years": offline_fifty_years(),
        "J2_authentication": authentication(),
        "J3_collusion": collusion(),
        "J4_secret_break_of_guardians": secret_break(),
        "J5_veto_key_griefing": veto_griefing(),
        "J6_shares": shares(),
        "J7_alarm_griefing_old_rule": alarm_freeze(True),
        "J7_alarm_griefing_default_rule": alarm_freeze(False),
    }
    j1 = result["J1_offline_fifty_years"]
    return write_result("j", result, f"守护人接力后离线主人取回 {j1['final_value_under_owner_control']} 单位；"
                        "无守护人的对照冻结；守护人层的失败模式已逐条记录。")


if __name__ == "__main__":
    run()
