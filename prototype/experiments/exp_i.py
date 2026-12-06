"""DEMO ONLY — not production. Real brute force against tiny hash outputs."""

from dataclasses import replace
from hashlib import sha256
from time import perf_counter

from prototype.chain import Node, Reanchor, Upgrade
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import (
    Invalid, Migrate, Params, SigAll, Status, Tx, Witness, sighash, utxo_root,
)
from prototype.experiments.common import BreakOracle, VALUE, try_tx, write_result
from prototype.primitives import LAMPORT, lamport_bits
from prototype.wallet import Lock, Wallet, immediate

ROBUST_TRIALS = 262_144
WEAK_SEARCH_LIMIT = 262_144
WEAK_KEYS = 16


def hunt_collision(suite, target, attack_branch, destination, limit, full_match):
    start = perf_counter()
    prefix_hits = 0
    first_prefix = None
    for nonce in range(limit):
        cover = Migrate(destination, ("lamport-toy32",), Status.BROKEN, nonce)
        lock = Lock(suite, (attack_branch, cover))
        candidate = lock.root
        if candidate[:2] == target[:2]:
            prefix_hits += 1
            if first_prefix is None:
                first_prefix = lock
        if candidate == target:
            full_match.append(lock)
            break
    return {
        "attempts": nonce + 1, "toy_prefix_hits": prefix_hits,
        "full_matches": len(full_match), "seconds": perf_counter() - start,
    }, first_prefix


def lock_hash_attack():
    suite = ("toy16",)
    combined = ("toy16", "sha3_256")
    wallet = Wallet()
    owner_branch = SigAll((wallet.key("ecdsa-secp256k1"),))
    other_branch = SigAll((wallet.key("ecdsa-secp256k1"),))
    attacker = Wallet()
    victim, survivor = (Lock(suite, (branch,)) for branch in (owner_branch, other_branch))
    node = Node(Params(chain_id="I-weak-lock", allow_toy=True),
                suite=suite, allocations=(victim.output(VALUE), survivor.output(VALUE)))
    stolen_point, old_point = node.genesis_outpoints
    # With a 16-bit hash the cover leaf takes at most 65,536 hash values, so for one attacker
    # key only about 63% of the possible roots are reachable. A target outside that set is never
    # hit however long the search runs (this made an earlier version fail about one run in
    # three). The attacker simply retries with a fresh key.
    matches, attempts, seconds = [], 0, 0.0
    for keys_tried in range(1, WEAK_KEYS + 1):
        attack_branch = SigAll((attacker.key("ecdsa-secp256k1"),))
        recipient = Lock(suite, (attack_branch,))
        weak, _ = hunt_collision(suite, victim.root, attack_branch, recipient.root,
                                 WEAK_SEARCH_LIMIT, matches)
        attempts += weak["attempts"]
        seconds += weak["seconds"]
        if matches:
            break
    weak.update(attempts=attempts, seconds=seconds, attacker_keys_tried=keys_tried)
    assert len(matches) == 1 and matches[0].branches != victim.branches
    theft = immediate(node, stolen_point, matches[0], (recipient.output(VALUE - 1),), attacker.secret)
    node.mine((theft,))
    weak["stolen_value"] = theft.outputs[0].value

    robust_victim = Lock(combined, (owner_branch,))
    robust_dest = Lock(combined, (attack_branch,))
    robust_node = Node(Params(chain_id="I-combined-lock", allow_toy=True),
                       suite=combined, allocations=(robust_victim.output(VALUE),))
    robust_matches = []
    robust, prefix = hunt_collision(combined, robust_victim.root, attack_branch, robust_dest.root,
                                   ROBUST_TRIALS, robust_matches)
    assert not robust_matches
    if prefix is not None:
        attempt = immediate(robust_node, robust_node.genesis_outpoints[0], prefix,
                            (robust_dest.output(VALUE - 1),), attacker.secret)
        robust["prefix_match_spend"] = try_tx(robust_node, attempt)
        assert robust["prefix_match_spend"] == "invalid Merkle proof"
    else:
        robust["prefix_match_spend"] = "not tried: no prefix match in bound"

    before = node.tip
    expected = Reanchor(before, utxo_root(combined, node.state))
    old_sig = immediate(node, old_point, survivor, (recipient.output(VALUE - 1),), wallet.secret)
    node.apply_upgrade(Upgrade(2, suite=combined))
    switched = node.make_block(())
    assert switched.header.reanchor == expected
    bad = replace(switched, header=replace(switched.header, reanchor=Reanchor(before, bytes(34))))
    try:
        node.add_block(bad)
    except Invalid as error:
        wrong_anchor = str(error)
    else:
        raise AssertionError("wrong re-anchor accepted")
    node.add_block(switched)
    # Keep the new-suite outputs valid while replaying exactly the old signature bytes.
    new_tx = immediate(node, old_point, survivor, (robust_dest.output(VALUE - 1),), wallet.secret)
    replay = replace(new_tx, inputs=(replace(new_tx.inputs[0], witness=old_sig.inputs[0].witness),))
    assert try_tx(node, replay) == "invalid signature"
    spent = node.mine((new_tx,))
    anchor = {
        "old_suite": suite, "new_suite": combined, "switch_height": switched.header.height,
        "old_tip_matches": switched.header.prev_id == expected.old_tip,
        "new_utxo_root_matches": switched.header.reanchor.new_utxo_root == expected.new_utxo_root,
        "tampered_anchor_rejection": wrong_anchor, "old_output_spend_height": spent.header.height,
        "old_output_spent_value": new_tx.outputs[0].value,
        "old_lock_retains_original_suite": node._states[switched.identifier].utxos[old_point].lock_suite == suite,
    }
    return weak, robust, anchor


def forge_lamport(node, tx, key):
    hash_fn, width = LAMPORT[key.alg_id]
    assert width in (2, 3), "only toy16/toy24 are eligible"
    message = sighash(node.state.suite, node.params.chain_id, node.state.version, tx, 0, key.alg_id)
    blocks = []
    for index, bit in enumerate(lamport_bits(hash_fn, message)):
        offset = (2 * index + bit) * width
        blocks.append(key.public[offset:offset + width])
    missing = set(blocks)
    found = {}
    start = perf_counter()
    attempts = 0
    while missing:
        preimage = attempts.to_bytes(32, "big")
        fingerprint = sha256(preimage).digest()[:width]
        if fingerprint in missing:
            missing.remove(fingerprint)
            found[fingerprint] = preimage
        attempts += 1
    seconds = perf_counter() - start
    witness = Witness(0, b"".join(found[block] for block in blocks))
    return replace(tx, inputs=(replace(tx.inputs[0], witness=(witness,)),)), {
        "algorithm": key.alg_id, "distinct_targets": len(found), "sha256_attempts": attempts,
        "seconds": seconds,
    }


def lamport_attacks():
    suite = DEFAULT_SUITE
    owner = Wallet()
    victim = owner.single(suite, "lamport-toy16")
    hybrid = owner.hybrid(suite, "lamport-toy16", "lamport-blake2b")
    recipient = Wallet().single(suite)
    oracle = BreakOracle()
    canaries = tuple(oracle.make_canary("lamport-" + name) for name in ("toy16", "toy24"))
    oracle.declare("I", "TOY")
    assert all(oracle.secret("I", canary.key) is None for canary in canaries)
    node = Node(Params(chain_id="I-lamport", allow_toy=True),
                allocations=(victim.output(VALUE), hybrid.output(VALUE)), canaries=canaries)
    victim_point, hybrid_point = node.genesis_outpoints
    target = (recipient.output(VALUE - 1),)
    forged, single = forge_lamport(node, Tx((victim.input(victim_point),), target),
                                   victim.branches[0].keys[0])
    node.mine((forged,))
    single["stolen_value"] = VALUE - 1
    forged, hybrid_result = forge_lamport(node, Tx((hybrid.input(hybrid_point),), target),
                                         hybrid.branches[0].keys[0])
    hybrid_result["verdict"] = try_tx(node, forged)
    assert hybrid_result["verdict"] == "missing live signature"
    assert try_tx(node, immediate(node, hybrid_point, hybrid, target, owner.secret)) == "accepted"
    hybrid_result["unspent_value"] = node.state.utxos[hybrid_point].output.value
    def toy32_status():
        return node.state.registry["lamport-toy32"].status.name

    claims = []
    for point, canary in tuple(node.state.canaries.items()):
        lock = Lock(suite, (canary,))
        forged, record = forge_lamport(node, Tx((lock.input(point),), (recipient.output(1),)),
                                       canary.key)
        record["toy32_before"] = toy32_status()
        record["guards"] = node.state.registry[canary.key.alg_id].algorithm.guards
        block = node.mine((forged,))
        record["claim_height"] = block.header.height
        record["claimed_status"] = node.state.registry[canary.key.alg_id].status.name
        record["toy32_next_block"] = toy32_status()
        claims.append(record)
    assert toy32_status() == "SUSPECT"
    return single, hybrid_result, claims


def run():
    weak, robust, anchor = lock_hash_attack()
    single, hybrid, claims = lamport_attacks()
    result = {
        "toy16_lock": weak, "toy16_sha3_256_lock": robust, "suite_switch": anchor,
        "toy16_lamport_single": single, "toy16_lamport_hybrid": hybrid,
        "toy_canary_claims": claims,
    }
    return write_result("i", result, f"弱锁 {weak['attempts']:,} 次找到碰撞，"
                        f"组合锁 {robust['attempts']:,} 次未命中，"
                        f"toy24 canary 用时 {claims[-1]['seconds']:.2f} 秒。")


if __name__ == "__main__":
    run()
