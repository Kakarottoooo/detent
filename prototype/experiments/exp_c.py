"""Fifty block-years with an upgrade and two irrecoverable/trust controls."""

from prototype.chain import Node, Upgrade
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Params, SigAll
from prototype.experiments.common import (
    BreakOracle, VALUE, canary_claims, try_tx, write_result,
)
from prototype.primitives import EC_ID, UPGRADE_ALGORITHMS
from prototype.wallet import Lock, Wallet, first_output, immediate

BREAKS = (
    (10, "EC", (EC_ID,)),
    (20, "LATTICE", ("ml-dsa-44", "ml-dsa-65")),
    (30, "HASH_SHA2", ("slh-dsa-sha2-128s", "slh-dsa-sha2-192s")),
)


def exhausted(owner):
    return Lock(DEFAULT_SUITE, (SigAll(tuple(owner.key(name) for name in (
        EC_ID, "ml-dsa-44", "slh-dsa-sha2-128s",
    ))),))


def run():
    oracle = BreakOracle()
    owner = Wallet(oracle.register)
    vault = owner.ratchet_vault(DEFAULT_SUITE)
    negative = exhausted(owner)
    oracle.publish(negative)
    canaries = tuple(oracle.make_canary(name) for _, _, names in BREAKS for name in names)
    node = Node(Params(chain_id="offline-public"), allocations=(vault.lock.output(VALUE),
                negative.output(VALUE)), canaries=canaries)
    owner_point, public_point = node.genesis_outpoints
    sink = Wallet().single(DEFAULT_SUITE)
    events = []
    for height, family, names in BREAKS:
        while node.height + 1 < height:
            node.mine(())
        oracle.declare("C", family)
        block = node.mine(canary_claims(node, oracle, "C", sink, names))
        events.append({"height": block.header.height, "family": family, "claims": len(names)})
    while node.height < 39:
        node.mine(())
    fresh_canary = oracle.make_canary("ml-dsa-87")
    node.apply_upgrade(Upgrade(2, UPGRADE_ALGORITHMS, (fresh_canary,)))
    upgrade = node.mine(())
    while node.height < 50:
        node.mine(())
    fresh = owner.hybrid(node.state.suite, *UPGRADE_ALGORITHMS)
    frozen = immediate(node, public_point, negative, (fresh.output(VALUE - 1),), owner.secret)
    frozen_reason = try_tx(node, frozen)
    assert frozen_reason == "branch frozen"
    rescue = immediate(node, owner_point, vault.lock, (fresh.output(VALUE - 1),),
                       owner.secret, branch_index=1)
    rescue_block = node.mine((rescue,))
    proves_relock = immediate(node, first_output(node.state.suite, rescue), fresh,
                                (sink.output(VALUE - 2),), owner.secret)
    assert try_tx(node, proves_relock) == "accepted"
    secret_node = Node(Params(chain_id="offline-secret"), allocations=(negative.output(VALUE),))
    secret = immediate(secret_node, secret_node.genesis_outpoints[0], negative,
                       (sink.output(VALUE - 1),), lambda key: oracle.secret("C", key))
    secret_node.mine((secret,))
    result = {
        "breaks": events, "upgrade_height": upgrade.header.height,
        "new_algorithms": UPGRADE_ALGORITHMS, "user_return_height": 50,
        "user_spend_height": rescue_block.header.height, "relocked_value": rescue.outputs[0].value,
        "surviving_used_algorithms": tuple(vault.lock.branches[1].keys[w.key_index].alg_id
                                          for w in rescue.inputs[0].witness),
        "new_lock_spend_preflight": "accepted", "public_negative_frozen_value": VALUE,
        "public_negative_reason": frozen_reason, "secret_negative_stolen_value": secret.outputs[0].value,
        "secret_negative_fee": 1, "negative_cases_public_keys_published": True,
        "user_outcomes": {
            "vault_owner": {"outcome": "safe_and_spendable", "value": rescue.outputs[0].value,
                            "reason": "surviving cold keys authorize a new-family lock"},
            "all_families_publicly_broken": {"outcome": "frozen", "value": VALUE,
                                            "reason": frozen_reason},
            "all_families_secretly_broken": {"outcome": "stolen", "value": secret.outputs[0].value,
                                            "reason": "published keys and all oracle capabilities"},
        },
    }
    return write_result("c", result, f"离线用户在高度 {rescue_block.header.height} 重锁 "
                        f"{rescue.outputs[0].value} 单位，公开与秘密失陷对照均已执行。")


if __name__ == "__main__":
    run()
