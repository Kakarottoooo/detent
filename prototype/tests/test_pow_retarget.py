from dataclasses import replace

import pytest

from prototype.chain import FutureBlock, Node, adjusted_target, check_supply, target_work, work_target
from prototype.codec import DEFAULT_SUITE, digest, merkle_root
from prototype.consensus import Canary, Invalid, Params, state_commitment, utxo_root
from prototype.presets import detent_public_testnet_params
from prototype.wallet import Wallet


def settings(**overrides):
    return Params(**(dict(difficulty=4, target_spacing=10, retarget_window=3, min_difficulty=1)
                     | overrides))


def test_target_scaling_uses_integer_arithmetic_with_clamps_and_floor():
    params = settings()
    target = work_target(4)
    assert adjusted_target(params, target, 20_000) == target
    assert adjusted_target(params, target, 30_000) == 3 * (target + 1) // 2 - 1
    assert adjusted_target(params, target, -10) == work_target(6)
    assert adjusted_target(params, target, 800_000) == work_target(2)
    assert adjusted_target(params, work_target(2), 800_000) == work_target(1)
    assert adjusted_target(params, 0, 0) == 0
    assert adjusted_target(params, 4, 0) == 1  # five winning hashes may not drop to one with a 4x bound
    assert target_work(work_target(4)) == 16
    assert target_work(0) == 1 << 64


def test_median_time_is_not_previous_time_and_future_drift_is_local():
    node = Node(settings(difficulty=0, min_difficulty=0, target_spacing=1, retarget_factor=1,
                         max_future_drift=2))
    for height in range(1, 12):
        node.mine(timestamp=height * 1_000)
    candidate = node.make_block(timestamp=6_001)
    too_old = replace(candidate, header=replace(candidate.header, timestamp=6_000))
    with pytest.raises(Invalid, match="median time"):
        node.add_block(too_old)
    with pytest.raises(FutureBlock, match="future"):
        node.add_block(candidate, now=4)
    assert node.height == 11
    node.add_block(candidate, now=4.001)
    future = node.make_block(timestamp=100_000)
    with pytest.raises(FutureBlock):
        node.add_block(future, now=10)
    node.add_block(future)  # disk replay has no wall-clock policy
    assert node.height == 13


def test_wrong_target_and_wrong_state_commitment_are_rejected():
    node = Node(settings(difficulty=0, min_difficulty=0))
    candidate = node.make_block(timestamp=12_345)
    for field, value, reason in (("target", candidate.header.target - 1, "claimed work target"),
                                 ("state_root", bytes(len(candidate.identifier)), "state commitment")):
        altered = replace(candidate, header=replace(candidate.header, **{field: value}))
        assert altered.identifier != candidate.identifier
        with pytest.raises(Invalid, match=reason):
            node.add_block(altered)
    assert node.height == 0
    node.add_block(candidate)
    assert check_supply(node) == node.params.subsidy


def test_shorter_heavier_fork_wins_and_next_retarget_uses_its_own_ancestors():
    params = detent_public_testnet_params(digest(DEFAULT_SUITE, "dev"), difficulty=4, min_difficulty=1,
                                         target_spacing=10, retarget_window=3)
    node = Node(params, canaries=(Canary(Wallet().key("ecdsa-secp256k1")),))
    node.snapshot_limit = 5
    miners = [digest(DEFAULT_SUITE, f"miner-{i}") for i in (1, 2)]
    light = [node.mine(timestamp=1000 + i * 10_000, miner_lock=miners[0]) for i in range(7)]
    light_tip = light[-1].identifier
    assert node.chain_score() == 112
    assert light[0].identifier not in node._states  # evicted snapshots are safe to recreate
    assert check_supply(node, light[0].identifier) == params.subsidy + 1

    parent = node.genesis_id
    for height in range(1, 6):
        block = node.mine(parent=parent, timestamp=1000 + height, miner_lock=miners[1])
        parent = block.identifier
        if height == 4:
            assert node.chain_score(parent) == node.chain_score(light_tip)
            assert node.tip == light_tip
    assert node.height == 5 and node.tip == parent and node.chain_score() == 176
    assert node.chain_score(light_tip) == 112
    sixth = node.mine(timestamp=1006, miner_lock=miners[1])
    seventh = node.mine(timestamp=1007, miner_lock=miners[1])
    assert sixth.header.target == work_target(6)
    assert seventh.header.target == work_target(8)
    assert node._blocks[light_tip].header.target == work_target(4)
    assert seventh.header.state_root == state_commitment(node.state)
    assert check_supply(node) == params.subsidy * 7 + 1
    assert check_supply(node, light_tip) == params.subsidy * 7 + 1


def test_legacy_genesis_header_id_weight_and_tie_rule_unchanged():
    node = Node()
    first = node.mine()
    assert first.header.timestamp is first.header.target is None
    assert node.genesis_id.hex() == (
        "fd877f3c001ec40f85f918e6ce1a6f652b355709ecdee27201482820ee844f408a0"
        "4ee9a4a6e86790dd9f0f8a3d21c1116c19cee9d8d7852af8192c7b8a17ff4"
    )
    assert first.identifier.hex() == (
        "03ccf9a419a97767596efdd84662232de2e6cde58232ecb4d3687f0321bfae670c"
        "39bdea945f05fe1f2496895100b72cf96dba21ee1c9732b71602edda046b62"
    )
    assert first.weight == 416
    rival = node.mine(parent=node.genesis_id, miner_lock=digest(DEFAULT_SUITE, "rival"))
    assert node.tip == first.identifier
    assert node.mine(parent=rival.identifier).identifier == node.tip and node.height == 2


def test_cached_utxo_root_matches_canonical_tree_through_odd_and_even_sizes():
    node = Node(Params(difficulty=0))
    for height in range(10):
        state = node.state
        assert utxo_root(state.suite, state) == merkle_root(state.suite, "utxo", sorted(state.utxos.items()))
        assert len(state.utxos) == height
        node.mine()
