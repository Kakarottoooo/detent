from dataclasses import replace
from itertools import combinations

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from prototype.backup import interpolate, recover, split
from prototype.chain import Node, Reanchor, Upgrade, has_work
from prototype.codec import DEFAULT_SUITE, digest, merkle_root
from prototype.consensus import (
    Alarm, Canary, Invalid, Migrate, Params, SigAll, Status, Tx, Witness, WorkingState,
    finish_block, sighash, txid, utxo_root, wtxid,
)
from prototype.experiments.common import BreakOracle, canary_claims, try_tx
from prototype.primitives import EC_ID, UPGRADE_ALGORITHMS, sign
from prototype.wallet import Lock, Wallet, Watchtower, announce, first_output, immediate, migrate, sign_input

SUITE = DEFAULT_SUITE


def chain(*locks, canaries=(), **params):
    return Node(Params(**{"difficulty": 0, **params}), suite=locks[0].suite if locks else SUITE,
                allocations=tuple(lock.output(100) for lock in locks), canaries=canaries)


def anchored(node, flags):
    node.apply_upgrade(Upgrade(node.state.version, raise_statuses=flags))
    node.mine(())


def resign(node, tx, wallet):
    for index in range(len(tx.inputs)):
        tx = sign_input(node, tx, index, wallet.secret)
    return tx


def test_hash_order_merkle_domains_and_tree_shape():
    other = tuple(reversed(SUITE))
    assert digest(SUITE, "a", b"x") != digest(SUITE, "b", b"x")
    a = digest(SUITE, "a", b"x")
    assert digest(other, "a", b"x") == a[32:] + a[:32]
    assert merkle_root(SUITE, "tree", (1, 2, 3)) != merkle_root(SUITE, "tree", (1, 2, 3, 3))
    with pytest.raises(ValueError, match="toy hashes"):
        Node(suite=("toy16",))
    with pytest.raises(ValueError, match="invalid hash suite"):
        Node(suite=("sha256", "sha256"))


def test_all_broken_sig_all_frozen_and_zero_threshold_rejected():
    owner = Wallet()
    only = owner.single(SUITE, "ml-dsa-44")
    zero = Lock(SUITE, (replace(only.branches[0], min_live_families=0),))
    thief = Wallet().single(SUITE)
    node = chain(only, zero)
    anchored(node, (("ml-dsa-44", Status.BROKEN),))
    for index, lock, reason in ((0, only, "branch frozen"), (1, zero, "invalid live family threshold")):
        point = node.genesis_outpoints[index]
        tx = Tx((lock.input(point),), (thief.output(99),))
        assert try_tx(node, tx) == reason


def test_and_family_threshold_and_broken_key_is_excluded():
    owner = Wallet()
    keys = (owner.key("ml-dsa-44"), owner.key("ml-dsa-65"), owner.key(EC_ID))
    strict = Lock(SUITE, (SigAll(keys, 2),))
    flexible = Lock(SUITE, (SigAll(keys, 1),))
    one_family_twice = Lock(SUITE, (SigAll(keys[:2], 2),))
    node = chain(strict, flexible, one_family_twice)
    outputs = (flexible.output(99),)
    bad = immediate(node, node.genesis_outpoints[2], one_family_twice, outputs, owner.secret)
    assert try_tx(node, bad) == "branch frozen"
    anchored(node, (("ml-dsa-44", Status.SUSPECT),))
    tx = immediate(node, node.genesis_outpoints[0], strict, outputs, owner.secret)
    assert len(tx.inputs[0].witness) == 3 and try_tx(node, tx) == "accepted"
    stripped = replace(tx, inputs=(replace(tx.inputs[0], witness=tx.inputs[0].witness[1:]),))
    assert try_tx(node, stripped) == "missing live signature"
    anchored(node, (("ml-dsa-44", Status.BROKEN), ("ml-dsa-65", Status.SUSPECT)))
    assert try_tx(node, tx) == "branch frozen"
    tx = immediate(node, node.genesis_outpoints[1], flexible, outputs, owner.secret)
    assert {item.key_index for item in tx.inputs[0].witness} == {1, 2}
    node.mine((tx,))


def test_replay_chain_version_algorithm_input_and_output():
    owner = Wallet()
    lock = owner.single(SUITE)
    node = chain(lock, lock)
    tx = Tx(tuple(lock.input(point) for point in node.genesis_outpoints), (lock.output(199),))
    signed = resign(node, tx, owner)
    assert try_tx(node, signed) == "accepted"
    first, second = signed.inputs
    wrong_chain = sign_input(node, signed, 0, owner.secret, chain_id="different-chain")
    wrong_version = sign_input(node, signed, 0, owner.secret, version=2)
    copied_input = replace(signed, inputs=(first, replace(second, witness=first.witness)))
    changed_output = replace(signed, outputs=(lock.output(198),))
    key = lock.branches[0].keys[0]
    msg = sighash(SUITE, node.params.chain_id, node.state.version, signed, 0, "ml-dsa-44")
    wrong_alg = replace(signed, inputs=(replace(first, witness=(
        Witness(0, sign(EC_ID, owner.secret(key), msg)),)), second))
    for wrong in (wrong_chain, wrong_version, copied_input, changed_output, wrong_alg):
        assert try_tx(node, wrong) == "invalid signature"
    weaker = replace(first.branch, keys=(owner.key("lamport-toy16"),))
    assert try_tx(node, replace(signed, inputs=(replace(first, branch=weaker), second))) == (
        "invalid Merkle proof"
    )
    node.mine((signed,))
    assert try_tx(node, signed) == "missing input"


def test_witness_malleability_does_not_change_txid_and_block_commits_wtxid():
    # The secp256k1 group order is used only to exercise equivalent ECDSA signatures.
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    owner = Wallet()
    lock = owner.single(SUITE)
    node = chain(lock)
    tx = immediate(node, node.genesis_outpoints[0], lock, (lock.output(99),), owner.secret)
    r, s = decode_dss_signature(tx.inputs[0].witness[0].signature)
    modified = replace(tx, inputs=(replace(tx.inputs[0], witness=(
        Witness(0, encode_dss_signature(r, order - s)),)),))
    assert try_tx(node, modified) == "accepted"
    assert txid(SUITE, tx) == txid(SUITE, modified)
    assert wtxid(SUITE, tx) != wtxid(SUITE, modified)
    canonical = node.make_block((tx,))
    with pytest.raises(Invalid, match="wrong transaction Merkle root"):
        node.add_block(replace(canonical, transactions=(canonical.transactions[0], modified)))
    node.mine((modified,))
    follow = immediate(node, first_output(SUITE, tx), lock, (lock.output(98),), owner.secret)
    node.mine((follow,))


def test_distinct_valid_paths_can_still_malleate_txid():
    owner = Wallet()
    branch = owner.single(SUITE).branches[0]
    lock = Lock(SUITE, (branch, branch))
    node = chain(lock)
    tx = immediate(node, node.genesis_outpoints[0], lock, (lock.output(99),), owner.secret)
    alternate = replace(tx, inputs=(replace(tx.inputs[0], path=lock.input(
        node.genesis_outpoints[0], 1).path),))
    assert try_tx(node, alternate) == "accepted"
    assert txid(SUITE, tx) != txid(SUITE, alternate)


def test_shared_cold_lock_degrades_lamport_but_retains_two_slh_signatures():
    owner = Wallet()
    cold = owner.ratchet_vault(SUITE).cold
    recipient = owner.single(SUITE)
    node = chain(cold, cold)
    first, second = node.genesis_outpoints
    first_tx = immediate(node, first, cold, (recipient.output(99),), owner.secret)
    assert len(first_tx.inputs[0].witness) == 3
    node.mine((first_tx,))
    assert cold.branches[0].keys[2] in node.state.used_ots
    second_tx = immediate(node, second, cold, (recipient.output(99),), owner.secret)
    assert [item.key_index for item in second_tx.inputs[0].witness] == [0, 1]
    node.mine((second_tx,))


def test_one_time_only_lock_frozen_and_same_tx_reuse_rejected():
    owner = Wallet()
    lock = owner.single(SUITE, "lamport-blake2b")
    node = chain(lock, lock)
    first, second = node.genesis_outpoints
    destination = owner.single(SUITE)
    double = resign(node, Tx((lock.input(first), lock.input(second)), (destination.output(199),)), owner)
    assert try_tx(node, double) == "one-time key reused"
    node.mine((immediate(node, first, lock, (destination.output(99),), owner.secret),))
    frozen = immediate(node, second, lock, (destination.output(99),), owner.secret)
    assert not frozen.inputs[0].witness and try_tx(node, frozen) == "branch frozen"


def delayed_fixture():
    owner = Wallet()
    cold = owner.single(SUITE, "ml-dsa-44")
    cancel = owner.key(EC_ID)
    hot = Lock(SUITE, (SigAll((owner.key("ml-dsa-44"),), 1, 2, (cancel,), cold.root),))
    return owner, hot, cold, cancel, chain(hot)


def test_announce_constraints_finality_and_watchtower_approval():
    owner, hot, cold, cancel, node = delayed_fixture()
    point, = node.genesis_outpoints
    outputs = (cold.output(60), cold.output(38))
    invalid, _ = announce(node, point, hot, outputs, owner.secret, mature_height=2)
    assert try_tx(node, invalid) == "announce maturity too early"
    tx, pending = announce(node, point, hot, outputs, owner.secret)
    wrong = resign(node, replace(tx, outputs=(cold.output(99),)), owner)
    assert try_tx(node, wrong) == "wrong announce lock"
    multiple = resign(node, replace(tx, outputs=(pending.output(98), cold.output(1))), owner)
    assert try_tx(node, multiple) == "announce requires exactly one output"
    node.mine((tx,))
    tower = Watchtower(cancel, owner.secret(cancel))
    assert len(tower.cancellations(node)) == 1
    tower.approve(tx.announce.outputs_hash)
    assert tower.cancellations(node) == ()
    final = Tx((pending.input(first_output(SUITE, tx)),), outputs)
    assert try_tx(node, final) == "finalize immature"
    node.mine(())
    assert try_tx(node, replace(final, outputs=(cold.output(98),))) == "finalize outputs mismatch"
    node.mine((final,))


def test_cancel_when_all_keys_broken_is_signature_free_but_fixed_even_after_maturity():
    owner, hot, cold, _, node = delayed_fixture()
    tx, pending = announce(node, node.genesis_outpoints[0], hot, (cold.output(98),), owner.secret)
    node.mine((tx,))
    anchored(node, ((EC_ID, Status.BROKEN),))
    node.mine(())
    cancel = Tx((pending.input(first_output(SUITE, tx), 1),), (cold.output(98),))
    thief = owner.single(SUITE)
    assert try_tx(node, replace(cancel, outputs=(thief.output(98),))) == "wrong destination"
    assert try_tx(node, replace(cancel, outputs=(cold.output(100),))) == "fee outside cap"
    node.mine((cancel,))


def test_cancel_alarm_exact_set_distinct_roots_window_and_monotonicity():
    params = Params(alarm_k=3, alarm_window=3, alarm_raises_suspect=True)  # the opt-in old rule
    state = WorkingState.from_snapshot(Node(params).state)
    a, b = ("ml-dsa-44",), ("ml-dsa-65",)
    finish_block(state, params, 1, (), (Alarm(1, b"1", a), Alarm(1, b"1", a)))
    finish_block(state, params, 2, (), (Alarm(2, b"2", b), Alarm(2, b"3", a)))
    assert state.registry[a[0]].status == Status.ACTIVE
    finish_block(state, params, 4, (), (Alarm(4, b"4", a),))
    assert state.registry[a[0]].status == Status.ACTIVE
    finish_block(state, params, 4, (), (Alarm(4, b"5", a),))
    assert state.registry[a[0]].status == Status.SUSPECT
    assert state.registry[b[0]].status == Status.ACTIVE
    finish_block(state, params, 5, a, ())
    finish_block(state, params, 10, (), ())
    assert state.registry[a[0]].status == Status.BROKEN
    assert state.registry[b[0]].status == Status.SUSPECT


def test_canary_authority_next_block_and_guards():
    oracle = BreakOracle()
    oracle.declare("test", "LATTICE")
    real = oracle.make_canary("ml-dsa-44")
    impostor_wallet = Wallet()
    fake = Lock(SUITE, (Canary(impostor_wallet.key("ml-dsa-44")),))
    liquidity = impostor_wallet.single(SUITE, "ml-dsa-44")
    node = chain(fake, liquidity, canaries=(real,))
    fake_point, ordinary = node.genesis_outpoints
    fake_tx = immediate(node, fake_point, fake, (liquidity.output(99),), impostor_wallet.secret)
    assert try_tx(node, fake_tx) == "unauthorized canary"
    claims = canary_claims(node, oracle, "test", liquidity, ("ml-dsa-44",))
    spend = immediate(node, ordinary, liquidity, (liquidity.output(99),), impostor_wallet.secret)
    node.mine((*claims, spend))
    assert node.state.registry["ml-dsa-44"].status == Status.BROKEN
    assert node.state.registry["ml-dsa-65"].status == Status.SUSPECT

    toy = Node(Params(allow_toy=True))
    state = WorkingState.from_snapshot(toy.state)
    # Isolate the ladder from the otherwise redundant shared TOY family rule.
    entry = state.registry["lamport-toy16"]
    state.registry["lamport-toy16"] = replace(entry, algorithm=replace(entry.algorithm, family="ISOLATED"))
    finish_block(state, toy.params, 1, ("lamport-toy16",), ())
    assert state.registry["lamport-toy32"].status == Status.SUSPECT
    assert state.registry["lamport-toy24"].status == Status.ACTIVE


def test_upgrade_adds_algorithms_and_canaries_never_replaces_or_lowers():
    oracle = BreakOracle()
    node = Node(Params(difficulty=0))
    initial = set(node.state.registry)
    new_canary = oracle.make_canary("ml-dsa-87")
    upgrade = Upgrade(2, UPGRADE_ALGORITHMS, (new_canary,), ((EC_ID, Status.BROKEN),))
    node.apply_upgrade(upgrade)
    node.mine(())
    assert initial < set(node.state.registry)
    assert new_canary in node.state.canaries.values()
    assert node.state.registry[EC_ID].status == Status.BROKEN
    with pytest.raises(TypeError):
        node.state.registry[EC_ID] = None
    with pytest.raises(Invalid, match="status downgrade"):
        node.apply_upgrade(Upgrade(2, raise_statuses=((EC_ID, Status.SUSPECT),)))
    with pytest.raises(Invalid, match="cannot replace"):
        node.apply_upgrade(Upgrade(2, add_algorithms=(EC_ID,)))
    with pytest.raises(Invalid, match="invalid protocol"):
        node.apply_upgrade(Upgrade(1))


def test_suite_switch_preserves_legacy_lock_path_and_reanchors_utxos():
    owner = Wallet()
    old = owner.single(SUITE)
    node = chain(old)
    new_suite = ("blake2b_256",)
    expected = Reanchor(node.tip, utxo_root(new_suite, node.state))
    node.apply_upgrade(Upgrade(2, suite=new_suite))
    block = node.make_block(())
    assert block.header.reanchor == expected
    with pytest.raises(Invalid, match="wrong re-anchor"):
        node.add_block(replace(block, header=replace(block.header, reanchor=None)))
    node.add_block(block)
    point, = node.genesis_outpoints
    recipient = owner.single(new_suite)
    tx = immediate(node, point, old, (recipient.output(99),), owner.secret)
    node.mine((tx,))
    assert node.state.utxos[first_output(new_suite, tx)].lock_suite == new_suite


def test_pending_outputs_and_committed_destinations_survive_suite_change():
    owner, hot, cold, cancel, node = delayed_fixture()
    point, = node.genesis_outpoints
    tx, pending = announce(node, point, hot, (cold.output(98),), owner.secret)
    node.mine((tx,))
    pending_point = first_output(SUITE, tx)
    node.apply_upgrade(Upgrade(2, suite=("sha256",)))
    node.mine(())
    final = Tx((pending.input(pending_point),), (cold.output(98),))
    assert try_tx(node, final) == "accepted"
    tower = Watchtower(cancel, owner.secret(cancel))
    cancel_tx, = tower.cancellations(node)
    node.mine((cancel_tx,))
    coin = node.state.utxos[first_output(node.state.suite, cancel_tx)]
    assert coin.lock_suite == SUITE and coin.output.lock_root == cold.root


def test_registered_canary_single_key_validation():
    oracle = BreakOracle()
    canary = oracle.make_canary(EC_ID)
    wallet = Wallet()
    dest = wallet.single(SUITE)
    node = chain(dest, canaries=(canary,))
    point, = node.state.canaries
    locked = Lock(SUITE, (canary,))
    oracle.declare("test", "EC")
    claim = immediate(node, point, locked, (dest.output(1),), lambda key: oracle.secret("test", key))
    redirect = replace(claim, outputs=(wallet.single(SUITE).output(1),))
    assert try_tx(node, redirect) == "invalid signature"
    node.mine((claim,))


def test_mempool_fee_priority_conflicts_and_weight():
    owner = Wallet()
    lock = owner.single(SUITE)
    node = chain(lock, lock, weight_limit=1_000)
    point, other = node.genesis_outpoints
    low = immediate(node, point, lock, (lock.output(99),), owner.secret)
    high = immediate(node, point, lock, (lock.output(80),), owner.secret)
    later = immediate(node, other, lock, (lock.output(96),), owner.secret)
    for tx in (low, high, later):
        node.submit(tx)
    with pytest.raises(Invalid, match="block weight exceeded"):
        node.make_block((high, later))
    block = node.mine()
    assert block.transactions[1:] == (high,)
    assert node.mempool == (later,)
    node.mine()
    assert node.mempool == ()


def test_header_pow_coinbase_commitments_and_conservation():
    owner = Wallet()
    lock = owner.single(SUITE)
    node = chain(lock, difficulty=4)
    point, = node.genesis_outpoints
    oversized = immediate(node, point, lock, (lock.output(101),), owner.secret)
    assert try_tx(node, oversized) == "output value exceeds inputs"
    tx = immediate(node, point, lock, (lock.output(97),), owner.secret)
    block = node.make_block((tx,), miner_lock=lock.root)
    assert has_work(block.identifier, node.params.difficulty)
    assert block.transactions[0].outputs[0].value == node.params.subsidy + 3
    for nonce in range(100):
        bad = replace(block, header=replace(block.header, nonce=nonce.to_bytes(8, "big")))
        if not has_work(bad.identifier, node.params.difficulty):
            with pytest.raises(Invalid, match="insufficient proof"):
                node.add_block(bad)
            break
    coinbase = replace(block.transactions[0], outputs=(lock.output(54),))
    with pytest.raises(Invalid, match="wrong coinbase subsidy"):
        node.add_block(replace(block, transactions=(coinbase, tx)))
    node.add_block(block)
    assert node.state.utxos[first_output(SUITE, tx)].output.value == 97


def test_shamir_threshold_and_all_candidate_bytes():
    secret = b"synthetic-backup-seed"
    shares = split(secret, 3, 5)
    assert all(recover(group, 3) == secret for group in combinations(shares, 3))
    with pytest.raises(ValueError, match="insufficient"):
        recover(shares[:2], 3)
    with pytest.raises(ValueError, match="inconsistent"):
        recover((*shares[:3], (4, bytes(len(secret)))), 3)
    observed = tuple((i, value[:1]) for i, value in shares[:2])
    for candidate in range(256):
        proposed = bytes([candidate])
        missing = interpolate(((0, proposed), *observed), 3)
        assert recover((*observed, (3, missing)), 3) == proposed


def test_migrate_default_requires_broken_and_historical_destination_is_preserved():
    owner = Wallet()
    vault = owner.ratchet_vault(SUITE)
    node = chain(vault.lock)
    point, = node.genesis_outpoints
    assert vault.lock.branches[2].trigger_level == Status.BROKEN
    anchored(node, (("ml-dsa-44", Status.SUSPECT),))
    assert try_tx(node, migrate(node, point, vault.lock)) == "migration trigger inactive"
    node.apply_upgrade(Upgrade(2, raise_statuses=(("ml-dsa-44", Status.BROKEN),), suite=("sha256",)))
    node.mine(())
    move = migrate(node, point, vault.lock)
    assert isinstance(move.inputs[0].branch, Migrate)
    node.mine((move,))
    assert node.state.utxos[first_output(node.state.suite, move)].lock_suite == SUITE
