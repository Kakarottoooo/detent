"""Canary keys derived from a public string: reproducible, well-formed, and still claimable by a
real break (shown on the 16-bit toy hash, the only place this project breaks anything for real)."""

from os import urandom

from cryptography.hazmat.primitives.asymmetric import ec

from prototype.canary_keys import derive_canaries, derive_canary, derive_public
from prototype.chain import Node, check_supply
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Params, Status, Tx
from prototype.experiments.exp_i import forge_lamport
from prototype.primitives import ALGORITHMS, EC_ID, GENESIS_ALGORITHMS, verify
from prototype.wallet import Lock, Wallet

SUITE = DEFAULT_SUITE
TAG = "unit-test"


def test_keys_are_reproducible_and_separated():
    for alg_id in GENESIS_ALGORITHMS:
        public = derive_public(alg_id, TAG)
        assert public == derive_public(alg_id, TAG)
        assert len(public) == ALGORITHMS[alg_id].public_bytes
        assert public != derive_public(alg_id, TAG + "2")
    sized = [derive_public(alg_id, TAG) for alg_id in GENESIS_ALGORITHMS]
    assert len(set(sized)) == len(sized)
    # Same length, different algorithm: the algorithm name is part of the hash input.
    assert derive_public("slh-dsa-sha2-128s", TAG) != derive_public("slh-dsa-shake-128s", TAG)


def test_ec_key_is_a_curve_point():
    public = derive_public(EC_ID, TAG)
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)  # raises if off-curve


def test_every_library_accepts_the_key_and_rejects_junk_signatures():
    for alg_id in GENESIS_ALGORITHMS:
        public, size = derive_public(alg_id, TAG), ALGORITHMS[alg_id].signature_max_bytes
        for signature in (bytes(size), urandom(size)):
            assert verify(alg_id, public, b"message", signature) is False


def test_node_starts_with_derived_canaries_and_the_pool_accrues():
    canaries = derive_canaries(GENESIS_ALGORITHMS, TAG)
    params = Params(difficulty=0, subsidy=1000, canary_pool_bps=1000)
    node, twin = (Node(params, canaries=derive_canaries(GENESIS_ALGORITHMS, TAG)) for _ in range(2))
    assert node.genesis_id == twin.genesis_id  # anyone can rebuild the same genesis from the tag
    assert node.genesis_id != Node(params, canaries=derive_canaries(GENESIS_ALGORITHMS, "x")).genesis_id
    node.mine(())
    assert set(node.state.canary_pool) == {canary.key.alg_id for canary in canaries}
    check_supply(node)


def test_a_real_break_still_claims_a_derived_canary():
    """16-bit toy hash: the claimer finds preimages of the prescribed public values by search."""
    alg_id = "lamport-toy16"
    canary = derive_canary(alg_id, TAG)
    node = Node(Params(difficulty=0, allow_toy=True, subsidy=1000, canary_pool_bps=1000),
                canaries=(canary,))
    for _ in range(3):
        node.mine(())
    pool = node.state.canary_pool[alg_id]
    point = next(iter(node.state.canaries))
    winner = Wallet().single(SUITE)
    unsigned = Tx((Lock(SUITE, (canary,)).input(point),), (winner.output(1),))
    claim, record = forge_lamport(node, unsigned, canary.key)
    assert record["sha256_attempts"] > 0
    node.mine((claim,))
    assert node.state.registry[alg_id].status == Status.BROKEN
    assert alg_id not in node.state.canary_pool
    assert sum(coin.output.value for coin in node.state.utxos.values()
               if coin.output.lock_root == winner.root) == 1 + pool - node.params.cancel_max_fee
    check_supply(node)
