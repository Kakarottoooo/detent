"""Tripwire primitive: what a forger, a watcher and a ledger can and cannot do.

Real algorithms are never broken here. The forger in these tests works against the 16-bit toy hash
by exhaustive search, which is a real break of a deliberately tiny parameter.
"""

import hashlib
from itertools import count
import random

import pytest

from prototype import tripwire as tw

TOY = "tripwire-toy16"
REAL = ("tripwire-sha256", "tripwire-sha3", "tripwire-blake2b")
TOYS = (TOY, "tripwire-toy16b", "tripwire-toy16c", "tripwire-toy16m")


def search_forge(public: bytes, message: bytes, known=None, start=0):
    """An attacker who can invert the toy hash by search and has never seen the secret. It takes
    the first preimage it finds for every value it needs. `known` maps position -> value it
    obtained some other way (a leaked watch key)."""
    alg = tw.ALGORITHMS[TOY]
    bits = tw.bits(TOY, message)
    targets = {}
    for position, bit in enumerate(bits):
        if known and position in known:
            continue
        targets.setdefault(tw._slot(public, alg.out_bytes, position, bit), []).append(position)
    found = dict(known or {})
    for attempt in count(start):
        candidate = attempt.to_bytes(alg.secret_bytes, "big")
        for position in targets.pop(alg.hash_fn(candidate), ()):
            found[position] = candidate
        if not targets:
            break
    return b"".join(found[position] for position in range(alg.positions))


@pytest.mark.parametrize("alg_id", REAL + TOYS)
def test_owner_signature_verifies_and_is_message_bound(alg_id):
    public, secret = tw.generate(alg_id)
    signature = tw.sign(alg_id, secret, b"pay 5 to A")
    assert tw.verify(alg_id, public, b"pay 5 to A", signature)
    assert tw.bits(alg_id, b"pay 5 to A") != tw.bits(alg_id, b"pay 5 to B")
    assert not tw.verify(alg_id, public, b"pay 5 to B", signature)
    tampered = bytearray(signature)
    tampered[0] ^= 1
    assert not tw.verify(alg_id, public, b"pay 5 to A", bytes(tampered))
    assert not tw.verify(alg_id, public[:-1], b"pay 5 to A", signature)


@pytest.mark.parametrize("alg_id", REAL + TOYS)
def test_watcher_never_objects_to_the_owner(alg_id):
    public, secret = tw.generate(alg_id)
    everything = tw.watch_key(alg_id, secret, range(tw.ALGORITHMS[alg_id].positions))
    for index in range(20):
        message = b"honest %d" % index
        assert tw.inspect(everything, message, tw.sign(alg_id, secret, message)) == ()


def test_watch_key_is_not_a_signing_key():
    public, secret = tw.generate("tripwire-sha256")
    key = tw.watch_key("tripwire-sha256", secret, (3, 77))
    assert [position for position, _, _ in key.positions] == [3, 77]
    held = sum(len(zero) + len(one) for _, zero, one in key.positions)
    assert held == 4 * 64 and len(secret) == 512 * 64  # 4 of the 512 secret values
    with pytest.raises(ValueError):
        tw.watch_key("tripwire-sha256", secret, ())
    with pytest.raises(ValueError):
        tw.watch_key("tripwire-sha256", secret, (256,))


def test_a_real_forgery_hands_the_watcher_a_collision():
    public, secret = tw.generate(TOY)
    watcher = tw.watch_key(TOY, secret, (10, 200))
    message = b"send everything to the thief"
    forged = search_forge(public, message)
    assert tw.verify(TOY, public, message, forged)  # the ledger alone cannot tell
    evidence = tw.inspect(watcher, message, forged)
    assert evidence, "both watched positions matching has probability about 2^-32"
    for position, collision in evidence:
        assert tw.is_collision(collision)
        assert tw.evidence_binds(collision, forged, position)
        # The collision is checkable by anyone with two hash calls and no keys.
        h = tw.ALGORITHMS[TOY].hash_fn
        assert collision.first != collision.second and h(collision.first) == h(collision.second)


def test_evidence_must_be_a_real_collision_and_about_this_spend():
    public, secret = tw.generate(TOY)
    watcher = tw.watch_key(TOY, secret, (0,))
    message = b"m"
    honest = tw.sign(TOY, secret, message)
    real = tw.revealed(TOY, honest, 0)
    assert not tw.is_collision(tw.Collision(TOY, real, real))  # same value twice
    assert not tw.is_collision(tw.Collision(TOY, real, real + b"\x00"))  # wrong length
    assert not tw.is_collision(tw.Collision("no-such-hash", real, real))
    different_hash = next(c.to_bytes(4, "big") for c in count()
                          if tw.ALGORITHMS[TOY].hash_fn(c.to_bytes(4, "big"))
                          != tw.ALGORITHMS[TOY].hash_fn(real))
    assert not tw.is_collision(tw.Collision(TOY, real, different_hash))
    # A genuine collision that has nothing to do with this signature does not bind to it.
    forged = search_forge(public, b"other message")
    (position, collision), *_ = tw.inspect(watcher, b"other message", forged) or [(None, None)]
    if collision is not None and tw.revealed(TOY, honest, 0) not in (collision.first, collision.second):
        assert not tw.evidence_binds(collision, honest, 0)
    assert tw.inspect(watcher, message, honest) == ()


def test_leaking_one_watcher_does_not_blind_the_others():
    public, secret = tw.generate(TOY)
    alice = tw.watch_key(TOY, secret, (5, 6, 7))
    bob = tw.watch_key(TOY, secret, (100, 101, 102))
    message = b"theft with inside help"
    bits = tw.bits(TOY, message)
    leaked = {position: (one if bits[position] else zero) for position, zero, one in alice.positions}
    forged = search_forge(public, message, known=leaked)
    assert tw.verify(TOY, public, message, forged)
    assert tw.inspect(alice, message, forged) == ()  # the corrupted watcher sees nothing wrong
    assert tw.inspect(bob, message, forged)  # the other one still catches it


def test_guess_bound_is_exact_on_a_tiny_function():
    """Counting argument, checked exhaustively: for H from 12 bits to 8 bits, the best possible
    guesser (told y, free to choose any preimage) recovers the real x for exactly |image| of the
    4096 inputs, and |image| <= 256. No strategy does better."""
    def tiny(x: int) -> int:
        return hashlib.sha256(x.to_bytes(2, "big")).digest()[0]

    inputs = range(1 << 12)
    preimages = {}
    for x in inputs:
        preimages.setdefault(tiny(x), []).append(x)
    best_guess = {y: xs[0] for y, xs in preimages.items()}  # any fixed choice per y is optimal
    hits = sum(best_guess[tiny(x)] == x for x in inputs)
    assert hits == len(preimages) <= 256
    assert hits / len(inputs) <= 256 / 4096
    for alg_id, bits in (("tripwire-sha256", 256), (TOY, 16)):
        numerator, denominator = tw.guess_bound(alg_id)
        assert denominator // numerator == 1 << bits


def test_measured_match_rate_of_the_search_forger():
    """60 forgeries against fresh toy keys, 8 watched positions each: count exact matches.
    Expected about 480 * 2^-16 = 0.007, so almost always zero."""
    rng = random.Random(7)
    matches = caught = 0
    for trial in range(60):
        public, secret = tw.generate(TOY)
        watcher = tw.watch_key(TOY, secret, rng.sample(range(tw.ALGORITHMS[TOY].positions), 8))
        message = b"trial %d" % trial
        forged = search_forge(public, message, start=rng.randrange(1 << 20))
        assert tw.verify(TOY, public, message, forged)
        found = tw.inspect(watcher, message, forged)
        matches += 8 - len(found)
        caught += bool(found)
    assert caught == 60
    assert matches <= 2


def test_replaying_an_honest_signature_needs_a_message_collision():
    public, secret = tw.generate("tripwire-sha256")
    signature = tw.sign("tripwire-sha256", secret, b"owner's real spend")
    assert not tw.verify("tripwire-sha256", public, b"thief's version", signature)
    assert not tw.is_message_collision(b"a", b"a")
    assert not tw.is_message_collision(b"owner's real spend", b"thief's version")


def test_toy_parameters_are_distinct_hashes_and_toy16m_signs_16_bits():
    value = b"\x00\x01\x02\x03"
    hashes = {alg_id: tw.slot_hash(alg_id, value) for alg_id in TOYS}
    assert len({hashes[a] for a in TOYS[:3]}) == 3 and hashes["tripwire-toy16m"] == hashes[TOY]
    assert tw.sizes("tripwire-toy16m") == (2 * 16 * 2, 2 * 16 * 4, 16 * 4)
    assert tw.sizes("tripwire-sha256") == (2 * 256 * 32, 2 * 256 * 64, 256 * 64)
    assert tw.bits("tripwire-toy16m", b"m") == tw.bits(TOY, b"m")[:16]
    with pytest.raises(ValueError):
        tw.watch_key("tripwire-toy16m", tw.generate("tripwire-toy16m")[1], (16,))
