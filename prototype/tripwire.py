"""Tripwire: a one-time hash signature whose forgery can be PROVEN by a party that cannot sign.

Design and exact claims: docs/07-绊线设计.md. This file is the primitive; the consensus rules that use
it (the tripwire vault) are in consensus.py. DEMO ONLY — not production code.

The idea in four lines:
- A secret value x is much longer than its public hash y = H(x), and is fresh randomness.
  Whoever finds *a* preimage of y, with whatever computing power, hits the owner's x with
  probability at most |outputs| / |inputs| (counting, no hardness assumption; see `guess_bound`).
- So a forged signature reveals values that differ from the owner's, and each differing pair is a
  collision of H: evidence anyone can check with two hash calls.
- A watcher is handed the real values of a few positions only. It cannot sign (it lacks the other
  positions), cannot object to an honest signature (it holds no second preimage), yet it can turn
  any forgery that touches its positions into that evidence without asking the owner.
- The signature is Lamport's: bit i of the message digest selects which of two values to reveal.
"""

from dataclasses import dataclass
import hashlib
from os import urandom

from .codec import blake2b_256, truncated_sha256


@dataclass(frozen=True)
class TripwireHash:
    alg_id: str
    hash_fn: object
    out_bytes: int
    secret_bytes: int
    positions: int  # one per message bit
    bits_fn: object  # message -> tuple of `positions` bits


def _sha256(data):
    return hashlib.sha256(data).digest()


def _sha3(data):
    return hashlib.sha3_256(data).digest()


def message_bits(hash_fn, positions=256):
    """Message bits taken with the algorithm's own hash. A second transaction with the same bits
    knocks an announce off without any signature, so a tripwire whose bits came from another hash
    family would rest on that family too."""
    def bits(message: bytes) -> tuple[int, ...]:
        digest = hash_fn(b"detent tripwire message\x00" + message)
        return tuple((byte >> shift) & 1 for byte in digest for shift in range(7, -1, -1))[:positions]
    return bits


# Real parameters: 512-bit secrets, 256-bit hashes, so a guess succeeds with probability 2^-256.
# The toys have 32-bit secrets and a 16-bit hash: they can be searched by brute force in tests, and
# a guess succeeds with probability about 2^-16. Each toy truncates a different hash, so breaking
# one says nothing about the next. toy16m also signs only 16 message bits, so that two messages
# with the same bits (which let a signature be reused) can be found by brute force.
ALGORITHMS = {
    "tripwire-sha256": TripwireHash("tripwire-sha256", _sha256, 32, 64, 256, message_bits(_sha256)),
    "tripwire-sha3": TripwireHash("tripwire-sha3", _sha3, 32, 64, 256, message_bits(_sha3)),
    "tripwire-blake2b": TripwireHash("tripwire-blake2b", blake2b_256, 32, 64, 256,
                                     message_bits(blake2b_256)),
    "tripwire-toy16": TripwireHash("tripwire-toy16", truncated_sha256(2), 2, 4, 256,
                                   message_bits(_sha256)),
    "tripwire-toy16b": TripwireHash("tripwire-toy16b", lambda data: _sha3(data)[:2], 2, 4, 256,
                                    message_bits(_sha3)),
    "tripwire-toy16c": TripwireHash("tripwire-toy16c", lambda data: blake2b_256(data)[:2], 2, 4, 256,
                                    message_bits(blake2b_256)),
    "tripwire-toy16m": TripwireHash("tripwire-toy16m", truncated_sha256(2), 2, 4, 16,
                                    message_bits(_sha256, 16)),
}


def bits(alg_id: str, message: bytes) -> tuple[int, ...]:
    return ALGORITHMS[alg_id].bits_fn(message)


def sizes(alg_id: str) -> tuple[int, int, int]:
    """(public, secret, signature) bytes."""
    alg = ALGORITHMS[alg_id]
    return (2 * alg.positions * alg.out_bytes, 2 * alg.positions * alg.secret_bytes,
            alg.positions * alg.secret_bytes)


def guess_bound(alg_id: str) -> tuple[int, int]:
    """(numerator, denominator) of the unconditional bound on matching one secret value."""
    alg = ALGORITHMS[alg_id]
    return 1 << (8 * alg.out_bytes), 1 << (8 * alg.secret_bytes)


def _slot(blob: bytes, width: int, position: int, bit: int) -> bytes:
    offset = (2 * position + bit) * width
    return blob[offset:offset + width]


def generate(alg_id: str, rng=urandom) -> tuple[bytes, bytes]:
    """(public, secret). The secret must be fresh randomness, never derived from a short seed:
    an unbounded attacker could recover a seed from many public keys and then sign as the owner."""
    alg = ALGORITHMS[alg_id]
    secret = rng(2 * alg.positions * alg.secret_bytes)
    public = b"".join(alg.hash_fn(secret[i:i + alg.secret_bytes])
                      for i in range(0, len(secret), alg.secret_bytes))
    return public, secret


def sign(alg_id: str, secret: bytes, message: bytes) -> bytes:
    alg = ALGORITHMS[alg_id]
    return b"".join(_slot(secret, alg.secret_bytes, position, bit)
                    for position, bit in enumerate(alg.bits_fn(message)))


def verify(alg_id: str, public: bytes, message: bytes, signature: bytes) -> bool:
    alg = ALGORITHMS[alg_id]
    public_bytes, _, signature_bytes = sizes(alg_id)
    if len(public) != public_bytes or len(signature) != signature_bytes:
        return False
    return all(
        alg.hash_fn(revealed(alg_id, signature, position))
        == _slot(public, alg.out_bytes, position, bit)
        for position, bit in enumerate(alg.bits_fn(message))
    )


def revealed(alg_id: str, signature: bytes, position: int) -> bytes:
    """The value a signature shows at a position (signatures hold one value per position)."""
    width = ALGORITHMS[alg_id].secret_bytes
    return signature[position * width:(position + 1) * width]


def public_slot(alg_id: str, public: bytes, slot: int) -> bytes:
    """Slot 2*position + bit of a public key: the hash of the value revealed when that bit is set."""
    width = ALGORITHMS[alg_id].out_bytes
    return public[slot * width:(slot + 1) * width]


def slot_hash(alg_id: str, value: bytes) -> bytes:
    return ALGORITHMS[alg_id].hash_fn(value)


@dataclass(frozen=True)
class WatchKey:
    """The real secret values of some positions. Not a signing key."""
    alg_id: str
    positions: tuple[tuple[int, bytes, bytes], ...]


def watch_key(alg_id: str, secret: bytes, positions) -> WatchKey:
    alg = ALGORITHMS[alg_id]
    width = alg.secret_bytes
    chosen = tuple(sorted(set(positions)))
    if not chosen or not all(type(p) is int and 0 <= p < alg.positions for p in chosen):
        raise ValueError("invalid watch positions")
    return WatchKey(alg_id, tuple((p, _slot(secret, width, p, 0), _slot(secret, width, p, 1))
                                 for p in chosen))


@dataclass(frozen=True)
class Collision:
    """Two different inputs of the tripwire hash with the same output."""
    alg_id: str
    first: bytes
    second: bytes


def is_collision(evidence: Collision) -> bool:
    alg = ALGORITHMS.get(evidence.alg_id)
    if alg is None:
        return False
    a, b = evidence.first, evidence.second
    return (type(a) is bytes and type(b) is bytes and len(a) == len(b) == alg.secret_bytes
            and a != b and alg.hash_fn(a) == alg.hash_fn(b))


def inspect(key: WatchKey, message: bytes, signature: bytes) -> tuple[tuple[int, Collision], ...]:
    """What a watcher does with a VALID signature it sees on the ledger: every watched position
    where the revealed value is not the owner's gives a collision. Empty means "consistent with
    the owner" (or the forger got those positions exactly right)."""
    chosen = bits(key.alg_id, message)
    found = []
    for position, zero, one in key.positions:
        real, shown = (one if chosen[position] else zero), revealed(key.alg_id, signature, position)
        evidence = Collision(key.alg_id, real, shown)
        if shown != real and is_collision(evidence):
            found.append((position, evidence))
    return tuple(found)


def evidence_binds(evidence: Collision, signature: bytes, position: int) -> bool:
    """A ledger rule would require the evidence to be about THIS spend: one side of the collision
    is the value the spend revealed at `position`."""
    if not is_collision(evidence) or not 0 <= position < ALGORITHMS[evidence.alg_id].positions:
        return False
    return revealed(evidence.alg_id, signature, position) in (evidence.first, evidence.second)


def is_message_collision(first: bytes, second: bytes, alg_id: str = "tripwire-sha256") -> bool:
    """The other way to reuse an honest signature: a different message with the same digest bits.
    Only someone who saw what was really signed (the owner, or a watcher shown the owner's
    announce) can show this pair."""
    return first != second and bits(alg_id, first) == bits(alg_id, second)
