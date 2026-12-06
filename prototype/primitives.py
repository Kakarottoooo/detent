"""Library signature adapters and DEMO ONLY — not production primitives."""

from dataclasses import dataclass
import importlib
from os import urandom

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pqcrypto import InvalidSignatureError

from . import tripwire
from .codec import blake2b_256, truncated_sha256


@dataclass(frozen=True)
class Algorithm:
    alg_id: str
    family: str
    public_bytes: int
    secret_bytes: int
    signature_max_bytes: int
    guards: tuple[str, ...] = ()


EC_ID = "ecdsa-secp256k1"
PQ_FAMILIES = {
    "ml-dsa-44": "LATTICE",
    "ml-dsa-65": "LATTICE",
    "slh-dsa-sha2-128s": "HASH_SHA2",
    "slh-dsa-sha2-192s": "HASH_SHA2",
    "slh-dsa-shake-128s": "HASH_KECCAK",
    "slh-dsa-shake-192s": "HASH_KECCAK",
    "ml-dsa-87": "LATTICE2",
    "slh-dsa-shake-256s": "HASH_KECCAK",
}
PQ = {name: importlib.import_module("pqcrypto.sign." + name.replace("-", "_"))
      for name in PQ_FAMILIES}

# DEMO ONLY — not production. Lamport secrets are independent 32-byte blocks.
LAMPORT = {
    "lamport-blake2b": (blake2b_256, 32),
    "lamport-toy16": (truncated_sha256(2), 2),
    "lamport-toy24": (truncated_sha256(3), 3),
    "lamport-toy32": (truncated_sha256(4), 4),
}
ALGORITHMS = {EC_ID: Algorithm(EC_ID, "EC", 33, 32, 72)}
for name, module in PQ.items():
    ALGORITHMS[name] = Algorithm(
        name, PQ_FAMILIES[name], module.PUBLIC_KEY_SIZE,
        module.SECRET_KEY_SIZE, module.SIGNATURE_SIZE,
    )
for name, (_, width) in LAMPORT.items():
    family = "HASH_BLAKE2" if name == "lamport-blake2b" else "TOY"
    guards = ("lamport-toy32",) if width in (2, 3) else ()
    ALGORITHMS[name] = Algorithm(name, family, 16 * width * width, 16 * width * 32,
                                 8 * width * 32, guards)

UPGRADE_ALGORITHMS = ("ml-dsa-87", "slh-dsa-shake-256s")
GENESIS_ALGORITHMS = tuple(
    name for name in ALGORITHMS
    if name not in UPGRADE_ALGORITHMS and ALGORITHMS[name].family != "TOY"
)
# Tripwire one-time keys (docs/07). Each toy truncates a different hash, so each gets its own toy
# family: breaking one must not make the next stage of a tripwire vault SUSPECT.
TRIPWIRE_FAMILIES = {
    "tripwire-sha256": "HASH_SHA2", "tripwire-sha3": "HASH_KECCAK", "tripwire-blake2b": "HASH_BLAKE2",
    "tripwire-toy16": "TOY_SHA2", "tripwire-toy16b": "TOY_KECCAK", "tripwire-toy16c": "TOY_BLAKE2",
    "tripwire-toy16m": "TOY_SHA2",
}
for name, family in TRIPWIRE_FAMILIES.items():
    public_bytes, secret_bytes, signature_bytes = tripwire.sizes(name)
    ALGORITHMS[name] = Algorithm(name, family, public_bytes, secret_bytes, signature_bytes)
# Not in GENESIS_ALGORITHMS: that would change the genesis registry, hence every existing chain id.
# A chain adds the real ones with an Upgrade; test chains get the toys at genesis.
TRIPWIRE_ALGORITHMS = ("tripwire-sha256", "tripwire-sha3", "tripwire-blake2b")
TOY_ALGORITHMS = (tuple(name for name in LAMPORT if ALGORITHMS[name].family == "TOY")
                  + tuple(name for name in TRIPWIRE_FAMILIES if name not in TRIPWIRE_ALGORITHMS))
ONE_TIME = frozenset(LAMPORT) | frozenset(TRIPWIRE_FAMILIES)  # consensus refuses a second use


def lamport_bits(hash_fn, message):
    for byte in hash_fn(message):
        for bit in range(7, -1, -1):
            yield (byte >> bit) & 1


def generate(alg_id: str) -> tuple[bytes, bytes]:
    if alg_id in TRIPWIRE_FAMILIES:
        return tripwire.generate(alg_id)
    if alg_id in PQ:
        return PQ[alg_id].keygen()
    if alg_id == EC_ID:
        key = ec.generate_private_key(ec.SECP256K1())
        public = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint,
        )
        return public, key.private_numbers().private_value.to_bytes(32, "big")
    hash_fn, width = LAMPORT[alg_id]
    secret = urandom(width * 16 * 32)
    public = b"".join(hash_fn(secret[i:i + 32]) for i in range(0, len(secret), 32))
    return public, secret


def sign(alg_id: str, secret: bytes, message: bytes) -> bytes:
    if alg_id in TRIPWIRE_FAMILIES:
        return tripwire.sign(alg_id, secret, message)
    if alg_id in PQ:
        return PQ[alg_id].sign(secret, message)
    if alg_id == EC_ID:
        key = ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256K1())
        return key.sign(message, ec.ECDSA(hashes.SHA256()))
    hash_fn, _ = LAMPORT[alg_id]
    chunks = []
    for index, bit in enumerate(lamport_bits(hash_fn, message)):
        offset = (2 * index + bit) * 32
        chunks.append(secret[offset:offset + 32])
    return b"".join(chunks)


def verify(alg_id: str, public: bytes, message: bytes, signature: bytes) -> bool:
    alg = ALGORITHMS[alg_id]
    if len(public) != alg.public_bytes:
        return False
    if len(signature) != alg.signature_max_bytes and alg_id != EC_ID:
        return False
    if len(signature) > alg.signature_max_bytes:
        return False
    if alg_id in TRIPWIRE_FAMILIES:
        return tripwire.verify(alg_id, public, message, signature)
    try:
        if alg_id in PQ:
            return PQ[alg_id].verify(public, message, signature) is None
        if alg_id == EC_ID:
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public)
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
    except (ValueError, InvalidSignature, InvalidSignatureError):
        return False
    hash_fn, width = LAMPORT[alg_id]
    for index, bit in enumerate(lamport_bits(hash_fn, message)):
        offset = (2 * index + bit) * width
        if hash_fn(signature[index * 32:(index + 1) * 32]) != public[offset:offset + width]:
            return False
    return True
