"""Canary public keys that nobody holds a secret for.

A canary only works if no one can claim it without breaking the algorithm. A key pair made with the
normal key generator fails that test: whoever ran the generator can claim the whole bounty pool and
mark the algorithm BROKEN whenever they like. Here the PUBLIC key is the output of a hash of a
public string, so there is no secret to keep and anyone can recompute the key and check it.

Not a new idea: QCAP (ePrint 2026/618) does this for elliptic curves with a full protocol, and
the Geminis design note (2026) proposes canaries "derived from a public seed" in general. This
file is only a first working version for the algorithms the prototype uses.

What a claim against such a key proves, per family (this is the honest scope, see docs/05 §4):

- ecdsa-secp256k1: the key is a curve point whose discrete log nobody knows. A valid signature
  means discrete logs (or the message hash) are broken. This is the standard construction.
- slh-dsa-*: the key is (seed, root) with a root that no one built a tree for. A valid signature
  means the tweakable hash is broken (a path to a prescribed root). Covers the hash assumptions.
- lamport-*: the key is 512 prescribed hash outputs. A valid signature needs 256 preimages.
- ml-dsa-*: the key is (rho, t1) with t1 drawn from the hash, not computed as A*s1 + s2. A valid
  signature means forging without a key (the SelfTargetMSIS side of the security proof). It does
  NOT cover an attack that recovers secret keys from real public keys (the MLWE side): such an
  attack breaks every user's key and leaves this canary standing. A lattice canary that covers
  both needs a real key pair whose secret provably nobody knows; that is an open problem.
"""

from hashlib import shake_256

from cryptography.hazmat.primitives.asymmetric import ec

from .consensus import Canary, Key
from .primitives import ALGORITHMS, EC_ID

DOMAIN = b"Detent canary key v1"


def _stream(alg_id: str, tag: str, counter: int, size: int) -> bytes:
    parts = (DOMAIN, tag.encode("utf-8"), alg_id.encode("ascii"), counter.to_bytes(4, "big"))
    preimage = b"".join(len(part).to_bytes(2, "big") + part for part in parts)
    return shake_256(preimage).digest(size)


def derive_public(alg_id: str, tag: str) -> bytes:
    """Deterministic public key for (algorithm, tag); every byte is a hash output."""
    alg = ALGORITHMS[alg_id]
    if alg_id != EC_ID:
        return _stream(alg_id, tag, 0, alg.public_bytes)
    # Try-and-increment: the first hash output that is the x coordinate of a curve point.
    for counter in range(1 << 16):
        candidate = b"\x02" + _stream(alg_id, tag, counter, 32)
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), candidate)
        except ValueError:
            continue
        return candidate
    raise RuntimeError("no curve point found")  # probability about 2**-65536


def derive_canary(alg_id: str, tag: str) -> Canary:
    return Canary(Key(alg_id, derive_public(alg_id, tag)))


def derive_canaries(alg_ids, tag: str) -> tuple[Canary, ...]:
    return tuple(derive_canary(alg_id, tag) for alg_id in alg_ids)
