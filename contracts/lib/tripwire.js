"use strict";
// Tripwire one-time signatures matching src/schemes/TripwireBase.sol (+ TripwireKeccak, TripwireSha256 and the
// TEST-ONLY TripwireToy), the vault's Merkle commitment to revealed values, watch keys and inspection.
//
// SECRETS MUST BE FRESH RANDOMNESS. Do NOT derive tripwire secrets from a seed, a passphrase or any short
// string. The whole point is that a forger with UNLIMITED computing power, who sees only public hashes, cannot
// guess the owner's 64-byte values (probability 2^-256 per position, by counting). If the 32 KiB of secrets
// came from, say, a 32-byte seed, such a forger could search the seed space against the public values,
// recover the seed, and then sign EXACTLY like the owner: no collision, no evidence, the tripwire is silent.
// So every key needs 512 * 64 bytes of independent randomness, and it must be backed up as such.
const crypto = require("crypto");
const { ethers } = require("ethers");

const PARAMS = {
  keccak: {
    name: "tripwire-keccak",
    S: 64,
    HB: 32,
    valueHash: (x) => ethers.keccak256(x),
    commit: (packed) => ethers.keccak256(packed),
  },
  sha256: {
    name: "tripwire-sha256",
    S: 64,
    HB: 32,
    valueHash: (x) => ethers.sha256(x),
    commit: (packed) => ethers.sha256(packed),
  },
  // TEST-ONLY toy: 4-byte secrets, 2-byte public values, 2-byte commitment (left-aligned in bytes32).
  toy: {
    name: "tripwire-toy",
    S: 4,
    HB: 2,
    valueHash: (x) => ethers.dataSlice(ethers.keccak256(x), 0, 2),
    commit: (packed) => ethers.zeroPadBytes(ethers.dataSlice(ethers.keccak256(packed), 0, 2), 32),
  },
};

function params(p) {
  const r = typeof p === "string" ? PARAMS[p] : p;
  if (!r) throw new Error(`unknown tripwire params ${p}`);
  return r;
}

const bitAt = (digest, i) => Number((BigInt(digest) >> BigInt(255 - i)) & 1n);

/**
 * @param p "keccak" | "sha256" | "toy"
 * @param randomBytes (n) => Uint8Array of n FRESH random bytes. Defaults to crypto.randomBytes.
 */
function tripwireKeygen(p, randomBytes = crypto.randomBytes) {
  const P = params(p);
  const raw = ethers.getBytes(ethers.hexlify(randomBytes(512 * P.S)));
  if (raw.length !== 512 * P.S) throw new Error("random source returned the wrong length");
  const secret = [];
  const pub = [];
  for (let k = 0; k < 512; k++) {
    const x = ethers.hexlify(raw.slice(k * P.S, (k + 1) * P.S));
    secret.push(x);
    pub.push(P.valueHash(x));
  }
  return fromParts(P, secret, pub);
}

/** Build a key object from explicit secret values (used by tests that construct keys by hand). */
function fromParts(p, secret, pub) {
  const P = params(p);
  const publicValues = ethers.concat(pub);
  return { params: P, secret, pub, publicValues, commitment: P.commit(publicValues) };
}

/** Signature = revealed values (256 * S bytes) || unrevealed public values (256 * HB bytes). */
function tripwireSign(key, digest) {
  const revealed = [];
  const others = [];
  for (let i = 0; i < 256; i++) {
    const bit = bitAt(digest, i);
    revealed.push(key.secret[2 * i + bit]);
    others.push(key.pub[2 * i + (1 - bit)]);
  }
  return ethers.concat([...revealed, ...others]);
}

/** Assemble a signature from chosen revealed values and public values (forgers in tests). */
function assembleSignature(p, digest, revealedValues, pubArray) {
  const others = [];
  for (let i = 0; i < 256; i++) others.push(pubArray[2 * i + (1 - bitAt(digest, i))]);
  return ethers.concat([...revealedValues, ...others]);
}

function revealedBlob(p, signature) {
  const P = params(p);
  return ethers.dataSlice(signature, 0, 256 * P.S);
}

function revealedValue(p, signature, position) {
  const P = params(p);
  return ethers.dataSlice(signature, position * P.S, (position + 1) * P.S);
}

function tripwireVerify(p, commitment, digest, signature) {
  const P = params(p);
  if (ethers.dataLength(signature) !== 256 * (P.S + P.HB)) return false;
  const pub = new Array(512);
  for (let i = 0; i < 256; i++) {
    const bit = bitAt(digest, i);
    pub[2 * i + bit] = P.valueHash(revealedValue(P, signature, i));
    const off = 256 * P.S + i * P.HB;
    pub[2 * i + (1 - bit)] = ethers.dataSlice(signature, off, off + P.HB);
  }
  return P.commit(ethers.concat(pub)) === commitment;
}

function isCollision(p, a, b) {
  const P = params(p);
  return (
    ethers.dataLength(a) === P.S &&
    ethers.dataLength(b) === P.S &&
    ethers.hexlify(a) !== ethers.hexlify(b) &&
    P.valueHash(a) === P.valueHash(b)
  );
}

// ---------------------------------------------------------------- Merkle commitment (src/TripwireMerkle.sol)

function merkleLeaves(p, blob) {
  const P = params(p);
  const leaves = [];
  for (let i = 0; i < 256; i++) {
    const v = ethers.dataSlice(blob, i * P.S, (i + 1) * P.S);
    leaves.push(ethers.keccak256(ethers.concat(["0x00", ethers.toBeHex(i, 2), v])));
  }
  return leaves;
}

const node = (l, r) => ethers.keccak256(ethers.concat(["0x01", l, r]));

function merkleLevels(p, blob) {
  const levels = [merkleLeaves(p, blob)];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let j = 0; j < prev.length / 2; j++) next.push(node(prev[2 * j], prev[2 * j + 1]));
    levels.push(next);
  }
  return levels;
}

function merkleRoot(p, blob) {
  const levels = merkleLevels(p, blob);
  return levels[levels.length - 1][0];
}

function merkleProof(p, blob, position) {
  const levels = merkleLevels(p, blob);
  const proof = [];
  let idx = position;
  for (let k = 0; k < 8; k++) {
    proof.push(levels[k][idx ^ 1]);
    idx >>= 1;
  }
  return proof;
}

// ---------------------------------------------------------------- watchers

/**
 * A watch key: the owner's real values (both bits) at a few positions, plus the full public values (not secret;
 * needed for the key-mismatch veto). It cannot sign: it lacks the other positions.
 */
function watchKey(key, positions) {
  const chosen = [...new Set(positions)].sort((a, b) => a - b);
  if (!chosen.length || !chosen.every((q) => Number.isInteger(q) && q >= 0 && q < 256)) {
    throw new Error("invalid watch positions");
  }
  return {
    params: key.params,
    commitment: key.commitment,
    publicValues: key.publicValues,
    positions: chosen.map((q) => ({ position: q, v0: key.secret[2 * q], v1: key.secret[2 * q + 1] })),
  };
}

/**
 * What a watcher does with a revealed blob it reads from a TripwireRevealed event (or from a signature):
 * every watched position where the revealed value is not the owner's but hashes the same is a collision.
 * Returns [{ position, x (owner's value), xStar (revealed value) }]. Empty = consistent with the owner.
 */
function inspect(wk, digest, blobOrSignature) {
  const P = wk.params;
  const found = [];
  for (const { position, v0, v1 } of wk.positions) {
    const real = bitAt(digest, position) ? v1 : v0;
    const shown = ethers.dataSlice(blobOrSignature, position * P.S, (position + 1) * P.S);
    if (shown !== real && isCollision(P, real, shown)) found.push({ position, x: real, xStar: shown });
  }
  return found;
}

/**
 * Key-mismatch check (anyone holding the owner's public values): positions where the revealed value does not
 * hash to the owner's public value selected by the digest. Non-empty only if the signature verified against a
 * DIFFERENT public key with the same commitment (a commitment collision).
 */
function keyMismatches(p, publicValues, digest, blob) {
  const P = params(p);
  const out = [];
  for (let i = 0; i < 256; i++) {
    const bit = bitAt(digest, i);
    const off = (2 * i + bit) * P.HB;
    const expected = ethers.dataSlice(publicValues, off, off + P.HB);
    const got = ethers.dataSlice(P.valueHash(ethers.dataSlice(blob, i * P.S, (i + 1) * P.S)), 0, P.HB);
    if (expected !== got) out.push(i);
  }
  return out;
}

/**
 * Pre-generated pool of tripwire keys for one vault slot (fresh randomness each). The owner must hand watchers
 * their watch keys for FUTURE keys too, since every announce consumes one key. sign() refuses to sign a second,
 * different message with the same key.
 */
class TripwireKeyPool {
  constructor(p, count, randomBytes = crypto.randomBytes) {
    this.params = params(p);
    this.keys = [];
    for (let k = 0; k < count; k++) this.keys.push(tripwireKeygen(this.params, randomBytes));
    this.index = 0;
    this.signed = new Map();
  }
  keyAt(k) {
    if (k >= this.keys.length) throw new Error("tripwire key pool exhausted");
    return this.keys[k];
  }
  current() {
    return this.keyAt(this.index).commitment;
  }
  next() {
    return this.keyAt(this.index + 1).commitment;
  }
  sign(digest) {
    const prev = this.signed.get(this.index);
    if (prev !== undefined && prev !== digest) throw new Error(`tripwire key #${this.index} already signed a different message`);
    this.signed.set(this.index, digest);
    return tripwireSign(this.keyAt(this.index), digest);
  }
  unsafeSignAt(k, digest) {
    return tripwireSign(this.keyAt(k), digest);
  }
  advance() {
    this.index += 1;
  }
}

module.exports = {
  TRIPWIRE_PARAMS: PARAMS,
  tripwireKeygen,
  tripwireFromParts: fromParts,
  tripwireSign,
  tripwireVerify,
  assembleSignature,
  revealedBlob,
  revealedValue,
  isCollision,
  merkleRoot,
  merkleProof,
  watchKey,
  inspect,
  keyMismatches,
  TripwireKeyPool,
};
