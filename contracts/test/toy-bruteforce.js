"use strict";
// TEST-ONLY brute force against the TOY tripwire (4-byte secrets, 2-byte hash = first 2 bytes of keccak256,
// 2-byte key commitment). This is a real exhaustive search on deliberately tiny parameters; nothing here says
// anything about real keccak256 or SHA-256.
const { keccak_256 } = require("@noble/hashes/sha3");
const { ethers } = require("ethers");

const TABLE_BITS = 20; // enumerate x = 0 .. 2^20 - 1 (about 16 preimages per 2-byte hash value)
let table = null;

function toyHash16(bytes4) {
  const h = keccak_256(bytes4);
  return (h[0] << 8) | h[1];
}

function buildTable() {
  if (table) return table;
  table = Array.from({ length: 65536 }, () => []);
  const buf = new Uint8Array(4);
  for (let x = 0; x < 1 << TABLE_BITS; x++) {
    buf[0] = (x >>> 24) & 255;
    buf[1] = (x >>> 16) & 255;
    buf[2] = (x >>> 8) & 255;
    buf[3] = x & 255;
    table[toyHash16(buf)].push(x);
  }
  return table;
}

const hex4 = (x) => ethers.toBeHex(x, 4);
const h16 = (hex2) => parseInt(hex2.slice(2, 6), 16);

/** Some 4-byte preimage of a 2-byte public value, different from every value in `avoid` (hex strings). */
function preimage(pub2, avoid = []) {
  const t = buildTable();
  const bad = new Set(avoid.map((a) => ethers.hexlify(a)));
  for (const x of t[h16(pub2)]) {
    const v = hex4(x);
    if (!bad.has(v)) return v;
  }
  throw new Error("no preimage in table");
}

/** Second preimage: a value different from x with the same toy hash. */
function secondPreimage(x) {
  const pub = ethers.dataSlice(ethers.keccak256(x), 0, 2);
  return preimage(pub, [x]);
}

const bitAt = (digest, i) => Number((BigInt(digest) >> BigInt(255 - i)) & 1n);

/**
 * Forge the revealed values for `digest` against the owner's PUBLIC values only, the way an attacker who can
 * invert the hash but never saw the secrets would: first preimage found for each needed public value.
 * `known` maps position -> value obtained some other way (a leaked watch key).
 */
function forgeRevealed(pubArray, digest, known = {}) {
  const out = [];
  for (let i = 0; i < 256; i++) {
    if (known[i] !== undefined) out.push(known[i]);
    else out.push(preimage(pubArray[2 * i + bitAt(digest, i)]));
  }
  return out;
}

/** Toy key commitment: first 2 bytes of keccak256(packed public values), left-aligned in bytes32. */
function toyCommit(pubArray) {
  return ethers.zeroPadBytes(ethers.dataSlice(ethers.keccak256(ethers.concat(pubArray)), 0, 2), 32);
}

/**
 * Commitment-collision forgery (veto type 2 scenario): starting from the attacker's own public array, vary the
 * UNREVEALED entries (they need no preimage) until the 2-byte commitment equals `target`.
 */
function forceCommitment(pubArray, digest, target) {
  const arr = [...pubArray];
  const free = [];
  for (let i = 0; i < 256 && free.length < 3; i++) free.push(2 * i + (1 - bitAt(digest, i)));
  const packed = ethers.getBytes(ethers.concat(arr));
  const want = h16(ethers.dataSlice(target, 0, 2));
  for (let a = 0; a < 65536; a++) {
    for (let b = 0; b < 256; b++) {
      packed[2 * free[0]] = a >> 8;
      packed[2 * free[0] + 1] = a & 255;
      packed[2 * free[1]] = b;
      const h = keccak_256(packed);
      if (((h[0] << 8) | h[1]) === want) {
        const res = [];
        for (let k = 0; k < 512; k++) res.push(ethers.hexlify(packed.slice(2 * k, 2 * k + 2)));
        return res;
      }
    }
  }
  throw new Error("commitment collision not found");
}

module.exports = { buildTable, preimage, secondPreimage, forgeRevealed, toyCommit, forceCommitment, bitAt };
