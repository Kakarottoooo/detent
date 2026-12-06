"use strict";
// Production canary keys derived from a PUBLIC label. Nobody knows a matching secret, so a valid canary
// signature is evidence that the scheme itself can be forged. Mirrors src/CanaryHelper.sol.
//
// ECDSA: we derive a secp256k1 POINT (try-and-increment hash-to-curve) and publish it. A hashed address alone
// would be useless as a canary: breaking ECDSA (Shor) needs the public key, and an address with no known public
// key could never be claimed even by someone who can break ECDSA.
const { ethers } = require("ethers");
const { hashFn, u32 } = require("./hashes");

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;

function modpow(b, e, m) {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const utf8 = (s) => ethers.hexlify(ethers.toUtf8Bytes(s));

function ecdsaCanary(label) {
  for (let counter = 0; ; counter++) {
    const x = BigInt(ethers.keccak256(ethers.concat([utf8("Detent.canary.ecdsa.v0"), utf8(label), u32(counter)])));
    if (x >= P) continue;
    const rhs = (((x * x) % P) * x + 7n) % P;
    let y = modpow(rhs, (P + 1n) / 4n, P);
    if ((y * y) % P !== rhs) continue;
    if (y & 1n) y = P - y;
    const xy = ethers.concat([ethers.toBeHex(x, 32), ethers.toBeHex(y, 32)]);
    const address = ethers.getAddress(ethers.dataSlice(ethers.keccak256(xy), 12));
    // Uncompressed SEC1 public key, so anyone can check it with standard tools.
    const publicKey = ethers.concat(["0x04", xy]);
    return { x, y, counter, address, publicKey, key32: ethers.zeroPadValue(address, 32) };
  }
}

// Hash-based canary values are H(base || uint256(index)): the only KNOWN preimage is 64 bytes, never the
// 32 bytes a Lamport verifier hashes or the 96 bytes a WOTS chain step hashes. (A naive H(prefix||label||i||b)
// is claimable by anyone when that string happens to be exactly 32 bytes; see test/registry.test.js.)
const word = (n) => ethers.toBeHex(n, 32);

function lamportCanaryPublic(label, hash) {
  const H = hashFn(hash);
  const base = H(ethers.concat([utf8("Detent.canary.lamport.v0"), utf8(label)]));
  const pk = [];
  for (let k = 0; k < 512; k++) pk.push(H(ethers.concat([base, word(k)])));
  return pk;
}

function lamportCanary(label, hash) {
  return hashFn(hash)(ethers.concat(lamportCanaryPublic(label, hash)));
}

function wotsKeccakCanary(label) {
  const base = ethers.keccak256(ethers.concat([utf8("Detent.canary.wots.v0"), utf8(label)]));
  const seed = ethers.keccak256(ethers.concat([base, ethers.toBeHex(ethers.MaxUint256, 32)]));
  const ends = [];
  for (let i = 0; i < 67; i++) ends.push(ethers.keccak256(ethers.concat([base, word(i)])));
  return ethers.keccak256(ethers.concat([seed, ...ends]));
}

// Tripwire verifiers hash 64-byte secrets, so a 64-byte known preimage (base || index) WOULD be a valid
// signature value. Tripwire canary values are H(base || index || 1): their known preimage is 96 bytes.
function tripwireCanary(label, hash) {
  const H = hashFn(hash);
  const base = H(ethers.concat([utf8("Detent.canary.tripwire.v0"), utf8(label)]));
  const pk = [];
  for (let k = 0; k < 512; k++) pk.push(H(ethers.concat([base, word(k), word(1)])));
  return H(ethers.concat(pk));
}

/** All production canaries for one label, in the registry's scheme order. */
function productionCanaries(label) {
  return {
    ecdsa: ecdsaCanary(label),
    lamportKeccak: lamportCanary(label, "keccak"),
    lamportSha256: lamportCanary(label, "sha256"),
    wotsKeccak: wotsKeccakCanary(label),
    tripwireKeccak: tripwireCanary(label, "keccak"),
    tripwireSha256: tripwireCanary(label, "sha256"),
  };
}

module.exports = { ecdsaCanary, lamportCanary, lamportCanaryPublic, wotsKeccakCanary, tripwireCanary, productionCanaries };
