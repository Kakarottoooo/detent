"use strict";
// Winternitz (w = 16) one-time signatures over keccak256 matching src/schemes/WotsKeccak.sol.
// EXPERIMENTAL: WOTS+-style tweakable hash, not RFC 8391 compatible, not independently reviewed.
const { ethers } = require("ethers");
const { u16 } = require("./hashes");

const W = 16;
const LEN1 = 64;
const LEN = 67;
const SK_LABEL = ethers.hexlify(ethers.toUtf8Bytes("Detent.wots.sk.v0"));
const SEED_LABEL = ethers.hexlify(ethers.toUtf8Bytes("Detent.wots.pubseed.v0"));

function F(pubSeed, i, j, x) {
  const tweak = ethers.toBeHex((BigInt(i) << 8n) | BigInt(j), 32);
  return ethers.keccak256(ethers.concat([pubSeed, tweak, x]));
}

function chain(pubSeed, i, x, from, to) {
  let v = x;
  for (let j = from; j < to; j++) v = F(pubSeed, i, j, v);
  return v;
}

function digits(messageHash) {
  const m = BigInt(messageHash);
  const d = [];
  let csum = 0;
  for (let i = 0; i < LEN1; i++) {
    const di = Number((m >> BigInt(252 - 4 * i)) & 15n);
    d.push(di);
    csum += W - 1 - di;
  }
  d.push((csum >> 8) & 15, (csum >> 4) & 15, csum & 15);
  return d;
}

function wotsKeygen(seed) {
  if (ethers.dataLength(seed) !== 32) throw new Error("seed must be 32 bytes");
  const pubSeed = ethers.keccak256(ethers.concat([SEED_LABEL, seed]));
  const sk = [];
  const ends = [];
  for (let i = 0; i < LEN; i++) {
    const s = ethers.keccak256(ethers.concat([SK_LABEL, seed, u16(i)]));
    sk.push(s);
    ends.push(chain(pubSeed, i, s, 0, W - 1));
  }
  const commitment = ethers.keccak256(ethers.concat([pubSeed, ...ends]));
  return { hash: "wots-keccak", pubSeed, sk, ends, commitment };
}

/** Returns the 2176-byte signature (pubSeed || 67 chain values) as hex. */
function wotsSign(key, messageHash) {
  const d = digits(messageHash);
  const vals = d.map((di, i) => chain(key.pubSeed, i, key.sk[i], 0, di));
  return ethers.concat([key.pubSeed, ...vals]);
}

function wotsVerify(commitment, messageHash, signature) {
  if (ethers.dataLength(signature) !== 2176) return false;
  const pubSeed = ethers.dataSlice(signature, 0, 32);
  const d = digits(messageHash);
  const ends = d.map((di, i) => chain(pubSeed, i, ethers.dataSlice(signature, 32 + 32 * i, 64 + 32 * i), di, W - 1));
  return ethers.keccak256(ethers.concat([pubSeed, ...ends])) === commitment;
}

module.exports = { wotsKeygen, wotsSign, wotsVerify, digits };
