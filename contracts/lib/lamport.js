"use strict";
// Lamport one-time signatures matching src/schemes/LamportKeccak.sol and LamportSha256.sol.
//
// Key derivation uses the SAME hash family as the scheme (keccak for LamportKeccak, SHA-256 for
// LamportSha256). If the SHA-256 key were derived with keccak, a keccak preimage break could recover the seed
// from revealed preimages and forge the SHA-2 family too, which would collapse two families into one.
const { ethers } = require("ethers");
const { hashFn, u8, u16 } = require("./hashes");

const LABEL = ethers.hexlify(ethers.toUtf8Bytes("Detent.lamport.sk.v0"));

/** @param seed 32-byte hex secret seed. @param hash "keccak" | "sha256". */
function lamportKeygen(seed, hash) {
  const H = hashFn(hash);
  if (ethers.dataLength(seed) !== 32) throw new Error("seed must be 32 bytes");
  const sk = new Array(512);
  const pk = new Array(512);
  for (let i = 0; i < 256; i++) {
    for (let b = 0; b < 2; b++) {
      const s = H(ethers.concat([LABEL, seed, u16(i), u8(b)]));
      sk[2 * i + b] = s;
      pk[2 * i + b] = H(s);
    }
  }
  const commitment = H(ethers.concat(pk));
  return { hash, sk, pk, commitment };
}

function bitAt(messageHash, i) {
  const v = BigInt(messageHash);
  return Number((v >> BigInt(255 - i)) & 1n);
}

/** Returns the 16384-byte signature as a hex string. */
function lamportSign(key, messageHash) {
  const words = new Array(512);
  for (let i = 0; i < 256; i++) {
    const bit = bitAt(messageHash, i);
    words[2 * i + bit] = key.sk[2 * i + bit];
    words[2 * i + (1 - bit)] = key.pk[2 * i + (1 - bit)];
  }
  return ethers.concat(words);
}

/** Off-chain verifier with the same rules as the contract (used to cross-check). */
function lamportVerify(commitment, messageHash, signature, hash) {
  const H = hashFn(hash);
  if (ethers.dataLength(signature) !== 16384) return false;
  const words = [];
  for (let k = 0; k < 512; k++) words.push(ethers.dataSlice(signature, 32 * k, 32 * k + 32));
  for (let i = 0; i < 256; i++) {
    const p = 2 * i + bitAt(messageHash, i);
    words[p] = H(words[p]);
  }
  return H(ethers.concat(words)) === commitment;
}

/** Commitment from a list of 512 public values (used for canaries). */
function lamportCommitmentFromPublic(pk, hash) {
  return hashFn(hash)(ethers.concat(pk));
}

module.exports = { lamportKeygen, lamportSign, lamportVerify, lamportCommitmentFromPublic, bitAt };
