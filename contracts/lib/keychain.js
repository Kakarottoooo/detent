"use strict";
// Key chains for vault slots. One-time slots (Lamport, WOTS) derive key k from a master seed:
//   seed_k = H(label || master || slot || k)        with H in the SAME family as the scheme.
// The chain object also enforces the most important wallet-side rule for one-time keys: a key index may sign
// at most ONE message. Asking it to sign a different message with the same index throws. (Re-signing the very
// same digest is allowed; it reveals nothing new.) A real wallet must persist `signed` durably BEFORE it
// releases a signature, or a crash/restore can lead to signing twice.
const { ethers } = require("ethers");
const { hashFn, u32 } = require("./hashes");
const { lamportKeygen, lamportSign } = require("./lamport");
const { wotsKeygen, wotsSign } = require("./wots");

const LABEL = ethers.hexlify(ethers.toUtf8Bytes("Detent.keychain.v0"));

const SCHEMES = {
  "lamport-keccak": { hash: "keccak", keygen: (s) => lamportKeygen(s, "keccak"), sign: lamportSign },
  "lamport-sha256": { hash: "sha256", keygen: (s) => lamportKeygen(s, "sha256"), sign: lamportSign },
  "wots-keccak": { hash: "keccak", keygen: (s) => wotsKeygen(s), sign: wotsSign },
};

class OneTimeKeyChain {
  /** @param scheme "lamport-keccak" | "lamport-sha256" | "wots-keccak"; master: 32-byte hex; slot: string */
  constructor(scheme, master, slot) {
    const def = SCHEMES[scheme];
    if (!def) throw new Error(`unknown scheme ${scheme}`);
    this.scheme = scheme;
    this.def = def;
    this.master = master;
    this.slot = ethers.hexlify(ethers.toUtf8Bytes(slot));
    this.index = 0;
    this.cache = new Map();
    this.signed = new Map(); // index -> digest
  }

  keyAt(k) {
    if (!this.cache.has(k)) {
      const seed = hashFn(this.def.hash)(ethers.concat([LABEL, this.master, this.slot, u32(k)]));
      this.cache.set(k, this.def.keygen(seed));
    }
    return this.cache.get(k);
  }

  current() {
    return this.keyAt(this.index).commitment;
  }

  next() {
    return this.keyAt(this.index + 1).commitment;
  }

  /** Sign with the current key. Throws if this index already signed a different digest. */
  sign(digest) {
    return this.signAt(this.index, digest);
  }

  signAt(k, digest) {
    const prev = this.signed.get(k);
    if (prev !== undefined && prev !== digest) {
      throw new Error(`one-time key ${this.scheme}#${k} already signed a different message`);
    }
    this.signed.set(k, digest);
    return this.def.sign(this.keyAt(k), digest);
  }

  /** UNSAFE, for attack tests only: sign without the reuse guard. */
  unsafeSignAt(k, digest) {
    return this.def.sign(this.keyAt(k), digest);
  }

  /** Call after the action that installed next() was mined. */
  advance() {
    this.index += 1;
  }
}

/** ECDSA slot: key commitment = address left-padded to 32 bytes; signature = raw r||s||v over the digest. */
class EcdsaSlot {
  constructor(signingKey) {
    this.wallet = new ethers.Wallet(signingKey);
  }
  current() {
    return ethers.zeroPadValue(this.wallet.address, 32);
  }
  next() {
    return this.current();
  }
  sign(digest) {
    return ecdsaSignRaw(this.wallet, digest);
  }
  advance() {}
}

function ecdsaSignRaw(wallet, digest) {
  return wallet.signingKey.sign(digest).serialized; // 65 bytes, low-s, v in {27,28}
}

module.exports = { OneTimeKeyChain, EcdsaSlot, ecdsaSignRaw, SCHEMES };
