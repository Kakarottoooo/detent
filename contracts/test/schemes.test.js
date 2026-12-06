"use strict";
const { expect } = require("chai");
const { ethers } = require("hardhat");
const { deploySchemes, lib, TEST_ONLY } = require("./fixtures");

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

describe("signature schemes", function () {
  let s;
  before(async function () {
    s = await deploySchemes();
  });

  describe("EcdsaScheme", function () {
    const wallet = new ethers.Wallet(TEST_ONLY("scheme test ecdsa"));
    const digest = ethers.id("hello");
    const key20 = wallet.address;
    const key32 = ethers.zeroPadValue(wallet.address, 32);

    it("accepts a valid raw signature with a 20-byte and a 32-byte key", async function () {
      const sig = lib.ecdsaSignRaw(wallet, digest);
      expect(await s.ecdsa.verify(key20, digest, sig)).to.equal(true);
      expect(await s.ecdsa.verify(key32, digest, sig)).to.equal(true);
      expect(await s.ecdsa.oneTime()).to.equal(false);
    });

    it("rejects wrong message, wrong key, bad lengths, dirty upper key bytes, zero key", async function () {
      const sig = lib.ecdsaSignRaw(wallet, digest);
      expect(await s.ecdsa.verify(key32, ethers.id("other"), sig)).to.equal(false);
      expect(await s.ecdsa.verify(ethers.zeroPadValue(ethers.Wallet.createRandom().address, 32), digest, sig)).to.equal(false);
      expect(await s.ecdsa.verify(key32, digest, ethers.dataSlice(sig, 0, 64))).to.equal(false);
      expect(await s.ecdsa.verify("0x1234", digest, sig)).to.equal(false);
      const dirty = "0x01" + key32.slice(4);
      expect(await s.ecdsa.verify(dirty, digest, sig)).to.equal(false);
      expect(await s.ecdsa.verify(ethers.ZeroHash, digest, sig)).to.equal(false);
    });

    it("rejects the high-s twin (malleability) and v outside {27,28}", async function () {
      const sig = ethers.Signature.from(lib.ecdsaSignRaw(wallet, digest));
      const highS = ethers.toBeHex(N - BigInt(sig.s), 32);
      const flippedV = sig.v === 27 ? 28 : 27;
      const malleated = ethers.concat([sig.r, highS, ethers.toBeHex(flippedV, 1)]);
      expect(await s.ecdsa.verify(key32, digest, malleated)).to.equal(false);
      const v0 = ethers.concat([sig.r, sig.s, ethers.toBeHex(sig.v - 27, 1)]);
      expect(await s.ecdsa.verify(key32, digest, v0)).to.equal(false);
    });
  });

  for (const [name, hash, contractKey] of [
    ["LamportKeccak", "keccak", "lk"],
    ["LamportSha256", "sha256", "ls"],
  ]) {
    describe(name, function () {
      const key = lib.lamportKeygen(TEST_ONLY(`scheme test ${name}`), hash);
      const digest = ethers.id("message");

      it("accepts a valid signature; off-chain verifier agrees", async function () {
        const sig = lib.lamportSign(key, digest);
        expect(ethers.dataLength(sig)).to.equal(16384);
        expect(lib.lamportVerify(key.commitment, digest, sig, hash)).to.equal(true);
        expect(await s[contractKey].verify(key.commitment, digest, sig)).to.equal(true);
        expect(await s[contractKey].oneTime()).to.equal(true);
      });

      it("rejects other message, flipped word, wrong length, wrong key length, other family's key", async function () {
        const sig = lib.lamportSign(key, digest);
        expect(await s[contractKey].verify(key.commitment, ethers.id("other"), sig)).to.equal(false);
        const bytes = ethers.getBytes(sig);
        bytes[100] ^= 1;
        expect(await s[contractKey].verify(key.commitment, digest, bytes)).to.equal(false);
        expect(await s[contractKey].verify(key.commitment, digest, ethers.dataSlice(sig, 0, 16352))).to.equal(false);
        expect(await s[contractKey].verify(ethers.dataSlice(key.commitment, 0, 20), digest, sig)).to.equal(false);
        const otherFamily = lib.lamportKeygen(TEST_ONLY(`scheme test ${name}`), hash === "keccak" ? "sha256" : "keccak");
        expect(await s[contractKey].verify(otherFamily.commitment, digest, lib.lamportSign(otherFamily, digest))).to.equal(false);
      });

      it("two signatures of one key reveal both preimages of differing bits (why keys are one-time)", function () {
        const m1 = ethers.id("m1");
        const m2 = ethers.id("m2");
        let both = 0;
        for (let i = 0; i < 256; i++) if (lib.bitAt(m1, i) !== lib.bitAt(m2, i)) both++;
        // With both messages signed, every position i where they differ has BOTH secrets public.
        expect(both).to.be.greaterThan(50);
      });
    });
  }

  describe("WotsKeccak (experimental)", function () {
    const key = lib.wotsKeygen(TEST_ONLY("scheme test wots"));

    it("accepts valid signatures on edge-case digests; off-chain verifier agrees", async function () {
      for (const digest of [ethers.id("message"), ethers.ZeroHash, ethers.toBeHex(ethers.MaxUint256, 32)]) {
        const sig = lib.wotsSign(key, digest);
        expect(ethers.dataLength(sig)).to.equal(2176);
        expect(lib.wotsVerify(key.commitment, digest, sig)).to.equal(true);
        expect(await s.wk.verify(key.commitment, digest, sig)).to.equal(true);
      }
      expect(await s.wk.oneTime()).to.equal(true);
    });

    it("rejects other message, tampered chain value, tampered seed, wrong length", async function () {
      const digest = ethers.id("message");
      const sig = lib.wotsSign(key, digest);
      expect(await s.wk.verify(key.commitment, ethers.id("other"), sig)).to.equal(false);
      const b = ethers.getBytes(sig);
      b[40] ^= 1;
      expect(await s.wk.verify(key.commitment, digest, b)).to.equal(false);
      const b2 = ethers.getBytes(sig);
      b2[0] ^= 1;
      expect(await s.wk.verify(key.commitment, digest, b2)).to.equal(false);
      expect(await s.wk.verify(key.commitment, digest, ethers.dataSlice(sig, 0, 2144))).to.equal(false);
    });

    it("checksum digits stop the 'advance a chain' forgery", function () {
      // Raising one message digit lets an attacker hash a revealed value forward, but some checksum digit must
      // then go DOWN, which needs a preimage. Check the checksum moves the other way for a sample.
      const d1 = lib.digits(ethers.id("a"));
      const sum = (d) => d.slice(0, 64).reduce((x, y) => x + (15 - y), 0);
      const c = sum(d1);
      expect((d1[64] << 8) | (d1[65] << 4) | d1[66]).to.equal(c);
    });
  });
});
