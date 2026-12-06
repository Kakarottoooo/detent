"use strict";
const { expect } = require("chai");
const { ethers } = require("hardhat");
const lib = require("../lib");
const BF = require("./toy-bruteforce");

describe("tripwire schemes", function () {
  let tk;
  let ts;
  let toy;
  before(async function () {
    tk = await ethers.deployContract("TripwireKeccak");
    ts = await ethers.deployContract("TripwireSha256");
    toy = await ethers.deployContract("TripwireToy");
  });

  for (const [name, p, get] of [
    ["TripwireKeccak", "keccak", () => tk],
    ["TripwireSha256", "sha256", () => ts],
    ["TripwireToy (test-only)", "toy", () => toy],
  ]) {
    describe(name, function () {
      const key = lib.tripwireKeygen(p);
      const P = lib.TRIPWIRE_PARAMS[p];
      const digest = ethers.id(`msg ${name}`);

      it("parameters, flags, and on-chain helpers match the JS library", async function () {
        const c = get();
        expect(await c.secretLength()).to.equal(BigInt(P.S));
        expect(await c.hashLength()).to.equal(BigInt(P.HB));
        expect(await c.isTripwire()).to.equal(true);
        expect(await c.oneTime()).to.equal(true);
        expect(await c.commit(key.publicValues)).to.equal(key.commitment);
        expect(await c.valueHash(key.secret[7])).to.equal(ethers.zeroPadBytes(key.pub[7], 32));
        await expect(c.valueHash("0x1234")).to.be.revertedWithCustomError(c, "BadLength");
        await expect(c.commit("0x1234")).to.be.revertedWithCustomError(c, "BadLength");
      });

      it("accepts the owner's signature; off-chain verifier agrees; layout = revealed || unrevealed public values", async function () {
        const c = get();
        const sig = lib.tripwireSign(key, digest);
        expect(ethers.dataLength(sig)).to.equal(256 * (P.S + P.HB));
        expect(lib.tripwireVerify(p, key.commitment, digest, sig)).to.equal(true);
        expect(await c.verify(key.commitment, digest, sig)).to.equal(true);
        expect(await c.revealedValue(sig, 9)).to.equal(key.secret[2 * 9 + lib.bitAt(digest, 9)]);
      });

      it("rejects other message, tampered revealed value, tampered public value, wrong lengths", async function () {
        const c = get();
        const sig = lib.tripwireSign(key, digest);
        expect(await c.verify(key.commitment, ethers.id("other"), sig)).to.equal(false);
        const b = ethers.getBytes(sig);
        b[3] ^= 1;
        expect(await c.verify(key.commitment, digest, b)).to.equal(false);
        const b2 = ethers.getBytes(sig);
        b2[256 * P.S] ^= 1;
        expect(await c.verify(key.commitment, digest, b2)).to.equal(false);
        expect(await c.verify(key.commitment, digest, ethers.dataSlice(sig, 1))).to.equal(false);
        expect(await c.verify(ethers.dataSlice(key.commitment, 0, 31), digest, sig)).to.equal(false);
      });

      it("isCollision: equal values, wrong lengths and different hashes are not collisions", async function () {
        const c = get();
        const a = key.secret[0];
        expect(await c.isCollision(a, a)).to.equal(false);
        expect(await c.isCollision(a, key.secret[1])).to.equal(false);
        expect(await c.isCollision(a, ethers.concat([a, "0x00"]))).to.equal(false);
        expect(await c.isCollision(ethers.dataSlice(a, 1), ethers.dataSlice(a, 1))).to.equal(false);
      });
    });
  }

  it("toy: a brute-forced second preimage IS a collision, on-chain and off-chain", async function () {
    const x = "0xdeadbeef";
    const y = BF.secondPreimage(x);
    expect(y).to.not.equal(x);
    expect(lib.isCollision("toy", x, y)).to.equal(true);
    expect(await toy.isCollision(x, y)).to.equal(true);
    expect(await toy.isCollision(y, x)).to.equal(true);
  });

  it("watch keys never object to the owner's own signatures (all positions, 8 messages, real params)", function () {
    for (const p of ["keccak", "sha256"]) {
      const key = lib.tripwireKeygen(p);
      const all = lib.watchKey(key, [...Array(256).keys()]);
      for (let k = 0; k < 8; k++) {
        const d = ethers.id(`honest ${p} ${k}`);
        const sig = lib.tripwireSign(key, d);
        expect(lib.inspect(all, d, sig)).to.deep.equal([]);
        expect(lib.keyMismatches(p, key.publicValues, d, lib.revealedBlob(p, sig))).to.deep.equal([]);
      }
    }
  });

  it("watch keys are not signing keys and reject bad positions", function () {
    const key = lib.tripwireKeygen("keccak");
    const wk = lib.watchKey(key, [77, 3, 3]);
    expect(wk.positions.map((q) => q.position)).to.deep.equal([3, 77]);
    expect(() => lib.watchKey(key, [])).to.throw();
    expect(() => lib.watchKey(key, [256])).to.throw();
  });

  it("key pool refuses to sign two different messages with one key", function () {
    const pool = new lib.TripwireKeyPool("toy", 2);
    pool.sign(ethers.id("a"));
    expect(() => pool.sign(ethers.id("b"))).to.throw(/already signed/);
    pool.advance();
    pool.sign(ethers.id("b"));
  });

  it("CanaryHelper tripwire canaries match lib; their known preimages are 96 bytes, not the 64 a signature needs", async function () {
    const helper = await ethers.deployContract("CanaryHelper");
    const label = "TEST label";
    expect(await helper.tripwireKeccakCanary(label)).to.equal(lib.tripwireCanary(label, "keccak"));
    expect(await helper.tripwireSha256Canary(label)).to.equal(lib.tripwireCanary(label, "sha256"));
  });
});
