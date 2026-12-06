"use strict";
// TripwireVault. "Forgeries" are produced ONLY against the TEST-ONLY TripwireToy scheme by real brute force
// (test/toy-bruteforce.js). Real keccak256 / SHA-256 are never claimed broken.
const { expect } = require("chai");
const { ethers } = require("hardhat");
const lib = require("../lib");
const F = require("./fixtures");
const TF = require("./tripwire-fixtures");
const BF = require("./toy-bruteforce");
const { keccak_256 } = require("@noble/hashes/sha3");
const { T, HOT_DELAY, COLD_DELAY } = TF;

const E = (n) => ethers.parseEther(String(n));
const rnd = () => ethers.Wallet.createRandom().address;

/** The thief holds the owner's ordinary hot keys and the PUBLIC tripwire values, never the tripwire secrets. */
async function thiefHotAnnounce(sys, vault, o, to, amount, sender, known = {}) {
  const tripKey = o.hotTrip.keyAt(o.hotTrip.index);
  const own = lib.tripwireKeygen("toy");
  const lam = lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
  const nextKeys = [o.hot0.current(), lam.commitment, own.commitment];
  const nonce = await vault.hotNonce();
  const digest = TF.tripDigest({ chainId: sys.chainId, vault: await vault.getAddress(), action: 1, nonce, to, amount, nextKeys });
  const revealed = BF.forgeRevealed(tripKey.pub, digest, known);
  const tripSig = lib.assembleSignature("toy", digest, revealed, tripKey.pub);
  const sigs = [o.hot0.sign(digest), o.hot1.unsafeSignAt(o.hot1.index, digest), tripSig];
  const receipt = await (await vault.connect(sender).announce(to, amount, nextKeys, sigs)).wait();
  return TF.announcedInfo(vault, receipt);
}

describe("TripwireVault", function () {
  let sys;
  let relayer;
  let thief;
  let watcher;
  let stranger;
  before(async function () {
    [, relayer, thief, watcher, stranger] = await ethers.getSigners();
    BF.buildTable();
  });
  beforeEach(async function () {
    sys = await TF.deployTripSystem();
  });

  // ================================================================ construction
  describe("construction", function () {
    it("stores the configuration; only signed / evidence actions mutate state", async function () {
      const o = TF.makeTripOwner();
      const { vault } = await TF.deployTripVault(sys, o);
      expect(await vault.hotTripScheme()).to.equal(BigInt(T.TK));
      expect(await vault.coldTripScheme()).to.equal(BigInt(T.TS));
      expect((await vault.keys())[2]).to.equal(o.hotTrip.current());
      const mutating = vault.interface.fragments
        .filter((f) => f.type === "function" && !["view", "pure"].includes(f.stateMutability))
        .map((f) => f.name)
        .sort();
      expect(mutating).to.deep.equal([
        "announce", "cancel", "coldAnnounce", "coldFinalize", "finalize", "migrate", "veto", "vetoDigestCollision", "vetoKeyMismatch", "vetoSecondSignature",
      ]);
    });

    it("reverts on invalid configurations", async function () {
      const Vf = await ethers.getContractFactory("TripwireVault");
      const o = TF.makeTripOwner();
      const dep = (over) => Vf.deploy(TF.tripConfig(sys, o, over));
      await expect(dep({ registry: stranger.address })).to.be.revertedWithCustomError(Vf, "BadRegistry");
      await expect(dep({ hotDelay: 60 })).to.be.revertedWithCustomError(Vf, "BadDelay");
      await expect(dep({ coldDelay: 400 * 86400 })).to.be.revertedWithCustomError(Vf, "BadDelay");
      await expect(dep({ hotSchemes: [T.ECDSA, T.LK, T.LS] })).to.be.revertedWithCustomError(Vf, "NotTripwireScheme").withArgs(T.LS);
      await expect(dep({ hotSchemes: [T.ECDSA, T.TK, T.TK] })).to.be.revertedWithCustomError(Vf, "TripwireNotAllowed").withArgs(T.TK);
      await expect(dep({ cancelScheme: T.TS })).to.be.revertedWithCustomError(Vf, "TripwireNotAllowed");
      await expect(dep({ coldSchemes: [T.LK, T.WK, T.TS] })).to.be.revertedWithCustomError(Vf, "FamilyClash");
      await expect(dep({ cancelScheme: T.LK })).to.be.revertedWithCustomError(Vf, "FamilyClash");
      await expect(dep({ coldKeys: [o.cold0.current(), o.cold1.current(), o.hotTrip.current()] })).to.be.revertedWithCustomError(Vf, "DuplicateKey");
      await expect(dep({ hotKeys: [o.hot0.current(), o.hot1.current(), ethers.ZeroHash] })).to.be.revertedWithCustomError(Vf, "ZeroKey").withArgs(2);
    });
  });

  // ================================================================ honest flows, real parameters
  describe("honest use (TripwireKeccak hot, TripwireSha256 cold)", function () {
    let o;
    let vault;
    let addr;
    beforeEach(async function () {
      o = TF.makeTripOwner();
      ({ vault, address: addr } = await TF.deployTripVault(sys, o));
    });

    it("announce stores the Merkle root of the revealed values and emits them; finalize pays", async function () {
      const to = rnd();
      const oldTrip = o.hotTrip.current();
      const info = await TF.hotAnnounce(sys, vault, o, to, E(1), relayer);
      expect(info.root).to.equal(lib.merkleRoot("keccak", info.blob));
      expect(info.tripKey).to.equal(oldTrip);
      const w = await vault.getWithdrawal(info.id);
      expect(w.tripRoot).to.equal(info.root);
      expect(w.digest).to.equal(info.digest);
      expect(w.kind).to.equal(1n);
      expect(await vault.retiredKey(oldTrip)).to.equal(true);
      expect((await vault.keys())[2]).to.equal(o.hotTrip.current());
      await F.increase(HOT_DELAY);
      await vault.connect(stranger).finalize(info.id);
      expect(await ethers.provider.getBalance(to)).to.equal(E(1));
    });

    it("no watcher can veto an honest announce: every position, both of the owner's values, real params", async function () {
      const key = o.hotTrip.keyAt(0);
      const info = await TF.hotAnnounce(sys, vault, o, rnd(), E(1));
      const all = lib.watchKey(key, [...Array(256).keys()]);
      expect(lib.inspect(all, info.digest, info.blob)).to.deep.equal([]);
      for (let p = 0; p < 256; p++) {
        const shown = lib.revealedValue("keccak", info.blob, p);
        const proof = lib.merkleProof("keccak", info.blob, p);
        for (const x of [key.secret[2 * p], key.secret[2 * p + 1]]) {
          await expect(vault.veto.staticCall(info.id, p, shown, proof, x)).to.be.revertedWithCustomError(vault, "NotACollision");
        }
      }
      // key-mismatch veto with the true public key finds nothing either
      for (const p of [0, 100, 255]) {
        await expect(
          vault.vetoKeyMismatch(info.id, key.publicValues, p, lib.revealedValue("keccak", info.blob, p), lib.merkleProof("keccak", info.blob, p)),
        ).to.be.revertedWithCustomError(vault, "NoMismatch");
      }
    });

    it("cold path is two-step: coldAnnounce -> cold-only at once -> coldFinalize after coldDelay installs next keys", async function () {
      const hot = await TF.hotAnnounce(sys, vault, o, rnd(), E(1));
      const to = rnd();
      const oldCold = (await vault.keys()).slice(4);
      const info = await TF.coldAnnounce(sys, vault, o, to, E(4));
      expect(await vault.coldOnly()).to.equal(true);
      expect(await vault.coldPending()).to.equal(true);
      expect((await vault.keys()).slice(4)).to.deep.equal(oldCold); // not yet rotated
      await F.increase(HOT_DELAY);
      await expect(vault.finalize(hot.id)).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
      await expect(vault.coldFinalize(info.id)).to.be.revertedWithCustomError(vault, "NotMature");
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, info.id, stranger);
      expect(await ethers.provider.getBalance(to)).to.equal(E(4));
      expect((await vault.keys()).slice(4)).to.deep.equal([o.cold0.current(), o.cold1.current(), o.coldTrip.current()]);
      for (const k of oldCold) expect(await vault.retiredKey(k)).to.equal(true);
      // a second cold round works
      const info2 = await TF.coldAnnounce(sys, vault, o, to, ethers.MaxUint256);
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, info2.id);
      expect(await ethers.provider.getBalance(addr)).to.equal(0n);
    });

    it("cold path reverts: second pending cold, zero address/amount, insufficient balance, bad signature, wrong kind", async function () {
      const info = await TF.coldAnnounce(sys, vault, o, rnd(), E(1));
      const s = await TF.signCold(sys, vault, o, rnd(), 1n, { unsafe: true });
      await expect(vault.coldAnnounce(rnd(), 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "ColdWithdrawalPending").withArgs(info.id);
      await expect(vault.finalize(info.id)).to.be.revertedWithCustomError(vault, "WrongKind");
      await expect(vault.cancel(info.id, ethers.ZeroHash, "0x")).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
      const o2 = TF.makeTripOwner();
      const { vault: v2 } = await TF.deployTripVault(sys, o2);
      const z = await TF.signCold(sys, v2, o2, ethers.ZeroAddress, 1n, { unsafe: true });
      await expect(v2.coldAnnounce(ethers.ZeroAddress, 1n, z.nextKeys, z.sigs)).to.be.revertedWithCustomError(v2, "ZeroAddress");
      const to = rnd();
      const big = await TF.signCold(sys, v2, o2, to, E(11), { unsafe: true });
      await expect(v2.coldAnnounce(to, E(11), big.nextKeys, big.sigs)).to.be.revertedWithCustomError(v2, "InsufficientBalance");
      const ok = await TF.signCold(sys, v2, o2, to, 1n, { unsafe: true });
      await expect(v2.coldAnnounce(to, 2n, ok.nextKeys, ok.sigs)).to.be.revertedWithCustomError(v2, "InvalidSignature").withArgs(4);
      const badTrip = [ok.sigs[0], ok.sigs[1], lib.tripwireSign(lib.tripwireKeygen("sha256"), ok.digest)];
      await expect(v2.coldAnnounce(to, 1n, ok.nextKeys, badTrip)).to.be.revertedWithCustomError(v2, "InvalidSignature").withArgs(6);
      await expect(v2.coldFinalize(0)).to.be.revertedWithCustomError(v2, "NotPending");
    });

    it("hot announce reverts on a bad tripwire signature or tripwire key not rotated", async function () {
      const to = rnd();
      const s = await TF.signHot(sys, vault, o, to, 1n, { unsafe: true });
      const wrong = lib.tripwireSign(lib.tripwireKeygen("keccak"), s.digest);
      await expect(vault.announce(to, 1n, s.nextKeys, [s.sigs[0], s.sigs[1], wrong])).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(2);
      const nk = [o.hot0.current(), o.hot1.next(), o.hotTrip.current()];
      const t = await TF.signHot(sys, vault, o, to, 1n, { unsafe: true, nextKeys: nk });
      await expect(vault.announce(to, 1n, nk, t.sigs)).to.be.revertedWithCustomError(vault, "KeyNotRotated").withArgs(2);
    });

    it("coldFinalize: a rejecting recipient does not block the cold slot (PaymentFailed, funds stay, keys rotate)", async function () {
      const bad = await (await ethers.deployContract("RevertingRecipient")).getAddress();
      const info = await TF.coldAnnounce(sys, vault, o, bad, E(2));
      await F.increase(COLD_DELAY);
      const r = await TF.coldFinalize(vault, o, info.id);
      expect(TF.parse(vault, r, "PaymentFailed").length).to.equal(1);
      expect(await ethers.provider.getBalance(addr)).to.equal(E(10));
      expect(await vault.coldPending()).to.equal(false);
      expect((await vault.keys())[4]).to.equal(o.cold0.current());
    });

    it("coldFinalize: a relayer starving the payment of gas cannot burn the withdrawal", async function () {
      // receive() re-calls itself until gas runs out: a gas-hungry recipient, the worst case for starvation
      const sink = await ethers.deployContract("ReentrantCaller");
      await sink.setCall(await sink.getAddress(), "0x");
      const info = await TF.coldAnnounce(sys, vault, o, await sink.getAddress(), E(1));
      await F.increase(COLD_DELAY);
      // Property: for EVERY gas limit, either the tx reverts (withdrawal stays pending) or the recipient is paid.
      // Never "consumed but unpaid because the relayer gave too little gas".
      const est = await vault.coldFinalize.estimateGas(info.id);
      const sinkAddr = await sink.getAddress();
      let reverted = 0;
      let paid = 0;
      for (let g = est; g > 30000n; g -= 10000n) {
        const snap = await ethers.provider.send("evm_snapshot", []);
        try {
          const r = await (await vault.coldFinalize(info.id, { gasLimit: g })).wait();
          expect(TF.parse(vault, r, "PaymentFailed").length).to.equal(0);
          expect(await ethers.provider.getBalance(sinkAddr)).to.equal(E(1));
          paid++;
        } catch (err) {
          if (err.name === "AssertionError") throw err;
          expect((await vault.getWithdrawal(info.id)).status).to.equal(1n);
          reverted++;
        }
        await ethers.provider.send("evm_revert", [snap]);
      }
      console.log(`      [gas sweep] estimate ${est}: ${paid} limits paid, ${reverted} reverted, 0 burned`);
      expect(reverted).to.be.greaterThan(0);
      expect(paid).to.be.greaterThan(0);
      await vault.coldFinalize(info.id);
      expect(await ethers.provider.getBalance(await sink.getAddress())).to.equal(E(1));
    });

    it("digest-collision veto refuses non-collisions (the positive case needs a keccak collision: not testable)", async function () {
      const to = rnd();
      const s = await TF.signHot(sys, vault, o, to, E(1));
      await vault.announce(to, E(1), s.nextKeys, s.sigs);
      await expect(vault.vetoDigestCollision(0, to, E(1), s.nextKeys)).to.be.revertedWithCustomError(vault, "NoDigestCollision");
      await expect(vault.vetoDigestCollision(0, to, E(2), s.nextKeys)).to.be.revertedWithCustomError(vault, "NoDigestCollision");
    });

    it("second-signature veto refuses everything a party that cannot forge the tripwire can build, against an HONEST pending announce", async function () {
      const to = rnd();
      const s = await TF.signHot(sys, vault, o, to, E(1));
      await vault.announce(to, E(1), s.nextKeys, s.sigs);
      const own = s.sigs[2];
      const NS = "NoSecondSignature";
      // (a) the same parameters with the owner's own signature
      await expect(vault.vetoSecondSignature(0, to, E(1), s.nextKeys, own)).to.be.revertedWithCustomError(vault, NS);
      // (b) different parameters with the owner's signature (to, amount, or one next key changed)
      const to2 = rnd();
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, own)).to.be.revertedWithCustomError(vault, NS);
      await expect(vault.vetoSecondSignature(0, to, E(2), s.nextKeys, own)).to.be.revertedWithCustomError(vault, NS);
      await expect(vault.vetoSecondSignature(0, to, E(1), [s.nextKeys[0], s.nextKeys[1], ethers.id("x")], own)).to.be.revertedWithCustomError(vault, NS);
      // (c) different parameters with garbage, a signature under a stranger's tripwire key, or under the owner's NEXT key
      const d2 = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 1, nonce: 0n, to: to2, amount: E(1), nextKeys: s.nextKeys });
      const garbage = ethers.hexlify(ethers.randomBytes(ethers.dataLength(own)));
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, garbage)).to.be.revertedWithCustomError(vault, NS);
      const strangerSig = lib.tripwireSign(lib.tripwireKeygen("keccak"), d2);
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, strangerSig)).to.be.revertedWithCustomError(vault, NS);
      const nextKeySig = o.hotTrip.unsafeSignAt(1, d2);
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, nextKeySig)).to.be.revertedWithCustomError(vault, NS);
      // ... or the owner's own key on the same parameters but another nonce or the cold action
      const dNonce = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 1, nonce: 1n, to: to2, amount: E(1), nextKeys: s.nextKeys });
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, o.hotTrip.unsafeSignAt(0, dNonce))).to.be.revertedWithCustomError(vault, NS);
      const dCold = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 3, nonce: 0n, to: to2, amount: E(1), nextKeys: s.nextKeys });
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, o.hotTrip.unsafeSignAt(0, dCold))).to.be.revertedWithCustomError(vault, NS);
      // (d) wrong lengths
      for (const bad of ["0x", ethers.dataSlice(own, 0, ethers.dataLength(own) - 1), ethers.concat([own, "0x00"]), lib.revealedBlob("keccak", own)]) {
        await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, bad)).to.be.revertedWithCustomError(vault, NS);
      }
      // unknown id; finalized id
      await expect(vault.vetoSecondSignature(99, to2, E(1), s.nextKeys, own)).to.be.revertedWithCustomError(vault, "NotPending");
      await F.increase(HOT_DELAY);
      await vault.finalize(0);
      expect(await ethers.provider.getBalance(to)).to.equal(E(1));
      await expect(vault.vetoSecondSignature(0, to2, E(1), s.nextKeys, nextKeySig)).to.be.revertedWithCustomError(vault, "NotPending");
    });
  });

  // ================================================================ thief scenarios, toy tripwire
  describe("thief with ALL ordinary hot keys, forging the TOY tripwire by brute force", function () {
    let o;
    let vault;
    let addr;
    beforeEach(async function () {
      o = TF.makeTripOwner({ hotTrip: "toy" });
      ({ vault, address: addr } = await TF.deployTripVault(sys, o));
    });

    it("forged announce verifies; a watcher with 2 positions vetoes; funds end up safe; registry pays the committed payee", async function () {
      const key = o.hotTrip.keyAt(0);
      const wk = lib.watchKey(key, [10, 200]);
      const forged = await thiefHotAnnounce(sys, vault, o, thief.address, E(10), thief);
      const found = lib.inspect(wk, forged.digest, forged.blob);
      expect(found.length).to.be.greaterThan(0);
      const c = found[0];
      // watcher commits to the collision for the bounty FIRST (one block), then vetoes and reveals
      await sys.registry.connect(watcher).fund(T.TOY, { value: E(1) });
      const commitment = await sys.registry.collisionCommitment(T.TOY, c.x, c.xStar, watcher.address);
      await sys.registry.connect(watcher).commitCollision(commitment);
      await expect(vault.connect(watcher).veto(...TF.vetoArgs("toy", forged, c)))
        .to.emit(vault, "Vetoed")
        .withArgs(forged.id, 1, c.position, watcher.address);
      expect((await vault.getWithdrawal(forged.id)).status).to.equal(4n);
      expect(await vault.coldOnly()).to.equal(true);
      await F.increase(HOT_DELAY);
      await expect(vault.finalize(forged.id)).to.be.revertedWithCustomError(vault, "NotPending");
      // owner recovers through the cold path
      const safe = rnd();
      const info = await TF.coldAnnounce(sys, vault, o, safe, ethers.MaxUint256);
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, info.id);
      expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
      // bounty
      await expect(sys.registry.reportCollision(T.TOY, c.x, c.xStar, watcher.address)).to.emit(sys.registry, "SchemeBroken");
      expect(await sys.registry.isActive(T.TOY)).to.equal(false);
      await ethers.provider.send("hardhat_mine", ["0x40"]);
      const before = await ethers.provider.getBalance(watcher.address);
      await sys.registry.connect(stranger).payCollisionBounty(T.TOY);
      expect(await ethers.provider.getBalance(watcher.address)).to.equal(before + E(1));
    });

    it("NO watcher online -> the forged announce matures and the thief takes the funds (expected loss)", async function () {
      const before = await ethers.provider.getBalance(thief.address);
      const forged = await thiefHotAnnounce(sys, vault, o, thief.address, E(10), stranger);
      await F.increase(HOT_DELAY);
      await vault.connect(stranger).finalize(forged.id);
      expect(await ethers.provider.getBalance(thief.address)).to.equal(before + E(10));
      expect(await ethers.provider.getBalance(addr)).to.equal(0n);
    });

    it("a watcher whose values leaked to the thief sees nothing; another watcher still vetoes", async function () {
      const key = o.hotTrip.keyAt(0);
      const leaked = lib.watchKey(key, [5, 6, 7]);
      const honest = lib.watchKey(key, [100, 101]);
      // the thief uses the leaked real values at the leaked positions (it holds both bits there)
      const forged = await (async () => {
        const tripKey = o.hotTrip.keyAt(0);
        const own = lib.tripwireKeygen("toy");
        const lam = lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
        const nk = [o.hot0.current(), lam.commitment, own.commitment];
        const digest = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 1, nonce: 0n, to: thief.address, amount: E(10), nextKeys: nk });
        const known = {};
        for (const q of leaked.positions) known[q.position] = BF.bitAt(digest, q.position) ? q.v1 : q.v0;
        const revealed = BF.forgeRevealed(tripKey.pub, digest, known);
        const sig = lib.assembleSignature("toy", digest, revealed, tripKey.pub);
        const r = await (await vault.connect(thief).announce(thief.address, E(10), nk, [o.hot0.sign(digest), o.hot1.unsafeSignAt(0, digest), sig])).wait();
        return TF.announcedInfo(vault, r);
      })();
      expect(lib.inspect(leaked, forged.digest, forged.blob)).to.deep.equal([]);
      const found = lib.inspect(honest, forged.digest, forged.blob);
      expect(found.length).to.be.greaterThan(0);
      await vault.connect(watcher).veto(...TF.vetoArgs("toy", forged, found[0]));
      expect(await vault.coldOnly()).to.equal(true);
    });

    it("veto rejects: non-collision, equal values, wrong length, unrelated collision, wrong position, wrong blob, after finalize, twice", async function () {
      const key = o.hotTrip.keyAt(0);
      const forged = await thiefHotAnnounce(sys, vault, o, thief.address, E(1), thief);
      const c = lib.inspect(lib.watchKey(key, [...Array(256).keys()]), forged.digest, forged.blob)[0];
      const P = "toy";
      const proof = lib.merkleProof(P, forged.blob, c.position);
      // non-collision: a random 4-byte value
      await expect(vault.veto(forged.id, c.position, c.xStar, proof, "0x01020304")).to.be.revertedWithCustomError(vault, "NotACollision");
      // equal values
      await expect(vault.veto(forged.id, c.position, c.xStar, proof, c.xStar)).to.be.revertedWithCustomError(vault, "NotACollision");
      // wrong length
      await expect(vault.veto(forged.id, c.position, c.xStar, proof, ethers.concat([c.x, "0x00"]))).to.be.revertedWithCustomError(vault, "NotACollision");
      // a valid toy collision unrelated to this withdrawal: claim it was revealed -> proof fails
      const a = "0x00abcdef";
      const b = BF.secondPreimage(a);
      await expect(vault.veto(forged.id, c.position, a, proof, b)).to.be.revertedWithCustomError(vault, "InvalidRevealProof");
      // ... or pair the real revealed value with an unrelated collision partner
      await expect(vault.veto(forged.id, c.position, c.xStar, proof, b)).to.be.revertedWithCustomError(vault, "NotACollision");
      // wrong position
      const other = (c.position + 1) % 256;
      await expect(vault.veto(forged.id, other, c.xStar, proof, c.x)).to.be.revertedWithCustomError(vault, "InvalidRevealProof");
      await expect(vault.veto(forged.id, 256, c.xStar, proof, c.x)).to.be.revertedWithCustomError(vault, "InvalidRevealProof");
      // wrong blob: proof computed from a tampered blob
      const tampered = ethers.getBytes(forged.blob);
      tampered[(c.position ^ 1) * 4] ^= 1;
      await expect(vault.veto(forged.id, c.position, c.xStar, lib.merkleProof(P, tampered, c.position), c.x)).to.be.revertedWithCustomError(vault, "InvalidRevealProof");
      await expect(vault.veto(forged.id, c.position, c.xStar, proof.slice(0, 7), c.x)).to.be.revertedWithCustomError(vault, "InvalidRevealProof");
      // unknown id
      await expect(vault.veto(99, c.position, c.xStar, proof, c.x)).to.be.revertedWithCustomError(vault, "NotPending");
      // twice
      await vault.veto(forged.id, c.position, c.xStar, proof, c.x);
      await expect(vault.veto(forged.id, c.position, c.xStar, proof, c.x)).to.be.revertedWithCustomError(vault, "NotPending");
    });

    it("veto after finalize fails (too late: the stolen funds are gone)", async function () {
      const key = o.hotTrip.keyAt(0);
      const forged = await thiefHotAnnounce(sys, vault, o, thief.address, E(1), thief);
      const c = lib.inspect(lib.watchKey(key, [...Array(256).keys()]), forged.digest, forged.blob)[0];
      await F.increase(HOT_DELAY);
      await vault.finalize(forged.id);
      await expect(vault.veto(...TF.vetoArgs("toy", forged, c))).to.be.revertedWithCustomError(vault, "NotPending");
    });

    it("UNBOUNDED GRIEFER (liveness cost): a brute-forced second preimage vetoes an HONEST announce; funds stay recoverable via cold", async function () {
      const info = await TF.hotAnnounce(sys, vault, o, rnd(), E(1));
      const p = 42;
      const xStar = lib.revealedValue("toy", info.blob, p);
      const fake = BF.secondPreimage(xStar);
      await vault.connect(stranger).veto(info.id, p, xStar, lib.merkleProof("toy", info.blob, p), fake);
      expect((await vault.getWithdrawal(info.id)).status).to.equal(4n);
      expect(await vault.coldOnly()).to.equal(true); // frozen hot path: the expected price of liveness
      const safe = rnd();
      const c = await TF.coldAnnounce(sys, vault, o, safe, ethers.MaxUint256);
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, c.id);
      expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
    });

    it("key-mismatch veto: a forger who builds ANOTHER public key with the same (toy) commitment leaves no value collision, but anyone holding the owner's public key vetoes", async function () {
      const key = o.hotTrip.keyAt(0);
      const own = lib.tripwireKeygen("toy");
      const lam = lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
      const nk = [o.hot0.current(), lam.commitment, own.commitment];
      const digest = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 1, nonce: 0n, to: thief.address, amount: E(10), nextKeys: nk });
      const fakeKey = lib.tripwireKeygen("toy");
      const fakePub = BF.forceCommitment(fakeKey.pub, digest, key.commitment);
      expect(BF.toyCommit(fakePub)).to.equal(key.commitment);
      const revealed = [];
      for (let i = 0; i < 256; i++) revealed.push(fakeKey.secret[2 * i + BF.bitAt(digest, i)]);
      const sig = lib.assembleSignature("toy", digest, revealed, fakePub);
      const r = await (await vault.connect(thief).announce(thief.address, E(10), nk, [o.hot0.sign(digest), o.hot1.unsafeSignAt(0, digest), sig])).wait();
      const forged = TF.announcedInfo(vault, r);
      const mism = lib.keyMismatches("toy", key.publicValues, digest, forged.blob);
      expect(mism.length).to.be.greaterThan(200);
      const p = mism[0];
      // a wrong public key is rejected
      await expect(
        vault.vetoKeyMismatch(forged.id, fakeKey.publicValues, p, lib.revealedValue("toy", forged.blob, p), lib.merkleProof("toy", forged.blob, p)),
      ).to.be.revertedWithCustomError(vault, "BadPublicKey");
      await expect(
        vault.connect(stranger).vetoKeyMismatch(forged.id, key.publicValues, p, lib.revealedValue("toy", forged.blob, p), lib.merkleProof("toy", forged.blob, p)),
      )
        .to.emit(vault, "Vetoed")
        .withArgs(forged.id, 2, p, stranger.address);
      expect(await vault.coldOnly()).to.equal(true);
    });

    it("FRONT-RUN WITH THE OWNER'S PUBLIC SIGNATURE: digest differs only where no watcher looks -> no value collision; vetoSecondSignature stops it", async function () {
      // The owner signs a real announce and broadcasts it; it is in the mempool, not mined. Its tripwire signature is
      // now public. The thief front-runs with its own `to` and reuses the owner's revealed values wherever its digest
      // has the same bit as the owner's, inverting the toy hash only at the positions where the bits differ.
      // Ordinary hot signatures: SIMULATED break via the fixtures (thief holds the ECDSA key, signs Lamport twice).
      const key = o.hotTrip.keyAt(0);
      const safe = rnd();
      const own = await TF.signHot(sys, vault, o, safe, E(1)); // owner's signed, not-yet-mined announce
      const ownDigest = own.digest;
      const ownRevealed = [];
      for (let i = 0; i < 256; i++) ownRevealed.push(lib.revealedValue("toy", own.sigs[2], i));

      // REAL brute force (the digest is real keccak256, nothing simulated): search the thief's last next-key word
      // (nextKeys[2], 32 bytes the thief chooses freely) until the thief's digest has the SAME bit as the owner's
      // digest at all 16 watched positions W. About 2^16 keccak calls. The limit case of the gap, "differs in exactly
      // ONE bit", would need a 255-bit keccak near-collision: not brute-forceable, not claimed. The mechanism is the
      // same: a watcher only sees a collision at a position where the two digests differ.
      const W = [7, 23, 40, 58, 77, 91, 110, 128, 139, 155, 170, 188, 201, 219, 236, 250];
      const lam = lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
      const coder = ethers.AbiCoder.defaultAbiCoder();
      const enc = ethers.getBytes(
        coder.encode(
          ["bytes32", "uint256", "address", "uint8", "uint256", "address", "uint256", "bytes32", "bytes32", "bytes32"],
          [ethers.id("Detent.TripwireVault.v0"), sys.chainId, addr, 1, 0n, thief.address, E(10), o.hot0.current(), lam.commitment, ethers.hexlify(ethers.randomBytes(32))],
        ),
      );
      const bit = (h, i) => (h[i >> 3] >> (7 - (i & 7))) & 1;
      const ownBytes = ethers.getBytes(ownDigest);
      let tries = 0;
      for (;;) {
        tries++;
        enc[316] = (tries >>> 24) & 255;
        enc[317] = (tries >>> 16) & 255;
        enc[318] = (tries >>> 8) & 255;
        enc[319] = tries & 255;
        const h = keccak_256(enc);
        if (W.every((i) => bit(h, i) === bit(ownBytes, i))) break;
      }
      const nk = [o.hot0.current(), lam.commitment, ethers.hexlify(enc.slice(288, 320))];
      const digest = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 1, nonce: 0n, to: thief.address, amount: E(10), nextKeys: nk });
      const flipped = [...Array(256).keys()].filter((i) => BF.bitAt(digest, i) !== BF.bitAt(ownDigest, i));
      const agree = [...Array(256).keys()].filter((i) => BF.bitAt(digest, i) === BF.bitAt(ownDigest, i));
      console.log(`      [front-run search] ${tries} tries; digests differ at ${flipped.length} of 256 positions, none in W`);
      expect(flipped.some((i) => W.includes(i))).to.equal(false);

      const revealed = [];
      for (let i = 0; i < 256; i++) revealed.push(agree.includes(i) ? ownRevealed[i] : BF.preimage(key.pub[2 * i + BF.bitAt(digest, i)]));
      const tripSig = lib.assembleSignature("toy", digest, revealed, key.pub);
      const r = await (await vault.connect(thief).announce(thief.address, E(10), nk, [o.hot0.sign(digest), o.hot1.unsafeSignAt(0, digest), tripSig])).wait();
      const forged = TF.announcedInfo(vault, r);
      // the owner's transaction now fails (nonce consumed, keys rotated)
      await expect(vault.announce(safe, E(1), own.nextKeys, own.sigs)).to.be.reverted;

      // Watcher A holds the 16 positions W; watcher B holds EVERY position where the digests agree (all but the
      // flipped ones) AND knows the owner's transaction. Neither has a value collision.
      for (const wk of [lib.watchKey(key, W), lib.watchKey(key, agree)]) {
        expect(lib.inspect(wk, forged.digest, forged.blob)).to.deep.equal([]);
        for (const { position: p, v0, v1 } of wk.positions.slice(0, 4)) {
          const shown = lib.revealedValue("toy", forged.blob, p);
          for (const x of [v0, v1]) {
            await expect(vault.veto(forged.id, p, shown, lib.merkleProof("toy", forged.blob, p), x)).to.be.revertedWithCustomError(vault, "NotACollision");
          }
        }
      }
      // the owner's full public key gives no key mismatch (the thief used the owner's key), and the digests differ
      await expect(
        vault.vetoKeyMismatch(forged.id, key.publicValues, W[0], lib.revealedValue("toy", forged.blob, W[0]), lib.merkleProof("toy", forged.blob, W[0])),
      ).to.be.revertedWithCustomError(vault, "NoMismatch");
      await expect(vault.vetoDigestCollision(forged.id, safe, E(1), own.nextKeys)).to.be.revertedWithCustomError(vault, "NoDigestCollision");

      // Without a further veto the withdrawal finalizes to the thief.
      const snap = await ethers.provider.send("evm_snapshot", []);
      const before = await ethers.provider.getBalance(thief.address);
      await F.increase(HOT_DELAY);
      await vault.connect(stranger).finalize(forged.id);
      expect(await ethers.provider.getBalance(thief.address)).to.equal(before + E(10));
      await ethers.provider.send("evm_revert", [snap]);

      // Watcher B (saw the owner's announce) submits it: a second valid signature under the same one-time key.
      await expect(vault.connect(watcher).vetoSecondSignature(forged.id, safe, E(1), own.nextKeys, own.sigs[2]))
        .to.emit(vault, "Vetoed")
        .withArgs(forged.id, 4, 0, watcher.address);
      expect((await vault.getWithdrawal(forged.id)).status).to.equal(4n);
      expect(await vault.coldOnly()).to.equal(true);
      const thiefBefore = await ethers.provider.getBalance(thief.address);
      await F.increase(HOT_DELAY);
      await expect(vault.connect(stranger).finalize(forged.id)).to.be.revertedWithCustomError(vault, "NotPending");
      expect(await ethers.provider.getBalance(thief.address)).to.equal(thiefBefore);
      expect(await ethers.provider.getBalance(addr)).to.equal(E(10));
    });

    it("hot tripwire scheme BROKEN in the registry: announce still allowed (tripwire still required), veto still works, no migrate", async function () {
      // break the toy scheme via a collision report
      const a = "0x00000001";
      const b = BF.secondPreimage(a);
      await sys.registry.commitCollision(await sys.registry.collisionCommitment(T.TOY, a, b, watcher.address));
      await sys.registry.reportCollision(T.TOY, a, b, watcher.address);
      expect(await sys.registry.isActive(T.TOY)).to.equal(false);
      await expect(vault.migrate()).to.be.revertedWithCustomError(vault, "NoHotSchemeBroken");
      const key = o.hotTrip.keyAt(0);
      const forged = await thiefHotAnnounce(sys, vault, o, thief.address, E(10), thief);
      const c = lib.inspect(lib.watchKey(key, [1, 2, 3]), forged.digest, forged.blob)[0];
      await vault.veto(...TF.vetoArgs("toy", forged, c));
      expect(await vault.coldOnly()).to.equal(true);
    });
  });

  // ================================================================ cold path with toy tripwire
  describe("cold path with a TOY cold tripwire", function () {
    let o;
    let vault;
    let addr;
    beforeEach(async function () {
      o = TF.makeTripOwner({ coldTrip: "toy" });
      ({ vault, address: addr } = await TF.deployTripVault(sys, o));
    });

    async function thiefColdAnnounce(to, amount) {
      // ordinary cold keys leaked to the thief; cold tripwire forged against its public values
      const tripKey = o.coldTrip.keyAt(o.coldTrip.index);
      const nk = [
        lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak").commitment,
        lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "sha256").commitment,
        lib.tripwireKeygen("toy").commitment,
      ];
      const nonce = await vault.coldNonce();
      const digest = TF.tripDigest({ chainId: sys.chainId, vault: addr, action: 3, nonce, to, amount, nextKeys: nk });
      const sig = lib.assembleSignature("toy", digest, BF.forgeRevealed(tripKey.pub, digest), tripKey.pub);
      const sigs = [o.cold0.unsafeSignAt(o.cold0.index, digest), o.cold1.unsafeSignAt(o.cold1.index, digest), sig];
      const r = await (await vault.connect(thief).coldAnnounce(to, amount, nk, sigs)).wait();
      return TF.announcedInfo(vault, r);
    }

    it("BOTH ordinary cold schemes BROKEN: cold announce is still possible; a forged one is vetoed and the key rotation is rolled back; the owner then withdraws", async function () {
      await F.breakScheme(sys, F.SCHEME.LAMPORT_KECCAK);
      await F.breakScheme(sys, F.SCHEME.LAMPORT_SHA256);
      const keysBefore = await vault.keys();
      const forged = await thiefColdAnnounce(thief.address, ethers.MaxUint256);
      expect(await vault.coldOnly()).to.equal(true);
      const c = lib.inspect(lib.watchKey(o.coldTrip.keyAt(0), [17, 33]), forged.digest, forged.blob)[0];
      expect(c).to.not.equal(undefined);
      await vault.connect(watcher).veto(...TF.vetoArgs("toy", forged, c));
      expect(await vault.coldPending()).to.equal(false);
      expect(await vault.keys()).to.deep.equal(keysBefore); // thief's next keys discarded
      const safe = rnd();
      const info = await TF.coldAnnounce(sys, vault, o, safe, ethers.MaxUint256);
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, info.id);
      expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
    });

    it("front-run of the owner's cold announce: whoever saw the owner's announce vetoes with it (second signature); keys roll back", async function () {
      const keysBefore = await vault.keys();
      const safe = rnd();
      const own = await TF.signCold(sys, vault, o, safe, E(3)); // signed, broadcast, not mined
      const forged = await thiefColdAnnounce(thief.address, ethers.MaxUint256);
      await expect(vault.connect(watcher).vetoSecondSignature(forged.id, safe, E(3), own.nextKeys, own.sigs[2]))
        .to.emit(vault, "Vetoed")
        .withArgs(forged.id, 4, 0, watcher.address);
      expect(await vault.coldPending()).to.equal(false);
      expect(await vault.keys()).to.deep.equal(keysBefore);
      // the hot owner's tripwire signature (other key, other action) is no evidence against a cold withdrawal
      const again = await thiefColdAnnounce(thief.address, ethers.MaxUint256);
      const hot = await TF.signHot(sys, vault, o, safe, E(3), { unsafe: true });
      await expect(vault.vetoSecondSignature(again.id, safe, E(3), hot.nextKeys, hot.sigs[2])).to.be.revertedWithCustomError(vault, "NoSecondSignature");
    });

    it("a pending forged cold announce blocks the owner's cold announce until it is vetoed (liveness)", async function () {
      const forged = await thiefColdAnnounce(thief.address, E(1));
      const s = await TF.signCold(sys, vault, o, rnd(), 1n, { unsafe: true });
      await expect(vault.coldAnnounce(rnd(), 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "ColdWithdrawalPending").withArgs(forged.id);
    });

    it("unbounded griefer on the cold path: honest cold announce vetoed -> rolled back; owner re-signs (same keys) and later withdraws", async function () {
      const safe = rnd();
      const info = await TF.coldAnnounce(sys, vault, o, safe, E(5));
      const p = 7;
      const xStar = lib.revealedValue("toy", info.blob, p);
      await vault.connect(stranger).veto(info.id, p, xStar, lib.merkleProof("toy", info.blob, p), BF.secondPreimage(xStar));
      expect(await vault.coldPending()).to.equal(false);
      // the owner must sign a NEW message with the SAME one-time cold keys (documented hazard; only an adversary
      // able to produce second preimages can force this)
      const again = await TF.coldAnnounce(sys, vault, o, safe, E(5), { unsafe: true });
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, again.id);
      expect(await ethers.provider.getBalance(safe)).to.equal(E(5));
    });

    it("no watcher: a forged cold announce matures and the thief is paid (expected loss)", async function () {
      const forged = await thiefColdAnnounce(thief.address, ethers.MaxUint256);
      const before = await ethers.provider.getBalance(thief.address);
      await F.increase(COLD_DELAY);
      await vault.connect(stranger).coldFinalize(forged.id);
      expect(await ethers.provider.getBalance(thief.address)).to.equal(before + E(10));
    });
  });

  // ================================================================ reentrancy
  describe("reentrancy on the new functions", function () {
    it("a hot-finalize recipient cannot re-enter veto / coldAnnounce; a cold recipient cannot re-enter coldFinalize / veto", async function () {
      const o = TF.makeTripOwner({ hotTrip: "toy", coldTrip: "toy" });
      const { vault, address: addr } = await TF.deployTripVault(sys, o);
      const re = await ethers.deployContract("ReentrantCaller");
      const reAddr = await re.getAddress();
      const a = await TF.hotAnnounce(sys, vault, o, reAddr, E(1));
      const b = await TF.hotAnnounce(sys, vault, o, rnd(), E(1));
      const p = 3;
      const xb = lib.revealedValue("toy", b.blob, p);
      const data = vault.interface.encodeFunctionData("veto", [b.id, p, xb, lib.merkleProof("toy", b.blob, p), BF.secondPreimage(xb)]);
      await re.setCall(addr, data);
      await F.increase(HOT_DELAY);
      await vault.finalize(a.id);
      expect(await re.attempts()).to.equal(1n);
      expect(await re.successes()).to.equal(0n);
      expect(vault.interface.parseError(await re.lastError()).name).to.equal("Reentrancy");
      expect(await ethers.provider.getBalance(reAddr)).to.equal(E(1));

      const c = await TF.coldAnnounce(sys, vault, o, reAddr, E(2));
      await re.setCall(addr, vault.interface.encodeFunctionData("coldFinalize", [c.id]));
      await F.increase(COLD_DELAY);
      await TF.coldFinalize(vault, o, c.id);
      expect(await re.successes()).to.equal(0n);
      expect(await ethers.provider.getBalance(reAddr)).to.equal(E(3));
    });
  });
});
