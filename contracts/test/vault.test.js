"use strict";
const { expect } = require("chai");
const { ethers } = require("hardhat");
const F = require("./fixtures");
const { SCHEME, DELAY, lib } = F;

const E = (n) => ethers.parseEther(String(n));
const rnd = () => ethers.Wallet.createRandom().address;

describe("RatchetVault", function () {
  let sys;
  let owner;
  let vault;
  let relayer;
  let stranger;
  let addr;

  beforeEach(async function () {
    sys = await F.deploySystem();
    owner = F.makeOwner();
    ({ vault, address: addr } = await F.deployVault(sys, owner));
    [, relayer, stranger] = await ethers.getSigners();
  });

  // ================================================================ construction
  describe("construction", function () {
    it("deploys at the CREATE2 address computed in advance, with the configured keys", async function () {
      expect(await ethers.provider.getBalance(addr)).to.equal(E(10));
      expect(await vault.delay()).to.equal(BigInt(DELAY));
      expect(await vault.hotScheme0()).to.equal(0n);
      expect(await vault.hotScheme1()).to.equal(1n);
      expect(await vault.cancelScheme()).to.equal(2n);
      expect(await vault.coldScheme0()).to.equal(1n);
      expect(await vault.coldScheme1()).to.equal(2n);
      expect(await vault.keys()).to.deep.equal([
        owner.hot0.current(),
        owner.hot1.current(),
        owner.cancel.current(),
        owner.cold0.current(),
        owner.cold1.current(),
      ]);
      expect(await vault.coldOnly()).to.equal(false);
    });

    it("factory: ETH can be sent to the address before deployment; same salt+config cannot deploy twice", async function () {
      const o = F.makeOwner();
      const config = F.vaultConfig(sys, o);
      const salt = ethers.id("pre-funded");
      const predicted = await sys.factory.computeVaultAddress(config, salt);
      await relayer.sendTransaction({ to: predicted, value: E(1) });
      await sys.factory.deployVault(config, salt);
      const v = await ethers.getContractAt("RatchetVault", predicted);
      expect(await v.delay()).to.equal(BigInt(DELAY));
      expect(await ethers.provider.getBalance(predicted)).to.equal(E(1));
      await expect(sys.factory.deployVault(config, salt)).to.be.reverted;
    });

    it("emits VaultCreated and accepts deposits with Deposited", async function () {
      const Vf = await ethers.getContractFactory("RatchetVault");
      const o = F.makeOwner();
      const v = await Vf.deploy(F.vaultConfig(sys, o));
      await expect(v.deploymentTransaction()).to.emit(v, "VaultCreated");
      await expect(stranger.sendTransaction({ to: await v.getAddress(), value: 5 }))
        .to.emit(v, "Deposited")
        .withArgs(stranger.address, 5);
    });

    it("reverts on every invalid configuration", async function () {
      const Vf = await ethers.getContractFactory("RatchetVault");
      const o = F.makeOwner();
      const dep = (over) => Vf.deploy(F.vaultConfig(sys, o, over));
      await expect(dep({ registry: stranger.address })).to.be.revertedWithCustomError(Vf, "BadRegistry");
      await expect(dep({ delay: 3599 })).to.be.revertedWithCustomError(Vf, "BadDelay");
      await expect(dep({ delay: 365 * 24 * 3600 + 1 })).to.be.revertedWithCustomError(Vf, "BadDelay");
      await expect(dep({ hotSchemes: [0, 9] })).to.be.revertedWithCustomError(sys.registry, "UnknownScheme").withArgs(9);
      await expect(dep({ hotSchemes: [0, 0] })).to.be.revertedWithCustomError(Vf, "DuplicateScheme").withArgs(0);
      await expect(dep({ coldSchemes: [2, 2] })).to.be.revertedWithCustomError(Vf, "DuplicateScheme").withArgs(2);
      // LamportKeccak and WotsKeccak are both Keccak family
      await expect(dep({ hotSchemes: [1, 3] })).to.be.revertedWithCustomError(Vf, "FamilyClash").withArgs(2);
      await expect(dep({ coldSchemes: [1, 3] })).to.be.revertedWithCustomError(Vf, "FamilyClash").withArgs(2);
      // cancel must not share a family with a hot key
      await expect(dep({ cancelScheme: SCHEME.ECDSA })).to.be.revertedWithCustomError(Vf, "FamilyClash").withArgs(1);
      await expect(dep({ cancelScheme: SCHEME.LAMPORT_KECCAK })).to.be.revertedWithCustomError(Vf, "FamilyClash").withArgs(2);
      await expect(dep({ cancelKey: ethers.ZeroHash })).to.be.revertedWithCustomError(Vf, "ZeroKey").withArgs(2);
      await expect(dep({ coldKeys: [o.cold0.current(), o.hot1.current()] }))
        .to.be.revertedWithCustomError(Vf, "DuplicateKey")
        .withArgs(o.hot1.current());
      await F.breakScheme(sys, SCHEME.WOTS_KECCAK);
      await expect(dep({ hotSchemes: [0, 3] })).to.be.revertedWithCustomError(Vf, "SchemeNotActive").withArgs(3);
    });

    it("has no configuration-changing function: only the five signed/permissionless actions mutate state", async function () {
      const mutating = vault.interface.fragments
        .filter((f) => f.type === "function" && !["view", "pure"].includes(f.stateMutability))
        .map((f) => f.name)
        .sort();
      expect(mutating).to.deep.equal(["announce", "cancel", "coldSpend", "finalize", "migrate"]);
    });
  });

  // ================================================================ announce
  describe("announce", function () {
    it("records a pending withdrawal, rotates hot keys, bumps hotNonce; any relayer may submit", async function () {
      const to = rnd();
      const oldHot1 = owner.hot1.current();
      const { nextKeys, sigs, digest } = await F.signAnnounce(sys, vault, owner, to, E(1));
      const tx = vault.connect(relayer).announce(to, E(1), nextKeys, sigs);
      await expect(tx).to.emit(vault, "KeyRotated").withArgs(1, oldHot1, nextKeys[1]);
      const r = await (await tx).wait();
      const ts = (await ethers.provider.getBlock(r.blockNumber)).timestamp;
      await expect(tx)
        .to.emit(vault, "Announced")
        .withArgs(0, to, E(1), ts + DELAY, 0, digest, relayer.address);
      owner.hot0.advance();
      owner.hot1.advance();
      const w = await vault.getWithdrawal(0);
      expect(w.to).to.equal(to);
      expect(w.amount).to.equal(E(1));
      expect(w.status).to.equal(1n);
      expect(await vault.hotNonce()).to.equal(1n);
      expect(await vault.nextWithdrawalId()).to.equal(1n);
      expect((await vault.keys())[1]).to.equal(owner.hot1.current());
      expect(await vault.retiredKey(oldHot1)).to.equal(true);
      // ECDSA slot keeps its address (not one-time)
      expect((await vault.keys())[0]).to.equal(owner.hot0.current());
    });

    it("key chain advances over several announces", async function () {
      for (let i = 0; i < 3; i++) await F.announce(sys, vault, owner, rnd(), 1n);
      expect(owner.hot1.index).to.equal(3);
      expect((await vault.keys())[1]).to.equal(owner.hot1.keyAt(3).commitment);
      expect(await vault.hotNonce()).to.equal(3n);
    });

    it("WOTS variant: a vault whose hot Keccak key is WOTS works end to end", async function () {
      const o = F.makeOwner({ hotKeccak: "wots-keccak" });
      const { vault: v } = await F.deployVault(sys, o);
      const to = rnd();
      const { id } = await F.announce(sys, v, o, to, E(2));
      await F.increase(DELAY);
      await v.finalize(id);
      expect(await ethers.provider.getBalance(to)).to.equal(E(2));
    });

    it("reverts: zero address, zero amount", async function () {
      const s = await F.signAnnounce(sys, vault, owner, ethers.ZeroAddress, 1n, { unsafe: true });
      await expect(vault.announce(ethers.ZeroAddress, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "ZeroAddress");
      const to_t = rnd();
      const t = await F.signAnnounce(sys, vault, owner, to_t, 0n, { unsafe: true });
      await expect(vault.announce(to_t, 0n, t.nextKeys, t.sigs)).to.be.revertedWithCustomError(vault, "ZeroAmount");
    });

    it("reverts: wrong ECDSA signer -> InvalidSignature(0); wrong Lamport key -> InvalidSignature(1)", async function () {
      const to = rnd();
      const mallory = F.makeOwner();
      const s = await F.signAnnounce(sys, vault, owner, to, 1n, { unsafe: true });
      const badEcdsa = mallory.hot0.sign(s.digest);
      await expect(vault.announce(to, 1n, s.nextKeys, [badEcdsa, s.sigs[1]]))
        .to.be.revertedWithCustomError(vault, "InvalidSignature")
        .withArgs(0);
      const badLamport = mallory.hot1.unsafeSignAt(0, s.digest);
      await expect(vault.announce(to, 1n, s.nextKeys, [s.sigs[0], badLamport]))
        .to.be.revertedWithCustomError(vault, "InvalidSignature")
        .withArgs(1);
      // signatures swapped between slots
      await expect(vault.announce(to, 1n, s.nextKeys, [s.sigs[1], s.sigs[0]]))
        .to.be.revertedWithCustomError(vault, "InvalidSignature")
        .withArgs(0);
      // parameters changed after signing
      await expect(vault.announce(to, 2n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature");
      await expect(vault.announce(rnd(), 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature");
      await expect(vault.announce(to, 1n, [s.nextKeys[0], ethers.id("attacker key")], s.sigs)).to.be.revertedWithCustomError(
        vault,
        "InvalidSignature",
      );
    });

    it("reverts: a hot scheme is BROKEN -> HotSchemeBroken", async function () {
      await F.breakScheme(sys, SCHEME.LAMPORT_KECCAK);
      const to_s = rnd();
      const s = await F.signAnnounce(sys, vault, owner, to_s, 1n, { unsafe: true });
      await expect(vault.announce(to_s, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "HotSchemeBroken").withArgs(1);
    });

    it("reverts on bad next keys: zero, duplicate sibling, equal to another slot's key, not rotated, retired", async function () {
      const to = rnd();
      const tryNext = async (nextKeys) => {
        const s = await F.signAnnounce(sys, vault, owner, to, 1n, { unsafe: true, nextKeys });
        return vault.announce(to, 1n, nextKeys, s.sigs);
      };
      const h0 = owner.hot0.current();
      await expect(tryNext([ethers.ZeroHash, owner.hot1.next()])).to.be.revertedWithCustomError(vault, "ZeroKey").withArgs(0);
      await expect(tryNext([h0, ethers.ZeroHash])).to.be.revertedWithCustomError(vault, "ZeroKey").withArgs(1);
      await expect(tryNext([h0, h0])).to.be.revertedWithCustomError(vault, "DuplicateKey").withArgs(h0);
      await expect(tryNext([h0, owner.cold0.current()])).to.be.revertedWithCustomError(vault, "DuplicateKey");
      await expect(tryNext([owner.cancel.current(), owner.hot1.next()])).to.be.revertedWithCustomError(vault, "DuplicateKey");
      await expect(tryNext([h0, owner.hot1.current()])).to.be.revertedWithCustomError(vault, "KeyNotRotated").withArgs(1);
    });

    it("one-time keys: a used key can never be installed again (stale next-key replay)", async function () {
      const k0 = owner.hot1.current();
      await F.announce(sys, vault, owner, rnd(), 1n);
      const to = rnd();
      const nextKeys = [owner.hot0.current(), k0];
      const s = await F.signAnnounce(sys, vault, owner, to, 1n, { unsafe: true, nextKeys });
      await expect(vault.announce(to, 1n, nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "KeyRetired").withArgs(k0);
    });

    it("a signature cannot be reused: replaying the exact same announce fails", async function () {
      const to = rnd();
      const s = await F.signAnnounce(sys, vault, owner, to, 1n);
      await vault.announce(to, 1n, s.nextKeys, s.sigs);
      await expect(vault.connect(stranger).announce(to, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(
        vault,
        "InvalidSignature",
      );
    });

    it("replay across vaults: a signature for vault A is rejected by vault B with the same keys", async function () {
      const twin = F.makeOwner();
      // vault B uses exactly the same keys as `twin`'s vault A (a user reusing a seed across vaults)
      const { vault: a } = await F.deployVault(sys, twin, { salt: ethers.id("A") });
      const { vault: b } = await F.deployVault(sys, twin, { salt: ethers.id("B") });
      const to = rnd();
      const s = await F.signAnnounce(sys, a, twin, to, 1n);
      await expect(b.announce(to, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(b, "InvalidSignature").withArgs(0);
      await a.announce(to, 1n, s.nextKeys, s.sigs);
    });

    it("replay across chains: a signature over another chain id is rejected", async function () {
      const to = rnd();
      const s = await F.signAnnounce(sys, vault, owner, to, 1n, { chainId: 1n, unsafe: true });
      await expect(vault.announce(to, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(0);
    });
  });

  // ================================================================ finalize
  describe("finalize", function () {
    it("pays exactly at maturity, not one second earlier; anyone may call", async function () {
      const to = rnd();
      const { id, event } = await F.announce(sys, vault, owner, to, E(1));
      const maturesAt = Number(event.args.maturesAt);
      await ethers.provider.send("evm_setNextBlockTimestamp", [maturesAt - 1]);
      await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "NotMature").withArgs(id, maturesAt);
      await ethers.provider.send("evm_setNextBlockTimestamp", [maturesAt]);
      await expect(vault.connect(stranger).finalize(id))
        .to.emit(vault, "Finalized")
        .withArgs(id, to, E(1), stranger.address);
      expect(await ethers.provider.getBalance(to)).to.equal(E(1));
      expect((await vault.getWithdrawal(id)).status).to.equal(3n);
    });

    it("reverts: unknown id, already finalized (NotPending)", async function () {
      await expect(vault.finalize(42)).to.be.revertedWithCustomError(vault, "NotPending").withArgs(42);
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      await F.increase(DELAY);
      await vault.finalize(id);
      await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "NotPending").withArgs(id);
    });

    it("reverts: insufficient balance; two pendings cannot both be paid beyond the balance", async function () {
      const a = await F.announce(sys, vault, owner, rnd(), E(6));
      const b = await F.announce(sys, vault, owner, rnd(), E(6));
      await F.increase(DELAY);
      await vault.finalize(a.id);
      await expect(vault.finalize(b.id)).to.be.revertedWithCustomError(vault, "InsufficientBalance").withArgs(E(6), E(4));
    });

    it("reverts: hot scheme BROKEN after announce, even before anyone migrates", async function () {
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      await F.breakScheme(sys, SCHEME.ECDSA);
      await F.increase(DELAY);
      await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "HotSchemeBroken").withArgs(0);
    });

    it("reverts: recipient rejects ETH (TransferFailed); the withdrawal stays pending", async function () {
      const bad = await ethers.deployContract("RevertingRecipient");
      const { id } = await F.announce(sys, vault, owner, await bad.getAddress(), 1n);
      await F.increase(DELAY);
      await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "TransferFailed");
      expect((await vault.getWithdrawal(id)).status).to.equal(1n);
    });
  });

  // ================================================================ cancel
  describe("cancel", function () {
    it("signed cancel by any relayer: CANCELLED, cold-only, cancel key rotated", async function () {
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      const oldCancel = owner.cancel.current();
      const s = await F.signCancel(sys, vault, owner, id);
      await expect(vault.connect(stranger).cancel(id, s.nextCancelKey, s.sig))
        .to.emit(vault, "Cancelled")
        .withArgs(id, true, stranger.address)
        .and.to.emit(vault, "ColdOnlyActivated")
        .withArgs(1, id, stranger.address);
      expect((await vault.getWithdrawal(id)).status).to.equal(2n);
      expect(await vault.coldOnly()).to.equal(true);
      expect(await vault.cancelNonce()).to.equal(1n);
      expect((await vault.keys())[2]).to.equal(s.nextCancelKey);
      expect(await vault.retiredKey(oldCancel)).to.equal(true);
    });

    it("allowed after maturity as long as nobody has finalized", async function () {
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      await F.increase(DELAY * 3);
      await F.cancel(sys, vault, owner, id);
      expect(await vault.coldOnly()).to.equal(true);
    });

    it("reverts: unknown id, finalized id (NotPending)", async function () {
      const s = await F.signCancel(sys, vault, owner, 5, { unsafe: true });
      await expect(vault.cancel(5, s.nextCancelKey, s.sig)).to.be.revertedWithCustomError(vault, "NotPending").withArgs(5);
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      await F.increase(DELAY);
      await vault.finalize(id);
      const t = await F.signCancel(sys, vault, owner, id, { unsafe: true });
      await expect(vault.cancel(id, t.nextCancelKey, t.sig)).to.be.revertedWithCustomError(vault, "NotPending");
    });

    it("reverts: wrong key, signature for another id, wrong next key (InvalidSignature(2)); no signature", async function () {
      const a = await F.announce(sys, vault, owner, rnd(), 1n);
      const b = await F.announce(sys, vault, owner, rnd(), 1n);
      const s = await F.signCancel(sys, vault, owner, a.id, { unsafe: true });
      await expect(vault.cancel(b.id, s.nextCancelKey, s.sig)).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(2);
      await expect(vault.cancel(a.id, ethers.id("other next"), s.sig)).to.be.revertedWithCustomError(vault, "InvalidSignature");
      await expect(vault.cancel(a.id, s.nextCancelKey, "0x")).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(2);
      const mallory = F.makeOwner();
      const m = await F.signCancel(sys, vault, mallory, a.id);
      await expect(vault.cancel(a.id, m.nextCancelKey, m.sig)).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(2);
    });

    it("reverts on bad next cancel key: zero, not rotated, equal to another slot", async function () {
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      const tryNext = async (nextCancelKey) => {
        const s = await F.signCancel(sys, vault, owner, id, { unsafe: true, nextCancelKey });
        return vault.cancel(id, nextCancelKey, s.sig);
      };
      await expect(tryNext(ethers.ZeroHash)).to.be.revertedWithCustomError(vault, "ZeroKey").withArgs(2);
      await expect(tryNext(owner.cancel.current())).to.be.revertedWithCustomError(vault, "KeyNotRotated").withArgs(2);
      await expect(tryNext(owner.cold1.current())).to.be.revertedWithCustomError(vault, "DuplicateKey");
    });

    it("reverts once the vault is cold-only (second cancel)", async function () {
      const a = await F.announce(sys, vault, owner, rnd(), 1n);
      const b = await F.announce(sys, vault, owner, rnd(), 1n);
      await F.cancel(sys, vault, owner, a.id);
      const s = await F.signCancel(sys, vault, owner, b.id);
      await expect(vault.cancel(b.id, s.nextCancelKey, s.sig)).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
    });

    it("cancel scheme BROKEN: anyone may cancel with no signature; key and nonce unchanged", async function () {
      const { id } = await F.announce(sys, vault, owner, rnd(), 1n);
      await F.breakScheme(sys, SCHEME.LAMPORT_SHA256);
      await expect(vault.connect(stranger).cancel(id, ethers.ZeroHash, "0x"))
        .to.emit(vault, "Cancelled")
        .withArgs(id, false, stranger.address);
      expect(await vault.coldOnly()).to.equal(true);
      expect(await vault.cancelNonce()).to.equal(0n);
      expect((await vault.keys())[2]).to.equal(owner.cancel.current());
    });
  });

  // ================================================================ coldSpend
  describe("coldSpend", function () {
    it("pays immediately (no delay), rotates both cold keys, works while hot path is alive", async function () {
      const to = rnd();
      const old = [owner.cold0.current(), owner.cold1.current()];
      const s = await F.signColdSpend(sys, vault, owner, to, E(3));
      await expect(vault.connect(stranger).coldSpend(to, E(3), s.nextKeys, s.sigs))
        .to.emit(vault, "ColdSpent")
        .withArgs(to, E(3), 0, s.digest, stranger.address);
      owner.cold0.advance();
      owner.cold1.advance();
      expect(await ethers.provider.getBalance(to)).to.equal(E(3));
      expect(await vault.coldNonce()).to.equal(1n);
      expect(await vault.retiredKey(old[0])).to.equal(true);
      expect(await vault.retiredKey(old[1])).to.equal(true);
      expect(await vault.coldOnly()).to.equal(false);
    });

    it("amount 0 is a pure cold-key rotation", async function () {
      const to = rnd();
      await F.coldSpend(sys, vault, owner, to, 0n);
      expect((await vault.keys())[3]).to.equal(owner.cold0.current());
      expect(await ethers.provider.getBalance(addr)).to.equal(E(10));
    });

    it("reverts: zero address, insufficient balance, transfer failure", async function () {
      const s = await F.signColdSpend(sys, vault, owner, ethers.ZeroAddress, 1n, { unsafe: true });
      await expect(vault.coldSpend(ethers.ZeroAddress, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "ZeroAddress");
      const to = rnd();
      const t = await F.signColdSpend(sys, vault, owner, to, E(11), { unsafe: true });
      await expect(vault.coldSpend(to, E(11), t.nextKeys, t.sigs))
        .to.be.revertedWithCustomError(vault, "InsufficientBalance")
        .withArgs(E(11), E(10));
      const bad = await (await ethers.deployContract("RevertingRecipient")).getAddress();
      const u = await F.signColdSpend(sys, vault, owner, bad, 1n, { unsafe: true });
      await expect(vault.coldSpend(bad, 1n, u.nextKeys, u.sigs)).to.be.revertedWithCustomError(vault, "TransferFailed");
    });

    it("reverts: invalid cold signatures (slot 3, slot 4); hot keys cannot sign cold", async function () {
      const to = rnd();
      const s = await F.signColdSpend(sys, vault, owner, to, 1n, { unsafe: true });
      const mallory = F.makeOwner();
      await expect(vault.coldSpend(to, 1n, s.nextKeys, [mallory.cold0.unsafeSignAt(0, s.digest), s.sigs[1]]))
        .to.be.revertedWithCustomError(vault, "InvalidSignature")
        .withArgs(3);
      await expect(vault.coldSpend(to, 1n, s.nextKeys, [s.sigs[0], mallory.cold1.unsafeSignAt(0, s.digest)]))
        .to.be.revertedWithCustomError(vault, "InvalidSignature")
        .withArgs(4);
      const hotSig = owner.hot1.unsafeSignAt(0, s.digest);
      await expect(vault.coldSpend(to, 1n, s.nextKeys, [hotSig, s.sigs[1]]))
        .to.be.revertedWithCustomError(vault, "InvalidSignature")
        .withArgs(3);
    });

    it("reverts on bad next cold keys: not rotated, sibling duplicate, retired", async function () {
      const to = rnd();
      const tryNext = async (nextKeys) => {
        const s = await F.signColdSpend(sys, vault, owner, to, 1n, { unsafe: true, nextKeys });
        return vault.coldSpend(to, 1n, nextKeys, s.sigs);
      };
      await expect(tryNext([owner.cold0.current(), owner.cold1.next()])).to.be.revertedWithCustomError(vault, "KeyNotRotated").withArgs(3);
      await expect(tryNext([owner.cold0.next(), owner.cold0.next()])).to.be.revertedWithCustomError(vault, "DuplicateKey");
      const old0 = owner.cold0.current();
      await F.coldSpend(sys, vault, owner, rnd(), 1n);
      await expect(tryNext([old0, owner.cold1.next()])).to.be.revertedWithCustomError(vault, "KeyRetired").withArgs(old0);
    });

    it("replay: the same cold spend cannot be submitted twice", async function () {
      const to = rnd();
      const s = await F.signColdSpend(sys, vault, owner, to, 1n);
      await vault.coldSpend(to, 1n, s.nextKeys, s.sigs);
      await expect(vault.coldSpend(to, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(3);
    });

    it("replay across actions: cold keys signing an announce-shaped message cannot be used as a cold spend", async function () {
      const to = rnd();
      const nextKeys = [owner.cold0.next(), owner.cold1.next()];
      const wrong = lib.announceDigest({ chainId: sys.chainId, vault: addr, nonce: 0n, to, amount: 1n, nextKeys });
      const sigs = [owner.cold0.unsafeSignAt(0, wrong), owner.cold1.unsafeSignAt(0, wrong)];
      await expect(vault.coldSpend(to, 1n, nextKeys, sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(3);
    });

    it("replay across chains for cold spend", async function () {
      const to = rnd();
      const s = await F.signColdSpend(sys, vault, owner, to, 1n, { chainId: 11155111n, unsafe: true });
      await expect(vault.coldSpend(to, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature");
    });
  });

  // ================================================================ migrate
  describe("migrate", function () {
    it("reverts while every hot scheme is ACTIVE", async function () {
      await expect(vault.migrate()).to.be.revertedWithCustomError(vault, "NoHotSchemeBroken");
    });

    it("a broken scheme used only by cancel/cold does not enable migrate", async function () {
      await F.breakScheme(sys, SCHEME.LAMPORT_SHA256);
      await expect(vault.migrate()).to.be.revertedWithCustomError(vault, "NoHotSchemeBroken");
    });

    it("after a hot scheme breaks anyone migrates; moves no funds; second migrate reverts", async function () {
      await F.breakScheme(sys, SCHEME.LAMPORT_KECCAK);
      const bal = await ethers.provider.getBalance(addr);
      await expect(vault.connect(stranger).migrate())
        .to.emit(vault, "ColdOnlyActivated")
        .withArgs(2, ethers.MaxUint256, stranger.address);
      expect(await ethers.provider.getBalance(addr)).to.equal(bal);
      expect(await vault.coldOnly()).to.equal(true);
      await expect(vault.migrate()).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
    });
  });
});
