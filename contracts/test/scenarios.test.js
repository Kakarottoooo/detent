"use strict";
// End-to-end attack and failure scenarios. "Scheme X is broken" is ALWAYS simulated with the test-held canary
// secret (see fixtures.js); no real break is claimed.
const { expect } = require("chai");
const { ethers } = require("hardhat");
const F = require("./fixtures");
const { SCHEME, DELAY, lib } = F;

const E = (n) => ethers.parseEther(String(n));
const rnd = () => ethers.Wallet.createRandom().address;

/** The attacker has stolen the hot ECDSA key AND the hot Lamport seed: a copy of the owner's hot chains. */
function stealHotKeys(owner) {
  return {
    hot0: owner.hot0, // same ECDSA private key
    hot1Key: owner.hot1.keyAt(owner.hot1.index), // the current hot Lamport secret
  };
}

async function attackerAnnounce(sys, vault, stolen, to, amount, sender) {
  // The attacker keeps the stolen ECDSA address and installs a hot Lamport key it generated itself,
  // taking over the hot chain from now on.
  const own = lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
  const nextKeys = [stolen.hot0.current(), own.commitment];
  const nonce = await vault.hotNonce();
  const digest = lib.announceDigest({ chainId: sys.chainId, vault: await vault.getAddress(), nonce, to, amount, nextKeys });
  const sigs = [stolen.hot0.sign(digest), lib.lamportSign(stolen.hot1Key, digest)];
  const r = await (await vault.connect(sender).announce(to, amount, nextKeys, sigs)).wait();
  stolen.hot1Key = own;
  return r.logs.map((l) => vault.interface.parseLog(l)).find((e) => e && e.name === "Announced");
}

describe("scenarios", function () {
  let sys;
  let owner;
  let vault;
  let addr;
  let attacker;
  let watchtower;
  let stranger;

  beforeEach(async function () {
    sys = await F.deploySystem();
    owner = F.makeOwner();
    ({ vault, address: addr } = await F.deployVault(sys, owner));
    [, attacker, watchtower, stranger] = await ethers.getSigners();
  });

  it("announce -> cancel -> cold-only -> finalize fails -> hot announce fails -> cold spend works", async function () {
    const { id } = await F.announce(sys, vault, owner, rnd(), E(1));
    await F.cancel(sys, vault, owner, id, watchtower);
    expect(await vault.coldOnly()).to.equal(true);
    await F.increase(DELAY);
    await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "NotPending");
    const to_s = rnd();
    const s = await F.signAnnounce(sys, vault, owner, to_s, 1n, { unsafe: true });
    await expect(vault.announce(to_s, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
    const safe = rnd();
    await F.coldSpend(sys, vault, owner, safe, E(10), stranger);
    expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
  });

  it("cancel voids OTHER pending withdrawals too (vault-wide cold-only)", async function () {
    const a = await F.announce(sys, vault, owner, rnd(), E(1));
    const b = await F.announce(sys, vault, owner, rnd(), E(1));
    await F.cancel(sys, vault, owner, a.id);
    await F.increase(DELAY);
    await expect(vault.finalize(b.id)).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
  });

  it("canary claimed for hot ECDSA -> announce fails -> anyone migrates -> pending voided -> cold spend works", async function () {
    const { id } = await F.announce(sys, vault, owner, rnd(), E(1));
    await F.breakScheme(sys, SCHEME.ECDSA);
    const to_s = rnd();
    const s = await F.signAnnounce(sys, vault, owner, to_s, 1n, { unsafe: true });
    await expect(vault.announce(to_s, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "HotSchemeBroken").withArgs(0);
    await vault.connect(stranger).migrate();
    await F.increase(DELAY);
    await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "VaultIsColdOnly");
    const safe = rnd();
    await F.coldSpend(sys, vault, owner, safe, E(10));
    expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
  });

  it("canary claimed for the cancel scheme -> anyone can cancel (harmless: only cold-only); cold spend still works", async function () {
    const { id } = await F.announce(sys, vault, owner, rnd(), E(1));
    await F.breakScheme(sys, SCHEME.LAMPORT_SHA256); // cancel family; also cold1's family
    await vault.connect(stranger).cancel(id, ethers.ZeroHash, "0x");
    expect(await vault.coldOnly()).to.equal(true);
    const safe = rnd();
    await F.coldSpend(sys, vault, owner, safe, E(2)); // cold0 (Keccak) still ACTIVE
    expect(await ethers.provider.getBalance(safe)).to.equal(E(2));
  });

  it("one cold scheme BROKEN (Keccak) -> cold spend still works with both signatures", async function () {
    await F.breakScheme(sys, SCHEME.LAMPORT_KECCAK);
    await vault.migrate(); // Keccak is also a hot family
    const safe = rnd();
    await F.coldSpend(sys, vault, owner, safe, E(4));
    expect(await ethers.provider.getBalance(safe)).to.equal(E(4));
  });

  it("BOTH cold schemes BROKEN -> cold spend refused, hot path dead: funds FROZEN (offline-horizon limit)", async function () {
    await F.breakScheme(sys, SCHEME.LAMPORT_KECCAK);
    await F.breakScheme(sys, SCHEME.LAMPORT_SHA256);
    const to_s = rnd();
    const s = await F.signColdSpend(sys, vault, owner, to_s, 1n, { unsafe: true });
    await expect(vault.coldSpend(to_s, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "AllColdSchemesBroken");
    const to_a = rnd();
    const a = await F.signAnnounce(sys, vault, owner, to_a, 1n, { unsafe: true });
    await expect(vault.announce(to_a, 1n, a.nextKeys, a.sigs)).to.be.revertedWithCustomError(vault, "HotSchemeBroken");
    expect(await ethers.provider.getBalance(addr)).to.equal(E(10)); // stuck forever
  });

  describe("thief: hot ECDSA key and hot Lamport key both leaked", function () {
    it("watchtower sees Announced and cancels in time -> funds safe, owner moves them with cold keys", async function () {
      const stolen = stealHotKeys(owner);
      const ev = await attackerAnnounce(sys, vault, stolen, attacker.address, E(10), attacker);
      // watchtower reacts to the event: it is not the owner's withdrawal
      expect(ev.args.to).to.equal(attacker.address);
      await F.cancel(sys, vault, owner, ev.args.id, watchtower);
      await F.increase(DELAY);
      await expect(vault.connect(attacker).finalize(ev.args.id)).to.be.revertedWithCustomError(vault, "NotPending");
      const safe = rnd();
      await F.coldSpend(sys, vault, owner, safe, E(10));
      expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
    });

    it("NO watchtower and owner offline -> the thief finalizes and the funds are LOST (expected failure for the owner)", async function () {
      const stolen = stealHotKeys(owner);
      const before = await ethers.provider.getBalance(attacker.address);
      const ev = await attackerAnnounce(sys, vault, stolen, attacker.address, E(10), stranger);
      await F.increase(DELAY);
      await vault.connect(stranger).finalize(ev.args.id);
      expect(await ethers.provider.getBalance(addr)).to.equal(0n);
      expect(await ethers.provider.getBalance(attacker.address)).to.equal(before + E(10));
      // and the attacker now controls the hot chain: the owner's own next announce fails
      const to = rnd();
      const s = await F.signAnnounce(sys, vault, owner, to, 1n, { unsafe: true });
      await expect(vault.announce(to, 1n, s.nextKeys, s.sigs)).to.be.revertedWithCustomError(vault, "InvalidSignature").withArgs(1);
    });

    it("no watchtower but owner online: owner cold-spends everything before maturity -> thief's finalize fails", async function () {
      const stolen = stealHotKeys(owner);
      const ev = await attackerAnnounce(sys, vault, stolen, attacker.address, E(10), attacker);
      const safe = rnd();
      await F.coldSpend(sys, vault, owner, safe, E(10));
      await F.increase(DELAY);
      await expect(vault.finalize(ev.args.id)).to.be.revertedWithCustomError(vault, "InsufficientBalance");
    });

    it("race: a fixed-amount cold spend can be made to fail (signature burnt); a SWEEP cold spend cannot", async function () {
      const stolen = stealHotKeys(owner);
      const ev = await attackerAnnounce(sys, vault, stolen, attacker.address, E(3), attacker);
      await F.increase(DELAY);
      const safe = rnd();
      // owner signs "send 10 ETH", attacker finalizes its 3 ETH first -> owner's signed tx reverts, and its
      // one-time cold signatures are now public without the keys having rotated.
      const fixed = await F.signColdSpend(sys, vault, owner, safe, E(10));
      await vault.connect(attacker).finalize(ev.args.id);
      await expect(vault.coldSpend(safe, E(10), fixed.nextKeys, fixed.sigs)).to.be.revertedWithCustomError(vault, "InsufficientBalance");
      expect(await vault.coldNonce()).to.equal(0n);
      // With SWEEP the same race leaves the owner's transaction valid (fresh vault, same story).
      const o2 = F.makeOwner();
      const { vault: v2, address: a2 } = await F.deployVault(sys, o2);
      const st2 = stealHotKeys(o2);
      const ev2 = await attackerAnnounce(sys, v2, st2, attacker.address, E(3), attacker);
      await F.increase(DELAY);
      const sweep = await F.signColdSpend(sys, v2, o2, safe, ethers.MaxUint256);
      await v2.connect(attacker).finalize(ev2.args.id);
      await expect(v2.coldSpend(safe, ethers.MaxUint256, sweep.nextKeys, sweep.sigs))
        .to.emit(v2, "ColdSpent")
        .withArgs(safe, E(7), 0, sweep.digest, (await ethers.getSigners())[0].address);
      expect(await ethers.provider.getBalance(a2)).to.equal(0n);
    });

    it("attacker spamming announces cannot invalidate the watchtower's already-signed cancel (separate cancel nonce)", async function () {
      const stolen = stealHotKeys(owner);
      const ev = await attackerAnnounce(sys, vault, stolen, attacker.address, E(10), attacker);
      const signed = await F.signCancel(sys, vault, owner, ev.args.id); // watchtower signs ONCE
      await attackerAnnounce(sys, vault, stolen, attacker.address, E(10), attacker);
      await attackerAnnounce(sys, vault, stolen, attacker.address, E(10), attacker);
      await vault.connect(watchtower).cancel(ev.args.id, signed.nextCancelKey, signed.sig);
      expect(await vault.coldOnly()).to.equal(true);
    });

    it("attacker hot activity cannot invalidate the owner's already-signed cold spend (separate cold nonce)", async function () {
      const stolen = stealHotKeys(owner);
      const safe = rnd();
      const signed = await F.signColdSpend(sys, vault, owner, safe, E(10));
      await attackerAnnounce(sys, vault, stolen, attacker.address, E(1), attacker);
      await vault.connect(stranger).coldSpend(safe, E(10), signed.nextKeys, signed.sigs);
      expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
    });
  });

  it("leaked cancel key = denial of service only: attacker cancels a legit withdrawal, funds stay, owner uses cold", async function () {
    const { id } = await F.announce(sys, vault, owner, rnd(), E(1));
    await F.cancel(sys, vault, owner, id, attacker); // attacker holds the cancel key
    expect(await vault.coldOnly()).to.equal(true);
    expect(await ethers.provider.getBalance(addr)).to.equal(E(10));
    const safe = rnd();
    await F.coldSpend(sys, vault, owner, safe, E(10));
    expect(await ethers.provider.getBalance(safe)).to.equal(E(10));
  });

  describe("hostile recipients", function () {
    it("a reverting recipient blocks only its own finalize; cancel still works", async function () {
      const bad = await ethers.deployContract("RevertingRecipient");
      const { id } = await F.announce(sys, vault, owner, await bad.getAddress(), E(1));
      await F.increase(DELAY);
      await expect(vault.finalize(id)).to.be.revertedWithCustomError(vault, "TransferFailed");
      await F.cancel(sys, vault, owner, id);
      expect(await vault.coldOnly()).to.equal(true);
    });

    it("a reverting recipient cannot block migrate", async function () {
      const bad = await ethers.deployContract("RevertingRecipient");
      await F.announce(sys, vault, owner, await bad.getAddress(), E(1));
      await F.breakScheme(sys, SCHEME.ECDSA);
      await vault.connect(stranger).migrate();
      expect(await vault.coldOnly()).to.equal(true);
    });

    it("a re-entrant recipient gets exactly its amount; nested finalize/migrate/cancel all fail", async function () {
      const re = await ethers.deployContract("ReentrantRecipient");
      const reAddr = await re.getAddress();
      const a = await F.announce(sys, vault, owner, reAddr, E(1));
      const b = await F.announce(sys, vault, owner, reAddr, E(2));
      await re.setUp(addr, [a.id, b.id]);
      await F.increase(DELAY);
      await vault.finalize(a.id);
      expect(await re.attempts()).to.equal(4n);
      expect(await re.successes()).to.equal(0n);
      expect(await ethers.provider.getBalance(reAddr)).to.equal(E(1));
      expect((await vault.getWithdrawal(b.id)).status).to.equal(1n);
      // the second withdrawal still pays exactly its own amount, and can still be cancelled instead
      await F.cancel(sys, vault, owner, b.id);
      expect(await ethers.provider.getBalance(addr)).to.equal(E(9));
    });

    it("a re-entrant cold-spend recipient cannot re-enter", async function () {
      const re = await ethers.deployContract("ReentrantRecipient");
      const reAddr = await re.getAddress();
      const a = await F.announce(sys, vault, owner, rnd(), E(1));
      await re.setUp(addr, [a.id]);
      await F.increase(DELAY);
      await F.coldSpend(sys, vault, owner, reAddr, E(3));
      expect(await re.successes()).to.equal(0n);
      expect(await ethers.provider.getBalance(reAddr)).to.equal(E(3));
    });
  });

  it("one-time key reuse is dangerous: two Lamport signatures by one key let a third party forge some messages", async function () {
    // Documented hazard, modelled off-chain: if the owner's wallet ever signs two different digests with the
    // same hot Lamport key (e.g. after a failed broadcast), the revealed preimages may cover a third digest.
    const key = owner.hot1.keyAt(0);
    const d1 = ethers.id("first");
    const d2 = ethers.id("second");
    const s1 = lib.lamportSign(key, d1);
    const s2 = lib.lamportSign(key, d2);
    const known = new Set();
    for (const [d, s] of [[d1, s1], [d2, s2]]) {
      for (let i = 0; i < 256; i++) known.add(`${i}:${lib.bitAt(d, i)}`);
    }
    // search a few target digests (attacker can grind `to`/`amount`); count how many bits are covered
    let bestCovered = 0;
    for (let t = 0; t < 200; t++) {
      const d = ethers.id(`target ${t}`);
      let c = 0;
      for (let i = 0; i < 256; i++) if (known.has(`${i}:${lib.bitAt(d, i)}`)) c++;
      bestCovered = Math.max(bestCovered, c);
    }
    // With two signatures about 3/4 of positions are open on average: every bit costs the forger ~1 bit less of
    // work. This is why the wallet refuses (lib OneTimeKeyChain) and the contract retires keys.
    expect(bestCovered).to.be.greaterThan(200);
  });
});
