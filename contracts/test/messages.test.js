"use strict";
const { expect } = require("chai");
const { ethers } = require("hardhat");
const { deploySystem, deployVault, makeOwner, lib } = require("./fixtures");

describe("message hashes: lib/messages.js == contract views", function () {
  it("announce / cancel / coldSpend / claim digests match", async function () {
    const sys = await deploySystem();
    const owner = makeOwner();
    const { vault, address } = await deployVault(sys, owner);
    const to = ethers.Wallet.createRandom().address;
    const nk = [ethers.id("a"), ethers.id("b")];
    const args = { chainId: sys.chainId, vault: address, nonce: 7n, to, amount: 123n, nextKeys: nk };
    expect(await vault.announceDigest(7, to, 123, nk)).to.equal(lib.announceDigest(args));
    expect(await vault.coldSpendDigest(7, to, 123, nk)).to.equal(lib.coldSpendDigest(args));
    expect(await vault.cancelDigest(3, 9, nk[0])).to.equal(
      lib.cancelDigest({ chainId: sys.chainId, vault: address, nonce: 3n, id: 9n, nextCancelKey: nk[0] }),
    );
    // announce and coldSpend share a layout; only the action byte separates them
    expect(lib.announceDigest(args)).to.not.equal(lib.coldSpendDigest(args));
    const reg = await sys.registry.getAddress();
    expect(await sys.registry.claimMessage(2, to)).to.equal(lib.claimMessage({ chainId: sys.chainId, registry: reg, schemeId: 2, payee: to }));
  });

  it("wallet guard: a one-time key chain refuses to sign two different messages", function () {
    const chain = new lib.OneTimeKeyChain("lamport-keccak", ethers.id("TEST-ONLY guard"), "slot");
    chain.sign(ethers.id("m1"));
    chain.sign(ethers.id("m1")); // same message again is fine
    expect(() => chain.sign(ethers.id("m2"))).to.throw(/already signed a different message/);
    chain.advance();
    chain.sign(ethers.id("m2"));
  });
});
