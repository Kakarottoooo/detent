"use strict";
// Registry: marking a tripwire scheme BROKEN from a collision (commit-reveal bounty). Collisions are brute-forced
// on the TEST-ONLY toy scheme only.
const { expect } = require("chai");
const { ethers } = require("hardhat");
const F = require("./fixtures");
const TF = require("./tripwire-fixtures");
const BF = require("./toy-bruteforce");
const lib = require("../lib");
const { T } = TF;

const E = (n) => ethers.parseEther(String(n));
const mine = (n) => ethers.provider.send("hardhat_mine", ["0x" + n.toString(16)]);

describe("AlgorithmRegistry: collision reports", function () {
  let sys;
  let reg;
  let alice;
  let bob;
  let copier;
  const a = "0x11223344";
  let b;
  before(async function () {
    [, alice, bob, copier] = await ethers.getSigners();
    BF.buildTable();
    b = BF.secondPreimage(a);
  });
  beforeEach(async function () {
    sys = await TF.deployTripSystem();
    reg = sys.registry;
    await reg.fund(T.TOY, { value: E(2) });
  });

  const commitFor = async (x, y, payee, from) => {
    const c = await reg.collisionCommitment(T.TOY, x, y, payee);
    await reg.connect(from ?? alice).commitCollision(c);
    return c;
  };

  it("flags: only tripwire schemes accept collisions; the commitment uses the other hash family", async function () {
    expect(await reg.isCollisionScheme(T.TOY)).to.equal(true);
    expect(await reg.isCollisionScheme(T.TK)).to.equal(true);
    expect(await reg.isCollisionScheme(T.ECDSA)).to.equal(false);
    expect(await reg.isCollisionScheme(T.LK)).to.equal(false);
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const data = coder.encode(
      ["bytes32", "uint256", "address", "uint8", "bytes", "bytes", "address"],
      [ethers.id("Detent.AlgorithmRegistry.collision.v0"), sys.chainId, sys.registryAddress, T.TOY, a, b, alice.address],
    );
    expect(await reg.collisionCommitment(T.TOY, a, b, alice.address)).to.equal(ethers.sha256(data)); // Keccak family -> SHA-256
    expect(await reg.collisionCommitment(T.TS, a, b, alice.address)).to.equal(
      ethers.keccak256(coder.encode(["bytes32", "uint256", "address", "uint8", "bytes", "bytes", "address"], [ethers.id("Detent.AlgorithmRegistry.collision.v0"), sys.chainId, sys.registryAddress, T.TS, a, b, alice.address])),
    );
  });

  it("happy path: commit, reveal a block later -> BROKEN at once; bounty paid after the window", async function () {
    await commitFor(a, b, alice.address);
    const tx = reg.connect(bob).reportCollision(T.TOY, a, b, alice.address);
    await expect(tx).to.emit(reg, "SchemeBroken");
    await expect(tx).to.emit(reg, "CollisionRevealed");
    expect(await reg.isActive(T.TOY)).to.equal(false);
    await expect(reg.payCollisionBounty(T.TOY)).to.be.revertedWithCustomError(reg, "PayoutNotReady");
    await mine(50);
    const before = await ethers.provider.getBalance(alice.address);
    await expect(reg.connect(bob).payCollisionBounty(T.TOY)).to.emit(reg, "CollisionBountyPaid").withArgs(T.TOY, alice.address, E(2));
    expect(await ethers.provider.getBalance(alice.address)).to.equal(before + E(2));
    await expect(reg.payCollisionBounty(T.TOY)).to.be.revertedWithCustomError(reg, "AlreadyPaid");
    await expect(reg.fund(T.TOY, { value: 1 })).to.be.revertedWithCustomError(reg, "AlreadyBroken");
  });

  it("reverts: not a collision scheme, zero payee, no commitment, not a collision, unknown scheme payout", async function () {
    await expect(reg.reportCollision(T.ECDSA, a, b, alice.address)).to.be.revertedWithCustomError(reg, "NotCollisionScheme");
    await expect(reg.reportCollision(T.TOY, a, b, ethers.ZeroAddress)).to.be.revertedWithCustomError(reg, "ZeroPayee");
    await expect(reg.reportCollision(T.TOY, a, b, alice.address)).to.be.revertedWithCustomError(reg, "NoCommitment");
    await commitFor(a, a, alice.address);
    await expect(reg.reportCollision(T.TOY, a, a, alice.address)).to.be.revertedWithCustomError(reg, "NotACollision");
    await commitFor(a, "0x00000000", alice.address);
    await expect(reg.reportCollision(T.TOY, a, "0x00000000", alice.address)).to.be.revertedWithCustomError(reg, "NotACollision");
    await expect(reg.payCollisionBounty(T.TOY)).to.be.revertedWithCustomError(reg, "NoCollisionClaim");
  });

  it("commit and reveal in the SAME block fails (CommitmentTooRecent)", async function () {
    await ethers.provider.send("evm_setAutomine", [false]);
    try {
      const c = await reg.collisionCommitment(T.TOY, a, b, copier.address);
      const t1 = await reg.connect(copier).commitCollision(c);
      const t2 = await reg.connect(copier).reportCollision(T.TOY, a, b, copier.address, { gasLimit: 500000 });
      await mine(1);
      expect((await ethers.provider.getTransactionReceipt(t1.hash)).status).to.equal(1);
      expect((await ethers.provider.getTransactionReceipt(t2.hash)).status).to.equal(0);
    } finally {
      await ethers.provider.send("evm_setAutomine", [true]);
    }
    expect(await reg.isActive(T.TOY)).to.equal(true);
  });

  it("front-running: a copied reveal with another payee has no commitment; a copier who commits LATER and reveals FIRST still loses the bounty", async function () {
    await commitFor(a, b, alice.address); // alice commits first (e.g. before her veto)
    await mine(1);
    // the collision becomes public (e.g. in a veto); copier tries to reveal with its own payee
    await expect(reg.connect(copier).reportCollision(T.TOY, a, b, copier.address)).to.be.revertedWithCustomError(reg, "NoCommitment");
    // copier commits now and reveals before alice does
    await commitFor(a, b, copier.address, copier);
    await reg.connect(copier).reportCollision(T.TOY, a, b, copier.address);
    expect((await reg.collisionClaims(T.TOY)).payee).to.equal(copier.address);
    // alice reveals within the window with her EARLIER commitment and takes over
    await reg.connect(alice).reportCollision(T.TOY, a, b, alice.address);
    expect((await reg.collisionClaims(T.TOY)).payee).to.equal(alice.address);
    // the copier cannot take it back (not earlier)
    await expect(reg.connect(copier).reportCollision(T.TOY, a, b, copier.address)).to.be.revertedWithCustomError(reg, "NotEarlier");
    await mine(50);
    await expect(reg.connect(alice).reportCollision(T.TOY, a, b, alice.address)).to.be.revertedWithCustomError(reg, "RevealWindowClosed");
    await expect(reg.payCollisionBounty(T.TOY)).to.emit(reg, "CollisionBountyPaid").withArgs(T.TOY, alice.address, E(2));
  });

  it("a different collision pair from an earlier committer also wins within the window", async function () {
    const c2 = "0x55667788";
    const d2 = BF.secondPreimage(c2);
    await commitFor(c2, d2, bob.address, bob); // bob committed first, to another pair
    await commitFor(a, b, alice.address);
    await reg.reportCollision(T.TOY, a, b, alice.address);
    await reg.reportCollision(T.TOY, c2, d2, bob.address);
    expect((await reg.collisionClaims(T.TOY)).payee).to.equal(bob.address);
  });

  it("collision-broken schemes reject canary claims", async function () {
    await commitFor(a, b, alice.address);
    await reg.reportCollision(T.TOY, a, b, alice.address);
    await expect(reg.claim(T.TOY, alice.address, "0x")).to.be.revertedWithCustomError(reg, "AlreadyBroken");
  });

  it("canary-broken tripwire schemes reject collision reports (canary = a toy tripwire key the test holds)", async function () {
    const toy = await ethers.deployContract("TripwireToy");
    const canaryKey = lib.tripwireKeygen("toy");
    const r2 = await ethers.deployContract("AlgorithmRegistry", [[[await toy.getAddress(), 2, canaryKey.commitment, "toy"]]]);
    const sig = lib.tripwireSign(canaryKey, await r2.claimMessage(0, alice.address));
    await r2.claim(0, alice.address, sig);
    await r2.commitCollision(await r2.collisionCommitment(0, a, b, alice.address));
    await expect(r2.reportCollision(0, a, b, alice.address)).to.be.revertedWithCustomError(r2, "AlreadyBroken");
  });

  it("re-committing the same value keeps the first block", async function () {
    const c = await commitFor(a, b, alice.address);
    const first = await reg.commitBlock(c);
    await mine(3);
    await reg.connect(copier).commitCollision(c);
    expect(await reg.commitBlock(c)).to.equal(first);
  });

  it("payee that rejects ETH -> owed; a re-entrant payee cannot re-enter payCollisionBounty", async function () {
    const re = await ethers.deployContract("ReentrantCaller");
    const reAddr = await re.getAddress();
    await re.setCall(sys.registryAddress, reg.interface.encodeFunctionData("payCollisionBounty", [T.TOY]));
    await commitFor(a, b, reAddr);
    await reg.reportCollision(T.TOY, a, b, reAddr);
    await mine(51);
    await reg.payCollisionBounty(T.TOY);
    expect(await re.attempts()).to.equal(1n);
    expect(await re.successes()).to.equal(0n);
    expect(reg.interface.parseError(await re.lastError()).name).to.equal("Reentrancy");
    expect(await ethers.provider.getBalance(reAddr)).to.equal(E(2));

    const sys2 = await TF.deployTripSystem();
    const rej = await ethers.deployContract("RejectingPayee");
    const rejAddr = await rej.getAddress();
    await sys2.registry.fund(T.TOY, { value: 7 });
    await sys2.registry.commitCollision(await sys2.registry.collisionCommitment(T.TOY, a, b, rejAddr));
    await sys2.registry.reportCollision(T.TOY, a, b, rejAddr);
    await mine(51);
    await expect(sys2.registry.payCollisionBounty(T.TOY)).to.emit(sys2.registry, "BountyPaymentDeferred").withArgs(rejAddr, 7);
    expect(await sys2.registry.owed(rejAddr)).to.equal(7n);
  });
});
