"use strict";
const { expect } = require("chai");
const { ethers } = require("hardhat");
const { deploySystem, deploySchemes, canarySignature, SCHEME, FAMILY, lib } = require("./fixtures");

describe("AlgorithmRegistry", function () {
  let sys;
  let payee;
  let other;
  beforeEach(async function () {
    sys = await deploySystem();
    [, payee, other] = await ethers.getSigners();
  });

  describe("constructor", function () {
    it("registers the fixed list, all ACTIVE", async function () {
      expect(await sys.registry.schemeCount()).to.equal(4n);
      for (let i = 0; i < 4; i++) {
        expect(await sys.registry.isActive(i)).to.equal(true);
        expect(await sys.registry.statusOf(i)).to.equal(0n);
      }
      expect(await sys.registry.familyOf(SCHEME.ECDSA)).to.equal(BigInt(FAMILY.EC));
      expect(await sys.registry.familyOf(SCHEME.LAMPORT_SHA256)).to.equal(BigInt(FAMILY.SHA2));
      expect(await sys.registry.verifierOf(SCHEME.LAMPORT_KECCAK)).to.equal(await sys.schemes.lk.getAddress());
    });

    it("reverts: no schemes, too many, verifier not a contract, bad family, empty canary", async function () {
      const F = await ethers.getContractFactory("AlgorithmRegistry");
      const v = await sys.schemes.ecdsa.getAddress();
      const good = [v, 1, "0x" + "11".repeat(32), "x"];
      await expect(F.deploy([])).to.be.revertedWithCustomError(F, "NoSchemes");
      await expect(F.deploy(Array(33).fill(good))).to.be.revertedWithCustomError(F, "TooManySchemes");
      await expect(F.deploy([[other.address, 1, "0x11", "x"]])).to.be.revertedWithCustomError(F, "NotAContract");
      await expect(F.deploy([[v, 0, "0x11", "x"]])).to.be.revertedWithCustomError(F, "BadFamily");
      await expect(F.deploy([[v, 4, "0x11", "x"]])).to.be.revertedWithCustomError(F, "BadFamily");
      await expect(F.deploy([[v, 1, "0x", "x"]])).to.be.revertedWithCustomError(F, "EmptyCanaryKey");
    });

    it("has no configuration-changing function (only bounty / evidence functions mutate state)", async function () {
      const mutating = sys.registry.interface.fragments
        .filter((f) => f.type === "function" && !["view", "pure"].includes(f.stateMutability))
        .map((f) => f.name)
        .sort();
      expect(mutating).to.deep.equal([
        "claim",
        "commitCollision",
        "fund",
        "payCollisionBounty",
        "reportCollision",
        "withdrawOwed",
      ]);
    });

    it("unknown scheme ids revert on every accessor", async function () {
      await expect(sys.registry.isActive(9)).to.be.revertedWithCustomError(sys.registry, "UnknownScheme").withArgs(9);
      await expect(sys.registry.fund(9, { value: 1 })).to.be.revertedWithCustomError(sys.registry, "UnknownScheme");
      await expect(sys.registry.claim(9, payee.address, "0x")).to.be.revertedWithCustomError(sys.registry, "UnknownScheme");
    });
  });

  describe("fund", function () {
    it("anyone can add to a bounty; zero value reverts", async function () {
      await expect(sys.registry.connect(other).fund(SCHEME.ECDSA, { value: 100 }))
        .to.emit(sys.registry, "BountyFunded")
        .withArgs(SCHEME.ECDSA, other.address, 100, 100);
      await sys.registry.fund(SCHEME.ECDSA, { value: 50 });
      expect((await sys.registry.getScheme(SCHEME.ECDSA)).bounty).to.equal(150n);
      await expect(sys.registry.fund(SCHEME.ECDSA)).to.be.revertedWithCustomError(sys.registry, "ZeroValue");
    });

    it("plain ETH transfers to the registry revert (no receive)", async function () {
      await expect(other.sendTransaction({ to: await sys.registry.getAddress(), value: 1 })).to.be.reverted;
    });

    it("funding a BROKEN scheme reverts", async function () {
      await sys.registry.claim(SCHEME.ECDSA, payee.address, await canarySignature(sys, SCHEME.ECDSA, payee.address));
      await expect(sys.registry.fund(SCHEME.ECDSA, { value: 1 }))
        .to.be.revertedWithCustomError(sys.registry, "AlreadyBroken")
        .withArgs(SCHEME.ECDSA);
    });
  });

  describe("claim", function () {
    for (const [name, id] of Object.entries(SCHEME)) {
      it(`valid canary signature for ${name} marks BROKEN, emits block number, pays whole bounty`, async function () {
        await sys.registry.connect(other).fund(id, { value: ethers.parseEther("3") });
        const sig = await canarySignature(sys, id, payee.address);
        const before = await ethers.provider.getBalance(payee.address);
        const tx = sys.registry.connect(other).claim(id, payee.address, sig);
        const next = (await ethers.provider.getBlockNumber()) + 1;
        await expect(tx)
          .to.emit(sys.registry, "SchemeBroken")
          .withArgs(id, payee.address, ethers.parseEther("3"), next, other.address);
        expect(await ethers.provider.getBalance(payee.address)).to.equal(before + ethers.parseEther("3"));
        const s = await sys.registry.getScheme(id);
        expect(s.status).to.equal(1n);
        expect(s.bounty).to.equal(0n);
        expect(s.brokenAtBlock).to.equal(BigInt(next));
        // second claim of the same scheme reverts (decision: revert, not pay-nothing)
        await expect(sys.registry.claim(id, payee.address, sig))
          .to.be.revertedWithCustomError(sys.registry, "AlreadyBroken")
          .withArgs(id);
      });
    }

    it("claim with a zero bounty still marks BROKEN", async function () {
      await sys.registry.claim(SCHEME.LAMPORT_KECCAK, payee.address, await canarySignature(sys, SCHEME.LAMPORT_KECCAK, payee.address));
      expect(await sys.registry.isActive(SCHEME.LAMPORT_KECCAK)).to.equal(false);
    });

    it("front-running: a copied signature with a different payee fails", async function () {
      await sys.registry.fund(SCHEME.ECDSA, { value: 1000 });
      const sig = await canarySignature(sys, SCHEME.ECDSA, payee.address);
      await expect(sys.registry.connect(other).claim(SCHEME.ECDSA, other.address, sig)).to.be.revertedWithCustomError(
        sys.registry,
        "InvalidCanarySignature",
      );
      const sigL = await canarySignature(sys, SCHEME.LAMPORT_SHA256, payee.address);
      await expect(sys.registry.connect(other).claim(SCHEME.LAMPORT_SHA256, other.address, sigL)).to.be.revertedWithCustomError(
        sys.registry,
        "InvalidCanarySignature",
      );
      // the real claimant still succeeds afterwards
      await sys.registry.claim(SCHEME.ECDSA, payee.address, sig);
    });

    it("scheme id is bound: two schemes sharing one canary key cannot reuse each other's claim", async function () {
      const v = await sys.schemes.ecdsa.getAddress();
      const key = ethers.zeroPadValue(sys.canary.ecdsa.address, 32);
      const reg = await ethers.deployContract("AlgorithmRegistry", [[[v, 1, key, "A"], [v, 1, key, "B"]]]);
      const msg0 = await reg.claimMessage(0, payee.address);
      const sig0 = lib.ecdsaSignRaw(sys.canary.ecdsa, msg0);
      await expect(reg.claim(1, payee.address, sig0)).to.be.revertedWithCustomError(reg, "InvalidCanarySignature");
      await reg.claim(0, payee.address, sig0);
      expect(await reg.isActive(1)).to.equal(true);
    });

    it("registry address is bound: a claim for one registry fails on another", async function () {
      const sys2 = await deploySystem();
      const sig = await canarySignature(sys, SCHEME.ECDSA, payee.address);
      await expect(sys2.registry.claim(SCHEME.ECDSA, payee.address, sig)).to.be.revertedWithCustomError(
        sys2.registry,
        "InvalidCanarySignature",
      );
    });

    it("cross-chain: a signature over another chain id fails", async function () {
      const msg = lib.claimMessage({ chainId: 1n, registry: await sys.registry.getAddress(), schemeId: 0, payee: payee.address });
      const sig = lib.ecdsaSignRaw(sys.canary.ecdsa, msg);
      await expect(sys.registry.claim(0, payee.address, sig)).to.be.revertedWithCustomError(sys.registry, "InvalidCanarySignature");
    });

    it("rejects zero payee and garbage signatures", async function () {
      await expect(sys.registry.claim(0, ethers.ZeroAddress, "0x")).to.be.revertedWithCustomError(sys.registry, "ZeroPayee");
      await expect(sys.registry.claim(1, payee.address, "0x" + "00".repeat(16384))).to.be.revertedWithCustomError(
        sys.registry,
        "InvalidCanarySignature",
      );
    });

    it("payee that rejects ETH: status still flips; bounty owed and withdrawable later", async function () {
      const rej = await ethers.deployContract("RejectingPayee");
      const addr = await rej.getAddress();
      await sys.registry.fund(SCHEME.ECDSA, { value: 777 });
      const sig = await canarySignature(sys, SCHEME.ECDSA, addr);
      await expect(sys.registry.claim(SCHEME.ECDSA, addr, sig))
        .to.emit(sys.registry, "BountyPaymentDeferred")
        .withArgs(addr, 777);
      expect(await sys.registry.isActive(SCHEME.ECDSA)).to.equal(false);
      expect(await sys.registry.owed(addr)).to.equal(777n);
      await expect(sys.registry.withdrawOwed(addr)).to.be.revertedWithCustomError(sys.registry, "TransferFailed");
      await rej.setAccept(true);
      await expect(sys.registry.connect(other).withdrawOwed(addr)).to.emit(sys.registry, "OwedWithdrawn").withArgs(addr, 777);
      expect(await ethers.provider.getBalance(addr)).to.equal(777n);
      await expect(sys.registry.withdrawOwed(addr)).to.be.revertedWithCustomError(sys.registry, "NothingOwed");
    });

    it("status never goes backwards: after BROKEN every path keeps it BROKEN", async function () {
      await sys.registry.claim(SCHEME.LAMPORT_SHA256, payee.address, await canarySignature(sys, SCHEME.LAMPORT_SHA256, payee.address));
      await expect(sys.registry.fund(SCHEME.LAMPORT_SHA256, { value: 1 })).to.be.reverted;
      await expect(
        sys.registry.claim(SCHEME.LAMPORT_SHA256, other.address, await canarySignature(sys, SCHEME.LAMPORT_SHA256, other.address)),
      ).to.be.reverted;
      expect(await sys.registry.statusOf(SCHEME.LAMPORT_SHA256)).to.equal(1n);
      // other schemes unaffected
      expect(await sys.registry.isActive(SCHEME.LAMPORT_KECCAK)).to.equal(true);
    });
  });
});

describe("Production canaries (CanaryHelper and lib/canary.js)", function () {
  const LABEL = "Detent canary v0 / example public label";
  let helper;
  before(async function () {
    helper = await ethers.deployContract("CanaryHelper");
  });

  it("on-chain and JS derivations agree for every scheme", async function () {
    const js = lib.productionCanaries(LABEL);
    const e = await helper.ecdsaCanary(LABEL);
    expect(e.x).to.equal(js.ecdsa.x);
    expect(e.y).to.equal(js.ecdsa.y);
    expect(e.addr).to.equal(js.ecdsa.address);
    expect(e.key32).to.equal(js.ecdsa.key32);
    expect(await helper.lamportKeccakCanary(LABEL)).to.equal(js.lamportKeccak);
    expect(await helper.lamportSha256Canary(LABEL)).to.equal(js.lamportSha256);
    expect(await helper.wotsKeccakCanary(LABEL)).to.equal(js.wotsKeccak);
  });

  it("the ECDSA canary is a real curve point and its address is the standard Ethereum address of that point", async function () {
    const c = lib.ecdsaCanary(LABEL);
    const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
    expect((c.y * c.y) % P).to.equal((((c.x * c.x) % P) * c.x + 7n) % P);
    expect(ethers.computeAddress(c.publicKey)).to.equal(c.address);
  });

  it("canary derivation pitfall: a naive H(prefix||label||i||b) canary is claimable by anyone for a 5-byte label", async function () {
    // prefix (24 bytes) + label (5) + u16 + u8 = 32 bytes: the public derivation string IS a valid 32-byte secret.
    const s = await deploySchemes();
    const prefix = ethers.toUtf8Bytes("Detent.canary.lamport.v0");
    const label = ethers.toUtf8Bytes("abcde");
    const sk = [];
    for (let i = 0; i < 256; i++) for (let b = 0; b < 2; b++) {
      const pre = ethers.concat([prefix, label, ethers.toBeHex(i, 2), ethers.toBeHex(b, 1)]);
      expect(ethers.dataLength(pre)).to.equal(32);
      sk.push(pre);
    }
    const naive = { sk, pk: sk.map((x) => ethers.keccak256(x)) };
    naive.commitment = ethers.keccak256(ethers.concat(naive.pk));
    const reg = await ethers.deployContract("AlgorithmRegistry", [[[await s.lk.getAddress(), 2, naive.commitment, "naive"]]]);
    const [, payee] = await ethers.getSigners();
    const sig = lib.lamportSign(naive, await reg.claimMessage(0, payee.address));
    await reg.claim(0, payee.address, sig); // anyone can "break" it: this derivation must not be used
    expect(await reg.isActive(0)).to.equal(false);
    // The shipped derivation's known preimages are 64 bytes (base || index), so this trick does not apply.
    expect(lib.lamportCanaryPublic("abcde", "keccak")[0]).to.equal(
      ethers.keccak256(ethers.concat([ethers.keccak256(ethers.concat([prefix, label])), ethers.toBeHex(0, 32)])),
    );
  });

  it("a registry with production canaries deploys and rejects arbitrary claim attempts", async function () {
    const s = await deploySchemes();
    const c = lib.productionCanaries(LABEL);
    const reg = await ethers.deployContract("AlgorithmRegistry", [
      [
        [await s.ecdsa.getAddress(), 1, c.ecdsa.key32, "ECDSA"],
        [await s.lk.getAddress(), 2, c.lamportKeccak, "Lamport-Keccak"],
        [await s.ls.getAddress(), 3, c.lamportSha256, "Lamport-SHA256"],
        [await s.wk.getAddress(), 2, c.wotsKeccak, "WOTS-Keccak"],
      ],
    ]);
    const [, payee] = await ethers.getSigners();
    const rnd = new ethers.Wallet(ethers.hexlify(ethers.randomBytes(32)));
    const msg = await reg.claimMessage(0, payee.address);
    await expect(reg.claim(0, payee.address, lib.ecdsaSignRaw(rnd, msg))).to.be.revertedWithCustomError(reg, "InvalidCanarySignature");
    const k = lib.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
    await expect(reg.claim(1, payee.address, lib.lamportSign(k, msg))).to.be.revertedWithCustomError(reg, "InvalidCanarySignature");
  });
});
