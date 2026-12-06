"use strict";
// Measures gas of every action and writes contracts/gas-report.md. Runs as part of `npx hardhat test`.
const fs = require("fs");
const path = require("path");
const { expect } = require("chai");
const hre = require("hardhat");
const { ethers } = hre;
const F = require("./fixtures");
const { SCHEME, DELAY, lib } = F;

const rows = [];
function rec(group, action, receiptOrGas, calldataBytes, note = "") {
  const gas = typeof receiptOrGas === "bigint" ? receiptOrGas : receiptOrGas.gasUsed;
  rows.push({ group, action, gas: Number(gas), calldataBytes, note });
}
async function txBytes(receipt) {
  const tx = await ethers.provider.getTransaction(receipt.hash);
  return ethers.dataLength(tx.data);
}
async function deployGas(name, args = []) {
  const c = await ethers.deployContract(name, args);
  const r = await c.deploymentTransaction().wait();
  return { c, r };
}

describe("gas report", function () {
  it("measures every action and writes gas-report.md", async function () {
    const [, payee] = await ethers.getSigners();
    // ---- deployments
    for (const name of ["EcdsaScheme", "LamportKeccak", "LamportSha256", "WotsKeccak", "VaultFactory", "CanaryHelper"]) {
      const { r } = await deployGas(name);
      rec("deploy", name, r, await txBytes(r));
    }
    const sys = await F.deploySystem();
    const regR = await sys.registry.deploymentTransaction().wait();
    rec("deploy", "AlgorithmRegistry (4 schemes)", regR, await txBytes(regR));

    const owner = F.makeOwner();
    const { vault, deployReceipt } = await F.deployVault(sys, owner);
    rec("deploy", "RatchetVault via VaultFactory (CREATE2)", deployReceipt, await txBytes(deployReceipt));
    const Vf = await ethers.getContractFactory("RatchetVault");
    const direct = await Vf.deploy(F.vaultConfig(sys, F.makeOwner()));
    const dr = await direct.deploymentTransaction().wait();
    rec("deploy", "RatchetVault direct", dr, await txBytes(dr));

    // ---- standalone verify() calls (gas of a tx that only calls verify: 21000 + calldata + execution)
    const digest = ethers.id("gas");
    const w = new ethers.Wallet(F.TEST_ONLY("gas ecdsa"));
    const lk = lib.lamportKeygen(F.TEST_ONLY("gas lk"), "keccak");
    const ls = lib.lamportKeygen(F.TEST_ONLY("gas ls"), "sha256");
    const wk = lib.wotsKeygen(F.TEST_ONLY("gas wk"));
    const v = [
      ["EcdsaScheme", sys.schemes.ecdsa, ethers.zeroPadValue(w.address, 32), lib.ecdsaSignRaw(w, digest)],
      ["LamportKeccak", sys.schemes.lk, lk.commitment, lib.lamportSign(lk, digest)],
      ["LamportSha256", sys.schemes.ls, ls.commitment, lib.lamportSign(ls, digest)],
      ["WotsKeccak", sys.schemes.wk, wk.commitment, lib.wotsSign(wk, digest)],
    ];
    for (const [name, c, key, sig] of v) {
      expect(await c.verify(key, digest, sig)).to.equal(true);
      const g = await c.verify.estimateGas(key, digest, sig);
      rec("verify (standalone tx)", name, g, ethers.dataLength(sig), `signature ${ethers.dataLength(sig)} B`);
    }

    // ---- vault actions, default config (hot = ECDSA + Lamport-Keccak; cancel = Lamport-SHA256; cold = Lamport-Keccak + Lamport-SHA256)
    const a1 = await F.announce(sys, vault, owner, payee.address, 1n);
    rec("vault (default config)", "announce #1 (ECDSA + Lamport-Keccak)", a1.receipt, await txBytes(a1.receipt), "first write of storage slots");
    const a2 = await F.announce(sys, vault, owner, payee.address, 1n);
    rec("vault (default config)", "announce #2 (steady state)", a2.receipt, await txBytes(a2.receipt));
    await F.increase(DELAY);
    const fin = await (await vault.finalize(a1.id)).wait();
    rec("vault (default config)", "finalize", fin, await txBytes(fin));
    const cs = await F.coldSpend(sys, vault, owner, payee.address, 1n);
    rec("vault (default config)", "coldSpend (Lamport-Keccak + Lamport-SHA256)", cs.receipt, await txBytes(cs.receipt));
    const cs0 = await F.coldSpend(sys, vault, owner, payee.address, 0n);
    rec("vault (default config)", "coldSpend amount 0 (key rotation only)", cs0.receipt, await txBytes(cs0.receipt));
    const ca = await F.cancel(sys, vault, owner, a2.id);
    rec("vault (default config)", "cancel, signed (Lamport-SHA256)", ca.receipt, await txBytes(ca.receipt));

    // cancel without signature (cancel scheme broken) and migrate, on fresh systems
    {
      const s2 = await F.deploySystem();
      const o2 = F.makeOwner();
      const { vault: v2 } = await F.deployVault(s2, o2);
      const an = await F.announce(s2, v2, o2, payee.address, 1n);
      await F.breakScheme(s2, SCHEME.LAMPORT_SHA256);
      const r = await (await v2.cancel(an.id, ethers.ZeroHash, "0x")).wait();
      rec("vault (default config)", "cancel, unsigned (cancel scheme BROKEN)", r, await txBytes(r));
    }
    {
      const s3 = await F.deploySystem();
      const o3 = F.makeOwner();
      const { vault: v3 } = await F.deployVault(s3, o3);
      await F.breakScheme(s3, SCHEME.ECDSA);
      const r = await (await v3.migrate()).wait();
      rec("vault (default config)", "migrate", r, await txBytes(r));
    }
    // WOTS variant of the hot set
    {
      const o4 = F.makeOwner({ hotKeccak: "wots-keccak" });
      const { vault: v4 } = await F.deployVault(sys, o4);
      await F.announce(sys, v4, o4, payee.address, 1n);
      const an = await F.announce(sys, v4, o4, payee.address, 1n);
      rec("vault (WOTS hot variant)", "announce (ECDSA + WOTS-Keccak), steady state", an.receipt, await txBytes(an.receipt));
    }

    // ---- registry
    const fr = await (await sys.registry.fund(SCHEME.ECDSA, { value: ethers.parseEther("1") })).wait();
    rec("registry", "fund", fr, await txBytes(fr));
    for (const [name, id] of Object.entries(SCHEME)) {
      await sys.registry.fund(id, { value: 1000n }).catch(() => {});
      const sig = await F.canarySignature(sys, id, payee.address);
      const r = await (await sys.registry.claim(id, payee.address, sig)).wait();
      rec("registry", `claim ${name}`, r, await txBytes(r), "pays bounty");
    }

  });

  it("tripwire: measures TripwireVault actions, vetoes and collision reports", async function () {
    const TF = require("./tripwire-fixtures");
    const BF = require("./toy-bruteforce");
    const lib2 = require("../lib");
    const [, payee, other] = await ethers.getSigners();
    const tsys = await TF.deployTripSystem();
    for (const name of ["TripwireKeccak", "TripwireSha256"]) {
      const { r } = await deployGas(name);
      rec("tripwire deploy", name, r, await txBytes(r));
    }
    // standalone verify
    const d = ethers.id("gas tripwire");
    for (const [name, p, c] of [["TripwireKeccak", "keccak", tsys.schemes.tk], ["TripwireSha256", "sha256", tsys.schemes.ts], ["TripwireToy (test-only)", "toy", tsys.schemes.toy]]) {
      const k = lib2.tripwireKeygen(p);
      const sig = lib2.tripwireSign(k, d);
      const g = await c.verify.estimateGas(k.commitment, d, sig);
      rec("tripwire verify (standalone tx)", name, g, ethers.dataLength(sig), `signature ${ethers.dataLength(sig)} B`);
    }
    // real-parameter vault: hot = ECDSA + Lamport-Keccak + Tripwire-Keccak; cold = Lamport-Keccak + Lamport-SHA256 + Tripwire-SHA256
    const o = TF.makeTripOwner();
    const { vault, receipt: dep } = await TF.deployTripVault(tsys, o);
    rec("TripwireVault (real params)", "deploy", dep, await txBytes(dep));
    const a1 = await TF.hotAnnounce(tsys, vault, o, payee.address, 1n);
    rec("TripwireVault (real params)", "announce #1 (ECDSA + Lamport-Keccak + Tripwire-Keccak)", a1.receipt, await txBytes(a1.receipt), "stores Merkle root, emits 16 KiB");
    const a2 = await TF.hotAnnounce(tsys, vault, o, payee.address, 1n);
    rec("TripwireVault (real params)", "announce #2 (steady state)", a2.receipt, await txBytes(a2.receipt));
    await F.increase(TF.HOT_DELAY);
    const fin = await (await vault.finalize(a1.id)).wait();
    rec("TripwireVault (real params)", "finalize", fin, await txBytes(fin));
    const ca = await TF.hotCancel(tsys, vault, o, a2.id);
    rec("TripwireVault (real params)", "cancel (signed)", ca, await txBytes(ca));
    const co = await TF.coldAnnounce(tsys, vault, o, payee.address, 1n);
    rec("TripwireVault (real params)", "coldAnnounce (Lamport-Keccak + Lamport-SHA256 + Tripwire-SHA256)", co.receipt, await txBytes(co.receipt));
    await F.increase(TF.COLD_DELAY);
    const cf = await TF.coldFinalize(vault, o, co.id);
    rec("TripwireVault (real params)", "coldFinalize (installs 3 keys, pays)", cf, await txBytes(cf));
    // real-params key-mismatch veto attempt is not possible (needs a commitment collision); a real-params
    // value-collision veto is not possible either. Vetoes are measured on the toy vault below.
    BF.buildTable();
    const ot = TF.makeTripOwner({ hotTrip: "toy", coldTrip: "toy" });
    const { vault: tv } = await TF.deployTripVault(tsys, ot);
    const h = await TF.hotAnnounce(tsys, tv, ot, payee.address, 1n);
    const p = 5;
    const xs = lib2.revealedValue("toy", h.blob, p);
    const y = BF.secondPreimage(xs);
    const vr = await (await tv.veto(h.id, p, xs, lib2.merkleProof("toy", h.blob, p), y)).wait();
    rec("TripwireVault (toy tripwire)", "veto, value collision (hot -> cold-only)", vr, await txBytes(vr), "real params: +120 B calldata, ~+5k gas");
    const c2 = await TF.coldAnnounce(tsys, tv, ot, payee.address, 1n);
    const xs2 = lib2.revealedValue("toy", c2.blob, p);
    const vr2 = await (await tv.veto(c2.id, p, xs2, lib2.merkleProof("toy", c2.blob, p), BF.secondPreimage(xs2))).wait();
    rec("TripwireVault (toy tripwire)", "veto, value collision (cold -> rollback)", vr2, await txBytes(vr2));
    // key mismatch veto on a fresh toy vault
    {
      const o3 = TF.makeTripOwner({ hotTrip: "toy" });
      const { vault: v3, address: a3 } = await TF.deployTripVault(tsys, o3);
      const key = o3.hotTrip.keyAt(0);
      const own = lib2.tripwireKeygen("toy");
      const lam = lib2.lamportKeygen(ethers.hexlify(ethers.randomBytes(32)), "keccak");
      const nk = [o3.hot0.current(), lam.commitment, own.commitment];
      const dg = TF.tripDigest({ chainId: tsys.chainId, vault: a3, action: 1, nonce: 0n, to: other.address, amount: 1n, nextKeys: nk });
      const fk = lib2.tripwireKeygen("toy");
      const fp = BF.forceCommitment(fk.pub, dg, key.commitment);
      const rv = [];
      for (let i = 0; i < 256; i++) rv.push(fk.secret[2 * i + BF.bitAt(dg, i)]);
      const sig = lib2.assembleSignature("toy", dg, rv, fp);
      const rr = await (await v3.announce(other.address, 1n, nk, [o3.hot0.sign(dg), o3.hot1.unsafeSignAt(0, dg), sig])).wait();
      const info = TF.announcedInfo(v3, rr);
      const q = lib2.keyMismatches("toy", key.publicValues, dg, info.blob)[0];
      const km = await (await v3.vetoKeyMismatch(info.id, key.publicValues, q, lib2.revealedValue("toy", info.blob, q), lib2.merkleProof("toy", info.blob, q))).wait();
      rec("TripwireVault (toy tripwire)", "vetoKeyMismatch", km, await txBytes(km), "real params: +15 KiB public key, ~+620k gas");
    }
    // second-signature veto: the measured case is the owner's key signing two parameter sets for one nonce
    // (the same evidence a front-run leaves); toy and real parameters
    for (const [label, p] of [["TripwireVault (toy tripwire)", "toy"], ["TripwireVault (real params)", "keccak"]]) {
      const o5 = TF.makeTripOwner({ hotTrip: p });
      const { vault: v5, address: a5 } = await TF.deployTripVault(tsys, o5);
      const s5 = await TF.signHot(tsys, v5, o5, payee.address, 1n);
      const info = TF.announcedInfo(v5, await (await v5.announce(payee.address, 1n, s5.nextKeys, s5.sigs)).wait());
      const d5 = TF.tripDigest({ chainId: tsys.chainId, vault: a5, action: 1, nonce: 0n, to: other.address, amount: 1n, nextKeys: s5.nextKeys });
      const sig5 = o5.hotTrip.unsafeSignAt(0, d5);
      const ss = await (await v5.vetoSecondSignature(info.id, other.address, 1n, s5.nextKeys, sig5)).wait();
      rec(label, "vetoSecondSignature (hot -> cold-only)", ss, await txBytes(ss), `tripwire signature ${ethers.dataLength(sig5)} B`);
    }
    // registry collision report (toy)
    const reg = tsys.registry;
    await reg.fund(TF.T.TOY, { value: 1000n });
    const xa = "0x01020304";
    const xb = BF.secondPreimage(xa);
    const cm = await (await reg.commitCollision(await reg.collisionCommitment(TF.T.TOY, xa, xb, payee.address))).wait();
    rec("registry", "commitCollision", cm, await txBytes(cm));
    const rp = await (await reg.reportCollision(TF.T.TOY, xa, xb, payee.address)).wait();
    rec("registry", "reportCollision (toy; real params +120 B calldata)", rp, await txBytes(rp), "marks BROKEN");
    await ethers.provider.send("hardhat_mine", ["0x40"]);
    const pb = await (await reg.payCollisionBounty(TF.T.TOY)).wait();
    rec("registry", "payCollisionBounty", pb, await txBytes(pb), "pays bounty");
  });

  after(function () {
    const net = hre.network.config;
    const lines = [];
    lines.push("# Gas report (generated by test/gas.test.js)");
    lines.push("");
    lines.push(`Hardhat ${require("hardhat/package.json").version}, local network, hardfork \`${net.hardfork ?? "default"}\`, solc 0.8.28, optimizer 200 runs, evm cancun.`);
    lines.push("Gas is `gasUsed` of the receipt: includes the 21,000 base cost and calldata.");
    lines.push("Prague and later (this run included) apply the EIP-7623 calldata floor: a transaction pays at least");
    lines.push("21,000 + 10 gas per zero byte + 40 gas per non-zero byte of calldata. Lamport signatures are random bytes, so every");
    lines.push("Lamport transaction is priced by that floor (16 KiB ~ 655k gas per Lamport signature), not by its computation.");
    lines.push("Run `GAS_HARDFORK=cancun npx hardhat test test/gas.test.js` to see pre-Prague prices (writes gas-report-cancun.md).");
    lines.push("");
    lines.push("| group | action | gas used | calldata bytes | note |");
    lines.push("|---|---|---:|---:|---|");
    for (const r of rows) lines.push(`| ${r.group} | ${r.action} | ${r.gas.toLocaleString("en-US")} | ${r.calldataBytes.toLocaleString("en-US")} | ${r.note} |`);
    lines.push("");
    const out = process.env.GAS_HARDFORK ? `gas-report-${process.env.GAS_HARDFORK}.md` : "gas-report.md";
    fs.writeFileSync(path.join(__dirname, "..", out), lines.join("\n"));
    console.log("\n" + lines.join("\n"));
  });
});
