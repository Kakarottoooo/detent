"use strict";
// Deployment and signing helpers for TripwireVault tests.
// TEST-ONLY: canary secrets as in fixtures.js; the TripwireToy scheme is deliberately breakable.
const { ethers } = require("hardhat");
const lib = require("../lib");
const F = require("./fixtures");

const T = { ECDSA: 0, LK: 1, LS: 2, WK: 3, TK: 4, TS: 5, TOY: 6 };
const HOT_DELAY = 24 * 3600;
const COLD_DELAY = 48 * 3600;

async function deployTripSystem() {
  const base = await F.deploySchemes();
  const tk = await ethers.deployContract("TripwireKeccak");
  const ts = await ethers.deployContract("TripwireSha256");
  const toy = await ethers.deployContract("TripwireToy");
  const secrets = F.testCanarySecrets();
  const prod = lib.productionCanaries("TEST-ONLY tripwire registry");
  const init = [
    [await base.ecdsa.getAddress(), 1, ethers.zeroPadValue(secrets.ecdsa.address, 32), "ECDSA"],
    [await base.lk.getAddress(), 2, secrets.lamportKeccak.commitment, "Lamport-Keccak"],
    [await base.ls.getAddress(), 3, secrets.lamportSha256.commitment, "Lamport-SHA256"],
    [await base.wk.getAddress(), 2, secrets.wotsKeccak.commitment, "WOTS-Keccak"],
    [await tk.getAddress(), 2, prod.tripwireKeccak, "Tripwire-Keccak"],
    [await ts.getAddress(), 3, prod.tripwireSha256, "Tripwire-SHA256"],
    [await toy.getAddress(), 2, ethers.id("TEST-ONLY toy canary (no secret)"), "TEST-ONLY Tripwire-Toy"],
  ];
  const registry = await ethers.deployContract("AlgorithmRegistry", [init]);
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return {
    schemes: { ...base, tk, ts, toy },
    canary: secrets,
    registry,
    registryAddress: await registry.getAddress(),
    chainId,
  };
}

const TRIP_SCHEME = { keccak: T.TK, sha256: T.TS, toy: T.TOY };

/** Owner keys. hotTrip/coldTrip: "keccak" | "sha256" | "toy". Tripwire keys come from crypto.randomBytes. */
function makeTripOwner(opts = {}) {
  const tag = ethers.hexlify(ethers.randomBytes(8));
  const m = (s) => ethers.id(`TEST-ONLY trip owner ${tag} ${s}`);
  const hotTrip = opts.hotTrip ?? "keccak";
  const coldTrip = opts.coldTrip ?? "sha256";
  return {
    hot0: new lib.EcdsaSlot(m("hot ecdsa")),
    hot1: new lib.OneTimeKeyChain("lamport-keccak", m("hot keccak"), "hot1"),
    hotTrip: new lib.TripwireKeyPool(hotTrip, opts.pool ?? 4),
    cancel: new lib.OneTimeKeyChain("lamport-sha256", m("cancel"), "cancel"),
    cold0: new lib.OneTimeKeyChain("lamport-keccak", m("cold keccak"), "cold0"),
    cold1: new lib.OneTimeKeyChain("lamport-sha256", m("cold sha"), "cold1"),
    coldTrip: new lib.TripwireKeyPool(coldTrip, opts.pool ?? 4),
    hotTripName: hotTrip,
    coldTripName: coldTrip,
  };
}

function tripConfig(sys, o, over = {}) {
  return {
    registry: over.registry ?? sys.registryAddress,
    hotDelay: over.hotDelay ?? HOT_DELAY,
    coldDelay: over.coldDelay ?? COLD_DELAY,
    hotSchemes: over.hotSchemes ?? [T.ECDSA, T.LK, TRIP_SCHEME[o.hotTripName]],
    hotKeys: over.hotKeys ?? [o.hot0.current(), o.hot1.current(), o.hotTrip.current()],
    cancelScheme: over.cancelScheme ?? T.LS,
    cancelKey: over.cancelKey ?? o.cancel.current(),
    coldSchemes: over.coldSchemes ?? [T.LK, T.LS, TRIP_SCHEME[o.coldTripName]],
    coldKeys: over.coldKeys ?? [o.cold0.current(), o.cold1.current(), o.coldTrip.current()],
  };
}

async function deployTripVault(sys, o, opts = {}) {
  const vault = await ethers.deployContract("TripwireVault", [tripConfig(sys, o, opts)]);
  const address = await vault.getAddress();
  if (opts.fund !== 0n) {
    const [funder] = await ethers.getSigners();
    await funder.sendTransaction({ to: address, value: opts.fund ?? ethers.parseEther("10") });
  }
  return { vault, address, receipt: await vault.deploymentTransaction().wait() };
}

const coder = ethers.AbiCoder.defaultAbiCoder();
const DOMAIN = ethers.id("Detent.TripwireVault.v0");
function tripDigest({ chainId, vault, action, nonce, to, amount, nextKeys }) {
  return ethers.keccak256(
    coder.encode(
      ["bytes32", "uint256", "address", "uint8", "uint256", "address", "uint256", "bytes32", "bytes32", "bytes32"],
      [DOMAIN, chainId, vault, action, nonce, to, amount, ...nextKeys],
    ),
  );
}

function parse(vault, receipt, name) {
  return receipt.logs.map((l) => { try { return vault.interface.parseLog(l); } catch { return null; } }).filter((e) => e && e.name === name);
}

async function signHot(sys, vault, o, to, amount, opts = {}) {
  const nonce = opts.nonce ?? (await vault.hotNonce());
  const nextKeys = opts.nextKeys ?? [o.hot0.next(), o.hot1.next(), o.hotTrip.next()];
  const digest = tripDigest({ chainId: sys.chainId, vault: await vault.getAddress(), action: 1, nonce, to, amount, nextKeys });
  const u = opts.unsafe;
  const sigs = [
    o.hot0.sign(digest),
    u ? o.hot1.unsafeSignAt(o.hot1.index, digest) : o.hot1.sign(digest),
    u ? o.hotTrip.unsafeSignAt(o.hotTrip.index, digest) : o.hotTrip.sign(digest),
  ];
  return { nextKeys, sigs, digest };
}

async function signCold(sys, vault, o, to, amount, opts = {}) {
  const nonce = opts.nonce ?? (await vault.coldNonce());
  const nextKeys = opts.nextKeys ?? [o.cold0.next(), o.cold1.next(), o.coldTrip.next()];
  const digest = tripDigest({ chainId: sys.chainId, vault: await vault.getAddress(), action: 3, nonce, to, amount, nextKeys });
  const u = opts.unsafe;
  const sigs = [
    u ? o.cold0.unsafeSignAt(o.cold0.index, digest) : o.cold0.sign(digest),
    u ? o.cold1.unsafeSignAt(o.cold1.index, digest) : o.cold1.sign(digest),
    u ? o.coldTrip.unsafeSignAt(o.coldTrip.index, digest) : o.coldTrip.sign(digest),
  ];
  return { nextKeys, sigs, digest };
}

function announcedInfo(vault, receipt) {
  const a = parse(vault, receipt, "Announced")[0];
  const r = parse(vault, receipt, "TripwireRevealed")[0];
  return { id: a.args.id, digest: a.args.digest, blob: r.args.revealed, root: r.args.root, tripKey: r.args.tripKey, receipt };
}

async function hotAnnounce(sys, vault, o, to, amount, sender) {
  const { nextKeys, sigs } = await signHot(sys, vault, o, to, amount);
  const v = sender ? vault.connect(sender) : vault;
  const receipt = await (await v.announce(to, amount, nextKeys, sigs)).wait();
  o.hot0.advance();
  o.hot1.advance();
  o.hotTrip.advance();
  return announcedInfo(vault, receipt);
}

/** Cold announce. The owner's chains advance only after coldFinalize (the vault installs keys then). */
async function coldAnnounce(sys, vault, o, to, amount, opts = {}) {
  const { nextKeys, sigs } = await signCold(sys, vault, o, to, amount, opts);
  const v = opts.sender ? vault.connect(opts.sender) : vault;
  const receipt = await (await v.coldAnnounce(to, amount, nextKeys, sigs)).wait();
  return announcedInfo(vault, receipt);
}

async function coldFinalize(vault, o, id, sender) {
  const v = sender ? vault.connect(sender) : vault;
  const receipt = await (await v.coldFinalize(id)).wait();
  o.cold0.advance();
  o.cold1.advance();
  o.coldTrip.advance();
  return receipt;
}

async function hotCancel(sys, vault, o, id, sender) {
  const nonce = await vault.cancelNonce();
  const next = o.cancel.next();
  const digest = ethers.keccak256(
    coder.encode(
      ["bytes32", "uint256", "address", "uint8", "uint256", "uint256", "bytes32"],
      [DOMAIN, sys.chainId, await vault.getAddress(), 2, nonce, id, next],
    ),
  );
  const v = sender ? vault.connect(sender) : vault;
  const receipt = await (await v.cancel(id, next, o.cancel.sign(digest))).wait();
  o.cancel.advance();
  return receipt;
}

/** Veto with a value collision found by a watcher: x = owner's value, xStar = revealed value. */
function vetoArgs(p, info, c) {
  return [info.id, c.position, c.xStar, lib.merkleProof(p, info.blob, c.position), c.x];
}

module.exports = {
  T,
  HOT_DELAY,
  COLD_DELAY,
  TRIP_SCHEME,
  deployTripSystem,
  makeTripOwner,
  tripConfig,
  deployTripVault,
  tripDigest,
  parse,
  signHot,
  signCold,
  hotAnnounce,
  coldAnnounce,
  coldFinalize,
  hotCancel,
  vetoArgs,
  announcedInfo,
};
