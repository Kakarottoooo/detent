"use strict";
// Shared deployment and signing helpers for the tests.
//
// *** TEST-ONLY CANARIES ***
// To simulate "scheme X is broken", the registry in these tests is deployed with canary keys whose SECRETS
// THE TEST HOLDS (derived below from fixed, publicly visible test strings). Anyone reading this file can sign
// for them. A production registry must use lib/canary.js productionCanaries(label), for which nobody knows
// a secret. No real algorithm break is claimed or demonstrated anywhere in this repository.
const { ethers } = require("hardhat");
const lib = require("../lib");

const SCHEME = { ECDSA: 0, LAMPORT_KECCAK: 1, LAMPORT_SHA256: 2, WOTS_KECCAK: 3 };
const FAMILY = { EC: 1, KECCAK: 2, SHA2: 3 };
const DELAY = 24 * 3600;

const TEST_ONLY = (s) => ethers.id(`TEST-ONLY DO-NOT-USE ${s}`);

/** Canary secrets held by the test (TEST ONLY). */
function testCanarySecrets() {
  return {
    ecdsa: new ethers.Wallet(TEST_ONLY("canary ecdsa private key")),
    lamportKeccak: lib.lamportKeygen(TEST_ONLY("canary lamport keccak seed"), "keccak"),
    lamportSha256: lib.lamportKeygen(TEST_ONLY("canary lamport sha256 seed"), "sha256"),
    wotsKeccak: lib.wotsKeygen(TEST_ONLY("canary wots keccak seed")),
  };
}

async function deploySchemes() {
  const ecdsa = await ethers.deployContract("EcdsaScheme");
  const lk = await ethers.deployContract("LamportKeccak");
  const ls = await ethers.deployContract("LamportSha256");
  const wk = await ethers.deployContract("WotsKeccak");
  return { ecdsa, lk, ls, wk };
}

async function deploySystem() {
  const schemes = await deploySchemes();
  const canary = testCanarySecrets();
  const init = [
    [await schemes.ecdsa.getAddress(), FAMILY.EC, ethers.zeroPadValue(canary.ecdsa.address, 32), "ECDSA-secp256k1"],
    [await schemes.lk.getAddress(), FAMILY.KECCAK, canary.lamportKeccak.commitment, "Lamport-Keccak256"],
    [await schemes.ls.getAddress(), FAMILY.SHA2, canary.lamportSha256.commitment, "Lamport-SHA256"],
    [await schemes.wk.getAddress(), FAMILY.KECCAK, canary.wotsKeccak.commitment, "WOTS16-Keccak256"],
  ];
  const registry = await ethers.deployContract("AlgorithmRegistry", [init]);
  const factory = await ethers.deployContract("VaultFactory");
  const chainId = (await ethers.provider.getNetwork()).chainId;
  return { schemes, canary, registry, registryAddress: await registry.getAddress(), factory, chainId };
}

/** Sign a canary claim with the test-held canary secret. */
async function canarySignature(sys, schemeId, payee) {
  const msg = lib.claimMessage({ chainId: sys.chainId, registry: await sys.registry.getAddress(), schemeId, payee });
  switch (schemeId) {
    case SCHEME.ECDSA:
      return lib.ecdsaSignRaw(sys.canary.ecdsa, msg);
    case SCHEME.LAMPORT_KECCAK:
      return lib.lamportSign(sys.canary.lamportKeccak, msg);
    case SCHEME.LAMPORT_SHA256:
      return lib.lamportSign(sys.canary.lamportSha256, msg);
    case SCHEME.WOTS_KECCAK:
      return lib.wotsSign(sys.canary.wotsKeccak, msg);
    default:
      throw new Error("bad scheme");
  }
}

async function breakScheme(sys, schemeId, payee) {
  const p = payee ?? ethers.Wallet.createRandom().address;
  return sys.registry.claim(schemeId, p, await canarySignature(sys, schemeId, p));
}

/**
 * An owner's key material (TEST ONLY: random seeds generated per test).
 * hotKeccak: "lamport-keccak" by default, or "wots-keccak" for the WOTS variant.
 */
function makeOwner(opts = {}) {
  const tag = opts.tag ?? ethers.hexlify(ethers.randomBytes(8));
  const master = (s) => ethers.id(`TEST-ONLY owner ${tag} ${s}`);
  const hotKeccakScheme = opts.hotKeccak ?? "lamport-keccak";
  return {
    hot0: new lib.EcdsaSlot(master("hot ecdsa private key")),
    hot1: new lib.OneTimeKeyChain(hotKeccakScheme, master("hot keccak"), "hot1"),
    cancel: new lib.OneTimeKeyChain("lamport-sha256", master("cancel"), "cancel"),
    cold0: new lib.OneTimeKeyChain("lamport-keccak", master("cold keccak"), "cold0"),
    cold1: new lib.OneTimeKeyChain("lamport-sha256", master("cold sha"), "cold1"),
    hotSchemes: [SCHEME.ECDSA, hotKeccakScheme === "wots-keccak" ? SCHEME.WOTS_KECCAK : SCHEME.LAMPORT_KECCAK],
  };
}

function vaultConfig(sys, owner, overrides = {}) {
  return {
    registry: overrides.registry ?? sys.registryAddress,
    delay: overrides.delay ?? DELAY,
    hotSchemes: overrides.hotSchemes ?? owner.hotSchemes,
    hotKeys: overrides.hotKeys ?? [owner.hot0.current(), owner.hot1.current()],
    cancelScheme: overrides.cancelScheme ?? SCHEME.LAMPORT_SHA256,
    cancelKey: overrides.cancelKey ?? owner.cancel.current(),
    coldSchemes: overrides.coldSchemes ?? [SCHEME.LAMPORT_KECCAK, SCHEME.LAMPORT_SHA256],
    coldKeys: overrides.coldKeys ?? [owner.cold0.current(), owner.cold1.current()],
  };
}

async function deployVault(sys, owner, opts = {}) {
  sys.registryAddress = await sys.registry.getAddress();
  const config = vaultConfig(sys, owner, opts);
  const salt = opts.salt ?? ethers.id(`salt ${Math.random()}`);
  const predicted = await sys.factory.computeVaultAddress(config, salt);
  const tx = await sys.factory.deployVault(config, salt);
  const receipt = await tx.wait();
  const vault = await ethers.getContractAt("RatchetVault", predicted);
  if (opts.fund !== 0n) {
    const [funder] = await ethers.getSigners();
    await funder.sendTransaction({ to: predicted, value: opts.fund ?? ethers.parseEther("10") });
  }
  return { vault, address: predicted, config, salt, deployReceipt: receipt };
}

// ---------------------------------------------------------------- signed actions

// opts.unsafe: bypass the wallet's one-signature-per-key guard (used by tests that expect a revert or that
// deliberately model key reuse).
function sgn(chain, digest, opts) {
  return opts.unsafe ? chain.unsafeSignAt(chain.index, digest) : chain.sign(digest);
}

async function signAnnounce(sys, vault, owner, to, amount, opts = {}) {
  const nonce = opts.nonce ?? (await vault.hotNonce());
  const nextKeys = opts.nextKeys ?? [owner.hot0.next(), owner.hot1.next()];
  const digest = lib.announceDigest({
    chainId: opts.chainId ?? sys.chainId,
    vault: opts.vaultAddress ?? (await vault.getAddress()),
    nonce,
    to,
    amount,
    nextKeys,
  });
  const sigs = [owner.hot0.sign(digest), sgn(owner.hot1, digest, opts)];
  return { nextKeys, sigs, digest };
}

/** Announce and, on success, advance the owner's hot chains. Returns { id, receipt }. */
async function announce(sys, vault, owner, to, amount, sender) {
  const { nextKeys, sigs } = await signAnnounce(sys, vault, owner, to, amount);
  const v = sender ? vault.connect(sender) : vault;
  const tx = await v.announce(to, amount, nextKeys, sigs);
  const receipt = await tx.wait();
  owner.hot0.advance();
  owner.hot1.advance();
  const ev = receipt.logs.map((l) => vault.interface.parseLog(l)).find((e) => e && e.name === "Announced");
  return { id: ev.args.id, receipt, event: ev };
}

async function signCancel(sys, vault, owner, id, opts = {}) {
  const nonce = opts.nonce ?? (await vault.cancelNonce());
  const nextCancelKey = opts.nextCancelKey ?? owner.cancel.next();
  const digest = lib.cancelDigest({
    chainId: opts.chainId ?? sys.chainId,
    vault: opts.vaultAddress ?? (await vault.getAddress()),
    nonce,
    id,
    nextCancelKey,
  });
  return { nextCancelKey, sig: sgn(owner.cancel, digest, opts), digest };
}

async function cancel(sys, vault, owner, id, sender) {
  const { nextCancelKey, sig } = await signCancel(sys, vault, owner, id);
  const v = sender ? vault.connect(sender) : vault;
  const receipt = await (await v.cancel(id, nextCancelKey, sig)).wait();
  owner.cancel.advance();
  return { receipt };
}

async function signColdSpend(sys, vault, owner, to, amount, opts = {}) {
  const nonce = opts.nonce ?? (await vault.coldNonce());
  const nextKeys = opts.nextKeys ?? [owner.cold0.next(), owner.cold1.next()];
  const digest = lib.coldSpendDigest({
    chainId: opts.chainId ?? sys.chainId,
    vault: opts.vaultAddress ?? (await vault.getAddress()),
    nonce,
    to,
    amount,
    nextKeys,
  });
  return { nextKeys, sigs: [sgn(owner.cold0, digest, opts), sgn(owner.cold1, digest, opts)], digest };
}

async function coldSpend(sys, vault, owner, to, amount, sender) {
  const { nextKeys, sigs } = await signColdSpend(sys, vault, owner, to, amount);
  const v = sender ? vault.connect(sender) : vault;
  const receipt = await (await v.coldSpend(to, amount, nextKeys, sigs)).wait();
  owner.cold0.advance();
  owner.cold1.advance();
  return { receipt };
}

async function increase(seconds) {
  await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
  await ethers.provider.send("evm_mine", []);
}

module.exports = {
  SCHEME,
  FAMILY,
  DELAY,
  TEST_ONLY,
  testCanarySecrets,
  lib,
  deploySchemes,
  deploySystem,
  canarySignature,
  breakScheme,
  makeOwner,
  vaultConfig,
  deployVault,
  signAnnounce,
  announce,
  signCancel,
  cancel,
  signColdSpend,
  coldSpend,
  increase,
};
