"use strict";
// Production registry layout shared by the deploy scripts. Canary keys come from a PUBLIC label; nobody knows
// a matching secret. Publish the label (and this file) before deployment so anyone can recompute the keys.
const lib = require("../lib");

const DEFAULT_LABEL = "Detent RatchetVault canary v0";

const FAMILY = { EC: 1, KECCAK: 2, SHA2: 3 };

function productionSchemeInit(addresses, label = DEFAULT_LABEL) {
  const c = lib.productionCanaries(label);
  return {
    canaries: c,
    init: [
      [addresses.ecdsa, FAMILY.EC, c.ecdsa.key32, "ECDSA-secp256k1"],
      [addresses.lamportKeccak, FAMILY.KECCAK, c.lamportKeccak, "Lamport-Keccak256"],
      [addresses.lamportSha256, FAMILY.SHA2, c.lamportSha256, "Lamport-SHA256"],
      [addresses.wotsKeccak, FAMILY.KECCAK, c.wotsKeccak, "WOTS16-Keccak256 (experimental)"],
      [addresses.tripwireKeccak, FAMILY.KECCAK, c.tripwireKeccak, "Tripwire-Keccak256 (64-byte secrets)"],
      [addresses.tripwireSha256, FAMILY.SHA2, c.tripwireSha256, "Tripwire-SHA256 (64-byte secrets)"],
    ],
  };
}

async function deployCore(ethers, label) {
  const ecdsa = await ethers.deployContract("EcdsaScheme");
  const lk = await ethers.deployContract("LamportKeccak");
  const ls = await ethers.deployContract("LamportSha256");
  const wk = await ethers.deployContract("WotsKeccak");
  const tk = await ethers.deployContract("TripwireKeccak");
  const ts = await ethers.deployContract("TripwireSha256");
  for (const c of [ecdsa, lk, ls, wk, tk, ts]) await c.waitForDeployment();
  const addresses = {
    ecdsa: await ecdsa.getAddress(),
    lamportKeccak: await lk.getAddress(),
    lamportSha256: await ls.getAddress(),
    wotsKeccak: await wk.getAddress(),
    tripwireKeccak: await tk.getAddress(),
    tripwireSha256: await ts.getAddress(),
  };
  const { init, canaries } = productionSchemeInit(addresses, label);
  const registry = await ethers.deployContract("AlgorithmRegistry", [init]);
  await registry.waitForDeployment();
  const factory = await ethers.deployContract("VaultFactory");
  await factory.waitForDeployment();
  const helper = await ethers.deployContract("CanaryHelper");
  await helper.waitForDeployment();
  return {
    addresses: {
      ...addresses,
      registry: await registry.getAddress(),
      factory: await factory.getAddress(),
      canaryHelper: await helper.getAddress(),
    },
    canaries,
  };
}

module.exports = { DEFAULT_LABEL, productionSchemeInit, deployCore };
