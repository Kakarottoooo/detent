"use strict";
// Prints the production canary keys for a public label and cross-checks them against CanaryHelper on the
// local Hardhat network.   Usage:  npx hardhat run scripts/print-canaries.js
//                          or:     CANARY_LABEL="..." npx hardhat run scripts/print-canaries.js
const hre = require("hardhat");
const lib = require("../lib");
const { DEFAULT_LABEL } = require("./canary-config");

async function main() {
  const label = process.env.CANARY_LABEL || DEFAULT_LABEL;
  const c = lib.productionCanaries(label);
  console.log(`label: ${JSON.stringify(label)}`);
  console.log("ECDSA canary (a secp256k1 point nobody knows the discrete log of):");
  console.log(`  counter    ${c.ecdsa.counter}`);
  console.log(`  x          0x${c.ecdsa.x.toString(16).padStart(64, "0")}`);
  console.log(`  y          0x${c.ecdsa.y.toString(16).padStart(64, "0")}`);
  console.log(`  publicKey  ${c.ecdsa.publicKey}`);
  console.log(`  address    ${c.ecdsa.address}`);
  console.log(`  registry key (32 bytes) ${c.ecdsa.key32}`);
  console.log(`Lamport-Keccak canary commitment  ${c.lamportKeccak}`);
  console.log(`Lamport-SHA256 canary commitment  ${c.lamportSha256}`);
  console.log(`WOTS-Keccak canary commitment     ${c.wotsKeccak}`);
  console.log(`Tripwire-Keccak canary commitment ${c.tripwireKeccak}`);
  console.log(`Tripwire-SHA256 canary commitment ${c.tripwireSha256}`);

  if (hre.network.name === "hardhat") {
    const helper = await hre.ethers.deployContract("CanaryHelper");
    const e = await helper.ecdsaCanary(label);
    const ok =
      e.addr === c.ecdsa.address &&
      (await helper.lamportKeccakCanary(label)) === c.lamportKeccak &&
      (await helper.lamportSha256Canary(label)) === c.lamportSha256 &&
      (await helper.wotsKeccakCanary(label)) === c.wotsKeccak &&
      (await helper.tripwireKeccakCanary(label)) === c.tripwireKeccak &&
      (await helper.tripwireSha256Canary(label)) === c.tripwireSha256;
    console.log(`on-chain CanaryHelper agrees: ${ok}`);
    if (!ok) process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
