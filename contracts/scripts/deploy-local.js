"use strict";
// Deploys schemes, a production-canary registry, the factory and CanaryHelper to the LOCAL Hardhat network.
//   npx hardhat run scripts/deploy-local.js
const hre = require("hardhat");
const { deployCore, DEFAULT_LABEL } = require("./canary-config");

async function main() {
  if (hre.network.name !== "hardhat" && hre.network.name !== "localhost") {
    throw new Error(`deploy-local.js only runs on the local network, not ${hre.network.name}`);
  }
  const label = process.env.CANARY_LABEL || DEFAULT_LABEL;
  const { addresses } = await deployCore(hre.ethers, label);
  console.log(JSON.stringify({ network: hre.network.name, label, ...addresses }, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
