"use strict";
// Sepolia TESTNET deployment of the shared contracts (schemes, registry with production canaries, factory,
// CanaryHelper). NOT run by anyone in this repo so far. Requires, in the environment:
//   SEPOLIA_RPC_URL        an RPC endpoint
//   DEPLOYER_PRIVATE_KEY   a throwaway testnet-only key (never a key that holds real funds)
// and an explicit confirmation:
//   CONFIRM_SEPOLIA_DEPLOY=yes
// Usage:  npx hardhat run scripts/deploy-sepolia.js --network sepolia
// The `sepolia` network only exists in hardhat.config.js when both env variables are set.
const hre = require("hardhat");
const { deployCore, DEFAULT_LABEL } = require("./canary-config");

async function main() {
  const missing = ["SEPOLIA_RPC_URL", "DEPLOYER_PRIVATE_KEY"].filter((k) => !process.env[k]);
  if (missing.length) throw new Error(`refusing to run: missing environment variable(s) ${missing.join(", ")}`);
  if (hre.network.name !== "sepolia") throw new Error(`refusing to run: network is ${hre.network.name}, expected sepolia`);
  const { chainId } = await hre.ethers.provider.getNetwork();
  if (chainId !== 11155111n) throw new Error(`refusing to run: chain id ${chainId} is not Sepolia (11155111)`);
  if (process.env.CONFIRM_SEPOLIA_DEPLOY !== "yes") throw new Error("refusing to run: set CONFIRM_SEPOLIA_DEPLOY=yes");

  const label = process.env.CANARY_LABEL || DEFAULT_LABEL;
  const [deployer] = await hre.ethers.getSigners();
  console.log(`deployer ${deployer.address}, label ${JSON.stringify(label)}`);
  const { addresses } = await deployCore(hre.ethers, label);
  console.log(JSON.stringify({ network: "sepolia", label, ...addresses }, null, 2));
}

main().catch((e) => {
  console.error(e.message ?? e);
  process.exitCode = 1;
});
