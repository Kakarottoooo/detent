require("@nomicfoundation/hardhat-toolbox");

// Only the local Hardhat network is configured by default. The Sepolia entry exists solely so that
// scripts/deploy-sepolia.js can run when an operator explicitly provides SEPOLIA_RPC_URL and
// DEPLOYER_PRIVATE_KEY in the environment. Nothing in this repo runs it automatically.
const networks = {
  hardhat: {
    // Lamport signatures make announce/coldSpend calldata 16-33 KiB.
    blockGasLimit: 30_000_000,
    // Optional: compare gas under an older fork, e.g. GAS_HARDFORK=cancun (see test/gas.test.js).
    ...(process.env.GAS_HARDFORK ? { hardfork: process.env.GAS_HARDFORK } : {}),
  },
};
if (process.env.SEPOLIA_RPC_URL && process.env.DEPLOYER_PRIVATE_KEY) {
  networks.sepolia = {
    url: process.env.SEPOLIA_RPC_URL,
    accounts: [process.env.DEPLOYER_PRIVATE_KEY],
    chainId: 11155111,
  };
}

module.exports = {
  solidity: {
    version: "0.8.28",
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: "cancun",
    },
  },
  paths: {
    sources: "./src",
    tests: "./test",
    cache: "./cache",
    artifacts: "./artifacts",
  },
  networks,
  mocha: { timeout: 300_000 },
};
