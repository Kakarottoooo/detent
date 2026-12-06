"use strict";
// Exact message hashes signed for the vault and the registry. Must match RatchetVault.sol / AlgorithmRegistry.sol;
// test/messages.test.js checks equality against the contracts' view functions.
const { ethers } = require("ethers");

const coder = ethers.AbiCoder.defaultAbiCoder();
const VAULT_DOMAIN = ethers.id("Detent.RatchetVault.v0");
const CLAIM_DOMAIN = ethers.id("Detent.AlgorithmRegistry.claim.v0");
const ACTION = { ANNOUNCE: 1, CANCEL: 2, COLD_SPEND: 3 };

function announceDigest({ chainId, vault, nonce, to, amount, nextKeys }) {
  return ethers.keccak256(
    coder.encode(
      ["bytes32", "uint256", "address", "uint8", "uint256", "address", "uint256", "bytes32", "bytes32"],
      [VAULT_DOMAIN, chainId, vault, ACTION.ANNOUNCE, nonce, to, amount, nextKeys[0], nextKeys[1]],
    ),
  );
}

function cancelDigest({ chainId, vault, nonce, id, nextCancelKey }) {
  return ethers.keccak256(
    coder.encode(
      ["bytes32", "uint256", "address", "uint8", "uint256", "uint256", "bytes32"],
      [VAULT_DOMAIN, chainId, vault, ACTION.CANCEL, nonce, id, nextCancelKey],
    ),
  );
}

function coldSpendDigest({ chainId, vault, nonce, to, amount, nextKeys }) {
  return ethers.keccak256(
    coder.encode(
      ["bytes32", "uint256", "address", "uint8", "uint256", "address", "uint256", "bytes32", "bytes32"],
      [VAULT_DOMAIN, chainId, vault, ACTION.COLD_SPEND, nonce, to, amount, nextKeys[0], nextKeys[1]],
    ),
  );
}

function claimMessage({ chainId, registry, schemeId, payee }) {
  return ethers.keccak256(
    coder.encode(["bytes32", "uint256", "address", "uint8", "address"], [CLAIM_DOMAIN, chainId, registry, schemeId, payee]),
  );
}

module.exports = { announceDigest, cancelDigest, coldSpendDigest, claimMessage, VAULT_DOMAIN, CLAIM_DOMAIN, ACTION };
