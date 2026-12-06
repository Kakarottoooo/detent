"use strict";
// Hash helpers shared by the Lamport / WOTS / canary code. Inputs are hex strings or Uint8Arrays.
const { ethers } = require("ethers");

const HASHES = {
  keccak: (data) => ethers.keccak256(data),
  sha256: (data) => ethers.sha256(data),
};

function hashFn(name) {
  const h = HASHES[name];
  if (!h) throw new Error(`unknown hash ${name}`);
  return h;
}

function u16(n) {
  return ethers.toBeHex(n, 2);
}
function u8(n) {
  return ethers.toBeHex(n, 1);
}
function u32(n) {
  return ethers.toBeHex(n, 4);
}

module.exports = { hashFn, u8, u16, u32 };
