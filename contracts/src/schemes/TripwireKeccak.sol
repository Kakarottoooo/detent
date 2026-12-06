// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {TripwireBase} from "./TripwireBase.sol";

/// @title Tripwire over keccak256: 64-byte secrets, 32-byte public values (family: Keccak).
/// @notice A guesser who only sees H(x) for a uniformly random 64-byte x hits x with probability at most
/// 2^256 / 2^512 = 2^-256 per position, whatever its computing power (counting argument, docs/07 §2.1).
contract TripwireKeccak is TripwireBase {
    constructor() TripwireBase(64, 32) {}

    function _hashMem(uint256 ptr, uint256 len) internal pure override returns (bytes32 h) {
        assembly {
            h := keccak256(ptr, len)
        }
    }
}
