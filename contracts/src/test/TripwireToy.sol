// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {TripwireBase} from "../schemes/TripwireBase.sol";

/// @title TEST-ONLY toy tripwire: 4-byte secrets, 2-byte public values, 2-byte key commitment.
/// @notice Deliberately tiny so the tests can REALLY brute-force it (2^16 work per preimage, second preimage
/// or commitment collision). It must never be registered in a production registry. Hash = first bytes of
/// keccak256. A guess of a 4-byte secret from its 2-byte hash succeeds with probability about 2^-16.
contract TripwireToy is TripwireBase {
    constructor() TripwireBase(4, 2) {}

    function _hashMem(uint256 ptr, uint256 len) internal pure override returns (bytes32 h) {
        assembly {
            h := keccak256(ptr, len)
        }
    }

    /// @dev Truncated to 2 bytes so a test can brute-force a key-commitment collision (veto type 2).
    function _commitMem(uint256 ptr, uint256 len) internal pure override returns (bytes32 h) {
        assembly {
            h := and(keccak256(ptr, len), shl(240, 0xffff))
        }
    }
}
