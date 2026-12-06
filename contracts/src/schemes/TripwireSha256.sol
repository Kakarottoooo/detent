// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {TripwireBase} from "./TripwireBase.sol";

/// @title Tripwire over SHA-256 (0x02 precompile): 64-byte secrets, 32-byte public values (family: SHA-2).
contract TripwireSha256 is TripwireBase {
    error Sha256Failed();

    constructor() TripwireBase(64, 32) {}

    function _hashMem(uint256 ptr, uint256 len) internal view override returns (bytes32 h) {
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x02, ptr, len, 0x00, 32)
            h := mload(0x00)
        }
        if (!ok) revert Sha256Failed();
    }
}
