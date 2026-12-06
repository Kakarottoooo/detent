// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "../ISigScheme.sol";

/// @title Lamport one-time signature over SHA-256 (family: SHA-2)
/// @notice Identical layout to LamportKeccak, but every hash (public values and the commitment) is SHA-256,
/// computed with the 0x02 precompile. Keys of this scheme must also be DERIVED with SHA-256 (see lib/lamport.js),
/// so that a Keccak break cannot be used to recover a seed and forge this family.
contract LamportSha256 is ISigScheme {
    uint256 internal constant SIG_LEN = 16384;

    function verify(bytes calldata key, bytes32 messageHash, bytes calldata signature)
        external
        view
        override
        returns (bool)
    {
        if (key.length != 32 || signature.length != SIG_LEN) return false;
        bytes32 result;
        bool ok = true;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, signature.offset, SIG_LEN)
            for { let i := 0 } lt(i, 256) { i := add(i, 1) } {
                let bit := and(shr(sub(255, i), messageHash), 1)
                let p := add(ptr, shl(5, add(shl(1, i), bit)))
                ok := and(ok, staticcall(gas(), 0x02, p, 32, p, 32))
            }
            let out := add(ptr, SIG_LEN)
            ok := and(ok, staticcall(gas(), 0x02, ptr, SIG_LEN, out, 32))
            result := mload(out)
        }
        return ok && result == bytes32(key);
    }

    function oneTime() external pure override returns (bool) {
        return true;
    }
}
