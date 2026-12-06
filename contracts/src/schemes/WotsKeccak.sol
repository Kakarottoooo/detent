// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "../ISigScheme.sol";

/// @title Winternitz one-time signature over keccak256, w = 16 (family: Keccak). EXPERIMENTAL.
/// @notice WOTS+-style (tweakable hash with a per-key public seed and a chain/step address in every hash),
/// but NOT byte-compatible with RFC 8391 and not independently reviewed. Use LamportKeccak where in doubt.
///
/// Parameters: n = 32 bytes, w = 16, len1 = 64 message digits, len2 = 3 checksum digits, 67 chains.
/// Chain step:   F(seed, i, j, x) = keccak256(seed || bytes32((i << 8) | j) || x)   (step j -> j+1)
/// Chain end:    end_i = F^15 starting from sk_i (steps 0..14).
/// Commitment:   keccak256(seed || end_0 || ... || end_66)          (2176 bytes hashed)
/// Signature:    seed || v_0 || ... || v_66 with v_i = chain value at step d_i (2176 bytes)
/// Digits:       d_0..d_63 are the nibbles of the message hash, most significant first;
///               checksum c = sum(15 - d_i) (max 960), d_64 = c>>8 & 15, d_65 = c>>4 & 15, d_66 = c & 15.
contract WotsKeccak is ISigScheme {
    uint256 internal constant SIG_LEN = 2176;

    function verify(bytes calldata key, bytes32 messageHash, bytes calldata signature)
        external
        pure
        override
        returns (bool)
    {
        if (key.length != 32 || signature.length != SIG_LEN) return false;
        bytes32 result;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, signature.offset, SIG_LEN)
            let tmp := add(ptr, SIG_LEN)
            mstore(tmp, mload(ptr))
            let csum := 0
            for { let i := 0 } lt(i, 67) { i := add(i, 1) } {
                let d
                switch lt(i, 64)
                case 1 {
                    d := and(shr(sub(252, shl(2, i)), messageHash), 15)
                    csum := add(csum, sub(15, d))
                }
                default { d := and(shr(shl(2, sub(66, i)), csum), 15) }
                let p := add(ptr, shl(5, add(i, 1)))
                let v := mload(p)
                for { let j := d } lt(j, 15) { j := add(j, 1) } {
                    mstore(add(tmp, 32), or(shl(8, i), j))
                    mstore(add(tmp, 64), v)
                    v := keccak256(tmp, 96)
                }
                mstore(p, v)
            }
            result := keccak256(ptr, SIG_LEN)
        }
        return result == bytes32(key);
    }

    function oneTime() external pure override returns (bool) {
        return true;
    }
}
