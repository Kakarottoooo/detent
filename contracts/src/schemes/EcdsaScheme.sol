// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "../ISigScheme.sol";

/// @title secp256k1 ECDSA verifier (family: elliptic curve)
/// @notice Key = a 20-byte address, or the same address left-padded to 32 bytes (upper 12 bytes zero).
/// The signature is 65 bytes r || s || v over the RAW 32-byte message hash (no EIP-191 prefix).
/// High-s signatures and v not in {27, 28} are rejected, so signatures are not malleable.
contract EcdsaScheme is ISigScheme {
    // secp256k1n / 2
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    function verify(bytes calldata key, bytes32 messageHash, bytes calldata signature)
        external
        pure
        override
        returns (bool)
    {
        address expected;
        if (key.length == 20) {
            expected = address(bytes20(key));
        } else if (key.length == 32) {
            uint256 word = uint256(bytes32(key));
            if (word >> 160 != 0) return false;
            expected = address(uint160(word));
        } else {
            return false;
        }
        if (expected == address(0) || signature.length != 65) return false;
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (v != 27 && v != 28) return false;
        if (uint256(s) > HALF_N || uint256(s) == 0 || uint256(r) == 0) return false;
        address signer = ecrecover(messageHash, v, r, s);
        return signer != address(0) && signer == expected;
    }

    function oneTime() external pure override returns (bool) {
        return false;
    }
}
