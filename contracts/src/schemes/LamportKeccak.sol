// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "../ISigScheme.sol";

/// @title Lamport one-time signature over keccak256 (family: Keccak)
/// @notice Secret key: 256 pairs sk[i][0], sk[i][1] of 32 bytes. Public values pk[i][b] = keccak256(sk[i][b]).
/// Key commitment (32 bytes) = keccak256(pk[0][0] || pk[0][1] || pk[1][0] || ... || pk[255][1]) (16384 bytes hashed).
/// Signature (16384 bytes): 512 words in the same order; for bit i of the message hash (MSB first) the word at
/// position 2i+bit is the preimage sk[i][bit], and the other word of the pair is the public value pk[i][1-bit].
///
/// Why a flat hash and not a Merkle root: the verifier needs 256 revealed preimages anyway, and with a flat
/// commitment the signature only has to add the 256 unrevealed public values (8 KiB). A Merkle root over the
/// 512 values would need an authentication path per revealed leaf (up to 9 x 32 bytes each, about 72 KiB in
/// total before de-duplication), which costs far more calldata gas than one keccak over 16 KiB (about 3.1k gas).
contract LamportKeccak is ISigScheme {
    uint256 internal constant SIG_LEN = 16384;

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
            for { let i := 0 } lt(i, 256) { i := add(i, 1) } {
                let bit := and(shr(sub(255, i), messageHash), 1)
                let p := add(ptr, shl(5, add(shl(1, i), bit)))
                mstore(p, keccak256(p, 32))
            }
            result := keccak256(ptr, SIG_LEN)
        }
        return result == bytes32(key);
    }

    function oneTime() external pure override returns (bool) {
        return true;
    }
}
