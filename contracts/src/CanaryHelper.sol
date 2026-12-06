// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// @title CanaryHelper: derive "nothing-up-my-sleeve" canary keys from a public string.
/// @notice Everyone can recompute these keys from the label, and nobody knows a matching secret:
///  - ECDSA: a secp256k1 POINT found by hashing the label (try-and-increment). Its discrete log is unknown.
///    IMPORTANT: the canary must be a published public key, not just a hashed address. An attacker who can
///    break ECDSA (e.g. with Shor's algorithm) needs the public key; an address derived from a random hash has
///    no known public key and could never be claimed, so it would not detect a break at all.
///  - Lamport: each public value is a hash of (label, index, bit). Signing needs 256 preimages.
///  - WOTS: each chain end is a hash of (label, chain index). Signing needs preimages of the tweaked chain hash.
/// The same derivation is implemented in lib/canary.js; tests check that both agree.
contract CanaryHelper {
    uint256 internal constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    error SqrtFailed();

    /// @notice Returns the canary public key (x, y) with y even; addr = keccak256(x || y)[12:]; the counter
    /// used; and key32 = the 32-byte left-padded address to put in the registry.
    function ecdsaCanary(string calldata label)
        external
        view
        returns (uint256 x, uint256 y, address addr, uint32 counter, bytes32 key32)
    {
        for (counter = 0;; counter++) {
            x = uint256(keccak256(abi.encodePacked("Detent.canary.ecdsa.v0", label, counter)));
            if (x >= P) continue;
            uint256 rhs = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
            y = _modexp(rhs, (P + 1) / 4);
            if (mulmod(y, y, P) != rhs) continue;
            if (y & 1 == 1) y = P - y;
            addr = address(uint160(uint256(keccak256(abi.encodePacked(x, y)))));
            key32 = bytes32(uint256(uint160(addr)));
            return (x, y, addr, counter, key32);
        }
    }

    // Hash-based canary values are always H(base || bytes32(index)): their only KNOWN preimage is 64 bytes long,
    // while the verifiers hash exactly 32 bytes (Lamport) or exactly 96 bytes (WOTS chain step). A naive
    // H(prefix || label || index) would be claimable by anyone for a label that makes that string exactly
    // 32 bytes long (see test "canary derivation pitfall").

    function lamportKeccakCanary(string calldata label) external pure returns (bytes32) {
        bytes32 base = keccak256(abi.encodePacked("Detent.canary.lamport.v0", label));
        bytes memory pk = new bytes(16384);
        for (uint256 k = 0; k < 512; k++) {
            _store(pk, k, keccak256(abi.encode(base, k)));
        }
        return keccak256(pk);
    }

    function lamportSha256Canary(string calldata label) external pure returns (bytes32) {
        bytes32 base = sha256(abi.encodePacked("Detent.canary.lamport.v0", label));
        bytes memory pk = new bytes(16384);
        for (uint256 k = 0; k < 512; k++) {
            _store(pk, k, sha256(abi.encode(base, k)));
        }
        return sha256(pk);
    }

    function wotsKeccakCanary(string calldata label) external pure returns (bytes32) {
        bytes32 base = keccak256(abi.encodePacked("Detent.canary.wots.v0", label));
        bytes memory pk = new bytes(2176);
        _store(pk, 0, keccak256(abi.encode(base, type(uint256).max))); // public seed
        for (uint256 i = 0; i < 67; i++) {
            _store(pk, i + 1, keccak256(abi.encode(base, i))); // chain ends
        }
        return keccak256(pk);
    }

    /// @notice Tripwire canary. Tripwire verifiers hash 64-byte values, so values are H(base || k || 1): the
    /// known preimage is 96 bytes, never a valid 64-byte signature value.
    function tripwireKeccakCanary(string calldata label) external pure returns (bytes32) {
        bytes32 base = keccak256(abi.encodePacked("Detent.canary.tripwire.v0", label));
        bytes memory pk = new bytes(16384);
        for (uint256 k = 0; k < 512; k++) {
            _store(pk, k, keccak256(abi.encode(base, k, uint256(1))));
        }
        return keccak256(pk);
    }

    function tripwireSha256Canary(string calldata label) external pure returns (bytes32) {
        bytes32 base = sha256(abi.encodePacked("Detent.canary.tripwire.v0", label));
        bytes memory pk = new bytes(16384);
        for (uint256 k = 0; k < 512; k++) {
            _store(pk, k, sha256(abi.encode(base, k, uint256(1))));
        }
        return sha256(pk);
    }

    function _store(bytes memory buf, uint256 word, bytes32 v) private pure {
        assembly ("memory-safe") {
            mstore(add(add(buf, 32), shl(5, word)), v)
        }
    }

    function _modexp(uint256 base, uint256 e) private view returns (uint256 r) {
        bool ok;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 32)
            mstore(add(ptr, 32), 32)
            mstore(add(ptr, 64), 32)
            mstore(add(ptr, 96), base)
            mstore(add(ptr, 128), e)
            mstore(add(ptr, 160), P)
            ok := staticcall(gas(), 0x05, ptr, 192, ptr, 32)
            r := mload(ptr)
        }
        if (!ok) revert SqrtFailed();
    }
}
