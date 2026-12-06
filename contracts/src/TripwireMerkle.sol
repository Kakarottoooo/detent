// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// @title Merkle commitment to the 256 values a tripwire signature reveals.
/// @notice leaf(p) = keccak256(0x00 || uint16(p) || value_p); node = keccak256(0x01 || left || right).
/// Depth 8, so a veto needs one value (S bytes) and 8 x 32 bytes of proof instead of re-sending all
/// 256 * S bytes (16 KiB for the real schemes). Building the tree costs about 511 keccak calls once per
/// announce; measured cost is in gas-report.md.
library TripwireMerkle {
    error BadRevealedLength();

    function root(bytes calldata revealed, uint256 s) internal pure returns (bytes32 r) {
        if (revealed.length != 256 * s) revert BadRevealedLength();
        assembly ("memory-safe") {
            let nodes := mload(0x40)
            let tmp := add(nodes, 8192)
            for { let p := 0 } lt(p, 256) { p := add(p, 1) } {
                mstore8(tmp, 0)
                mstore8(add(tmp, 1), shr(8, p))
                mstore8(add(tmp, 2), and(p, 0xff))
                calldatacopy(add(tmp, 3), add(revealed.offset, mul(p, s)), s)
                mstore(add(nodes, shl(5, p)), keccak256(tmp, add(3, s)))
            }
            for { let n := 256 } gt(n, 1) { n := shr(1, n) } {
                for { let j := 0 } lt(j, shr(1, n)) { j := add(j, 1) } {
                    mstore8(tmp, 1)
                    mstore(add(tmp, 1), mload(add(nodes, shl(6, j))))
                    mstore(add(tmp, 33), mload(add(nodes, add(shl(6, j), 32))))
                    mstore(add(nodes, shl(5, j)), keccak256(tmp, 65))
                }
            }
            r := mload(nodes)
        }
    }

    function leaf(uint256 p, bytes calldata value) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), uint16(p), value));
    }

    function verify(bytes32 r, uint256 p, bytes calldata value, bytes32[] calldata proof) internal pure returns (bool) {
        if (p >= 256 || proof.length != 8) return false;
        bytes32 h = leaf(p, value);
        for (uint256 k = 0; k < 8; k++) {
            h = ((p >> k) & 1) == 0
                ? keccak256(abi.encodePacked(bytes1(0x01), h, proof[k]))
                : keccak256(abi.encodePacked(bytes1(0x01), proof[k], h));
        }
        return h == r;
    }
}
