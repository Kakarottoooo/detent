// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ITripwireScheme} from "../ITripwireScheme.sol";

/// @title Tripwire one-time signature, generic over the hash and the sizes.
/// @notice Secret key: 512 random values sk[i][b] of S bytes (i = 0..255, b = 0..1). Public values
/// pk[i][b] = H(sk[i][b]) truncated to HB bytes. Key commitment = C(pk[0][0] || pk[0][1] || ... || pk[255][1])
/// (512 * HB bytes, packed). For bit i of the message hash (MSB first) the signer reveals sk[i][bit].
///
/// Signature layout (256 * (S + HB) bytes, 24,576 for the real S = 64, HB = 32):
///     x_0 || x_1 || ... || x_255          the revealed values, S bytes each, in position order
///     o_0 || o_1 || ... || o_255          the UNREVEALED public value pk[i][1 - bit_i], HB bytes each
/// Why this layout: (1) the revealed values are one contiguous block, so the vault can commit to them and
/// emit them without re-packing; (2) nothing is padded: a revealed value is S bytes, an unrevealed one HB
/// bytes, which is the minimum for a flat commitment (the verifier needs all 512 public values to recompute
/// it). A Merkle commitment over the 512 public values would add 9 x 32 bytes of path per position.
abstract contract TripwireBase is ITripwireScheme {
    uint256 public immutable SECRET_LEN;
    uint256 public immutable HASH_LEN;
    bytes32 internal immutable MASK;

    error BadLength();

    constructor(uint256 secretLen, uint256 hashLen) {
        require(hashLen > 0 && hashLen <= 32 && secretLen > hashLen, "bad params");
        SECRET_LEN = secretLen;
        HASH_LEN = hashLen;
        MASK = hashLen == 32 ? bytes32(type(uint256).max) : ~bytes32((uint256(1) << (256 - 8 * hashLen)) - 1);
    }

    /// @dev Full 32-byte hash of memory [ptr, ptr + len).
    function _hashMem(uint256 ptr, uint256 len) internal view virtual returns (bytes32);

    /// @dev Key commitment of the packed public values in memory. Override to weaken (test toy only).
    function _commitMem(uint256 ptr, uint256 len) internal view virtual returns (bytes32) {
        return _hashMem(ptr, len);
    }

    function isTripwire() external pure override returns (bool) {
        return true;
    }

    function oneTime() external pure override returns (bool) {
        return true;
    }

    function secretLength() external view override returns (uint256) {
        return SECRET_LEN;
    }

    function hashLength() external view override returns (uint256) {
        return HASH_LEN;
    }

    function verify(bytes calldata key, bytes32 messageHash, bytes calldata signature)
        external
        view
        override
        returns (bool)
    {
        uint256 s = SECRET_LEN;
        uint256 hb = HASH_LEN;
        if (key.length != 32 || signature.length != 256 * (s + hb)) return false;
        bytes32 mask = MASK;
        uint256 buf = _alloc(512 * hb + 32);
        uint256 tmp = _alloc(s);
        uint256 sigOff;
        assembly {
            sigOff := signature.offset
        }
        uint256 othersOff = sigOff + 256 * s;
        for (uint256 i = 0; i < 256; i++) {
            uint256 bit = (uint256(messageHash) >> (255 - i)) & 1;
            assembly {
                calldatacopy(tmp, add(sigOff, mul(i, s)), s)
            }
            bytes32 h = _hashMem(tmp, s) & mask;
            bytes32 other;
            assembly {
                other := and(calldataload(add(othersOff, mul(i, hb))), mask)
            }
            (bytes32 first, bytes32 second) = bit == 0 ? (h, other) : (other, h);
            assembly {
                let p := add(buf, mul(mul(2, i), hb))
                mstore(p, first)
                mstore(add(p, hb), second)
            }
        }
        return _commitMem(buf, 512 * hb) == bytes32(key);
    }

    function valueHash(bytes calldata x) public view override returns (bytes32) {
        if (x.length != SECRET_LEN) revert BadLength();
        uint256 tmp = _alloc(x.length);
        assembly {
            calldatacopy(tmp, x.offset, x.length)
        }
        return _hashMem(tmp, x.length) & MASK;
    }

    function commit(bytes calldata publicValues) external view override returns (bytes32) {
        if (publicValues.length != 512 * HASH_LEN) revert BadLength();
        uint256 tmp = _alloc(publicValues.length);
        assembly {
            calldatacopy(tmp, publicValues.offset, publicValues.length)
        }
        return _commitMem(tmp, publicValues.length);
    }

    function isCollision(bytes calldata a, bytes calldata b) external view override returns (bool) {
        uint256 s = SECRET_LEN;
        if (a.length != s || b.length != s) return false;
        bool differ;
        assembly {
            for { let o := 0 } lt(o, s) { o := add(o, 32) } {
                let wa := calldataload(add(a.offset, o))
                let wb := calldataload(add(b.offset, o))
                let rem := sub(s, o)
                if lt(rem, 32) {
                    let m := not(sub(shl(mul(sub(32, rem), 8), 1), 1))
                    wa := and(wa, m)
                    wb := and(wb, m)
                }
                if iszero(eq(wa, wb)) { differ := 1 }
            }
        }
        return differ && valueHash(a) == valueHash(b);
    }

    function revealedValue(bytes calldata signature, uint256 position) external view override returns (bytes memory) {
        uint256 s = SECRET_LEN;
        if (position >= 256 || signature.length < 256 * s) revert BadLength();
        return signature[position * s:(position + 1) * s];
    }

    function _alloc(uint256 len) internal pure returns (uint256 ptr) {
        assembly {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, and(add(len, 63), not(31))))
        }
    }
}
