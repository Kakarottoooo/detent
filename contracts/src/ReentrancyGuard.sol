// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// @notice Minimal non-reentrancy lock (same idea as OpenZeppelin's, written out to avoid the dependency).
abstract contract ReentrancyGuard {
    uint256 private _lock = 1;

    error Reentrancy();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }
}
