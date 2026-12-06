// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {ISigScheme} from "./ISigScheme.sol";

/// @notice A tripwire scheme: a Lamport one-time signature whose secret values (secretLength bytes) are longer
/// than their public hashes (hashLength bytes). A forger who never saw the owner's secrets reveals, with
/// overwhelming probability, values that differ from the owner's ones but hash the same: collisions.
interface ITripwireScheme is ISigScheme {
    /// @notice Always true. The registry probes this to learn that the scheme accepts collision evidence.
    function isTripwire() external pure returns (bool);

    function secretLength() external view returns (uint256);

    function hashLength() external view returns (uint256);

    /// @notice H(x), truncated to hashLength bytes and left-aligned in a bytes32.
    function valueHash(bytes calldata x) external view returns (bytes32);

    /// @notice Key commitment of a packed array of the 512 public values (512 * hashLength bytes).
    function commit(bytes calldata publicValues) external view returns (bytes32);

    /// @notice a and b are both exactly secretLength bytes, differ, and have the same valueHash.
    function isCollision(bytes calldata a, bytes calldata b) external view returns (bool);

    /// @notice The value a signature reveals at `position` (0..255).
    function revealedValue(bytes calldata signature, uint256 position) external view returns (bytes memory);
}
