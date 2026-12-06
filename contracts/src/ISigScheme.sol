// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// @notice A stateless signature verifier. `pubkeyOrCommitment` is the scheme's public key or a
/// hash commitment to it; for every scheme in this repo the vault passes 32 bytes.
interface ISigScheme {
    function verify(bytes calldata pubkeyOrCommitment, bytes32 messageHash, bytes calldata signature)
        external
        view
        returns (bool);

    /// @notice True if a key of this scheme must never sign twice (Lamport, WOTS). The vault then
    /// refuses to keep the same key after a signed action and never accepts a retired key again.
    function oneTime() external pure returns (bool);
}
