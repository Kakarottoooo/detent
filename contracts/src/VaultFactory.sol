// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {RatchetVault} from "./RatchetVault.sol";

/// @title VaultFactory: CREATE2 deployment so a vault address is known (and can receive ETH) before deployment.
/// @notice The address depends on the full configuration (it is part of the init code) and the salt, so
/// someone front-running the deployment can only deploy the identical vault the owner wanted.
contract VaultFactory {
    event VaultDeployed(address indexed vault, bytes32 indexed salt);

    function deployVault(RatchetVault.Config calldata config, bytes32 salt) external returns (RatchetVault vault) {
        vault = new RatchetVault{salt: salt}(config);
        emit VaultDeployed(address(vault), salt);
    }

    function computeVaultAddress(RatchetVault.Config calldata config, bytes32 salt) external view returns (address) {
        bytes32 initHash = keccak256(abi.encodePacked(type(RatchetVault).creationCode, abi.encode(config)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
    }
}
