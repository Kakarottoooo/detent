// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

// TEST-ONLY helper contracts. Never deploy outside the local Hardhat network.

interface IVaultLike {
    function finalize(uint256 id) external;
    function migrate() external;
    function cancel(uint256 id, bytes32 nextCancelKey, bytes calldata signature) external;
}

/// @notice Always reverts when receiving ETH.
contract RevertingRecipient {
    receive() external payable {
        revert("no thanks");
    }
}

/// @notice On receiving ETH, tries to re-enter the vault (finalize again, finalize another id, migrate, cancel).
/// Each attempt is wrapped in try/catch so the outer payment still succeeds; results are recorded.
contract ReentrantRecipient {
    IVaultLike public vault;
    uint256[] public targets;
    uint256 public attempts;
    uint256 public successes;

    function setUp(IVaultLike v, uint256[] calldata ids) external {
        vault = v;
        targets = ids;
    }

    receive() external payable {
        if (address(vault) == address(0) || msg.sender != address(vault)) return;
        for (uint256 i = 0; i < targets.length; i++) {
            attempts++;
            try vault.finalize(targets[i]) {
                successes++;
            } catch {}
        }
        attempts++;
        try vault.migrate() {
            successes++;
        } catch {}
        attempts++;
        try vault.cancel(0, bytes32(uint256(1)), "") {
            successes++;
        } catch {}
    }
}

/// @notice A canary claim payee that rejects ETH, to test the deferred-payment path of the registry.
contract RejectingPayee {
    bool public accept;

    function setAccept(bool a) external {
        accept = a;
    }

    receive() external payable {
        require(accept, "rejecting");
    }
}
