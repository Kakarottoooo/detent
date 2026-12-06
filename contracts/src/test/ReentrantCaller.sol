// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

// TEST-ONLY. On receiving ETH, performs one stored call (e.g. re-entering a vault or the registry) and records
// whether it succeeded. Never reverts itself, so the outer payment goes through.
contract ReentrantCaller {
    address public target;
    bytes public data;
    uint256 public attempts;
    uint256 public successes;
    bytes public lastError;

    function setCall(address t, bytes calldata d) external {
        target = t;
        data = d;
    }

    receive() external payable {
        if (target == address(0)) return;
        attempts++;
        (bool ok, bytes memory ret) = target.call(data);
        if (ok) successes++;
        else lastError = ret;
    }
}
