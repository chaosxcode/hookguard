// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";

// The modifier compares the caller, but to an owner address -- restricting
// something is not the same as restricting to the PoolManager.
contract NonManagerGuard is IHooks {
    address owner;
    mapping(bytes32 => uint256) public state;

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function beforeSwap(bytes32 id) external onlyOwner {
        state[id] = 1;
    }
}
