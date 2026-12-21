// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";

// The modifier is named like a guard but never compares msg.sender, so the
// callback is callable by anyone.
contract FakePoolManagerModifier is IHooks {
    mapping(bytes32 => uint256) public state;

    modifier onlyPoolManager() {
        _;
    }

    function beforeSwap(bytes32 id) external onlyPoolManager {
        state[id] = 1;
    }
}
