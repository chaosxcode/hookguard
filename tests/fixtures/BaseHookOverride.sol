// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {BaseHook} from "v4-periphery/src/utils/BaseHook.sol";
import {IPoolManager} from "v4-core/src/interfaces/IPoolManager.sol";
import {PoolKey} from "v4-core/src/types/PoolKey.sol";
import {SwapParams} from "v4-core/src/types/PoolOperation.sol";

// An override replaces BaseHook's onlyPoolManager-guarded callback, so
// inheriting BaseHook is not protection here.
contract BaseHookOverride is BaseHook {
    mapping(bytes32 => uint256) public callCount;

    constructor(IPoolManager pm) BaseHook(pm) {}

    function beforeSwap(address, PoolKey calldata key, SwapParams calldata, bytes calldata)
        external override returns (bytes4) {
        callCount[keccak256(abi.encode(key))]++;
        return this.beforeSwap.selector;
    }
}
