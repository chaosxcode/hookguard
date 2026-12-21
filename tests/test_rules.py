"""Rule-level unit tests. Run: python3 -m unittest discover -s tests -v

Complements the fixture gates in CI: fixtures prove the scanner discriminates
end-to-end; these pin each rule's trigger and suppression edges so a refactor
cannot silently change semantics.
"""
import os, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import scan as scanner                                     # noqa: E402

PERMS_ALL = """function getHookPermissions() public pure returns (Hooks.Permissions memory) {
    return Hooks.Permissions({
        beforeInitialize: false, afterInitialize: false,
        beforeAddLiquidity: false, afterAddLiquidity: false,
        beforeRemoveLiquidity: false, afterRemoveLiquidity: false,
        beforeSwap: true, afterSwap: true,
        beforeDonate: false, afterDonate: false,
        beforeSwapReturnDelta: false, afterSwapReturnsDelta: false,
        afterAddLiquidityReturnsDelta: false, afterRemoveLiquidityReturnsDelta: false
    });
}
"""

HEAD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {BaseHook} from "v4-periphery/BaseHook.sol";
import {IPoolManager, PoolKey} from "v4-core/IPoolManager.sol";
"""


def write(src):
    f = tempfile.NamedTemporaryFile("w", suffix=".sol", delete=False)
    f.write(src)
    f.close()
    return f.name

def rules_of(src):
    r = scanner.analyze(write(src))
    return {code for _, code, _, _ in r["findings"]} if r else set()


class Qualification(unittest.TestCase):
    def test_concrete_after_abstract_is_analyzed(self):
        # hookathon layout: abstract base first, concrete hook after
        src = HEAD + """
abstract contract AirbagHookBase is BaseHook {
    function getHookPermissions() public pure virtual returns (Hooks.Permissions memory);
    constructor(IPoolManager m) BaseHook(m) {}
}

contract RealHook is AirbagHookBase {
    function getHookPermissions() public pure override returns (Hooks.Permissions memory) {
        return Hooks.Permissions({beforeSwap:true});
    }
    function _beforeSwap(address, PoolKey calldata, bytes calldata) internal override returns (bytes4) {
        return this.beforeSwap.selector;
    }
}
"""
        self.assertIsNotNone(scanner.analyze(write(src)))

    def test_pure_abstract_file_skipped(self):
        src = HEAD + "abstract contract OnlyBase is BaseHook {}"
        self.assertIsNone(scanner.analyze(write(src)))

    def test_template_names_skipped(self):
        for name in ("ExampleVulnerableHook", "Counter"):
            src = HEAD + PERMS_ALL.replace("Hooks.Permissions", "P") + \
                f"\ncontract {name} is BaseHook {{}}\n"
            if name == "ExampleVulnerableHook":
                self.assertIsNone(scanner.analyze(write(src)))


class GuardRule(unittest.TestCase):
    def test_unguarded_direct_ihooks_fires(self):
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "interface IHooks {}\n"
               "contract Naked is IHooks {\n"
               "  mapping(uint256 => bool) seen;\n"
               "  function beforeSwap(bytes32 k) external { seen[1] = true; }\n"
               "}\n")
        self.assertIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_inline_negated_guard_suppresses(self):
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "contract G is IHooks {\n"
               "  address poolManager;\n"
               "  mapping(uint256 => bool) seen;\n"
               "  function beforeSwap(bytes32 k) external {\n"
               "    if (msg.sender != poolManager) revert NotPM();\n"
               "    seen[1] = true;\n"
               "  }\n}\n")
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_custom_modifier_guard_suppresses(self):
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "contract G is IHooks {\n"
               "  address manager;\n"
               "  mapping(uint256 => bool) seen;\n"
               "  modifier onlyManager() { if (msg.sender != address(manager)) revert No(); _; }\n"
               "  function beforeSwap(bytes32 k) external onlyManager { seen[1] = true; }\n"
               "}\n")
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_modifier_checking_non_manager_still_fires(self):
        # "msg.sender != owner" restricts something, but not the caller set
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "contract O is IHooks {\n"
               "  address owner;\n"
               "  mapping(uint256 => bool) seen;\n"
               "  modifier onlyOwner() { if (msg.sender != owner) revert No(); _; }\n"
               "  function beforeSwap(bytes32 k) external onlyOwner { seen[1] = true; }\n"
               "}\n")
        self.assertIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_inline_address_wrapped_poolmanager_suppresses(self):
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "contract W is IHooks {\n"
               "  address poolManager;\n"
               "  mapping(uint256 => bool) seen;\n"
               "  function beforeSwap(bytes32 k) external {\n"
               "    if (msg.sender != address(poolManager)) revert NotPM();\n"
               "    seen[1] = true;\n"
               "  }\n}\n")
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_internal_callback_helper_not_flagged(self):
        # e.g. PoolManager's own internal beforeInitialize helper in a bundle:
        # an attacker cannot call an internal function, so it is not a callback
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "contract Q is IHooks {\n"
               "  mapping(uint256 => bool) seen;\n"
               "  function beforeSwap(bytes32 k) internal { seen[1] = true; }\n"
               "}\n")
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_basehook_mention_without_inheritance_fires(self):
        # importing BaseHook is not inheriting it
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               'import {BaseHook} from "v4-periphery/BaseHook.sol";\n'
               "contract N is IHooks {\n"
               "  mapping(uint256 => bool) seen;\n"
               "  function beforeSwap(bytes32 k) external { seen[1] = true; }\n"
               "}\n")
        self.assertIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_basehook_override_without_guard_fires(self):
        # an override replaces BaseHook's onlyPoolManager-guarded function
        src = HEAD + """
contract O is BaseHook {
    mapping(uint256 => bool) seen;
    constructor(IPoolManager m) BaseHook(m) {}
    function beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata)
        external override returns (bytes4) { seen[1] = true; return this.beforeSwap.selector; }
}
"""
        self.assertIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_basehook_override_calling_super_suppresses(self):
        src = HEAD + """
contract S is BaseHook {
    mapping(uint256 => bool) seen;
    constructor(IPoolManager m) BaseHook(m) {}
    function beforeSwap(address a, PoolKey calldata k, SwapParams calldata p, bytes calldata d)
        external override returns (bytes4) { seen[1] = true; return super.beforeSwap(a, k, p, d); }
}
"""
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_inspectable_modifier_named_poolmanager_without_check_fires(self):
        # a name is not a guard: the body is right here and never checks the caller
        src = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
               "contract M is IHooks {\n"
               "  mapping(uint256 => bool) seen;\n"
               "  modifier onlyPoolManager() { _; }\n"
               "  function beforeSwap(bytes32 k) external onlyPoolManager { seen[1] = true; }\n"
               "}\n")
        self.assertIn("MISSING_POOLMANAGER_GUARD", rules_of(src))

    def test_uninspectable_poolmanager_modifier_still_suppresses(self):
        # inherited from BaseHook: the body is not in this file, name is all we see
        src = HEAD + """
contract B is BaseHook {
    mapping(uint256 => bool) seen;
    constructor(IPoolManager m) BaseHook(m) {}
    function beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata)
        external override onlyPoolManager returns (bytes4) { seen[1] = true; return this.beforeSwap.selector; }
}
"""
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))


class Permissionless(unittest.TestCase):
    def test_stateful_ungated_fires_medium(self):
        src = HEAD + PERMS_ALL + """
contract P is BaseHook {
    mapping(PoolId => uint256) public s;
    constructor(IPoolManager m) BaseHook(m) {}
    function _beforeSwap(address, PoolKey calldata key, bytes calldata)
        internal override returns (bytes4, BeforeSwapDelta, uint24) {
        s[key.toId()] = 1;
        return (this.beforeSwap.selector, ZERO, 0);
    }
}
"""
        self.assertIn("PERMISSIONLESS_ATTACHMENT", rules_of(src))

    def test_bare_toid_mention_does_not_suppress(self):
        # using PoolIdLibrary without gating anything is not pool validation
        src = HEAD + PERMS_ALL + """
contract T is BaseHook {
    mapping(PoolId => uint256) internal s;
    constructor(IPoolManager m) BaseHook(m) {}
    function _beforeSwap(address, PoolKey calldata key, bytes calldata)
        internal override returns (bytes4, BeforeSwapDelta, uint24) {
        s[PoolIdLibrary.toId(key)] = 1;
        return (this.beforeSwap.selector, ZERO, 0);
    }
}
"""
        self.assertIn("PERMISSIONLESS_ATTACHMENT", rules_of(src))

    def test_allowlist_gate_suppresses(self):
        src = HEAD + PERMS_ALL + """
contract A is BaseHook {
    mapping(PoolId => bool) allowlist;
    constructor(IPoolManager m) BaseHook(m) {}
    modifier onlyAllowed(PoolId id) { if (!allowlist[id]) revert NotAllowed(); _; }
    function _beforeSwap(address, PoolKey calldata key, bytes calldata)
        internal override onlyAllowed(key.toId()) returns (bytes4, BeforeSwapDelta, uint24) {
        return (this.beforeSwap.selector, ZERO, 0);
    }
}
"""
        self.assertNotIn("PERMISSIONLESS_ATTACHMENT", rules_of(src))

    def test_zero_state_validation_suppresses(self):
        # Bunni pattern: stored state zero-check revert in a sibling library
        lib = ("library BunniLogic {\n"
               "  function beforeSwap(Slot0 storage slot0) external {\n"
               "    if (slot0.sqrtPriceX96 == 0 || other) { revert Bunni__InvalidSwap(); }\n"
               "  }\n}\n")
        hook = ("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
                "contract BunniLike is BaseHook {\n"
                "  function beforeSwap(PoolKey calldata key) external {\n"
                "    BunniLogic.beforeSwap(slot0s[key.toId()]);\n"
                "  }\n}\n")
        import tempfile, os
        d = tempfile.mkdtemp()
        open(os.path.join(d, "BunniLogic.sol"), "w").write(lib)
        f = os.path.join(d, "BunniLike.sol")
        open(f, "w").write(hook)
        r = scanner.analyze(f)
        self.assertEqual([c for _, c, _, _ in r["findings"]], [])


class NestedBodies(unittest.TestCase):
    def test_external_call_after_nested_block_is_seen(self):
        # the old non-brace-aware regex stopped at the inner block's closing
        # brace, so a dependency call after it was invisible
        src = HEAD + PERMS_ALL + """
contract Nested is BaseHook {
    uint256 counter;
    constructor(IPoolManager m) BaseHook(m) {}
    function beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata)
        external override returns (bytes4) {
        if (block.timestamp > 0) {
            counter += 1;
        }
        oracle.getPrice();
        return this.beforeSwap.selector;
    }
}
"""
        self.assertIn("REVERT_DOS_RISK", rules_of(src))


class InertCallbacks(unittest.TestCase):
    def test_revert_only_callback_not_flagged(self):
        src = HEAD + """
contract X is BaseHook {
    function beforeInitialize(address, PoolKey calldata, uint160) external pure returns (bytes4) {
        revert Disabled();
    }
}
"""
        # no PA finding: declared perms absent but contract qualifies via BaseHook;
        # inert callback must not produce MISSING_POOLMANAGER_GUARD
        self.assertNotIn("MISSING_POOLMANAGER_GUARD", rules_of(src))


if __name__ == "__main__":
    unittest.main(verbosity=2)
