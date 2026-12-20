"""Signal-wiring tests for the scoring demo path."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import score as sc  # noqa: E402

RECORD = {
    "address": "0x" + "0" * 36 + "3fff",
    "delegatecallTargets": {"kind": "constant", "constantTargets": ["0xaaa", "0xbbb"]},
    "selfdestruct": False,
}


def _keys(signals):
    return {f["key"] for f in sc.compute_score(signals)["factors"]}


class BytecodeSignals(unittest.TestCase):
    def test_readable_constant_target_is_a_proxy_not_opaque(self):
        keys = _keys(sc.bytecode_signals(RECORD, registered=True, opaque_targets=set()))
        self.assertIn("standard_proxy", keys)
        self.assertNotIn("opaque_implementation", keys)

    def test_opaque_constant_target_keeps_the_opaque_weight(self):
        keys = _keys(sc.bytecode_signals(RECORD, registered=True, opaque_targets={"0xaaa"}))
        self.assertIn("opaque_implementation", keys)
        self.assertNotIn("standard_proxy", keys)

    def test_storage_derived_target_is_upgradeable_signal(self):
        record = dict(RECORD, delegatecallTargets={"kind": "storage-derived"})
        keys = _keys(sc.bytecode_signals(record, registered=True, opaque_targets=set()))
        self.assertIn("storage_upgradeable", keys)

    def test_max_permission_bits_are_priced(self):
        signals = sc.bytecode_signals(RECORD, registered=True, opaque_targets=set())
        self.assertEqual(signals["permission_bits"], 14)
        self.assertIn("max_permissions", _keys(signals))


if __name__ == "__main__":
    unittest.main(verbosity=2)
