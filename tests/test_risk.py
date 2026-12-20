"""Unit tests for risk.py's registry assessment (no data files needed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import risk  # noqa: E402


def _entry(**hook):
    h = {"address": "0xabc", "chain": "ethereum", "name": "Hook",
         "verifiedSource": True, "auditUrl": "https://audit.example"}
    h.update(hook)
    return {"hook": h, "flags": {}, "properties": {}}


def _codes(record):
    return {code for code, _ in record["findings"]}


class Assess(unittest.TestCase):
    def test_clean_entry_has_no_findings(self):
        record = risk.assess(_entry())
        self.assertEqual(record["findings"], [])
        self.assertFalse(record["valueMoving"])
        self.assertTrue(record["audited"])
        self.assertTrue(record["verified"])

    def test_delta_capability_is_value_moving(self):
        entry = _entry()
        entry["flags"] = {"beforeSwapReturnsDelta": True}
        record = risk.assess(entry)
        self.assertTrue(record["valueMoving"])
        self.assertIn("VALUE_MOVING", _codes(record))
        self.assertEqual(record["risk"], risk.CAP["beforeSwapReturnsDelta"])

    def test_critical_combo_needs_delta_upgradeable_and_no_audit(self):
        entry = _entry(auditUrl=None)
        entry["flags"] = {"afterSwapReturnsDelta": True}
        entry["properties"] = {"upgradeable": True}
        record = risk.assess(entry)
        self.assertTrue(record["critical"])
        self.assertIn("CRITICAL_COMBO", _codes(record))
        self.assertIn("UPGRADEABLE", _codes(record))
        self.assertIn("NO_PUBLISHED_AUDIT", _codes(record))
        # cap + upgradeable + no audit (verified stays true)
        self.assertEqual(record["risk"], risk.CAP["afterSwapReturnsDelta"] + 4 + 2)

    def test_unverified_source_adds_flag_and_weight(self):
        record = risk.assess(_entry(verifiedSource=False))
        self.assertIn("UNVERIFIED_SOURCE", _codes(record))
        self.assertEqual(record["risk"], 3)

    def test_nameless_hook_gets_placeholder(self):
        self.assertEqual(risk.assess(_entry(name=None))["name"], "(unnamed)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
