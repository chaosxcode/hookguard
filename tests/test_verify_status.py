"""Unit tests for verify_status.py's pure helpers (no network)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import verify_status as vs  # noqa: E402


def _row(**over):
    row = {"address": "0xabc", "pools": 5, "name": None,
           "verified": False, "proxy": False, "error": None}
    row.update(over)
    return row


class ClassifyExplorerBody(unittest.TestCase):
    def test_verified_with_source(self):
        name, verified, proxy = vs.classify_explorer_body(
            {"name": "MyHook", "is_verified": True, "source_code": "contract MyHook {}"})
        self.assertEqual(name, "MyHook")
        self.assertTrue(verified)
        self.assertFalse(proxy)

    def test_unverified_without_source(self):
        _, verified, _ = vs.classify_explorer_body({"name": "MyHook", "is_verified": False})
        self.assertFalse(verified)

    def test_source_code_alone_counts_as_verified(self):
        _, verified, _ = vs.classify_explorer_body({"name": "X", "source_code": "contract X {}"})
        self.assertTrue(verified)

    def test_proxy_detected_three_ways(self):
        self.assertTrue(vs.classify_explorer_body({"name": "X", "implementations": [{"address": "0x1"}]})[2])
        self.assertTrue(vs.classify_explorer_body({"name": "X", "minimal_proxy_address_hash": "0x1"})[2])
        self.assertTrue(vs.classify_explorer_body({"name": "XProxy"})[2])

    def test_empty_body(self):
        self.assertEqual(vs.classify_explorer_body({}), (None, False, False))


class Summarize(unittest.TestCase):
    def test_counts_and_pct(self):
        rows = [_row(verified=True, proxy=True), _row(), _row(),
                _row(verified=None, error="HTTPError: 429")]
        out = vs.summarize(rows, chain="base", min_pools=10)
        self.assertEqual(out["chain"], "base")
        self.assertEqual(out["candidates"], 4)
        self.assertEqual(out["checked"], 3)      # errored row is not "unverified"
        self.assertEqual(out["verified"], 1)
        self.assertEqual(out["verifiedPct"], 33.3)
        self.assertEqual(out["proxies"], 1)
        self.assertEqual(out["errors"], 1)
        self.assertEqual(out["hooks"], rows)

    def test_no_checked_rows_has_no_pct(self):
        out = vs.summarize([_row(verified=None, error="timeout")])
        self.assertIsNone(out["verifiedPct"])
        self.assertEqual(out["errors"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
