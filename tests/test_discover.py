"""Unit tests for discover.py's range-bisecting log fetch (RPC stubbed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import discover as disc  # noqa: E402


class FetchBisect(unittest.TestCase):
    def setUp(self):
        self._original = disc.rpc

    def tearDown(self):
        disc.rpc = self._original

    def test_bisects_oversized_ranges_and_combines_results(self):
        calls = []

        def fake_rpc(method, params):
            rng = params[0]
            lo, hi = int(rng["fromBlock"], 16), int(rng["toBlock"], 16)
            calls.append((lo, hi))
            if hi - lo > 4:
                return {"error": {"message": "block range is too large"}}
            return {"result": [{"from": lo, "to": hi}]}

        disc.rpc = fake_rpc
        logs = disc.fetch((0, 31))

        self.assertIsNotNone(logs)
        self.assertTrue(any(hi - lo > 4 for lo, hi in calls), "oversized range was never tried")
        self.assertTrue(all(h - l <= 4 for h, l in calls[-len(logs):]),
                        "successful calls should all be small ranges")
        # every successful leaf returned exactly one log
        self.assertEqual(len(logs), len([c for c in calls if c[1] - c[0] <= 4]))

    def test_returns_none_when_no_range_succeeds(self):
        disc.rpc = lambda method, params: {"error": {"message": "too large"}}
        self.assertIsNone(disc.fetch((0, 3)))

    def test_small_range_is_one_call(self):
        calls = []

        def fake_rpc(method, params):
            calls.append(params[0])
            return {"result": [{"ok": True}]}

        disc.rpc = fake_rpc
        logs = disc.fetch((100, 102))
        self.assertEqual(logs, [{"ok": True}])
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
