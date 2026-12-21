"""Unit tests for status_feed.py's pure helpers."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import status_feed as sf  # noqa: E402


class Pct(unittest.TestCase):
    def test_rounds_to_one_decimal(self):
        self.assertEqual(sf.pct(1, 3), 33.3)
        self.assertEqual(sf.pct(2, 3), 66.7)
        self.assertEqual(sf.pct(30, 551), 5.4)

    def test_zero_denominator_is_none_not_crash(self):
        self.assertIsNone(sf.pct(5, 0))


class Load(unittest.TestCase):
    def test_missing_file_is_none(self):
        with mock.patch.object(sf, "ROOT", tempfile.mkdtemp()):
            self.assertIsNone(sf.load("out", "nope.json"))

    def test_existing_file_is_parsed(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "out"))
        with open(os.path.join(root, "out", "x.json"), "w") as fh:
            json.dump({"a": 1}, fh)
        with mock.patch.object(sf, "ROOT", root):
            self.assertEqual(sf.load("out", "x.json"), {"a": 1})


if __name__ == "__main__":
    unittest.main(verbosity=2)
