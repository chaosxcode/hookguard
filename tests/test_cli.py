"""Remote CLI path tests with the GitHub transport stubbed out."""
import argparse
import base64
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import hookguard as cli  # noqa: E402

HOOK_SRC = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {IHooks} from "v4-core/interfaces/IHooks.sol";
contract RemoteHook is IHooks {
    mapping(uint256 => bool) seen;
    function beforeSwap(bytes32 k) external { seen[1] = true; }
}
"""


def _args(**over):
    args = argparse.Namespace(
        repo="owner/repo", local=False, branch="", paths="",
        html="", json="", md="", fail_on="never",
    )
    for key, value in over.items():
        setattr(args, key, value)
    return args


class Renderers(unittest.TestCase):
    SCORE = {"score": 42, "band": "MODERATE", "confidence": "medium"}

    def _results(self):
        return [
            {"contract": "CleanHook", "findings": []},
            {"contract": "<Bad&Hook>",
             "findings": [("HIGH", "MISSING_POOLMANAGER_GUARD", "no guard", 12)]},
        ]

    def test_markdown_includes_summary_rows_and_disclaimer(self):
        md = cli.markdown_report("owner/repo", "main", self._results(), self.SCORE)
        self.assertIn("owner/repo", md)
        self.assertIn("42/100", md)
        self.assertIn("MISSING_POOLMANAGER_GUARD", md)
        self.assertIn("CleanHook", md)
        self.assertIn("not an audit", md.lower())
        self.assertNotIn("<Bad&Hook>", md)
        self.assertIn("&lt;Bad&amp;Hook&gt;", md)

    def test_html_renders_band_class_and_escapes(self):
        html = cli.render_html("<repo>", "main", self._results(), self.SCORE)
        self.assertIn("&lt;repo&gt;", html)
        self.assertIn("s-moderate", html)
        self.assertIn("MISSING_POOLMANAGER_GUARD", html)
        self.assertIn("Not an audit", html)

    def test_html_escape(self):
        self.assertEqual(cli.html_escape('a & <b> "c"'),
                         "a &amp; &lt;b&gt; &quot;c&quot;")


class RemoteScan(unittest.TestCase):
    def test_api_url_has_single_slash(self):
        self.assertEqual(cli._api_url("repos/o/r"), "https://api.github.com/repos/o/r")
        self.assertEqual(cli._api_url("/repos/o/r"), "https://api.github.com/repos/o/r")

    def test_scan_owner_repo_end_to_end(self):
        calls = []

        def fake_api(path, tries=None):
            calls.append(path)
            if path.endswith("repos/owner/repo"):
                return {"default_branch": "main"}
            if "/git/trees/" in path:
                return {"tree": [
                    {"path": "src/RemoteHook.sol", "type": "blob"},
                    {"path": "test/RemoteHook.t.sol", "type": "blob"},
                ]}
            if "/contents/" in path:
                return {"content": base64.b64encode(HOOK_SRC.encode()).decode()}
            raise AssertionError("unexpected path " + path)

        original = cli.api
        cli.api = fake_api
        try:
            code = cli.cmd_scan(_args())
        finally:
            cli.api = original

        self.assertEqual(code, 0)
        self.assertIn("repos/owner/repo", calls)
        self.assertTrue(any("/git/trees/" in c for c in calls))

    def test_unknown_repo_exits_2(self):
        def failing_api(path, tries=None):
            raise RuntimeError("HTTP Error 404")

        original = cli.api
        cli.api = failing_api
        try:
            code = cli.cmd_scan(_args(repo="owner/missing"))
        finally:
            cli.api = original

        self.assertEqual(code, 2)

    def test_choose_paths_prefers_conventional_dirs(self):
        files = ["script/Deploy.sol", "src/MyHook.sol", "src/lib/Math.sol"]
        self.assertEqual(cli.choose_paths(files),
                         ["src/MyHook.sol", "src/lib/Math.sol"])
        self.assertEqual(cli.choose_paths(["contracts/Hook.sol", "readme.sol"]),
                         ["contracts/Hook.sol"])
        self.assertEqual(cli.choose_paths([]), [])

    def test_file_cap_is_reported_not_silent(self):
        def fake_api(path, tries=None):
            return {"content": base64.b64encode(b"// x").decode()}

        original = cli.api
        cli.api = fake_api
        stderr = io.StringIO()
        try:
            with tempfile.TemporaryDirectory() as tmp, \
                    mock.patch.dict(os.environ, {"HG_MAX_FILES": "1"}), \
                    contextlib.redirect_stderr(stderr):
                fetched = cli.fetch_files("owner/repo", "main", ["a.sol", "b.sol"], tmp)
        finally:
            cli.api = original

        self.assertEqual(fetched, 1)
        self.assertIn("HG_MAX_FILES", stderr.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
