"""Live end-to-end test through the real GitHub API.

Opt-in, because it needs the network and unauthenticated api.github.com is
limited to 60 requests/hour:

    HG_LIVE=1 python3 -m unittest tests.test_live -v
    HG_LIVE=1 GITHUB_TOKEN=... python3 -m unittest tests.test_live -v
"""
import argparse
import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import hookguard as cli  # noqa: E402


@unittest.skipUnless(os.environ.get("HG_LIVE"), "set HG_LIVE=1 to run against api.github.com")
class LiveRemoteScan(unittest.TestCase):
    def test_scan_public_example_repo(self):
        args = argparse.Namespace(
            repo="chaosxcode/hookguard-example", local=False, branch="",
            paths="", html="", json="", md="", fail_on="never",
        )
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = cli.cmd_scan(args)
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("HookGuard scan", output)
        self.assertIn("hookguard-example@", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
