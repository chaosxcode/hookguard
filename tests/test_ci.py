"""CI output format tests. Run: python3 -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import ci  # noqa: E402


def _result(findings):
    return {"file": "/repo/src/Hook.sol", "contract": "Hook",
            "declared": [], "findings": findings}


class SarifOutput(unittest.TestCase):
    def test_sarif_shape_and_rule_dedup(self):
        results = [_result([
            ("HIGH", "MISSING_POOLMANAGER_GUARD", "msg one", 12),
            ("MEDIUM", "REENTRANCY_SURFACE", "msg two", 30),
            ("HIGH", "MISSING_POOLMANAGER_GUARD", "msg three", 41),
        ])]

        doc = ci.sarif(results)

        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual([r["id"] for r in rules],
                         ["MISSING_POOLMANAGER_GUARD", "REENTRANCY_SURFACE"])
        self.assertEqual(rules[0]["defaultConfiguration"]["level"], "error")
        self.assertEqual(rules[1]["defaultConfiguration"]["level"], "warning")
        self.assertEqual(len(run["results"]), 3)
        first = run["results"][0]
        self.assertEqual(first["ruleIndex"], 0)
        self.assertEqual(first["level"], "error")
        location = first["locations"][0]["physicalLocation"]
        self.assertTrue(location["artifactLocation"]["uri"].endswith("Hook.sol"))
        self.assertEqual(location["region"]["startLine"], 12)

    def test_sarif_empty_results_is_valid(self):
        doc = ci.sarif([])
        self.assertEqual(doc["runs"][0]["results"], [])
        self.assertEqual(doc["runs"][0]["tool"]["driver"]["rules"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
