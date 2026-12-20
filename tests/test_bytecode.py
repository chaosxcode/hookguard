"""Bytecode-level unit tests. Run: python3 -m unittest discover -s tests -v

classify_delegatecalls() is pure (bytes in, verdict out), so the
DELEGATECALL-target heuristic can be pinned without any RPC.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import bytecode as bc  # noqa: E402


def _push20(address_hex):
    return "73" + address_hex.rjust(40, "0")


def _push32(word_hex):
    return "7f" + word_hex.rjust(64, "0")


class DelegatecallClassification(unittest.TestCase):
    def test_constant_target(self):
        # PUSH20 <addr> GAS DELEGATECALL -- fixed delegation
        code = bytes.fromhex(_push20("1234567890abcdef1234567890abcdef12345678") + "5af4")
        verdict = bc.classify_delegatecalls(code)
        self.assertEqual(verdict["kind"], "constant")
        self.assertEqual(verdict["sites"], 1)
        self.assertIn("0x1234567890abcdef1234567890abcdef12345678", verdict["constantTargets"])

    def test_storage_derived_target(self):
        # PUSH32 <slot> SLOAD GAS DELEGATECALL -- target lives in storage
        code = bytes.fromhex(_push32("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc") + "545af4")
        verdict = bc.classify_delegatecalls(code)
        self.assertEqual(verdict["kind"], "storage-derived")
        self.assertEqual(verdict["constantTargets"], [])

    def test_no_evidence_is_unknown(self):
        code = bytes.fromhex("5af4")
        self.assertEqual(bc.classify_delegatecalls(code)["kind"], "unknown")

    def test_push_operands_are_not_opcodes(self):
        # the DELEGATECALL byte sits inside PUSH data: no site may be reported
        code = bytes.fromhex("7f" + "f4" * 32)
        verdict = bc.classify_delegatecalls(code)
        self.assertEqual(verdict["sites"], 0)
        self.assertIsNone(verdict["kind"])


class OpcodeScan(unittest.TestCase):
    def test_real_opcodes_skip_push_operands(self):
        # PUSH1 f4 -- the 0xf4 is operand data, not a DELEGATECALL opcode
        ops = bc._real_opcodes(bytes.fromhex("60f4"))
        self.assertNotIn(0xF4, ops)
        ops = bc._real_opcodes(bytes.fromhex("f4"))
        self.assertIn(0xF4, ops)


if __name__ == "__main__":
    unittest.main(verbosity=2)
