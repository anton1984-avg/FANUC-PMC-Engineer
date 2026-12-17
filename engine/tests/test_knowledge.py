from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine import knowledge  # noqa: E402
from fanuc_engine.tools.handlers import dispatch  # noqa: E402


class KnowledgeModuleTest(unittest.TestCase):
    def test_instruction_lookup(self) -> None:
        self.assertEqual(knowledge.instruction_name(25), "DECB (binary decoding, M/T)")
        self.assertEqual(knowledge.instruction_name(3), "TMR (on-delay timer)")
        self.assertIn("WINDR", knowledge.instruction_name(51))
        self.assertIsNone(knowledge.instruction_name(99999))

    def test_address_ranges(self) -> None:
        self.assertEqual(knowledge.address_ranges("0i-F PMC/L")["R"], (0, 1499))
        self.assertEqual(knowledge.address_ranges("0i-D PMC")["R"], (0, 7999))
        self.assertEqual(knowledge.address_ranges("0i-D PMC/L")["R"], (0, 1499))
        self.assertEqual(knowledge.address_ranges("0i-D PMC")["P"], (1, 5000))
        self.assertIsNone(knowledge.address_ranges("31i-A PMC(MEM-B,EXT)"))

    def test_address_in_range(self) -> None:
        self.assertTrue(knowledge.address_in_range("0i-F PMC/L", "R1499.7")[0])
        self.assertFalse(knowledge.address_in_range("0i-F PMC/L", "R1500.0")[0])
        self.assertFalse(knowledge.address_in_range("0i-F PMC/L", "D3000")[0])
        self.assertTrue(knowledge.address_in_range("0i-F PMC/L", "K99.7")[0])
        self.assertTrue(knowledge.address_in_range("0i-D PMC", "R7000")[0])
        self.assertFalse(knowledge.address_in_range("0i-D PMC/L", "T80")[0])


class PmcReferenceToolTest(TempHome):
    def test_sub_lookup(self) -> None:
        result = dispatch("pmc_reference", {"sub": 25}, self.context())
        self.assertEqual(result.data["instruction"]["name"], "DECB (binary decoding, M/T)")

    def test_address_check(self) -> None:
        result = dispatch(
            "pmc_reference",
            {"address": "R1500.0", "pmc_type": "0i-F PMC/L"},
            self.context(),
        )
        self.assertFalse(result.data["address_check"]["ok"])
        self.assertIn("outside", result.data["address_check"]["reason"])

    def test_topic_addresses(self) -> None:
        result = dispatch("pmc_reference", {"topic": "addresses"}, self.context())
        self.assertIn("0i-F PMC/L", result.data["address_ranges"])
        self.assertIn("0i-D PMC", result.data["address_ranges"])
