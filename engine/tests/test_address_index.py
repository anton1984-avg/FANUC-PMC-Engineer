from __future__ import annotations

import unittest

from .support import SAMPLE_MNEMONIC, ensure_import_path

ensure_import_path()

from fanuc_engine.address_analyzer.addresses import (  # noqa: E402
    Address,
    extract_address,
    normalize,
    parse_address,
)
from fanuc_engine.address_analyzer.index import AddressIndex  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402


class AddressSyntaxTest(unittest.TestCase):
    def test_bit_and_byte(self) -> None:
        self.assertEqual(parse_address("R5310.4"), Address("R", 5310, 4))
        self.assertEqual(parse_address("X19.5"), Address("X", 19, 5))
        self.assertEqual(parse_address("K71"), Address("K", 71, None))
        self.assertEqual(parse_address("R0091.1"), Address("R", 91, 1))

    def test_program_and_label_references_are_not_addresses(self) -> None:
        self.assertIsNone(parse_address("P2500"))
        self.assertIsNone(parse_address("L0002"))
        self.assertIsNone(parse_address("340"))
        self.assertIsNone(parse_address("R5310.8"))

    def test_extract_and_normalize(self) -> None:
        self.assertEqual(extract_address("R0091.1"), "R91.1")
        self.assertEqual(extract_address("TMB340"), None)
        self.assertEqual(normalize("R0091.1"), "R91.1")
        self.assertEqual(normalize("text"), "TEXT")

    def test_area_classification(self) -> None:
        self.assertEqual(parse_address("X19.5").area, "physical_input")
        self.assertEqual(parse_address("Y16.0").area, "physical_output")
        self.assertEqual(parse_address("R10.0").area, "internal_relay")
        self.assertEqual(parse_address("K71.0").area, "keep_relay")
        self.assertTrue(parse_address("X19.5").is_physical)
        self.assertFalse(parse_address("R10.0").is_physical)


class IndexTest(unittest.TestCase):
    def setUp(self) -> None:
        self.program = parse_mnemonic(SAMPLE_MNEMONIC)
        self.index = AddressIndex.build(self.program)

    def test_readers_and_writers(self) -> None:
        self.assertEqual(len(self.index.readers("X19.5")), 1)
        self.assertEqual(len(self.index.writers("X19.5")), 0)
        self.assertEqual(len(self.index.writers("R5310.4")), 1)
        self.assertEqual(len(self.index.readers("R5310.4")), 1)
        self.assertEqual(len(self.index.writers("Y16.0")), 1)

    def test_search_mode(self) -> None:
        exact = self.index.search("R5310.4")
        self.assertGreaterEqual(len(exact), 2)
        prefix = self.index.search("R5310", mode="prefix")
        self.assertGreaterEqual(len(prefix), len(exact))

    def test_symbol_table(self) -> None:
        self.assertIn("X0019.5", self.index.symbol_table.entries)
        self.assertEqual(
            self.index.symbol_table.entries["X0019.5"].comment,
            "TEST DATA DOOR OPEN SENSOR",
        )

    def test_summary(self) -> None:
        summary = self.index.summary()
        self.assertGreaterEqual(summary["distinct_addresses"], 4)
        self.assertGreaterEqual(summary["read_usages"], 3)
        self.assertGreaterEqual(summary["write_usages"], 3)
        self.assertEqual(summary["fields"].get("R"), 2)
