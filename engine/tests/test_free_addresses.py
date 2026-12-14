from __future__ import annotations

import unittest

from .support import TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.address_analyzer.free import find_candidates  # noqa: E402
from fanuc_engine.address_analyzer.index import AddressIndex  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.tools.handlers import dispatch  # noqa: E402


class FreeAddressTest(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.target = self.copy_fixture()
        self.program = parse_mnemonic(self.target)
        self.index = AddressIndex.build(self.program)

    def test_physical_candidates_are_only_unconfirmed(self) -> None:
        result = find_candidates(self.program, self.index, "X", start="X19.0", count=3)
        self.assertEqual(result["kind"], "X")
        self.assertTrue(all(candidate["evidence_class"] == "unconfirmed" for candidate in result["candidates"]))
        reasons = " ".join(result["candidates"][0]["reasons"])
        self.assertIn("module base X019", reasons)
        self.assertIn("X019", " ".join(result["io_modules"]["X"]))
        self.assertTrue(any("PMC CONFIGURATION" in line for line in result["verification_needed"]))

    def test_internal_relay_is_logically_unused(self) -> None:
        result = find_candidates(self.program, self.index, "R", start="R5310.0", count=2)
        self.assertEqual([c["address"] for c in result["candidates"]], ["R5310.0", "R5310.1"])
        self.assertTrue(all(c["evidence_class"] == "logically_unused" for c in result["candidates"]))

    def test_used_bit_is_skipped(self) -> None:
        result = find_candidates(self.program, self.index, "R", start="R5310.3", count=2)
        self.assertNotIn("R5310.4", [c["address"] for c in result["candidates"]])

    def test_cnc_interface_is_reserved(self) -> None:
        result = find_candidates(self.program, self.index, "F", start="F10.0", count=2)
        self.assertTrue(all(c["evidence_class"] == "reserved" for c in result["candidates"]))

    def test_timer_numbers_skip_used_tmr(self) -> None:
        result = find_candidates(self.program, self.index, "TMB", start="340", count=2)
        numbers = [c["address"] for c in result["candidates"]]
        self.assertEqual(numbers, ["TMB341", "TMB342"])

    def test_difu_numbers(self) -> None:
        result = find_candidates(self.program, self.index, "DIFU", start="429", count=2)
        self.assertEqual([c["address"] for c in result["candidates"]], ["DIFU 430", "DIFU 431"])

    def test_handler_reports_evidence_and_warnings(self) -> None:
        context = self.context()
        result = dispatch(
            "find_free_addresses",
            {"path": str(self.target), "kind": "Y", "start": "Y16.0", "count": 2, "purpose": "door coil"},
            context,
        )
        self.assertEqual(result.data["purpose"], "door coil")
        self.assertEqual(result.data["classes"], {"unconfirmed": 2})
        self.assertIn("NOT proven", result.summary)
        self.assertTrue(result.warnings)

    def test_unsupported_kind_is_rejected(self) -> None:
        with self.assertRaises(Exception) as caught:
            dispatch(
                "find_free_addresses",
                {"path": str(self.target), "kind": "Q", "count": 1},
                self.context(),
            )
        self.assertIn("not supported", str(caught.exception).lower())
