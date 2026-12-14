from __future__ import annotations

import unittest

from .support import SAMPLE_MNEMONIC, TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.compiler.validate import validate_program  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.project_editor.diff import compare_programs  # noqa: E402


class DiffTest(TempHome):
    def test_identical_program(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        diff = compare_programs(program, program)
        self.assertTrue(diff["identical"])
        self.assertEqual(diff["changed"], [])

    def test_changed_subprogram_is_detected_without_network_labels(self) -> None:
        original = parse_mnemonic(SAMPLE_MNEMONIC)
        text = SAMPLE_MNEMONIC.read_text(encoding="utf-8").replace("Y16.0", "Y16.1")
        target = self.work / "changed.mne"
        target.write_text(text, encoding="utf-8")
        changed = parse_mnemonic(target)
        diff = compare_programs(original, changed)
        self.assertFalse(diff["identical"])
        self.assertEqual([item["subprogram"] for item in diff["changed"]], [100])
        self.assertTrue(any("Y16.1" in line for line in diff["changed"][0]["diff"]))


class ValidateTest(TempHome):
    def test_fixture_passes_static_checks(self) -> None:
        report = validate_program(parse_mnemonic(SAMPLE_MNEMONIC))
        self.assertTrue(report["passed"])
        self.assertEqual(report["counts"]["networks"], 6)
        self.assertEqual(report["counts"]["unknown_instructions"], 0)

    def test_unknown_instruction_is_reported(self) -> None:
        target = self.work / "unknown.mne"
        target.write_text(
            "%@A\n%@0\n4 31i-A PMC(EXT)\n%\n%@3\nN00001: XYZ        R0.0\n        WRT        R0.1\n%@E\n",
            encoding="utf-8",
        )
        report = validate_program(parse_mnemonic(target))
        codes = [issue["code"] for issue in report["issues"]]
        self.assertIn("unknown_instructions", codes)
        self.assertTrue(report["passed"])  # warning, not a compile error

    def test_empty_program_fails(self) -> None:
        target = self.work / "empty.mne"
        target.write_text("%@A\n%@3\n%\n%@E\n", encoding="utf-8")
        report = validate_program(parse_mnemonic(target))
        self.assertFalse(report["passed"])
        self.assertIn("no_networks", [issue["code"] for issue in report["issues"]])
