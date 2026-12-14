from __future__ import annotations

import unittest

from .support import SAMPLE_MNEMONIC, ensure_import_path

ensure_import_path()

from fanuc_engine.audit import audit_plan  # noqa: E402
from fanuc_engine.core.state import ProjectStore  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.reports import build_report_payload, render_markdown  # noqa: E402


class ReportsTest(unittest.TestCase):
    def test_payload_and_markdown(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        payload = build_report_payload(program, {"mode": "ANALYSIS"}, "project")
        self.assertEqual(payload["project"]["networks"], 6)
        self.assertEqual(payload["project"]["subprograms"], 1)
        markdown = render_markdown(payload)
        self.assertIn("FANUC PMC project report", markdown)
        self.assertIn(str(program.sha256), markdown)


class AuditTest(unittest.TestCase):
    def test_unknown_target_and_bad_symbol(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        plan = {
            "affected_subprograms": [999, 2500],
            "new_subprograms": [2500],
            "edit_classes": {"addition": 1, "modification": 0},
            "symbols": [
                {"address": "NOPE", "symbol": "X"},
                {"address": "R5310.0", "symbol": "M750#1"},
            ],
        }
        findings = audit_plan(plan, program)
        codes = {finding["code"] for finding in findings}
        self.assertIn("audit_unknown_target", codes)
        self.assertIn("audit_invalid_symbol_address", codes)

    def test_duplicate_new_subprogram(self) -> None:
        program = parse_mnemonic(SAMPLE_MNEMONIC)
        plan = {
            "affected_subprograms": [100],
            "new_subprograms": [100],
            "edit_classes": {"addition": 1, "modification": 0},
            "symbols": [],
        }
        codes = {finding["code"] for finding in audit_plan(plan, program)}
        self.assertIn("audit_duplicate_new_subprogram", codes)


class DatabaseFacadeTest(unittest.TestCase):
    def test_project_store_is_exported(self) -> None:
        from fanuc_engine.project_database import ProjectStore as Exported

        self.assertIs(Exported, ProjectStore)

    def test_validator_facade(self) -> None:
        from fanuc_engine.validator import validate_program

        report = validate_program(parse_mnemonic(SAMPLE_MNEMONIC))
        self.assertTrue(report["passed"])
