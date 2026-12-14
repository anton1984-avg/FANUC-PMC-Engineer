from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from .support import ENGINE_ROOT, TempHome, ensure_import_path

ensure_import_path()

from fanuc_engine.core.errors import CONFIRMATION_REQUIRED, EngineError  # noqa: E402
from fanuc_engine.ladder_parser import parse_mnemonic  # noqa: E402
from fanuc_engine.project_editor.plan import build_plan, render_instruction  # noqa: E402
from fanuc_engine.tools.change_tools import _verify_approval, approve_plan  # noqa: E402


def design() -> dict:
    return {
        "request": "TEST DATA: door subset",
        "add_subprogram": {
            "number": 2500,
            "name": "PORTAPN",
            "comment": "PORTA PNEUMATICA",
            "networks": [
                {
                    "instructions": [
                        {"mnemonic": "RD", "operand": "R5310.0", "symbol": "APN_CMD_AP", "comment": "OPEN CMD"},
                        {"mnemonic": "WRT", "operand": "Y16.0", "symbol": "APN_OPEN", "comment": "OPEN COIL"},
                    ]
                }
            ],
        },
        "append_networks": [
            {
                "subprogram": 100,
                "after_network": "N00005",
                "networks": [
                    {
                        "instructions": [
                            {"mnemonic": "RD", "operand": "R9091.1", "symbol": "1", "comment": "BIT ALWAYS ON"},
                            {
                                "mnemonic": "SUB",
                                "sub_code": 65,
                                "sub_name": "CALL",
                                "extra": [{"value": "P2500", "symbol": "PORTAPN", "comment": "DOOR"}],
                            },
                        ]
                    }
                ],
            }
        ],
        "insert_instructions": [
            {
                "network": "N00003",
                "after": {"mnemonic": "RD", "operand": "X19.5"},
                "instructions": [
                    {"mnemonic": "OR", "operand": "R5310.6", "symbol": "APN_SBL", "comment": "LOCK REQUEST"}
                ],
            }
        ],
        "symbols": [
            {"address": "R5310.6", "symbol": "APN_SBL", "comment": "LOCK REQUEST"},
            {"address": "Y20.0", "symbol": "SPARE_COIL", "comment": "SPARE"},
        ],
    }


class PlanTest(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.target = self.copy_fixture("door.mne")
        self.program = parse_mnemonic(self.target)

    def build(self, payload: dict | None = None):
        return build_plan(
            self.program,
            payload or design(),
            project_path=self.target,
            baseline=self.work / "PMC1.000",
            baseline_sha="0" * 64,
            pmc_type="31i-A PMC(EXT)",
            reference_path=self.target,
        )

    def test_render_instruction_columns(self) -> None:
        lines = render_instruction({"mnemonic": "RD", "operand": "X19.5", "symbol": "APN_OPEN", "comment": "DOOR"})
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("        RD         X19.5   ;(APN_OPEN)"))
        sub = render_instruction({"mnemonic": "SUB", "sub_code": 24, "sub_name": "TMRB", "extra": [{"value": "340"}, {"value": "5000"}]})
        self.assertEqual(sub[0], "        SUB        24      ; TMRB")
        self.assertIn("340", sub[1])

    def test_plan_merges_edits_once_per_subprogram(self) -> None:
        plan = self.build()
        self.assertTrue(plan.appliable)
        merge = plan.merge_text
        self.assertTrue(merge.startswith("%@3"))
        self.assertNotIn("%@A", merge)
        self.assertIn("PORTAPN", merge)
        self.assertIn("P2500", merge)
        self.assertIn("        OR         R5310.6", merge)
        # Every subprogram block is program-separated: both start at N00001.
        self.assertEqual(merge.count("N00001: SUB        71"), 2)
        self.assertEqual(sorted(plan.affected_subprograms), [100, 2500])
        self.assertEqual(plan.new_subprograms, [2500])
        self.assertEqual(plan.edit_classes["modification"], 1)
        self.assertEqual(plan.edit_classes["addition"], 2)
        self.assertEqual(plan.symbols_csv.splitlines()[0].startswith("%@2-E"), True)
        self.assertIn("R5310.6", plan.symbols_csv)

    def test_physical_candidate_warning(self) -> None:
        plan = self.build()
        codes = [check["code"] for check in plan.checks]
        self.assertIn("physical_availability_unconfirmed", codes)

    def test_missing_anchor_is_an_error(self) -> None:
        payload = design()
        payload["insert_instructions"][0]["after"] = {"mnemonic": "RD", "operand": "X99.9"}
        with self.assertRaises(Exception) as caught:
            self.build(payload)
        self.assertIn("anchor instruction", str(caught.exception).lower())

    def test_existing_subprogram_is_blocking(self) -> None:
        payload = design()
        payload["add_subprogram"]["number"] = 100
        plan = self.build(payload)
        self.assertFalse(plan.appliable)
        self.assertIn("subprogram_exists", [check["code"] for check in plan.checks])

    def test_save_and_approval(self) -> None:
        plan = self.build()
        directory = self.work / "plans" / plan.plan_id
        payload = plan.save(directory)
        self.assertTrue((directory / "merge.mne").exists())
        self.assertTrue((directory / "diff.md").exists())
        self.assertEqual(payload["plan_id"], plan.plan_id)
        approval = approve_plan(directory)
        verified = _verify_approval(directory, approval["token"])
        self.assertEqual(verified["plan_id"], plan.plan_id)
        with self.assertRaises(EngineError) as caught:
            _verify_approval(directory, "wrong-token")
        self.assertEqual(caught.exception.code, CONFIRMATION_REQUIRED)


class ApproveCliTest(TempHome):
    def test_approve_command_writes_token(self) -> None:
        directory = self.work / "plan"
        directory.mkdir()
        plan = {
            "plan_id": "PLN-TEST",
            "plan_hash": "a" * 64,
            "baseline_sha256": "b" * 64,
        }
        (directory / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ENGINE_ROOT)
        env["FANUC_ENGINE_HOME"] = str(self.home)
        completed = subprocess.run(
            [sys.executable, "-m", "fanuc_engine.cli", "approve", "--plan", str(directory / "plan.json")],
            cwd=str(ENGINE_ROOT),
            env=env,
            capture_output=True,
            timeout=60,
        )
        payload = json.loads(completed.stdout.decode("utf-8"))
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["token"]), 8)
        self.assertTrue((directory / "approval.json").exists())
        self.assertEqual(_verify_approval(directory, payload["token"])["plan_id"], "PLN-TEST")
