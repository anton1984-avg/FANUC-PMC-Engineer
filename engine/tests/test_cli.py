from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from .support import ENGINE_ROOT, TempHome, ensure_import_path

ensure_import_path()


class CliTest(TempHome):
    def _run(self, arguments: list[str], payload: dict | None = None) -> tuple[int, dict]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ENGINE_ROOT)
        env["FANUC_ENGINE_HOME"] = str(self.home)
        args_file = None
        command = [sys.executable, "-m", "fanuc_engine.cli", *arguments]
        if payload is not None:
            args_file = self.work / "payload.json"
            args_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            command += ["--args-file", str(args_file)]
        completed = subprocess.run(
            command,
            cwd=str(ENGINE_ROOT),
            env=env,
            capture_output=True,
            timeout=120,
        )
        stdout = completed.stdout.decode("utf-8", errors="replace").strip()
        self.assertTrue(stdout, msg=completed.stderr.decode("utf-8", errors="replace"))
        return completed.returncode, json.loads(stdout)

    def test_version(self) -> None:
        code, payload = self._run(["version"])
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["engine"]["name"], "fanuc-pmc-engineer")

    def test_project_info_success(self) -> None:
        target = self.copy_fixture()
        code, payload = self._run(
            ["call", "--tool", "project_info"],
            {"args": {"path": str(target)}, "cwd": str(self.work)},
        )
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])
        expected = hashlib.sha256(target.read_bytes()).hexdigest()
        self.assertEqual(payload["data"]["project"]["sha256"], expected)
        self.assertEqual(payload["data"]["artefact"]["ladder"]["networks"], 6)

    def test_engineering_failure_keeps_exit_zero(self) -> None:
        code, payload = self._run(
            ["call", "--tool", "project_info"],
            {"args": {"path": str(self.work / "missing.000")}},
        )
        self.assertEqual(code, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "PROJECT_NOT_FOUND")

    def test_unknown_tool_is_not_implemented(self) -> None:
        target = self.copy_fixture()
        code, payload = self._run(
            ["call", "--tool", "no_such_fanuc_tool"],
            {"args": {"path": str(target)}},
        )
        self.assertEqual(code, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "NOT_IMPLEMENTED")

    def test_bad_payload_is_structured(self) -> None:
        code, payload = self._run(["call", "--tool", "project_info"], {"args": "not-an-object"})
        self.assertEqual(code, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "INVALID_ARGS")

    def test_catalog_export(self) -> None:
        out = self.work / "tools.json"
        code, payload = self._run(["catalog", "--out", str(out)])
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])
        catalog = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(catalog["tools"]), 25)
        ready = [tool for tool in catalog["tools"] if tool["status"] == "ready"]
        self.assertEqual(len(ready), 25)
        for tool in catalog["tools"]:
            self.assertEqual(tool["parameters"]["type"], "object")
            self.assertIn("description", tool)
            self.assertGreater(tool["timeout_ms"], 0)
