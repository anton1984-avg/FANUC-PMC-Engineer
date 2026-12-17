from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

from .support import ENGINE_ROOT, TempHome, ensure_import_path

ensure_import_path()


class McpServerTest(TempHome):
    def _run(self, messages: list[dict]) -> list[dict]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ENGINE_ROOT)
        env["FANUC_ENGINE_HOME"] = str(self.home)
        payload = "".join(json.dumps(message) + "\n" for message in messages)
        completed = subprocess.run(
            [sys.executable, "-m", "fanuc_engine.cli", "mcp"],
            cwd=str(ENGINE_ROOT),
            env=env,
            input=payload.encode("utf-8"),
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8", errors="replace"))
        lines = [line for line in completed.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]
        return [json.loads(line) for line in lines]

    def test_initialize_list_and_call(self) -> None:
        responses = self._run(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "engine_health", "arguments": {}}},
            ]
        )
        self.assertEqual(len(responses), 3)
        initialize = responses[0]["result"]
        self.assertIn("protocolVersion", initialize)
        self.assertEqual(initialize["serverInfo"]["name"], "fanuc-pmc-engineer")

        tools = responses[1]["result"]["tools"]
        names = {tool["name"] for tool in tools}
        self.assertIn("engine_health", names)
        self.assertIn("find_free_addresses", names)
        self.assertIn("analyze_m_codes", names)
        self.assertEqual(len(tools), 26)
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertTrue(tool["description"])

        call = responses[2]["result"]
        self.assertFalse(call["isError"])
        self.assertIn("FANUC PMC ENGINEER", call["content"][0]["text"])

    def test_unknown_method_returns_jsonrpc_error(self) -> None:
        responses = self._run([{"jsonrpc": "2.0", "id": 9, "method": "does/not/exist"}])
        self.assertEqual(responses[0]["error"]["code"], -32601)

    def test_engine_error_is_reported_as_tool_error(self) -> None:
        responses = self._run(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "project_info", "arguments": {"path": str(self.work / "missing.000")}},
                }
            ]
        )
        result = responses[0]["result"]
        self.assertTrue(result["isError"])
        self.assertIn("PROJECT_NOT_FOUND", result["content"][0]["text"])
