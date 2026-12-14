"""Minimal MCP server over stdio exposing the FANUC PMC ENGINEER catalog.

The main integration with DeepSeek Harness uses native tools, but the same
catalog is exported over MCP for other clients. Only implemented tools are
listed, exactly like the DSH bridge.

Protocol: newline-delimited JSON-RPC 2.0 (MCP stdio transport). A legacy
``Content-Length`` framing header is also accepted for older clients.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .. import ENGINE_NAME, __version__
from ..core.config import Config
from ..core.errors import INTERNAL, EngineError
from ..core.logging import Logger
from ..core.state import ProjectStore
from ..tools.definitions import TOOL_SPECS
from ..tools.handlers import CallContext, dispatch
from ..tools.spec import READY

PROTOCOL_VERSION = "2024-11-05"
MAX_TEXT = 12000


def _tool_list() -> list[dict[str, Any]]:
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "inputSchema": spec.parameters,
        }
        for spec in TOOL_SPECS
        if spec.status == READY
    ]


def _text(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > MAX_TEXT:
        return text[:MAX_TEXT] + f"\n... truncated ({len(text) - MAX_TEXT} more characters)"
    return text


class Server:
    def __init__(self) -> None:
        self.config = Config.load()
        self.logger = Logger(self.config.logs_dir)
        self.store = ProjectStore(self.config)
        self.context = CallContext(config=self.config, logger=self.logger, store=self.store, cwd=None)

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        request_id = message.get("id")
        params = message.get("params") or {}
        if method == "initialize":
            return self._result(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": ENGINE_NAME, "version": __version__},
                },
            )
        if method == "notifications/initialized" or method is None:
            return None
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            return self._result(request_id, {"tools": _tool_list()})
        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            return self._result(request_id, self._call(name, arguments))
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }

    def _call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            result = dispatch(name, arguments, self.context)
        except EngineError as error:
            return {"content": [{"type": "text", "text": _text(error.to_dict(name))}], "isError": True}
        except Exception as exc:  # noqa: BLE001 - reported as a tool error, not a crash
            self.logger.error("mcp.internal", tool=name, error_type=type(exc).__name__, error=str(exc))
            return {
                "content": [
                    {
                        "type": "text",
                        "text": _text({"ok": False, "error": {"code": INTERNAL, "message": str(exc)}}),
                    }
                ],
                "isError": True,
            }
        payload = {
            "ok": True,
            "tool": name,
            "summary": result.summary,
            "data": result.data,
            "warnings": result.warnings,
        }
        text = result.summary + "\n" + _text(result.data)
        if result.warnings:
            text += "\nWarnings:\n" + "\n".join(f"- {warning}" for warning in result.warnings)
        return {"content": [{"type": "text", "text": _text(text)}], "isError": False}

    @staticmethod
    def _result(request_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _read_message(stream) -> dict[str, Any] | None:
    while True:
        line = stream.readline()
        if not line:
            return None
        decoded = line.decode("utf-8", errors="replace").strip()
        if not decoded:
            continue
        if decoded.lower().startswith("content-length:"):
            try:
                length = int(decoded.split(":", 1)[1].strip())
            except ValueError:
                continue
            stream.readline()  # blank separator line
            body = stream.read(length)
            try:
                return json.loads(body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
        try:
            payload = json.loads(decoded)
        except json.JSONDecodeError:
            continue
        return payload if isinstance(payload, dict) else None


def run_stdio(stdin=None, stdout=None) -> int:
    source = stdin if stdin is not None else sys.stdin.buffer
    sink = stdout if stdout is not None else sys.stdout.buffer
    server = Server()
    while True:
        message = _read_message(source)
        if message is None:
            break
        response = server.handle(message)
        if response is None:
            continue
        sink.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
        sink.flush()
    return 0


def main() -> int:
    return run_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
