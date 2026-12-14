"""Command-line entry point: the only contract between the DSH bridge and the engine.

Usage
-----
``python -m fanuc_engine.cli call --tool project_info`` reading
``{"args": {...}, "cwd": "..."}`` from stdin, or
``python -m fanuc_engine.cli call --tool project_info --args '{"path": "..."}'``.

The process always writes exactly one JSON object to stdout. Expected
engineering failures keep exit status 0; a crash inside the engine exits 1.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any

from . import ENGINE_NAME, __version__
from .core.config import Config
from .core.errors import INTERNAL, EngineError
from .core.logging import Logger
from .core.state import ProjectStore
from .tools.definitions import TOOL_SPECS
from .tools.handlers import CallContext, dispatch
from .tools.spec import READY, build_catalog


def _read_payload(args_json: str | None, args_file: str | None = None) -> dict[str, Any]:
    if args_file:
        try:
            raw = Path(args_file).read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise EngineError("INVALID_ARGS", f"cannot read arguments file {args_file}: {exc}") from exc
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise EngineError("INVALID_ARGS", f"arguments file is not valid JSON: {exc}") from exc
        return payload if isinstance(payload, dict) else {"args": payload}
    if args_json:
        try:
            payload = json.loads(args_json)
        except json.JSONDecodeError as exc:
            raise EngineError("INVALID_ARGS", f"arguments are not valid JSON: {exc}") from exc
        return payload if isinstance(payload, dict) else {"args": payload}
    # The DSH bridge always writes UTF-8 bytes to stdin, independent of the
    # Windows console code page, so decode the byte stream explicitly.
    raw_bytes = sys.stdin.buffer.read()
    if not raw_bytes.strip():
        return {}
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raw = raw_bytes.decode("cp1251", errors="replace")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EngineError("INVALID_ARGS", f"stdin payload is not valid JSON: {exc}") from exc
    return payload if isinstance(payload, dict) else {}


def _write_stdout(payload: dict[str, Any]) -> None:
    data = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
    sys.stdout.buffer.write(data + b"\n")
    sys.stdout.buffer.flush()


def _envelope(tool: str | None, result: Any, elapsed_ms: int) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": True,
        "engine": {"name": ENGINE_NAME, "version": __version__},
        "elapsed_ms": elapsed_ms,
        "summary": result.summary,
        "data": result.data,
        "warnings": result.warnings,
    }
    if tool:
        payload["tool"] = tool
    return payload


def _load_config() -> Config:
    return Config.load()


def cmd_call(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="fanuc_engine call")
    parser.add_argument("--tool", required=True)
    parser.add_argument("--args", default=None, help="JSON arguments instead of stdin")
    parser.add_argument("--args-file", default=None, help="Path to a UTF-8 JSON payload instead of stdin")
    options = parser.parse_args(argv)

    config = _load_config()
    logger = Logger(config.logs_dir)
    store = ProjectStore(config)
    try:
        payload = _read_payload(options.args, options.args_file)
    except EngineError as error:
        _write_stdout(error.to_dict(options.tool))
        return int(error.exit_code or 0)
    tool_args = payload.get("args") or {}
    if not isinstance(tool_args, dict):
        _write_stdout({"ok": False, "tool": options.tool, "error": {"code": "INVALID_ARGS", "message": "`args` must be a JSON object"}})
        return 0
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        cwd = os.getcwd()

    timer = logger.tool_start(options.tool, tool_args, cwd=cwd)
    context = CallContext(config=config, logger=logger, store=store, cwd=cwd)
    try:
        result = dispatch(options.tool, tool_args, context)
    except EngineError as error:
        logger.tool_end(timer, ok=False, error_code=error.code)
        logger.info("tool.error", tool=options.tool, code=error.code, message=error.message)
        payload_out = error.to_dict(options.tool)
        payload_out.update({"engine": {"name": ENGINE_NAME, "version": __version__}, "elapsed_ms": timer.elapsed_ms()})
        _write_stdout(payload_out)
        return int(error.exit_code or 0)
    except Exception as exc:  # noqa: BLE001 - converted to a structured failure below
        logger.error(
            "tool.internal",
            tool=options.tool,
            error_type=type(exc).__name__,
            error=str(exc),
            traceback=traceback.format_exc(limit=12),
        )
        _write_stdout(
            {
                "ok": False,
                "tool": options.tool,
                "engine": {"name": ENGINE_NAME, "version": __version__},
                "error": {
                    "code": INTERNAL,
                    "message": f"internal engine error ({type(exc).__name__}): {exc}",
                },
                "elapsed_ms": timer.elapsed_ms(),
            }
        )
        return 1

    logger.tool_end(timer, ok=True, warnings=len(result.warnings))
    _write_stdout(_envelope(options.tool, result, timer.elapsed_ms()))
    return 0


def cmd_catalog(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="fanuc_engine catalog")
    parser.add_argument("--out", default=None, help="Write the catalog JSON to this file.")
    parser.add_argument("--ready-only", action="store_true", help="Include only implemented tools.")
    options = parser.parse_args(argv)
    catalog = build_catalog(TOOL_SPECS, include_planned=not options.ready_only)
    if options.out:
        target = Path(options.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(catalog, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)
        _write_stdout(
            {
                "ok": True,
                "out": str(target),
                "tools": len(catalog["tools"]),
                "ready": sum(1 for tool in catalog["tools"] if tool["status"] == READY),
            }
        )
        return 0
    _write_stdout(catalog)
    return 0


def cmd_approve(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="fanuc_engine approve")
    parser.add_argument("--plan", required=True, help="Path to the plan.json produced by propose_change.")
    options = parser.parse_args(argv)
    from .project_editor.workspace import WorkingProject  # noqa: F401  (keeps imports local)
    from .tools.change_tools import approve_plan

    plan_path = Path(options.plan)
    if not plan_path.exists():
        _write_stdout({"ok": False, "error": {"code": "PROJECT_NOT_FOUND", "message": f"plan not found: {plan_path}"}})
        return 0
    approval = approve_plan(plan_path.parent)
    _write_stdout(
        {
            "ok": True,
            "plan_id": approval["plan_id"],
            "token": approval["token"],
            "expires_at": approval["expires_at"],
            "note": (
                "Give this one-time token to the agent only for this plan. It is stored hashed in "
                "approval.json; applying the plan also requires the ADD_FUNCTION or "
                "APPROVED_MODIFICATION mode."
            ),
        }
    )
    return 0


def cmd_health(argv: list[str]) -> int:
    config = _load_config()
    logger = Logger(config.logs_dir)
    context = CallContext(config=config, logger=logger, store=ProjectStore(config), cwd=os.getcwd())
    try:
        result = dispatch("engine_health", {}, context)
    except EngineError as error:
        _write_stdout(error.to_dict("engine_health"))
        return 0
    _write_stdout(_envelope("engine_health", result, 0))
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    command = arguments[0] if arguments else "version"
    rest = arguments[1:]
    if command == "call":
        return cmd_call(rest)
    if command == "catalog":
        return cmd_catalog(rest)
    if command == "health":
        return cmd_health(rest)
    if command == "approve":
        return cmd_approve(rest)
    if command == "mcp":
        from .mcp.server import run_stdio

        return run_stdio()
    if command in ("version", "--version", "-V"):
        _write_stdout({"ok": True, "engine": {"name": ENGINE_NAME, "version": __version__}, "python": sys.version.split()[0]})
        return 0
    _write_stdout(
        {
            "ok": False,
            "error": {
                "code": "INVALID_ARGS",
                "message": f"unknown command: {command}",
                "hint": "Commands: approve, call, catalog, health, mcp, version",
            },
        }
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
