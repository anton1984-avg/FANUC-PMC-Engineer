"""Structured JSONL logging with secret redaction.

Each invocation appends one or more records to
``<home>/logs/engine-YYYYMMDD.jsonl``. Logging never raises: a broken or
read-only log directory must not fail an engineering operation.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from pathlib import Path
from typing import Any

from .fsutil import redact_secrets
from .. import __version__


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


class Logger:
    def __init__(self, log_dir: Path, *, debug: bool | None = None, echo: bool = False) -> None:
        self.log_dir = Path(log_dir)
        self.debug = bool(os.environ.get("FANUC_ENGINE_DEBUG")) if debug is None else debug
        self.echo = echo

    def _write(self, level: str, event: str, fields: dict[str, Any]) -> None:
        record = {
            "ts": _now(),
            "level": level,
            "event": event,
            "engine": __version__,
            "pid": os.getpid(),
        }
        record.update(redact_secrets(fields))
        line = json.dumps(record, ensure_ascii=False, default=str)
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            name = "engine-" + _dt.datetime.now().strftime("%Y%m%d") + ".jsonl"
            with open(self.log_dir / name, "a", encoding="utf-8", newline="\n") as handle:
                handle.write(line + "\n")
        except OSError:
            pass
        if self.debug or self.echo:
            print(line, file=sys.stderr, flush=True)

    def info(self, event: str, **fields: Any) -> None:
        self._write("info", event, fields)

    def warn(self, event: str, **fields: Any) -> None:
        self._write("warn", event, fields)

    def error(self, event: str, **fields: Any) -> None:
        self._write("error", event, fields)

    def tool_start(self, tool: str, args: dict[str, Any], cwd: str | None = None) -> "ToolTimer":
        self.info("tool.start", tool=tool, args=redact_secrets(args), cwd=cwd)
        return ToolTimer(self, tool)

    def tool_end(self, timer: "ToolTimer", *, ok: bool, error_code: str | None = None, **fields: Any) -> None:
        self.info(
            "tool.end",
            tool=timer.tool,
            ok=ok,
            error_code=error_code,
            duration_ms=timer.elapsed_ms(),
            **fields,
        )


class ToolTimer:
    def __init__(self, logger: Logger, tool: str) -> None:
        import time

        self._start = time.perf_counter()
        self.logger = logger
        self.tool = tool

    def elapsed_ms(self) -> int:
        import time

        return int((time.perf_counter() - self._start) * 1000)
