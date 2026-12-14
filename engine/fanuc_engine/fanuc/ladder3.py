"""FANUC LADDER-III batch-mode runner.

The vendor executable is the only supported automation surface:

    Fladder.exe /cmdfile=<commands> /cmdlog=<log>

Facts confirmed on the installed LADDER-III 2024 during development:

* the process exit code is unreliable - success is decided by the log
  (``Batch command completed.`` and no ``Command error``);
* the working directory must be the installation folder (relative DLL tables);
* command files are cp1251 with CRLF line endings;
* artifacts and side logs (``ERRORLOG.TXT``, ``FLNEW.TXT``, ``MAP.TXT``,
  ``UPDATE.TXT``, ``FLMNE.TXT``) are written next to the project/artifacts;
* paths must be ASCII: the vendor tool breaks on non-ASCII working paths.
"""

from __future__ import annotations

import datetime as _dt
import os
import re
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.errors import LADDER3_FAILED, UNSAFE_PATH, EngineError
from ..core.fsutil import atomic_write_text, redact_secrets
from .install import Ladder3Install

COMMAND_ERROR = re.compile(r"Command error|A:E-\d{3,4}\b|\b[EIW]-\d{4}\b")
LOG_LINE = re.compile(r"^\s*(?:\S+\s+)?(\d+)\s+Line\s+([A-Z_]+):\s*(.*)$")
ERRORLOG_LINE = re.compile(r"^(?P<context>[A-Z]):\s*(?P<kind>[EWI])-(?P<code>\d+):\s*(?P<message>.*)$")


@dataclass
class ErrorLogEntry:
    kind: str
    code: int
    message: str
    raw: str


@dataclass
class ErrorLog:
    path: Path | None
    entries: list[ErrorLogEntry]
    text: str = ""

    @property
    def errors(self) -> list[ErrorLogEntry]:
        return [entry for entry in self.entries if entry.kind == "E"]

    @property
    def warnings(self) -> list[ErrorLogEntry]:
        return [entry for entry in self.entries if entry.kind == "W"]

    def to_dict(self, limit: int = 50) -> dict[str, Any]:
        return {
            "path": str(self.path) if self.path else None,
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "error_sample": [
                {"code": entry.code, "message": entry.message} for entry in self.errors[:limit]
            ],
            "warning_sample": [
                {"code": entry.code, "message": entry.message} for entry in self.warnings[:limit]
            ],
        }


@dataclass
class BatchResult:
    ok: bool
    label: str
    workdir: Path
    commands: list[str]
    log_path: Path
    log_text: str
    error_lines: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    timed_out: bool = False
    errorlog: ErrorLog | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "label": self.label,
            "workdir": str(self.workdir),
            "commands": self.commands,
            "log": str(self.log_path),
            "error_lines": self.error_lines[:20],
            "duration_s": round(self.duration_s, 1),
            "timed_out": self.timed_out,
            "errorlog": self.errorlog.to_dict() if self.errorlog else None,
        }


def parse_errorlog(path: Path | None) -> ErrorLog:
    if path is None or not path.exists():
        return ErrorLog(path=path, entries=[])
    text = path.read_text(encoding="cp1251", errors="replace")
    entries: list[ErrorLogEntry] = []
    for line in text.splitlines():
        match = ERRORLOG_LINE.match(line.strip())
        if match:
            entries.append(
                ErrorLogEntry(
                    kind=match.group("kind"),
                    code=int(match.group("code")),
                    message=match.group("message").strip(),
                    raw=line,
                )
            )
    return ErrorLog(path=path, entries=entries, text=text)


class Ladder3Runner:
    def __init__(self, install: Ladder3Install, base_dir: str | Path, timeout_s: int = 300) -> None:
        self.install = install
        self.base_dir = Path(base_dir)
        self.timeout_s = timeout_s

    def _assert_ascii(self, path: Path) -> None:
        try:
            str(path).encode("ascii")
        except UnicodeEncodeError as exc:
            raise EngineError(
                UNSAFE_PATH,
                f"LADDER-III batch paths must be ASCII: {path}",
                hint="Set ladder3.work_dir to an ASCII directory such as C:\\Tools\\fanuc-work or the engine home.",
            ) from exc

    def run(self, commands: list[str], label: str, *, timeout_s: int | None = None) -> BatchResult:
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        workdir = self.base_dir / f"{label}-{stamp}-{secrets.token_hex(2)}"
        self._assert_ascii(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        cmd_path = workdir / "batch.cmd"
        log_path = workdir / "batch.log"
        full_commands = list(commands)
        if not any(command.strip().upper() == "END" for command in full_commands):
            full_commands.append("End")
        atomic_write_text(cmd_path, "\r\n".join(full_commands) + "\r\n", encoding="cp1251")

        started = time.perf_counter()
        timed_out = False
        try:
            subprocess.run(
                [str(self.install.exe), f"/cmdfile={cmd_path}", f"/cmdlog={log_path}"],
                cwd=str(self.install.directory),
                timeout=timeout_s or self.timeout_s,
                capture_output=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            timed_out = True
        duration = time.perf_counter() - started

        log_text = log_path.read_text(encoding="cp1251", errors="replace") if log_path.exists() else ""
        error_lines = [line.strip() for line in log_text.splitlines() if COMMAND_ERROR.search(line)]
        ok = bool(log_text) and "Batch command completed." in log_text and not error_lines and not timed_out
        errorlog = parse_errorlog(workdir / "ERRORLOG.TXT")
        return BatchResult(
            ok=ok,
            label=label,
            workdir=workdir,
            commands=full_commands,
            log_path=log_path,
            log_text=log_text,
            error_lines=error_lines,
            duration_s=duration,
            timed_out=timed_out,
            errorlog=errorlog,
        )

    def run_checked(self, commands: list[str], label: str, *, timeout_s: int | None = None) -> BatchResult:
        result = self.run(commands, label, timeout_s=timeout_s)
        if not result.ok:
            excerpt = "\n".join(result.log_text.splitlines()[-12:]) if result.log_text else "(empty log)"
            raise EngineError(
                LADDER3_FAILED,
                f"LADDER-III batch '{label}' failed"
                + (" (timeout)" if result.timed_out else ""),
                hint="See the batch log and ERRORLOG.TXT in the run directory.",
                details=redact_secrets(
                    {
                        "workdir": str(result.workdir),
                        "log": str(result.log_path),
                        "log_tail": excerpt,
                        "error_lines": result.error_lines[:10],
                        "errorlog": result.errorlog.to_dict() if result.errorlog else None,
                    }
                ),
            )
        return result
