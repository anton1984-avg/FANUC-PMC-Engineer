"""Per-project state: identity, operating mode, technical profile cache.

Data never mixes between machines: each project lives in its own directory
``<home>/projects/<stem>-<hash-of-path>/`` and carries its own mode history and
journal. The station backup file itself is only ever read.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
from pathlib import Path
from typing import Any, Iterable

from .config import Config
from .errors import (
    INVALID_ARGS,
    MODE_FORBIDDEN,
    PROJECT_NOT_FOUND,
    UNSUPPORTED_FORMAT,
    EngineError,
)
from .fsutil import atomic_write_json, read_json, sha256_file, stable_dir_name

WRITE_MODES = ("ADD_FUNCTION", "APPROVED_MODIFICATION")
READ_MODES = ("ANALYSIS",)


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def resolve_path(raw: str | None, cwd: str | None) -> Path:
    if not raw:
        raise EngineError(INVALID_ARGS, "missing required parameter `path`")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        base = Path(cwd or os.getcwd())
        candidate = (base / candidate).resolve()
    return candidate


def classify_path(path: Path) -> tuple[str, list[str]]:
    """Return a coarse artefact kind plus the evidence used to decide it."""
    evidence: list[str] = []
    if not path.exists():
        raise EngineError(
            PROJECT_NOT_FOUND,
            f"file not found: {path}",
            hint="Pass an absolute path to a LADDER-III project (.LAD), a memory image (.000), or an exported mnemonic/text file.",
        )
    if path.is_dir():
        raise EngineError(
            UNSUPPORTED_FORMAT,
            f"expected a file, got a directory: {path}",
            hint="Pass the .000 / .LAD / mnemonic file, not its folder.",
        )
    suffix = path.suffix.lower()
    head = b""
    try:
        with open(path, "rb") as handle:
            head = handle.read(64)
    except OSError as exc:
        raise EngineError(PROJECT_NOT_FOUND, f"cannot read {path}: {exc}") from exc

    if head.startswith(b"FANUCROM"):
        evidence.append("magic FANUCROM")
        return "memdata", evidence
    if suffix == ".lad":
        evidence.append("extension .lad")
        return "lad", evidence
    if suffix in (".000", ".001", ".002", ".003", ".004"):
        evidence.append(f"extension {suffix}")
        return "memory_dump", evidence
    if head.startswith(b"%@") or head.lstrip()[:2] == b"%@":
        evidence.append("first bytes '%@' (mnemonic/text export)")
        return "mnemonic", evidence
    if suffix in (".mne", ".txt", ".prg", ".src"):
        evidence.append(f"extension {suffix}")
        return "mnemonic" if b"%@3" in head or head[:1] == b"%" else "text_unknown", evidence
    evidence.append("no FANUCROM magic, unrecognised extension")
    return "unknown", evidence


def project_key(path: Path) -> str:
    return stable_dir_name(str(path))


def profile_facts(path: Path, *, compute_hash: bool = True) -> dict[str, Any]:
    stat = path.stat()
    facts: dict[str, Any] = {
        "path": str(path),
        "name": path.name,
        "size": stat.st_size,
        "mtime": _dt.datetime.fromtimestamp(stat.st_mtime).astimezone().isoformat(timespec="seconds"),
    }
    if compute_hash:
        facts["sha256"] = sha256_file(path)
    return facts


class ProjectStore:
    def __init__(self, config: Config) -> None:
        self.config = config

    # -- paths --------------------------------------------------------------
    def dir_for(self, path: str | Path) -> Path:
        return self.config.projects_dir / project_key(Path(path))

    def record_path(self, path: str | Path) -> Path:
        return self.dir_for(path) / "project.json"

    # -- read / write -------------------------------------------------------
    def load(self, path: str | Path) -> dict[str, Any] | None:
        record = read_json(self.record_path(path), default=None)
        return record if isinstance(record, dict) else None

    def list_projects(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        if not self.config.projects_dir.exists():
            return records
        for child in sorted(self.config.projects_dir.iterdir()):
            if not child.is_dir():
                continue
            record = read_json(child / "project.json", default=None)
            if isinstance(record, dict):
                records.append(record)
        return records

    def upsert(self, path: Path, facts: dict[str, Any], analysis: dict[str, Any] | None = None) -> dict[str, Any]:
        key = project_key(path)
        directory = self.config.projects_dir / key
        directory.mkdir(parents=True, exist_ok=True)
        record = self.load(path) or {
            "schema": 1,
            "project_id": key,
            "created_at": _now(),
            "mode": self.config.get("modes.default", "ANALYSIS"),
            "mode_history": [],
            "notes": [],
        }
        previous_hash = (record.get("sentinel") or {}).get("sha256")
        record.update(facts)
        record["project_id"] = key
        record["updated_at"] = _now()
        record["sentinel"] = {
            "sha256": facts.get("sha256"),
            "size": facts.get("size"),
            "mtime": facts.get("mtime"),
            "checked_at": _now(),
        }
        if analysis is not None:
            record["analysis"] = analysis
        record["changed_since_last_analysis"] = bool(
            previous_hash and facts.get("sha256") and previous_hash != facts.get("sha256")
        )
        atomic_write_json(self.record_path(path), record)
        self.journal(path, "project.upsert", {"sha256": facts.get("sha256"), "kind": facts.get("kind")})
        return record

    def journal(self, path: Path, event: str, fields: dict[str, Any] | None = None) -> None:
        directory = self.dir_for(path)
        try:
            directory.mkdir(parents=True, exist_ok=True)
            record = {"ts": _now(), "event": event}
            record.update(fields or {})
            with open(directory / "journal.jsonl", "a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass

    # -- modes --------------------------------------------------------------
    def allowed_modes(self) -> list[str]:
        modes = self.config.get("modes.allowed") or ["ANALYSIS", "ADD_FUNCTION", "APPROVED_MODIFICATION"]
        return [str(mode) for mode in modes]

    def set_mode(self, path: Path, mode: str, reason: str | None) -> dict[str, Any]:
        mode = mode.upper()
        if mode not in self.allowed_modes():
            raise EngineError(
                MODE_FORBIDDEN,
                f"unknown mode: {mode}",
                details={"allowed": self.allowed_modes()},
            )
        record = self.load(path)
        if record is None:
            raise EngineError(
                PROJECT_NOT_FOUND,
                "project is not registered yet",
                hint="Run project_info on the project first so the engine records its baseline hash.",
            )
        if mode in WRITE_MODES and not (reason and reason.strip()):
            raise EngineError(
                MODE_FORBIDDEN,
                f"mode {mode} allows writes and needs an explicit reason",
                hint="Explain why the project must be modified; the reason is stored in the mode history.",
            )
        if record.get("mode") == mode:
            return record
        history = list(record.get("mode_history") or [])
        history.append({"from": record.get("mode"), "to": mode, "reason": (reason or "").strip(), "at": _now()})
        record["mode"] = mode
        record["mode_history"] = history[-100:]
        record["updated_at"] = _now()
        atomic_write_json(self.record_path(path), record)
        self.journal(path, "mode.change", {"to": mode, "reason": reason})
        return record

    # -- verified facts (engine database, not project memory) ---------------
    def add_verified(self, path: Path, kind: str, entry: dict[str, Any]) -> dict[str, Any]:
        """Record an engineering fact that a text export cannot prove.

        Examples: an I/O point confirmed in PMC CONFIGURATION, or an M code
        observed on the machine. Facts are kept per project and are used by
        preflight instead of blanket overrides.
        """
        record = self.load(path)
        if record is None:
            raise EngineError(
                PROJECT_NOT_FOUND,
                "project is not registered yet",
                hint="Run project_info on the artefact first.",
            )
        verified = record.setdefault("verified", {})
        items = verified.setdefault(kind, [])
        key_fields = {
            "io_point": ("address",),
            "m_code": ("m_code", "path"),
            "timing": ("timer",),
        }.get(kind, ())
        if key_fields:
            key = tuple(str(entry.get(field, "")) for field in key_fields)
            items[:] = [item for item in items if tuple(str(item.get(field, "")) for field in key_fields) != key]
        entry = dict(entry)
        entry["verified_at"] = _now()
        items.append(entry)
        verified[kind] = items[-200:]
        record["updated_at"] = _now()
        atomic_write_json(self.record_path(path), record)
        self.journal(path, "fact.verified", {"kind": kind, **{key: entry.get(key) for key in key_fields}})
        return record

    def verified_facts(self, path: Path) -> dict[str, list[dict[str, Any]]]:
        record = self.load(path)
        if not record:
            return {}
        verified = record.get("verified")
        return verified if isinstance(verified, dict) else {}

    def require_write_mode(self, path: Path, needed: Iterable[str] = WRITE_MODES) -> dict[str, Any]:
        record = self.load(path)
        if record is None:
            raise EngineError(
                PROJECT_NOT_FOUND,
                "project is not registered yet",
                hint="Run project_info on the artefact first.",
            )
        mode = record.get("mode", "ANALYSIS")
        if mode == "ANALYSIS" or mode not in tuple(needed):
            raise EngineError(
                MODE_FORBIDDEN,
                f"current mode {mode} forbids writing; this operation needs one of {sorted(needed)}",
                hint="Switch the project mode with fanuc_set_mode after the engineer approves the plan.",
            )
        return record
