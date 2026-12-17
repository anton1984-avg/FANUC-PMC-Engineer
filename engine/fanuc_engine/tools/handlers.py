"""Handlers for the implemented catalog tools.

Every handler validates its own arguments, checks artefact availability, and
returns structured output. Expected engineering failures raise ``EngineError``;
unexpected ones are converted by the CLI into an ``INTERNAL`` envelope after
being logged with a traceback.
"""

from __future__ import annotations

import os
import platform
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import ENGINE_NAME, __version__
from ..core.config import Config
from ..core.errors import (
    INVALID_ARGS,
    NEED_USER_INPUT,
    NOT_IMPLEMENTED,
    PROJECT_NOT_FOUND,
    EngineError,
)
from ..core.fsutil import human_size
from ..core.logging import Logger
from ..core.state import ProjectStore, classify_path, profile_facts, resolve_path
from ..fanuc import install as ladder3_install
from ..fanuc.image import inspect_lad, inspect_memdata
from ..fanuc.mnemonic_header import scan_mnemonic
from .definitions import TOOL_SPECS
from .spec import READY, ToolResult


@dataclass
class CallContext:
    config: Config
    logger: Logger
    store: ProjectStore
    cwd: str | None = None

    def ladder3(self) -> dict[str, Any]:
        try:
            info = ladder3_install.find_ladder3(self.config.get("ladder3.exe"))
            return {"found": True, **info.to_dict()}
        except EngineError as error:
            return {"found": False, **error.to_dict().get("error", {})}


def _require_str(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EngineError(INVALID_ARGS, f"missing or empty string parameter `{key}`")
    return value.strip()


def _optional_int(args: dict[str, Any], key: str, default: int | None = None) -> int | None:
    value = args.get(key)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise EngineError(INVALID_ARGS, f"parameter `{key}` must be an integer")
    return value


def _load_artefact(path: Path) -> tuple[str, list[str]]:
    kind, evidence = classify_path(path)
    return kind, evidence


def _facts_for(path: Path, kind: str) -> dict[str, Any]:
    if kind == "memdata":
        return inspect_memdata(path)
    if kind == "lad":
        return inspect_lad(path)
    if kind == "mnemonic":
        return scan_mnemonic(path)
    raise EngineError(
        "UNSUPPORTED_FORMAT",
        f"cannot derive FANUC facts from this file type ({kind})",
        hint="Use a .000 image, a .LAD project, or a mnemonic export that starts with %@A.",
    )


def _analysis_from_facts(kind: str, facts: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
    analysis: dict[str, Any] = {"stage": "header_structure" if kind == "mnemonic" else "binary_facts"}
    if kind == "mnemonic":
        analysis.update(
            {
                "pmc_type": facts.get("pmc_type"),
                "title": facts.get("title") or {},
                "sections": facts.get("sections") or [],
                "ladder": facts.get("ladder") or {},
                "symbols": facts.get("symbols") or {},
                "messages": facts.get("messages") or {},
                "io": facts.get("io") or {},
            }
        )
    else:
        analysis.update(
            {
                "pmc_type": None,
                "size": facts.get("size"),
                "magic_ok": facts.get("magic_ok"),
                "known_size_note": facts.get("known_size_note"),
            }
        )
    analysis["ladder3"] = ctx.ladder3()
    return analysis


def _project_summary(facts: dict[str, Any], analysis: dict[str, Any], record: dict[str, Any]) -> str:
    title = analysis.get("title") or {}
    name_bits = [title.get("01"), title.get("02")]
    machine = " ".join(bit for bit in name_bits if bit) or Path(facts["path"]).name
    pmc = analysis.get("pmc_type") or "PMC type not declared"
    ladder = analysis.get("ladder") or {}
    parts = [f"{machine} | {pmc}"]
    if ladder.get("networks"):
        parts.append(f"{ladder['networks']} networks")
    if ladder.get("subprograms"):
        parts.append(f"{ladder['subprograms']} subprograms")
    symbols = analysis.get("symbols") or {}
    if symbols.get("address_entries"):
        parts.append(f"{symbols['address_entries']} symbol entries")
    parts.append(f"mode {record.get('mode', 'ANALYSIS')}")
    parts.append(f"sha256 {str(facts.get('sha256'))[:12]}...")
    if record.get("changed_since_last_analysis"):
        parts.append("CHANGED since the previous registration")
    return "; ".join(parts)


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------
def tool_project_info(args: dict[str, Any], ctx: CallContext) -> ToolResult:
    path = resolve_path(_require_str(args, "path"), ctx.cwd)
    kind, evidence = _load_artefact(path)
    facts = _facts_for(path, kind)
    analysis = _analysis_from_facts(kind, facts, ctx)

    record = ctx.store.upsert(
        path,
        {
            "path": str(path),
            "name": path.name,
            "kind": kind,
            "size": facts.get("size"),
            "sha256": facts.get("sha256"),
            "mtime": facts.get("mtime"),
        },
        analysis,
    )
    warnings = list(facts.get("warnings") or [])
    data: dict[str, Any] = {
        "project": {
            "id": record["project_id"],
            "path": str(path),
            "kind": kind,
            "kind_evidence": evidence,
            "size": facts.get("size"),
            "size_human": facts.get("size_human"),
            "sha256": facts.get("sha256"),
            "mode": record.get("mode"),
            "changed_since_last_analysis": bool(record.get("changed_since_last_analysis")),
            "registered_at": record.get("created_at"),
            "updated_at": record.get("updated_at"),
        },
        "artefact": {
            key: value
            for key, value in facts.items()
            if key
            in {
                "format",
                "encoding",
                "line_count",
                "params",
                "sections",
                "ladder",
                "symbols",
                "messages",
                "io",
                "magic",
                "magic_ok",
                "header_ascii",
                "known_size_note",
                "expected_station_filename",
                "parse_note",
                "parsed",
                "first_bytes_hex",
                "title",
            }
            and (kind == "mnemonic" or key not in {"ladder", "symbols", "messages", "io", "params", "sections", "title"})
        },
        "analysis_stage": analysis["stage"],
        "ladder3": analysis["ladder3"],
        "limits": [
            "The binary .000 image is not decompiled here; LADDER-III must decompile it into mnemonic source.",
            "Structure counts come from the mnemonic sections; instruction-level facts arrive with the ladder parser.",
        ],
    }
    summary = _project_summary(facts, analysis, record)
    if kind != "mnemonic":
        warnings.append("Binary artefact: controller and ladder facts require the decompiled mnemonic.")
    return ToolResult(summary=summary, data=data, warnings=warnings)


def tool_detect_controller(args: dict[str, Any], ctx: CallContext) -> ToolResult:
    path = resolve_path(_require_str(args, "path"), ctx.cwd)
    kind, evidence = _load_artefact(path)
    data: dict[str, Any] = {
        "path": str(path),
        "kind": kind,
        "kind_evidence": evidence,
        "ladder3": ctx.ladder3(),
    }
    warnings: list[str] = []

    if kind == "mnemonic":
        facts = scan_mnemonic(path)
        params = facts.get("params") or {}
        title = facts.get("title") or {}
        pmc_type = params.get("4")
        series_match = re.match(r"^(\d{2}i-[A-Z])", pmc_type or "")
        data.update(
            {
                "pmc_type": pmc_type,
                "pmc_type_raw": pmc_type,
                "pmc_type_source": "mnemonic %@0 field 4",
                "cnc_series": series_match.group(1) if series_match else None,
                "cnc_series_source": "derived from the PMC type string, not independently verified",
                "machine": {
                    "maker": title.get("01"),
                    "model": title.get("02"),
                    "pmc_name": title.get("03"),
                    "software": title.get("06"),
                    "date": title.get("07"),
                },
                "title_fields": title,
                "params": params,
                "confidence": "declared_by_project_header" if pmc_type else "unknown",
                "needs_user_input": None
                if pmc_type
                else {
                    "question": "The export does not declare the PMC type. Which FANUC CNC/PMC model is this machine?",
                    "why": "Section %@0 has no field 4, so the engine cannot choose the LADDER-III PMC type for compilation.",
                },
            }
        )
        if not pmc_type:
            warnings.append("PMC type missing in the mnemonic header.")
        data["warnings"] = warnings
        summary = (
            f"Declared PMC type: {pmc_type or 'unknown'}; machine title: "
            f"{title.get('01', '?')} {title.get('02', '')}".strip()
        )
        return ToolResult(summary=summary, data=data, warnings=warnings)

    # Binary artefacts do not carry the controller model in a readable form.
    question = (
        "The .000/.LAD artefact does not declare the CNC or PMC model. "
        "Provide the machine model (for example FANUC 31i-A5) or a photo of the SYSTEM information screen; "
        "alternatively export the project from LADDER-III as mnemonic text, which declares the PMC type in %@0."
    )
    data.update(
        {
            "pmc_type": None,
            "pmc_type_source": None,
            "machine": {},
            "confidence": "unknown",
            "needs_user_input": {
                "question": question,
                "why": "LADDER-III batch mode needs an exact /Pmctype string before it can create a project from this image.",
            },
        }
    )
    warnings.append("Controller model cannot be derived from a binary image.")
    raise EngineError(
        NEED_USER_INPUT,
        "Controller model is not declared by this artefact",
        hint=question,
        details=data,
    )


def tool_fanuc_set_mode(args: dict[str, Any], ctx: CallContext) -> ToolResult:
    path = resolve_path(_require_str(args, "path"), ctx.cwd)
    mode = _require_str(args, "mode").upper()
    reason = args.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise EngineError(INVALID_ARGS, "parameter `reason` must be a string")
    if not path.exists():
        raise EngineError(PROJECT_NOT_FOUND, f"file not found: {path}")
    record = ctx.store.load(path)
    if record is None:
        raise EngineError(
            PROJECT_NOT_FOUND,
            "project is not registered yet",
            hint="Call project_info on this artefact first so its baseline hash and mode exist.",
        )
    updated = ctx.store.set_mode(path, mode, reason)
    return ToolResult(
        summary=f"Project mode: {updated.get('mode')} (previous: {record.get('mode')})",
        data={
            "project_id": updated.get("project_id"),
            "path": str(path),
            "mode": updated.get("mode"),
            "mode_history": updated.get("mode_history", [])[-5:],
            "allowed_modes": ctx.store.allowed_modes(),
        },
    )


def tool_engine_health(args: dict[str, Any], ctx: CallContext) -> ToolResult:
    ready = [spec.name for spec in TOOL_SPECS if spec.status == READY]
    planned = [
        {"name": spec.name, "stage": spec.stage}
        for spec in TOOL_SPECS
        if spec.status != READY
    ]
    projects = ctx.store.list_projects()
    data: dict[str, Any] = {
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
            "python": sys.version.split()[0],
            "executable": sys.executable,
            "platform": platform.platform(),
        },
        "home": {
            "path": str(ctx.config.home),
            "config": str(ctx.config.path),
            "logs": str(ctx.config.logs_dir),
            "projects": str(ctx.config.projects_dir),
        },
        "ladder3": ctx.ladder3(),
        "safety": ctx.config.get("safety"),
        "modes": ctx.config.get("modes"),
        "llm": {
            "enabled": ctx.config.get("llm.enabled"),
            "mode": ctx.config.get("llm.mode"),
            "base_url": ctx.config.get("llm.base_url"),
            "model": ctx.config.get("llm.model"),
            "api_key_env": ctx.config.get("llm.api_key_env"),
        },
        "catalog": {
            "ready": ready,
            "planned": planned,
            "ready_count": len(ready),
            "planned_count": len(planned),
        },
        "projects": {
            "count": len(projects),
            "recent": [
                {
                    "path": project.get("path"),
                    "kind": project.get("kind"),
                    "mode": project.get("mode"),
                    "updated_at": project.get("updated_at"),
                }
                for project in projects[-5:]
            ],
        },
    }
    ladder3 = data["ladder3"]
    if ladder3.get("found"):
        config_bit = f"LADDER-III at {ladder3['exe']}"
    else:
        config_bit = "LADDER-III NOT found"
    summary = (
        f"FANUC PMC ENGINEER {__version__}: {len(ready)} ready tools, {len(planned)} planned; "
        f"{config_bit}; {len(projects)} registered project(s)."
    )
    warnings: list[str] = []
    if not ladder3.get("found"):
        warnings.append("LADDER-III batch mode is unavailable; compile/import/export tools cannot work.")
    return ToolResult(summary=summary, data=data, warnings=warnings)


HANDLERS = {
    "engine_health": tool_engine_health,
    "project_info": tool_project_info,
    "detect_controller": tool_detect_controller,
    "fanuc_set_mode": tool_fanuc_set_mode,
}

# Ladder analysis tools live in their own module to keep this file about project
# registration; they share the same CallContext contract.
from .ladder_tools import HANDLERS as _LADDER_HANDLERS  # noqa: E402
from .engineering_tools import HANDLERS as _ENGINEERING_HANDLERS  # noqa: E402
from .change_tools import HANDLERS as _CHANGE_HANDLERS  # noqa: E402
from .password_tools import HANDLERS as _PASSWORD_HANDLERS  # noqa: E402
from .ref_tools import HANDLERS as _REF_HANDLERS  # noqa: E402

HANDLERS.update(_LADDER_HANDLERS)
HANDLERS.update(_ENGINEERING_HANDLERS)
HANDLERS.update(_CHANGE_HANDLERS)
HANDLERS.update(_PASSWORD_HANDLERS)
HANDLERS.update(_REF_HANDLERS)


def dispatch(tool: str, args: dict[str, Any], ctx: CallContext) -> ToolResult:
    handler = HANDLERS.get(tool)
    if handler is None:
        known = sorted(HANDLERS)
        raise EngineError(
            NOT_IMPLEMENTED,
            f"tool `{tool}` is not implemented yet",
            hint="Implemented tools: " + ", ".join(known),
        )
    if not isinstance(args, dict):
        raise EngineError(INVALID_ARGS, "tool arguments must be a JSON object")
    return handler(args, ctx)
