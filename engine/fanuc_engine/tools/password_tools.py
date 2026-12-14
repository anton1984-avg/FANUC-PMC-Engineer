"""Password tools: read-only status, compile-based set/remove, byte unlock."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any, TYPE_CHECKING

from ..core.errors import INVALID_ARGS, NEED_USER_INPUT, EngineError
from ..fanuc.install import find_ladder3
from ..fanuc.ladder3 import Ladder3Runner
from ..password import inspect_password, unlock_image
from ..password.status import load_layouts, select_layout
from ..password.update import update_password
from ..project_editor.workspace import WorkingProject
from .ladder_tools import _load
from .spec import ToolResult

if TYPE_CHECKING:  # pragma: no cover
    from .handlers import CallContext


def _require_confirm(args: dict[str, Any]) -> None:
    if args.get("confirm") is not True:
        raise EngineError(
            INVALID_ARGS,
            "`confirm: true` is required: reading is always safe, but changing protection is an explicit decision",
            hint="Show the password/status to the engineer first and ask separately what to do with the protection.",
        )


def _image(path: str) -> Path:
    target = Path(path)
    if not target.exists():
        raise EngineError(NEED_USER_INPUT, f"image not found: {target}")
    if target.suffix.lower() not in {".000", ".001", ".002", ".003", ".004"}:
        raise EngineError(INVALID_ARGS, "expected a .000..004 PMC memory image")
    return target


def tool_password_status(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    image = _image(_str(args, "path"))
    result = inspect_password(
        image,
        pmc_type=_optional(args, "pmc_type"),
        layout_name=_optional(args, "layout"),
        layout_file=_optional(args, "layout_file"),
        basis_path=_optional(args, "basis_path"),
    )
    if result["state"] == "unknown_layout":
        summary = (
            f"{image.name}: protection layout is not registered for this PMC type; "
            "no password is guessed. Empty-slot candidates: "
            f"{result.get('empty_block_candidates') or 'none'}"
        )
    elif result["state"] == "unprotected":
        summary = f"{image.name}: password is not set in the registered slots"
    elif result["state"] == "protected_decoded":
        summary = f"{image.name}: password decoded: " + ", ".join(
            f"{role}={password}" for role, password in result["decoded"].items()
        )
    else:
        summary = f"{image.name}: password is set but not decodable without a calibrated basis"
    return ToolResult(summary=summary, data=result, warnings=result.get("warnings") or [])


def tool_password_update(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    _require_confirm(args)
    analysis = _load(args, ctx)
    baseline = _str(args, "baseline")
    baseline_path = Path(baseline)
    if not baseline_path.exists():
        raise EngineError(NEED_USER_INPUT, f"baseline image not found: {baseline}")
    action = _str(args, "action").lower()
    if action not in ("set", "remove"):
        raise EngineError(INVALID_ARGS, "`action` must be `set` or `remove`")
    output = Path(_str(args, "output_path"))
    params = getattr(analysis, "params", {}) if not isinstance(analysis, dict) else analysis
    declared_type = None
    if isinstance(params, dict):
        declared_type = params.get("4") or params.get("pmc_type")
    pmc_type = _optional(args, "pmc_type") or declared_type or ctx.config.get("ladder3.pmc_type")
    if not pmc_type:
        raise EngineError(
            NEED_USER_INPUT,
            "PMC type is required: pass `pmc_type` (for example '31i-A PMC(MEM-B,EXT)')",
        )
    project = WorkingProject.attach(
        ctx.config,
        ctx.store,
        Path(analysis.path),
        baseline_path,
        pmc_type=pmc_type,
    )
    result = update_password(
        project,
        action=action,
        output_path=output,
        password=_optional(args, "password"),
        view_password=_optional(args, "view_password"),
        verify=bool(args.get("verify", True)),
        mnemonic_path=analysis.path,
        allow_size_mismatch=bool(args.get("allow_size_mismatch", False)),
        baseline_password=_optional(args, "baseline_password"),
    )
    summary = (
        f"Password {action} compiled into a new image: {result['path']} "
        f"({result['size']} bytes); source/working project untouched."
    )
    return ToolResult(summary=summary, data=result, warnings=result.get("warnings") or [])


def tool_password_unlock(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    _require_confirm(args)
    image = _image(_str(args, "path"))
    output = Path(_str(args, "output_path"))
    pmc_type = _optional(args, "pmc_type")
    layouts = load_layouts(_optional(args, "layout_file"))
    selected = select_layout(layouts, pmc_type=pmc_type, layout_name=_optional(args, "layout"))
    if selected is None:
        raise EngineError(
            NEED_USER_INPUT,
            "no verified password layout is registered for this PMC type",
            hint=(
                "Byte unlock needs type-specific offsets and the empty-slot block. "
                "Use password_update(action='remove') if a decompiled project exists, "
                "or register a calibrated layout."
            ),
        )
    name, layout = selected
    if layout.get("unlock_verified") is False:
        raise EngineError(
            NEED_USER_INPUT,
            f"byte-level unlock is not verified for {name}",
            hint=(
                "Reading works, but the empty-slot block/tail for this type was not verified by DeCompile. "
                "Use password_update(remove) with a decompilable project, or calibrate/verify the layout first."
            ),
        )
    result = unlock_image(
        image,
        output,
        layout,
        donor_path=_optional(args, "donor"),
        overwrite=bool(args.get("overwrite", False)),
    )
    result["layout"] = name
    warnings = list(result.get("warnings") or [])

    if bool(args.get("verify", True)):
        if pmc_type:
            install = find_ladder3(ctx.config.get("ladder3.exe"))
            runner = Ladder3Runner(
                install,
                ctx.config.runs_dir,
                timeout_s=int(ctx.config.get("ladder3.timeout_s", 300)),
            )
            verify_lad = result["path"] and Path(result["path"]).parent / f"unlock-verify-{secrets.token_hex(3)}.LAD"
            checked = runner.run(
                [
                    f'FlNew "{verify_lad}" /Pmctype={pmc_type} /overwrite',
                    f'FlOpen "{verify_lad}"',
                    f'Import /MemData "{result["path"]}"',
                    "DeCompile /sysmerge=2",
                    "FlClose",
                ],
                "password-unlock-verify",
                timeout_s=600,
            )
            result["verification"] = {
                "route": "FlNew + Import /MemData + DeCompile (without password)",
                "ok": checked.ok,
                "log_tail": checked.log_text.splitlines()[-10:],
            }
            if not checked.ok:
                warnings.append("verification with LADDER-III failed; inspect the batch log before using the copy")
        else:
            warnings.append("verification skipped: pass `pmc_type` to decompile the patched copy")
    summary = f"Password slots patched in a new copy: {result['path']} ({result['size']} bytes)"
    return ToolResult(summary=summary, data=result, warnings=warnings)


def _str(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EngineError(INVALID_ARGS, f"missing or empty string parameter `{key}`")
    return value.strip()


def _optional(args: dict[str, Any], key: str) -> str | None:
    value = args.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


HANDLERS = {
    "password_status": tool_password_status,
    "password_update": tool_password_update,
    "password_unlock": tool_password_unlock,
}
