"""Set / change / remove the password through the documented Compile command.

The password step always builds a **fresh** project from the station baseline:
``FlNew`` -> ``Import /MemData`` -> ``DeCompile``. This preserves the baseline
memory size and avoids a stale/empty cached working project. An authenticated
baseline (0i Mate-D) is decompiled with the password read by
``password_status`` (or supplied as ``baseline_password``).
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any

from ..address_analyzer.addresses import parse_address
from ..core.errors import INVALID_ARGS, LADDER3_FAILED, NEED_USER_INPUT, EngineError
from ..core.fsutil import sha256_file
from ..ladder_ir.model import Program, Subprogram
from ..ladder_parser import parse_mnemonic
from ..project_editor.diff import compare_programs, normalized_block
from ..project_editor.plan import renumber_block
from ..project_editor.workspace import WorkingProject
from .safety import validate_new_output, validate_password_text
from .status import inspect_password


def build_compile_command(
    action: str,
    *,
    password: str | None = None,
    view_password: str | None = None,
) -> str:
    action = action.lower()
    if action == "remove":
        return "Compile /password=0"
    if action != "set":
        raise EngineError(INVALID_ARGS, "`action` must be `set` or `remove`")
    if password and view_password:
        return (
            "Compile /password=1 "
            + validate_password_text(view_password, "view_password")
            + " "
            + validate_password_text(password, "password")
        )
    if password:
        return "Compile /password=2 " + validate_password_text(password, "password")
    if view_password:
        return "Compile /password=3 " + validate_password_text(view_password, "view_password")
    raise EngineError(INVALID_ARGS, "for `set`, provide `password` and/or `view_password`")


def _block_lines(program: Program, subprogram: Subprogram) -> list[str]:
    section_start = next(section["start_line"] for section in program.sections if section["key"] == "3")
    start = subprogram.line_start - (section_start + 1)
    end = subprogram.line_end - (section_start + 1) + 1
    return list(program.ladder_lines[start:end])


def _logic_text(program: Program, subprogram: Subprogram) -> list[str]:
    return [re.sub(r";.*$", "", line).rstrip() for line in normalized_block(subprogram, program)]


def _build_partial_merge(source_path: Path, reference_path: Path, target: Path) -> dict[str, Any]:
    """Turn a full mnemonic export into the partial merge LADDER-III accepts."""
    source = parse_mnemonic(source_path)
    reference = parse_mnemonic(reference_path)
    section_keys = {str(section["key"]) for section in source.sections}
    if "A" not in section_keys and "0" not in section_keys:
        return {"path": source_path, "mode": "direct", "changed": [], "added": [], "removed": []}
    diff = compare_programs(reference, source)
    removed = [number for number in diff["removed"] if number is not None]
    if removed:
        raise EngineError(
            INVALID_ARGS,
            "password update cannot apply a mnemonic that removes subprograms",
            hint="Apply that structural change with the normal change workflow first, then set/remove the password.",
            details={"removed": removed[:20]},
        )
    target_numbers = [number for number in diff["added"] if number is not None]
    target_numbers += [entry["subprogram"] for entry in diff["changed"] if entry["subprogram"] is not None]
    main_changed = any(entry["subprogram"] is None for entry in diff["changed"])
    source_by_number = {sub.number: sub for sub in source.subprograms}
    reference_by_number = {sub.number: sub for sub in reference.subprograms}
    logic_changed = bool(diff["added"]) or main_changed
    for number in target_numbers:
        if number in source_by_number and number in reference_by_number:
            if _logic_text(source, source_by_number[number]) != _logic_text(
                reference, reference_by_number[number]
            ):
                logic_changed = True
    by_number = {sub.number: sub for sub in source.subprograms}
    blocks: list[list[str]] = []
    for number in sorted(set(target_numbers)):
        subprogram = by_number.get(number)
        if subprogram is not None:
            blocks.append(renumber_block(_block_lines(source, subprogram)))
    if main_changed:
        blocks.insert(0, renumber_block(_block_lines(source, source.main)))
    if not blocks:
        return {
            "path": None,
            "mode": "none",
            "changed": [],
            "added": diff["added"],
            "removed": [],
            "main_changed": False,
            "logic_changed": False,
        }
    payload = ("\r\n".join(["%@3"] + [line for block in blocks for line in block] + ["%"]) + "\r\n").encode("cp1251")
    target.write_bytes(payload)
    return {
        "path": target,
        "mode": "partial",
        "changed": [entry["subprogram"] for entry in diff["changed"] if entry["subprogram"] is not None],
        "added": diff["added"],
        "removed": [],
        "main_changed": main_changed,
        "logic_changed": logic_changed,
    }


def _symbols_csv(source: Program, reference: Program) -> tuple[str, list[str]]:
    """CSV of symbols/comments that differ from the fresh reference."""
    rows: list[str] = []
    changed: list[str] = []
    for address, entry in source.symbols.entries.items():
        old = reference.symbols.entries.get(address)
        if old is not None and old.tail == entry.tail and old.comment == entry.comment:
            continue
        parsed = parse_address(address)
        if parsed is None:
            continue
        formatted = f"{parsed.prefix}{parsed.number:04d}" + (f".{parsed.bit}" if parsed.bit is not None else "")
        rows.append(f"{entry.tail},,BOOL,{formatted},{entry.comment},,,")
        changed.append(formatted)
        if len(rows) >= 5000:
            break
    if not rows:
        return "", []
    header = "%@2-E(SYM=1 SCP=2 TYP=3 ADR=4 CM1=5 CM2=6 CM3=7 CM4=8)"
    return "\r\n".join([header, *rows]) + "\r\n", changed


def _verify_result(
    project: WorkingProject,
    image: Path,
    password: str | None,
    reference_path: Path,
) -> dict[str, Any]:
    """Decompile the exported image and compare it with the fresh reference."""
    token = secrets.token_hex(3)
    verify_mne = project.directory / f"password-check-{token}.mne"
    verify_lad = project.directory / f"password-check-{token}.LAD"
    decompile = "DeCompile /sysmerge=2" + (f" /password={password}" if password else "")
    result = project.runner.run(
        [
            f'FlNew "{verify_lad}" /Pmctype={project.pmc_type} /overwrite',
            f'FlOpen "{verify_lad}"',
            f'Import /MemData "{image}"',
            decompile,
            f'SrcToMnemonic /datatype=0 /mode=1 /file="{verify_mne}"',
            "FlClose",
        ],
        "password-verify",
        timeout_s=600,
    )
    verification: dict[str, Any] = {
        "ok": result.ok and verify_mne.exists(),
        "route": "FlNew + Import /MemData + DeCompile" + (" with password" if password else " without password"),
        "log_tail": result.log_text.splitlines()[-10:],
    }
    if verification["ok"]:
        candidate = parse_mnemonic(verify_mne)
        reference = parse_mnemonic(reference_path)
        diff = compare_programs(reference, candidate)
        verification.update(
            {
                "identical_to_reference": diff["identical"],
                "added_subprograms": diff["added"][:20],
                "removed_subprograms": diff["removed"][:20],
                "changed_subprograms": [entry["subprogram"] for entry in diff["changed"]][:20],
                "changed_count": len(diff["changed"]),
            }
        )
    return verification


def _same_content(left: Path, right: Path) -> bool:
    try:
        if left.stat().st_size != right.stat().st_size:
            return False
        return sha256_file(left) == sha256_file(right)
    except OSError:
        return False


def _baseline_password(project: WorkingProject, supplied: str | None) -> tuple[str | None, str]:
    if supplied:
        return validate_password_text(supplied, "baseline_password"), "supplied"
    status = inspect_password(project.baseline, pmc_type=project.pmc_type)
    decoded = status.get("decoded") or {}
    if decoded:
        return decoded.get("edit") or decoded.get("view"), "password_status"
    return None, "not readable"


def update_password(
    project: WorkingProject,
    *,
    action: str,
    output_path: str | Path,
    password: str | None = None,
    view_password: str | None = None,
    verify: bool = True,
    mnemonic_path: str | Path | None = None,
    allow_size_mismatch: bool = False,
    baseline_password: str | None = None,
) -> dict[str, Any]:
    """Build a fresh project from the baseline, apply changes, set/remove password."""
    command = build_compile_command(action, password=password, view_password=view_password)
    target = validate_new_output(project.baseline, output_path)
    project.directory.mkdir(parents=True, exist_ok=True)
    source = Path(mnemonic_path) if mnemonic_path else None
    token = secrets.token_hex(4)
    reference_lad = project.directory / f"password-ref-{token}.LAD"
    final_lad = project.directory / f"password-final-{token}.LAD"
    reference_mne = project.directory / f"password-reference-{token}.mne"
    decompile_password, password_source = _baseline_password(project, baseline_password)
    decompile = "DeCompile /sysmerge=2" + (f" /password={decompile_password}" if decompile_password else "")

    # 1. Reference project: fresh import + decompile, export the baseline mnemonic.
    create_ref = project.runner.run(
        [
            f'FlNew "{reference_lad}" /Pmctype={project.pmc_type} /overwrite',
            f'FlOpen "{reference_lad}"',
            f'Import /MemData "{project.baseline}"',
            decompile,
            f'SrcToMnemonic /datatype=0 /mode=1 /file="{reference_mne}"',
            "FlClose",
        ],
        "password-reference",
        timeout_s=600,
    )
    if not create_ref.ok or not reference_mne.exists():
        reference_lad.unlink(missing_ok=True)
        raise EngineError(
            LADDER3_FAILED,
            "could not create a fresh password project from the baseline",
            hint=(
                "If the baseline is password-protected, the password must be readable "
                "(password_status) or supplied as baseline_password; otherwise use password_unlock first."
            ),
            details={
                "command": decompile,
                "baseline_password_source": password_source,
                "log_tail": create_ref.log_text.splitlines()[-15:],
            },
        )
    try:
        reference = parse_mnemonic(reference_mne)
    except Exception as error:  # noqa: BLE001 - vendor text can be malformed
        raise EngineError(LADDER3_FAILED, f"the fresh project reference is unreadable: {error}") from error
    if not reference.all_networks():
        raise EngineError(
            LADDER3_FAILED,
            "the fresh password project is empty (DeCompile produced no ladder)",
            hint="Use password_unlock for a protected baseline or check the PMC type.",
            details={"subprograms": len(reference.subprograms), "networks": 0},
        )

    # 2. Apply the supplied mnemonic as a partial merge, plus its symbols.
    merge_needed = bool(
        source and source.exists() and not _same_content(source.resolve(), reference_mne.resolve())
    )
    merge_info: dict[str, Any] | None = None
    merge_path: Path | None = None
    csv_path: Path | None = None
    symbols_imported: list[str] = []
    temp_merge: Path | None = None
    if merge_needed:
        assert source is not None
        source_program = parse_mnemonic(source)
        temp_merge = project.directory / f"password-merge-{token}.mne"
        merge_info = _build_partial_merge(source.resolve(), reference_mne.resolve(), temp_merge)
        if merge_info.get("path"):
            merge_path = Path(merge_info["path"])
        csv_text, symbols_imported = _symbols_csv(source_program, reference)
        if csv_text:
            csv_path = project.directory / f"password-symbols-{token}.csv"
            csv_path.write_bytes(csv_text.encode("cp1251", errors="replace"))

    # 3. Final project: one open session Import -> DeCompile -> merge -> Compile ->
    #    Export. Closing/reopening after DeCompile resets the memory size to the
    #    type default, so this must stay a single batch.
    commands = [
        f'FlNew "{final_lad}" /Pmctype={project.pmc_type} /overwrite',
        f'FlOpen "{final_lad}"',
        f'Import /MemData "{project.baseline}"',
        decompile,
    ]
    if merge_path is not None:
        commands.append(f'MnemonicToSrc /file="{merge_path}"')
    if csv_path is not None:
        commands.append(f'Import /ExtSym /sysmerge=2 "{csv_path}"')
    commands += [command, f'Export /MemData "{target}"', "FlClose"]
    try:
        result = project.runner.run(commands, "password-update", timeout_s=600)
    finally:
        reference_lad.unlink(missing_ok=True)
        final_lad.unlink(missing_ok=True)
        if temp_merge is not None and merge_info is not None and merge_info.get("mode") == "partial":
            temp_merge.unlink(missing_ok=True)
        if csv_path is not None:
            csv_path.unlink(missing_ok=True)
    if not result.ok or not target.exists():
        raise EngineError(
            LADDER3_FAILED,
            "LADDER-III did not complete the password compile/export",
            hint="The final project imports the baseline and is compiled in one open session; check the batch log.",
            details={
                "command": command,
                "mnemonic_applied": merge_needed,
                "mnemonic": str(source) if source else None,
                "symbols_imported": len(symbols_imported),
                "log_tail": result.log_text.splitlines()[-15:],
            },
        )

    baseline_size = project.baseline.stat().st_size
    output_size = target.stat().st_size
    size_check = {
        "baseline": baseline_size,
        "output": output_size,
        "matches": baseline_size == output_size,
    }
    if output_size != baseline_size and not allow_size_mismatch:
        raise EngineError(
            LADDER3_FAILED,
            "exported image size does not match the station baseline",
            hint=(
                "Do not use this image for the station. The fresh project should inherit the baseline "
                "size; pass allow_size_mismatch=true only to keep the copy for diagnostics."
            ),
            details={"size_check": size_check, "output": str(target)},
        )

    verification: dict[str, Any] | None = None
    warnings: list[str] = []
    if verify:
        decompile_password_out = (password or view_password) if action == "set" else None
        verification = _verify_result(project, target, decompile_password_out, reference_mne)
        if not verification["ok"]:
            if action == "set":
                warnings.append(
                    "The exported image could not be decompiled with the supplied password; check the copy "
                    "in LADDER-III before any station upload."
                )
            else:
                raise EngineError(
                    LADDER3_FAILED,
                    "the exported image still requires a password (DeCompile without password failed)",
                    details=verification,
                )
        elif (
            merge_needed
            and verification.get("identical_to_reference")
            and (merge_info or {}).get("logic_changed", True)
        ):
            raise EngineError(
                LADDER3_FAILED,
                "the exported image is identical to the baseline: the mnemonic logic changes were not applied",
                hint="The password step refuses to return an image that silently lost the engineer's changes.",
                details=verification,
            )
        elif merge_needed and verification.get("identical_to_reference"):
            warnings.append(
                "The mnemonic differs only in comments/symbols; the compiled logic is identical to the baseline."
            )
    if merge_info is not None and merge_info.get("mode") == "none":
        warnings.append("The supplied mnemonic differs only outside %@3; the ladder itself was not changed.")
    warnings.append("The station remains protected by its own PMC password; only the exported copy changed.")
    if not size_check["matches"]:
        warnings.append(
            f"Output image is {output_size} bytes while the baseline is {baseline_size}; "
            "kept only because allow_size_mismatch=true."
        )
    reference_mne.unlink(missing_ok=True)
    return {
        "action": action,
        "command": command,
        "path": str(target),
        "size": target.stat().st_size,
        "sha256": sha256_file(target),
        "mnemonic_applied": merge_needed,
        "mnemonic": str(source) if source else None,
        "merge": (
            {key: value for key, value in merge_info.items() if key != "path"}
            if merge_info is not None
            else None
        ),
        "symbols_imported": len(symbols_imported),
        "symbols": symbols_imported[:50],
        "baseline_password_used": decompile_password is not None,
        "baseline_password_source": password_source,
        "size_check": size_check,
        "verification": verification,
        "warnings": warnings,
    }
