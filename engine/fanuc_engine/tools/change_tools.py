"""Change lifecycle tools: propose, apply, compile, validate, compare, report.

The model designs a change as a structured object; the engine validates it,
renders the mnemonic patch, and only applies it to the engine-owned working
copy after an approval token. The station ``.000`` baseline is never written.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import secrets
import shutil
from pathlib import Path
from typing import Any, TYPE_CHECKING

from ..address_analyzer.index import AddressIndex
from ..audit import audit_plan
from ..compiler.validate import validate_program
from ..compiler.verify_build import verify_build
from ..preflight import run_preflight
from ..reports import build_report_payload, render_markdown
from ..core.errors import (
    CONFIRMATION_REQUIRED,
    INVALID_ARGS,
    LADDER3_FAILED,
    MODE_FORBIDDEN,
    PROJECT_NOT_FOUND,
    VALIDATION_FAILED,
    EngineError,
)
from ..core.fsutil import sha256_file
from ..ladder_parser import parse_mnemonic
from ..m_code_analyzer import MCodeAnalyzer
from ..project_editor.diff import compare_programs
from ..project_editor.plan import build_plan
from ..project_editor.workspace import WorkingProject
from .ladder_tools import _str, _load
from .spec import ToolResult

if TYPE_CHECKING:  # pragma: no cover
    from .handlers import CallContext

TOKEN_TTL_HOURS = 24


# ---------------------------------------------------------------------------
# Plan directory helpers
# ---------------------------------------------------------------------------
def plans_dir(ctx: "CallContext", project_path: Path) -> Path:
    return ctx.store.dir_for(project_path) / "plans"


def find_plan_dir(ctx: "CallContext", project_path: Path, plan_id: str) -> Path:
    directory = plans_dir(ctx, project_path) / plan_id
    if not (directory / "plan.json").exists():
        raise EngineError(
            PROJECT_NOT_FOUND,
            f"plan {plan_id} not found",
            hint="Run propose_change first; the plan id is returned in its result.",
        )
    return directory


def load_plan(directory: Path) -> dict[str, Any]:
    payload = json.loads((directory / "plan.json").read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise EngineError("INVALID_ARGS", "plan.json is malformed")
    return payload


def _approval_path(directory: Path) -> Path:
    return directory / "approval.json"


def approve_plan(directory: Path) -> dict[str, Any]:
    payload = load_plan(directory)
    token = secrets.token_hex(4)
    expires = _dt.datetime.now().astimezone() + _dt.timedelta(hours=TOKEN_TTL_HOURS)
    approval = {
        "plan_id": payload["plan_id"],
        "plan_hash": payload["plan_hash"],
        "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "created_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "expires_at": expires.isoformat(timespec="seconds"),
    }
    _approval_path(directory).write_text(json.dumps(approval, indent=2), encoding="utf-8")
    return {"token": token, "expires_at": approval["expires_at"], "plan_id": payload["plan_id"]}


def _verify_approval(directory: Path, token: str) -> dict[str, Any]:
    plan = load_plan(directory)
    path = _approval_path(directory)
    if not path.exists():
        raise EngineError(
            CONFIRMATION_REQUIRED,
            "the plan has no approval record",
            hint="The engineer must run `python -m fanuc_engine.cli approve --plan <plan.json>` and give you the token.",
        )
    approval = json.loads(path.read_text(encoding="utf-8"))
    digest = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
    if digest != approval.get("token_sha256") or approval.get("plan_hash") != plan.get("plan_hash"):
        raise EngineError(
            CONFIRMATION_REQUIRED,
            "the approval token does not match this plan",
            hint="Ask the engineer for the token printed by the approve command for this exact plan.",
        )
    expires = approval.get("expires_at")
    if expires:
        try:
            deadline = _dt.datetime.fromisoformat(expires)
        except ValueError:
            deadline = None
        if deadline is not None and _dt.datetime.now().astimezone() > deadline:
            raise EngineError(CONFIRMATION_REQUIRED, "the approval token has expired")
    return approval


# ---------------------------------------------------------------------------
# propose_change
# ---------------------------------------------------------------------------
def tool_propose_change(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    analysis = _load(args, ctx)
    baseline = Path(_str(args, "baseline"))
    if not baseline.is_absolute():
        from ..core.state import resolve_path

        baseline = resolve_path(str(baseline), ctx.cwd)
    design = args.get("design")
    if not isinstance(design, dict):
        raise EngineError(INVALID_ARGS, "`design` must be a JSON object (see the tool description)")
    pmc_type = design.get("pmc_type") or analysis.params.get("4")

    work = WorkingProject.open(
        ctx.config,
        ctx.store,
        Path(analysis.path),
        baseline,
        pmc_type=str(pmc_type) if pmc_type else None,
    )
    reference = parse_mnemonic(work.reference_mnemonic)
    state = work.state() or {}
    plan = build_plan(
        reference,
        design,
        project_path=Path(analysis.path),
        baseline=baseline,
        baseline_sha=str(state.get("baseline_sha256") or sha256_file(baseline)),
        pmc_type=work.pmc_type,
        reference_path=work.reference_mnemonic,
    )
    # Preflight first: it is the gate that blocks known-bad designs.
    record = ctx.store.load(Path(analysis.path)) or {}
    preflight = run_preflight(design, reference, verified=record.get("verified"))
    plan.checks.extend(preflight["checks"])
    # Independent audit layer: re-read the plan against the parsed program.
    plan.checks.extend(audit_plan(plan.to_dict(), reference))
    directory = plans_dir(ctx, Path(analysis.path)) / plan.plan_id
    payload = plan.save(directory)
    ctx.store.journal(
        Path(analysis.path),
        "plan.created",
        {"plan_id": plan.plan_id, "affected": plan.affected_subprograms, "appliable": plan.appliable},
    )
    data = {
        "plan_id": plan.plan_id,
        "project": {"path": analysis.path, "sha256": analysis.sha256},
        "baseline": {"path": str(baseline), "sha256": payload["baseline_sha256"]},
        "pmc_type": plan.pmc_type,
        "reference": str(work.reference_mnemonic),
        "summary": plan.summary,
        "appliable": plan.appliable,
        "checks": plan.checks,
        "edit_classes": plan.edit_classes,
        "affected_subprograms": plan.affected_subprograms,
        "new_subprograms": plan.new_subprograms,
        "plan_dir": str(directory),
        "plan_file": str(directory / "plan.json"),
        "diff_file": str(directory / "diff.md"),
        "merge_file": str(directory / "merge.mne"),
        "preflight": {
            "passed": preflight["passed"],
            "blocking": len(preflight["blocking"]),
            "warnings": preflight["warning_count"],
            "info": preflight["info_count"],
        },
        "approval_command": f'python -m fanuc_engine.cli approve --plan "{directory / "plan.json"}"',
        "next": (
            "Review diff.md, switch the project to ADD_FUNCTION (additions only) or "
            "APPROVED_MODIFICATION (insertions into existing networks), then have the engineer run "
            "the approval command and pass the printed token to apply_change."
        ),
    }
    warnings = [f"{check['code']}: {check['message']}" for check in plan.checks if check["level"] != "info"]
    return ToolResult(summary=f"Plan {plan.plan_id}: {plan.summary}.", data=data, warnings=warnings)


# ---------------------------------------------------------------------------
# apply_change
# ---------------------------------------------------------------------------
def tool_apply_change(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    analysis = _load(args, ctx)
    project_path = Path(analysis.path)
    plan_id = _str(args, "plan_id")
    token = _str(args, "approval_token")
    directory = find_plan_dir(ctx, project_path, plan_id)
    plan = load_plan(directory)
    if plan.get("status") == "applied":
        raise EngineError(VALIDATION_FAILED, f"plan {plan_id} is already applied")
    if not plan.get("appliable", False):
        raise EngineError(
            VALIDATION_FAILED,
            "the plan has blocking checks and cannot be applied",
            details={"checks": [c for c in plan.get("checks", []) if c.get("level") == "error"]},
        )
    record = ctx.store.load(project_path)
    if record is None:
        raise EngineError(PROJECT_NOT_FOUND, "project is not registered; run project_info first")
    mode = record.get("mode", "ANALYSIS")
    needs_modification = int((plan.get("edit_classes") or {}).get("modification", 0)) > 0
    allowed = {"APPROVED_MODIFICATION"} if needs_modification else {"ADD_FUNCTION", "APPROVED_MODIFICATION"}
    if mode not in allowed:
        raise EngineError(
            MODE_FORBIDDEN,
            f"mode {mode} cannot apply this plan; required: {', '.join(sorted(allowed))}",
            hint="Use fanuc_set_mode after the engineer approves the change.",
        )
    _verify_approval(directory, token)

    baseline = Path(plan["baseline"])
    if not baseline.exists() or sha256_file(baseline) != plan["baseline_sha256"]:
        raise EngineError(
            VALIDATION_FAILED,
            "the baseline image changed after the plan was built",
            hint="Rebuild the plan against the current baseline image.",
        )
    work = WorkingProject.open(ctx.config, ctx.store, project_path, baseline, plan.get("pmc_type"))
    state = work.state() or {}
    if state.get("baseline_sha256") != plan["baseline_sha256"]:
        raise EngineError(VALIDATION_FAILED, "the working project is bound to a different baseline")

    backup = work.backup(plan_id)
    reference_backup = directory / "reference-before.mne"
    shutil.copyfile(work.reference_mnemonic, reference_backup)
    merge_path = directory / "merge.mne"
    symbols_path = directory / "symbols.csv" if plan.get("symbols_file") else None
    result = work.merge_and_compile(merge_path, symbols_path)
    errorlog = work.errorlog()
    if not result.ok or errorlog.errors:
        work.restore(backup)
        shutil.copyfile(reference_backup, work.reference_mnemonic)
        raise EngineError(
            VALIDATION_FAILED,
            "LADDER-III merge/compile failed; the working copy was rolled back",
            details={
                "log_tail": result.log_text.splitlines()[-15:],
                "errors": errorlog.to_dict(limit=20),
                "rolled_back_from": str(backup),
            },
        )
    export = work.export_memdata(directory / "new.000")
    if not export.ok:
        work.restore(backup)
        shutil.copyfile(reference_backup, work.reference_mnemonic)
        raise EngineError(
            VALIDATION_FAILED,
            "compiled project could not be exported; rolled back",
            details={"log_tail": export.log_text.splitlines()[-15:]},
        )
    # Verification follows the documented route: import the new image into a
    # clean project, decompile it, and compare the decompiled source.
    verify = work.decompile_image(directory / "new.000", directory / "new.mne", label=f"verify-{plan_id}")
    if not verify.ok or not (directory / "new.mne").exists():
        work.restore(backup)
        shutil.copyfile(reference_backup, work.reference_mnemonic)
        raise EngineError(
            VALIDATION_FAILED,
            "the exported image could not be decompiled for verification; rolled back",
            details={"log_tail": verify.log_text.splitlines()[-15:]},
        )

    reference = parse_mnemonic(work.reference_mnemonic)
    updated = parse_mnemonic(directory / "new.mne")
    diff = compare_programs(reference, updated)
    expected_changed = {number for number in plan.get("affected_subprograms", [])} - set(plan.get("new_subprograms", []))
    allowed_added = set(plan.get("new_subprograms", []))
    problems: list[str] = []
    changed = {item["subprogram"] for item in diff["changed"]}
    if not changed.issubset(expected_changed):
        problems.append(f"unexpected modified subprograms: {sorted(changed - expected_changed)}")
    if not set(diff["added"]).issubset(allowed_added):
        problems.append(f"unexpected added subprograms: {sorted(set(diff['added']) - allowed_added)}")
    if diff["removed"]:
        problems.append(f"removed subprograms: {diff['removed']}")
    if expected_changed - changed:
        problems.append(f"expected changes missing in: {sorted(expected_changed - changed)}")
    if allowed_added - set(diff["added"]):
        problems.append(f"expected new subprograms missing: {sorted(allowed_added - set(diff['added']))}")
    verification = verify_build(reference, updated, plan.get("design") or {})
    problems.extend(verification["problems"])
    if problems:
        work.restore(backup)
        shutil.copyfile(reference_backup, work.reference_mnemonic)
        raise EngineError(
            VALIDATION_FAILED,
            "post-compile verification failed; the working copy was rolled back",
            details={"problems": problems, "diff": diff, "verification": verification},
        )

    # The working project now contains the change: future plans compare against
    # this state, not against the original baseline text.
    shutil.copyfile(directory / "new.mne", work.reference_mnemonic)
    state = work.state() or {}
    state["changes_applied"] = int(state.get("changes_applied") or 0) + 1
    state["updated_at"] = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    (work.directory / "state.json").write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    plan["status"] = "applied"
    plan["applied_at"] = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    plan["artifacts"] = {
        "new_memdata": str(directory / "new.000"),
        "new_mnemonic": str(directory / "new.mne"),
        "backup": str(backup),
        "batch_log": str(result.log_path),
    }
    (directory / "plan.json").write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    (directory / "verification.json").write_text(json.dumps(diff, ensure_ascii=False, indent=2), encoding="utf-8")
    ctx.store.journal(project_path, "plan.applied", {"plan_id": plan_id, "changed": sorted(changed)})
    # A successful application leaves no standing write permission behind:
    # the next change must be proposed, approved and switched on again.
    ctx.store.set_mode(project_path, "ANALYSIS", f"plan {plan_id} applied")

    exported_image = directory / "new.000"
    image_size = exported_image.stat().st_size if exported_image.exists() else 0
    baseline_size = baseline.stat().st_size
    size_matches = image_size == baseline_size
    data = {
        "plan_id": plan_id,
        "status": "applied",
        "image": {
            "path": str(exported_image),
            "size": image_size,
            "baseline_size": baseline_size,
            "size_matches_baseline": size_matches,
        },
        "changed_subprograms": sorted(changed),
        "added_subprograms": diff["added"],
        "unchanged_subprograms": diff["unchanged_count"],
        "diff": {
            "changed": [
                {"subprogram": item["subprogram"], "added": item["added_lines"], "removed": item["removed_lines"]}
                for item in diff["changed"]
            ],
            "diff_file": str(directory / "diff.md"),
            "verification_file": str(directory / "verification.json"),
        },
        "artifacts": plan["artifacts"],
        "verification": verification,
        "compile": errorlog.to_dict(limit=20),
        "backup": str(backup),
        "station_upload": "not performed; the new image is a local artifact",
    }
    return ToolResult(
        summary=(
            f"Plan {plan_id} applied: {len(changed)} subprogram(s) changed, "
            f"{len(diff['added'])} added; compile errors {len(errorlog.errors)}; station untouched."
        ),
        data=data,
        warnings=[
            "The new .000 is an engine artifact. Uploading it to the machine is a separate operator action and is not performed by the plugin."
        ]
        + (
            []
            if size_matches
            else [
                f"Exported image is {image_size} bytes, the baseline is {baseline_size} bytes. "
                "Verify the image size the CNC expects before any station upload."
            ]
        ),
    )


# ---------------------------------------------------------------------------
# compile_project
# ---------------------------------------------------------------------------
def tool_compile_project(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    analysis = _load(args, ctx)
    baseline = Path(_str(args, "baseline"))
    if not baseline.is_absolute():
        from ..core.state import resolve_path

        baseline = resolve_path(str(baseline), ctx.cwd)
    work = WorkingProject.open(
        ctx.config, ctx.store, Path(analysis.path), baseline, analysis.params.get("4")
    )
    result = work.compile()
    errorlog = work.errorlog()
    data = {
        "project": {"path": analysis.path, "sha256": analysis.sha256},
        "working_project": str(work.lad),
        "reference_mnemonic": str(work.reference_mnemonic),
        "batch": result.to_dict(),
        "errorlog": errorlog.to_dict(limit=100),
    }
    if not result.ok:
        raise EngineError(
            LADDER3_FAILED,
            "LADDER-III compile command failed",
            details={"log_tail": result.log_text.splitlines()[-15:], "errorlog": errorlog.to_dict()},
        )
    summary = (
        f"Compiled: {len(errorlog.errors)} error(s), {len(errorlog.warnings)} warning(s), "
        f"{round(result.duration_s, 1)} s."
    )
    return ToolResult(summary=summary, data=data)


# ---------------------------------------------------------------------------
# validate_project
# ---------------------------------------------------------------------------
def tool_validate_project(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    analysis = _load(args, ctx)
    target = (args.get("target") or "baseline").lower()
    if target not in ("baseline", "working_copy"):
        raise EngineError(INVALID_ARGS, "`target` must be 'baseline' or 'working_copy'")
    program = analysis
    reference_note = analysis.path
    if target == "working_copy":
        baseline = args.get("baseline")
        if not isinstance(baseline, str) or not baseline.strip():
            raise EngineError(INVALID_ARGS, "`baseline` is required for target=working_copy")
        from ..core.state import resolve_path

        baseline_path = resolve_path(baseline, ctx.cwd)
        work = WorkingProject.open(ctx.config, ctx.store, Path(analysis.path), baseline_path, analysis.params.get("4"))
        program = parse_mnemonic(work.reference_mnemonic)
        reference_note = str(work.reference_mnemonic)
    report = validate_program(program)
    record = ctx.store.load(Path(analysis.path)) or {}
    data = {
        "target": target,
        "source": reference_note,
        "mode": record.get("mode"),
        "issues": report["issues"],
        "counts": report["counts"],
        "passed": report["passed"],
    }
    summary = (
        f"Validation {target}: {len(report['issues'])} issue(s) "
        f"({'passed' if report['passed'] else 'FAILED'})."
    )
    warnings = [f"{issue['severity']}: {issue['message']}" for issue in report["issues"][:20]]
    return ToolResult(summary=summary, data=data, warnings=warnings)


# ---------------------------------------------------------------------------
# compare_projects
# ---------------------------------------------------------------------------
def tool_compare_projects(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    path_a = _str(args, "path_a")
    path_b = _str(args, "path_b")
    from ..core.state import resolve_path

    first = resolve_path(path_a, ctx.cwd)
    second = resolve_path(path_b, ctx.cwd)
    program_a = parse_mnemonic(first)
    program_b = parse_mnemonic(second)
    diff = compare_programs(program_a, program_b)
    data = {
        "a": {"path": str(first), "sha256": program_a.sha256, "subprograms": len(program_a.subprograms)},
        "b": {"path": str(second), "sha256": program_b.sha256, "subprograms": len(program_b.subprograms)},
        "added": diff["added"],
        "removed": diff["removed"],
        "changed": diff["changed"][:100],
        "changed_count": len(diff["changed"]),
        "unchanged_count": diff["unchanged_count"],
        "identical": diff["identical"],
    }
    summary = (
        "identical"
        if diff["identical"]
        else f"{len(diff['changed'])} changed, {len(diff['added'])} added, {len(diff['removed'])} removed"
    )
    return ToolResult(summary=f"Comparison: {summary}.", data=data)


# ---------------------------------------------------------------------------
# export_report
# ---------------------------------------------------------------------------
def tool_export_report(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    analysis = _load(args, ctx)
    report = _str(args, "report")
    fmt = (args.get("format") or "markdown").lower()
    if fmt not in ("markdown", "json"):
        raise EngineError(INVALID_ARGS, "`format` must be markdown or json")
    record = ctx.store.load(Path(analysis.path)) or {}
    payload = build_report_payload(analysis, record, report)
    if report == "project" and fmt == "markdown":
        text = render_markdown(payload)
    elif fmt == "markdown":
        text = f"# {report} report\n\n```json\n{json.dumps(payload, ensure_ascii=False, indent=2)}\n```"
    else:
        text = json.dumps(payload, ensure_ascii=False, indent=2)
    out_path = args.get("out_path")
    if isinstance(out_path, str) and out_path.strip():
        from ..core.state import resolve_path

        target = resolve_path(out_path, ctx.cwd)
    else:
        target = plans_dir(ctx, Path(analysis.path)).parent / f"report-{report}.{'md' if fmt == 'markdown' else 'json'}"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return ToolResult(
        summary=f"Report written: {target}",
        data={"path": str(target), "report": report, "format": fmt, "project": payload["project"]},
    )


def tool_preflight_change(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    """Run the preflight checklist without creating a plan or touching files."""
    analysis = _load(args, ctx)
    design = args.get("design")
    if not isinstance(design, dict):
        raise EngineError(INVALID_ARGS, "`design` must be a JSON object")
    record = ctx.store.load(Path(analysis.path)) or {}
    result = run_preflight(design, analysis, verified=record.get("verified"))
    data = {
        "project": {"path": analysis.path, "sha256": analysis.sha256},
        **result,
    }
    warnings = [
        f"{check['level']}: {check['code']}: {check['message']}"
        for check in result["blocking"][:20] + [item for item in result["checks"] if item not in result["blocking"]][:10]
    ]
    summary = (
        f"Preflight: {len(result['blocking'])} blocking error(s), "
        f"{result['warning_count']} warning(s), {result['info_count']} info."
    )
    return ToolResult(summary=summary, data=data, warnings=warnings)


def tool_record_verification(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    """Persist an engineering fact (I/O point, M-code observation, timing)."""
    analysis = _load(args, ctx)
    kind = _str(args, "kind").lower()
    if kind not in ("io_point", "m_code", "timing"):
        raise EngineError(INVALID_ARGS, "`kind` must be io_point, m_code or timing")
    data = args.get("data")
    if not isinstance(data, dict):
        raise EngineError(INVALID_ARGS, "`data` must be an object")
    evidence = args.get("evidence")
    if not isinstance(evidence, str) or not evidence.strip():
        raise EngineError(
            INVALID_ARGS,
            "`evidence` is required: describe how the fact was confirmed (PMC screen, observed bit, measurement)",
        )
    entry = dict(data)
    entry["evidence"] = evidence.strip()
    ctx.store.add_verified(Path(analysis.path), kind, entry)
    facts = ctx.store.verified_facts(Path(analysis.path))
    counts = {name: len(items) for name, items in facts.items()}
    return ToolResult(
        summary=f"Recorded {kind} for {Path(analysis.path).name}: {evidence.strip()[:80]}",
        data={"kind": kind, "entry": entry, "counts": counts},
    )


HANDLERS = {
    "record_verification": tool_record_verification,
    "preflight_change": tool_preflight_change,
    "propose_change": tool_propose_change,
    "apply_change": tool_apply_change,
    "compile_project": tool_compile_project,
    "validate_project": tool_validate_project,
    "compare_projects": tool_compare_projects,
    "export_report": tool_export_report,
}
