"""Engineering design tools: M-code analysis and free-resource search."""

from __future__ import annotations

from pathlib import Path
from typing import Any, TYPE_CHECKING

from ..address_analyzer.addresses import parse_address
from ..address_analyzer.free import find_candidates
from ..address_analyzer.index import AddressIndex
from ..core.errors import INVALID_ARGS, EngineError
from ..m_code_analyzer import MCodeAnalyzer
from .ladder_tools import _flag, _int, _load, _project_block, _str
from .spec import ToolResult

if TYPE_CHECKING:  # pragma: no cover
    from .handlers import CallContext


def tool_analyze_m_codes(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    index = AddressIndex.build(program)
    analyzer = MCodeAnalyzer.build(program, index)
    find_free = _flag(args, "find_free")
    count = _int(args, "count", 10, 1, 200)
    raw_m = args.get("m_code")

    if find_free:
        candidates = analyzer.suggest_free(count)
        data = {
            "project": _project_block(program),
            "mode": "find_free",
            "candidates": candidates,
            "fin": analyzer.fin,
            "decode_blocks": [block.to_dict() for block in analyzer.blocks],
        }
        summary = f"{len(candidates)} free M-code candidate(s)" + (
            " - decoded by an existing DECB block, not declared, not used." if candidates else "."
        )
        warnings = [
            "A free M code still needs machine-side confirmation: the CNC must allow it and the operator documentation must name it."
        ]
        return ToolResult(summary=summary, data=data, warnings=warnings)

    if raw_m is not None:
        if isinstance(raw_m, bool) or not isinstance(raw_m, int):
            raise EngineError(INVALID_ARGS, "parameter `m_code` must be an integer")
        resolution = analyzer.resolve(raw_m)
        data = {
            "project": _project_block(program),
            "mode": "resolve",
            "resolution": resolution,
        }
        paths = resolution["paths"]
        declared = [path for path in paths if path["declared"]]
        decoded = [path for path in paths if path["decode_blocks"]]
        summary = (
            f"M{raw_m}: declared in {len(declared)} path(s), decoded in {len(decoded)} path(s)"
            + (f", address {declared[0]['address']}" if declared else "")
        )
        warnings = []
        if not decoded:
            warnings.append("The M code is not covered by any DECB block in this project.")
        if resolution["conflicts"]:
            warnings.append(f"{len(resolution['conflicts'])} conflict(s) reported for this M code.")
        return ToolResult(summary=summary, data=data, warnings=warnings)

    summary = analyzer.summary(limit=_int(args, "limit", 100, 1, 500))
    data = {"project": _project_block(program), "mode": "summary", **summary}
    summary_text = (
        f"{summary['declared_m_codes']} declared M code(s), {summary['used_m_codes']} used in logic, "
        f"{summary['declared_but_unused']} declared but unused, {len(summary['decode_blocks'])} DECB block(s), "
        f"{summary['conflict_count']} conflict(s)."
    )
    warnings = []
    if summary["conflict_count"]:
        warnings.append("Conflicts must be resolved before adding or reusing an M code.")
    return ToolResult(summary=summary_text, data=data, warnings=warnings)


def tool_find_free_addresses(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    kind = _str(args, "kind")
    start = args.get("start")
    if start is not None and not isinstance(start, str):
        raise EngineError(INVALID_ARGS, "parameter `start` must be a string")
    count = _int(args, "count", 10, 1, 200)
    purpose = args.get("purpose")
    if purpose is not None and not isinstance(purpose, str):
        raise EngineError(INVALID_ARGS, "parameter `purpose` must be a string")
    index = AddressIndex.build(program)
    record = ctx.store.load(Path(program.path)) or {}
    confirmed_io: dict[str, str] = {}
    for item in (record.get("verified") or {}).get("io_point", []):
        if not isinstance(item, dict) or not item.get("address"):
            continue
        parsed_io = parse_address(str(item["address"]))
        if parsed_io is not None:
            confirmed_io[parsed_io.text] = str(item.get("evidence", "") or "confirmed")
    result = find_candidates(program, index, kind, start=start, count=count, confirmed_io=confirmed_io)
    if not result.get("supported"):
        raise EngineError(
            INVALID_ARGS,
            result.get("reason", f"unsupported address kind {kind}"),
            hint="Supported kinds: X, Y, R, K, D, E, A, F, G, TMB, DIFU, T, C.",
        )
    data = {
        "project": _project_block(program),
        "purpose": purpose,
        **result,
    }
    classes = result["classes"]
    summary = (
        f"{result['count']} candidate(s) of kind {kind}: "
        + ", ".join(f"{name} {value}" for name, value in sorted(classes.items()))
        if classes
        else f"no free candidate found for kind {kind}"
    )
    warnings = list(result.get("verification_needed") or [])
    if kind.upper() in ("X", "Y"):
        if result["classes"].get("physically_free"):
            summary += " - physically_free points are backed by recorded I/O evidence."
        else:
            summary += " - physical availability is NOT proven by the export."
    return ToolResult(summary=summary, data=data, warnings=warnings)


HANDLERS = {
    "analyze_m_codes": tool_analyze_m_codes,
    "find_free_addresses": tool_find_free_addresses,
}
