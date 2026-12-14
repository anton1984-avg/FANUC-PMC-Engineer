"""Tools over the parsed ladder: programs, networks, addresses, dependencies.

Every read tool parses the mnemonic export (about 0.3 s for a 6 500-network
31i-A project), builds the address index, and returns bounded structured data.
The project profile is refreshed with the parsed result, so the engine's
database never lags behind the file on disk.
"""

from __future__ import annotations

import datetime as _dt
import re
from typing import Any, TYPE_CHECKING

from ..address_analyzer.addresses import parse_address
from ..address_analyzer.index import AddressIndex
from ..core.errors import (
    INVALID_ARGS,
    NEED_USER_INPUT,
    PROJECT_NOT_FOUND,
    UNSUPPORTED_FORMAT,
    EngineError,
)
from ..core.state import classify_path, resolve_path
from ..dependency_graph import DependencyGraph
from ..ladder_ir.model import Program, Subprogram
from ..ladder_parser import parse_mnemonic
from .spec import ToolResult

if TYPE_CHECKING:  # pragma: no cover - typing-only import, avoids a cycle
    from .handlers import CallContext


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _str(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EngineError(INVALID_ARGS, f"missing or empty string parameter `{key}`")
    return value.strip()


def _int(args: dict[str, Any], key: str, default: int, minimum: int, maximum: int) -> int:
    value = args.get(key)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise EngineError(INVALID_ARGS, f"parameter `{key}` must be an integer")
    if not minimum <= value <= maximum:
        raise EngineError(INVALID_ARGS, f"parameter `{key}` must be between {minimum} and {maximum}")
    return value


def _flag(args: dict[str, Any], key: str) -> bool:
    value = args.get(key)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise EngineError(INVALID_ARGS, f"parameter `{key}` must be a boolean")
    return value


def _load(args: dict[str, Any], ctx: "CallContext", *, register: bool = True) -> Program:
    path = resolve_path(_str(args, "path"), ctx.cwd)
    kind, evidence = classify_path(path)
    if kind != "mnemonic":
        raise EngineError(
            NEED_USER_INPUT if kind in ("memdata", "lad") else UNSUPPORTED_FORMAT,
            f"{path.name} is a binary project artefact ({kind}); the ladder parser needs a mnemonic export",
            hint=(
                "In LADDER-III export the project as mnemonic/source text (Source export), "
                "then pass that .mne/.txt file. Binary .000/.LAD is handled by the LADDER-III "
                "batch pipeline, not by the text parser."
            ),
            details={"kind": kind, "kind_evidence": evidence},
        )
    program = parse_mnemonic(path)
    if register:
        stat = path.stat()
        ctx.store.upsert(
            path,
            {
                "path": str(path),
                "name": path.name,
                "kind": kind,
                "size": program.size,
                "sha256": program.sha256,
                "mtime": _dt.datetime.fromtimestamp(stat.st_mtime)
                .astimezone()
                .isoformat(timespec="seconds"),
            },
            {
                "stage": "instruction_ir",
                "pmc_type": program.params.get("4"),
                "title": program.title,
                "networks": sum(len(sub.networks) for sub in program.programs),
                "subprograms": len(program.subprograms),
                "symbols": len(program.symbols.entries),
                "calls": len(program.calls),
                "warnings": program.warnings[:20],
            },
        )
    return program


def _page(items: list[Any], offset: int, limit: int) -> tuple[list[Any], bool]:
    window = items[offset : offset + limit]
    return window, offset + len(window) < len(items)


def _select_subprogram(program: Program, value: str) -> Subprogram:
    raw = value.strip().upper()
    number: int | None = None
    match = re.match(r"^P?(\d+)$", raw)
    if match:
        number = int(match.group(1))
    for subprogram in program.programs:
        if number is not None and subprogram.number == number:
            return subprogram
        if number is None and subprogram.name.upper() == raw:
            return subprogram
    raise EngineError(
        INVALID_ARGS,
        f"subprogram {value} not found",
        hint="Use list_programs to see the available P numbers and names.",
    )


def _project_block(program: Program) -> dict[str, Any]:
    return {
        "path": program.path,
        "sha256": program.sha256,
        "pmc_type": program.params.get("4"),
        "machine": {
            "maker": program.title.get("01"),
            "model": program.title.get("02"),
            "pmc_name": program.title.get("03"),
        },
        "networks": sum(len(sub.networks) for sub in program.programs) + len(program.footer_networks),
        "subprograms": len(program.subprograms),
        "parse_seconds": round(program.parse_seconds, 3),
        "warnings": program.warnings[:10],
    }


def _symbol_lookup(program: Program, address_text: str) -> dict[str, Any] | None:
    parsed = parse_address(address_text)
    if parsed is None:
        return None
    candidates = [parsed.text]
    padded = f"{parsed.prefix}{parsed.number:04d}"
    candidates.append(padded if parsed.bit is None else f"{padded}.{parsed.bit}")
    for candidate in candidates:
        entry = program.symbols.entries.get(candidate)
        if entry is not None:
            return {"address": entry.address, "comment": entry.comment, "tail": entry.tail}
    return None


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------
def tool_list_programs(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    offset = _int(args, "offset", 0, 0, 10**6)
    limit = _int(args, "limit", 200, 1, 500)
    programs = program.programs
    window, truncated = _page(programs, offset, limit)
    data = {
        "project": _project_block(program),
        "total": len(programs),
        "offset": offset,
        "returned": len(window),
        "truncated": truncated,
        "items": [sub.to_dict() for sub in window],
    }
    summary = (
        f"{len(programs)} program(s): MAIN with {len(program.main.networks)} networks and "
        f"{len(program.subprograms)} subprograms; showing {offset + 1}-{offset + len(window)}."
    )
    return ToolResult(summary=summary, data=data, warnings=program.warnings[:5])


def tool_list_networks(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    offset = _int(args, "offset", 0, 0, 10**6)
    limit = _int(args, "limit", 100, 1, 500)
    selector = args.get("program")
    if selector is not None and not isinstance(selector, str):
        raise EngineError(INVALID_ARGS, "parameter `program` must be a string")
    if selector:
        networks = _select_subprogram(program, selector).networks
    else:
        networks = list(program.all_networks())
    window, truncated = _page(networks, offset, limit)
    data = {
        "project": _project_block(program),
        "total": len(networks),
        "offset": offset,
        "returned": len(window),
        "truncated": truncated,
        "items": [network.to_summary() for network in window],
    }
    summary = f"{len(networks)} network(s) selected; showing {offset + 1}-{offset + len(window)}."
    return ToolResult(summary=summary, data=data)


def tool_get_network(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    raw_network = args.get("network")
    if isinstance(raw_network, int):
        network_ref: int | str = raw_network
    elif isinstance(raw_network, str) and raw_network.strip():
        network_ref = raw_network.strip()
    else:
        raise EngineError(INVALID_ARGS, "parameter `network` must be a network number such as 'N01917' or 1917")
    selector = args.get("program")
    subprogram: int | None = None
    if isinstance(selector, str) and selector.strip():
        subprogram = _select_subprogram(program, selector).number
    network = program.find_network(network_ref, subprogram)
    instruction_limit = 200
    instructions = [instruction.to_dict(include_raw=True) for instruction in network.instructions[:instruction_limit]]
    data = {
        "project": _project_block(program),
        "network": {
            "label": network.label,
            "number": network.number,
            "subprogram": network.subprogram_number,
            "subprogram_name": network.subprogram_name,
            "line": network.line_number,
            "instructions": len(network.instructions),
            "coil": network.coil_address,
            "comment": network.comment,
        },
        "instructions": instructions,
        "truncated": len(network.instructions) > instruction_limit,
    }
    summary = (
        f"{network.label.upper()} in P{network.subprogram_number or 'MAIN'} "
        f"({network.subprogram_name or ''}): {len(network.instructions)} instruction(s), "
        f"coil {network.coil_address or 'none'}."
    )
    return ToolResult(summary=summary, data=data)


def tool_search_address(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    address_text = _str(args, "address")
    match_mode = args.get("match") or "exact"
    if match_mode not in ("exact", "prefix"):
        raise EngineError(INVALID_ARGS, "parameter `match` must be 'exact' or 'prefix'")
    include_comments = _flag(args, "include_comments")
    parsed = parse_address(address_text)
    if parsed is None:
        raise EngineError(
            INVALID_ARGS,
            f"`{address_text}` is not a PMC address",
            hint="Pass an address such as R5310.4, X19.5, Y16.0, K71.0 or E86.1 (P/L operands are program references).",
        )
    index = AddressIndex.build(program)
    usages = index.search(parsed.text, match_mode)
    reads = sum(1 for usage in usages if usage.role == "read")
    writes = sum(1 for usage in usages if usage.role == "write")
    networks = len({usage.network for usage in usages})
    symbol = _symbol_lookup(program, parsed.text)
    comment_matches: list[dict[str, Any]] = []
    if include_comments:
        needle = parsed.text.lower()
        for sub in program.programs:
            for network in sub.networks:
                for instruction in network.instructions:
                    text = f"{instruction.symbol} {instruction.comment}".lower()
                    if needle in text:
                        comment_matches.append(
                            {
                                "subprogram": sub.number,
                                "network": network.label,
                                "line": instruction.line_number,
                                "symbol": instruction.symbol,
                                "comment": instruction.comment,
                            }
                        )
                        if len(comment_matches) >= 30:
                            break
                if len(comment_matches) >= 30:
                    break
            if len(comment_matches) >= 30:
                break
    data = {
        "project": _project_block(program),
        "query": {"address": parsed.text, "match": match_mode, "area": parsed.area},
        "counts": {"total": len(usages), "reads": reads, "writes": writes, "networks": networks},
        "symbol_table": symbol,
        "usages": [usage.to_dict() for usage in usages[:200]],
        "comment_matches": comment_matches,
        "truncated": len(usages) > 200,
    }
    if not usages and symbol is None:
        summary = f"{parsed.text}: no references in the ladder and no symbol-table entry."
    elif not usages:
        summary = f"{parsed.text}: allocated in the symbol table but not used in the ladder text."
    else:
        summary = f"{parsed.text}: {reads} read(s), {writes} write(s) in {networks} network(s)."
    warnings = []
    if symbol is None and usages:
        warnings.append("Address has no symbol-table entry (only inline comments).")
    return ToolResult(summary=summary, data=data, warnings=warnings)


def tool_find_coil_references(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    address_text = _str(args, "address")
    parsed = parse_address(address_text)
    if parsed is None or parsed.bit is None:
        raise EngineError(
            INVALID_ARGS,
            "pass a bit address such as Y16.0 or R5310.4",
            hint="Coil references are tracked per bit; a byte address is not a coil.",
        )
    index = AddressIndex.build(program)
    writers = index.writers(parsed.text)
    byte_writers = []
    if not writers:
        byte_writers = [
            usage
            for usage in index.of(parsed.byte.text)
            if usage.role == "write"
        ]
    net_index = {network.label: network for network in program.all_networks()}
    enriched = []
    for usage in writers:
        network = net_index.get(usage.network)
        enabled_by = network.read_addresses if network else []
        enriched.append({**usage.to_dict(), "enabled_by": enabled_by[:30], "conditions": len(enabled_by)})
    data = {
        "project": _project_block(program),
        "address": parsed.text,
        "writers": enriched,
        "count": len(writers),
        "byte_writers": [usage.to_dict() for usage in byte_writers],
        "symbol_table": _symbol_lookup(program, parsed.text),
    }
    if writers:
        summary = f"{parsed.text} is written by {len(writers)} coil(s)."
    elif byte_writers:
        summary = f"{parsed.text}: no bit coil; the whole byte {parsed.byte.text} is written {len(byte_writers)} time(s)."
    else:
        summary = f"{parsed.text}: no coil drives this address."
    warnings = []
    if not writers and not byte_writers:
        warnings.append("No write found in the ladder text; confirm the address is an output before reusing it.")
    return ToolResult(summary=summary, data=data, warnings=warnings)


def tool_trace_signal(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    address_text = _str(args, "address")
    parsed = parse_address(address_text)
    if parsed is None:
        raise EngineError(INVALID_ARGS, f"`{address_text}` is not a PMC address")
    direction = args.get("direction") or "both"
    if direction not in ("upstream", "downstream", "both"):
        raise EngineError(INVALID_ARGS, "parameter `direction` must be upstream, downstream or both")
    depth = _int(args, "depth", 3, 1, 12)
    index = AddressIndex.build(program)
    graph = DependencyGraph.build(program, index)
    if parsed.text not in index.usages:
        raise EngineError(
            INVALID_ARGS,
            f"{parsed.text} is not referenced in the ladder",
            hint="Use search_address to confirm the address first.",
        )
    result: dict[str, Any] = {"upstream": None, "downstream": None}
    if direction in ("upstream", "both"):
        result["upstream"] = graph.upstream(parsed.text, depth)
    if direction in ("downstream", "both"):
        result["downstream"] = graph.downstream(parsed.text, depth)
    nodes = len({node["address"] for part in result.values() if part for node in part["nodes"]})
    data = {
        "project": _project_block(program),
        "address": parsed.text,
        "direction": direction,
        "depth": depth,
        "nodes": nodes,
        "graph": result,
        "counts": {
            "readers": len(index.readers(parsed.text)),
            "writers": len(index.writers(parsed.text)),
        },
        "note": "Network-level graph: every read address of a network contributes to every written address of that network.",
    }
    summary = f"{parsed.text}: traced {direction} to {nodes} node(s), depth {depth}."
    return ToolResult(summary=summary, data=data)


def tool_analyze_dependencies(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    index = AddressIndex.build(program)
    graph = DependencyGraph.build(program, index)
    limit = _int(args, "limit", 50, 1, 5000)
    focus = args.get("address")
    data: dict[str, Any] = {
        "project": _project_block(program),
        "index": index.summary(),
        "graph": graph.summary(index),
        "multiple_writers": graph.multiple_writers(index)[:limit],
    }
    warnings = []
    if graph.truncated:
        warnings.append("Edge list truncated; narrow the analysis to one address.")
    if focus:
        parsed = parse_address(str(focus))
        if parsed is None:
            raise EngineError(INVALID_ARGS, f"`{focus}` is not a PMC address")
        data["focus"] = {
            "address": parsed.text,
            "readers": [usage.to_dict() for usage in index.readers(parsed.text)[:50]],
            "writers": [usage.to_dict() for usage in index.writers(parsed.text)[:50]],
            "upstream": graph.upstream(parsed.text, 2),
            "downstream": graph.downstream(parsed.text, 2),
        }
        summary = (
            f"Dependencies for {parsed.text}: {len(index.readers(parsed.text))} read(s), "
            f"{len(index.writers(parsed.text))} write(s); {len(graph.edges)} project edges."
        )
    else:
        summary = (
            f"{data['index']['distinct_addresses']} distinct addresses, {len(graph.edges)} edges, "
            f"{len(data['multiple_writers'])} address(es) written from several networks."
        )
    return ToolResult(summary=summary, data=data, warnings=warnings)


def tool_search_text(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    program = _load(args, ctx)
    query = _str(args, "query")
    use_regex = _flag(args, "regex")
    limit = _int(args, "limit", 100, 1, 200)
    try:
        pattern = re.compile(query if use_regex else re.escape(query), re.IGNORECASE)
    except re.error as exc:
        raise EngineError(INVALID_ARGS, f"invalid regular expression: {exc}") from exc
    matches: list[dict[str, Any]] = []

    def add(kind: str, subprogram: int | None, network: str | None, line: int | None, symbol: str, text: str) -> None:
        if len(matches) >= limit:
            return
        matches.append(
            {
                "kind": kind,
                "subprogram": subprogram,
                "network": network,
                "line": line,
                "symbol": symbol,
                "text": text[:200],
            }
        )

    for sub in program.programs:
        if pattern.search(sub.name) or pattern.search(sub.comment):
            add("subprogram", sub.number, None, None, sub.name, sub.comment)
        for network in sub.networks:
            for instruction in network.instructions:
                if pattern.search(instruction.symbol) or pattern.search(instruction.comment):
                    add(
                        "instruction",
                        sub.number,
                        network.label,
                        instruction.line_number,
                        instruction.symbol,
                        instruction.comment,
                    )
                    if len(matches) >= limit:
                        break
            if len(matches) >= limit:
                break
        if len(matches) >= limit:
            break
    if len(matches) < limit:
        for address, entry in program.symbols.entries.items():
            if pattern.search(entry.comment):
                add("symbol_table", None, None, None, address, entry.comment)
                if len(matches) >= limit:
                    break
    data = {
        "project": _project_block(program),
        "query": query,
        "regex": use_regex,
        "matches": matches,
        "returned": len(matches),
        "truncated": len(matches) >= limit,
    }
    summary = f"{len(matches)} match(es) for {query!r}" + (" (limit reached)" if len(matches) >= limit else "") + "."
    return ToolResult(summary=summary, data=data)


HANDLERS = {
    "list_programs": tool_list_programs,
    "list_networks": tool_list_networks,
    "get_network": tool_get_network,
    "search_address": tool_search_address,
    "find_coil_references": tool_find_coil_references,
    "trace_signal": tool_trace_signal,
    "analyze_dependencies": tool_analyze_dependencies,
    "search_text": tool_search_text,
}
