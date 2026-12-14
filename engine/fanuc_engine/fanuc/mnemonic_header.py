"""Structural scan of a LADDER-III mnemonic export (``*.mne`` / ``*.txt``).

This is a *header and structure* pass, not the instruction-level parser: it
locates the ``%@`` sections, reads the system parameters (PMC type), the title
block (machine maker/model), and counts networks, subprograms, symbol entries,
messages and I/O modules. The full mnemonic parser lives in
``fanuc_engine.ladder_parser``; this module must stay cheap enough to run on
every ``project_info`` call.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..core.errors import UNSUPPORTED_FORMAT, EngineError
from ..core.fsutil import decode_text, human_size, sha256_file

SECTION_NAMES = {
    "A": "service header",
    "0": "system parameters",
    "1": "title",
    "2": "symbols and comments",
    "3": "ladder",
    "4": "messages",
    "5": "I/O modules",
    "E": "end",
}

_MARKER = re.compile(r"^%@([^\s]+)\s*$")
_PAIR = re.compile(r"^(\d+)\s+(.*)$")
_NETWORK = re.compile(r"^N\d{5}:")
_INSTRUCTION_LINE = re.compile(r"^(?:\s{8}[A-Z]|N\d{5}:\s*[A-Z])")
_ADDRESS_LINE = re.compile(r"^([A-Z]{1,3})(\d{3,5})(?:\.(\d))?\b")
_COMMENT_LINE = re.compile(r"^\$")
_MESSAGE_ENTRY = re.compile(r"^A(\d{3})\.(\d)\s+(\d+)\s*$")
_CHANNEL = re.compile(r"^CH(\d+):")
_IO_MODULE = re.compile(r"^\s+([XY])(\d{3})\s+\S+")
_SUBPROGRAM_START = re.compile(r"SUB\s+71\b")
_SUBPROGRAM_END = re.compile(r"SUB\s+72\b")
_SUBPROGRAM_CALL = re.compile(r"SUB\s+65\b")
_SUBPROGRAM_ID = re.compile(r"^\s*P(\d{1,4})\s*(?:;|$)")

MAX_FILE_BYTES = 64 * 1024 * 1024


def split_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for index, line in enumerate(lines, start=1):
        match = _MARKER.match(line)
        if match:
            if current is not None:
                current["line_count"] = current["end_line"] - current["start_line"]
                sections.append(current)
            current = {
                "key": match.group(1),
                "start_line": index,
                "end_line": index,
                "body": [],
            }
            continue
        if current is not None:
            current["body"].append(line)
            current["end_line"] = index
    if current is not None:
        current["line_count"] = current["end_line"] - current["start_line"]
        sections.append(current)
    return sections


def parse_header_pairs(body: list[str]) -> tuple[dict[str, str], list[str]]:
    params: dict[str, str] = {}
    warnings: list[str] = []
    for line in body:
        stripped = line.strip()
        if not stripped or stripped == "%":
            continue
        match = _PAIR.match(stripped)
        if not match:
            warnings.append(f"unparsed header line: {stripped[:80]}")
            continue
        params[match.group(1)] = match.group(2).strip()
    return params, warnings[:20]


def _scan_symbols(body: list[str]) -> dict[str, Any]:
    addresses = 0
    comments = 0
    fields: dict[str, int] = {}
    for line in body:
        if _COMMENT_LINE.match(line):
            comments += 1
            continue
        match = _ADDRESS_LINE.match(line)
        if match:
            addresses += 1
            fields[match.group(1)] = fields.get(match.group(1), 0) + 1
    return {
        "address_entries": addresses,
        "comment_lines": comments,
        "address_fields": dict(sorted(fields.items())),
    }


def _scan_ladder(body: list[str]) -> dict[str, Any]:
    networks = 0
    instructions = 0
    starts = 0
    ends = 0
    calls = 0
    ids: list[int] = []
    for position, line in enumerate(body):
        if _NETWORK.match(line):
            networks += 1
        if _INSTRUCTION_LINE.match(line):
            instructions += 1
        if _SUBPROGRAM_START.search(line):
            starts += 1
            for lookahead in body[position + 1 : position + 4]:
                match = _SUBPROGRAM_ID.match(lookahead)
                if match:
                    ids.append(int(match.group(1)))
                    break
        elif _SUBPROGRAM_END.search(line):
            ends += 1
        elif _SUBPROGRAM_CALL.search(line):
            calls += 1
    warnings: list[str] = []
    if starts != ends:
        warnings.append(f"subprogram start/end mismatch: {starts} SP vs {ends} SPE")
    return {
        "networks": networks,
        "instruction_lines": instructions,
        "subprograms": starts,
        "subprogram_ends": ends,
        "subprogram_calls": calls,
        "subprogram_ids": ids[:4000],
        "subprogram_ids_truncated": len(ids) > 4000,
        "warnings": warnings,
    }


def _scan_messages(body: list[str]) -> dict[str, Any]:
    entries = 0
    numbers: list[int] = []
    for line in body:
        match = _MESSAGE_ENTRY.match(line)
        if match:
            entries += 1
            if len(numbers) < 20:
                numbers.append(int(match.group(3)))
    return {"entries": entries, "first_message_numbers": numbers}


def _scan_io(body: list[str]) -> dict[str, Any]:
    channels: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in body:
        remainder = line
        channel = _CHANNEL.match(line)
        if channel:
            current = {"channel": int(channel.group(1)), "modules": []}
            channels.append(current)
            # The channel line carries its first module right after the colon.
            remainder = line[channel.end() :]
        module = _IO_MODULE.match(remainder)
        if module and current is not None and len(current["modules"]) < 200:
            current["modules"].append({"type": module.group(1), "base": int(module.group(2))})
    return {
        "channels": channels,
        "channel_count": len(channels),
        "module_count": sum(len(channel["modules"]) for channel in channels),
    }


def scan_mnemonic(path: str | Path, *, max_lines: int | None = None) -> dict[str, Any]:
    target = Path(path)
    stat = target.stat()
    if stat.st_size > MAX_FILE_BYTES:
        raise EngineError(
            UNSUPPORTED_FORMAT,
            f"text export is larger than {MAX_FILE_BYTES} bytes: {stat.st_size}",
            hint="Export one program or a smaller section from LADDER-III.",
        )
    data = target.read_bytes()
    text, encoding = decode_text(data)
    lines = text.splitlines()
    if max_lines is not None:
        lines = lines[:max_lines]

    sections = split_sections(lines)
    if not sections:
        raise EngineError(
            UNSUPPORTED_FORMAT,
            f"{target.name} has no LADDER-III '%%@' sections",
            hint="Expected an exported mnemonic file (sections %@0, %@1, %@2, %@3 ...), not a CNC parameter file.",
        )

    by_key: dict[str, dict[str, Any]] = {section["key"]: section for section in sections}
    warnings: list[str] = []
    params: dict[str, str] = {}
    title: dict[str, str] = {}
    symbols: dict[str, Any] = {"address_entries": 0, "comment_lines": 0, "address_fields": {}}
    ladder: dict[str, Any] = {
        "networks": 0,
        "instruction_lines": 0,
        "subprograms": 0,
        "subprogram_ends": 0,
        "subprogram_calls": 0,
        "subprogram_ids": [],
        "subprogram_ids_truncated": False,
        "warnings": [],
    }
    messages: dict[str, Any] = {"entries": 0, "first_message_numbers": []}
    io: dict[str, Any] = {"channels": [], "channel_count": 0, "module_count": 0}

    if "0" in by_key:
        params, pair_warnings = parse_header_pairs(by_key["0"]["body"])
        warnings.extend(pair_warnings)
    else:
        warnings.append("section %@0 (system parameters) is missing")
    if "1" in by_key:
        title, pair_warnings = parse_header_pairs(by_key["1"]["body"])
        warnings.extend(pair_warnings)
    else:
        warnings.append("section %@1 (title) is missing")
    if "2" in by_key:
        symbols = _scan_symbols(by_key["2"]["body"])
    else:
        symbols_key = next((key for key in by_key if key.startswith("2")), None)
        if symbols_key:
            symbols = _scan_symbols(by_key[symbols_key]["body"])
        else:
            warnings.append("symbol table section (%@2) is missing")
    if "3" in by_key:
        ladder = _scan_ladder(by_key["3"]["body"])
        warnings.extend(ladder.get("warnings") or [])
    else:
        warnings.append("ladder section (%@3) is missing")
    if "4" in by_key:
        messages = _scan_messages(by_key["4"]["body"])
    if "5" in by_key:
        io = _scan_io(by_key["5"]["body"])
    if "E" not in by_key:
        warnings.append("section %@E (end marker) is missing - the export may be truncated")
    if not params.get("4"):
        warnings.append("PMC type is not declared in %@0 field 4")

    section_table = [
        {
            "key": section["key"],
            "name": SECTION_NAMES.get(section["key"].split("-")[0], "unknown"),
            "start_line": section["start_line"],
            "lines": section["line_count"],
        }
        for section in sections
    ]
    return {
        "kind": "mnemonic",
        "format": "LADDER-III mnemonic export",
        "path": str(target),
        "size": stat.st_size,
        "size_human": human_size(stat.st_size),
        "sha256": sha256_file(target),
        "encoding": encoding,
        "line_count": len(lines),
        "sections": section_table,
        "params": params,
        "title": title,
        "ladder": ladder,
        "symbols": symbols,
        "messages": messages,
        "io": io,
        "pmc_type": params.get("4") or None,
        "warnings": warnings,
        "parsed": False,
        "parse_note": "Header/structure scan only; instruction-level IR is produced by ladder_parser.",
    }
