"""Subprogram-level comparison of two mnemonic sources.

Network numbers float when LADDER-III recompiles and renumbers the ladder, so
comparison ignores ``N#####:`` prefixes and trailing spaces and works on the
instruction text per subprogram.
"""

from __future__ import annotations

import difflib
import re
from typing import Any

from ..ladder_ir.model import Program, Subprogram

LABEL = re.compile(r"^N\d{5,6}:\s?")


def normalized_block(subprogram: Subprogram, program: Program) -> list[str]:
    """Instruction text of one subprogram with network labels removed."""
    section_start = next(sec["start_line"] for sec in program.sections if sec["key"] == "3")
    start = subprogram.line_start - (section_start + 1)
    end = subprogram.line_end - (section_start + 1) + 1
    lines = program.ladder_lines[start:end]
    result: list[str] = []
    for line in lines:
        stripped = line.rstrip()
        if not stripped:
            continue
        # Replace the label with the eight-space instruction indent so the
        # first instruction of a network aligns with the following lines.
        result.append(LABEL.sub("        ", stripped))
    return result


def compare_programs(baseline: Program, candidate: Program) -> dict[str, Any]:
    base_map = {sub.number: sub for sub in [baseline.main, *baseline.subprograms]}
    new_map = {sub.number: sub for sub in [candidate.main, *candidate.subprograms]}
    added = sorted(number for number in new_map if number not in base_map)
    removed = sorted(number for number in base_map if number not in new_map)
    changed: list[dict[str, Any]] = []
    for number in sorted(set(base_map) & set(new_map), key=lambda value: (value is None, value)):
        old_lines = normalized_block(base_map[number], baseline)
        new_lines = normalized_block(new_map[number], candidate)
        if old_lines == new_lines:
            continue
        diff = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"before:{number if number is not None else 'MAIN'}",
                tofile=f"after:{number if number is not None else 'MAIN'}",
                lineterm="",
                n=2,
            )
        )
        added_lines = sum(1 for line in diff if line.startswith("+") and not line.startswith("+++"))
        removed_lines = sum(1 for line in diff if line.startswith("-") and not line.startswith("---"))
        changed.append(
            {
                "subprogram": number,
                "added_lines": added_lines,
                "removed_lines": removed_lines,
                "diff": diff[:400],
                "diff_truncated": len(diff) > 400,
            }
        )
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": len(set(base_map) & set(new_map)) - len(changed),
        "identical": not added and not removed and not changed,
    }
