"""Static checks that do not need the vendor compiler.

They complement - never replace - the real LADDER-III ``Compile`` and the
engineer's review: unknown instructions, multiple writers, M-code decode
conflicts, and structural anomalies are reported with evidence.
"""

from __future__ import annotations

from typing import Any

from ..address_analyzer.index import AddressIndex
from ..ladder_ir.model import BASIC_MNEMONICS, Program
from ..m_code_analyzer import MCodeAnalyzer

ERROR = "error"
WARNING = "warning"
INFO = "info"


def validate_program(program: Program) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    index = AddressIndex.build(program)
    networks = list(program.all_networks())

    if not networks:
        issues.append({"severity": ERROR, "code": "no_networks", "message": "the project contains no networks"})
    if program.unknown_lines:
        issues.append(
            {
                "severity": WARNING,
                "code": "unclassified_lines",
                "message": f"{len(program.unknown_lines)} line(s) were preserved but not classified",
                "details": [{"line": line, "text": text[:120]} for line, text in program.unknown_lines[:10]],
            }
        )
    unrecognized = [
        instruction
        for subprogram in program.programs
        for network in subprogram.networks
        for instruction in network.instructions
        if instruction.mnemonic != "SUB" and instruction.mnemonic not in BASIC_MNEMONICS
    ]
    if unrecognized:
        issues.append(
            {
                "severity": WARNING,
                "code": "unknown_instructions",
                "message": f"{len(unrecognized)} instruction(s) are outside the known basic set and must not be edited blindly",
                "details": [
                    {"network": instruction.line_number, "mnemonic": instruction.mnemonic, "operand": instruction.operand}
                    for instruction in unrecognized[:10]
                ],
            }
        )
    multiple = []
    for address in index.usages:
        writers = index.writers(address)
        networks_written = {writer.network for writer in writers}
        if len(networks_written) > 1:
            multiple.append({"address": address, "writers": len(writers), "networks": len(networks_written)})
    multiple.sort(key=lambda item: item["writers"], reverse=True)
    if multiple:
        issues.append(
            {
                "severity": INFO,
                "code": "multiple_writers",
                "message": f"{len(multiple)} address(es) are written from more than one network; check before reusing them",
                "details": multiple[:20],
            }
        )
    analyzer = MCodeAnalyzer.build(program, index)
    if analyzer.conflicts:
        issues.append(
            {
                "severity": WARNING,
                "code": "m_code_conflicts",
                "message": f"{len(analyzer.conflicts)} M-code decode conflict(s) detected",
                "details": analyzer.conflicts[:10],
            }
        )
    for warning in program.warnings:
        issues.append({"severity": INFO, "code": "parser_warning", "message": warning})

    counts = {
        "networks": len(networks),
        "subprograms": len(program.subprograms),
        "addresses": len(index.usages),
        "m_codes_declared": len(analyzer.entries),
        "m_code_conflicts": len(analyzer.conflicts),
        "unknown_instructions": len(unrecognized),
        "unclassified_lines": len(program.unknown_lines),
    }
    return {
        "passed": all(issue["severity"] != ERROR for issue in issues),
        "issues": issues,
        "counts": counts,
    }
