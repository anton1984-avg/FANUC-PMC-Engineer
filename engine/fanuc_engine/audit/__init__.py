"""Independent audit of a change plan (static, engine-owned checks).

This layer never repeats the plan builder's own logic: it re-reads the plan and
the parsed program and looks for inconsistencies the designer might have
missed. AI review may be added on top, but it never replaces this audit, the
vendor compiler, or the engineer's inspection.
"""

from __future__ import annotations

import re
from typing import Any

from ..address_analyzer.index import AddressIndex
from ..address_analyzer.addresses import parse_address
from ..ladder_ir.model import Program

M_SYMBOL = re.compile(r"^M\d{3,4}#\d$")
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"


def audit_plan(plan: dict[str, Any], program: Program) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    affected = set(plan.get("affected_subprograms") or [])
    new = set(plan.get("new_subprograms") or [])
    existing = {sub.number for sub in program.subprograms}
    index = AddressIndex.build(program)

    for number in sorted(affected - new):
        if number not in existing:
            findings.append(
                {
                    "level": SEVERITY_WARNING,
                    "code": "audit_unknown_target",
                    "message": f"plan touches P{number}, which is not in the parsed program",
                }
            )
    for number in sorted(new & existing):
        findings.append(
            {
                "level": SEVERITY_WARNING,
                "code": "audit_duplicate_new_subprogram",
                "message": f"plan adds P{number}, but it already exists in the program",
            }
        )
    classes = plan.get("edit_classes") or {}
    if int(classes.get("modification", 0)) > 0 and int(classes.get("addition", 0)) == 0:
        findings.append(
            {
                "level": SEVERITY_INFO,
                "code": "audit_modification_only",
                "message": "all edits modify existing logic; APPROVED_MODIFICATION and a per-item approval are required",
            }
        )
    for symbol in (plan.get("symbols") or []):
        address = str(symbol.get("address", ""))
        parsed = parse_address(address)
        if parsed is None:
            findings.append(
                {
                    "level": SEVERITY_WARNING,
                    "code": "audit_invalid_symbol_address",
                    "message": f"symbol address {address!r} is not a PMC address",
                }
            )
            continue
        name = str(symbol.get("symbol", ""))
        if M_SYMBOL.match(name) is False and name.upper().startswith("M") and "#" in name:
            findings.append(
                {
                    "level": SEVERITY_WARNING,
                    "code": "audit_m_symbol_shape",
                    "message": f"M symbol {name!r} should look like M750#1",
                }
            )
        if parsed.text in index.usages and not symbol.get("allow_existing"):
            findings.append(
                {
                    "level": SEVERITY_INFO,
                    "code": "audit_address_in_use",
                    "message": f"{parsed.text} is already used in the ladder; the plan declares it intentionally",
                }
            )
    return findings
