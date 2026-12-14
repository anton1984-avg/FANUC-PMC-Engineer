"""Free-resource candidates with explicit evidence classes.

The engine never calls an address "free" just because a text export does not
mention it. Every candidate carries one of four evidence classes:

* ``physically_free``  - configured hardware exists and nothing assigns it;
                         cannot be proven from a mnemonic export alone;
* ``logically_unused`` - absent from the ladder and the symbol table, but its
                         hardware/functional availability is not proven;
* ``reserved``         - a CNC/PMC interface or system area that is not
                         general-purpose memory;
* ``unconfirmed``      - the export lacks the data needed to decide.

For X/Y addresses the mnemonic export carries only module base bytes (``%@5``),
not the number of points per module, so candidates stay ``unconfirmed`` and the
result lists exactly what the engineer has to verify.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..ladder_ir.model import Program
from .addresses import Address, parse_address
from .index import AddressIndex

BIT_KINDS = {"X", "Y", "R", "K", "D", "E", "A", "F", "G"}
NUMBER_KINDS = {"TMB", "DIFU", "T", "C"}
RESERVED_KINDS = {"F", "G", "A"}
MAX_SCAN = 20000

NUMBER_INSTRUCTIONS = {
    "TMB": {24, 77},
    "T": {24, 77},
    "C": {56, 55},
    "DIFU": {57, 58},
}


@dataclass
class Candidate:
    address: str
    evidence_class: str
    reasons: list[str] = field(default_factory=list)
    symbol: str = ""
    comment: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "evidence_class": self.evidence_class,
            "reasons": self.reasons,
            "symbol": self.symbol,
            "comment": self.comment,
        }


def _symbol_for(program: Program, address: str) -> tuple[str, str]:
    parsed = parse_address(address)
    if parsed is None:
        return "", ""
    padded = f"{parsed.prefix}{parsed.number:04d}"
    candidates = [parsed.text, padded if parsed.bit is None else f"{padded}.{parsed.bit}"]
    for candidate in candidates:
        entry = program.symbols.entries.get(candidate)
        if entry is not None:
            return entry.tail, entry.comment
    return "", ""


def _instruction_numbers(program: Program) -> dict[str, set[int]]:
    used: dict[str, set[int]] = {key: set() for key in NUMBER_KINDS}
    for subprogram in program.programs:
        for network in subprogram.networks:
            for instruction in network.instructions:
                if instruction.mnemonic == "TMR" and instruction.operand.isdigit():
                    used["T"].add(int(instruction.operand))
                if instruction.mnemonic != "SUB" or instruction.sub_code is None:
                    continue
                for kind, codes in NUMBER_INSTRUCTIONS.items():
                    if instruction.sub_code not in codes:
                        continue
                    for extra in instruction.extra:
                        if extra.value.isdigit():
                            used[kind].add(int(extra.value))
    return used


def _io_module_bases(program: Program) -> dict[str, set[int]]:
    bases: dict[str, set[int]] = {"X": set(), "Y": set()}
    for channel in program.io:
        for module in channel.modules:
            if module.kind in bases:
                bases[module.kind].add(module.base)
    return bases


def _scan_bits(
    program: Program,
    index: AddressIndex,
    kind: str,
    start: str | None,
    count: int,
    confirmed_io: dict[str, str] | None = None,
) -> tuple[list[Candidate], list[str]]:
    confirmed_io = confirmed_io or {}
    verification: list[str] = []
    bases = _io_module_bases(program)
    kind_bases = bases.get(kind, set())
    if kind in ("X", "Y"):
        if not kind_bases:
            verification.append(f"No {kind} modules are listed in %@5; the physical I/O map is unknown.")
        else:
            verification.append(
                f"{kind} module base bytes from %@5: "
                + ", ".join(f"{kind}{base:03d}" for base in sorted(kind_bases))
                + ". The export does not declare points per module."
            )
        verification.append(
            "Confirm the exact free point in PMC CONFIGURATION -> I/O (rack/slot/base/points) "
            "or with the machine builder's I/O list before wiring."
        )

    start_byte = 0
    start_bit = 0
    if start:
        parsed = parse_address(start)
        if parsed is None or parsed.prefix != kind:
            return [], [f"start address {start!r} is not a {kind} address"]
        start_byte = parsed.number
        start_bit = parsed.bit or 0

    candidates: list[Candidate] = []
    scanned = 0
    byte = start_byte
    bit = start_bit
    while len(candidates) < count and scanned < MAX_SCAN:
        scanned += 1
        address = f"{kind}{byte}.{bit}"
        bit += 1
        if bit > 7:
            bit = 0
            byte += 1
        symbol, comment = _symbol_for(program, address)
        if index.of(address) or symbol:
            continue
        reasons: list[str]
        evidence: str
        if kind in ("X", "Y"):
            if address in confirmed_io:
                evidence = "physically_free"
                reasons = [
                    f"I/O point confirmed: {confirmed_io[address]}",
                    "not used in the ladder and not in the symbol table",
                ]
            else:
                evidence = "unconfirmed"
                if byte in kind_bases:
                    reasons = [
                        f"module base {kind}{byte:03d} is configured, but its point count is not in the export",
                        "not used in the ladder and not in the symbol table",
                    ]
                else:
                    reasons = [
                        f"no configured {kind} module base at byte {byte}",
                        "not used in the ladder and not in the symbol table",
                    ]
        elif kind in RESERVED_KINDS:
            evidence = "reserved"
            reasons = [
                "CNC/PMC interface or message area - not general-purpose PMC memory",
                "not used in the ladder and not in the symbol table",
            ]
        else:
            evidence = "logically_unused"
            reasons = ["not used in the ladder and not in the symbol table"]
            if kind == "E":
                reasons.append("timer/counter area: a new TMRB/CTRB may overwrite this value")
            elif kind == "K":
                reasons.append("keep relay: check machine parameters and option bits before use")
            elif kind == "D":
                reasons.append("data table: check CNC parameters that may reference this byte")
        candidates.append(Candidate(address=address, evidence_class=evidence, reasons=reasons, symbol=symbol, comment=comment))
    return candidates, verification


def _scan_numbers(
    program: Program,
    kind: str,
    start: str | None,
    count: int,
) -> tuple[list[Candidate], list[str]]:
    used = _instruction_numbers(program)[kind]
    verification = [
        "Number scans the ladder instructions only; confirm the machine builder's allocation for this resource."
    ]
    start_number = 1
    if start:
        digits = "".join(ch for ch in start if ch.isdigit())
        if digits:
            start_number = int(digits)
    text_with_numbers = " ".join(
        f"{entry.tail} {entry.comment}" for entry in program.symbols.entries.values()
    )
    candidates: list[Candidate] = []
    number = start_number
    limit = 8192
    while len(candidates) < count and number < limit:
        number += 1
        if number in used:
            continue
        if re.search(rf"(?<!\d){number}(?!\d)", text_with_numbers):
            continue
        label = f"TMB{number}" if kind == "TMB" else f"DIFU {number}" if kind == "DIFU" else f"{kind}{number}"
        candidates.append(
            Candidate(
                address=label,
                evidence_class="logically_unused",
                reasons=[
                    f"number {number} is not referenced by any {sorted(NUMBER_INSTRUCTIONS[kind])} instruction",
                    "not mentioned in the symbol table comments",
                ],
            )
        )
    return candidates, verification


def find_candidates(
    program: Program,
    index: AddressIndex,
    kind: str,
    start: str | None = None,
    count: int = 10,
    confirmed_io: dict[str, str] | None = None,
) -> dict[str, Any]:
    kind = kind.upper()
    if kind in BIT_KINDS:
        candidates, verification = _scan_bits(program, index, kind, start, count, confirmed_io)
    elif kind in NUMBER_KINDS:
        candidates, verification = _scan_numbers(program, kind, start, count)
    else:
        return {
            "kind": kind,
            "supported": False,
            "reason": f"kind {kind} is not supported; use X, Y, R, K, D, E, A, F, G, TMB, DIFU, T or C",
            "candidates": [],
        }
    classes: dict[str, int] = {}
    for candidate in candidates:
        classes[candidate.evidence_class] = classes.get(candidate.evidence_class, 0) + 1
    used_unconfirmed: list[dict[str, Any]] = []
    if kind in ("X", "Y"):
        confirmed = set(confirmed_io or {})
        for address in index.usages:
            parsed = parse_address(address)
            if parsed is None or parsed.prefix != kind or address in confirmed:
                continue
            used_unconfirmed.append(
                {
                    "address": address,
                    "usages": len(index.of(address)),
                    "proof": "used in the ladder but absent from the confirmed I/O map",
                }
            )
            if len(used_unconfirmed) >= 200:
                break
        if used_unconfirmed:
            verification.append(
                f"{len(used_unconfirmed)} {kind} address(es) are used in the ladder but have no confirmed I/O point; "
                "they may be dead code on hardware that is not installed."
            )
    return {
        "kind": kind,
        "supported": True,
        "count": len(candidates),
        "classes": classes,
        "candidates": [candidate.to_dict() for candidate in candidates],
        "verification_needed": verification,
        "confirmed_io_points": len(confirmed_io or {}),
        "used_unconfirmed": used_unconfirmed,
        "io_modules": {
            prefix: [f"{prefix}{base:03d}" for base in sorted(bases)]
            for prefix, bases in _io_module_bases(program).items()
        },
    }
