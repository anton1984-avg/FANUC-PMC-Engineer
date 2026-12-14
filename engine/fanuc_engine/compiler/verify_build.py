"""Post-build verification beyond the subprogram diff (specification section 5).

The diff proves that exactly the intended subprograms changed. This module also
checks the parts a text diff hides: header data, messages, I/O modules, the
symbol table (no losses), and that every output the design writes has exactly
one coil after the build.
"""

from __future__ import annotations

from typing import Any

from ..address_analyzer.addresses import parse_address
from ..address_analyzer.index import AddressIndex
from ..ladder_ir.model import Program
from ..preflight.design import planned_writes


def _messages_map(program: Program) -> dict[str, int]:
    return {entry.address: entry.message_number for entry in program.messages}


def _io_map(program: Program) -> dict[str, list[tuple[str, int]]]:
    result: dict[str, list[tuple[str, int]]] = {}
    for channel in program.io:
        result[str(channel.channel)] = [(module.kind, module.base) for module in channel.modules]
    return result


def verify_build(reference: Program, updated: Program, design: dict[str, Any]) -> dict[str, Any]:
    problems: list[str] = []
    sections: dict[str, Any] = {}

    for key, label in (("params", "params"), ("title", "title")):
        before = getattr(reference, key)
        after = getattr(updated, key)
        changed = sorted(set(before) | set(after))
        changed = [item for item in changed if before.get(item) != after.get(item)]
        sections[label] = {"changed": changed[:20], "count": len(changed)}
        if changed:
            problems.append(f"section {label} changed outside the design: {changed[:10]}")

    before_messages = _messages_map(reference)
    after_messages = _messages_map(updated)
    message_changes = sorted(
        address
        for address in set(before_messages) | set(after_messages)
        if before_messages.get(address) != after_messages.get(address)
    )
    sections["messages"] = {"changed": message_changes[:20], "count": len(message_changes)}
    if message_changes:
        problems.append(f"message table changed outside the design: {message_changes[:10]}")

    before_io = _io_map(reference)
    after_io = _io_map(updated)
    if before_io != after_io:
        sections["io_modules"] = {"before": before_io, "after": after_io}
        problems.append("I/O module table changed outside the design")

    before_symbols = {address: (entry.tail, entry.comment) for address, entry in reference.symbols.entries.items()}
    after_symbols = {address: (entry.tail, entry.comment) for address, entry in updated.symbols.entries.items()}
    missing = sorted(set(before_symbols) - set(after_symbols))
    changed_symbols = sorted(
        address
        for address in set(before_symbols) & set(after_symbols)
        if before_symbols[address] != after_symbols[address]
    )
    sections["symbols"] = {
        "before": len(before_symbols),
        "after": len(after_symbols),
        "missing": missing[:50],
        "missing_count": len(missing),
        "changed": changed_symbols[:50],
        "changed_count": len(changed_symbols),
    }
    if missing:
        problems.append(f"symbol table lost {len(missing)} address(es): {missing[:10]}")

    index = AddressIndex.build(updated)
    coil_checks: list[dict[str, Any]] = []
    planned = {address for address, mnemonic in planned_writes(design) if mnemonic.startswith("WRT")}
    for symbol in design.get("symbols") or []:
        if not isinstance(symbol, dict):
            continue
        address = parse_address(str(symbol.get("address", "")))
        if address is not None and address.prefix == "Y":
            planned.add(address.text)
    for address in sorted(planned):
        writers = index.writers(address)
        status = "ok"
        if len(writers) != 1:
            status = "violation"
            problems.append(f"{address} has {len(writers)} WRT coil(s) after the build (expected exactly one)")
        coil_checks.append(
            {
                "address": address,
                "writers": len(writers),
                "status": status,
                "networks": [usage.network for usage in writers[:10]],
            }
        )

    return {
        "ok": not problems,
        "problems": problems,
        "sections": sections,
        "coils": coil_checks,
    }
