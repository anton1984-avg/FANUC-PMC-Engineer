"""Shared traversal helpers for a declarative change design."""

from __future__ import annotations

import re
from typing import Any, Iterator

from ..address_analyzer.addresses import parse_address

M_SYMBOL = re.compile(r"^M(\d{3,4})#(\d)$")
WRITE_MNEMONICS = {"WRT", "SET", "RST", "WRT.NOT", "WRT.STK"}


def _network_instructions(network: Any) -> list[dict[str, Any]]:
    if isinstance(network, dict) and isinstance(network.get("instructions"), list):
        return [item for item in network["instructions"] if isinstance(item, dict)]
    return []


def iter_networks(design: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Every network the design renders, with its target context."""
    for key in ("add_subprogram", "replace_subprogram"):
        subprogram = design.get(key)
        if isinstance(subprogram, dict):
            for network in subprogram.get("networks") or []:
                yield {
                    "kind": key,
                    "subprogram": subprogram.get("number"),
                    "network": None,
                    "instructions": _network_instructions(network),
                }
    for item in design.get("append_networks") or []:
        if not isinstance(item, dict):
            continue
        for network in item.get("networks") or []:
            yield {
                "kind": "append",
                "subprogram": item.get("subprogram"),
                "network": item.get("after_network"),
                "instructions": _network_instructions(network),
            }
    for item in design.get("insert_instructions") or []:
        if isinstance(item, dict):
            yield {
                "kind": "insert",
                "subprogram": None,
                "network": item.get("network"),
                "network_by": item.get("network_by"),
                "instructions": [spec for spec in item.get("instructions") or [] if isinstance(spec, dict)],
            }


def iter_instructions(design: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for network in iter_networks(design):
        for spec in network["instructions"]:
            yield network, spec


def instruction_addresses(spec: dict[str, Any]) -> list[str]:
    addresses: list[str] = []
    for value in [spec.get("operand")] + [extra.get("value") for extra in spec.get("extra") or [] if isinstance(extra, dict)]:
        if not isinstance(value, str):
            continue
        address = parse_address(value)
        if address is not None:
            addresses.append(address.text)
    return addresses


def design_addresses(design: dict[str, Any]) -> set[str]:
    addresses: set[str] = set()
    for symbol in design.get("symbols") or []:
        if isinstance(symbol, dict):
            address = parse_address(str(symbol.get("address", "")))
            if address is not None:
                addresses.add(address.text)
    for _network, spec in iter_instructions(design):
        addresses.update(instruction_addresses(spec))
    return addresses


def planned_writes(design: dict[str, Any]) -> list[tuple[str, str]]:
    writes: list[tuple[str, str]] = []
    for _network, spec in iter_instructions(design):
        mnemonic = str(spec.get("mnemonic", "")).upper()
        if mnemonic not in WRITE_MNEMONICS:
            continue
        address = parse_address(str(spec.get("operand", "")))
        if address is not None:
            writes.append((address.text, mnemonic))
        for extra in spec.get("extra") or []:
            if not isinstance(extra, dict):
                continue
            extra_address = parse_address(str(extra.get("value", "")))
            if extra_address is not None:
                writes.append((extra_address.text, mnemonic))
    return writes


def m_symbols(design: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for symbol in design.get("symbols") or []:
        if not isinstance(symbol, dict):
            continue
        name = str(symbol.get("symbol", "")).strip().upper()
        match = M_SYMBOL.match(name)
        if match:
            result.append(
                {
                    "address": str(symbol.get("address", "")).strip(),
                    "m_code": int(match.group(1)),
                    "path": int(match.group(2)),
                    "symbol": name,
                }
            )
    return result
