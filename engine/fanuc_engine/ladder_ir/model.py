"""Data model of a parsed LADDER-III mnemonic program."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

# Instruction mnemonics LADDER-III emits for basic ladder logic. Instructions
# outside this set are preserved and reported, never interpreted.
BASIC_MNEMONICS = frozenset(
    {
        "RD",
        "RD.NOT",
        "RD.STK",
        "RD.STK.NOT",
        "OR",
        "OR.NOT",
        "OR.STK",
        "AND",
        "AND.NOT",
        "AND.STK",
        "WRT",
        "WRT.NOT",
        "WRT.STK",
        "SET",
        "RST",
        "TMR",
    }
)

READ_MNEMONICS = frozenset({"RD", "RD.NOT", "RD.STK", "RD.STK.NOT", "OR", "OR.NOT", "OR.STK", "AND", "AND.NOT", "AND.STK"})
WRITE_MNEMONICS = frozenset({"WRT", "WRT.NOT", "WRT.STK", "SET", "RST"})
# Special SUB codes with structural meaning in the ladder text.
SUB_CALL = 65
SUB_SP = 71
SUB_SPE = 72
SUB_END = 64


@dataclass
class ExtraLine:
    """An operand continuation line (19 spaces + value [+ comment])."""

    value: str
    symbol: str
    comment: str
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "symbol": self.symbol, "comment": self.comment}


@dataclass
class Instruction:
    mnemonic: str
    operand: str
    symbol: str
    comment: str
    line_number: int
    sub_code: int | None = None
    sub_name: str | None = None
    extra: list[ExtraLine] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)

    @property
    def recognized(self) -> bool:
        return self.mnemonic in BASIC_MNEMONICS

    @property
    def role(self) -> str:
        """read / write / operand / structural / unknown."""
        if self.mnemonic in READ_MNEMONICS:
            return "read"
        if self.mnemonic in WRITE_MNEMONICS:
            return "write"
        if self.mnemonic == "SUB":
            if self.sub_code in (SUB_SP, SUB_SPE):
                return "structural"
            return "operand"
        return "unknown"

    def to_dict(self, include_raw: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mnemonic": self.mnemonic,
            "operand": self.operand,
            "symbol": self.symbol,
            "comment": self.comment,
            "line": self.line_number,
            "recognized": self.recognized,
            "role": self.role,
        }
        if self.sub_code is not None:
            payload["sub_code"] = self.sub_code
        if self.sub_name:
            payload["sub_name"] = self.sub_name
        if self.extra:
            payload["extra"] = [entry.to_dict() for entry in self.extra]
        if include_raw:
            payload["raw_lines"] = list(self.raw_lines)
        return payload


@dataclass
class Network:
    label: str
    number: int
    line_number: int
    raw_header: str
    instructions: list[Instruction] = field(default_factory=list)
    subprogram_number: int | None = None
    subprogram_name: str | None = None

    @property
    def read_addresses(self) -> list[str]:
        from ..address_analyzer.addresses import extract_address

        result = []
        for instruction in self.instructions:
            if instruction.role == "read":
                address = extract_address(instruction.operand)
                if address:
                    result.append(address)
        return result

    @property
    def write_addresses(self) -> list[str]:
        from ..address_analyzer.addresses import extract_address

        result = []
        for instruction in self.instructions:
            if instruction.role == "write":
                address = extract_address(instruction.operand)
                if address:
                    result.append(address)
        return result

    @property
    def coil_address(self) -> str | None:
        addresses = self.write_addresses
        return addresses[0] if addresses else None

    @property
    def comment(self) -> str:
        for instruction in self.instructions:
            if instruction.comment:
                return instruction.comment
        return ""

    def to_summary(self) -> dict[str, Any]:
        first = self.instructions[0] if self.instructions else None
        return {
            "network": self.label,
            "number": self.number,
            "subprogram": self.subprogram_number,
            "subprogram_name": self.subprogram_name,
            "line": self.line_number,
            "instructions": len(self.instructions),
            "first_mnemonic": first.mnemonic if first else None,
            "coil": self.coil_address,
            "comment": self.comment[:120],
        }


@dataclass
class Subprogram:
    number: int | None
    name: str
    comment: str
    networks: list[Network] = field(default_factory=list)
    header_network: Network | None = None
    line_start: int = 0
    line_end: int = 0

    @property
    def label(self) -> str:
        return f"P{self.number}" if self.number is not None else "MAIN"

    @property
    def instruction_count(self) -> int:
        return sum(len(network.instructions) for network in self.networks)

    @property
    def coil_addresses(self) -> list[str]:
        seen: list[str] = []
        for network in self.networks:
            for address in network.write_addresses:
                if address not in seen:
                    seen.append(address)
        return seen

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "label": self.label,
            "name": self.name,
            "comment": self.comment,
            "networks": len(self.networks),
            "instructions": self.instruction_count,
            "first_network": self.networks[0].label if self.networks else None,
            "last_network": self.networks[-1].label if self.networks else None,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "coils": self.coil_addresses[:20],
        }


@dataclass
class SymbolEntry:
    address: str
    tail: str
    comment: str
    raw: str = ""


@dataclass
class SymbolTable:
    entries: dict[str, SymbolEntry] = field(default_factory=dict)
    section_key: str = ""
    total_lines: int = 0
    entry_count: int = 0

    def comment_for(self, address: str) -> str:
        entry = self.entries.get(address)
        return entry.comment if entry else ""

    def to_dict(self, limit: int | None = None) -> dict[str, Any]:
        items = list(self.entries.values())
        if limit is not None:
            items = items[:limit]
        return {
            "section": self.section_key,
            "addresses": len(self.entries),
            "entries": self.entry_count,
            "total_lines": self.total_lines,
            "sample": [
                {"address": entry.address, "comment": entry.comment, "tail": entry.tail}
                for entry in items
            ],
        }


@dataclass
class MessageEntry:
    address: str
    message_number: int
    raw: str


@dataclass
class IoModule:
    kind: str
    base: int
    raw: str


@dataclass
class IoChannel:
    channel: int
    modules: list[IoModule]


@dataclass
class Usage:
    address: str
    role: str
    mnemonic: str
    subprogram: int | None
    network: str
    network_number: int
    line_number: int
    symbol: str
    comment: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "role": self.role,
            "mnemonic": self.mnemonic,
            "subprogram": self.subprogram,
            "network": self.network,
            "line": self.line_number,
            "symbol": self.symbol,
            "comment": self.comment,
        }


@dataclass
class Program:
    path: str
    encoding: str
    sha256: str
    size: int
    params: dict[str, str]
    title: dict[str, str]
    sections: list[dict[str, Any]]
    main: Subprogram
    subprograms: list[Subprogram]
    symbols: SymbolTable
    messages: list[MessageEntry]
    io: list[IoChannel]
    ladder_lines: list[str]
    footer_networks: list[Network] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)
    unknown_lines: list[tuple[int, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    parse_seconds: float = 0.0

    # -- traversal ----------------------------------------------------------
    @property
    def programs(self) -> list[Subprogram]:
        return [self.main, *self.subprograms]

    def all_networks(self) -> Iterable[Network]:
        for subprogram in self.programs:
            for network in subprogram.networks:
                yield network
        for network in self.footer_networks:
            yield network

    def find_network(self, network: int | str, subprogram: int | None = None) -> Network:
        from ..core.errors import INVALID_ARGS, EngineError

        raw = str(network).strip().upper()
        match = re.match(r"^N?(\d{1,6}):?$", raw)
        target = int(match.group(1)) if match else None
        candidates: list[Network] = []
        for sub in self.programs:
            if subprogram is not None and sub.number != subprogram:
                continue
            for candidate in sub.networks:
                if target is not None and candidate.number == target:
                    candidates.append(candidate)
                elif target is None and candidate.label.upper().rstrip(":") == raw.rstrip(":"):
                    candidates.append(candidate)
        if not candidates:
            raise EngineError(
                INVALID_ARGS,
                f"network {network} not found" + (f" in P{subprogram}" if subprogram is not None else ""),
                hint="Use list_networks to find the network number.",
            )
        if len(candidates) > 1:
            raise EngineError(
                INVALID_ARGS,
                f"network {network} exists in several subprograms: "
                + ", ".join(str(c.subprogram_number) for c in candidates),
                hint="Pass `program` to select one subprogram.",
            )
        return candidates[0]

    def render_ladder(self) -> str:
        """Exact text of the ladder body as parsed (raw lines joined)."""
        return "\n".join(self.ladder_lines)

    # -- summaries ----------------------------------------------------------
    def to_summary(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "encoding": self.encoding,
            "sha256": self.sha256,
            "size": self.size,
            "pmc_type": self.params.get("4"),
            "title": self.title,
            "networks": sum(len(sub.networks) for sub in self.programs) + len(self.footer_networks),
            "subprograms": len(self.subprograms),
            "symbols": len(self.symbols.entries),
            "messages": len(self.messages),
            "io_channels": len(self.io),
            "unknown_lines": len(self.unknown_lines),
            "parse_seconds": round(self.parse_seconds, 3),
            "warnings": self.warnings,
        }
