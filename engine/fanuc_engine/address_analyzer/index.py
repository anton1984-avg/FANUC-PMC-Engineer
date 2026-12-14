"""Address usage index built from a parsed ladder program.

Every occurrence of an address is kept with its subprogram, network, line,
instruction and role. The index is the basis for ``search_address``,
``find_coil_references``, ``trace_signal`` and the free-address analysis.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..ladder_ir.model import Network, Program, SymbolTable, Usage
from .addresses import Address, parse_address


@dataclass
class AddressIndex:
    program: Program
    usages: dict[str, list[Usage]] = field(default_factory=lambda: defaultdict(list))
    symbol_table: SymbolTable | None = None
    operand_without_address: int = 0

    # -- construction -------------------------------------------------------
    @classmethod
    def build(cls, program: Program) -> "AddressIndex":
        index = cls(program=program, symbol_table=program.symbols)
        for subprogram in program.programs:
            for network in subprogram.networks:
                index._scan_network(network, subprogram.number)
        return index

    def _scan_network(self, network: Network, subprogram: int | None) -> None:
        for instruction in network.instructions:
            if instruction.role in ("read", "write"):
                address = parse_address(instruction.operand)
                if address is None:
                    if instruction.operand:
                        self.operand_without_address += 1
                    continue
                self._add(address, "read" if instruction.role == "read" else "write", instruction, network, subprogram)
            for extra in instruction.extra:
                address = parse_address(extra.value)
                if address is not None:
                    self._add(address, "operand", instruction, network, subprogram, symbol=extra.symbol, comment=extra.comment)

    def _add(
        self,
        address: Address,
        role: str,
        instruction: Any,
        network: Network,
        subprogram: int | None,
        symbol: str | None = None,
        comment: str | None = None,
    ) -> None:
        self.usages[address.text].append(
            Usage(
                address=address.text,
                role=role,
                mnemonic=instruction.mnemonic,
                subprogram=subprogram,
                network=network.label,
                network_number=network.number,
                line_number=instruction.line_number,
                symbol=symbol if symbol is not None else instruction.symbol,
                comment=comment if comment is not None else instruction.comment,
            )
        )

    # -- queries ------------------------------------------------------------
    def of(self, address: str) -> list[Usage]:
        return list(self.usages.get(address, []))

    def readers(self, address: str) -> list[Usage]:
        return [usage for usage in self.usages.get(address, []) if usage.role == "read"]

    def writers(self, address: str) -> list[Usage]:
        return [usage for usage in self.usages.get(address, []) if usage.role == "write"]

    def search(self, address: str, mode: str = "exact") -> list[Usage]:
        parsed = parse_address(address)
        if parsed is None:
            return []
        if mode == "prefix":
            if parsed.bit is not None:
                parsed = parsed.byte
            key = parsed.key
            results: list[Usage] = []
            for candidate, usages in self.usages.items():
                candidate_address = parse_address(candidate)
                if candidate_address and candidate_address.key == key:
                    results.extend(usages)
            return results
        return list(self.usages.get(parsed.text, []))

    def allocated_addresses(self) -> set[str]:
        if self.symbol_table is None:
            return set()
        return set(self.symbol_table.entries)

    def all_addresses(self) -> set[str]:
        return set(self.usages)

    def address_fields(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for address in self.usages:
            parsed = parse_address(address)
            if parsed:
                counts[parsed.prefix] += 1
        return dict(sorted(counts.items()))

    def summary(self) -> dict[str, Any]:
        readers = sum(1 for usages in self.usages.values() for usage in usages if usage.role == "read")
        writers = sum(1 for usages in self.usages.values() for usage in usages if usage.role == "write")
        operands = sum(1 for usages in self.usages.values() for usage in usages if usage.role == "operand")
        return {
            "distinct_addresses": len(self.usages),
            "read_usages": readers,
            "write_usages": writers,
            "operand_usages": operands,
            "operands_without_address": self.operand_without_address,
            "fields": self.address_fields(),
            "symbol_table_addresses": len(self.symbol_table.entries) if self.symbol_table else 0,
        }

    def iter_usages(self) -> Iterable[Usage]:
        for usages in self.usages.values():
            yield from usages
