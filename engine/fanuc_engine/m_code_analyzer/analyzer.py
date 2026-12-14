"""Derive how M codes are decoded and finished in a real PMC program.

The DECB (SUB 25) parameter is a **format specification**, not a bit count.
Verified on the reference machine (LADDER-III 2024, 31i-A):

* ``0001`` / ``0002`` / ``0004`` - base formats: 1/2/4 code bytes, 8 numbers
  per byte (8/16/32 numbers in total);
* ``0nn1`` / ``0nn2`` / ``0nn4`` with ``nn`` = 02..99 - extended formats:
  ``8*nn`` code bytes are decoded, i.e. ``64*nn`` M numbers. ``0904`` decodes
  576 numbers (M0..M575), ``0124`` decodes 768 numbers (M800..M1567 when the
  offset is 800).

Anything outside the union of a path's ranges is a **dead zone** (for the
reference machine M576..M799): the CNC sends the code, no bit appears and the
M function waits forever. The analyzer therefore exposes explicit ranges and
never treats a code as usable just because a symbol exists.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..address_analyzer.addresses import parse_address
from ..address_analyzer.index import AddressIndex
from ..ladder_ir.model import Program, Usage

SUB_DECB = 25
M_SYMBOL = re.compile(r"^M(\d{3,4})#(\d)$")
FIN_NAME = re.compile(r"^(FI_M|FINE)#(\d)$")


def decode_parameter(value: str) -> dict[str, Any] | None:
    """Interpret a DECB format-specification parameter.

    Vendor layout is ``0 nn x``: ``nn`` selects the number of decoded numbers
    (``64*nn``), ``x`` is the code width (1/2/4 bytes). The station export
    prints the word with leading zeros stripped, and it also writes the width
    zero-padded (``...04``) when nn is a single digit - ``904`` means
    ``nn=09, width=4`` (M0..M575), while ``124`` means ``nn=12, width=4``
    (M800..M1567 with offset 800). Both examples are verified on the reference
    machine and are the acceptance basis for this module.

    ``nn`` 00/01 decodes 8 numbers (base format ``0001/0002/0004``).
    """
    text = str(value).strip()
    if not text.isdigit():
        return None
    padded = text.zfill(4)
    if padded[-2:] in ("01", "02", "04"):
        width = int(padded[-2:])
        prefix = padded[:-2]
    else:
        width = int(padded[-1])
        prefix = padded[:-1]
    if width not in (1, 2, 4):
        return None
    nn = int(prefix or "0")
    if nn > 99:
        return None
    if nn in (0, 1):
        return {"parameter": text, "format": f"base-{width}", "count": 8, "bytes": width, "nn": nn}
    if nn < 2:
        return None
    return {
        "parameter": text,
        "format": f"extended-{width}",
        "count": 64 * nn,
        "bytes": 8 * nn,
        "nn": nn,
    }


@dataclass
class DecodeBlock:
    path: int
    parameter: str
    count: int
    source: str
    offset: int
    destination: str
    subprogram: int | None
    subprogram_name: str
    network: str
    line: int

    @property
    def base(self) -> int:
        return int(self.destination[1:])

    @property
    def start(self) -> int:
        return self.offset

    @property
    def end(self) -> int:
        return self.offset + self.count - 1

    def contains(self, m_code: int) -> bool:
        return self.start <= m_code <= self.end

    def address_for(self, m_code: int) -> str | None:
        if not self.contains(m_code):
            return None
        index = m_code - self.offset
        return f"R{self.base + index // 8}.{index % 8}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "parameter": self.parameter,
            "count": self.count,
            "range": [self.start, self.end],
            "source": self.source,
            "offset": self.offset,
            "destination": self.destination,
            "subprogram": self.subprogram,
            "subprogram_name": self.subprogram_name,
            "network": self.network,
            "line": self.line,
        }


@dataclass
class MCodeEntry:
    m_code: int
    path: int
    address: str
    symbol: str
    comment: str
    readers: list[Usage] = field(default_factory=list)
    writers: list[Usage] = field(default_factory=list)

    @property
    def used(self) -> bool:
        return bool(self.readers or self.writers)

    def to_dict(self) -> dict[str, Any]:
        return {
            "m_code": self.m_code,
            "path": self.path,
            "address": self.address,
            "symbol": self.symbol,
            "comment": self.comment,
            "used": self.used,
            "readers": len(self.readers),
            "writers": len(self.writers),
            "first_reader": self.readers[0].network if self.readers else None,
        }


class MCodeAnalyzer:
    def __init__(self, program: Program, index: AddressIndex) -> None:
        self.program = program
        self.index = index
        self.blocks: list[DecodeBlock] = []
        self.entries: dict[tuple[int, int], MCodeEntry] = {}
        self.conflicts: list[dict[str, Any]] = []
        self.fin: dict[int, dict[str, Any]] = {}

    # -- construction -------------------------------------------------------
    @classmethod
    def build(cls, program: Program, index: AddressIndex | None = None) -> "MCodeAnalyzer":
        analyzer = cls(program, index or AddressIndex.build(program))
        analyzer._scan_blocks()
        analyzer._scan_symbols()
        analyzer._scan_fin()
        analyzer._cross_check()
        return analyzer

    def _scan_blocks(self) -> None:
        for subprogram in self.program.programs:
            for network in subprogram.networks:
                for instruction in network.instructions:
                    if instruction.mnemonic != "SUB" or instruction.sub_code != SUB_DECB:
                        continue
                    values = [extra.value for extra in instruction.extra]
                    if len(values) != 4:
                        continue
                    parameter, source, offset, destination = values
                    decoded = decode_parameter(parameter)
                    if decoded is None or not offset.isdigit() or parse_address(destination) is None:
                        self.conflicts.append(
                            {
                                "kind": "unsupported_decb_format",
                                "parameter": parameter,
                                "network": network.label,
                                "subprogram": subprogram.number,
                            }
                        )
                        continue
                    digits = source.upper()[1:] if source.upper().startswith("F") else ""
                    if not digits.isdigit():
                        continue
                    # M-code data lives at F(base+10): F10 (path 1), F1010 (path 2),
                    # F2010 (path 3), F3010 (path 4).
                    if digits == "10":
                        base = 0
                    elif digits.endswith("10"):
                        base = int(digits) - 10
                    else:
                        continue
                    self.blocks.append(
                        DecodeBlock(
                            path=base // 1000 + 1,
                            parameter=parameter,
                            count=int(decoded["count"]),
                            source=source,
                            offset=int(offset),
                            destination=destination.upper(),
                            subprogram=subprogram.number,
                            subprogram_name=subprogram.name,
                            network=network.label,
                            line=instruction.line_number,
                        )
                    )

    def _scan_symbols(self) -> None:
        for address, entry in self.program.symbols.entries.items():
            candidates = [entry.tail, entry.comment.split(" ")[0] if entry.comment else ""]
            for candidate in candidates:
                match = M_SYMBOL.match(candidate.strip().upper())
                if not match:
                    continue
                m_code = int(match.group(1))
                path = int(match.group(2))
                if (m_code, path) in self.entries:
                    self.conflicts.append(
                        {
                            "kind": "duplicate_m_declaration",
                            "m_code": m_code,
                            "path": path,
                            "addresses": [self.entries[(m_code, path)].address, address],
                        }
                    )
                    continue
                self.entries[(m_code, path)] = MCodeEntry(
                    m_code=m_code,
                    path=path,
                    address=address,
                    symbol=entry.tail,
                    comment=entry.comment,
                    readers=self.index.readers(address),
                    writers=self.index.writers(address),
                )
                break

    def _scan_fin(self) -> None:
        for subprogram in self.programs_with_fin():
            match = FIN_NAME.match(subprogram.name.strip().upper())
            if not match:
                continue
            path = int(match.group(2))
            writes: list[str] = []
            for network in subprogram.networks:
                writes.extend(network.write_addresses)
            self.fin[path] = {
                "subprogram": subprogram.number,
                "name": subprogram.name,
                "kind": match.group(1),
                "networks": len(subprogram.networks),
                "writes": sorted(set(writes))[:20],
                "comment": subprogram.comment,
            }

    def programs_with_fin(self):
        for subprogram in self.program.programs:
            if FIN_NAME.match(subprogram.name.strip().upper()):
                yield subprogram

    # -- ranges -------------------------------------------------------------
    def ranges(self, path: int | None = None) -> list[dict[str, Any]]:
        by_path: dict[int, list[DecodeBlock]] = defaultdict(list)
        for block in self.blocks:
            if path is None or block.path == path:
                by_path[block.path].append(block)
        result: list[dict[str, Any]] = []
        for current_path, blocks in sorted(by_path.items()):
            merged: list[list[int]] = []
            for block in sorted(blocks, key=lambda item: item.start):
                if merged and block.start <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], block.end)
                else:
                    merged.append([block.start, block.end])
            for start, end in merged:
                result.append({"path": current_path, "start": start, "end": end})
        return result

    def dead_zones(self, path: int) -> list[dict[str, int]]:
        ranges = sorted(
            [(item["start"], item["end"]) for item in self.ranges(path)], key=lambda item: item[0]
        )
        if not ranges:
            return [{"start": 0, "end": 2047}]
        zones: list[dict[str, int]] = []
        cursor = 0
        for start, end in ranges:
            if start > cursor:
                zones.append({"start": cursor, "end": start - 1})
            cursor = max(cursor, end + 1)
        if cursor <= 2047:
            zones.append({"start": cursor, "end": 2047})
        return zones

    def address_for(self, m_code: int, path: int | None = None) -> str | None:
        for block in self.blocks:
            if path is not None and block.path != path:
                continue
            address = block.address_for(m_code)
            if address:
                return address
        return None

    def m_code_for_address(self, value: str) -> list[dict[str, Any]]:
        """Map a decoded bit address back to (M code, path, block)."""
        address = parse_address(value)
        if address is None or address.bit is None:
            return []
        absolute_bit = address.number * 8 + address.bit
        hits: list[dict[str, Any]] = []
        for block in self.blocks:
            start_bit = block.base * 8
            end_bit = start_bit + block.count - 1
            if start_bit <= absolute_bit <= end_bit:
                hits.append(
                    {
                        "m_code": block.offset + (absolute_bit - start_bit),
                        "path": block.path,
                        "block": block.to_dict(),
                    }
                )
        return hits

    def _cross_check(self) -> None:
        for (m_code, path), entry in self.entries.items():
            blocks = [block for block in self.blocks if block.path == path]
            matching = [block for block in blocks if block.contains(m_code)]
            if not matching:
                self.conflicts.append(
                    {
                        "kind": "declared_but_not_decoded",
                        "m_code": m_code,
                        "path": path,
                        "address": entry.address,
                        "dead_zones": self.dead_zones(path),
                    }
                )
                continue
            computed = {block.address_for(m_code) for block in matching}
            if entry.address.upper() not in {address.upper() for address in computed if address}:
                self.conflicts.append(
                    {
                        "kind": "symbol_address_mismatch",
                        "m_code": m_code,
                        "path": path,
                        "symbol_address": entry.address,
                        "decode_addresses": sorted(address for address in computed if address),
                    }
                )
        by_path: dict[int, list[DecodeBlock]] = defaultdict(list)
        for block in self.blocks:
            by_path[block.path].append(block)
        for path, blocks in by_path.items():
            for left in range(len(blocks)):
                for right in range(left + 1, len(blocks)):
                    a, b = blocks[left], blocks[right]
                    if a.start <= b.end and b.start <= a.end:
                        # Overlapping decode ranges are legal in FANUC (a code may
                        # be decoded twice); report it as information.
                        self.conflicts.append(
                            {
                                "kind": "decode_ranges_overlap",
                                "path": path,
                                "range": [max(a.start, b.start), min(a.end, b.end)],
                                "blocks": [[a.start, a.end], [b.start, b.end]],
                            }
                        )

    # -- queries ------------------------------------------------------------
    def resolve(self, m_code: int) -> dict[str, Any]:
        paths = sorted({block.path for block in self.blocks} | {entry.path for entry in self.entries.values()})
        results: list[dict[str, Any]] = []
        for path in paths:
            blocks = [block for block in self.blocks if block.path == path and block.contains(m_code)]
            entry = self.entries.get((m_code, path))
            addresses = sorted({block.address_for(m_code) for block in blocks if block.address_for(m_code)})
            address = entry.address if entry else (addresses[0] if addresses else None)
            readers = self.index.readers(address) if address else []
            writers = self.index.writers(address) if address else []
            dead = not blocks
            results.append(
                {
                    "path": path,
                    "decoded": not dead,
                    "dead_zone": dead,
                    "covered_ranges": self.ranges(path),
                    "dead_zones": self.dead_zones(path) if dead else [],
                    "declared": entry is not None,
                    "symbol": entry.symbol if entry else None,
                    "comment": entry.comment if entry else None,
                    "address": address,
                    "decode_blocks": [block.to_dict() for block in blocks],
                    "decode_addresses": addresses,
                    "readers": len(readers),
                    "writers": len(writers),
                    "reader_networks": [usage.network for usage in readers[:10]],
                    "writer_networks": [usage.network for usage in writers[:10]],
                    "fin": self.fin.get(path),
                }
            )
        return {
            "m_code": m_code,
            "paths": results,
            "decoded_any_path": any(item["decoded"] for item in results),
            "conflicts": [
                conflict for conflict in self.conflicts if conflict.get("m_code") == m_code
            ],
        }

    def suggest_free(self, count: int = 10) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        declared = {entry.address.upper() for entry in self.entries.values()}
        for block in sorted(self.blocks, key=lambda item: (item.path, item.start)):
            for m in range(block.start, block.end + 1):
                if len(candidates) >= count:
                    return candidates
                if (m, block.path) in self.entries:
                    continue
                address = block.address_for(m)
                if address is None or address.upper() in declared:
                    continue
                if self.index.readers(address) or self.index.writers(address):
                    continue
                candidates.append(
                    {
                        "m_code": m,
                        "path": block.path,
                        "address": address,
                        "evidence": "decoded_unused",
                        "reasons": [
                            f"inside DECB range M{block.start}..M{block.end} "
                            f"(parameter {block.parameter}, {block.source})",
                            "no symbol-table entry",
                            "no reader or writer in the ladder",
                        ],
                        "fin": self.fin.get(block.path),
                    }
                )
        return candidates

    def summary(self, limit: int = 100) -> dict[str, Any]:
        entries = sorted(self.entries.values(), key=lambda entry: (entry.m_code, entry.path))
        used = [entry for entry in entries if entry.used]
        unused = [entry for entry in entries if not entry.used]
        return {
            "decode_blocks": [block.to_dict() for block in self.blocks],
            "paths": sorted({block.path for block in self.blocks}),
            "decoded_ranges": self.ranges(),
            "dead_zones": {
                str(path): self.dead_zones(path)
                for path in sorted({block.path for block in self.blocks})
            },
            "fin": self.fin,
            "declared_m_codes": len(entries),
            "used_m_codes": len(used),
            "declared_but_unused": len(unused),
            "unlabeled_used": self._count_unlabeled_used(),
            "conflicts": self.conflicts[:50],
            "conflict_count": len(self.conflicts),
            "entries": [entry.to_dict() for entry in entries[:limit]],
            "entries_truncated": len(entries) > limit,
        }

    def _count_unlabeled_used(self) -> int:
        declared = {entry.address.upper() for entry in self.entries.values()}
        count = 0
        for block in self.blocks:
            for m in range(block.start, block.end + 1):
                address = block.address_for(m)
                if address and address.upper() not in declared and self.index.readers(address):
                    count += 1
        return count


def message_map(program: Program) -> dict[str, int]:
    """Map normalized A-address -> message number from %@4."""
    result: dict[str, int] = {}
    for entry in program.messages:
        address = parse_address(entry.address)
        if address is None:
            continue
        result[address.text] = entry.message_number
    return result


def classify_message(number: int) -> str:
    """FANUC: 0001..1999 = alarm (stops the machine), 2000..9999 = message."""
    if 1 <= number <= 1999:
        return "alarm"
    if 2000 <= number <= 9999:
        return "operator_message"
    return "unknown"
