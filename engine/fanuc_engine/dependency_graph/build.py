"""Dependency graph of PMC addresses.

Granularity is deliberately the network, not the boolean expression: within one
network every read address (contact / input) contributes to every written
address (coil / SET / RST). That is exact for the ladder's data flow and does
not pretend to evaluate the boolean logic. Instructions the engine does not
interpret (special SUB functions) are excluded from the graph and counted.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from ..ladder_ir.model import Program
from ..address_analyzer.index import AddressIndex

MAX_EDGES = 200_000


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    subprogram: int | None
    network: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source,
            "to": self.target,
            "subprogram": self.subprogram,
            "network": self.network,
            "line": self.line,
        }


@dataclass
class DependencyGraph:
    edges: list[Edge]
    by_source: dict[str, list[Edge]]
    by_target: dict[str, list[Edge]]
    truncated: bool
    unknown_instructions: int

    @classmethod
    def build(cls, program: Program, index: AddressIndex | None = None) -> "DependencyGraph":
        index = index or AddressIndex.build(program)
        edges: list[Edge] = []
        truncated = False
        unknown = 0
        for subprogram in program.programs:
            for network in subprogram.networks:
                reads = list(dict.fromkeys(network.read_addresses))
                writes = list(dict.fromkeys(network.write_addresses))
                for instruction in network.instructions:
                    if not instruction.recognized and instruction.mnemonic != "SUB":
                        unknown += 1
                if not reads or not writes:
                    continue
                for source in reads:
                    for target in writes:
                        if source == target:
                            # A latch reading and writing the same coil is not a
                            # dependency edge; skip the self-loop noise.
                            continue
                        if len(edges) >= MAX_EDGES:
                            truncated = True
                            break
                        edges.append(
                            Edge(
                                source=source,
                                target=target,
                                subprogram=subprogram.number,
                                network=network.label,
                                line=network.line_number,
                            )
                        )
                    if truncated:
                        break
        by_source: dict[str, list[Edge]] = defaultdict(list)
        by_target: dict[str, list[Edge]] = defaultdict(list)
        for edge in edges:
            by_source[edge.source].append(edge)
            by_target[edge.target].append(edge)
        return cls(
            edges=edges,
            by_source=by_source,
            by_target=by_target,
            truncated=truncated,
            unknown_instructions=unknown,
        )

    # -- traversal ----------------------------------------------------------
    def upstream(self, address: str, depth: int = 3) -> dict[str, Any]:
        return self._walk(address, depth, direction="upstream")

    def downstream(self, address: str, depth: int = 3) -> dict[str, Any]:
        return self._walk(address, depth, direction="downstream")

    def _walk(self, address: str, depth: int, direction: str) -> dict[str, Any]:
        nodes: dict[str, int] = {address: 0}
        traversed: list[Edge] = []
        frontier = [address]
        cycles: list[list[str]] = []
        for level in range(1, depth + 1):
            next_frontier: list[str] = []
            for node in frontier:
                edges = self.by_target.get(node, []) if direction == "upstream" else self.by_source.get(node, [])
                for edge in edges[:500]:
                    traversed.append(edge)
                    other = edge.source if direction == "upstream" else edge.target
                    if other in nodes and nodes[other] < level:
                        if [other, node] not in cycles and [node, other] not in cycles:
                            cycles.append([node, other])
                        continue
                    if other not in nodes:
                        nodes[other] = level
                        next_frontier.append(other)
            if not next_frontier:
                break
            frontier = next_frontier
        return {
            "address": address,
            "direction": direction,
            "depth": depth,
            "nodes": [{"address": node, "depth": level} for node, level in nodes.items()],
            "edges": [edge.to_dict() for edge in traversed[:1000]],
            "cycles": cycles[:20],
            "truncated": len(traversed) > 1000,
        }

    # -- analysis -----------------------------------------------------------
    def multiple_writers(self, index: AddressIndex, limit: int = 50) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for address in index.usages:
            writers = index.writers(address)
            networks = {writer.network for writer in writers}
            if len(networks) > 1:
                result.append(
                    {
                        "address": address,
                        "writers": len(writers),
                        "networks": sorted(networks)[:10],
                        "subprograms": sorted(
                            {writer.subprogram for writer in writers},
                            key=lambda value: (value is None, value),
                        ),
                    }
                )
        result.sort(key=lambda item: item["writers"], reverse=True)
        return result[:limit]

    def summary(self, index: AddressIndex) -> dict[str, Any]:
        read_not_written = [
            address for address in index.usages if not index.writers(address) and index.readers(address)
        ]
        written_not_read = [
            address for address in index.usages if index.writers(address) and not index.readers(address)
        ]
        return {
            "nodes": len(index.usages),
            "edges": len(self.edges),
            "truncated": self.truncated,
            "unknown_instructions": self.unknown_instructions,
            "multiple_writers": len(self.multiple_writers(index, limit=10_000)),
            "read_not_written": len(read_not_written),
            "written_not_read_in_ladder": len(written_not_read),
            "read_not_written_sample": read_not_written[:20],
            "written_not_read_sample": written_not_read[:20],
            "note": (
                "`written_not_read_in_ladder` often means a physical output or a CNC interface "
                "signal consumed outside this ladder, not a dead write."
            ),
        }
