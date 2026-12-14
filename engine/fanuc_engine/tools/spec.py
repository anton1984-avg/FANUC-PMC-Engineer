"""Tool specification types and catalog projection."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .. import __version__

READY = "ready"
PLANNED = "planned"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    stage: int
    status: str
    handler_name: str | None = None
    timeout_ms: int = 120_000
    notes: str = ""

    def catalog_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "timeout_ms": self.timeout_ms,
            "stage": self.stage,
            "status": self.status,
        }
        if self.notes:
            entry["notes"] = self.notes
        return entry


@dataclass
class ToolResult:
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


Handler = Callable[[dict[str, Any], Any], ToolResult]


def build_catalog(specs: list[ToolSpec], *, include_planned: bool = True) -> dict[str, Any]:
    tools = [spec.catalog_entry() for spec in specs if include_planned or spec.status == READY]
    return {
        "schema": 1,
        "engine": "fanuc-pmc-engineer",
        "engine_version": __version__,
        "tools": tools,
    }
