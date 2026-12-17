"""Read-only FANUC PMC reference tool backed by the embedded knowledge module."""

from __future__ import annotations

from typing import Any, TYPE_CHECKING

from .. import knowledge
from ..core.errors import INVALID_ARGS, EngineError
from .spec import ToolResult

if TYPE_CHECKING:  # pragma: no cover
    from .handlers import CallContext

TOPICS = {
    "basic": "basic_instructions",
    "functions": "functional_instructions",
    "addresses": "address_ranges",
    "signals": "fixed_x_signals",
    "system_relay": "system_relay",
    "pmc_params": "pmc_parameters",
    "mstb_params": "mstb_parameters",
}


def _opt(args: dict[str, Any], key: str) -> str | None:
    value = args.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _int_opt(args: dict[str, Any], key: str) -> int | None:
    value = args.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise EngineError(INVALID_ARGS, f"`{key}` must be an integer")
    return value


def tool_pmc_reference(args: dict[str, Any], ctx: "CallContext") -> ToolResult:
    sub = _int_opt(args, "sub")
    address = _opt(args, "address")
    pmc_type = _opt(args, "pmc_type")
    topic = _opt(args, "topic")
    payload: dict[str, Any] = {}
    summary_parts: list[str] = []

    if sub is not None:
        name = knowledge.instruction_name(sub)
        payload["instruction"] = {"sub": sub, "name": name}
        summary_parts.append(f"SUB {sub}: {name or 'not found in the reference subset'}")
    if address is not None:
        ok, reason = knowledge.address_in_range(pmc_type, address)
        payload["address_check"] = {"address": address, "pmc_type": pmc_type, "ok": ok, "reason": reason}
        summary_parts.append(reason)
    if pmc_type is not None and address is None and topic is None:
        ranges = knowledge.address_ranges(pmc_type)
        payload["address_ranges"] = ranges
        summary_parts.append(f"address ranges for {pmc_type}: {'known' if ranges else 'unknown type'}")
    if topic is not None:
        key = TOPICS.get(topic)
        if key is None:
            raise EngineError(INVALID_ARGS, f"unknown topic {topic!r}", details={"topics": sorted(TOPICS)})
        payload["topic"] = topic
        payload[key] = knowledge.reference_payload()[key]
        summary_parts.append(f"reference topic: {topic}")
    if not summary_parts:
        payload.update(knowledge.reference_payload())
        summary_parts.append("full PMC reference (basic instructions, SUB catalog, address ranges, signals, parameters)")
    return ToolResult(summary=" ".join(summary_parts), data=payload)


HANDLERS = {
    "pmc_reference": tool_pmc_reference,
}
