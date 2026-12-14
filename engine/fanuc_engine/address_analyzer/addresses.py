"""PMC address syntax and classification.

FANUC PMC operands are ``<prefix><number>`` or ``<prefix><number>.<bit>`` where
the bit is 0-7. The engine normalises the number (the symbol tables zero-pad to
four digits, the ladder text does not) so matching is independent of padding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# FANUC PMC addresses use a single-letter area prefix (X, Y, R, K, E, D, F, G,
# A, T, C, M, B, S). Multi-letter tokens such as TMB340 are symbols, not
# addresses, and must never be treated as one.
ADDRESS_RE = re.compile(r"^([A-Z])(\d{1,5})(?:\.(\d))?$")

# Operand prefixes that look like addresses but are program/label references.
NON_ADDRESS_PREFIXES = frozenset({"P", "L"})

AREA_INFO: dict[str, dict[str, Any]] = {
    "X": {"area": "physical_input", "description": "Physical input to the PMC (machine side)."},
    "Y": {"area": "physical_output", "description": "Physical output from the PMC (machine side)."},
    "R": {"area": "internal_relay", "description": "Internal relay (PMC memory, not physical)."},
    "K": {"area": "keep_relay", "description": "Keep relay (non-volatile PMC memory)."},
    "E": {"area": "timer_counter", "description": "Timer/counter area used by TMR/TMRB/CTRB."},
    "D": {"area": "data_table", "description": "PMC data table / parameter area."},
    "F": {"area": "cnc_to_pmc", "description": "CNC -> PMC interface signal."},
    "G": {"area": "pmc_to_cnc", "description": "PMC -> CNC interface signal."},
    "A": {"area": "message", "description": "PMC message display area."},
    "T": {"area": "timer", "description": "Timer number area."},
    "C": {"area": "counter", "description": "Counter number area."},
    "M": {"area": "macro", "description": "Macro variable area."},
    "B": {"area": "byte", "description": "Byte address area."},
    "S": {"area": "sequence", "description": "Sequence/step area."},
}


@dataclass(frozen=True)
class Address:
    prefix: str
    number: int
    bit: int | None

    @property
    def key(self) -> str:
        """Canonical match key: prefix + number, no zero padding."""
        return f"{self.prefix}{self.number}"

    @property
    def text(self) -> str:
        if self.bit is None:
            return self.key
        return f"{self.key}.{self.bit}"

    @property
    def byte(self) -> "Address":
        return Address(self.prefix, self.number, None)

    @property
    def area(self) -> str:
        return AREA_INFO.get(self.prefix, {}).get("area", "unclassified")

    @property
    def description(self) -> str:
        return AREA_INFO.get(self.prefix, {}).get("description", "Unknown PMC address area.")

    @property
    def is_physical(self) -> bool:
        return self.prefix in {"X", "Y"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "prefix": self.prefix,
            "number": self.number,
            "bit": self.bit,
            "area": self.area,
            "description": self.description,
        }


def parse_address(text: str) -> Address | None:
    """Parse ``R5310.4`` / ``X19.5`` / ``K71`` into an :class:`Address`.

    Returns ``None`` for program references (``P2500``), labels (``L0002``),
    plain numeric operands, and malformed input.
    """
    if not text:
        return None
    match = ADDRESS_RE.match(text.strip())
    if not match:
        return None
    prefix = match.group(1)
    if prefix in NON_ADDRESS_PREFIXES:
        return None
    number = int(match.group(2))
    bit = int(match.group(3)) if match.group(3) is not None else None
    if bit is not None and not 0 <= bit <= 7:
        return None
    return Address(prefix, number, bit)


def extract_address(text: str) -> str | None:
    address = parse_address(text)
    return address.text if address else None


def normalize(text: str) -> str:
    """Normalised key for matching; unknown text is returned stripped."""
    address = parse_address(text)
    return address.text if address else text.strip().upper()
