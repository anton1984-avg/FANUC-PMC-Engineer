"""Embedded FANUC PMC knowledge for the ladder engineer.

Sourced from the FANUC parameter/PMC programming manuals studied for the
reference machine:

* B-64513EN/04  — PMC PROGRAMMING MANUAL (Series 0i-F / 30i-B / 31i-B / 32i-B / 35i-B)
* B-64393EN/02  — PMC PROGRAMMING MANUAL (Series 0i-D / 0i Mate-D)
* B-64610EN/01  — PARAMETER MANUAL (Series 0i-F)
* B-61863        — PMC programming manual (legacy PA1/SA1/SB7/NB…)

This module is pure data + lookups; it does not parse or modify any file.
"""

from __future__ import annotations

from typing import Any

from .address_analyzer.addresses import parse_address

BASIC_INSTRUCTIONS = [
    "RD", "RD.NOT", "WRT", "WRT.NOT", "AND", "AND.NOT", "OR", "OR.NOT",
    "RD.STK", "RD.NOT.STK", "AND.STK", "OR.STK", "SET", "RST",
    "RDPT", "ANDPT", "ORPT", "RDPT.STK", "RDNT", "ANDNT", "ORNT", "RDNT.STK",
    "PUSH", "POP",
]

# Functional instruction SUB numbers -> name (B-64513EN §2.1.8). This is the
# important/ladder-relevant subset; the full catalog is larger.
FUNCTIONAL_INSTRUCTIONS: dict[int, str] = {
    # program structure
    1: "END1 (end of 1st-level program)", 2: "END2", 48: "END3", 64: "END (end of ladder)",
    65: "CALL (conditional subprogram call)", 66: "CALLU (unconditional call)",
    71: "SP (subprogram)", 72: "SPE (end of subprogram)",
    # timer / counter
    3: "TMR (on-delay timer)", 24: "TMRB (fixed on-delay timer)", 77: "TMRBF (fixed off-delay timer)",
    54: "TMRC (on-delay timer)", 221: "TMRST (stop watch 1ms)", 222: "TMRSS (stop watch 1s)",
    5: "CTR (counter)", 56: "CTRB (fixed counter)", 55: "CTRC (counter)", 223: "CTRD (4-byte counter)",
    # data transfer
    43: "MOVB (1-byte move)", 44: "MOVW (2-byte move)", 47: "MOVD (4-byte move)",
    45: "MOVN (N-byte move)", 8: "MOVE (move after AND)", 28: "MOVOR (move after OR)",
    35: "XMOVB (index-modified binary move)", 18: "XMOV (index-modified move)", 224: "MOVBT (bit move)",
    34: "DSCHB (binary search)", 17: "DSCH (data search)",
    455: "SETB (1-byte set)", 456: "SETW (2-byte set)", 457: "SETD (4-byte set)",
    225: "SETNB", 226: "SETNW", 227: "SETND",
    228: "XCHGB (1-byte exchange)", 229: "XCHGW", 230: "XCHGD",
    231: "SWAPW (2-byte swap)", 232: "SWAPD (4-byte swap)",
    # comparison / bit
    32: "COMPB (binary compare)", 15: "COMP (compare)", 16: "COIN (coincidence)",
    200: "EQB (= 1 byte)", 201: "EQW", 202: "EQD", 203: "NEB", 204: "NEW", 205: "NED",
    206: "GTB", 207: "GTW", 208: "GTD", 209: "LTB", 210: "LTW", 211: "LTD",
    212: "GEB", 213: "GEW", 214: "GED", 215: "LEB", 216: "LEW", 217: "LED",
    218: "RNGB (range 1B)", 219: "RNGW", 220: "RNGD",
    57: "DIFU (rising edge)", 58: "DIFD (falling edge)",
    59: "EOR (exclusive OR)", 60: "AND (logical AND)", 61: "OR (logical OR)", 62: "NOT (logical NOT)",
    11: "PARI (parity)", 33: "SFT (shift register)",
    # code conversion
    7: "COD (code conversion)", 27: "CODB (binary code conversion)", 14: "DCNV (data conversion)",
    31: "DCNVB (extended data conversion)", 4: "DEC (decoding)", 25: "DECB (binary decoding, M/T)",
    313: "TBCDB (binary->BCD 1B)", 314: "TBCDW", 315: "TBCDD",
    316: "FBCDB (BCD->binary 1B)", 317: "FBCDW", 318: "FBCDD",
    388: "BTOW (1B->2B signed)", 389: "BTOD (1B->4B)", 390: "WTOB", 391: "WTOD", 392: "DTOB", 393: "DTOW",
    # arithmetic
    19: "ADD", 20: "SUB (subtraction)", 21: "MUL", 22: "DIV",
    36: "ADDB (1-byte add)", 37: "SUBB (1-byte sub)", 38: "MULB", 39: "DIVB",
    # rotation
    6: "ROT (rotation)", 26: "ROTB (binary rotation)",
    # CNC control / message / macro window
    49: "DISP (message display)", 41: "DISPB (message display)", 29: "COME (common line control end)",
    42: "EXIN (external data input)", 51: "WINDR (CNC window read)", 52: "WINDW (CNC window write)",
    53: "AXCTL (PMC axis control)", 50: "PSGNL (position signal)", 63: "PSGN2 (position signal)",
    98: "MMCWR (MMC window read)", 99: "MMCWW (MMC window write)",
    398: "MTOL (macro variable -> double real)", 399: "LTOM (double real -> macro variable)",
}

# Address ranges by PMC family. Ranges are byte/word numbers (for bit addresses
# the byte number is compared). Source: B-64513EN §2.1.6/§2.2, B-64393EN §2.1.5.
ADDRESS_RANGES: dict[str, dict[str, tuple[int, int]]] = {
    "0i-F PMC/L": {
        "X": (0, 127), "Y": (0, 127),
        "F": (0, 1767), "G": (0, 1767),
        "R": (0, 1499), "E": (0, 9999),
        "A": (0, 9249), "T": (0, 9079), "C": (0, 5039),
        "K": (0, 999), "D": (0, 2999), "L": (1, 9999), "P": (1, 512),
    },
    "0i-D PMC": {
        "X": (0, 1127), "Y": (0, 1127),
        "F": (0, 9767), "G": (0, 9767),
        "R": (0, 7999), "E": (0, 9999),
        "A": (0, 9249), "T": (0, 9499), "C": (0, 5199),
        "K": (0, 999), "D": (0, 9999), "L": (1, 9999), "P": (1, 5000),
    },
    "0i-D PMC/L": {
        "X": (0, 127), "Y": (0, 127),
        "F": (0, 1767), "G": (0, 1767),
        "R": (0, 1499), "E": (0, 9999),
        "A": (0, 9249), "T": (0, 79), "C": (0, 79),
        "K": (0, 999), "D": (0, 2999), "L": (1, 9999), "P": (1, 512),
    },
    "legacy PMC": {
        "X": (0, 127), "Y": (0, 127),
        "F": (0, 767), "G": (0, 767),
        "R": (0, 1499), "K": (0, 99), "D": (0, 2999),
        "T": (0, 79), "C": (0, 79), "P": (1, 512), "L": (1, 9999),
    },
}

FIXED_X_SIGNALS: dict[str, str] = {
    "SKIP": "X4.7",
    "*ESP (machine group 1)": "X8.4",
    "*ESP (machine group 2)": "X8.0",
    "*ESP (machine group 3)": "X8.1",
    "*DEC1": "X9.0", "*DEC2": "X9.1", "*DEC3": "X9.2", "*DEC4": "X9.3",
    "*DEC5": "X9.4", "*DEC6": "X9.5", "*DEC7": "X9.6", "*DEC8": "X9.7",
}

SYSTEM_RELAY: dict[str, str] = {
    "R9000": "ADDB/SUBB/MULB/DIVB/COMPB result: negative / zero / overflow; also error of EXIN/WINDR/WINDW",
    "R9002-R9005": "remainder of DIVB",
    "R9000-Z0": "operation result register / error output",
}

PMC_PARAMETERS: dict[str, str] = {
    "11900-11902": "multi-path PMC execution order (0-3); ER50 on duplicate/missing",
    "11905-11907": "multi-path PMC execution time % (0-100); ER51 if >100",
    "11910-11912": "I/O Link channel X/Y addresses (ER52 on duplicate)",
    "11915-11917": "I/O Link second block (dual assignment)",
    "11920-11929": "NC-PMC F/G interface assignment (ER54 on duplicate)",
    "11930": "ladder level-1 execution cycle (4/8 ms; ER55)",
    "11931#1 M16": "max external messages: 0->4, 1->16",
    "11931#5 LDV": "ladder dividing function",
    "11931#7 NMC": "auto-clear PMC nonvolatile on ER09",
    "11932": "PMC-to-PMC interface (ER57)",
    "11933#5 SRL": "ladder read stop/continue (0 stop, 1 continue)",
    "11936": "number of PMC paths",
    "11940-11942": "PMC memory type A/B/C/D (ER58; D10000+ needs 40KB option)",
}

MSTB_PARAMETERS: dict[str, str] = {
    "3001#7 MHI": "high-speed M/S/T/B strobe/completion",
    "3001#6 PGS": "output M/S/T/B in program check (ladder must gate by Fn290.5)",
    "3001#1 SON": "automatic start on falling/rising edge of ST",
    "3002#0 CHM": "DEN and M-code off on completion (high-speed)",
    "3002#2 MFD": "strobe and DEN simultaneous when block has no move",
    "3002#4 IOV": "invert override signal logic",
    "3003": "interlock signals (ITL/ITX/DIT/DAU/DEC)",
    "3004": "*BSL/*CSL block-start interlock, overtravel check",
    "3008#2 XSG": "reassign X addresses (needs 3012/3013/3014/3019)",
    "3010": "MF/SF/TF/BF strobe delay (4ms units)",
    "3011": "minimum FIN width (4ms units)",
    "3012/3013/3014/3019": "reassigned X addresses for skip/*DEC/PMC-axis skip/measure",
    "3030-3033": "max digits of M/S/T/B code",
}


def address_ranges(pmc_type: str | None) -> dict[str, tuple[int, int]] | None:
    if not pmc_type:
        return None
    name = pmc_type.strip().lower()
    if "0i-f" in name:
        return ADDRESS_RANGES["0i-F PMC/L"]
    if "0i-d" in name or "0i mate-d" in name:
        if "pmc/l" in name or "mate-d" in name:
            return ADDRESS_RANGES["0i-D PMC/L"]
        return ADDRESS_RANGES["0i-D PMC"]
    return None


def instruction_name(sub_no: int) -> str | None:
    return FUNCTIONAL_INSTRUCTIONS.get(sub_no)


def address_in_range(pmc_type: str | None, address: str) -> tuple[bool, str]:
    """Check one address against the PMC type's address ranges."""
    ranges = address_ranges(pmc_type)
    if ranges is None:
        return True, "unknown PMC type; range not checked"
    parsed = parse_address(address)
    if parsed is None:
        return True, "not an address"
    limit = ranges.get(parsed.prefix)
    if limit is None:
        return True, f"{parsed.prefix} address not defined for this PMC type"
    low, high = limit
    if low <= parsed.number <= high:
        return True, f"{parsed.prefix}{parsed.number} within {low}..{high}"
    return False, f"{parsed.prefix}{parsed.number} outside {parsed.prefix}{low}..{high}"


def reference_payload() -> dict[str, Any]:
    """Full embedded reference, used by the pmc_reference tool."""
    return {
        "basic_instructions": BASIC_INSTRUCTIONS,
        "functional_instructions": [
            {"sub": sub, "name": name} for sub, name in sorted(FUNCTIONAL_INSTRUCTIONS.items())
        ],
        "address_ranges": {
            name: {kind: [low, high] for kind, (low, high) in ranges.items()}
            for name, ranges in ADDRESS_RANGES.items()
        },
        "fixed_x_signals": FIXED_X_SIGNALS,
        "system_relay": SYSTEM_RELAY,
        "pmc_parameters": PMC_PARAMETERS,
        "mstb_parameters": MSTB_PARAMETERS,
    }
