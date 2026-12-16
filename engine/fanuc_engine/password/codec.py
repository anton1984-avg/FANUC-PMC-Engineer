"""Password block codec for FANUC PMC images.

The layout of the protected area is type-specific; this module only implements
the linear code described in the verified method:

* the stored block is ``base XOR sum(bit[j][b] ? V[j][b] : 0)`` over GF(2);
* each of the 8 password characters contributes 7 bits ``ord(ch) ^ 0x30``;
* the mapping 56 -> 128 bits is injective, so reading is a linear solve, not a
  brute-force search.

A basis is never guessed: it must be calibrated once for a PMC type (57
compiles, documented procedure) and stored as JSON.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MASK = 0x30
BLOCK_BYTES = 16
CHARS = 8
BITS_PER_CHAR = 7
VARIABLES = CHARS * BITS_PER_CHAR  # 56

NO_PW_BLOCK = bytes.fromhex(
    "47960aa0269b008672f16dc741e17bfd"
    "3860202b40180f00201210380f181818"
)

# Differential-XOR mask for the "view+edit" (0x22C) slot of the 0i family.
# Independent, self-contained decoder recovered from Viktor's open-source
# "Corrector" tool and cross-checked on the reference images. It is not a
# password and not the 56-vector GF(2) basis used elsewhere.
DIFF_XOR_MASK = bytes.fromhex("8c829caa86a09a868c829caa86a09a86")


def decode_edit_differential(block: bytes) -> str | None:
    """Decode the 16-byte edit slot with the verified differential-XOR mask.

    ``plain[i] = mask[i] XOR block[i] XOR (i > 0 ? block[i-1] : 0)``.
    Returns the 1..8 character password, or None when the result is not
    printable ASCII (the block belongs to another layout/type).
    """
    if len(block) != BLOCK_BYTES:
        return None
    output = bytearray(BLOCK_BYTES)
    previous = 0
    for index in range(BLOCK_BYTES):
        current = block[index]
        output[index] = DIFF_XOR_MASK[index] ^ current ^ previous
        previous = current
    text = bytes(output).decode("ascii", errors="replace")
    stripped = text.rstrip(" \x00")
    if not stripped or not all(ch in "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" for ch in stripped):
        return None
    if len(stripped) > CHARS:
        return None
    return stripped.lower()


def encode_edit_differential(password: str) -> bytes:
    """Inverse of :func:`decode_edit_differential` (used for tests/calibration)."""
    text = password.ljust(BLOCK_BYTES, " ")
    output = bytearray(BLOCK_BYTES)
    previous = 0
    for index in range(BLOCK_BYTES):
        plain = ord(text[index])
        current = DIFF_XOR_MASK[index] ^ plain ^ previous
        output[index] = current
        previous = current
    return bytes(output)


class BasisError(ValueError):
    pass


def basis_from_dict(payload: dict[str, Any]) -> dict[str, Any]:
    base_hex = str(payload.get("base", "")).replace(" ", "")
    vectors = payload.get("vectors")
    if len(base_hex) != BLOCK_BYTES * 2:
        raise BasisError("basis.base must be 16 bytes of hex")
    if not isinstance(vectors, list) or len(vectors) != VARIABLES:
        raise BasisError(f"basis.vectors must contain {VARIABLES} 16-byte vectors")
    try:
        base = bytes.fromhex(base_hex)
        parsed = [bytes.fromhex(str(item).replace(" ", "")) for item in vectors]
    except ValueError as error:
        raise BasisError(f"basis contains invalid hex: {error}") from error
    if any(len(item) != BLOCK_BYTES for item in parsed):
        raise BasisError("every basis vector must be 16 bytes")
    return {"base": base, "vectors": parsed}


def load_basis(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    payload = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise BasisError(f"{target} is not a basis JSON object")
    return basis_from_dict(payload)


def _bit(data: bytes, index: int) -> int:
    return (data[index // 8] >> (index % 8)) & 1


def _solve_gf2(vectors: list[bytes], base: bytes, block: bytes) -> list[int] | None:
    """Solve 128 equations over 56 unknowns; return the unique bit vector."""
    rows: list[list[int]] = []
    for equation in range(128):
        rhs = _bit(block, equation) ^ _bit(base, equation)
        row = [0] * VARIABLES
        for variable in range(VARIABLES):
            row[variable] = _bit(vectors[variable], equation)
        row.append(rhs)
        rows.append(row)

    pivot_rows: dict[int, int] = {}
    row_index = 0
    for column in range(VARIABLES):
        pivot = next(
            (index for index in range(row_index, 128) if rows[index][column] == 1),
            None,
        )
        if pivot is None:
            continue
        rows[row_index], rows[pivot] = rows[pivot], rows[row_index]
        for index in range(128):
            if index != row_index and rows[index][column] == 1:
                rows[index] = [left ^ right for left, right in zip(rows[index], rows[row_index])]
        pivot_rows[column] = row_index
        row_index += 1
    for index in range(128):
        if not any(rows[index][:VARIABLES]) and rows[index][VARIABLES] == 1:
            return None
    if len(pivot_rows) != VARIABLES:
        return None  # not injective for this basis; do not invent a solution
    solution = [0] * VARIABLES
    for column, row in pivot_rows.items():
        solution[column] = rows[row][VARIABLES]
    return solution


def decode_password(block: bytes, basis: dict[str, Any]) -> str | None:
    """Return the password encoded in a 16-byte slot, or None if it does not solve."""
    if len(block) != BLOCK_BYTES:
        raise BasisError("slot must be 16 bytes")
    solution = _solve_gf2(basis["vectors"], basis["base"], block)
    if solution is None:
        return None
    characters = []
    for index in range(CHARS):
        value = 0
        for bit in range(BITS_PER_CHAR):
            value |= solution[index * BITS_PER_CHAR + bit] << bit
        characters.append(chr(MASK ^ value))
    # FANUC compares passwords case-insensitively and stores short passwords
    # padded with NULs; normalise to the documented lower-case form.
    return "".join(characters).rstrip("\x00 ").lower()


def encode_password(password: str, basis: dict[str, Any]) -> bytes:
    """Encode a password with a calibrated basis (used by tests and calibration)."""
    text = password.rstrip()
    if not 1 <= len(text) <= CHARS:
        raise BasisError("password must be 1..8 characters")
    result = bytearray(basis["base"])
    for index, character in enumerate(text.ljust(CHARS)):
        value = ord(character) ^ MASK
        if value > 0x7F:
            raise BasisError("password contains a character outside printable ASCII")
        for bit in range(BITS_PER_CHAR):
            if (value >> bit) & 1:
                vector = basis["vectors"][index * BITS_PER_CHAR + bit]
                for offset in range(BLOCK_BYTES):
                    result[offset] ^= vector[offset]
    return bytes(result)
