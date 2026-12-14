"""Parse a LADDER-III mnemonic export into the ladder IR.

Column layout of a network line (verified on a real 31i-A export):

```
N00001: RD         X8.4    ;(SYMBOL  )   "comment"
01234567 8901...   ...
         ^col 8    ^col 19 ^col 27
```

* 0..7   network label ``N00001: `` (8 characters)
* 8..18  mnemonic (11 characters)
* 19..26 operand (8 characters)
* 27..   ``;`` followed by ``(SYMBOL  )`` and the quoted comment

Operand continuation lines start at column 19 (``SUB 24`` -> ``340``,
``5000``; ``SUB 71`` -> ``P1 ;(MODMAC) "..."``).

Unknown lines are preserved verbatim and reported; they are never guessed.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from ..core.errors import UNSUPPORTED_FORMAT, EngineError
from ..core.fsutil import decode_text, sha256_file
from ..fanuc.mnemonic_header import parse_header_pairs, split_sections
from ..ladder_ir.model import (
    SUB_CALL,
    SUB_END,
    SUB_SP,
    SUB_SPE,
    ExtraLine,
    Instruction,
    IoChannel,
    IoModule,
    MessageEntry,
    Network,
    Program,
    Subprogram,
    SymbolEntry,
    SymbolTable,
)

NETWORK_LABEL = re.compile(r"^N(\d{5,6}):")
PROGRAM_ID = re.compile(r"^P(\d+)$")
MESSAGE_ENTRY = re.compile(r"^A(\d{3})\.(\d)\s+(\d+)\s*$")
CHANNEL = re.compile(r"^CH(\d+):")
IO_MODULE = re.compile(r"^\s*([XY])(\d{3})\s+(\S+)")


def _extract_quoted(text: str) -> str | None:
    start = text.find('"')
    if start == -1:
        return None
    end = text.rfind('"')
    if end <= start:
        return None
    inner = text[start + 1 : end]
    return inner.replace('""', '"')


def _parse_rest(rest: str) -> tuple[str, str, str]:
    """Split the text after the operand into (symbol, comment, bare_name)."""
    if not rest.startswith(";"):
        return "", "", rest.strip()
    body = rest[1:]
    if body.lstrip().startswith("("):
        close = body.find(")")
        if close != -1:
            symbol = body[body.find("(") + 1 : close].strip()
            remainder = body[close + 1 :]
            comment = _extract_quoted(remainder)
            return symbol, comment if comment is not None else "", ""
    comment = _extract_quoted(body)
    if comment is not None:
        return "", comment, ""
    return "", "", body.strip()


def _parse_instruction(body: str, line_number: int, raw: str, mnemonic_override: str | None = None) -> Instruction:
    padded = body.ljust(19)
    mnemonic = (mnemonic_override if mnemonic_override is not None else padded[:11]).strip()
    operand = padded[11:19].strip()
    rest = body[19:] if len(body) > 19 else ""
    symbol, comment, bare_name = _parse_rest(rest)
    sub_code: int | None = None
    sub_name: str | None = None
    if mnemonic == "SUB":
        sub_code = int(operand) if operand.isdigit() else None
        sub_name = bare_name or comment or None
        if sub_name == "":
            sub_name = None
    elif bare_name and not comment:
        comment = bare_name
    return Instruction(
        mnemonic=mnemonic,
        operand=operand,
        symbol=symbol,
        comment=comment,
        line_number=line_number,
        sub_code=sub_code,
        sub_name=sub_name,
        raw_lines=[raw],
    )


def _parse_extra(line: str, line_number: int) -> ExtraLine:
    padded = line.ljust(27)
    value = padded[19:27].strip()
    rest = line[27:] if len(line) > 27 else ""
    symbol, comment, bare_name = _parse_rest(rest)
    if bare_name and not comment:
        comment = bare_name
    return ExtraLine(value=value, symbol=symbol, comment=comment, raw=line)


def _instruction_end_line(instruction: Instruction) -> int:
    return instruction.line_number + max(1, len(instruction.raw_lines)) - 1


def _network_end_line(network: Network) -> int:
    if not network.instructions:
        return network.line_number
    return _instruction_end_line(network.instructions[-1])


def _parse_ladder(body: list[str], first_line: int) -> tuple[list[Network], list[tuple[int, str]]]:
    networks: list[Network] = []
    unknown: list[tuple[int, str]] = []
    current_network: Network | None = None
    current_instruction: Instruction | None = None

    for offset, line in enumerate(body):
        line_number = first_line + offset
        if not line.strip() or line.strip() == "%":
            continue
        label = NETWORK_LABEL.match(line)
        if label:
            current_network = Network(
                label=line[:8].rstrip(),
                number=int(label.group(1)),
                line_number=line_number,
                raw_header=line[:8],
            )
            networks.append(current_network)
            current_instruction = None
            remainder = line[8:]
            if remainder.strip():
                current_instruction = _parse_instruction(remainder, line_number, line)
                current_network.instructions.append(current_instruction)
            continue
        # Operand continuation lines start at column 19.
        if not line[:19].strip() and line[19:].strip():
            if current_instruction is None:
                unknown.append((line_number, line))
                continue
            current_instruction.extra.append(_parse_extra(line, line_number))
            current_instruction.raw_lines.append(line)
            continue
        # Instruction lines start at column 8.
        if not line[:8].strip() and line[8:19].strip():
            if current_network is None:
                unknown.append((line_number, line))
                continue
            current_instruction = _parse_instruction(line[8:], line_number, line)
            current_network.instructions.append(current_instruction)
            continue
        unknown.append((line_number, line))
    return networks, unknown


def _parse_symbols(body: list[str], section_key: str) -> SymbolTable:
    entries: dict[str, SymbolEntry] = {}
    entry_count = 0
    current: SymbolEntry | None = None
    for line in body:
        stripped = line.strip()
        if not stripped or stripped == "%":
            continue
        if stripped.startswith("$"):
            if current is not None and not current.comment:
                quote_start = stripped.find("'")
                quote_end = stripped.rfind("'")
                if quote_start != -1 and quote_end > quote_start:
                    current.comment = stripped[quote_start + 1 : quote_end].replace("''", "'")
                else:
                    current.comment = stripped[1:].strip()
            continue
        token, _, tail = stripped.partition(" ")
        current = SymbolEntry(address=token, tail=tail.strip(), comment="", raw=stripped)
        entries[token] = current
        entry_count += 1
    return SymbolTable(
        entries=entries,
        section_key=section_key,
        total_lines=len(body),
        entry_count=entry_count,
    )


def _parse_messages(body: list[str]) -> list[MessageEntry]:
    messages: list[MessageEntry] = []
    for line in body:
        match = MESSAGE_ENTRY.match(line.strip())
        if match:
            messages.append(
                MessageEntry(
                    address=f"A{int(match.group(1)):03d}.{int(match.group(2))}",
                    message_number=int(match.group(3)),
                    raw=line,
                )
            )
    return messages


def _parse_io(body: list[str]) -> list[IoChannel]:
    channels: list[IoChannel] = []
    current: IoChannel | None = None
    for line in body:
        channel = CHANNEL.match(line)
        remainder = line
        if channel:
            current = IoChannel(channel=int(channel.group(1)), modules=[])
            channels.append(current)
            remainder = line[channel.end() :]
        module = IO_MODULE.match(remainder)
        if module and current is not None:
            current.modules.append(
                IoModule(kind=module.group(1), base=int(module.group(2)), raw=line)
            )
    return channels


def _sp_identity(instruction: Instruction) -> tuple[int | None, str, str]:
    for extra in instruction.extra:
        match = PROGRAM_ID.match(extra.value)
        if match:
            return int(match.group(1)), extra.symbol, extra.comment
    return None, instruction.sub_name or "", instruction.comment


def _assemble(
    networks: list[Network], warnings: list[str]
) -> tuple[Subprogram, list[Subprogram], list[Network], list[dict[str, Any]]]:
    main = Subprogram(number=None, name="MAIN", comment="")
    subprograms: list[Subprogram] = []
    footer: list[Network] = []
    calls: list[dict[str, Any]] = []
    current: Subprogram | None = main

    for network in networks:
        sp = next((i for i in network.instructions if i.mnemonic == "SUB" and i.sub_code == SUB_SP), None)
        spe = next((i for i in network.instructions if i.mnemonic == "SUB" and i.sub_code == SUB_SPE), None)
        if sp is not None:
            number, name, comment = _sp_identity(sp)
            sub = Subprogram(
                number=number,
                name=name,
                comment=comment,
                header_network=network,
                line_start=network.line_number,
                line_end=_network_end_line(network),
            )
            subprograms.append(sub)
            sub.networks.append(network)
            owner = sub
            current = sub
        elif spe is not None:
            if current is None:
                warnings.append(f"SPE without SP at {network.label}")
                trailing = Subprogram(number=None, name="TAIL", comment="")
                subprograms.append(trailing)
                current = trailing
            current.networks.append(network)
            current.line_end = _network_end_line(network)
            owner = current
            current = None
        else:
            end_marker = any(i.mnemonic == "SUB" and i.sub_code == SUB_END for i in network.instructions)
            if current is None:
                footer.append(network)
                if not end_marker:
                    warnings.append(f"network {network.label} outside any subprogram")
                continue
            current.networks.append(network)
            current.line_end = _network_end_line(network)
            owner = current

        network.subprogram_number = owner.number
        network.subprogram_name = owner.name

    if main.networks:
        main.line_start = main.networks[0].line_number
        main.line_end = _network_end_line(main.networks[-1])

    for subprogram in [main, *subprograms]:
        for network in subprogram.networks:
            for instruction in network.instructions:
                if instruction.mnemonic == "SUB" and instruction.sub_code == SUB_CALL:
                    for extra in instruction.extra:
                        match = PROGRAM_ID.match(extra.value)
                        if match:
                            calls.append(
                                {
                                    "from": subprogram.number,
                                    "from_name": subprogram.name,
                                    "target": int(match.group(1)),
                                    "network": network.label,
                                    "line": instruction.line_number,
                                    "comment": extra.comment,
                                }
                            )
    return main, subprograms, footer, calls


def parse_mnemonic_text(
    text: str,
    path: str,
    *,
    encoding: str = "utf-8",
    sha256: str = "",
    size: int = 0,
) -> Program:
    started = time.perf_counter()
    lines = text.splitlines()
    sections = split_sections(lines)
    if not sections:
        raise EngineError(UNSUPPORTED_FORMAT, "no LADDER-III %@ sections found")
    by_key: dict[str, dict[str, Any]] = {section["key"]: section for section in sections}
    if "3" not in by_key:
        raise EngineError(
            UNSUPPORTED_FORMAT,
            "mnemonic export has no ladder section (%@3)",
            hint="Export the ladder from LADDER-III (Source/Mnemonic export), not only the symbol table.",
        )

    warnings: list[str] = []
    params, pair_warnings = parse_header_pairs(by_key["0"]["body"]) if "0" in by_key else ({}, [])
    warnings.extend(pair_warnings)
    title, pair_warnings = parse_header_pairs(by_key["1"]["body"]) if "1" in by_key else ({}, [])
    warnings.extend(pair_warnings)

    ladder_section = by_key["3"]
    body = ladder_section["body"]
    first_line = ladder_section["start_line"] + 1
    networks, unknown = _parse_ladder(body, first_line)
    main, subprograms, footer, calls = _assemble(networks, warnings)

    symbols = SymbolTable()
    symbol_key = next((key for key in by_key if key.startswith("2")), None)
    if symbol_key:
        symbols = _parse_symbols(by_key[symbol_key]["body"], symbol_key)
    else:
        warnings.append("symbol table section (%@2) is missing")

    messages = _parse_messages(by_key["4"]["body"]) if "4" in by_key else []
    io_channels = _parse_io(by_key["5"]["body"]) if "5" in by_key else []

    if unknown:
        warnings.append(f"{len(unknown)} line(s) could not be classified and were preserved verbatim")
    if not networks:
        warnings.append("ladder section contains no networks")

    program = Program(
        path=path,
        encoding=encoding,
        sha256=sha256,
        size=size,
        params=params,
        title=title,
        sections=[
            {"key": section["key"], "start_line": section["start_line"], "lines": section["line_count"]}
            for section in sections
        ],
        main=main,
        subprograms=subprograms,
        symbols=symbols,
        messages=messages,
        io=io_channels,
        ladder_lines=body,
        footer_networks=footer,
        calls=calls,
        unknown_lines=unknown,
        warnings=warnings,
    )
    program.parse_seconds = time.perf_counter() - started
    return program


def parse_mnemonic(path: str | Path) -> Program:
    target = Path(path)
    data = target.read_bytes()
    text, encoding = decode_text(data)
    return parse_mnemonic_text(
        text,
        str(target),
        encoding=encoding,
        sha256=sha256_file(target),
        size=len(data),
    )
