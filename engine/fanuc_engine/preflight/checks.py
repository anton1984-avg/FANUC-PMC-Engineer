"""The preflight checklist (specification section 4).

Each finding carries a ``level``: ``error`` blocks the plan, ``warning`` and
``info`` require the engineer's review. Nothing here assumes that "not used in
the ladder" means "available on the machine".
"""

from __future__ import annotations

import re
from typing import Any

from .. import knowledge
from ..address_analyzer.addresses import parse_address
from ..address_analyzer.index import AddressIndex
from ..dependency_graph import DependencyGraph
from ..ladder_ir.model import Program
from ..m_code_analyzer import MCodeAnalyzer
from ..m_code_analyzer.analyzer import classify_message, message_map
from .design import (
    design_addresses,
    instruction_addresses,
    iter_instructions,
    iter_networks,
    m_symbols,
    planned_writes,
)

ERROR = "error"
WARNING = "warning"
INFO = "info"
INSTRUCTION = re.compile(r"^([A-Z][A-Z0-9.]*)\s+(.*)$")


def _symbol_for(program: Program, value: str) -> tuple[str, str] | None:
    address = parse_address(value)
    if address is None:
        return None
    padded = f"{address.prefix}{address.number:04d}"
    candidates = [address.text, padded if address.bit is None else f"{padded}.{address.bit}"]
    for candidate in candidates:
        entry = program.symbols.entries.get(candidate)
        if entry is not None:
            return entry.tail, entry.comment
    return None


def _unique_network(program: Program, selector: dict[str, Any]) -> tuple[Any | None, list[str]]:
    coil = str(selector.get("coil", "") or "").strip()
    contains = str(selector.get("contains", "") or "").strip().upper()
    instruction = str(selector.get("instruction", "") or "").strip().upper()
    matches = []
    for network in program.all_networks():
        if coil and network.coil_address != coil:
            continue
        if contains:
            block_lines = [network.raw_header]
            for item in network.instructions:
                block_lines.extend(item.raw_lines)
            if contains not in "\n".join(block_lines).upper():
                continue
        if instruction:
            match = INSTRUCTION.match(instruction)
            if not match:
                return None, ["invalid instruction selector"]
            mnemonic, operand = match.group(1), match.group(2).strip()
            if not any(
                item.mnemonic.upper() == mnemonic and (not operand or item.operand == operand)
                for item in network.instructions
            ):
                continue
        matches.append(network)
    if len(matches) == 1:
        return matches[0], []
    return None, [network.label for network in matches]


def run_preflight(
    design: dict[str, Any],
    program: Program,
    *,
    index: AddressIndex | None = None,
    analyzer: MCodeAnalyzer | None = None,
    verified: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    index = index or AddressIndex.build(program)
    analyzer = analyzer or MCodeAnalyzer.build(program, index)
    verified = verified or {}
    confirmed_io: dict[str, str] = {}
    for entry in verified.get("io_point", []):
        address = parse_address(str(entry.get("address", "")))
        if address is not None:
            confirmed_io[address.text] = str(entry.get("evidence", "") or "confirmed in PMC I/O")
    verified_m: dict[tuple[int, int], dict[str, Any]] = {}
    for entry in verified.get("m_code", []):
        try:
            verified_m[(int(entry["m_code"]), int(entry.get("path") or 1))] = entry
        except (KeyError, TypeError, ValueError):
            continue
    flags = {
        "allow_unconfirmed_io": bool(design.get("allow_unconfirmed_io")),
        "allow_existing_outputs": bool(design.get("allow_existing_outputs")),
        "allow_existing_k": bool(design.get("allow_existing_k")),
        "allow_alarm_outputs": bool(design.get("allow_alarm_outputs")),
        "allow_reuse_m": bool(design.get("allow_reuse_m")),
        "allow_unverified_m": bool(design.get("allow_unverified_m")),
    }
    checks: list[dict[str, Any]] = []

    def add(level: str, code: str, message: str, **details: Any) -> None:
        payload: dict[str, Any] = {"level": level, "code": code, "message": message}
        if details:
            payload["details"] = details
        checks.append(payload)

    # -- target subprograms are needed for the FIN check --------------------
    affected: set[int] = set()
    insert_targets: dict[int, list[dict[str, Any]]] = {}
    for key in ("add_subprogram", "replace_subprogram"):
        item = design.get(key)
        if isinstance(item, dict) and isinstance(item.get("number"), int):
            affected.add(int(item["number"]))
    for item in design.get("append_networks") or []:
        if isinstance(item, dict) and isinstance(item.get("subprogram"), int):
            affected.add(int(item["subprogram"]))
    for item in design.get("insert_instructions") or []:
        if not isinstance(item, dict):
            continue
        network = None
        label = str(item.get("network", "") or "").strip().rstrip(":")
        if label:
            candidates = [net for net in program.all_networks() if net.label.rstrip(":") == label]
            network = candidates[0] if len(candidates) == 1 else None
            if network is None:
                add(
                    ERROR,
                    "anchor_unresolved",
                    f"insertion network {item.get('network')!r} was not found or is ambiguous",
                )
        elif isinstance(item.get("network_by"), dict):
            network, candidates = _unique_network(program, item["network_by"])
            if network is None:
                add(
                    ERROR,
                    "anchor_unresolved",
                    "insertion selector matched no network or several networks",
                    candidates=candidates,
                    selector=item["network_by"],
                )
        else:
            add(
                ERROR,
                "anchor_unresolved",
                "insertion needs `network` or `network_by` (coil/contains/instruction)",
            )
        if network is not None:
            owner = next(
                (sub for sub in program.programs if any(net is network for net in sub.networks)),
                None,
            )
            if owner is not None and owner.number is not None:
                affected.add(owner.number)
                insert_targets.setdefault(owner.number, []).extend(
                    spec for spec in item.get("instructions") or [] if isinstance(spec, dict)
                )

    # -- 4.1 M codes --------------------------------------------------------
    references: dict[tuple[int, int], dict[str, Any]] = {}
    for item in m_symbols(design):
        address = parse_address(item["address"])
        key = (item["m_code"], item["path"])
        references.setdefault(key, {"source": f"symbol {item['symbol']}", "address": address.text if address else None})
        if address is None:
            add(ERROR, "m_code_address_invalid", f"symbol {item['symbol']} has no valid PMC address")
    for list_item in design.get("m_codes") or []:
        if not isinstance(list_item, dict):
            continue
        raw_code = list_item.get("m_code", list_item.get("code"))
        if isinstance(raw_code, int) and not isinstance(raw_code, bool):
            key = (int(raw_code), int(list_item.get("path") or 1))
            references.setdefault(
                key, {"source": "m_codes", "address": list_item.get("address")}
            )

    for (m_code, path), reference in sorted(references.items()):
        path_blocks = [block for block in analyzer.blocks if block.path == path]
        blocks = [block for block in path_blocks if block.contains(m_code)]
        if not blocks:
            if not path_blocks:
                add(
                    ERROR,
                    "m_code_not_decoded",
                    f"path {path} has no DECB block at all; M{m_code} is not decoded (the M function would hang)",
                    m_code=m_code,
                    path=path,
                )
            else:
                add(
                    ERROR,
                    "m_code_not_decodable",
                    f"M{m_code} (path {path}) falls in a DECB dead zone; no bit appears and the M function would hang",
                    m_code=m_code,
                    path=path,
                    covered_ranges=analyzer.ranges(path),
                    dead_zones=analyzer.dead_zones(path),
                )
            continue
        address = blocks[0].address_for(m_code)
        if reference.get("address") and address and reference["address"].upper() != address.upper():
            add(
                ERROR,
                "m_code_address_mismatch",
                f"{reference['source']} points to {reference['address']}, but M{m_code} decodes to {address}",
                m_code=m_code,
                path=path,
                expected=address,
                declared=reference["address"],
            )
        verification_entry = verified_m.get((m_code, path))
        if verification_entry is not None:
            verified_address = parse_address(str(verification_entry.get("address", "") or ""))
            if verified_address is not None and address and verified_address.text.upper() != address.upper():
                add(
                    ERROR,
                    "m_code_verification_mismatch",
                    f"the machine verification for M{m_code} (path {path}) names {verified_address.text}, but the "
                    f"decode block gives {address}",
                    m_code=m_code,
                    path=path,
                    verified=verified_address.text,
                    decoded=address,
                )
            else:
                add(
                    INFO,
                    "m_code_verified_on_machine",
                    f"M{m_code} (path {path}) was verified on the machine: {verification_entry.get('evidence', '')}",
                    m_code=m_code,
                    path=path,
                )
        elif not flags["allow_unverified_m"]:
            add(
                ERROR,
                "m_code_not_verified",
                f"M{m_code} (path {path}) is decoded in the project but was not verified on the machine; "
                "give a test code and the candidate, observe the bit, then record the verification",
                m_code=m_code,
                path=path,
                address=address,
            )
        usages = index.of(address) if address else []
        if usages:
            if flags["allow_reuse_m"]:
                add(
                    WARNING,
                    "m_code_bit_in_use",
                    f"M{m_code} bit {address} is already used {len(usages)} time(s); reuse is explicitly "
                    "allowed by allow_reuse_m and must be reviewed",
                    m_code=m_code,
                    path=path,
                    address=address,
                    networks=sorted({usage.network for usage in usages})[:10],
                )
            else:
                add(
                    ERROR,
                    "m_code_bit_in_use",
                    f"M{m_code} bit {address} is already used {len(usages)} time(s); choose a free decoded bit "
                    "or set allow_reuse_m explicitly",
                    m_code=m_code,
                    path=path,
                    address=address,
                    networks=sorted({usage.network for usage in usages})[:10],
                )
        fin = analyzer.fin.get(path)
        if fin is None:
            add(
                ERROR,
                "m_code_fin_not_found",
                f"no FI_M subprogram was found for path {path}; without a FIN branch the M function hangs",
                m_code=m_code,
                path=path,
            )
        elif fin.get("subprogram") not in affected:
            fin_subprogram = next(
                (sub for sub in program.programs if sub.number == int(fin["subprogram"])), None
            )
            existing_fin = False
            if fin_subprogram is not None and address:
                for network in fin_subprogram.networks:
                    if any(
                        (parsed := parse_address(item.operand)) is not None
                        and parsed.text.upper() == address.upper()
                        for item in network.instructions
                    ):
                        existing_fin = True
                        break
            if existing_fin and flags["allow_reuse_m"]:
                add(
                    INFO,
                    "m_code_fin_existing",
                    f"M{m_code} (path {path}) is reused and its FIN branch already exists in "
                    f"P{fin['subprogram']}",
                    m_code=m_code,
                    path=path,
                    fin_subprogram=fin.get("subprogram"),
                )
            else:
                add(
                    ERROR,
                    "m_code_missing_fin",
                    f"M{m_code} (path {path}) has no FIN insertion in P{fin.get('subprogram')} "
                    "and no existing FIN branch references the bit",
                    m_code=m_code,
                    path=path,
                    fin_subprogram=fin.get("subprogram"),
                    fin_name=fin.get("name"),
                )
        else:
            fin_specs = insert_targets.get(int(fin["subprogram"]), [])
            fin_addresses: set[str] = set()
            for spec in fin_specs:
                fin_addresses.update(instruction_addresses(spec))
            if address and address.upper() not in {item.upper() for item in fin_addresses}:
                add(
                    ERROR,
                    "m_code_fin_branch_invalid",
                    f"the FIN insertion in P{fin['subprogram']} does not reference the M{m_code} bit {address}",
                    m_code=m_code,
                    path=path,
                    address=address,
                    fin_addresses=sorted(fin_addresses)[:20],
                )
            fin_signal = parse_address(str(design.get("fin_signal", "") or ""))
            if fin_signal is not None:
                if fin_signal.text not in fin_addresses:
                    add(
                        WARNING,
                        "fin_signal_missing",
                        f"declared FIN signal {fin_signal.text} is not referenced by the FIN insertion in "
                        f"P{fin['subprogram']}",
                        m_code=m_code,
                        path=path,
                        fin_signal=fin_signal.text,
                    )
            else:
                add(
                    INFO,
                    "fin_signal_not_declared",
                    f"FIN branch for M{m_code} does not declare `fin_signal`; its completion source cannot be checked",
                    m_code=m_code,
                    path=path,
                )

    # -- 4.2 physical I/O + 4.3 keep relays --------------------------------
    module_bases: dict[str, list[int]] = {"X": [], "Y": []}
    for channel in program.io:
        for module in channel.modules:
            if module.kind in module_bases:
                module_bases[module.kind].append(module.base)
    for value in sorted(design_addresses(design)):
        address = parse_address(value)
        if address is None:
            continue
        if address.is_physical:
            symbol = _symbol_for(program, value)
            if address.text in confirmed_io:
                add(
                    INFO,
                    "io_point_verified",
                    f"{address.text} is confirmed: {confirmed_io[address.text]}",
                    address=address.text,
                )
            elif not flags["allow_unconfirmed_io"]:
                add(
                    ERROR,
                    "io_address_unconfirmed",
                    f"{address.text} is a physical {address.prefix} point; the text export does not prove "
                    "it exists. Confirm it in PMC CONFIGURATION -> I/O or set allow_unconfirmed_io after the engineer's check",
                    address=address.text,
                    module_bases=module_bases.get(address.prefix, []),
                    symbol=symbol[0] if symbol else None,
                )
            else:
                add(
                    WARNING,
                    "io_address_confirmed_by_engineer",
                    f"{address.text} is used on the engineer's confirmation; keep the I/O evidence with the plan",
                    address=address.text,
                )
        if address.prefix == "K":
            symbol = _symbol_for(program, value)
            if symbol and not flags["allow_existing_k"]:
                add(
                    ERROR,
                    "k_bit_symbol_occupied",
                    f"{address.text} already has symbol {symbol[0]!r} ({symbol[1]!r}); keep relays are "
                    "configuration, not spare memory",
                    address=address.text,
                    symbol=symbol[0],
                    comment=symbol[1],
                )
        # PMC-type address-range awareness (from the embedded FANUC reference).
        pmc_type = program.params.get("4")
        if pmc_type:
            in_range, reason = knowledge.address_in_range(pmc_type, address.text)
            if not in_range:
                add(
                    WARNING,
                    "address_out_of_range",
                    f"{reason} for the declared PMC type {pmc_type!r}",
                    address=address.text,
                    pmc_type=pmc_type,
                )

    # -- 4.4 coil conflicts + 4.5 FIN independent checks --------------------
    planned_wrt: dict[str, int] = {}
    for address, mnemonic in planned_writes(design):
        if mnemonic.startswith("WRT"):
            planned_wrt[address] = planned_wrt.get(address, 0) + 1
        writers = index.writers(address)
        if writers and not flags["allow_existing_outputs"]:
            add(
                ERROR,
                "coil_already_written",
                f"{address} is already driven by {len(writers)} coil(s) in the existing ladder",
                address=address,
                networks=sorted({usage.network for usage in writers})[:10],
            )
    for address, count in planned_wrt.items():
        if count > 1:
            add(
                ERROR,
                "duplicate_planned_coil",
                f"the design writes {address} with {count} WRT coils; exactly one coil per output is allowed",
                address=address,
                count=count,
            )

    # -- 4.7 start vs motion ------------------------------------------------
    for network in iter_networks(design):
        instructions = network["instructions"]
        writes_output = False
        reads_cycle = False
        for spec in instructions:
            mnemonic = str(spec.get("mnemonic", "")).upper()
            address = parse_address(str(spec.get("operand", "")))
            if address is None:
                continue
            if mnemonic.startswith("WRT") and address.prefix == "Y":
                writes_output = True
            if address.text in ("R900.0", "R901.0"):
                reads_cycle = True
        if writes_output and reads_cycle:
            add(
                ERROR,
                "motion_gated_by_cycle",
                "a physical output coil is gated by 'cycle stopped / hold' in the same network; "
                "this deadlocks a motion commanded from the NC program",
            )

    # -- 4.8 chain sanity ---------------------------------------------------
    design_reads: set[str] = set()
    for _network, spec in iter_instructions(design):
        if str(spec.get("mnemonic", "")).upper() in ("RD", "RD.NOT", "RD.STK", "RD.STK.NOT", "OR", "AND", "OR.NOT", "AND.NOT"):
            design_reads.update(instruction_addresses(spec))
    graph: DependencyGraph | None = None
    for address, _mnemonic in planned_writes(design):
        reference_readers = index.readers(address)
        design_reader = address in design_reads
        if not reference_readers and not design_reader:
            add(
                WARNING,
                "output_not_consumed",
                f"{address} is written by the design but read nowhere; the chain stops there",
                address=address,
            )
        elif reference_readers and not design_reader and not index.writers(address):
            graph = graph or DependencyGraph.build(program, index)
            downstream = graph.downstream(address, 4)
            outputs = [
                node["address"]
                for node in downstream["nodes"]
                if (parsed := parse_address(node["address"])) is not None and parsed.prefix == "Y"
            ]
            if outputs:
                add(
                    INFO,
                    "chain_reaches_output",
                    f"{address} reaches physical output(s) {outputs[:5]} through the existing ladder",
                    address=address,
                    outputs=outputs[:10],
                )
            else:
                add(
                    WARNING,
                    "chain_no_output_path",
                    f"{address} is consumed by existing logic but no path to a Y output was found within 4 levels",
                    address=address,
                    networks=sorted({usage.network for usage in reference_readers})[:10],
                )
        elif design_reader and not reference_readers:
            add(
                INFO,
                "chain_defined_in_design",
                f"{address} is consumed only inside the new design; verify the request/permission/output chain manually",
                address=address,
            )

    # -- 4.9 messages -------------------------------------------------------
    messages = message_map(program)
    for address, _mnemonic in planned_writes(design):
        parsed = parse_address(address)
        if parsed is None or parsed.prefix != "A":
            continue
        number = messages.get(parsed.text)
        if number is None:
            add(
                WARNING,
                "message_number_unknown",
                f"{parsed.text} is written, but %@4 has no message number for it",
                address=parsed.text,
            )
            continue
        kind = classify_message(number)
        if kind == "alarm" and not flags["allow_alarm_outputs"]:
            add(
                ERROR,
                "alarm_message_used",
                f"{parsed.text} is message {number}: 0001-1999 are alarms and block MDI/cycle start",
                address=parsed.text,
                message_number=number,
            )
        else:
            add(
                INFO,
                "message_classified",
                f"{parsed.text} is message {number} ({kind}); put its text into PMC message data",
                address=parsed.text,
                message_number=number,
                kind=kind,
            )

    # -- 4.10 safety chain --------------------------------------------------
    for value in sorted(design_addresses(design)):
        readers = index.readers(value)
        networks = {usage.network for usage in readers}
        if len(readers) >= 20 or len(networks) >= 8:
            add(
                WARNING,
                "safety_signal_touched",
                f"{value} is read {len(readers)} time(s) in {len(networks)} network(s); check DCS/ready/cycle-start chains",
                address=value,
                readers=len(readers),
                networks=len(networks),
            )
        if value == "K23.7":
            add(INFO, "dcs_enable_touched", "K23.7 (DCS_ENB) is in the touched signal set")

    # -- 4.11 timings -------------------------------------------------------
    timings = design.get("timings") or []
    tracked: set[str] = set()
    for timing in timings:
        if isinstance(timing, dict):
            tracked.add(str(timing.get("timer", "")))
            add(
                INFO,
                "timing_recorded",
                f"{timing.get('timer')} = {timing.get('value_ms')} ms: {timing.get('reason', '')}",
            )
    for _network, spec in iter_instructions(design):
        if spec.get("mnemonic") == "SUB" and spec.get("sub_code") == 24:
            extra = spec.get("extra") or []
            timer = str(extra[0].get("value", "")) if extra and isinstance(extra[0], dict) else ""
            if timer and timer not in tracked:
                add(
                    WARNING,
                    "timer_not_tracked",
                    f"TMRB {timer} has no `timings` entry; record the tuned value in the design so a rebuild keeps it",
                    timer=timer,
                )

    # -- 4.12 comments ------------------------------------------------------
    for symbol in design.get("symbols") or []:
        if not isinstance(symbol, dict):
            continue
        address = parse_address(str(symbol.get("address", "")))
        if address is None:
            continue
        existing = _symbol_for(program, address.text)
        if existing:
            add(
                INFO,
                "comment_override",
                f"{address.text} already has symbol {existing[0]!r}; the CSV comment wins, so apply uses /sysmerge=2",
                address=address.text,
                symbol=existing[0],
                comment=existing[1],
            )

    blocking = [check for check in checks if check["level"] == ERROR]
    return {
        "checks": checks,
        "blocking": blocking,
        "warning_count": sum(1 for check in checks if check["level"] == WARNING),
        "info_count": sum(1 for check in checks if check["level"] == INFO),
        "passed": not blocking,
        "affected_subprograms": sorted(affected),
    }
