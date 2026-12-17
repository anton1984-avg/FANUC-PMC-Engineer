# Changelog

## 0.4.0 — 2026-12-17

Knowledge release: embeds the FANUC PMC ladder facts gathered from the
parameter/PMC-programming manuals (B-64513EN, B-64393EN, B-61863, B-64610EN).

- New read-only tool `pmc_reference`: basic instructions, `SUB` functional
  instruction catalog, PMC address ranges by type, fixed X signals, system
  relays, PMC parameters, M/S/T/B interface parameters.
- New engine module `fanuc_engine/knowledge.py` (pure data + lookups).
- `preflight_change` warns `address_out_of_range` when a design address is
  outside the declared PMC type's range.

## 0.3.3 — 2026-12-16

- Added a self-contained differential-XOR decoder for the "view+edit" slot
  (`0x22C`) of the 0i family:
  `plain[i] = mask[i] ^ block[i] ^ (i>0 ? block[i-1] : 0)` with the fixed
  16-byte mask recovered from Viktor's open-source "Corrector" tool. It decodes
  the edit slot without a calibrated basis and is used as a fallback when no
  basis is supplied; the GF(2) basis remains the primary method and still
  covers the view slot.
- `password_status` reports the decode method per slot
  (`gf2_basis` / `differential_xor`).
- Registered field layouts for `0i-F PMC`, `0i-F PMC(MEM-B,EXI)` and
  `0i-F PMC/L` (same `0x22C`/`0x24C` field layout); the edit slot is read with
  the differential-XOR fallback, the view slot still needs a basis.

## 0.3.2 — 2026-12-14

- `password_update` builds a fresh project from the baseline
  (`FlNew` → `Import /MemData` → `DeCompile`), verifies it is non-empty, applies
  the mnemonic as a partial merge and its `%@2` symbols, and compiles/exports
  in one open session so the baseline memory size is preserved.
- Protected baselines are decompiled with a password read by
  `password_status` or supplied as `baseline_password`.
- Symbol/comment changes are imported with
  `Import /ExtSym /sysmerge=2`.
- 0i-D field layouts are registered for read-only password status; byte-level
  unlock remains disabled until the tail is verified.

## 0.3.1 — 2026-12-11

- Password area patched as 68 bytes (two slots plus tail); donor copies the
  full area.
- `password_status` reports a loaded-but-wrong basis separately.
- Documented the basis JSON convention and case-insensitive calibration
  pitfall.
- `password_update` applies the supplied mnemonic and compares the decompiled
  result with the baseline; size guard remains.

## 0.3.0 — 2026-12-11

- Added `password_status`, `password_update`, `password_unlock` and the GF(2)
  password codec.
- Read-only status never invents a password without a calibrated basis.

## 0.2.0 — 2026-12-11

- DECB parameters interpreted as format specifications; explicit ranges and
  dead zones.
- Preflight gate: ranges/FIN, I/O confirmation, keep relays, coil conflicts,
  message classification, motion gating, safety chains, timings, anchors.
- Post-build verification includes headers, messages, I/O, symbol table and one
  coil per new output.

## 0.1.0 — 2026-12-08

- First working release: mnemonic parser/IR, address index, dependency graph,
  M-code analysis, plans, transactional apply with LADDER-III, reports, MCP.
