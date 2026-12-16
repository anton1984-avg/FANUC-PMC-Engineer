# Password support

The plugin exposes three password tools. They are engineering aids for
equipment you are authorised to service; they never upload anything to a CNC.

## Read-only: `password_status`

`password_status` reads the two password slots of a `.000` image when a verified
field layout is registered for the declared PMC type. Each slot is reported as:

- `not_set` — the slot equals the empty-password block;
- `decoded` — a calibrated basis for that type was supplied and the slot solved;
- `set_unreadable` — a password is set but no usable basis was supplied;
- `protected_basis_mismatch` — a basis was supplied but does not solve;
- `unknown_layout` — no verified field layout for this type; no offsets are
  guessed.

A **basis** is not a password and is not shipped with this repository. It is
the 56-vector linear transform for one PMC type and slot layout, produced by a
one-time calibration (57 compiles: base for `00000000`, then one variant per
input bit). Supply it with `basis_path`; without it the tool reports the slot as
set but unreadable rather than inventing a value.

Exception: the **view+edit slot** (`0x22C`) of the 0i family is also read with
a self-contained differential-XOR decoder, so it works without a basis:

```
plain[i] = mask[i] ^ block[i] ^ (i > 0 ? block[i-1] : 0)
mask     = 8c 82 9c aa 86 a0 9a 86  (repeated twice, 16 bytes)
```

The result is reported as `method: differential_xor`. The view slot still
requires the GF(2) basis.

Basis JSON convention:

```json
{
  "base": "<16 bytes hex: block for password 00000000>",
  "vectors": ["<16 bytes hex>", "... 56 items ..."]
}
```

Vectors are **character-major**: index `7*char_index + bit`, bit 0 is the least
significant bit of `ord(ch) ^ 0x30`. Passwords are case-insensitive; short
passwords are NUL/space padded. Do not build high-bit vectors from `P` and `p`:
they are the same password and the basis loses rank.

## Change: `password_update`

`password_update` sets, changes or removes a password through the documented
LADDER-III command:

```
Compile /password=0                 # remove
Compile /password=2 <edit>          # view+edit
Compile /password=3 <view>          # view only
Compile /password=1 <view> <edit>   # both
```

It builds a **fresh** project from the baseline (`FlNew` → `Import /MemData` →
`DeCompile`), verifies the ladder is non-empty, applies the supplied mnemonic as
a partial merge and its `%@2` symbols, then compiles/exports in one open
session. That preserves the baseline memory size. A protected baseline is
opened with a password read by `password_status` or supplied as
`baseline_password`.

Every changing call requires `confirm: true`, writes a new file outside the
source folder, and never modifies the station backup. Removal is verified by
decompiling the result without a password.

## Byte-level unlock: `password_unlock`

For a registered, verified layout `password_unlock` writes the empty-slot area
(two 32-byte slots plus the tail) into a **new copy**, optionally copying the
whole area from a no-password donor of the same type, then verifies by
`DeCompile`. Unknown types and layouts whose tail was not verified are refused.

Removing a password from a file does not remove protection on the machine.
