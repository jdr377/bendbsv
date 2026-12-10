# BRC-156: Latched 1Sat Provenance for Basket `1sat` (Withdrawn) — No-Claim Classification

- **BRC text:** `ReferenceRepos/BRCs/tokens/0156.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `5a6c3c89c2d6f9f048a93f202b2e5379e1441e378866841d6dfd3b2c8a146d07`;
  disposition `deferred`, "Withdrawn proposal; retain provenance,
  implement the active successor profile separately")
- **Review date / mode:** 2026-12-09; inspection only (absence greps verified by research).
- **Status:** classified (**withdrawn/no-claim; do not implement — spec text itself forbids**).

## What the text requires (refusal only)

`**Status:** Withdrawn by the author. Do not implement.` (5);
"**Do not implement or cite this BRC.** It is withdrawn and has no
normative content. Use [BRC-150]…" (7); earlier latched v3/O(1) profile's
"normative content removed" (11); wallets "MUST NOT create latch outputs,
latch markers or v3 provenance objects", "MUST NOT treat any of them as
proof of origin. BRC-150 defines only v2…", "Specifications MUST NOT cite
this document… Cite BRC-150" (19–21); number retired (23). The only duties
are refusal and non-citation.

## No-claim verification (three ways)

- `capabilities.json`: `delivered_by:[]`, empty bindings, all flags false,
  `fully_conformant:false`, wholesale-deferral gap.
- `capability-evidence.json`: no `"156"` key (adjacent 157/158 exist).
- Code: `latch` in `pkgs/` hits only unrelated verb (`prompt_errors.bend:304`);
  no `latch`/`BRC-156` in `LAWS.bend`/`library.bend`.

## Successor fence (enforced in Bend)

"Interoperable tip→origin provenance is BRC-150… Basket custody remains
BRC-147" (15). BRC-147 reserves basket only, doesn't redefine origin
theory (7–9,131–133); BRC-150 pins v2 exclusively (`v!==2` MUST NOT be
conforming, 49,60). Bend enforces: `UnsupportedVersion{}` for `v!==2`
(`ordinal_provenance.bend:94,482` verified in 0150 doc) — a v3 latch
object is rejected, never accepted as proof. See docs 0147/0150.

## Disposition

Deferred correctly. Any latch/v3 implementation would be non-conforming
by the pinned text itself. Keep fenced against 147/150 suites; cite
BRC-150 for provenance, never this number.
