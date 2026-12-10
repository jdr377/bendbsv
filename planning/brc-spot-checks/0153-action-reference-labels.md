# BRC-153: Action Reference Labels for BRC-100 Wallets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0153.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b9449898c0d5bd11ebc4e8938c89a6a721d3cac3fb9f1f9d9882efa14233466c`)
- **Normative dependencies read:** BRC-100 `listActions`/`includeLabels`
  (doc 0100), BRC-65 labels (doc 0065), BRC-114 time labels sibling.
- **Bend modules reviewed:** classifier in `pkgs/protocols/labels.bend`
  (`classify_reference :343`, `build_filter :594` — verified);
  execution in `pkgs/wallet/interface100.bend`/`queries100.bend`
  (not wired — `labels.bend` unimported by interface100).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**classifier delivered-bounded; BRC-153 response behaviour not delivered; request-reframing diverges from replace rule**).

## 1. What the BRC requires

Reserved form exactly `reference <hex>`: lowercase prefix + single
space, hex `0-9a-f` only, even length, no `0x` (21–29). `reference `
labels reserved for response annotation, must not persist as ordinary
metadata (31–33); no new request/response fields (7). When
`listActions includeLabels=true`, each action **must** include exactly
one synthetic label derived Base64String→raw→lowercase-hex (35–45).
Only under includeLabels; pre-existing entries must be **replaced**, not
left alongside; round-trips to sign/abort reference; stable across
statuses; BRC-100 label constraints (49–53). Obtaining reference
internally out of scope (60); recovery list-by-correlator→decode (64–67).

## 2. Bend implementation map

Classifier header admits "no listActions, no persistence, no permissions"
(`labels.bend:5-13`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Reserved-form recognition | Exact prefix bytes (`:296-297`); hex digits 48–57/97–102 only (`:164-171`); `classify_reference :343` (verified) even/all-hex/nonempty; dispatch strips 10B (`:365-370`) | Correct parser |
| Response injection (exactly one, replace, includeLabels-only, round-trip, stable) | **Absent:** no Base64 decode/hex encode/synthetic construction; ports `reference_decode_availability=Unavailable` (`:619-629`) | Core behavior missing |
| Duplicate handling | Bend **rejects** second reference (`InvalidReference :398-403`, stored as request filter `TimeFilter.reference_hex:198`) vs spec **replace** forged response entries (50) | Reframing divergence: request-side gate ≠ response rule |
| Execution wiring | `includeLabels` validated Bool then destructured `_` (`interface100.bend:3997-4009`); `map_action_row` discards labels/time, emits `labels=None` (`:3937-3940`); `ActionRow` has no reference field, stored `reference …` would match bytewise ordinary (`queries100.bend:165,540-566`) | includeLabels=true has zero observable effect (as 65/114) |
| Non-persistence | Unenforceable claim: response drops labels entirely; nothing marks synthetic vs stored | |

## 3. Correctness argument

Reserved-form parsing is exact (case, parity, charset, emptiness).
Everything normative beyond parsing — injection, replacement,
round-trip, stability, non-persistence — has no execution path:
`listActions` literally cannot emit the label. Reject-on-duplicate is
a stricter request-side invention that answers a different question
than the spec's response-side replace rule.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed classifier/filter results | No injection/response types |
| Vectors | 5 lanes (ok/uppercase/odd/prefix/empty), spec-oracle, expected never from impl; runner→`build_filter` only; capability cites `ref-ok` only | Classifier predicates |
| General proof | 2 closed laws odd/even (`LAWS.bend:6155-6161`) + port-closed (`:6171-6173`); quantified law generic bytes_eq | No injection theorem |
| Kernel | `kernel_refs:0` for 153 (group-48 pass is sibling 114 law); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `153/cl-153-ref` ("lowercase even-length;
at most one per request", `delivered-bounded`; assumption Base64↔hex
adapter) honestly scoped to request validation — but at-most-one-request
≠ spec's exactly-one-response-replace. Cite as parser evidence only.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Response behaviour absent** (main finding, §2): stable reference supply, b64→hex translation, exactly-one injection, forged replacement, non-persistence guarantee.
2. **Duplicate divergence:** reject (Bend request) vs replace (spec response).
3. Host: wallet internal reference storage/recovery, listActions response construction.

## 6. Verdict

**Classifier delivered-bounded; BRC-153 response behaviour not delivered.**
Capability clause honestly scoped, but reframing diverges from replace
rule. Cite `ref-ok`/closed laws as parser evidence only — `includeLabels`
currently inert in every exec path.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire reference injection into exec_list_actions (stable ref per row → exactly-one replace semantics).
- Implement reference decode port (b64→raw→hex) in adapter layer with lanes.
