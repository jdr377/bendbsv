# BRC-38: User Wallet Data Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/outpoints/0038.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6`)
- **Normative dependencies read:** BRC-36/37 (outpoint rows), BRC-40
  (syncStates shape referenced), RFC 8785 JCS (canonical form).
- **Bend modules reviewed:** `pkgs/protocols/outpoint_metadata.bend`
  (§4 header triple + §5.1 timestamps + §7.7 output-row subset only).
  `pkgs/protocols/recovery.bend` is BRC-140/157 — unrelated.
- **Review date / mode:** 2026-12-09; inspection only (header constructor
  re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**fails whole-spec conformance;
  only the filed bounded slice exists**).

## 1. What the BRC requires

Conforming implementations must (1) export one user's Wallet Toolbox
data into the canonical format, (2) parse a BRC-38 blob and reconstruct
dataset semantics, (3) preserve all row values, relationships,
tombstones, and binary payloads without loss (lines 49–53). Canonical
form: UTF-8 JSON per RFC 8785 JCS, `.brc38.json` SHOULD (lines 57–63);
encryption explicitly out of scope (lines 38–45). Top level (67–113):
`brc`=38, `title`="User Wallet Data Format", `formatVersion`=1 MUSTs;
`exportedAt`, `sourceStorage`, exactly one `user` row, `tables` MUST
contain all 13 arrays even if empty. Encoding: timestamps exactly
`YYYY-MM-DDTHH:MM:SS.sssZ` (119–123); binary as padded base64 (127–140);
JSON-in-string fields as decoded objects (144–160); absent ≠ `null`
(164). Export closure §6 (incl. `monitor_events` MUST NOT, 214–218),
portable rows §7.1–7.14 (incl. Output row with lockingScript/prefix/
suffix/customInstructions/spentBy, 351–381), ordering §8, relationship
integrity §9, import semantics §10, privacy §11 (highly sensitive).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| §4 header triple (`brc`/`title`/`formatVersion`) | `ExportHeader{brc,title,format_version}` + `export_header` exact checks (`outpoint_metadata.bend:145-146, 519-539`, verified entry `:534`) | Other top-level fields (`exportedAt/sourceStorage/user/tables`) **not in the type at all** (GAP G4) |
| §5.1 timestamp form | `valid_timestamp`: 24 code points, fixed separators, field ranges, trailing `Z` (`:317-335`) | No calendar validity — Feb 31 passes (A4); narrower than RFC3339 forms without millis/offsets |
| §7.7 Output row (subset) | `WalletOutputRow` 11 fields, constructor checks txid-length only (`:135-136, 493-494`); updates bound to exact outpoint (`:507-515`) | Missing vs §7.7: timestamps, description, providedBy, purpose, type, senderIdentityKey, derivationPrefix/Suffix, sequenceNumber, spendingDescription, scriptLength/Offset, lockingScript (GAP G1) |
| JCS canonicalization, `.brc38.json`, base64 framing, §5.3 decoded-JSON fields | **Absent** (GAP G8; no JSON handling by module design `:62-82`) | Host duties |
| §6 closure, §8 ordering, §9 integrity, §10 import | **Absent** (GAPs G4/G9; "NOT enforceable at this row-level boundary") | Host duties |
| Other 12 tables / 13 row forms | **Unmodeled** (GAP G1) | Only outputs-row subset exists |
| Omit-vs-null | By construction only (typed records can't express null) | Not document validation |

## 3. Correctness argument

The filed slice is correct as far as it goes: header triple equality,
timestamp lexical form/ranges, one row shape with exact-outpoint-bound
updates. But obligations (1) export and (2) parse/reconstruct — the
spec's conformance core — have no Bend counterpart at all: no canonical
JSON production or parsing, no closure/ordering/integrity checking, no
import. Lossless preservation (obligation 3) is therefore untestable
in-tree beyond the single row subset.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `ExportHeader`/`WalletOutputRow` validators | 7 top-level fields → 3 represented; 14 row forms → 1 subset |
| Vectors | 9 lanes: row ok/bad-txid, row update match/mismatch, header ok/bad-version/bad-brc, timestamp ok/bad-month (`contract_fixtures.jsonl:8-16`) | **No bad-title lane** despite title check existing in code — title rejection untested |
| General proof | Closed laws: bad-version header, timestamp-ok, row-update match/mismatch (`LAWS.bend:6750-6799`) under "exactly the cited inputs" scope (`:6735`) | No document-level law possible (no document type) |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `38/cl-38-export-header` is
`delivered-bounded` with the honest assumption "This typed slice does
not check the complete document, calendar validity or storage import."
Cited evidence is fixtures only (existing laws uncited).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Export/import do not exist** (main gap): conformance obligations
   (1)–(2) entirely host; JCS, closure, ordering, integrity, import
   semantics unimplemented and unenforceable at row boundary (ledger GAPs).
2. **12 of 13 tables, 12 of 14 row forms unmodeled**; §7.7 subset missing
   most fields incl. lockingScript/derivation data/timestamps.
3. **Timestamp validation form-only:** Feb 31 accepted; valid RFC3339
   variants (no millis, offsets) rejected — narrower/invalid both ways
   vs §5.1's exact form (form matches spec; calendar check absent).
4. **Missing bad-title lane** for an implemented check (§4).
5. BRC-39 linkage is one-way: envelope inner-format byte must be 38, but
   decrypted plaintext validation as complete BRC-38 remains wallet duty.

## 6. Verdict

**Fail whole-spec conformance; pass only the filed delivered-bounded
slice.** §4 header triple, §5.1 timestamp form, and §7.7 outputs-row
subset with exact-outpoint updates are implemented and evidenced. The
canonical document — export, parse, JCS, closure, ordering, integrity,
import — is absent. The capability assumption states this honestly;
`delivered-bounded` must not be read as BRC-38 conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add the bad-title lane; cite existing header/timestamp laws in clause 38.
- If wallet-data interchange is ever required, export/import + JCS +
  closure/integrity is a substantial adapter build — scope it explicitly
  rather than widening this row-level module by accretion.
