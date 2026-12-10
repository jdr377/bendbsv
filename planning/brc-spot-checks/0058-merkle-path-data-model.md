# BRC-58: Merkle Path Data Model — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0058.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `53290b1384baf40aae986dc8665209b28e53d1e7e087d6cfdab49c0c461eaf7c`.
  JSON model passed lookup-service → lite client; called "path" not
  "proof" because a header is required to validate, line 12.)
- **Normative dependencies read:** BRC-10 external TSC standard (0058
  lines 10, 79–83: renames only — `txOrId`→external txid key, `nodes`→`path`).
- **Bend modules reviewed:** `pkgs/protocols/legacy_merkle.bend`
  (BRC-58/61 home — **not** `pkgs/merkle/`, which is BRC-74 BUMP, the
  conversion target). Outside public `library.bend` graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: record/emission/
  conversion/fold implemented; JSON ingestion and txid binding absent**).

## 1. What the BRC requires

Object keyed externally by 32-byte txid hex (not contained in object,
line 16); body exactly `{"index": <number>, "path": [<32B hex>, …]}`
(lines 20–32) — index "technically has no MAX size" (line 24); no flags/
target/height/header fields. Use algorithm (38–45): reverse hex→bytes,
fold SHA256d with side by successive index LSBs (shift per level), final
reversed hash = Merkle root; root→header lookup + longest-chain makes
it a proof. Separate larger "Merkle Proof JSON" envelope with block
header/work/height exists for court evidence (51–74); day-to-day only
`{index,path}` kept (49).

## 2. Bend implementation map (`legacy_merkle.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `{index,path}` record, txid external | `LegacyPath{index:U64, path}` no txid (`:102-105` per research) | Host binds txid (§5.3) |
| 32-byte hash entries | `legacy_path` rejects non-32/non-byte (`BadHash`, `:169-282`) | Empty path legal as record; conversion rejects (`EmptyPath`) |
| Deterministic JSON emission | `legacy_path_to_json` compact, reversed-hex (`:335-368`) | **Emission only — JSON parsing is host ADAPTER** (`:30-32, 77-79`) |
| §Use fold (sibling `(index>>h)^1`) | Two routes: `legacy_to_bump` conversion to BRC-74 (`:226-373`) and direct `compute_legacy_merkle_root` LSB fold (`:867-934`) | Header claim "does not compute a root" (`:61-64`) is **stale** vs direct fold |
| Root→header check | `verify_brc58_path_against_header`: root vs supplied header merkle_root, optional PoW (`:955-982`) | No longest-chain/trusted-anchor semantics |
| Merkle Proof envelope (block{…}) | **Explicitly not modeled** (`:65-68`) | GAP G3 |
| Index range | Record U64; **emission refuses hi-word≠0** (`:303-313`) | >2³²−1 unemittable vs spec "no MAX size" |

BUMP conversion produces single-target BUMP (flag-02 leaf + flag-00
siblings, never flag-01 dup); `legacy_to_bump` itself performs no
validation pass (reducer's job downstream).

## 3. Correctness argument

Emission is byte-exact for the published example (law-pinned), conversion
offsets `(index>>h)^1` match §Use, and the direct fold mirrors the same
parity rule — root computation is correct for well-formed records
against independent fixtures. But ingestion (JSON→record with
hex-reversal) doesn't exist, txid↔record binding is caller discipline
(record carries nothing to mismatch), and header verification is
root-equality against a supplied header only. Direct-fold duplicate
handling (empty sibling = double-in-place, labelled BRC-58 `*` marker)
imports a TSC/BUMP convention BRC-58 §Use never defines, and bypasses
record validation entirely.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `LegacyPath` + closed validators | No JSON-input contract |
| Vectors | Contract lanes: path ok/bad-hash, empty-path-ok, to-json-ok, to-bump ok/empty/bad-txid (`contract_fixtures.jsonl:1-7`); verified synthetic roots (4-leaf/3-leaf/genesis, dup-marker, wrong-root) (`verified_legacy_merkle.mjs:82-89`) | Published example pinned for emission/conversion; no JSON-input lane (none can exist — no parser) |
| General proof | Closed: to-json fixture, to-bump fixture, empty-conversion fixture; **only quantified BRC-58 law**: `is_32` nonbyte rejection ∀x (`LAWS.bend:15574-15577`) | No quantified roundtrip/fold law |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `58/cl-58-json` is `delivered-bounded`
("exact prefix match…; roundtrip preserved; empty-path accepted")
citing only the to-json fixture+law. Its "roundtrip preserved / preserved
bit-exactly" (assumption) overstates an **emit-only** boundary — nothing
ingests JSON to round-trip.

## 5. Gaps, divergences, and adapter-delegated parts

1. **JSON ingestion absent** (main gap): parsing, hex-reversal, number
   handling host duties. Clause "roundtrip" language should be corrected to emission.
2. **Txid binding external/unchecked in conversion:** caller argument
   shape-checked only; key↔object correspondence entirely host-side.
3. **Merkle Proof envelope not modeled** (GAP G3) — court-evidence form absent.
4. **Index emission capped <2³²** vs spec's unbounded JSON number.
5. **Empty-path asymmetry:** legal record, conversion rejects
   (`EmptyPath`), direct fold handles genesis — routes disagree.
6. **Dup-marker inconsistency:** direct fold accepts empty sibling as
   `*` duplicate (undefined in BRC-58) bypassing record validation.
7. Header check has no longest-chain/anchor semantics (spec line 45).

## 6. Verdict

**Partial (delivered-bounded, accurate only read narrowly).** The
`{index,path}` record, 32-byte validation, deterministic emission,
§Use conversion, and fold/header-root check are implemented and
pinned for the published example. JSON parsing, txid-key binding, the
Merkle Proof envelope, and full-range index emission are absent/host.
`delivered-bounded` is defensible; "bit-exactly preserved / roundtrip"
is not — fix clause language to emission-only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add JSON ingestion (parser + hex-reversal) with roundtrip lane, or
  record emission-only explicitly in clause 58.
- Remove stale "does not compute a root" header line; align dup-marker
  handling between record validation and direct fold.
