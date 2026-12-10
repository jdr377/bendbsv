# BRC-30: Transaction Extended Format (EF) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0030.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `1e0c44d8054b96e923b3cac7f8a94922b49ccbd599ba2af07c2f59a53df1d176`.
  Proposal-status layout document, created 2022-11-09; descriptive
  tables, no MUST-language.)
- **Normative dependencies read:** BRC-12 (baseline raw format EF extends).
- **Bend modules reviewed:** `pkgs/transactions/ef_bytes.bend` (sole EF
  codec), `pkgs/transactions/tx_bytes.bend` (raw model/projection target),
  consumers (`multicast_data.bend` dispatch, `tx_builder.bend`).
- **Review date / mode:** 2026-12-09; inspection only (serialize/marker
  re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**wire codec conforms boundedly;
  no EF dispatch in core parsers, semantic layer unused, no quantified law**).

## 1. What the BRC requires

Purpose: let a broadcast service validate signatures/fees without a UTXO
lookup by carrying prev-output amount+script in-band (lines 5–19).
Layout (lines 38–44), EF = baseline raw tx with two changes:

```
version(4B LE) ‖ marker 0000000000EF (6B) ‖ varint(n_in) ‖
  inputs × [prevhash32 ‖ vout4LE ‖ varint(slen) ‖ scriptSig ‖ seq4LE ‖
            prevSatoshis8 ‖ varint(prevScriptLen) ‖ prevLockingScript] ‖
varint(n_out) ‖ standard outputs ‖ locktime(4B LE)
```

Version "currently 2", no distinct EF version field, no reject-others
rule (line 38). Backward-compat design (lines 46, 71–73): a legacy parser
reads EF as 0-in/0-out with far-future locktime and "can in no way be
recognized as a valid transaction" — EF is not backward compatible, but
must not be misread as valid. No `sourceTx` nesting, no `outputsToRedeem`
(the prevout txid+vout in the standard input is the only reference).

## 2. Bend implementation map (`pkgs/transactions/ef_bytes.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Layout: version ‖ marker ‖ counts ‖ extended inputs ‖ outputs ‖ locktime | Record mirrors spec (`:58-64`); `serialize` emits exactly that order with literal marker `[0,0,0,0,0,239]` (`:125-126, 163-171`, verified) | Outputs delegate to BRC-12 serializer |
| Per-input appended fields (prev sats 8B, prev script len+script) | `serialize_input` order txid‖vout‖scriptSig‖seq‖**prev_satoshis verbatim**‖lens+script (`:141-152`, verified); parse mirror incl. exact-8 read (`:220-391` per research) | Prev satoshis opaque 8B LE end-to-end (2³⁹ amount round-trips) |
| Marker required, exact | Parse requires 6-byte marker after version else `BadMarker{}` (`:224-244`) | |
| Exact consumption / canonical varints | Cursor parse, `Trailing{}` on remainder; CompactSize canonical-only (`NonMinimal`) — inherited BRC-12 strictness | Stricter than spec's silence on non-minimal forms |
| Count bounds | Hi-word-zero + fits-remaining before narrowing, else `TooLong{}` (`:246-319`) — same guard for `n_in` and `n_out` in code | Evidence exercises `n_in` only (§5.5) |
| Projection to raw + txid | `to_raw` drops only prev fields per input; EF txid = raw txid, EF bytes never hashed (`:175-197`) | Spec-aligned (legacy-safety design) |
| Semantic validity (money range, nonempty) | `deserialize_transaction` exists (`:515-549`) — **no callers in-repo** (grep-verified); all consumers use syntax-only `deserialize_checked` | Dead stricter layer (§5.3) |
| Integration/dispatch | Raw/BEEF parsers never dispatch EF (marker misparses as zero counters — by spec design, but not a typed signal); explicit `EfBytes` choice required. Multicast (BRC-128) auto-dispatches via `has_ef_marker` (`multicast_data.bend:212-274`); `TxBuilder` carries raw+extended drafts (`tx_builder.bend:31-32, 213-267`) | §5.4 |

Serialize trusts caller invariants: `prev_satoshis` appended verbatim
with no 8-byte check (`:151-152`, verified) — hand-built records can
serialize non-conformantly; parse side always yields exactly 8.

## 3. Correctness argument

Wire correctness is byte-layout identity: serialize∘parse roundtrips
byte-exactly on the known vectors (full tx-004, small, hi-word amounts),
projection drops exactly the two appended fields, and txid is computed
on the projected raw form — matching the spec's purpose (in-band prev
amount/script for fee/signature validation without lookup) at the codec
level. What the codec cannot establish is authenticity of the carried
prev amount/script (nothing cross-checks them against a source
transaction) — that remains the consumer's SPV/script duty, exactly as
with raw inputs.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `ExtendedTransactionBytes`/`EfInputBytes`, closed errors incl. `BadMarker` (`ef_bytes.bend:58-73`) | Serialize-side invariants caller-owned |
| Vectors | 14 wire `ef-*` lanes: known/hi/small roundtrips (tx-004 == SDK `KNOWN_EF_HEX` pin), projects, bad-marker/truncated/trailing, count bounds (`conformance/fixtures/wire/fixtures.jsonl:3-11,17-21`); independent SHA-256d txid cross-check; e2e EF↔raw txid agreement (`e2e_core.bend:292-323` per research) | Two executed lanes (`ef-small-project`, `ef-count-fits-exact`) uncited in capability evidence |
| General proof | Closed laws only: marker serialize, minimal projection, shape, bad-marker/trailing/truncated, EF count-bound set (`LAWS.bend:1882-1904, 9218-9232`) — header concedes full vector exceeded normalizer budget | **No quantified EF roundtrip theorem** (contrast BRC-12 payload laws); capability assumption states generalization is an open proof obligation |
| Kernel | Reflexivity stubs; library scope proof=2 (fixtures-only), kernel=0 (`library.bend:94-99,164`) | Inspection-level verdict only |

Repo cross-check: clauses `30/ef-roundtrip` and `30/cl-30-count-bounds`
are `delivered-bounded` with the honest assumption "EF known-vectors
only; generalisation … stays an open proof obligation." Consistent.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No quantified EF law** (declared open obligation) — evidence is
   known-vectors + checked counts only.
2. **Version unenforced:** any U32 accepted/preserved (all fixtures use
   version 1; spec says "currently 2"). Laxness matches raw-tx layer.
3. **Semantic layer dead:** `deserialize_transaction` (money-range +
   source-amount checks) has zero callers; every consumer uses
   syntax-only `deserialize_checked`, which also accepts zero counters
   (spec says "positive integer") — empty EF parses.
4. **No EF dispatch in core parsers:** raw/BEEF entrypoints misparse EF
   (zero counters + trailing) rather than signalling "is EF"; only
   explicit `EfBytes` choice or BRC-128 multicast marker-sniffing routes
   correctly. Matches spec legacy-safety goal, but integrators must opt in.
5. **Count-bound evidence covers `n_in` only**, though code guards both
   counts and clause text claims both; script-length bound lanes absent.
6. **Serialize doesn't validate** the 8-byte prev-amount invariant (§2).

## 6. Verdict

**PASS (bounded wire-codec conformance) — not general/semantic
conformance.** Layout, marker, extended inputs, canonical varints,
count guards, byte-exact roundtrip/projection, and raw-txid derivation
match BRC-30 exactly on pinned vectors, honestly tiered as
fixtures-only. Residual risks are integration-level: explicit dispatch
required, semantic validation opt-in and unused, version/zero-count
laxness in the checked path, and no quantified theorem.

## 7. Suggested follow-ups (separate tasks, not done here)

- Quantified `deserialize_checked(serialize(ef)) == ef` under a
  well-formedness predicate (mirroring BRC-12's `wf_tx` laws).
- Wire `deserialize_transaction` into at least one consumer path (or
  record syntax-only as the intended boundary in the ledger).
- Cite `ef-small-project` + `ef-count-fits-exact`; add an `n_out`-bound lane.
