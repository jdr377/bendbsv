# BRC-8: Everett-style Transaction Envelopes — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0008.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `e6998329313f2437f85b359accba4e3a618982082b8b9777ae73487b6d0161f8`)
- **Normative dependencies read:** BRC-10 (SPV proof objects, itself a
  pointer to the external TSC format), BRC-12 (raw tx format), BRC-29
  status note (legacy envelope deprecated, 0029.md lines 13–17).
- **Bend modules reviewed:** `pkgs/protocols/tx_envelopes.bend` (sole
  implementation, shared with BRC-13), callers (`pkgs/protocols/actions.bend`
  legacy only), `library.bend` public graph.
- **Review date / mode:** 2026-12-09; inspection only (module header,
  structural validator, verified path entry re-verified directly). No
  code changed, no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded legacy
  boundary outside the public v2 graph; no JSON/hex wire conformance**).

## 1. What the BRC requires

Historical JSON format (status note lines 15–17: current implementations
generally use BRC-62/BRC-95 BEEF instead). Envelope object (lines 21–32):

- Root `rawTx` (required, BRC-12 hex), root `proof` (optional BRC-10),
  root `mapiResponses` (optional signed objects), `headers` (optional
  80-byte header hex array), `pruned: true` (optional dedup marker).
- `inputs` object **keyed by spent-outpoint TXID** (required at every
  level unless `proof` present), each value a recursive envelope:
  `rawTx` + ( `proof` unless nested `inputs` ) + optional `mapiResponses`
  + optional nested `inputs` for unconfirmed chains (lines 24–34).
- Every node is itself a fully valid envelope (line 42). If common
  transactions are deduplicated across depths, later TXID references may
  be omitted but the root **MUST** set `pruned: true` (line 44). mAPI
  responses "should be omitted if proof is given" (line 36, SHOULD).
  Header negotiation is out of scope (line 38). Extensions are documented
  by inheriting standards (lines 48–50).

Note: BRC-8 has **no** `sourceTransaction`/`prevTxRef`/`changeOutputs`
fields — those belong to later wallet interfaces. The Bend record matches
the actual spec shape.

## 2. Bend implementation map

`pkgs/protocols/tx_envelopes.bend` (header `:12-58`, re-verified):

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `rawTx` nonempty + deserializes (BRC-12) at every node | `raw_tx_ok` (`tx_envelopes.bend:145-153`), applied per node (`:254-255`) | **Byte lists, no hex/JSON codec** (header `:53`) |
| Proof-or-inputs at every level | `proof_or_inputs_ok` (`:233-238`), recursive `walk` (`:283-295`), root `everett_envelope` (`:418-427`) | Core structural rule, faithfully implemented |
| Exactly-80-byte headers | Structural length/domain check (`:192-193`) | Ordering/latest-known semantics not checked (§5.5) |
| Attachment shapes (32B hashes) | SPV `root`/`txid` 32B (`:195-198`); mAPI `txid` 32B + opaque payload (`:200-203`, record `:162-163`) | Proof attachment reduced to `{root, txid, height}` (`:159-160`) |
| `pruned:true` for duplicates | Duplicate **raw-byte** detection gates on root flag (`:366-399`) | **Divergent model** — §5.3 |
| Verified ancestry (beyond spec structure) | `verify_everett_envelope` (`:1019-1020`): structural first (`:1009-1017`), proof-txid binding to computed txid (`:890-895, 946-952`), root vs headers/BUMPs (`:767-807, 881-888`), mAPI txid binding (`:853-858`), unproved-node parent coverage (`:867-872, 911-923`), optional PoW (`:816-851`) | Bounded, caller-evidence only; no Script/signature evaluation |
| JSON/hex wire form | **Absent** (declared, `:53`; ledger GAP `tx-envelopes.md:43`) | `wire_compatible: false` in manifest |
| Input-map key binding | Inputs are an unkeyed list (`:165-166`); structural walk never binds parent to spent prevout; verified path hashes parents and checks prev-txid coverage (`:911-923`) | Partial compensation only |
| Public surface | **Not in `library.bend` graph** (verified: no import; only legacy `actions.bend:5` imports it, and that module never calls the validators — envelope carried opaquely, `actions.bend:24-25, 475-478`) | BRC-100 paths use BEEF/`SpvPackage`, never envelopes |

Unused ports remain typed-unavailable (SPV evaluation, mAPI evaluation,
BEEF acceptance — `tx_envelopes.bend:728-745`), reflecting that live
chain-trust anchor selection is a host duty distinct from checking
caller-supplied headers/BUMPs (ledger `:139`).

## 3. Correctness argument

Structural validation is a recursive tree predicate: every node must
deserialize, carry well-shaped attachments, and satisfy proof-or-inputs;
duplicates require the root flag. That is exactly BRC-8's structural
invariant (lines 34, 42) over typed records. The verified path then
binds evidence to computed txids and roots — strictly stronger than the
spec's structural layer, but still not inclusion *acceptance*: headers/
BUMPs are caller-supplied, PoW is an optional caller flag, no trusted
anchor is selected, and no script/signature is evaluated. Presence of a
proof attachment structurally means nothing (header `:43-48`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `EverettEnvelope`/`EverettInput`/`SpvProofAttachment` records; closed `EnvelopeError` discriminants (`tx_envelopes.bend:64-70, 159-178`) | Records cannot express JSON keying, hex form, or absent-vs-empty list fields |
| Vectors | Structural: `conformance/fixtures/tx-envelopes/contract_fixtures.jsonl:1-13` (ok single/nested/two-level, missing-proof-inputs ×2, bad rawTx, headers ok/bad-length, SPV/mAPI hash lengths, pruned duplicate ok/reject, SPV-port-unavailable). Verified: `conformance/fixtures/tx-envelopes/verified_tx_envelopes.mjs:150-160` — `txe-brc8-proof-header-valid`, `-proof-bump-valid`, `-genesis-pow-valid`, `-bad-pow-rejected`, `-nested-ancestry-valid`, `-missing-parent-rejected`, `-mapi-txid-mismatch`, `-proof-txid-mismatch`, `-proof-root-unmatched`, `-nonbyte-header-rejected` (gate-registered, `check_receipts_and_positions.mjs:234-238`) | Fixed trees; verified lanes use caller-supplied headers/BUMPs. **Counts caution:** the same files contain BRC-13 TXO lanes (13 structural file lanes 1–13 are BRC-8; 14–29 are TXO; 5 of 15 verified cases are TXO) — suite totals are not BRC-8-only evidence |
| General proof | Closed laws: proof-or-inputs none/proof, hash-length, SPV-port-unavailable (`LAWS.bend:5458-5492`, header "no universal claims" `:5452-5455`); one quantified law: header nonbyte rejection ∀x (`:15569-15572`) | **No whole-envelope accept/reject law, no `pruned` law, no verified-ancestry law** — those behaviours are fixture-only |
| Kernel | Reflexivity proofs (`PROOF.bend:3934-3960, 11120-11121`); manifest `kernel_checked: false` | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause
`8/tx-envelope-structure-validation` is `delivered-bounded`
(validation scope; assumption: live mAPI/SPV callback resolution is a
host duty) — and notably does **not** cite the stronger `txe-brc8-*`
verified fixtures. `capabilities.json`: `wire_compatible: false`,
`fully_conformant: false`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No JSON/hex codec:** a spec-conformant BRC-8 message cannot enter
   `everett_envelope` without an external adapter decoding hex→bytes and
   JSON→records. Field order/hex convention is a recorded GAP.
2. **Input-map keys lost:** spec keys `inputs` by spent TXID (line 24);
   Bend lists are unkeyed, structural walk binds nothing to prevouts,
   verified path checks parent-txid *coverage* only (§2). No key↔rawTx
   txid equality is ever asserted.
3. **`pruned` model diverges:** spec marks *omitted duplicate TXID
   references* (line 44); Bend requires the flag when duplicate raw
   *bytes* appear, and accepts `pruned:true` with no duplicates at all
   (`tx_envelopes.bend:394-399`). Ledger-recorded GAP. Clearest semantic
   divergence in the module.
4. **Reduced proof attachment:** `{root, txid, height}` only; other
   BRC-10 fields are adapter duty. Structurally `height` is unchecked;
   verified header-path doesn't bind height (BUMP path does).
5. **mAPI opaque:** payload semantics/signatures never evaluated
   (verified path checks txid equality only); mAPI+proof together is
   accepted (spec SHOULD omit, line 36 — ledger resolves accept-and-carry).
6. **Header semantics:** exactly-80-bytes only; ordered-range/
   latest-known meaning, chain linkage, cumulative work, and trust
   anchoring are caller/host duties; PoW check is an optional flag.
7. **Dead error variant:** `MissingRawTx{}` declared (`:64-65`) but
   unreachable — empty rawTx yields `RawTxUnparsable{}` (`:276-281`).
8. **Absent-vs-empty conflation:** `None`/`Nil` representations cannot
   distinguish JSON-absent from JSON-empty list fields.
9. **Deprecated and retained outside public graph:** correct posture per
   both specs' status notes; BRC-29's outputs extension (the historical
   inheriting-standard example) is not represented in this module.

## 6. Verdict

**Delivered-bounded legacy structural/verified-ancestry boundary;
not BRC-8 wire conformance.** Over typed records, the proof-or-inputs
tree invariant, raw-tx deserialization, header/attachment shapes, and
the verified txid/root/ancestry bindings are implemented and
fixture-evidenced (structural + verified suites), with closed-law
support for the smallest predicates. There is no JSON/hex codec, the
input map is unkeyed, `pruned` semantics diverge from the spec's
omission model, mAPI/proof contents are shapes, and the module sits
outside the public v2 graph with BRC-62/95/100 paths carrying all
current wallet traffic. Recommended citation: exactly that sentence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite the `txe-brc8-*` verified fixtures in `capability-evidence.json`
  (they are stronger evidence than the currently cited lanes) or record
  why they are excluded.
- Remove or wire `MissingRawTx{}`; consider a whole-envelope closed law
  for `everett_envelope` accept/reject on the `env-ok-nested` tree.
