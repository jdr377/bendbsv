# BRC-13: TXO Transaction Object Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0013.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `153f81a3a2f916a81283f93d30224e34683ac51030a790895bdf9a2fe4fbb9d3`)
- **Normative dependencies read:** none beyond BRC-12 (raw tx inside
  `tx.r`). The pinned text is a descriptive JSON schema with **no
  MUST-strength validation rules**.
- **Bend modules reviewed:** BRC-13 section of
  `pkgs/protocols/tx_envelopes.bend` (from line 429; same file as BRC-8,
  reviewed separately in `0008-…md`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**typed-record structural
  validator only; JSON TXO construction pipeline absent**).

## 1. What the BRC requires

A JSON object (lines 16–41) `tx{h,r}`, `blk{i,h,t}`, `in[]`, `out[]`,
`coinbase`:

- **Level 1** (lines 43–53): `tx.h` hash, `tx.r` raw tx; `blk.i/h/t`
  block index/hash/time.
- **Level 2** (lines 55–69): per-entry `i` = array index; push data
  `b0,b1,…` (opcodes as `{"op":106}` single-key objects, non-opcodes as
  base64 strings); `lb0,…` base64 when push >512B; `s0,…` UTF-8 search
  strings; `ls0,…` when >512B; `str` full script string; `e` graph edge.
- **Level 3** (lines 71–85): incoming edge `{h, i, a?}` (prev hash/index,
  sender address if parseable); outgoing edge `{v, i, a?}` (satoshis,
  output index, receiver address if linkable).
- **Implementation** (lines 91–94): deserialize raw tx → parse scripts
  into TXO JSON (all levels) → store/filter (Mongo/JQ) → include all
  specified fields. Reference implementation is an external NPM package.

## 2. Bend implementation map

Typed records, no JSON (`pkgs/protocols/tx_envelopes.bend:433-472`):
`TxoPush{kind ∈ PushBinary|PushLargeBinary|PushSearch|PushLargeSearch,
index, value:String}`, `TxoEdgeOut{v,i,a?}`, `TxoEdgeIn{h,i,a?}`,
`TxoOut/TxoIn{i, pushes, s, str, op?, e}`, `TxoTx{h,r}`, `TxoBlk{i,h,t}`,
`Txo{tx, blk?, coinbase, inputs, outputs}`.

| Requirement (bounded claim) | Bend definition (`file:line`) | Notes |
|---|---|---|
| `tx.h` 32B; `blk.h` 32B | Structural checks (`tx_envelopes.bend:598-618`) | `blk.i/t` type-only; `blk` optional (`None` accepted) though spec shows a blk object |
| `tx.r` deserializes | `raw_tx_ok` syntax-only parse (`:152-153, 603-606`) | Zero-in/out raw txs accepted structurally |
| Entry `i` = position | In/out index equality (`:544-560, 620-624`) | |
| Push indices strictly increasing per kind | Four-accumulator monotonicity (`:477-508`) | Weaker than script enumeration (§5.2) |
| Incoming edge `h` 32B; outgoing edge `i` = position | (`:510-518, 580-596`) | Incoming `i`, both `a` fields, outgoing `v` unchecked structurally |
| Verified binding (beyond structure) | `verify_txo`: `tx.h == txid(r)`, in-edges bound to raw prevouts, out-`v` bound to raw satoshis (`:1022-1098` per research) | Still does not bind pushes/`s`/`str`/`op`/`blk`/`coinbase` to scripts |
| JSON construction/filtering pipeline | **Absent** — typed `EnvelopeUnavailable` ports (`:741-745`); no JSON parser/serializer in module (`:53`) | Spec lines 91–94 entirely host duty |

Fields destructured but **never read** by any validator: `coinbase`,
`s`, `str`, `op`, push `value`s, edge `a`s, incoming-edge `i`.

## 3. Correctness argument

The structural validator faithfully implements its stated bounds
(32-byte hashes, entry/edge indexing, per-kind push monotonicity,
checked raw parse) with a fixed invented error precedence
(`:638-716`). The verified layer adds the three bindings that make a
TXO record *about* its raw transaction (hash, in-edges, out-values).
Everything that makes a TXO a TXO in the spec — deriving push data,
opcode objects, >512B variants, search strings, script strings,
addresses, block/coinbase semantics from a raw transaction — is absent:
push contents are opaque strings, never checked as base64/UTF-8, never
tied to script bytes in either layer.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed TXO records + closed error discriminants (`tx_envelopes.bend:433-472`) | Records cannot express the JSON key forms (`b0`, `{"op":n}`) |
| Vectors | Structural lanes `txo-ok-*`/`txo-rej-*` (`conformance/fixtures/tx-envelopes/contract_fixtures.jsonl:14-29` — note lanes 1–13 in this file are BRC-8, not TXO); verified lanes `txe-brc13-*` incl. `TxidMismatch`/`InputMismatch`/`OutputMismatch` (`verified_tx_envelopes.mjs:161-165`) | `verify_txo` has **no laws and no capability citation** — runner evidence only |
| General proof | Four closed BRC-13 laws: push increase/decrease, edge-out ok/bad (`LAWS.bend:5474-5488`, under "no universal claims" header `:5452-5455`) | Single-input pins; no whole-object law |
| Kernel | Reflexivity proofs; manifest bounded | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `13/txo-object-validation`
is `delivered-bounded` ("hash widths, monotonic push indices, edge
indexing"; assumption: full JSON pipeline host duty). Promotion rests on
two validation-scope laws + one validation fixture. Honest label.

## 5. Gaps, divergences, and adapter-delegated parts

1. **The JSON format/construction pipeline does not exist** (main gap):
   no parser, serializer, raw-tx→TXO constructor, or filter in-tree.
   The `b0/lb0/s0/ls0/{"op":n}` key→`PushKind` mapping an adapter needs
   is defined nowhere in-repo.
2. **Push semantics absent:** values unchecked (base64/UTF-8), >512B
   `lb`/`ls` threshold unenforced both directions, opcode-object form
   modelled as a separate never-read entry `op` field, `s`/`str`
   unchecked, per-push search strings ambiguous between `PushSearch`
   pushes and entry `s`.
3. **Ordering weaker than spec enumeration:** per-kind strict increase
   only — gaps allowed, first index need not be 0, cross-kind
   interleaving/duplicates unchecked, never bound to actual script
   pushes (even in `verify_txo`).
4. **Level-1 holes:** `blk` optional, `blk.i/t` unchecked, `coinbase`
   never validated (fixture admits "documented gap"); structural layer
   accepts `tx.h ≠ txid(r)` and empty txs.
5. **Error precedence invented** (spec defines no errors) — multi-fault
   inputs get deterministic but unspec'd first errors; fixtures are
   single-fault.

Mitigating context: the pinned spec is descriptive (no MUSTs), so most
items are absent validation rather than violations; and the capability
claim bounds itself to exactly what is checked.

## 6. Verdict

**Partial: delivered-bounded typed-record validation only; not a
conforming BRC-13 JSON TXO implementation.** Hash widths, indexing, and
push monotonicity over invented records are implemented and
closed-law/fixture-evidenced, matching the capability claim. The spec's
core deliverable — constructing/filtering the JSON TXO object from a raw
transaction with full push/opcode/>512B/search/blk/coinbase semantics —
is an unavailable host port, and the stronger `verify_txo` bindings are
runner-evidenced only. Do not cite suite totals from the shared
tx-envelopes file as BRC-13 coverage (half its lanes are BRC-8).

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite `verify_txo` lanes in `capability-evidence.json` or add laws for
  the three bindings (txid, in-edge, out-value).
- If JSON TXO support is ever needed, the constructor (raw tx → pushes/
  opcodes/search strings/addresses) is a new adapter-scoped build with
  its own fixtures against the NPM reference shapes.
