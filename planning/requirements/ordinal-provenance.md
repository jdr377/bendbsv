# Ordinal provenance — requirements ledger

Bead: `bsv-plan-cat-ordinal-provenance` (Batch VII, worker lane).
Contract module: `pkgs/protocols/ordinal_provenance.bend`.
Fixture suite: `conformance/fixtures/ordinal-provenance/contract_fixtures.jsonl`
(runner: `conformance/ordinal_provenance_contract_runner.bend`; generator:
`conformance/fixtures/ordinal-provenance/generate_contract_fixtures.py`).
Laws: `LAWS.bend`, block `bsv-plan-cat-ordinal-provenance`; proofs `PROOF.bend`
(`Laws.bsv_plan_cat_ordinal_provenance_*_fixture`).

**Coverage statement.** This ledger records the exact named boundary for
outpoint/origin/provenance and basket-remittance records of the 1Sat
Ordinals family. **Contract coverage is not whole-BRC conformance.** Every
normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/ordinal_provenance.bend`
  and/or cited fixtures/laws. Scope is exactly the cited inputs; no
  universal claim.
- **DEPENDENCY** — a named module/bead owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (JSON framing,
  storage, wallet policy, BEEF mutation, network/chain tracking, UI).
- **GAP** — a normative requirement not implemented and not modeled behind
  a port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated record is **never** a performed action and **never** a proven
claim: an `OriginClaim` is data, a `Provenance` record is structure. No
validator in this module can return "verified", "authenticated" or
"authentic". The ancestry graph (BRC-159 walk, sat ordering per hop, BEEF
structural checks, BEEF→transaction decoding) is the separate graph
validator's duty and is **not** implemented here — by design of this bead.
`graph_validator_port_availability()` reports `Unavailable{}`; no
caller-supplied boolean stands in for that operation anywhere.

## 0. Scope directives (from the bead)

Line in the sand, kept honestly throughout:

- **Ancestry validation stays in the separate graph validator.** No
  sat-ordering hop check, no tip→origin walk, no BEEF walk is implemented
  or sketched here — not even as "reference" code. The only ancestry-adjacent
  artifact is the typed port.
- **Never enumerate individual satoshis.** Nothing here iterates over sat
  positions; identity is checked at the typed-record level (U64 two-word
  satoshis, exactly-1 check).
- **Keep the boundary coherent:** origin/outpoint/provenance and
  basket-remittance records. Baskets, transfers, mints, burns, listings
  are elsewhere (BRC-147 flows are ADAPTER/emulation, never invented here).

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-159 | Outpoint (binary) | `txid` exactly 32 bytes; `vout` travels as `U32` | txid byte-order vs chain convention (host boundary); spendability (chain facts) |
| 2 | BRC-159 | Outpoint (text) | `<64 hex><_><decimal>` and `<64 hex><.><decimal>` parse to the SAME record; hex case-insensitive; vout non-negative decimal, no leading zeros except single `0`, checked U32 range; equality on parsed bytes | writer-side byte order for the txid hex half (host; both orders occur in the wild, AMBIGUITY A2) |
| 3 | BRC-159 | Dot/underscore normalization | reader normalizes both forms everywhere (`outpoint_text_eq`); comparisons never touch raw strings | writer-side underscore MUST (ADAPTER) |
| 4 | BRC-159 | Token / SatOutput | satoshis carried as checked two-word `U64`; exactly 1 enforced | sat *position* assignment (the BRC-159 walk) — DEPENDENCY/GAP |
| 5 | BRC-147 | `1sat` basket identifier | name is exactly `1sat` after `Amounts.normalize_brc46_name` (trim + lowercase); normalized name returned | other basket profiles; BRC-99 `p ` schemes |
| 6 | BRC-147 | Eligibility rule 1 | identity outputs carry exactly 1 satoshi (`sat_output`, `one_sat`) | eligibility rules 2–3 (ADAPTER/host intent); basket placement policy (ADAPTER) |
| 7 | BRC-147/BRC-150 | Origin claim | claim is a typed record around shape-checked outpoint; no authenticity is inferable | the binding proof (graph validator + BEEF) — DEPENDENCY |
| 8 | BRC-150 | Provenance v2 (structural) | `v === 2` (non-2 → `UnsupportedVersion{}`); origin/tip/path elements are well-formed outpoints; path nonempty; tip === path[0]; origin === path[last] (unnormalized-free comparison via parsed bytes); `beefB64` canonical RFC 4648 base64 decoding to ≥ 1 byte | that beefB64 bytes parse as BEEF (graph validator); hop/sat-order validity; atomic-subject equality; BEEF coverage rules (DEPENDENCY) |
| 9 | BRC-147 | Basket remittance (CI) | `origin`/`content` when present are outpoint strings (normalized compare); `name`/`app` are opaque case-preserving passthrough; embedded `provenance` re-validated by the v2 structural check | JSON framing (ADAPTER); store-and-forward of unknown CI keys (ADAPTER, BRC-37); tags (ADAPTER) |
| 10 | BRC-147/BRC-150 | Claims vs proof | no verdict constructor in this module expresses "proven"/"authentic"; success carries only structure | — (by construction) |

## 2. Clause ledger

### 2.1 BRC-45 — Definition of UTXOs as Bitcoin Tokens (tokens/0045.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "UTXOs … the central framework of tokenization" (§Argument) | **CONTEXT** | scope principle; no executable boundary |
| "In UTXO-based transactions, the recipient can independently validate the transaction" | **ADAPTER** | recipient-side validation is the whole trust model; realized via BRC-9/62/95 adapters, not here |
| "Miners play an integral role in preventing double-spend attempts" | **ADAPTER/CONTEXT** | consensus layer, never contractable in this module |

### 2.2 BRC-147 — 1Sat Ordinals Basket Profile for BRC-46 / BRC-100 (tokens/0147.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "The basket name is the UTF-8 string `1sat`" / "After normalization, conforming use of this profile MUST use exactly `1sat`" (§Basket identifier) | **IMPLEMENTED** | `basket_1sat` — `1Sat` → `Done{"1sat"}`; `1satx` → `Fail{Bad1SatBasket{}}`; fixture `op-basket-1sat-ok` / `-reject`; law `bsv_plan_cat_ordinal_provenance_basket_1sat_ok_fixture` / `..._reject_fixture` |
| "This identifier does **not** use the BRC-99 reserved `p ` prefix" (§Basket identifier) | **IMPLEMENTED (trivial)** | the constant is `1sat`; nothing else reaches `basket_1sat` positive |
| Eligibility rule 1: "`satoshis === 1`" (§Eligibility) | **IMPLEMENTED** | `one_sat`, `sat_output`; fixture `op-one-sat-ok` / `op-one-sat-reject`; laws `bsv_plan_cat_ordinal_provenance_one_sat_fixture` / `..._one_sat_reject_fixture` |
| Eligibility rules 2–3: "The output is intended as a 1Sat Ordinals tip…" / "The sender or importer reasonably believes the tip belongs to a 1Sat *origin*" (§Eligibility) | **ADAPTER** | intent/belief are host policy; not mechanically decidable |
| "Wallets MUST NOT place ordinary payment change or multi-sat outputs into `1sat` merely to attach ordinal-looking tags" (§Eligibility) | **ADAPTER** | writer-side wallet policy; this module only provides `one_sat` |
| "Outputs that fail eligibility MAY still appear if a buggy sender used the basket…" (§Eligibility) | **ADAPTER** | receiver treatment is wallet policy |
| "BRC-100 wire `outpoint` fields use **dot** form… 1Sat Ordinals / OrdFS commonly use **underscore** form" (§Outpoint encoding) | **IMPLEMENTED** | both parse to the same `Outpoint`; fixtures `op-outpoint-text-underscore-ok` / `-dot-ok`; laws `..._outpoint_text_underscore_fixture` / `..._outpoint_text_dot_normalize_fixture` |
| "Conforming implementations MUST treat `txid.vout` and `txid_vout` as the same outpoint when `txid` is 64 hex chars and `vout` is a non-negative decimal integer" (§Outpoint encoding) | **IMPLEMENTED** | equality defined on parsed bytes (`outpoint_text_eq`, `outpoint_eq`) — hex case may differ, value identity holds |
| "Inside this profile's `customInstructions` object, `origin` and `content` MUST use underscore form. Tag values … MUST use underscore form. Readers MUST normalize before comparison." (§Outpoint encoding) | **IMPLEMENTED (reader)** | this module normalizes both forms on read; the writer MUST is a writer-side rule — **ADAPTER** |
| Tags table + tag rules (`ordinal`, `origin`, `content:`, `type:`, `name:`, `app:`, `collection:`, `creator:`…) (§Tags, §Origin tag, §`type:`) | **ADAPTER** | tags are BRC-46/BRC-100 filter/display keys; non-authoritative; not modeled (no claim here); the `origin`/`content`/`collection` underscore requirement for tag *values* is a writer rule — ADAPTER |
| "Unknown tags MUST be preserved when transporting the output" (§Tags) | **ADAPTER** | transport duty |
| "`customInstructions` MUST be a UTF-8 JSON object serialized as a string (matching BRC-37 examples)" (§Custom instructions) | **ADAPTER** | JSON framing is a host adapter; the shape is modeled as typed records, not invented wire bytes |
| CI field contract: `origin` string, underscore, SHOULD | **IMPLEMENTED (reader)** | present ⇒ must parse as outpoint (either form) else `BadRemittance{}`; fixture `op-remittance-bad-origin`; law `..._remittance_bad_origin_fixture` |
| CI field contract: `content` string, underscore, SHOULD | **IMPLEMENTED (reader)** | same; fixture `op-remittance-bad-content` |
| CI field contract: `name` string, SHOULD | **IMPLEMENTED** | opaque case-preserving passthrough; fixture `op-remittance-claims-passthrough` |
| CI field contract: `app` string, MAY | **IMPLEMENTED** | same passthrough |
| CI field contract: `provenance` object, SHOULD on transfer when available | **IMPLEMENTED** | embedded provenance must pass the BRC-150 v2 structural check; fixture `op-remittance-bad-provenance` |
| "Additional JSON keys are permitted and MUST be ignored by readers that do not understand them" / "Readers that do not understand `provenance` or `content` MUST still store and forward the entire string unchanged" (§Custom instructions) | **ADAPTER / GAP G1** | store-and-forward of unknown keys is the host adapter's duty (BRC-37); not invented here; no re-encoding is performed |
| §Derivative / reference content rules 1–3 (`content` shared-media outpoint; MUST preserve existing `content` when not replaced; `content` is a display claim) | **ADAPTER / AMBIGUITY A4** | writer-side resolution + receiver display; `content` is explicitly not authenticity (this module asserts nothing about it beyond well-formedness) |
| Hold and list (`listOutputs`), Transfer (`createAction`), Import (`internalizeAction`), template JSON shapes | **ADAPTER** | BRC-100 wallet flows; no boundary here |
| Payment separation ("Spending or revealing `1sat` basket outputs is **not** a BRC-29 / default-basket payment…") | **ADAPTER** | wallet policy |
| "**Tag / metadata spoofing** — Without provenance verification, a sender can attach another inscription's `origin` and `name`" (§Security considerations) | **ADAPTER (documented)** | claims are never proof; this module returns no authenticity verdict; see §Claims vs proof rows |
| "**Basket pollution** … receivers should re-check `satoshis` and inscription rules" (§Security considerations) | **IMPLEMENTED (support)** | `one_sat` / `sat_output` provided; enforcement is receiver host policy |
| "**Burn** — … Do not continue `origin:` claims across a burn" (§Security considerations) | **ADAPTER/GAP** | burn detection is the BRC-159 transfer rule — GAP G3 |
| "**Indexer trust** …" (§Security considerations) | **ADAPTER** | indexers are never authoritative here |
| §Compatibility ("Wallets that do not implement this profile MUST still store and forward unknown baskets' `customInstructions` and tags unchanged") | **ADAPTER** | BRC-37 store-and-forward, host duty |
| BRC-37 outpoint/`customInstructions` framing | **DEPENDENCY (out of bead)** | BRC-37 not in this bead's pin list; its role is the embedding format |

### 2.3 BRC-150 — 1Sat Provenance Remittance for Basket `1sat` (tokens/0150.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "Provenance is embedded as the `provenance` field of the basket profile's `customInstructions` JSON object" (§Transport) | **IMPLEMENTED** | `BasketRemittance.provenance` embeds `Provenance`; re-validated by `provenance.check` (same code path) |
| "Wallets that do not implement this BRC MUST still store and forward unknown `customInstructions` unchanged" (§Transport) | **ADAPTER** | BRC-37 store-and-forward, host duty |
| Scope: "The output is associated with basket `1sat` as defined in BRC-147 (after BRC-46 name normalization)" + "The tip being transferred or internalized is a 1-satoshi output" (§Scope) | **IMPLEMENTED (support)** | `basket_1sat` + `one_sat`/`sat_output` provided; binding a remittance to a held tip is the receiver's comparison (uses `outpoint_text_eq`) |
| `v`, number, MUST — "Schema version. This BRC defines `2`." (§Provenance object) | **IMPLEMENTED** | `U32.is_eq(v, 2)`; else `UnsupportedVersion{}` (Fail, never Done); fixture `op-provenance-version-reject`; law `..._provenance_version_reject_fixture` |
| `origin`, string, MUST — "Inscription origin outpoint in underscore form `txid_vout`" | **IMPLEMENTED (reader-normalize)** | parsed/normalized; well-formedness enforced; underscore-form writer rule is **ADAPTER** |
| `tip`, string, MUST — "MUST equal `path[0]`" | **IMPLEMENTED** | `tip_binds` (record equality on parsed bytes); fixture `op-provenance-tip-mismatch`; law `..._provenance_tip_mismatch_fixture` |
| `path`, string[], MUST — "Ordered outpoints tip → … → origin, inclusive. Length ≥ 1" | **PARTIAL / DEPENDENCY** | nonempty enforced; each element must parse as an outpoint; the *ordering claim* (that consecutive elements are 1→1 transfer hops under sat ordering) is ancestry — **GAP G2 / DEPENDENCY** (graph validator; not implemented anywhere in-tree). This module preserves the list verbatim and never fabricates or reorders it |
| `beefB64`, string, MUST — "Base64 encoding of BEEF (BRC-62)… AtomicBEEF (BRC-95) is allowed only when it still covers that set" | **PARTIAL / DEPENDENCY** | canonical RFC 4648 base64 with ≥ 1 decoded byte enforced (`beef_b64_ok`); that the bytes are BEEF, and AtomicBEEF coverage, are the graph validator's — **DEPENDENCY**; fixtures `op-provenance-beef-bad-base64` / `-empty`; law `..._provenance_beef_base64_fixture` |
| `contentType`, string, OPTIONAL — "Hint from the origin `ord` envelope content-type field when known" | **IMPLEMENTED** | passthrough; no constraint claimed (none normatively stated for the remittance itself); content-type semantics belong to BRC-160 — **GAP G4** |
| "Provenance objects with `v !== 2`, or path-only packages without `beefB64`, are **not** defined by this BRC and MUST NOT be considered conforming remittances" (§Non-conforming versions) | **IMPLEMENTED** | `UnsupportedVersion{}` / nonempty-base64 rule are hard Fails; there is no fallback verdict and no lenient mode |
| Sender requirement (1–7: determine origin; prefer extending prior remittance; construct path; assemble beefB64 incl. preceding input sources; prefer full BEEF; self-verify; MAY omit provenance rather than guess) (§Sender requirements) | **ADAPTER / DEPENDENCY** | sender behavior and indexer-assisted discovery are host duties; BEEF assembly for funding-source inclusion is the graph validator's — DEPENDENCY |
| Receiver step 1 — Parse (beefB64 as BEEF/AtomicBEEF) | **DEPENDENCY** | graph validator; this module checks base64 shape only |
| Receiver step 2 — Structure (`Beef.verifyValid`) | **DEPENDENCY** | graph validator (`pkgs/transactions/beef_validate.bend` / `atomic_beef.bend` role; not re-implemented here) |
| Receiver step 3 — Atomic subject: "If the bytes are AtomicBEEF, the subject txid MUST equal the tip's transaction id" | **DEPENDENCY** | graph validator decode; this module contributes `tip_binds` for the record side only |
| Receiver step 4 — Tip binding (direct): "If `provenance.tip` and `path[0]` equal tip outpoint `T` after normalization, continue" | **IMPLEMENTED (record side)** | self-consistency of the record is checked; the comparison `T` vs `record.tip` is one `outpoint_text_eq` at the host boundary (exported); fixture `op-provenance-tip-mismatch` |
| Receiver step 5 — Tip binding (parent remittance, settle-style inherit) | **GAP G2** | requires spending the parent as a 1-sat vin + BRC-159 sat ordering on `T → P`; not implemented; MUST fail closed in any real deployment until it lands |
| Receiver step 6 — Origin binding: "`path[path.length - 1]` MUST equal `provenance.origin`" | **IMPLEMENTED** | `origin_binds`; fixture `op-provenance-origin-mismatch`; law `..._provenance_origin_mismatch_fixture` |
| Receiver step 7 — Ordinal continuity (per hop: child spends parent as input vin that is the ordinal input under sat ordering; input satoshis === 1) | **GAP G2 / DEPENDENCY** | the BRC-159 walk; no in-tree module implements it; any implementation here would violate this bead's scope line |
| Receiver step 8 — One-sat: "For each outpoint in `path` present in the BEEF with a known satoshi value, that value MUST be `1`" | **DEPENDENCY / IMPLEMENTED (support)** | the BEEF access is a dependency; the `one_sat` predicate for typed records is provided (`SatOutput`) |
| Receiver step 9 — Inscription: "The locking script of `origin` MUST contain a valid first `ord` envelope…" | **DEPENDENCY (sibling bead)** | inscriptions boundary `bsv-plan-cat-inscriptions` (Batch VII worker lane; not yet implemented at time of writing) + GAP G5; port: `ord_envelope_port_availability()` |
| Receiver step 10 — Headers (RECOMMENDED): ChainTracker per BRC-67 | **ADAPTER / port** | `chain_tracker_port_availability()` → `Unavailable{}`; fabricating a `True` header check is forbidden |
| "On success, the receiver MAY treat `provenance.origin` as the proven origin for tip `T`" | **AMBIGUITY A5** | this module has no "proven" constructor at all — by design a `Done` here means *structurally consistent*, never *proven* |
| Compatibility: "Partial BEEF (structurally valid but missing a path transaction or a preceding input source needed for sat ordering) MUST fail verification" | **DEPENDENCY** | graph validator duty |
| Compatibility: Outpoint BEEF / "never enumerate satoshis" | **ADAPTER/DEPENDENCY** | wire alternative is BRC-158's; not modeled |
| §Scalability (informative) | **CONTEXT** | not normative |
| "Missing sats → the hop cannot be proven; omit provenance rather than guessing" (§Sender requirements step 4) | **ADAPTER** | sender honesty is host policy; this module provides base64 shape checks only |

### 2.4 BRC-159 — 1Sat Ordinals: Single-Satoshi Tokens and Origin Tracking (tokens/0159.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "An **outpoint** is transaction id + output index" (§Outpoints) | **IMPLEMENTED** | `Outpoint{txid: +List<U32> (32 bytes), vout: U32}`; fixture `op-outpoint-ok` / `-short-txid`; laws `..._outpoint_ok_fixture` / `..._outpoint_short_txid_fixture` |
| Underscore / dot string forms; "Both denote the same outpoint when `txid` is 64 hex characters and `vout` is a non-negative decimal integer" (§Outpoints) | **IMPLEMENTED** | parse both; record equality; hex case-insensitive (A2) |
| "Implementations that accept external references MUST treat the two forms as equal after normalization" (§Outpoints) | **IMPLEMENTED** | `outpoint_text_eq`; law `..._outpoint_text_dot_normalize_fixture` |
| "A **1Sat token** is a chain of **1-satoshi** outputs" / "Only outputs with exactly 1 satoshi are part of a chain" (§Token) | **IMPLEMENTED** | `SatOutput`, `one_sat` (two-word U64, exactly `U64{1,0}`) |
| "The **origin** is the outpoint of the first 1-satoshi output in the chain" (§Origin) | **IMPLEMENTED (shape)** | `OriginClaim{outpoint}`; the claim is data, **never** proof; fixture lanes `op-origin-claim-ok` / `-bad-txid`; no dedicated law (shape check only) |
| "While held, exactly one output in the chain is unspent — the token's current location" (§Token) | **ADAPTER** | UTXO set is chain state |
| "Satoshis flow input→output in order. … The *n*th satoshi spent is the *n*th satoshi created" + "Forward (spend) …" rule (§Sat ordering and transfer) | **GAP G2** | the BRC-159 transfer/sat-ordering rule; not this bead's boundary; would be the ancestry engine's core |
| "Finding origin from an outpoint" walk (`proveOrigin`) | **GAP G2** | the tip→origin ancestor walk; not implementable inside the named boundary; would violate the bead's ancestry scope line |
| Security: "Do not spend 1Sat token outputs in ordinary payments unless a transfer is intended" | **ADAPTER** | wallet policy |
| Security: "**Claimed origins** — A string `origin: …` is not proof" | **IMPLEMENTED (support)** | no claim-to-proof coercion exists; `OriginClaim` carries no authority; documented |
| Security: "**Output order** — Builders must place each token satoshi in the intended 1-satoshi output" | **ADAPTER** | builder duty |
| "A mere spend of the parent as *some* input is not sufficient" (§Examples, funding-first) | **GAP G2** | the funding-before-ordinal case is precisely the hop check under G2 |
| Security: "**Proof packages** — Offline tip→origin proofs … specified in BRC-150" | **CONTEXT** | cross-reference only |

### 2.5 BRC-45 (again, as the tokens-0045 pin)

See §2.1. BRC-45 contributes no normative executable clause for this boundary.

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/ordinal_provenance.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-ordinal-provenance` | closed-vector laws; U64 two-word identity; text forms |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-ordinal-provenance` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/ordinal-provenance/contract_fixtures.jsonl` | runner `conformance/ordinal_provenance_contract_runner.bend`; generator `generate_contract_fixtures.py` (deterministic, provenance per lane) |
| Bounded isolated law probe | `.scratch/op_laws_min.bend` + `.scratch/op_proof_min.bend` (scratch, gitignored) | laws-only minimization; ALL PROOFS CHECK in ≈ 9.3 s |

Receipts (this checkout, 2026-11-18):
`bend conformance/ordinal_provenance_contract_runner.bend --check-only` →
ALL PROOFS CHECK. Fixture suite executed under the **interpreter backend**
(`--backend interpreter`): **32/32 fixtures PASS** (exit 0; run_seconds ≈
11.3; peak_rss ≈ 648 MB; compile evidence deferred, clang note in report).
**Native backend: `bend conformance/ordinal_provenance_contract_runner.bend -o …`**
fails at compile time with `Error: the machine stack overflowed (a deep
recursion, or a literal too large to expand)` — same known failure class as
auth/overlay-core/wallet-crypto/identity-app/hd under native emission.
No native run is claimed for this lane. Module check
`bend pkgs/protocols/ordinal_provenance.bend --check-only` → ALL PROOFS CHECK.
Isolated law probe → ALL PROOFS CHECK in 9.3 s. No existing law weakened or
deleted; the full global gate is the integration batch's to run.

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | Unknown-key store-and-forward of `customInstructions`/tags (BRC-37 behavior) | the host adapter owns persistence; this module models the display/provenance subset only; inventing a forwarding contract would widen the bead |
| G2 | BRC-159 sat ordering / ordinal continuity per path hop; settle-style parent remittance (receiver steps 5, 7); the `proveOrigin` walk; funding-before-ordinal handling | ancestry validation is the separate graph validator's duty by explicit bead scope; no in-tree module implements sat ordering (searched: no `sat_ordering`/`ordinal` in `pkgs/transactions/`) |
| G3 | Burn/re-origin handling (BRC-147/159 "do not continue claims across a burn") | transfer-side rule; belongs with transfer beads, not the provenance check |
| G4 | `contentType` semantic validation (media type grammar vs the origin envelope's content-type) | content-type semantics belong to BRC-160 (`bsv-plan-cat-inscriptions`); this module passes the string through and pins nothing about it |
| G5 | Envelope validity at the origin (receiver step 9) | the inscriptions boundary bead; not yet implemented (Batch VII worker lane at time of writing) |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | Ancestry boundary: hop validation is the graph validator's; this module rejects nothing it cannot see. A structurally consistent provenance record is NOT a verified tip↔origin binding | module header; §2.3 rows; §0 |
| A2 | Hex case for the txid half of outpoint text strings is accepted either case (the BRC pins neither); byte order *within* the txid hex string is whatever the writer emitted — comparisons happen on parsed bytes, so no interop confusion is possible, but this module does not define a canonical display order | `hex_bytes`, `outpoint_from_string`; §1 #2; this row |
| A3 | vout canonical decimal: no leading zeros except the single character `0`. The BRC texts pin "a non-negative decimal integer" but not leading zeros; zero and `"0"` are legal | `vout.go`; fixture `op-outpoint-text-leading-zero`; this row |
| A4 | `content` mis-pointing (forged shared-media outpoint) is a display-only failure mode; this module validates shape only and never claims media authenticity | `remittance` lanes; §2.2 pointer rows; this row |
| A5 | A `Done` from `provenance.check`/`remittance.check` means *structurally consistent*, never *proven*; there is deliberately no verdict constructor naming "verified" in this module, so a caller cannot accidentally treat structure as proof | module header; §2.3 A5 row; this row |
| A6 | `beefB64` empty string is rejected (decodes to zero bytes, cannot be a BEEF). A BEEF blob itself is not structurally examined; only base64 shape and nonempty payload are asserted | `beef_b64_ok`; fixture `op-provenance-beef-empty`; this row |
| A7 | `path` element order is preserved verbatim and never fabricated; the *semantic* ordering (each consecutive pair is a 1→1 transfer hop) is unverifiable here and remains G2 | `path_scan`; this row |
| A8 | Names/apps are case-preserved opaque strings; no lowercasing, no normalization, no control-character stripping is applied to them anywhere in this module (BRC-147: the CI object values "can preserve case") | `remittance.*`; fixture `op-remittance-claims-passthrough`; this row |
| A9 | `1satx`, `1sat tokens`, `OneSat` are all `Bad1SatBasket{}` after normalization; only exactly `1sat` passes | `basket_1sat`; §2.2 row 1; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| txid 01×32 | `[1×32]` bytes; text `0101…0101` (64 chars, 32 pairs of `01`); tip vout `3` (synthetic shape constant) |
| origin 02×32 | `[2×32]` bytes; text `0202…0202_4` (synthetic) |
| third hop 03×32 | `[3×32]` bytes; text `0303…0303_5` (synthetic) |
| `3q2+7w==` | base64(`DE AD BE EF`) = canonical nonempty payload constant (**shape constant, not a real BEEF**; re-derived in `generate_contract_fixtures.py`) |
| `!!!` | not base64 alphabet (`b64_val` fails) |
| `v = 2` | BRC-150 schema version, the only conforming one |
| vout bound | U32 max `4294967295`; `4294967296` rejected (`_4294967296` fixture) |
| U64 one | `U64.U64{1, 0}` (low 32 bits, high 32 bits zero) |
| basket | `1sat` exactly after BRC-46 normalization |

## 7. Base decisions

| Decision | Effect |
|---|---|
| Two-pass outpoint text parse (take 64 chars → validate hex separately) | the parser never branches mid-fold on undecidable state; avoids a class of saturation bugs and keeps the fold linear in 2 passes |
| Self-recursive folds for counters/flags; single-scrutinee matches; no mutual recursion | Bend file-order constraint satisfied; each loop is its own tail call, checked by the compiler |
| Remittance checked by threading values through typed gates (`OutpointGate`, `ProvenanceGate`) | checks are not re-derived; values flow once; errors collapse to one `BadRemittance{}` with the embedded-provenance error documented to be visible via the standalone `provenance_check` |
| No verdict constructor for "proven" anywhere | handlers cannot mislabel structure as evidence; the claims-vs-proof distinction is a type-level fact |
| Ports report `Unavailable{}`; no caller booleans | the graph validator, the envelope check and the chain tracker are explicit host boundaries |
