# Subject BEEF / Outpoint BEEF / Payment Evidence Statements — requirements ledger

Bead: `bsv-plan-cat-subject-evidence` (Batch VIII, worker lane).
Contract module: `pkgs/protocols/subject_evidence.bend`.
Fixture suite: `conformance/fixtures/subject-evidence/contract_fixtures.jsonl`
(runner: `conformance/subject_evidence_contract_runner.bend`; generator:
`conformance/fixtures/subject-evidence/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
BRC-233 (Subject BEEF), BRC-158 (Outpoint BEEF) and the statement surface of
BRC-237 (Payment Evidence Statements) — the typed statement record, the pure
field-coherence rules of section 5, the section-4 canonical-form encoder, and
the two published example statements S1 and S6 pinned byte-for-byte.
**Contract coverage is not whole-BRC conformance.** Every normative statement
below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/subject_evidence.bend` and/or
  cited fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (hashing,
  network, storage, JSON framing, script evaluation, chain tracking, UI).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

Parsing signed bytes never proves authentication; nothing here evaluates a
script, folds a Merkle tree or walks a graph. The maker role of BRC-237
(sections 2, 6, 7 and 8) is absent by design: this module validates and
re-encodes typed records a host built. Every host-affecting port returns
`Unavailable{}`; the needed backend returns `Fail{MissingDependency{}}`.

**Clause-coverage counts** (§2 rows whose Status cell begins with the
keyword; combined rows count once under their leading keyword):
**IMPLEMENTED 51, DEPENDENCY 5, ADAPTER 14, GAP 18, AMBIGUITY 1**. Rows
carry qualifiers; "IMPLEMENTED" here never implies a whole-BRC claim and
never implies an ADAPTER's unperformed operation.

## Verified attachment profile

`verify_subject_beef` and `verify_outpoint_beef` decode the envelope and the exact BEEF body, select the raw record with the named transaction ID, and verify the full package against the supplied chain view and Script policy. The BRC-158 verifier also returns the checked output at the named index. BRC-233 accepts V2. BRC-158 accepts V1 or V2. The BRC-233 case with a verified descendant after the selected record demonstrates both nonterminal subject selection and that the verifier does not impose Atomic BEEF's ancestry-only restriction.

These operations use a strict SPV package profile over the bag. A caller still supplies the authenticated chain anchor and the profile requirements that determine completeness. A valid output proof alone does not establish current unspent status or token provenance. The structure-only APIs and BRC-237 canonical statement checks remain available.

Thirteen compiled cases reuse the signed Python SPV-package fixtures and compute the selected IDs and output fields independently in Node. They test both BEEF versions, missing and TXID-only subjects, wrong indices, absent trust, signed-transaction tampering, trailing bytes and a non-byte input. The compiled driver rejected the altered `verify-subject` and `verify-s1-signature` expectations. The retained interpreter passed 34 cases in 11.16 s (1153364 KiB peak RSS), and targeted proof groups 50 and 51 passed in 8.1 s and 6.7 s. See [fixture source](../../conformance/fixtures/subject-evidence/verified_attachments.mjs). The tables below describe the original structure-only contract except where updated.

### Detached BRC-237 signatures

`verify_statement_signature` checks the received byte domain, parses the detached BRC-77 signature and verifies it over the received bytes. The compiled fixtures use the published S1 signature, verify its exact signer, and reject the published R3 whitespace change, invalid byte values and a short signature. The caller validates the statement schema and decides whether to trust the verified signer.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-233 | envelope frame | prefix `0x5709beef` (exact, 4 bytes); 32-byte subject TXID; body tag `0x0200beef` (V2) exactly — a V1 body is `UnsupportedBody{}`; exact consumption; truncated → `Truncated{}` | BEEF body framing/content (**DEPENDENCY**); the subject's existence (**DEPENDENCY**) |
| 2 | BRC-233 | selector binding | `envelope_matches_selector`: attachment names exactly the selector txid, else `Fail{SubjectMismatch{}}` (byte equality, order-sensitive) | the selector's *meaning* (host); text form `<txid>` (**ADAPTER**) |
| 3 | BRC-233 | completeness | the module applies **no** ancestor/presence rule (MUST NOT per BRC) | profile-defined completeness (**ADAPTER**/**GAP**) |
| 4 | BRC-158 | envelope frame | prefix `0x16a7beef`; 32-byte TXID; 4-byte LE vout; body tag `0x0100beef` (V1) or `0x0200beef` (V2); exact consumption; truncated → `Truncated{}` | body framing/content (**DEPENDENCY**) |
| 5 | BRC-158 | outpoint binding | `envelope_matches_outpoint`: attachment names exactly `(txid, vout)`, else `Fail{OutpointMismatch{}}` | the outpoint's textual form (**ADAPTER**) |
| 6 | BRC-158/233 | re-encode | `subject_beef_to_bytes` / `outpoint_beef_to_bytes`: parse→re-encode is the identity on the cited vectors (law/fixture-pinned) | canonicality of foreign bytes (**ADAPTER**) |
| 7 | BRC-237 §3 | statement record | all 16 fields, typed exactly; strictly-ascending arrays (txid / txid+vout / anchors); 32-byte txid/blockHash carriers; `vout` is U32 (2^32-1 max); `version` exactly `bsv-payment-evidence/v1` | the host's JSON decode of the bytes (**ADAPTER**) |
| 8 | BRC-237 §3/§5 | anchor ordering | anchors strictly ascending by txid bytes; both fields 32 bytes; every anchor height ≤ `tip.height` (`anchor_height_le`) | an anchor's Merkle-path validity (**GAP G4**) |
| 9 | BRC-237 §5 | distance rules | `distanceMax` null ⇔ `fullyAnchored` false; `distanceMin` null ⇔ `anchors` empty; non-null distances in `[1, len(unconfirmed)]`; `distanceMin ≤ distanceMax`; in-anchor payment ⇒ both 0 | the walk that computes the numbers (**GAP G1**) |
| 10 | BRC-237 §5 | located/by-anchor | payment in `anchors` (then `unconfirmed` empty, distances 0) or in `unconfirmed`; anchor/unconfirmed disjointness | path/header checking (**GAP G4**) |
| 11 | BRC-237 §5 | validated/unresolved coherence | `validated` ⊆ `unconfirmed`; `validation` per §2.3 over the lists; payment ∈ `validated` ⇒ `validated == unconfirmed` ∧ `fullyAnchored`; unresolved txid ∉ `anchors`/`unconfirmed`/`validated`; `fullyAnchored` ⇔ `unresolved` empty | the checks that *produce* the validated set (**GAP G3**) |
| 12 | BRC-237 §2.3/§2.4 | lowestFeeRate | null ⇔ `validated` empty; `bytes ≥ 1`; the fee-per-byte **selection** is not computed | the selection algorithm (**GAP G5**) |
| 13 | BRC-237 §2.5 | status | `mined` ⇔ payment in `anchors`; `depth` = `tip.height` − anchor height + 1 when mined, null otherwise; `conflicts.at ≤ madeAt` | the events' observation (**ADAPTER**) |
| 14 | BRC-237 §4 | canonical form | keys sorted by bytes; no whitespace; `,`/`:` separators; ASCII; integers decimal — all integer fields additionally gated to U32 (< 2^53-1); `null`/`true`/`false` as written; emitted only for a statement passing every §5 rule (`statement_to_canonical_json` validates first) | host byte-level strictness (**ADAPTER**) |
| 15 | BRC-237 §4 | byte-exact emission | **S1 and S6 emitted byte-for-byte identical to the spec's published canonical JSON** (law-pinned; also pinned as fixtures) | S2–S16 emissions (pinned constants only for S1/S6) |
| 16 | BRC-237 §5 | version refusal | `version` ≠ `bsv-payment-evidence/v1` → refuse (`BadVersion{}`) before any further rule | refusal `code` naming (**A4**) |
| 17 | cross | explicit ports | `network_port_availability()` → `Unavailable{}`. `beef_verification_port_availability()` → `Available{}`. | checked attachment profiles above |

## 2. Clause ledger

### 2.1 BRC-158 — Outpoint BEEF (transactions/0158.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| prefix `0x16a7beef` (§Specification table) | **IMPLEMENTED** | `outpoint_prefix`; fixture `se-outpoint-bad-prefix` |
| Subject = TXID (32 bytes) + vout (uint32 LE, 4 bytes) | **IMPLEMENTED** | `is_32`; `read_exact(32|4)`; `u32_from_le4`; fixture `se-outpoint-ok`; LE round-trip law `bsv_plan_cat_subject_evidence_outpoint_roundtrip_fixture` |
| Body = BEEF, same rules (V1 and V2 accepted by the table) | **IMPLEMENTED (carrier)** | `body_version` + `outpoint_version_gate`; `se-outpoint-v1-body-ok`, `se-outpoint-ok`; body bytes opaque |
| Body framing/content (BRC-62/BRC-96 rules) | **IMPLEMENTED (checked profile)** | `pkgs/transactions/beef_validate.bend` + `pkgs/merkle/spv_package.bend`; `beef_verification_port_availability() -> Available{}` (`verify_outpoint_beef_attachment` verifies the enclosed BEEF V1/V2 body and outpoint binding) |
| Graph: the bundle of proofs needed for the outpoint | **GAP G6** | the envelope asserts no graph shape; completeness is profile-defined (**ADAPTER**); nothing here proves an outpoint |
| Not limited to tx ancestors; non-ancestors MAY be present | **IMPLEMENTED (absence)** | no presence/ancestor rule exists anywhere in this module (**A9**) |
| Fail if a transaction required for the proof is missing | **DEPENDENCY** | proof-stack presence is the BEEF boundary's duty; wiring is host |
| Completeness profile-defined (BRC-159/160/150/176) | **ADAPTER** | a profile decides; this module carries opacity, never enforces completeness |
| Distinct prefix vs Atomic BEEF and Subject BEEF | **IMPLEMENTED** | `se-outpoint-bad-prefix` (5709beef refused), `se-subject-bad-prefix` carries the mirror |
| "Do not nest this envelope inside BRC-150 `beefB64`" | **IMPLEMENTED (absence)** | no nesting form is representable |
| `<txid>.<vout>` text framing | **ADAPTER** | text form is host framing; this module never parses text |

### 2.2 BRC-233 — Subject BEEF (transactions/0233.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| prefix `0x5709beef` (§Specification) | **IMPLEMENTED** | `subject_prefix`; fixture `se-subject-bad-prefix` |
| Subject = TXID (32 bytes) | **IMPLEMENTED** | `is_32`; `se-subject-truncated`, `se-subject-ok` |
| Body = BEEF V2 (table pins "BEEF V2 (BRC-96)") | **IMPLEMENTED** | `subject_version_gate` refuses `0100beef` → `UnsupportedBody{}`; `se-subject-v1-body-rejected` |
| Body framing/content | **IMPLEMENTED (checked profile)** | as above (`beef_validate.bend` + `pkgs/merkle/spv_package.bend`; `beef_verification_port_availability() -> Available{}`; `verify_subject_beef_attachment`) |
| Graph unrestricted (ancestors not required; anything else allowed) | **IMPLEMENTED (absence)** | the module never applies BRC-95's ancestor rule (**A9**) |
| Fail if the subject transaction is missing | **DEPENDENCY** | subject-presence is checked by the BEEF/SPV boundary once wired; this module cannot see bodies |
| "The subject names which transaction the bag is about" (attachment semantics) | **IMPLEMENTED** | `envelope_matches_selector` (byte equality); `se-subject-binding-ok` / `-mismatch`; law `bsv_plan_cat_subject_evidence_subject_binding_fixture` |
| Distinct prefix lets a strict Atomic BEEF reader fail cleanly | **IMPLEMENTED** | `se-subject-bad-prefix` (Atomic `01010101` refused) |
| "A reader MUST NOT apply BRC-95's ancestor rule" | **IMPLEMENTED (absence)** | no ancestor rule exists; the absence is pinned by fixture class (opaque body) |
| Completeness profile-defined (e.g. BRC-176) | **ADAPTER** | host/profile; not enforceable at this boundary |
| For a subject output use [Outpoint BEEF](./0158.md) | **IMPLEMENTED (separation)** | two distinct envelope types, two distinct parsers, no cross-feeding (fixtures) |

### 2.3 BRC-237 — Payment Evidence Statements (transactions/0237.md)

#### Maker surface (sections 1–2, 6–8) — absent from this module

| Clause (source) | Status | Where / note |
|---|---|---|
| §1 Terms: header source, median time past, own path, anchor conditions (a)–(e), decodes-as-a-transaction, unconfirmed set U, unresolved input | **GAP G1** | the maker's model is not represented; an anchor is caller-supplied bytes+height at this boundary |
| §1 An anchor is a transaction with a path folding correctly, naming a height ≤ tip with a header, root matching, length ≠ 64, no step hashing 64 bytes decoding as a transaction | **GAP G4** | no Merkle verification exists or is implied; `bump_validate.bend` owns the checked reducer (bead 2) |
| §2.1 The walk (material decoding, following inputs, refusal tables `MALFORMED` / `ANCHOR_MISMATCH` / `CONFLICT` / `OVER_BOUND`) | **GAP G1** | out of scope; the BEEF/SPV boundary owns verification; nothing here walks a graph |
| §2.1 A BEEF V2 entry carrying only a txid holds no transaction (its spender is unresolved) | **GAP G1** | no graph representation exists in this module |
| §2.1 An Atomic BEEF is not BRC-95-valid merely because this module reads it | **GAP G1** | module reads no material |
| §2.1 BRC-74 path admissibility (height 0 or >64, flags ∉ {00,01,02}, duplicate nodes, offset bounds) | **GAP G2** | paths are never parsed here; bead 2 pins the CMP/MPB byte formats only |
| §2.1 BEEF V2's format-01 anchored txids and the walking order | **GAP G1** | maker-side; not representable |
| §2.2 `fullyAnchored` / distances: *definitions* from the walk | **GAP G1** | the walk; this module checks record coherence only (§2.3 below) |
| §2.3 Checks 1–3 (scripts under rules in force; amounts; lock times incl. coinbase maturity, confiscation 1,000, header-MTP time locks, BIP 68 pre-Genesis) | **GAP G3** | script/consensus evaluation is out of scope for any pure-codec boundary; the SPV boundary and host own it |
| §2.3 Maker refusals `SCRIPT_FAILED` / `VALUE_CREATED` / `PREMATURE` | **GAP G3** | refusal codes are maker-side; this module never observes checks |
| §2.3 MUST NOT refuse on own limits; leave such transactions (and descendants) unvalidated | **ADAPTER** | maker performance/policy is host scope |
| §2.3 A transaction counts as validated only when every check ran and passed, with full anchored ancestry | **GAP G3** | the module's gates cover only record coherence (`validation` ↔ lists), never check execution |
| §2.4 `lowestFeeRate` selection (lowest fee-per-byte; ties → smallest txid; validated only) | **GAP G5** | needs material sizes and fees; record coherence only (row 12, §1) |
| §2.5 `received` / `signed-locally` / `handed-to-broadcaster` / `seen-by-network` observation | **ADAPTER** | events exist because the host observed them; the module carries the enum, never detects events |
| §2.5 `mined` MUST be said when the payment is itself an anchor, MUST NOT otherwise | **IMPLEMENTED** | `event_ok`: `Mined` ⇔ `anchor_has_txid(anchors, txid)` — both directions pinned (`se-status-mined-without-anchor`) |
| §2.5 `conflicts` object; `at` ≤ `madeAt` | **IMPLEMENTED** | `conflicts_ok`; `se-conflicts-at-after-madeat`; `checked:false` carries nothing |
| §2.5 `madeAt` Unix seconds; `tip` = header-source tip | **IMPLEMENTED (carrier)** | carried as U64; freshness/provenance is **ADAPTER** |
| §3 exactly these 16 fields; every txid/blockHash 64 lowercase hex; arrays strictly ascending | **IMPLEMENTED** | typed record; `ascending*`; `is_32`; `se-unsorted-unconfirmed`, `se-anchor-height-above-tip`; `NonAscending{}` |
| §3 `anchors` sorted by txid | **IMPLEMENTED** | `ascending_anchors` |
| §3 `unresolved` sorted by txid then vout | **IMPLEMENTED** | `ascending_unresolved` (entry_lt: txid bytes, then vout) |
| §3 `vout` ≤ 2^32-1 (reader refusal R22) | **IMPLEMENTED** | `vout: U32` — 2^32 is unrepresentable in the record; a JSON 2^32 is a host decode reject (**A2**) |
| §3 `validation` values `none`/`partial`/`all`; §2.3 mapping | **IMPLEMENTED** | `Validation` enum; `validation_match`; `se-validated-all-lie` |
| §3 `status.event` values; §2.5 depth rule | **IMPLEMENTED** | `StatusEvent` enum; `event_ok`, `depth_ok` (`tip.height − anchor height + 1`, else null); `se-mined-depth-wrong` |
| §3 `conflicts.kind` (`own-node`/`third-party`) and `scope` (`payment`/`unconfirmed`) | **IMPLEMENTED** | enums + emission mappings; no other value constructible |
| §4 Canonical form (keys sorted by bytes at every level; no whitespace; `,`/`:` separators; ASCII; integers 0..2^53-1; no leading zeros/fractions/exponents) | **IMPLEMENTED** | `statement_to_canonical_json`; integer gate is the stricter U32 bound (**A5**); S1/S6 byte-exact (laws) |
| §4 The canonical form is BRC-179 §7.2 extended as above | **IMPLEMENTED (object scope)** | this module emits exactly the statement object; general BRC-179 canonicalization is out of scope |
| §4 A maker MUST emit it | **ADAPTER** | emission support provided; the act of emission is the maker's |
| §5 order 1: refuse `OVER_BOUND` over the reader's bound, before parsing | **ADAPTER** | a reader bound is policy; not enforced (**A6**) |
| §5 order 2: refuse `MALFORMED_STATEMENT` unless ASCII, ≤32 nested arrays/objects, JSON object, no duplicate keys, `version` is a string | **ADAPTER** | the host decodes; the module never sees raw statement bytes |
| §5 order 3: refuse `UNKNOWN_VERSION` unless `version == bsv-payment-evidence/v1` | **IMPLEMENTED** | `version_ok` → `Fail{BadVersion{}}`; refusal precedes every other rule; the code-name mapping is recorded (**A4**) |
| §5 order 4: refuse unless canonical form of the parsed object | **ADAPTER** | host byte-level strictness; `statement_to_canonical_json` can *prove* a record was emitted canonically |
| §5 missing/unexpected/wrong-typed field | **IMPLEMENTED** | in typed form: wrong type unrepresentable; missing/unexpected impossible when the host builds the record and impossible to express at the constructor; the byte layer is **ADAPTER** |
| §5 txid/blockHash 64 lowercase hex | **IMPLEMENTED (carrier level)** | `is_32` on every txid/blockHash field; lowercase-hex string framing is host (**ADAPTER**) |
| §5 arrays strictly ascending (txid / txid-vout / anchors) | **IMPLEMENTED** | `ascending`, `ascending_unresolved`, `ascending_anchors`; `NonAscending{}` |
| §5 enum values: `validation`, `status.event`, `conflicts.kind`, `conflicts.scope` | **IMPLEMENTED** | typed enums; string mappings pinned |
| §5 `fullyAnchored` true exactly when `unresolved` is empty | **IMPLEMENTED** | `unresolved_empty_gate`; `se-fully-anchored-lie` |
| §5 no txid in both `anchors` and `unconfirmed` | **IMPLEMENTED** | `shared_anchor_unconfirmed` |
| §5 the payment is either in `anchors` with `unconfirmed` empty, or in `unconfirmed` | **IMPLEMENTED** | `anchored_b.located` / `anchored_b.by_anchor` |
| §5 for a payment in `anchors`, `anchors` holds that entry only, and both distances are 0 | **GAP G6** | distances 0 **is** enforced (`anchored_b.by_anchor` + `maybe_zero`); "holds that entry only" has no dedicated gate; refusal exists incidentally (duplicate txid → `NonAscending{}`; otherwise the singleton-height depth rule usually refuses) except the corner recorded in **G6** |
| §5 `distanceMax` null ⇔ `fullyAnchored` false; `distanceMin` null ⇔ `anchors` empty | **IMPLEMENTED** | `max_ok`, `min_ok`; `se-distance-max-null-with-fully-anchored` |
| §5 non-null distances in `[1, len(unconfirmed)]`; `distanceMin ≤ distanceMax` | **IMPLEMENTED** | `min_present_ok`, `max_present_ok`, `min_le_max` |
| §5 `validated` ⊆ `unconfirmed`; `validation` per §2.3 | **IMPLEMENTED** | `validated_subset_of`; `statement_c2` (`validation_match`) |
| §5 the payment is in `validated` only if `validated == unconfirmed` and `fullyAnchored` is true | **IMPLEMENTED** | `payment_validated_ok` (this bead; fixtures `se-payment-validated-not-fully-anchored`, `se-payment-validated-without-ancestors`, reader shapes R9/R11; laws) |
| §5 the txid of an `unresolved` entry is not in `anchors`, `unconfirmed` or `validated` | **IMPLEMENTED** | `unresolved_bind_of`; `se-unresolved-in-anchors` |
| §5 `lowestFeeRate` null ⇔ `validated` empty; `bytes` ≥ 1 | **IMPLEMENTED** | `lowest_fee_rate_ok`; `se-lowest-fee-null-with-validated` |
| §5 `conflicts.at` ≤ `madeAt` | **IMPLEMENTED** | `conflicts_ok`; `se-conflicts-at-after-madeat` |
| §5 every anchor's `height` ≤ `tip.height` | **IMPLEMENTED** | `anchor_height_le`; `se-anchor-height-above-tip` |
| §5 for a payment in `anchors`, `status.depth` = `tip.height` − anchor height + 1 | **IMPLEMENTED** | `depth_ok` (`sub_plus_one(tip, singleton_height(anchors))`); `se-mined-depth-wrong` (adjacent: R16) |
| §5 `conflicts` one txid as two anchors (R20) | **IMPLEMENTED** | strictly-ascending anchors; a duplicate txid violates strict order → `NonAscending{}` |
| §5 A statement is not a guarantee; readers MUST NOT over-read | **IMPLEMENTED (absence)** | no claim is ever emitted beyond the typed record; `validation:"all"` is not near "will be mined" anywhere in this module |
| §6 Merkle branches in the Electrum form (+ refusals: >64 siblings, p ≥ 2^n, height < 2^64) | **GAP G7** | raw branches are not material here; branch→BUMP conversion is not modeled |
| §6 Conversion hash/duplicate-mark rules | **GAP G7** | same surface |
| §7 Signing (BRC-77 over the exact canonical bytes) | **IMPLEMENTED (verification)** | `verify_statement_signature` checks S1 and rejects R3. Creation and signer trust remain caller duties. |
| §8 `getPaymentEvidence` wallet method, `ERR_EVIDENCE_*` codes, BRC-100 interplay | **ADAPTER** | an optional wallet interface surface; host scope; not bound here |
| §8 BRC-179 capability manifest declaration | **ADAPTER** | host scope |
| §Security: 64-byte-transaction anchor conditions (d)/(e) | **GAP G4** | anchor validity entirely unmodeled here |
| §Security: bounds (statement length) are policy | **ADAPTER** | not enforced (**A6**) |
| §Not tested: no mainnet/testnet vectors; synthetic headers only | **IMPLEMENTED (carried honestly)** | the fixtures/laws pin the two published synthetic statements; nothing here touches chain state |

### 2.4 Cross-cutting requirements

| Clause | Status | Where / note |
|---|---|---|
| Parsing signed bytes never proves authentication | **IMPLEMENTED (absence)** | BRC-237 statement encoding is structural. The BRC-158/233 verification APIs above use the checked package verifier |
| Exact input consumption for structured bytes | **IMPLEMENTED** | envelopes: `Cursor` reads with `read_exact` and exact-consumption gates; trailing bytes → `Trailing{}` where a strict frame exists (subject body is opaque, so no trailing rule there — recorded **A7**) |
| No bounds on statement size enforced here | **ADAPTER** | reader/maker bounds are policy (**A6**); nothing errors on size |
| Explicit ports with typed unavailable results (never booleans) | **IMPLEMENTED** | `network_port_availability` for external I/O and `beef_verification_port_availability` for checked attachment verification |
| Transaction/BEEF boundary as named dependency | **DEPENDENCY** | `pkgs/transactions/beef_validate.bend` (BRC-62/95/96 machinery), `pkgs/merkle/bump_validate.bend` (bead 2's checked reducer consumes anchor paths) |
| Conversion of the statement surface to the checked compound-path model | **GAP G7** | branch→BUMP not modeled |
| Refusal code taxonomy: BRC-237 §5 codes `MALFORMED_STATEMENT` / `UNKNOWN_VERSION` / `OVER_BOUND` vs this module's `BadBinding{}` (the "identifier-binding catch-all" for every §5 field-disagreement), `BadVersion{}`, `NonCanonicalInteger{}`, `BadAnchor{}`, `BadDistance{}`, `BadValidation{}`, `BadStatusEvent{}`, `NonAscending{}`, `Truncated{}`, `Trailing{}`, `BadBytes{}`, `MissingDependency{}` | **AMBIGUITY A4** | the spec names refusal codes; this module's error taxonomy predates BRC-237 and maps onto it (refusal strength preserved: refuse, no statement); the mapping is recorded here and in **A4**, not in the code |
| Deterministic canonical emission | **IMPLEMENTED** | law-pinned S1/S6 byte-exact emissions |
| Display order: statement hashes vs internal order: envelope hashes | **IMPLEMENTED** | statement side carried as display-order bytes (hex-emitted verbatim); envelope side is internal/wire order; families never mix (**A1**) |

## 3. Laws, proofs, fixtures

Laws in `LAWS.bend` (block `bsv-plan-cat-subject-evidence`), proofs in
`PROOF.bend` (`{==}` against Base):

| Law | What it pins |
|---|---|
| `bsv_plan_cat_subject_evidence_subject_parse_fixture` | BRC-233 frame parses (44-byte cited vector) |
| `bsv_plan_cat_subject_evidence_subject_roundtrip_fixture` | parse→re-encode identity (BRC-233) |
| `bsv_plan_cat_subject_evidence_outpoint_parse_fixture` | BRC-158 frame parses (48-byte cited vector) |
| `bsv_plan_cat_subject_evidence_outpoint_roundtrip_fixture` | parse→re-encode identity incl. LE vout 3 (BRC-158) |
| `bsv_plan_cat_subject_evidence_subject_truncated_fixture` | truncated frame refused (`Truncated{}`) |
| `bsv_plan_cat_subject_evidence_outpoint_truncated_fixture` | truncated frame refused |
| `bsv_plan_cat_subject_evidence_subject_bad_prefix_fixture` | Atomic BEEF prefix refused (`BadPrefix{}`) |
| `bsv_plan_cat_subject_evidence_v1_body_rejected_fixture` | BRC-233 V2-only body pinned (`UnsupportedBody{}`) |
| `bsv_plan_cat_subject_evidence_subject_binding_fixture` | attachment binds exactly the selector txid (`Done{Unit{}}`) |
| `bsv_plan_cat_subject_evidence_subject_binding_mismatch_fixture` | different selector txid → `SubjectMismatch{}` |
| `bsv_plan_cat_subject_evidence_outpoint_binding_fixture` | attachment binds exactly `(txid, vout 3)` |
| `bsv_plan_cat_subject_evidence_outpoint_binding_mismatch_fixture` | vout 4 → `OutpointMismatch{}` |
| `bsv_plan_cat_subject_evidence_s1_validate_fixture` | the published S1 statement passes every §5 rule |
| `bsv_plan_cat_subject_evidence_s6_validate_fixture` | the published S6 statement passes every §5 rule |
| `bsv_plan_cat_subject_evidence_s1_canonical_emit_fixture` | `statement_to_canonical_json(S1)` == the spec's published bytes |
| `bsv_plan_cat_subject_evidence_s6_canonical_emit_fixture` | `statement_to_canonical_json(S6)` == the spec's published bytes |
| `bsv_plan_cat_subject_evidence_fully_anchored_lie_fixture` | fullyAnchored true with non-empty unresolved → `BadBinding{}` |
| `bsv_plan_cat_subject_evidence_validated_all_lie_fixture` | `validation:"all"` with validated ⊊ unconfirmed → `BadValidation{}` |
| `bsv_plan_cat_subject_evidence_payment_validated_not_fully_anchored_fixture` | payment ∈ validated with `validated == unconfirmed` ∧ `fullyAnchored == false` → `BadBinding{}` |
| `bsv_plan_cat_subject_evidence_payment_validated_without_ancestors_fixture` | payment ∈ validated with `validated` ⊊ `unconfirmed` → `BadBinding{}` |
| `bsv_plan_cat_subject_evidence_port_available` | BEEF/SPV verification reports `Available{}` |

**35/35 fixtures PASS under the interpreter backend** (`--backend
interpreter`, exit 0; `cache_hit=false`; `run_seconds≈12.3`;
`peak_rss_kb≈766 MB`). Under the **native** backend the fixtures cannot be
run on this host: native emission of the runner deterministically fails with
`Error: the machine stack overflowed (a deep recursion, or a literal too
large to expand)` (bend 2.0.40; recorded at the 33-lane and again at the
35-lane revision). The interpreter result is not relabeled native. The
module itself passes `bend pkgs/protocols/subject_evidence.bend --check-only`
→ **ALL PROOFS CHECK** (exit 0).

| Proofs | `PROOF.bend`, block `bsv-plan-cat-subject-evidence` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/subject-evidence/contract_fixtures.jsonl` | runner `conformance/subject_evidence_contract_runner.bend` |
| Generator | `conformance/fixtures/subject-evidence/generate_contract_fixtures.py` | deterministic; provenance per lane |

Verification receipts (this candidate state):
- `bend pkgs/protocols/subject_evidence.bend --check-only` → **ALL PROOFS CHECK** (exit 0).
- Targeted law-group probes: `bend .scratch/proof_groups/group_60_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0; 24 laws: the 22 subject-evidence laws + the 2 legacy-merkle tail laws this group absorbed), and re-confirmed `group_59_proof.bend` → **ALL PROOFS CHECK** (exit 0) after the split. 61 groups emitted total (`scripts/proof_groups.py --emit-only`); 1,501 laws total.
- Direct runner batch: **RESULT ok** (35/35).
- No existing law weakened or deleted; `LAWS.bend`/`PROOF.bend` only appended to (CRLF preserved).
- Full global gate (`bend PROOF.bend` → ALL PROOFS CHECK + module loop) is the batch-of-5 obligation and was **not** run here; per batch policy it runs once on the staged tree before the batch lands. Recorded honestly as pending, not as passed.
- Native backend: see above; the native stack overflow is content-dependent on this host (bead `bsv-plan-cat-legacy-merkle`'s runner passed native; this one, like bead `bsv-plan-cat-outpoint-metadata`'s, does not).

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | BRC-237 maker surface: §1 terms (own path, decodes-as-a-transaction, unconfirmed set U, unresolved input), §2.1 walk and its refusal tables (`MALFORMED` / `ANCHOR_MISMATCH` / `CONFLICT` / `OVER_BOUND`), §2.2 distance semantics from the walk, §2.1 V2-txid-only entries, Atomic BEEF ancestor rules | the maker role is absent by design; verification delegates to the BEEF/SPV boundary and the host; this module never reads material |
| G2 | BRC-74 path admissibility of §2.1 (height bounds, flag set, duplicate nodes, offsets) | paths are never parsed here; `bump_validate.bend` (bead 2) owns the checked reducer |
| G3 | §2.3 checks 1–3 (scripts under the rules in force; amounts; lock times incl. coinbase maturity / confiscation 1,000 / MTP / BIP 68 pre-Genesis) and maker refusals `SCRIPT_FAILED` / `VALUE_CREATED` / `PREMATURE` | consensus-rule evaluation is out of scope for a pure codec; the SPV boundary and the host own it |
| G4 | Anchor *validity* (§1 anchor conditions a–e): path fold, header, root match, transaction ≠ 64 bytes, 64-byte-step rule | anchors are caller-supplied at this boundary; nothing here verifies a Merkle tree or a header |
| G5 | `lowestFeeRate` *selection* (argmin fee-per-byte among validated; tie → smallest txid) | needs material sizes and input fees; only record coherence is pinned (`lowest_fee_rate_ok`) |
| G6 | §5 "for a payment in `anchors`, `anchors` holds that entry only" — no dedicated gate | duplicate txid → `NonAscending{}`; otherwise `depth_ok`'s singleton-height rule refuses (it returns 0 for a non-singleton and any real depth fails). The exception: anchor at height 0 with a second, higher-txid anchor — depth = tip + 1 then passes the singleton rule with 0 heights for both. Corner recorded, not silently absorbed; a dedicated gate is listed as future work (not added here to keep this candidate reviewable; the rule cannot be satisfied in that exact corner today) |
| G7 | §6 Electrum-form branch → BUMP conversion (+ its refusals: >64 siblings, p ≥ 2^n, height < 2^64, duplicate-mark) | raw branches are not material here; no conversion is modeled; bead 2 pins the CMP byte format only |
| G8 | The published BRC-77 signature over S1 (BRC-237 §7) | resolved by the detached verification API and compiled S1/R3 checks |
| G9 | Whole-BRC conformance | this ledger claims the reader/record surface only; sections 2, 6, 7, 8 of BRC-237 and the maker role are absent |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | Two byte orders are carried by design: statement-side txid/blockHash bytes are **display** order (hex-emitted verbatim into the canonical form); envelope-side txid bytes are **internal** (wire) order. The record families never mix. Every fixture's provenance records which family it uses | module header; this row |
| A2 | `vout` is U32, so a JSON `4294967296` is a host decode reject; R22 cannot exist inside the typed record | §2.3 rows; this row |
| A3 | The `mined` rule is enforced only in its record-coherence form: `event == Mined` ⇔ payment in `anchors`, and `mined` ⇒ depth = `tip.height` − anchor height + 1. The error is `BadStatusEvent{}`; there is no separate `MinedError` | `event_ok`, `depth_ok`; this row |
| A4 | The reader refusal `UNKNOWN_VERSION` maps to this module's `BadVersion{}`; the canonical refusal set is identical (refuse before reading anything else). No `UNKNOWN_VERSION` type is introduced; the mapping is recorded here | `version_ok`; this row |
| A5 | The canonical-form integer gate is deliberately **stricter** than §4 (every integer field gated to U32, well below 2^53−1): `NonCanonicalInteger{}` fires above that. Every spec-legal integer in a realistic statement fits; the gate can never emit a non-canonical number | `ints_ok`/`int_ok_all`; this row |
| A6 | No bound on statement size is enforced anywhere here (reader and maker bounds are policy); a statement of any size passes the record rules. The reader's 1,000,000-byte bound is the host's to enforce | §2.3 rows M26–M29; this row |
| A7 | The Subject/Outpoint bodies are **opaque**: there is no trailing-byte rule for them (a BEEF body ends at the end of the bag), so `Trailing{}` is unused by these parsers (kept in the taxonomy for symmetry with strict frames) | `drain`, `Trailing{}`; this row |
| A8 | The published BRC-237 S1/S6 are the only statement vectors pinned byte-for-byte. S2–S16, M1–M25, R1–R22 are not transliterated (maker-side and reader-refusal suites out of scope) beyond the R3 signature mutation. The published S1 signature is checked in compiled fixtures | laws; this row |
| A9 | No envelope or shadow check exists for "ancestors of the subject" in Subject BEEF, nor "complete outpoint proof" in Outpoint BEEF; a foreign, non-ancestor, non-ancestor-shaped bag passes the envelope layer by construction. Completeness is a profile/host matter (**ADAPTER**) | §2.1/§2.2; this row |
| A10 | The original `se-subject-bad-txid` / `se-outpoint-bad-txid` fixture vectors shifted the body tag one byte out of place (they were not "a 31-byte txid" at all — the parser reads a fixed 32-byte field and landed on `0x0200beef` misaligned, yielding `UnsupportedBody{}`). They were reframed as genuinely truncated attachments (prefix + 32-byte subject + 3 bytes of the body tag) refused as `Truncated{}`, and the lanes renamed `se-subject-truncated` / `se-outpoint-truncated` — recorded here so the revision is visible | `.scratch` history; fixtures; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| BRC-233 valid vector | `5709beef` + 32 × `0x22` + `0200beefdeadbeef` (44 bytes); body is opaque |
| BRC-158 valid vector | `16a7beef` + 32 × `0x22` + vout LE `03000000` + `0200beefdeadbeef` (48 bytes); V1 variant `0100beefdeadbeef` allowed (`se-outpoint-v1-body-ok`) |
| BRC-233 V1-body rejection | body `0100beefdeadbeef` → `UnsupportedBody{}` |
| BRC-233 Atomic-prefix rejection | `01010101` + 32 × `0x22` + body → `BadPrefix{}` |
| Truncated vectors | prefix + 32 × `0x22` + `0200be` (39 bytes, subject); prefix + 32 × `0x22` + `03000000` + `0200be` (43 bytes, outpoint) → `Truncated{}` |
| BRC-233 selector fixture | attachment txid `0x22…` (32 B) vs mismatched 31-byte `0x31…`-style selector (`txid_31`, 31 B) → `SubjectMismatch{}` |
| BRC-158 selector fixture | attachment `(vout 4)` vs selector `(vout 3)` → `OutpointMismatch{}`; txid-mismatch variant → `OutpointMismatch{}`; `(vout 3)` vs `(vout 3)` → ok |
| S1 (published, §S1) | blockHash `d73120d6…` h=950001 txid `2c0746d0…`; tip `e125c62d…` h=950010; madeAt 1793318400; validation `all`; conflicts `own-node`/`unconfirmed` at 1793318340 |
| S6 (published, §S6) | blockHash `ee55e78d…` h=950004 txid `2749e001…`; tip same; validation `partial`; validated = B4 only; unresolved = Z4 (`3721db44…` vout 0) |
| S1/S6 canonical JSON | byte-exact strings as published in BRC-237 §S1/§S6; pinned in fixtures (`se-s1-emit-ok`, `se-s6-emit-ok`) and laws |
| Rejections | fully-anchored lie (non-empty `unresolved`), validated-all lie, version lie, anchor-above-tip, distance-max-null, conflicts-after-madeAt, unresolved-in-anchors, unsorted unconfirmed, mined-without-anchor, mined-depth-wrong, payment-not-located, fee-null-with-validated, payment-validated-not-fully-anchored (R9), payment-validated-without-ancestors (R11) |
| Fees | `lowestFeeRate` bytes 192, satoshis 50 (as published in S1/S6) |
| Port availability | `network_port_availability() -> Unavailable{}`; `beef_verification_port_availability() -> Available{}`; `MissingDependency{}` backend |
| Time | `madeAt`/`conflicts.at` are the spec's 1793318340/1793318400 |

## 7. Base decisions

| Decision | Effect |
|---|---|
| Envelope side and statement side are strictly separate record families | no shared validation path can confuse wire order with display order |
| Bodies are opaque; V1 allowed for outpoints only | BRC-158's table says "BEEF (same rules)"; BRC-233 pins V2 |
| The statement is a typed record, never raw bytes | JSON is the host's; this module validates structure and semantics and emits canonical bytes |
| Emission validates first | a record that cannot pass the §5 rules is never emitted (`statement_to_canonical_json` runs `validate_statement` first) |
| `BadVersion{}` stands for `UNKNOWN_VERSION` (**A4**) | one version exists; the name maps, the refusal strength is identical |
| `NonCanonicalInteger{}` gates every integer to U32 (**A5**) | the emitter can never produce a non-canonical number |
| Refusals are typed, never booleans, and map §5 "fields disagree" failures to `BadBinding{}` in one catch-all | consistent taxonomy across the module; the ledger records the mapping |
| `anchor_list_single` and three other unused private helpers were removed | dead code eliminated; all cited laws/fixtures unaffected |
| Exact-consumption framing everywhere | no partial parses; no silent trailing acceptance |
