# BSV-21 — requirements ledger

Bead: `bsv-plan-cat-bsv21` (Batch VII, worker lane).
Contract module: `pkgs/protocols/bsv21.bend`.
Fixture suite: `conformance/fixtures/bsv21/contract_fixtures.jsonl`
(runner: `conformance/bsv21_contract_runner.bend`; generator:
`conformance/fixtures/bsv21/generate_contract_fixtures.py`).
Laws: `LAWS.bend`, block `bsv-plan-cat-bsv21`; proofs `PROOF.bend`
(`Laws.bsv_plan_cat_bsv21_*_fixture`).

**Coverage statement.** This ledger records the exact named boundary for
BSV-21 JSON operations (BRC-161), the `bsv21` basket profile for BSV-21
value outputs (BRC-163) and the versioned validity-proof packet envelope
(BRC-176). **Contract coverage is not whole-BRC conformance.** Every
normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/bsv21.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named module/bead owns the backing. Nothing is closed by
  this bead.
- **ADAPTER** — an external operation performed by a host (JSON extraction,
  chain reads, storage, wallet policy, UI).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated record is **never** a performed action and **never** a proven
claim: an `Bsv21Operation` record is data, a `ValidityEnvelope` binds only
its framing, a basket eligibility verdict binds the operation class and the
1-satoshi fact carried as checked `U64`. No validator in this module can
return "admitted", "verified", "attested" or "proven". Conservation,
authority validity, BEEF verification (BRC-62/96/233/158), the `prove()`
walk and the UTXO set are **not** implemented here and are **not** modeled
as plausible approximations; they are DEPENDENCY/GAP/PORT boundaries, never
caller-supplied booleans.

## 0. Scope directives (from the bead)

Line in the sand, kept honestly throughout:

- **Parse independently from asset validity or spend authority.** The
  operation record is validated as pure typed data. Nothing here reads an
  inscription on a script, a UTXO set, or a BEEF; nothing here enforces
  conservation or authority validity.
- **No JSON parser is invented.** The host adapter (JSON framing of the
  `application/bsv-20` body) extracts the fields; unrecognized JSON keys are
  ignored by construction (the typed record carries only the fields named
  here). This module defines the *typed boundary*, not a JSON encoding.
- **Amounts as checked limbs, never Nat.** The `amt` wire string is preserved
  verbatim; its parsed value travels as a checked two-word `U64` computed by
  manual high/low 16-bit limb accumulation with an explicit outgoing carry
  as the overflow witness. The 1-satoshi fact used by the basket eligibility
  check enters as `U64`, never as a caller boolean.
- **Three DISTINCT boundaries:** OPERATION (BRC-161), BASKET (BRC-163),
  VALIDITY-PROOF ENVELOPE (BRC-176). They share types (`PairBytes`) but no
  verdict logic; each reports its own failure family in `Bsv21Error`
  (OPERATION / BASKET / ENVELOPE / `MissingDependency{}`).

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-161 | Operation envelope | `p` == the string `bsv-20`; `op` ∈ {`deploy+mint`, `deploy+auth`, `mint`, `auth`, `transfer`, `burn`} | JSON extraction (ADAPTER); unrecognized keys (ignored by construction) |
| 2 | BRC-161 | `id` | required on mint/auth/transfer/burn; `^[0-9a-f]{64}_[0-9]+$` with canonical decimal vout (≤ 10 digits, single `0` allowed, no other leading zeros); MUST NOT appear on deploy ops | validity or width of the underlying outpoint on chain (DEPENDENCY) |
| 3 | BRC-161 | `amt` | required on deploy+mint/mint/transfer/burn; PROHIBITED on deploy+auth/auth; canonical uint64 decimal (digit cap 20); limb-checked parse; any value > 18446744073709551615 (== 2^64 − 1) rejected | conservation across a transaction (DEPENDENCY, BRC-176); zero-value transfers (valid) |
| 4 | BRC-161 | `dec` | deploy ops only; string integer `0`–`18`; canonical integer (no leading zeros) | display-layer consumption (ADAPTER) |
| 5 | BRC-161 | `sym` | deploy ops only; any string (empty == omitted); content preserved verbatim, never interpreted | uniqueness/registration (not a rule) |
| 6 | BRC-161 | `icon` | deploy ops only; `<txid>_<vout>` (64 lowercase hex) or the relative form `_N`; vout canonical decimal (≤ 10 digits) | resolution to actual inscription/B-protocol bytes (DEPENDENCY) |
| 7 | BRC-161 | Display fields | `dec`/`sym`/`icon` present on non-deploy ops → rejected | the "malformed display fields do not invalidate the deploy" wallet UX nuance (see AMBIGUITY A7) |
| 8 | BRC-163 | Basket name | `Amounts.normalize_brc46_name` (BRC-46 trim + lowercase) then exactly `bsv21` | tag handling (`bsv21:<tokenId>`, `issuer:`, …) (ADAPTER); customInstructions/CI (ADAPTER) |
| 9 | BRC-163 | Eligibility | `bsv21` value output == op ∈ {`deploy+mint`, `mint`, `transfer`} **and** `satoshis == 1` (checked U64 compare); never `deploy+auth`/`auth`/`burn` | lock classification (plain vs cosigner-gated — script engine DEPENDENCY/GAP); sender trust in CI/tags |
| 10 | BRC-176 | Packet envelope | Subject BEEF `0x5709beef` + 32-byte txid + body version; Outpoint BEEF `0x16a7beef` + 32-byte txid + 4-byte LE vout + body version; Bare BEEF = body version only; version exactly `0100beef` (V1) or `0200beef` (V2) as raw bytes; Atomic BEEF `0x01010101` rejected by name | the BEEF bag itself (BRC-62/96 verification, DEPENDENCY); completeness/`prove()` (GAP); scope out-of-band for Bare (ADAPTER) |

## 2. Clause ledger

### 2.1 BRC-161 — BSV-21 Fungible Tokens (JSON / Legacy) (tokens/0161.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "A **token id** is the outpoint of the deploy output that created the token. The `id` field MUST use the form `<txid>_<vout>`" | **IMPLEMENTED** | `id_format_ok`/`token_id` (64 lowercase hex + `_` + canonical decimal vout); fixtures `bsv21-op-id-bad-hex`, `bsv21-op-id-bad-vout`; law `bsv_plan_cat_bsv21_op_id_bad_hex_fixture` |
| "Content type MUST be `application/bsv-20`. Body MUST be a JSON object. Protocol field `"p"` MUST be the string `bsv-20`." | **IMPLEMENTED (typed boundary)** | `operation_check` pins `protocol == "bsv-20"` (`BadProtocol{}`); the content-type and JSON framing are the inscription carrier's duty (BRC-160; inscriptions bead) |
| "Token id is fixed for the life of the token." | **CONTEXT** | out of scope; nothing in this module re-keys an id |
| §deploy+mint: `p`, `op`, `amt` required; `dec`/`sym`/`icon` optional; `id` never carried | **IMPLEMENTED** | fixtures `bsv21-op-deploy-mint-ok`, `bsv21-op-deploy-id-presence` (`IdPresence{}`); law `bsv_plan_cat_bsv21_op_deploy_mint_fixture` |
| §deploy+auth: `amt` MUST NOT be present | **IMPLEMENTED** | fixture `bsv21-op-deploy-auth-forbids-amt` (`AmountForbidden{}`); law `bsv_plan_cat_bsv21_op_auth_forbids_amt_fixture` |
| §Operations/field validation: `amt` Required: `deploy+mint`, `mint`, `transfer`, `burn` | **IMPLEMENTED** | `amt_required`; fixture `bsv21-op-mint-missing-amt` (`MissingAmount{}`) |
| §field validation: `amt` "Prohibited: `deploy+auth`, `auth`" | **IMPLEMENTED** | fixtures `bsv21-op-auth-forbids-amt`, `bsv21-op-deploy-auth-forbids-amt` |
| §field validation: `amt` "Decimal string of uint64 (max 18446744073709551615)" | **IMPLEMENTED** | `parse_u64` (two-limb checked accumulate; digit cap 20; canonical integer; overflow → reject); fixtures `bsv21-op-amt-max-ok` (boundary parses), `bsv21-op-amt-over-max` (`BadAmount{}`), `bsv21-op-amt-leading-zero`; laws `bsv_plan_cat_bsv21_op_amt_max_fixture`, `bsv_plan_cat_bsv21_op_amt_over_max_fixture`, `bsv_plan_cat_bsv21_op_amt_leading_zero_fixture` |
| §field validation: `id` "Required: `mint`, `auth`, `transfer`, `burn`" | **IMPLEMENTED** | `id_presence_ok`; fixture `bsv21-op-mint-missing-amt` sibling: `MissingId{}` path exercised in unit probe |
| §field validation: `id` "Auto = deploy outpoint for deploy ops" | **IMPLEMENTED** | `id` MUST be absent on deploy ops (`IdPresence{}`) |
| §field validation: `dec` "Optional on deploy only. String integer 0–18. Default 0. Numeric JSON numbers are **not** valid." | **IMPLEMENTED** | `dec_ok` ("0".."9" any digit; "10".."18" `1`+`0..8`); fixtures `bsv21-op-dec-19-reject` (`BadDec{}`), `bsv21-op-dec-18-ok`; law `bsv_plan_cat_bsv21_op_dec_19_fixture` |
| §field validation: `sym` optional on deploy; display only; not unique; applications MUST key tokens by outpoint id | **IMPLEMENTED (type law only)** | `sym` preserved verbatim as an opaque string; this module never keys anything by `sym` |
| §field validation: `icon` optional on deploy; `<txid>_<vout>` or relative `_N` | **IMPLEMENTED** | `icon_ok` (full outpoint form via `token_id`, or `_N` with canonical vout ≤ 10 digits) |
| §Deploy display fields: "`sym`, `icon`, and `dec` are set on `deploy+mint` / `deploy+auth` ... They MUST NOT appear as required fields on `mint`, `auth`, `transfer`, or `burn`" | **IMPLEMENTED (version A7)** | `display_field_ok`: present on non-deploy ops → `DisplayFieldPresence{}`; fixture `bsv21-op-display-on-transfer`. See AMBIGUITY A7 |
| §Validation rules: "Deploy ... Always valid as genesis (no token-input check)" | **CONTEXT** | this module does not admit deploys; validity is the indexer's duty (BRC-176/overlay) |
| §Validation rules: Mint requires a valid authority input; over-transfer burns inputs | **DEPENDENCY** | transaction/indexer bead; not implementable here (no chain, no BEEF) |
| §Protocol identifier note: "All JSON operations use `"p": "bsv-20"` ... Implementations MUST NOT require `"p": "bsv-21"`" | **IMPLEMENTED** | the only accepted `p` is exactly `bsv-20`; `bsv-21` rejects (`BadProtocol{}`) |
| §Satoshi value (convention): 1 satoshi is ecosystem convention, not a consensus rule | **DEPENDENCY/AMBIGUITY** | basket eligibility (BRC-163) pins 1 sat for the basket; base validity is out of scope |
| §Security: indexer trust; auth compromise; over-transfer burn | **CONTEXT** | security considerations recorded; no code path here |
| `Burn` semantics ("outputs are recorded ... carry no spendable token value") | **CONTEXT** | burn is a non-value op for basket eligibility |

### 2.2 BRC-163 — BSV-21 Basket Profile (tokens/0163.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "The basket name is the UTF-8 string `bsv21`" + BRC-46 normalization (trim + lowercase), conforming use MUST use exactly `bsv21` | **IMPLEMENTED** | `basket_check` (`Amounts.normalize_brc46_name` then string equality); fixtures `bsv21-basket-ok` (mixed case + whitespace), `bsv21-basket-reject`; law `bsv_plan_cat_bsv21_basket_bsv21_fixture` / `bsv_plan_cat_bsv21_basket_reject_fixture` |
| §Eligibility rule 1: `satoshis === 1` | **IMPLEMENTED (as U64)** | `basket_eligible` takes `sats: U64.U64` (never a caller Bool); equality against `U64{1, 0}` via `U64.cmp_u64` |
| §Eligibility rule 2: value op only (deploy+mint/mint/transfer); never deploy+auth/auth/burn | **IMPLEMENTED** | `is_value_op`; fixtures `bsv21-basket-eligibility-value`, `bsv21-basket-eligibility-authority`; law `bsv_plan_cat_bsv21_basket_eligibility_authority_fixture` |
| §Eligibility rule 3: sender/importer reasonably believes inscription/remittance names a valid token id and amt | **ADAPTER** | belief is not verifiable here; admission is local to the wallet |
| "Wallets MUST NOT place ordinary payment change, `1sat` collectables, or authority-only outputs into `bsv21`" | **PARTIAL** | the `1sat`-vs-BSV-21 separation is the named basket's job; this module enforces only the BSV-21 side |
| §Tags (`bsv21:<tokenId>`, `op:`, `issuer:`, `id:`, `sym:`, `dec:`, `amt:`) | **ADAPTER** | tags are filter conveniences; never interpreted here |
| §Custom instructions: compact remittance JSON with `id`, `amt`, `op`, `sym`, `dec`, `icon` + derivation; MUST be UTF-8 JSON string; ≤ 1000 bytes on `internalizeAction` | **ADAPTER** | JSON framing is the host; size caps are the reference SDK's policy; this module does not re-encode CI |
| §Tag `bsv21:<tokenId>` vs token id underscore form | **ADAPTER** | the outpoint normalization is the BRC-159 text layer (ordinal-provenance bead) |
| §Icon media: remittance carries the outpoint; bytes travel in BEEF; HTTP recovery optional | **ADAPTER/DEPENDENCY** | outpoint validation implemented here (`icon_ok`); byte retrieval is BEEF tooling |
| §Issuer attestation: Sigma signature over the tip is the proof when claimed | **PORT** | `sigma_port_availability()` → `Unavailable{}`; unsigned deploys remain fully valid value tips; attestation is OPTIONAL, never a validity gate here |
| §Claims vs admission: CI `id`/`amt`/`sym`/tags are forgeable claims; admission is local script/history verification | **CONTEXT/ADAPTER** | stated; never inferable in this module |
| §Non-plain locks (cosigner-gated instruments, e.g. MNEE): "MUST fail closed" | **DEPENDENCY/GAP** | lock classification is the script engine's side; this module's `bsv21` gate does not widen or narrow lock rules |
| §Reader priority: CI → tags → script/history | **ADAPTER** | priority is wallet-side |
| §Payment separation (not a BRC-29 default payment) | **CONTEXT** | wallet policy, out of scope |

### 2.3 BRC-176 — BSV-21 Validity Proofs (tokens/0176.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| §Packet: one packet = BEEF (V1 or V2) + a scope (subject outpoints); the envelope determines how the scope travels | **IMPLEMENTED** | framing-only envelope: Subject/Outpoint/Bare kinds; see boundary table |
| §Packet table: Subject BEEF `0x5709beef` + TXID (32 bytes); Outpoint BEEF `0x16a7beef` + TXID + uint32 LE vout; Bare BEEF (out-of-band scope) | **IMPLEMENTED (prefix framing)** | `Bsv21.envelope_check` classifies prefix framing only; exact structured prefix outputs (`Subject:V2:<txid>`, `Outpoint:V1:<txid>:<vout>`, `Bare:V2`) are verified in native fixtures `bsv21-envelope-subject-v2-ok`, `bsv21-envelope-outpoint-v1-ok`, and `bsv21-envelope-bare-v2-ok`. Full checked packet decoding and subject-bound DAG validation live separately in `pkgs/protocols/bsv21_validate.bend` (`conformance/fixtures/bsv21-validate/fixtures.jsonl`: `bsv21-diamond-merge-subject-v2-memo`, `bsv21-deploy-mint-outpoint-v2`, `bsv21-bare-beef-v1-with-extra-tx`, `bsv21-reject-atomic-beef`). |
| §Packet: "A BRC-176 packet is never BRC-95 Atomic BEEF" | **IMPLEMENTED** | `0x01010101` rejected as `BadEnvelopeMagic{}` (named); fixture `bsv21-envelope-atomic-reject`; law `bsv_plan_cat_bsv21_envelope_atomic_fixture` |
| §Packet: the body is a BEEF; `0200beef` = BEEF V2 (BRC-96), `0100beef` = BEEF V1 (BRC-62) | **IMPLEMENTED** | version is exactly `0100beef` or `0200beef` (raw 4 bytes, never a Nat conversion); anything else → `BadBeefVersion{}`; fixture `bsv21-envelope-bad-version` |
| §Completeness: BEEF must contain full bodies for the subjects and recursively for same-id parents, until each lineage reaches deploy | **DEPENDENCY/GAP** | BEEF decoding + the walk are the graph/transaction beads; not implemented, not approximated |
| §Validation: "Before any token rule is evaluated, the BEEF itself MUST be valid under BRC-62/233/158" | **DEPENDENCY** | BEEF validity is BRC-62/96/233/158 modules' duty; never claimed here |
| §Validation: "Implementations MAY impose resource limits ... A tripped limit MUST be reported as unproven" | **DEPENDENCY/AMBIGUITY** | resource limits are the host's; this module parses framing only |
| `prove(outpoint, beef)` algorithm; spending as input requires proven parents; conservation per token id; mint from proven authority | **DEPENDENCY/GAP** | entirely out of scope (no chain, no BEEF, no DAG); the bead's pinned boundary is the envelope only |
| §Decode/Normalized record table | **DEPENDENCY** | decoding outputs as BSV-21 JSON / 1Color binary is the indexer's decode layer |
| §Security: "A sender id/amt/sym string is not this packet" | **CONTEXT** | this module validates the framing and the (independent) operation record; it never treats claims as proof |

### 2.4 Cross-cutting

| Clause (source) | Status | Where / note |
|---|---|---|
| NUMERIC CONTRACT (this bead) | **IMPLEMENTED** | token amounts are checked two-word `U64` (manual limb fold, exact); vout travels as raw 4 bytes (no conversion); Nat never holds a magnitude; the 1-sat fact is a `U64` compare, never a caller boolean |
| Effects via typed ports | **IMPLEMENTED** | `sigma_port_availability()` → `Unavailable{}` (BRC-163 issuer attestation, kept separate from packet verification; law `bsv_plan_cat_bsv21_sigma_port_fixture`); generic `bsv_plan_cat_bsv21_needed_backend_fixture` sentinel law retired in `bsv-plan-law-apply-protocols-a` |

## 3. Pinned constants and decisions (provenance)

BRC-161/163/176 pin **no byte-level test vectors** of their own. Every
pinned value below is either (a) a named constant from the BRC prose, or
(b) a boundary of a pinned rule. Recorded provenance, not invented vectors:

- `bsv-20` — the only accepted `p` string (BRC-161, "All JSON operations use `p: bsv-20`").
- `deploy+mint` / `deploy+auth` / `mint` / `auth` / `transfer` / `burn` — the only accepted `op` strings (BRC-161 §Supply models / §Operations after deploy).
- `18446744073709551615` — `amt` uint64 max (BRC-161 §field validation summary); boundary value parses (law `bsv_plan_cat_bsv21_op_amt_max_fixture`), `…516` rejected (law `bsv_plan_cat_bsv21_op_amt_over_max_fixture`).
- `0`–`18` — `dec` range, string integer (BRC-161 §field validation summary; "Numeric JSON numbers are not valid"); `18` accepted, `19` rejected (laws/fixtures above).
- `bsv21` — the basket name, exactly, after BRC-46 normalization (BRC-163 §Basket identifier).
- `0x5709beef`, `0x16a7beef` — the Subject/Outpoint BEEF prefixes (BRC-176 §Packet, BRC-233, BRC-158).
- `0100beef`, `0200beef` — BEEF V1 / V2 (BRC-62 §version, BRC-96).
- `0x01010101` — Atomic BEEF, rejected as a BRC-176 packet (BRC-176 §Packet, BRC-95).
- `^[0-9a-f]{64}_[0-9]+$` — the token-id form (BRC-161 §Token identification), with canonical vout (single `0`, no other leading zeros; ≤ 10 digits, mirroring the uint32 LE vout encoding on the wire; AMBIGUITY A3).

Cross-checks run: the boundary `amt` parse was validated limb-exactly against
`2^64` (`9999999999999999999` ✓, `18446744073709551615` ✓,
`18446744073709551616` rejected at the u64 carry — the outgoing carry out of
the high limb is the overflow witness).

## 4. Ambiguities

- **A1 — Role split (sender vs wallet vs indexer).** The BRCs distinguish on-chain wire rules (this boundary), wallet profile rules (basket eligibility, CI remittance) and overlay/indexer admission. This module implements only the wire boundary and the basket-name/eligibility predicates; admission is never claimed.
- **A2 — Placement of `amt`/`id` on deploy ops.** "Auto = deploy outpoint for deploy ops"; a carried `id` on a deploy op is rejected (`IdPresence{}`) rather than silently ignored (a carried, wrong id would masquerade as something validated).
- **A3 — vout digit bound.** BRC-161 pins no digit cap on the id's vout; the outpoint on the wire is uint32 LE (BRC-176 §Outpoint example, BRC-158), so the vout is capped at 10 digits in both `id` and `icon` relative forms, canonical decimal only (single `0`). Recorded, not expanded.
- **A4 — Canonical decimal.** `amt`, `dec` and vouts reject leading zeros except the single `0` (AMBIGUITY A3 of the inscriptions ledger applies verbatim). `"01"` is not a canonical uint64 decimal.
- **A5 — `sym` content.** Any string, including empty; case-preserved; never interpreted; never used as a key (BRC-161 Security considerations).
- **A6 — `icon` relative form `_N`.** Validated with the same canonical-decimal vout rule (≤ 10 digits); the referenced output is resolved by the wallet (BRC-163 §Icon media), not here.
- **A7 — Display fields on later ops.** "Optional on deploy only" (BRC-161 §field validation summary) vs "MUST NOT appear as **required** fields on mint/auth/transfer/burn" vs "Missing or malformed display fields do not invalidate the deploy". This contract fail-closes on `dec`/`sym`/`icon` present on non-deploy ops (`DisplayFieldPresence{}`), consistent with the field-summary table; a pure reader could tolerate-and-ignore. Recorded; not resolved by silence.
- **A8 — Bare BEEF scope.** Bare BEEF carries no embedded scope; the caller names the subject outpoints (BRC-176 §Packet). The envelope validates framing only and never asserts which outpoints the caller proved.
- **A9 — Atomic BEEF.** Rejected as `BadEnvelopeMagic{}` naming the prefix; never re-interpreted as a valid envelope (BRC-176: "never Atomic BEEF").
- **A10 — 1-satoshi basket rule.** BRC-161 §Satoshi value says 1 sat is convention, not consensus; BRC-163 §Eligibility rule 1 makes `satoshis === 1` a basket requirement. The basket boundary enforces it as a `U64` compare; base token validity is out of scope.
- **A11 — `id` required on deploys (rejected)** as A2; `amt` prohibited on auth ops even when syntactically valid (`AmountForbidden{}`).
- **A12 — Envelopment order.** Subject → txid → version; Outpoint → txid → vout → version; Bare → version. Trailing bytes after the version are the BEEF bag and are **accepted unvalidated** (BRC-62/96 is a dependency); they are never parsed, re-encoded or dropped.

## 5. Gaps

- **G1** — JSON extraction of the `application/bsv-20` body and the inscription-carried envelope: host adapter (BRC-160 + JSON). Not parsed, not approximated.
- **G2** — Conservation (transfer/burn admission, mint authority, over-transfer burn), BEEF decode, the `prove()` walk, packet completeness: indexer/transaction/graph beads (BRC-176 §Completeness/§Validation; BRC-161 §Validation rules).
- **G3** — BEEF signature/txid verification and merkle checks (BRC-62/96/233/158): dependency modules (bump/beef beads).
- **G4** — Chain reads, outpoint resolution (`icon`, token id), unspent status: out of scope.
- **G5** — Issuer attestation (Sigma signature over the tip, BRC-163): crypto port; optional attestation never gates validity in this module.
- **G6** — Lock classification (plain vs cosigner-gated; fail-closed MNEE-class instruments, BRC-163 §Non-plain locks): script engine bead.
- **G7** — Wallet policy: payment separation, basket permission, BRC-100/46 permissioning (`p bsv21` fine-grained), internalizeAction size caps: wallet adapters.
- **G8** — `dec` default 0 and deploy-metadata inheritance for wallet display: host display layer.
- **G9** — 1-sat carrier semantics (BRC-159 sat ordering): explicitly not a rule of any BSV-21 admission here.

## 6. Laws and fixtures

Laws (`LAWS.bend`, block `bsv-plan-cat-bsv21`; proofs `PROOF.bend`):

| Law | Pin |
|---|---|
| `bsv_plan_cat_bsv21_op_deploy_mint_fixture` | deploy+mint typed record validates; amt_value limb-parse == `U64{21000000, 0}` |
| `bsv_plan_cat_bsv21_op_amt_max_fixture` | `amt` == 18446744073709551615 parses; value == `U64{4294967295, 4294967295}` |
| `bsv_plan_cat_bsv21_op_amt_over_max_fixture` | `18446744073709551616` → `BadAmount{}` |
| `bsv_plan_cat_bsv21_op_amt_leading_zero_fixture` | `"01"` → `BadAmount{}` |
| `bsv_plan_cat_bsv21_op_auth_forbids_amt_fixture` | `auth` with `amt` → `AmountForbidden{}` |
| `bsv_plan_cat_bsv21_op_id_bad_hex_fixture` | uppercase hex in `id` → `BadTokenId{}` |
| `bsv_plan_cat_bsv21_op_dec_19_fixture` | `dec` `"19"` → `BadDec{}` |
| `bsv_plan_cat_bsv21_basket_bsv21_fixture` | `" bsv21 "` → `Done{"bsv21"}` (normalize then equality) |
| `bsv_plan_cat_bsv21_basket_reject_fixture` | `"bsv21x"` → `BasketNameMismatch{}` |
| `bsv_plan_cat_bsv21_basket_eligibility_value_fixture` | value op + 1 sat → `Done{Unit{}}` |
| `bsv_plan_cat_bsv21_basket_eligibility_authority_fixture` | `auth` op → `BasketNotValueOp{}` |
| `bsv21-envelope-subject-v2-ok` (native fixture) | Subject BEEF prefix framing → `Subject:V2:0102…1f20` (moved from `bsv_plan_cat_bsv21_envelope_subject_v2_fixture`) |
| `bsv21-envelope-outpoint-v1-ok` (native fixture) | Outpoint BEEF prefix framing → `Outpoint:V1:0102…1f20:09000000` (moved from `bsv_plan_cat_bsv21_envelope_outpoint_v1_fixture`) |
| `bsv_plan_cat_bsv21_envelope_atomic_fixture` | Atomic BEEF prefix → `BadEnvelopeMagic{}` |
| `bsv_plan_cat_bsv21_sigma_port_fixture` | `sigma_port_availability() == Unavailable{}` (issuer Sigma attestation kept separate) |

Fixtures (`conformance/fixtures/bsv21/contract_fixtures.jsonl`) — 27 lanes, one cited positive plus one meaningful rejection per boundary:

op-deploy-mint-ok, op-deploy-auth-ok, op-deploy-auth-forbids-amt (AmountForbidden),
op-transfer-ok, op-auth-ok, op-auth-forbids-amt, op-mint-missing-amt (MissingAmount),
op-amt-max-ok, op-amt-over-max, op-amt-leading-zero, op-id-bad-hex, op-id-bad-vout,
op-deploy-id-presence, op-dec-19-reject, op-dec-18-ok, op-display-on-transfer
(DisplayFieldPresence),
basket-ok, basket-reject, basket-eligibility-value, basket-eligibility-authority,
envelope-subject-v2-ok, envelope-outpoint-v1-ok, envelope-bare-v2-ok,
envelope-atomic-reject, envelope-bad-version,
sigma-port-unavailable (Unavailable), needed-backend-missing (MissingDependency).

Provenance: BRC-161/163/176 pin no byte-level vectors; the constants above are
named pinned values from the BRC prose or boundaries of pinned rules (uint64
max, dec 18, BASKET name, envelope prefixes) — no vector was invented.

## 7. Receipts

Commands (all from the repository root):

| Receipt | Command | Result |
|---|---|---|
| Module type-check | `bend pkgs/protocols/bsv21.bend --check-only` | `ALL PROOFS CHECK` |
| Isolated laws probe | `bend .scratch/bsv21_proof_min.bend --check-only` (mirrors the bsv21 block of `LAWS.bend` importing the module + `U64`) | `ALL PROOFS CHECK` |
| Fixture suite — interpreter | `python3 scripts/conformance.py --fixtures conformance/fixtures/bsv21/contract_fixtures.jsonl --runner conformance/bsv21_contract_runner.bend --backend interpreter --report .scratch/bsv21-report.json` | 27/27 PASS, exit 0, run_seconds ≈ 5.9, peak_rss_kb ≈ 548016, toolchain `bend 2.0.40`, artifact not compiled (`compiler_seconds = 0.0`) |
| Law-by-law evaluation | the isolated probe evaluates every law above against the cited vectors; the pinned amt boundary `18446744073709551615` parses to `U64{4294967295, 4294967295}` and `18446744073709551616` is rejected at the high-limb carry | verified by probe exit code 0 |
| LAWS/PROOF append | no `bend PROOF.bend` run (the global gate is reserved); the isolated probe evaluates exactly the laws this bead added | appended `bsv-plan-cat-bsv21` block; no existing law weakened or deleted (`git diff --stat LAWS.bend PROOF.bend` = 16 laws / 16 proofs added, additive-only) |

Integrity: fixtures regenerate via
`python conformance/fixtures/bsv21/generate_contract_fixtures.py`
(deterministic; the runner carries the constants inline and the generator
documents every constant's source clause).

## 8. Out of scope by design

- Inscription parsing of `application/bsv-20` bodies (JSON + BRC-160 framing).
- Conservation, authority validity, UTXO/BEEF walking (`prove()`), packet completeness.
- Merkle verification, txid/BEEF integrity (BRC-62/96/233/158 modules).
- Tag/CI/derivation wallet policy, basket permissioning, display layers.
- Anything claiming issuer or spend authority for a BSV-21 token id.

## 9. Law provenance appendix

All law IDs `bsv_plan_cat_bsv21_*_fixture` are closed-vector laws: the
quantification is exactly the cited BRC rules and pinned constants of §3; no
universal claim is made or implied. `bsv-plan-cat-bsv21` is a bead id, not a
BRC id.
