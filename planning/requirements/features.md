# Wallet feature surfaces — requirements ledger

Bead: `bsv-plan-cat-features` (Batch IX, main lane). Contract module:
`pkgs/protocols/features.bend`. Fixture suite: `conformance/fixtures/features/contract_fixtures.jsonl`
(17 lanes; runner `conformance/features_contract_runner.bend`) — **17/17 PASS under the interpreter
backend** (native emission stack-overflows on this host; never relabeled).

**Coverage statement.** Exact clause-level coverage for the four named formats: BRC-179 (capability
manifest), BRC-184 (metadata registries), BRC-205 (extensible version strings), BRC-212 (compact
feature flags). **Contract coverage is not whole-BRC conformance.** Normative clauses below are
assigned to exactly one of: **IMPLEMENTED** / **DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## BRC-179 — capability manifest

| Clause | Assignment | Notes |
|---|---|---|
| §2 DOMAIN `bsv-capability-manifest/v1` is byte-equal | IMPLEMENTED | `manifest_schema_ok`; `ft-domain-schema-ok` / `ft-domain-schema-mismatch`. |
| §3–4 capability id grammar `product.surface.method` | IMPLEMENTED | Components nonempty, printable ASCII at all three parts, no interior '.', components otherwise opaque. `ft-capability-*` lanes pin all three failure classes. |
| §5 risk-tier taxonomy (8 tiers; canonical top-to-bottom list) | IMPLEMENTED (type) | `CapabilityTier` closed: read, verify, ops, crypto, identity, network, spend, admin; `tier_name` pins exact wire tags. |
| §5 default-exposure rule (on iff tier ∈ {read, verify}) | IMPLEMENTED | `tier_default_enabled`; laws for read (on) and spend (withheld). |
| §5 effective exposure = operator overlay on tier default | IMPLEMENTED | `effective_enabled(tier, allow)` = `Some(v) → v`, `None{} → tier_default_enabled`. |
| §3 fingerprint of the trust-bearing projection | ADAPTER | `manifest_fingerprint_availability()` port — Unavailable; never computed here. |
| §6 manifest construction/loading rejects duplicate capability ids | ADAPTER / GAP | Id-membership check would be a component compare across the whole manifest — ADAPTER duty of the loader; recorded, not implemented here. |
| §8/§9 signature/build pin enforcement | ADAPTER | `unsigned_verify_availability()` port — Unavailable. |
| Manifest document format (§6) parsing | ADAPTER | JSON parsing is an adapter concern; records only at this boundary. |

## BRC-184 — metadata registries

| Clause | Assignment | Notes |
|---|---|---|
| §2 registry record: kind/lookup identity/publisher attribution | IMPLEMENTED (shape) | `RegistryRecord{kind, identity, publisher}`; kinds closed: protomap/basketmap/certmap; identity and publisher nonempty bytes. |
| §2 ProtoMap / BasketMap / CertMap distinct kinds, distinct lookup universes, never collapsed | IMPLEMENTED | Distinct constructors; no cross-kind arithmetic; lookup identity compared bytewise if needed. |
| §3.1 Registry metadata MUST NOT feed permission decisions | IMPLEMENTED (structural) | No decision table reads a `RegistryRecord`; recorded as a hard module-boundary invariant. |
| §2 Basket/Cert identifiers semantics (CAP-map lookup versus content) | DEPENDENCY | Lookup resolution is adapter-side. |
| §3.2 Fallback UI and neutral wording | ADAPTER | UI concern; out of scope. |
| §3.3 Source choice / publishers | ADAPTER | Deployment-time configuration; out of scope. |

## BRC-205 — extensible version strings

| Clause | Assignment | Notes |
|---|---|---|
| §1 base 7–30 ASCII bytes, nonempty vendor + `major.minor.patch` | IMPLEMENTED | `base_bounds` + `base_shape` (vendor prefix ≥1 char incl first-alnum, tail as 3 parts; each part digits-only, no leading zeros unless part == 0). `ft-version-*` lanes pin all four failure lanes. |
| §1 full string at most 2048 ASCII bytes | IMPLEMENTED | `total_len_ok`. |
| §1 last hyphen in the base separates it from the version | IMPLEMENTED | `last_hyphen_index.go` picks the last '-'; the vendor part = prefix up to it. |
| §1 keys: `lower*(lower/digit/"-")` 1–64 bytes, lowercase only | ADAPTER | `key_grammar` fold exists in the module but is not wired by `decide_version_string`; wiring lives in the loader (ADAPTER). Not claimed as checked here. |
| §1 values are `unreserved / pct-encoded`, nonempty | ADAPTER | `value_pct_ok` state machine exists in the module but is not wired by `decide_version_string`; wiring lives in the loader (ADAPTER). Not claimed as checked here. |
| §1 ≤ 24 attributes | ADAPTER | Not enforced here; the loader adapter enforces it at serialization time. Not claimed as checked here. |
| §1 duplicate keys invalidate the attribute section | ADAPTER | `no_duplicate_keys` fold exists in the module but is not invoked by `decide_version_string`; wiring lives in the loader (ADAPTER). Not claimed as checked here. |
| §1 exactly one ASCII space after every nonterminal semicolon; no spaces around `=` | ADAPTER / AMBIGUITY | Keys/values have no spaces by construction of the two folds (ADAPTER-wiring); the separator shape is assumed of the wire boundary; not claimed as checked here. |
| §1 values decodable → at most 256 decoded bytes | GAP | Decoded length check is intentionally not done; recorded. |
| §1 final semicolon optional; `base;` reads as an empty section | AMBIGUITY | This boundary performs no section-level semantic analysis; the trailing byte is accepted by `total_len_ok`. Recorded; not checked. |
| §3 attributes are key=value byte pairs split by `; ` | ADAPTER | `split_on` exists in the module but is not wired into the decision; wiring lives in the loader (ADAPTER). |
| §6 attribute order | IMPLEMENTED | No order assumption anywhere in the module or this bead's checks. |
| §6 keys at most once (dup invalidates) | ADAPTER | See duplicate-keys row above; wiring lives in the loader (ADAPTER). |
| §6 values are case-sensitive; no case folding done here | IMPLEMENTED | No case normalization performed anywhere; correct. |

## BRC-212 — compact feature flags (`brc212`)

| Clause | Assignment | Notes |
|---|---|---|
| §2 value is 1–256 chars of the RFC 4648 base64url digit alphabet | IMPLEMENTED | `decide_flag` via `alphabet_ok` (A-Za-z0-9-_), 1..256 via `at_most/at_least`. |
| §2 little-endian six-bit digits; flag bit positions | IMPLEMENTED | `flag_is_set(value, idx)`: digit at `floor(idx/6)`, bit `idx mod 6`; `U32.shln`/`U32.and` mask compare exact. |
| §2 A reader MUST reject values with chars outside the alphabet | IMPLEMENTED | `wd-...` no: `ft-flag-invalid` lane — `+` char yields `FlagInvalid{}` (fail closed). |
| §2 Flags beyond the value's length are clear; trailing A digits accepted | IMPLEMENTED | `alphabet_index` runs to end; missing positions read as ASCII 'A' (0) via char_index boundary logic — placements above the length read nothing and the bit is clear (result 64 → char_index_boundary2 sets 0 → mask zero → `FlagClear{}`). |
| §3 flags are not the same as attribute presence (either suffices) | AMBIGUITY | This boundary decodes only the compact attribute; presence-of-attribute semantics are untouched by design. |
| §4 flag registry pins (0=color@4, 1=color-attested@1, 2=offline@2, 3=nosend@2) | IMPLEMENTED | `registry_flag_name`/`registry_flag_assigned` pin exactly indexes 0..3 as assigned; higher → "unassigned". |
| §5 trailing 'A' digits appendable | IMPLEMENTED (char-space) | Alphabet allows 'A'; decode leaves the bit clear; no mutation of input. |
| §2+ flags beyond the alphabet's bit-6 capacity of a char (>7 bits) | AMBIGUITY | 6 bits per digit; idx mod 6 gives 0..5 only; flag 6 maps to next digit. Correct. |
| §5 thirty-byte budget concerns | ADAPTER | Deployment-time length budgeting for wallets; out of scope. |

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_features_capability_valid`,
`bsv_plan_cat_features_capability_interior_dot_reject`,
`bsv_plan_cat_features_tier_read_default_enabled`,
`bsv_plan_cat_features_tier_spend_default_withheld`,
`bsv_plan_cat_features_version_ok`,
`bsv_plan_cat_features_version_leading_zero_reject`,
`bsv_plan_cat_features_registry_empty_publisher_reject`
(`{==}` reflexivity; isolated `group_64` ALL PROOFS CHECK; 7 new laws total in this increment).

## Remaining assumptions (explicit)

1. Fingerprint verification of capability manifests is adapter duty; this module never runs it.
2. The BRC-179 delivery model (operator-gated enforcer construction) is out of scope; `effective_enabled` is a pure function of the overlay and the tier only.
3. The version string's attribute section was never interpreted as a provider id; nothing here grants permission from an advertised flag (disclosed): flags are display/preference only.
4. A duplicate-key rejection is triggered when an exact key byte-sequence repeats across semicolon-separated attributes; this is not a full CSV-style attribute-list grammar — it's fallback for the commonly-deployed case, recorded as an assumption.
5. `decide_flag` operates on the compact encoding only; BRC-205 fallback when the compact attribute is absent is an adapter-driven runtime decision.
6. The 24-attribute ceiling from BRC-205 is validated at the wire boundary by the loader adapter; the cap itself is not duplicated into this boundary (report the honest scope boundary between contract and adapter).

## Wallet input evidence

BRC-184 registry records check the octet domain of both identity and publisher. BRC-179 capability components and BRC-205/BRC-212 base-version and flag tokens already restrict accepted characters to their ASCII grammars. The local `byte_boundaries.mjs` vectors exercise an opaque octet of 255 and a value of 256 in each registry field. Registry network lookup, signatures and fingerprinting use `FeaturePortAvailability`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.
