# Identity discovery, selection and personal trust — requirements ledger

Bead: `bsv-plan-cat-identity-app` (Batch VI, worker lane).
Contract module: `pkgs/protocols/identity_app.bend`.
Fixture suite: `conformance/fixtures/identity-app/contract_fixtures.jsonl`
(runner: `conformance/identity_app_contract_runner.bend`; generator:
`conformance/fixtures/identity-app/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
BRC-189 identity discovery, selection, certificate requests and the
personal-trust decision. **Contract coverage is not whole-BRC conformance.**
Every normative statement is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/identity_app.bend` and/or cited
  fixtures/laws (exact inputs; no universal claim).
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (overlay service,
  wallet store, network, UI; never a Boolean a caller can assert).
- **GAP** — a normative requirement not implemented; each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated selection is **never** evidence of identity. A valid assertion is
**never** current by default. A trust decision is **never** produced by this
module alone — it is a pure function of the caller's supplied policy.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-189 §10.2 | discoverByIdentityKey args | identityKey 33-byte compressed SEC shape; limit 1..10000 when present; offset any U32 (wire bound is host's); seekPermission optional bool carried verbatim | proof the key belongs to a live peer (**ADAPTER**); the overlay response (**ADAPTER**); default page size 10 (never applied; **ADAPTER** documents the host's own default) |
| 2 | BRC-189 §10.2 | discoverByAttributes args | 1..32 attributes (names 1..50 UTF-8 bytes, values 1..500 UTF-8 bytes, entries UTF-8 validated, no duplicate names); limit/offset as above | attribute privacy semantics (**ADAPTER**); the overlay's case profile (see A4); forceRefresh handling (**GAP G4**) |
| 3 | BRC-189 §11.3 | KeySelection | distinct typed record; 33-byte compressed SEC shape; carries no assertion content | resolution precedence vs contacts (**ADAPTER**); contact storage (**GAP G2** — out of this bead's coherent set) |
| 4 | BRC-189 §5.2 | CertificateRequest | `certifiers` ≥ 1, each 33-byte compressed SEC; `requested` ≥ 1 type entries of `TypeFields{cert_type (exactly 32 bytes), fields (≥ 1, names 1..50 UTF-8 bytes, unique per entry)}`; no duplicate type entries | certifier key curve validity (shape-only; **DEPENDENCY**: public_key codec); BRC-103 negotiation transport (**ADAPTER**); overlay multi-issuer partition > 32 (**ADAPTER**, §10.2) |
| 5 | BRC-189 §11.2/§16.3 | TrustPolicy | trustLevel 1..2560; ≤ 256 anchors, distinct SEC keys; each trust 1..10 | settings persistence (**ADAPTER**); `metanet.trust` manifest fetching (**ADAPTER**, BRC-68); weighted ordering of returned certs (**GAP G3**) |
| 6 | BRC-189 §11.2/§16.3 | trust_decision | subject grouping; dedup by (type, serialNumber, certifier); distinct selected issuers summed once per issuer per subject; Qualifies iff sum ≥ trustLevel; unknown issuers contribute zero; pinned §16.3 rows executed (A+B=5 at 5, rejection at 6, A repeats, C ignored, revoked excluded) | the assertion's cryptographic validity (**PORT/DEPENDENCY**: bsv-plan-certificates-real / wallet store); this policy is "the user's", never this module's judgment |
| 7 | BRC-189 §6.1 | RevocationStatus | four distinct states (`Revoked`, `NotObservedRevoked`, `RevocationDisabled`, `StatusUnavailable`); worst observed reported in the decision; revoked evidence excluded from the current weight sum | revocation chain reads (**ADAPTER**); outpoint indexing (**ADAPTER**); freshness of a "not observed" verdict (stated policy required) |

## 2. Clause ledger

### 2.1 BRC-189 — Identity Discovery and Personal Trust (wallet/0189.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| discoverByIdentityKey / discoverByAttributes argument shapes (§10.2 table) | **IMPLEMENTED** | `DiscoverByIdentityKeyRequest` / `DiscoverByAttributesRequest`; fixtures `ia-discover-*`; limits 1..10000; offset U32 |
| "The wallet-level default page size is 10, with a maximum requested limit of 10000 and nonnegative offset" (§10.2) | **IMPLEMENTED (bound only; default not applied)** | no default is substituted inside validation (interface100 rule: defaults are the caller's); fixtures pin limits |
| `forceRefresh` is an in-process Wallet Toolbox extension, not a BRC-100 argument | **GAP G4** | not a field here by design; recorded explicitly |
| "query-matching certificate set available to that lookup" grouping (§11.2 step 1-5) | **IMPLEMENTED** | subject grouping + (type, serial, certifier) dedup + distinct-issuer sum, pinned by law `bsv_plan_cat_identity_app_trust_*` and fixtures `ia-trust-*` |
| "Ignore certificates whose issuer is absent from the selected list" (§11.2) | **IMPLEMENTED** | unselected issuer contributes zero; never an error; fixture `ia-trust-untrusted-party` |
| "within each subject, deduplicate certificates by (type, serialNumber, certifier)" (§11.2) | **IMPLEMENTED** | `dedup_pair`; fixture `ia-trust-repeated-certifier` |
| "Sum the selected weights of distinct contributing issuer keys, once per issuer for that subject" (§11.2) | **IMPLEMENTED** | `distinct_issuers` + `sum_anchor_weights`; §16.3 rows executed as fixtures |
| "Keep the subject's eligible certificates if that sum is at least trustLevel" (§11.2) | **IMPLEMENTED** | `Qualifies`/`DoesNotQualify` with the computed weight in the record |
| "trustLevel, a positive integer threshold … thresholds from 1 through 2560" and "trust from 1 through 10" and "at most 256 issuers" (§11.2, Deployed weighted policy) | **IMPLEMENTED** | `trust_policy` gates; fixtures `ia-trust-policy-*`; laws `…_trust_policy_*` |
| §16.3 Trust calculation and personal resolution (the Bob example: A=3, B=2, threshold 5) | **IMPLEMENTED (executed)** | fixtures `ia-trust-a-plus-b-qualifies`, `…_threshold-6-rejects`, `…_removed-issuer`, `…_repeated-certifier`, `…_threshold-3-qualifies` — two explicit policy decisions on identical evidence are both executed and differ |
| "Certificate A reveals email; certificate B for the same subject reveals employer — a named email-and-employer attribute query does not join A and B" (§16.2) | **IMPLEMENTED (model admits per-issuer attribution only)** | the decision never fuses issuer semantics across certificates; attribution is per-certificate by construction |
| "Stored userName is 'Alice', query is 'alice' — No match" / "Email fuzzy match" (§16.2, case profiles) | **ADAPTER** | the profile belongs to the deployment; this module never case-folds |
| "Query has serial plus a different issuer filter — Dispatch by serial; client must independently check the issuer it intended" (§16.2) | **ADAPTER** | query dispatch is the overlay's routing concern |
| "Two valid revelations disclose the same email for different subject keys — Both may be admitted" (§16.2) | **IMPLEMENTED (no ownership rule)** | the model admits all matching subjects who clear the caller's policy; there is no first-claim rule here |
| "A fresh keyring envelope reveals a different subset of the same valid certificate — A distinct revelation" (§16.2) | **GAP G1** | revelation lifecycle (§7/§8) is a publication concern, out of this bead's coherent boundary |
| ls_identity selector precedence, attribute matching profiles, pagination, duplicates (§9) | **GAP G4 / ADAPTER** | overlay-service contract; out of this bead's coherent boundary |
| Contacts and direct personal assertions (§12) | **GAP G2** | contact storage/precedence is a separate personal-authority boundary; not modeled |
| Certificate revocation: four distinct outcomes (§6.1) | **IMPLEMENTED** | `RevocationStatus` (`Revoked`/`NotObservedRevoked`/`RevocationDisabled`/`StatusUnavailable`); worst observed is reported; revoked evidence contributes zero |
| "Spending a non-sentinel revocation UTXO revokes the certificate" (§6.1) | **ADAPTER** | the spend index/tracking is the host's revocation chain source (`revocation_chain_source_availability` port) |
| "the all-zero transaction ID with index zero disables UTXO revocation; it does not mean that a revocation check succeeded" (§6.1) | **IMPLEMENTED (as a distinct state)** | `RevocationDisabled{}` is a first-class state, never conflated with `NotObservedRevoked{}`; fixture `ia-trust-revocation-disabled-ok` |
| "the verifier MUST distinguish **revoked**, **not observed revoked under the stated current check**, **revocation disabled**, and **status unavailable**" (§6.1) | **IMPLEMENTED** | the four states; `ia-revocation-ranks-explicit`; decision records the worst observed |
| Expiry and continuing validity of external attributes remain separate (§6.1) | **GAP G5** | no validity/expiry field is modeled on assertions |
| BRC-100 binary codes 21/22 (§10.2) | **ADAPTER** | binary framing is the host's; typed records are the hand-off |
| `certifierInfo.trust`/`iconUrl`/`description` items (§10.2) | **ADAPTER** | locally selected metadata lives in the wallet's settings, out of boundary |
| "The pinned transformer processes at most 256 supplied certificate entries" (§11.2) | **GAP G6** | bounded evaluation of huge evidence lists is a resource-policy concern; a note, not an invented limit, is recorded |
| §17.1/§17.2 pinned sources/compatibility boundaries | **ADAPTER** | deployment evidence, recorded; not executed here |
| admin/registration requests, ProtoMap/BasketMap/CertMap (§15) | **GAP G7** | registration requests are out of this bead's coherent boundary |

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/identity_app.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-identity-app` | closed-vector laws; §16.3 decision rows; policy construction |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-identity-app` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/identity-app/contract_fixtures.jsonl` | runner `conformance/identity_app_contract_runner.bend` |
| Generator | `conformance/fixtures/identity-app/generate_contract_fixtures.py` | deterministic; provenance per lane |

Receipts: 36/36 fixtures PASS via the **interpreter** backend (`--backend
interpreter`, exit 0). Native compilation deterministically stack-overflows at
the emission stage (`the machine stack overflowed (a deep recursion, or a
literal too large to expand)`, bend 2.0.40); no native-compiled run is
claimed. The ESM backend also produced no RESULT ok for this runner. Module
check `bend pkgs/protocols/identity_app.bend --check-only` → ALL PROOFS
CHECK. Bounded isolated law probe (`.scratch/ia_laws_proof.bend`) → ALL
PROOFS CHECK in <1 s. No existing law weakened or deleted. This lane exposed
and fixed one pre-existing unbalanced brace in its own new LAWS block, caught
by the isolated probe before commit (see the bead's commit message).

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | Public revelation lifecycle, keyring subsets, withdrawal (§7/§8) | publication is a subject-side action; not an application-verifier boundary |
| G2 | Contacts storage/precedence, direct personal assertions (§12) | a distinct personal-authority module; out of this bead's coherent boundary |
| G3 | Ordering of retained certificates by issuer weight; equal-weight order | §11.2 orders *returned* candidates; this boundary returns decisions, not sorted pages |
| G4 | ls_identity service semantics (selectors, case profiles, pagination, freshness) | overlay-service contract; cannot be expressed without inventing a host |
| G5 | Expiry / continuing validity of external attributes | no field exists on assertions for this; nothing is invented |
| G6 | 256-entry transformer bound for huge evidence sets | resource policy, not semantics; recorded, not invented |
| G7 | Registration requests (§15 ProtoMap/BasketMap/CertMap) | different (release-ish) boundary (BRC-184 registration requests) |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | The three record families (KeySelection / AssertionEvidence / personal TrustDecision) are separate types by construction; nothing conflates "I selected this key" with "issuer asserts facts about it" or with "my policy accepts the assertion" | module header; types; this row |
| A2 | Unknown trust (issuer not in the selected list) contributes **zero** to the weight and is never an error; the assertion itself is carried, attributed, and weighed elsewhere | `anchor_weight` returns 0 for unselected issuers; fixture `ia-trust-untrusted-party`; this row |
| A3 | Revoked evidence is excluded from the *current* weight sum (§6.1); `StatusUnavailable` contributes but is always reported; an empty contributing set reports `StatusUnavailable{}` (never a green light) | `contributing`, `worst_rank`, `status_of_rank`; fixtures `ia-trust-revoked-excluded`, `…_status-unavailable-explicit`; this row |
| A4 | Attribute name comparisons are byte-exact here; case profiles (`userName` vs `alice`) are the deployment's, per §16.2's two-profile note | `names_no_dupes` (exact); this row |
| A5 | `trust_level`/`trust` bounds (1..2560 and 1..10) come from §11.2's settings validation; the fixture suite pins the bounds, not the numbers' origins | `trust_policy`; fixtures `ia-trust-policy-*`; this row |
| A6 | Weight of a selected issuer is applied once per subject regardless of certificate count (dedup of the (type, serial, certifier) triple); assertion equality uses raw bytes without base64 canonicalization (JSON framing is the host's) | `pair_eq`; fixture `ia-trust-repeated-certifier`; this row |
| A7 | The published identity key used in fixtures (`025ad4…79097`) appears because it is BRC-182 §10's published material; A/B/C anchors are synthetic shape-only SEC bytes — no curve validation is implied or performed there | runner constants; this row |
| A8 | Discovery *results* (`certificates`, `totalCertificates`, `certifierInfo`) are not modeled: the decision boundary consumes evidence lists supplied by the host; modeling a response body would invent the serialization the BRC leaves to §10 | module header §1 row 1/2; GAP note; this row |
| A9 | `limit: None` is distinguishable from `Some{limit}` in the typed request (no default applied); `offset` is a `U32`, so negative offsets are unrepresentable without a host-side JSON check | module header; `DiscoverByIdentityKeyRequest`; this row |
| A10 | The worst-observed revocation is reported even when other contributions were not averaged — a `Qualifies` may legitimately state `StatusUnavailable` (never silently "clean") | `trust_decision`; fixtures `ia-trust-status-unavailable-explicit`; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| Published identity key | `025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097` (BRC-182 §10; hex; the same published key the auth branch pins) |
| Anchors A/B/C | synthetic 33-byte SEC shape (`02`+1s, `03`+2s, `02`+3s); shape-only, no curve inference |
| Subject | synthetic 33-byte SEC shape (`02`+9s) |
| Certificate type | `01`..`20` (32 bytes, shape-only) |
| Serial numbers | `21`..`40`, `41`..`60` (32 bytes, shape-only) |
| Trust policy (Bob) | A:3, B:2, threshold 5 (BRC-189 §16.3's published worked example — cited as the case, not invented) |
| Thresholds 3, 5, 6, 2560, 2561 | §16.3's "with threshold 3, A alone can qualify" + §11.2's 1..2560 bound |

Backend: fixtures executed under the **interpreter** backend. Native emission
stack-overflows (bend 2.0.40); ESM produced no RESULT ok; both recorded as not
attempted/claimed. Reports: `.scratch/identity-app-report.json`,
`.scratch/identity-app-esm.json`, `.scratch/identity-app-native.json` (scratch,
gitignored).

## 7. Base decisions

| Decision | Effect |
|---|---|
| Typed records everywhere (no JSON values cross the boundary) | framing is the host's; injected assertions cannot be confused with unchecked maps |
| Reuse of the decision as a pure function of supplied policy | no network, no store, no environment reaches the decision; replaying inputs replays decisions |
| Revocation carried on the evidence record, four distinct states | §6.1's four-way distinction cannot be silently collapsed by the caller |
| §16.3's published worked example pinned as laws and fixtures | the decision algorithm is checked against the same numbers a human reviewer would compute by hand |


## Real Crypto Wiring Update (`bsv-plan-proto-identity-markets-real`, 2026-12-02)

- **Wired in place:** `verify_identity_certificate` delegates directly to `CertificatesReal.verify_certificate_signature` (BRC-52 real BRC-42/ECDSA) and looks up the certifier in `TrustPolicy` (returning `UntrustedAnchor` when absent, never silently accepting); `verify_signed_issuer_statement` verifies `SHA-256(payload)` via `Common.verify_der_ecdsa`; `issuer_metadata_availability()` now reports `Available{}`.
- **Retained external ports:** `overlay_lookup_availability()`, `certificate_store_availability()`, and `revocation_chain_source_availability()` remain external host `Unavailable{}` ports.
- **Evidence:**
  - Vectors: 36/36 retained contract fixtures (`conformance/fixtures/identity-app/contract_fixtures.jsonl`) + 5 new real-crypto ESM fixtures (`idapp-cert-{trusted-valid,untrusted-anchor,forged-sig}`, `idapp-statement-{valid,forged}`) in `conformance/fixtures/identity-markets-real/fixtures.jsonl` (45/45 PASS, altered-expectation exit 1).
  - Laws: `bsv_plan_proto_id_mkt_idapp_issuer_meta_available`.
