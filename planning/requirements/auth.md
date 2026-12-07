# Auth transcripts — requirements ledger

Beads: `bsv-plan-cat-auth` (Batch V contract baseline) and `bsv-plan-protocol-wallet-crypto-linkage` (real BRC-138 single-use proof verification, BRC-182 §10 pairwise key & two-step payment derivation, BRC-103 initialResponse signature verification, and on-curve identity checks in `auth.bend`).
Contract module: `pkgs/protocols/auth.bend`.
Retained contract suite: `conformance/fixtures/auth/contract_fixtures.jsonl` (runner: `conformance/auth_contract_runner.bend`; fixed `auth-port-unavailable-proof-signing` to call `proof_signing_availability()` matching its fixture ID and note).
Compiled real-crypto suite: `conformance/fixtures/auth/verified_auth.mjs` (24 cases + 5 altered-expectation negative controls via `conformance/check_receipts_and_positions.mjs`, replaying all BRC-182 §10 vectors and independently signed BRC-138/103 proofs in `node:crypto`).

**Coverage statement.** This ledger records the exact named boundary for
mutual authentication transcripts. **Contract coverage is not whole-BRC
conformance.** Every normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/auth.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing
  (`bsv-plan-cat-certificates` / `bsv-plan-certificates-real` for certificate
  exchange; `bsv-plan-messages-real` for signing/encryption primitives).
  Nothing is closed by this bead.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, RNG, UI, verification against a store). Modeled in the module as
  typed ports / policy records; never a Boolean a caller can assert into
  existence.
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

Pure signature verification (`verify_brc138_proof`, `verify_initial_response_signature`) and BRC-182 pairwise derivation (`derive_pairwise_key`, `derive_pairwise_payment_public_key`, `derive_pairwise_payment_private_key`) now execute real checked secp256k1/BRC-42/BRC-43/DER/ECDSA primitives in `auth.bend` (`proof_signature_verification_availability()` and `pairwise_derivation_availability()` return `Available{}`). Wallet signing custody, single-use nonce storage, clocks, HTTP sockets, and JSON framing remain explicit adapter boundaries (`Unavailable{}`).

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-103 | initialRequest | `version` 1..32 printable ASCII; `identityKey` 33-byte compressed 02/03 shape; `initialNonce` exactly 32 bytes; record construction | signature validity (**PORT**); on-curve validation; JSON framing (**ADAPTER**) |
| 2 | BRC-103 | initialResponse | `yourNonce` exactly 32 bytes + the **nonce-echo rule**: `yourNonce` must equal the pending session's own nonce (`advance_session`); signature presence 1..72 bytes; record construction | echo's relationship to the *signed* transcript preimage (**ADAPTER**); signature verification (**PORT**) |
| 3 | BRC-138 | request proof (`data`) | `action` letters/numbers/spaces only (1..64 bytes, no line feed); `identityKey` 66 lowercase hex decoding to 33 bytes, §33-byte compressed shape; `expiresAt` ASCII digits, canonical (no leading zero unless `0` itself) 1..19 bytes, parses to U64; `nonce` base64 decoding to exactly 32 bytes; construction of the canonical encoding `S` | JSON parse of `data`; signature verification (**PORT**); the single-use store backing (**ADAPTER**) |
| 4 | BRC-138 | canonical encoding | bytes of `S = action LF identityKey LF decimal(expiresAt) LF nonce`, `H` bytes-for-byte; optional bound payload: `H || VarInt(len(payload)) || payload` with CompactSize interpretation of `VarInt` (**AMBIGUITY A2** below) | the `VarInt` codec (see **A2**); `expiresAt` equality decision (same digits ⇒ same integer) |
| 5 | BRC-138 | freshness | `now < expiresAt` **and** `expiresAt - now <= validityWindow + clockSkew` (`proof_fresh`) against a **SUPPLIED** `now`, `window`, `skew` | clock reads; the `validityWindow` parameter default 120000 ms and `clockSkew` 30000 ms recommended by BRC-138 §Parameters are the *caller's* configured values |
| 6 | BRC-138 | single-use replay | `proof_single_use(nonce_bytes, seen_nonce_set)` returns `Replay{}` iff the decoded 32-byte nonce is in the supplied set | who owns the set; atomic insert; eviction; persistence (**ADAPTER**) |
| 7 | BRC-104 | HTTP signed-transcript records | `request_id` exactly 32 bytes; `method` 1..32 visible-ASCII; `path` ≤ 2048 bytes; `query` ≤ 2048 bytes; `authorization` and `x-bsv-*` (excluding `x-bsv-auth-`) whitelist selection; `content-type` **client-only**; `x-bsv-auth-*` always excluded; duplicates rejected; signed subset ordered lexicographically by lowercased header name; response `status` 100..999 | the length-prefix codec for method/path/query/body and the `-1` sentinel (see **A2**/**G6**); actual preimage construction (**G6**); header value limits > 4096; CRLF/HTTP framing (**ADAPTER**) |
| 8 | BRC-182 | pairwise flag rules | `pairwise ⇒ ¬identityKey`, `pairwise ⇒ ¬privileged` (**`BadPairwise{}`**); invoice construction `2-admin pairwise-<site key hex lowercase> <version decimal, ≥1, no leading zero, ≤10 digits>`; TOFU binding record validation (domain printable ASCII 1..253, no space; site key 33-byte shape) | the actual key derivation; wallet recording of the (domain, site key) pair; consent prompts (**ADAPTER**); invoice `<version>` overflow beyond u64 |
| 9 | ports | external operations | all signature/decryption/chain/network/storage/UI ports return `Unavailable{}` / `MissingDependency{}` | — |

`authentication residue`: parsing signed bytes **never** proves authentication.

## 2. Clause ledger

### 2.1 BRC-103 — Mutual Authentication (peer-to-peer/0103.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`messageType` is one of: initialRequest, initialResponse, certificateRequest, certificateResponse, general" (§5.1) | **IMPLEMENTED (record only)** | `message_type` parses the five type strings; the boundary here validates initialRequest/initialResponse only |
| "Each message … contains `version`" (§5.1) | **IMPLEMENTED** | `version` validated as printable ASCII 1..32 bytes (record kept); semantics of the version string itself not checked |
| "`identityKey`: sender's public key" (§5.2) | **IMPLEMENTED (shape)** | `identity_key_ok` 33-byte compressed shape; on-curve validation = crypto backend (DEPENDENCY) |
| "Nonces are 32 bytes" (§8 `Nonces are 32 bytes`) | **IMPLEMENTED** | `nonce32_ok` |
| "`yourNonce` echoing A's nonce" (§6.1 step 2) | **IMPLEMENTED** | `advance_session` equality check of the echo; `BadEcho{}` on mismatch; law `bsv_plan_cat_auth_initial_response_echo_fixture` and native fixture `auth-response-echo-mismatch` (`conformance/fixtures/auth/contract_fixtures.jsonl`) |
| "signature verifying B truly created this message" (§6.1) | **IMPLEMENTED** | `verify_initial_response_signature` verifies BRC-103 `[2, "auth message signature"]` BRC-43/BRC-3 ECDSA over `local_nonce \|\| peer_nonce` with on-curve peer key validation (fixtures `brc103-initresp-sig-valid`, `-tampered-rejected`, `-off-curve-rejected`); full BRC-103/104 session engine remains in `auth_real.bend`. |
| "replaying old messages fails" (§7.1) | **PARTIAL (protocol-level)** | single-use cache for BRC-138-style proofs checked here; BRC-103 session nonces are tracked by the session table, which this contract does not own (DEPENDENCY: `bsv-plan-messages-real` for the session table proper; this module's `PendingSession` carries only `session_nonce` + `peer_nonce`) |
| "General messages: payload, fresh nonce, references peer's nonce" (§6.5) | **GAP G2** | the `general` message type is named but not validated (payload authentication is BRC-138-style; out of this bead's coherent boundary; the `general` constructor is never produced by a `initialResponse` path) |

### 2.2 BRC-138 — Single-Use Signed Proofs (peer-to-peer/0138.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`data` is a JSON object with the following members" (Proof structure) | **IMPLEMENTED (typed records)** | `ProofData` — `action`, `identityKey`, `expiresAt`, `nonce`; all members required; no JSON semantics modelled |
| "`action` — letters, numbers, and spaces only" (Proof structure) | **IMPLEMENTED** | `action_ok` (1..64 ASCII bytes, space/digit/letter only; rejects everything else incl. LF); law `bsv_plan_cat_auth_proof_action_rejects_lf_fixture` |
| "`identityKey` is included in the signed statement" (Proof structure) | **IMPLEMENTED** | `identity_key_ok` shape; included verbatim in canonical bytes |
| "`expiresAt` — absolute expiry as integer milliseconds since the Unix epoch" (Proof structure) | **IMPLEMENTED** | canonical ASCII digits, parses to U64 (`expires_at_parse`); overflow rejected (`BadExpiresAt{}`) |
| "`nonce` — base64 encoding of 32 random bytes" (Proof structure) | **IMPLEMENTED** | `nonce` base64-decoded (`Common.b64_decode` + 32-byte check); native fixture `auth-proof-canonical` (`conformance/fixtures/auth/contract_fixtures.jsonl`) pins the exact canonical bytes end-to-end |
| "All four `data` fields MUST be present and MUST be signed" (Proof structure) | **IMPLEMENTED (implicit)** | `ProofData` constructor requires all four; Rust-code equivalent is the type |
| "`expiresAt`… decimal(expiresAt) is the base-10 integer string" (Canonical encoding step 1) | **IMPLEMENTED** | `expires_at_parse` + `expires_at_digits_ok` (no leading zero, ≤19 bytes, all digits) |
| "H followed by a variable-length integer (VarInt) encoding the byte length of `P`, followed by `P`" (Canonical encoding step 4) | **IMPLEMENTED** | `proof_canonical_bytes(_, True{}, payload)` appends `VarInt(CompactSize)` + payload bytes; native fixture `auth-proof-canonical-payload` (`conformance/fixtures/auth/contract_fixtures.jsonl`) pins the exact canonical bytes |
| "Implementations MUST reject or reformat any `action` that could contain the delimiter." (Canonical encoding) | **IMPLEMENTED** | `action_ok` rejects U+000A and everything else outside the allowed set |
| "now < data.expiresAt (not expired)" (Verifying step 3) | **IMPLEMENTED** | `proof_fresh` first clause |
| "data.expiresAt - now <= validityWindow + clockSkew" (Verifying step 3) | **IMPLEMENTED** | `proof_fresh` second clause; both BRC-138 parameters arrive via caller |
| "single-use record in an atomic store… insert-if-not-exists" (Verifying step 5 / Single-use store) | **ADAPTER/PORT** | `proof_single_use` computes the membership decision against a *supplied* set; the atomic insert and the set's persistence are the host's (BRC-100 wallet / store) duty |
| "A verification error MUST be treated as verification failure" (Verifying step 4) | **IMPLEMENTED** | `verify_brc138_proof` executes the exact 5-step BRC-138 order (Shape → Action → Freshness → real BRC-43/BRC-3 ECDSA Signature → Single-use replay), rejecting invalid/tampered/wrong-verifier/payload-mismatched proofs with `BadSignature{}` before touching the single-use set (`proof_signature_verification_availability() -> Available{}`; 10 compiled cases in `verified_auth.mjs`). |
| "verifier MUST treat data.identityKey as the authenticated subject" (Verifying, final line) | **IMPLEMENTED (output)** | validations return/carry the identity key verbatim in `ProofData`/records; nothing is normalized or swapped |
| "RECOMMENDED default: 120000 ms (2 minutes)… clockSkew 30000 ms" (Parameters) | **ADAPTER** (values) | callers pass `window`/`skew`; the constants are documented here for the host, not enforced |
| "distinct child key is derived for every proof — no signing key is reused" (Creating a proof, step 5) | **DEPENDENCY** | BRC-42 child derivation is `bsv-plan-brc43-derive` / BRC-42 key derivation (crypto backend closed there); this module expresses nothing about key lineage |

### 2.3 BRC-104 — HTTP Transport for BRC-103 (peer-to-peer/0104.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`.well-known/auth` endpoint" (§6.1) | **ADAPTER** | endpoint routing is the host; this module never routes |
| "JSON body representing a BRC-103 AuthMessage" (§6.1, §6.5) | **ADAPTER** | no JSON in this module; typed records are the hand-off point |
| "header names … `x-bsv-auth-…` MUST be excluded from the set of user-signed headers" (§6.2 final) | **IMPLEMENTED** | `has_x_bsv_auth_prefix` exclusions in `header_included_lower`; laws `bsv_plan_cat_auth_http_included_client_fixture` / `_server_fixture` pin the rule end-to-end |
| "Included headers: `authorization`; `content-type` (client-only); any header with prefix `x-bsv-` except `x-bsv-auth-…`" (§6.3) | **IMPLEMENTED** | `header_included_lower` (client: authorization + content-type + x-bsv-*; server: authorization + x-bsv-*; exact match verified by the two included_* laws) |
| "the order of included headers will be lexicographical" (§6.3) | **IMPLEMENTED** | `http_included_headers` sorts by lowercased name (lexicographic) with bytewise compare (`bytes_le`) |
| "request-id… 32 bytes" (§6.2, §6.8, §6.9) | **IMPLEMENTED** | `http_request_id_ok` exactly 32 bytes; callers base64-decode before signing |
| "path rules: empty path signs as `/`" (§6.7.1) | **IMPLEMENTED** | `http_signing_path` (`/` default [47]) |
| "query string (including ‘?’) … or `-1` if none" (§6.7.2) | **AMBIGUITY A2** | the `-1` sentinel codec is unspecified in the BRC text (G6); `http_query_ok` only caps length; the record carries the query verbatim for the host to encode |
| "body included raw, after a length prefix; `-1` for empty/none" (§6.7.3) | **AMBIGUITY A2** | same family; `body` length-validation not required (fields opaque); framing is the host's (or, with BRC-138-style payloads, a BRC-138 concern) |
| "response status (`varInt`)" (§6.9) | **IMPLEMENTED (shape)** | `http_status_ok` 100..999; `HttpResponseAuth.status` is a `U32` (varInt encoding is the host's) |
| "Servers do not sign content-type… middleware tends to modify" (§6.3 note) | **IMPLEMENTED** | `header_included_lower(…, serving=True)` drops content-type — pinned by `_server_fixture` |
| "Method/Path/Query/Headers/Body signing preimage" (§6.8/§6.9) | **GAP G6** | the exact byte layout (length-prefix codec, `-1` encoding) is **unspecified in the BRC text**; this module therefore produces selection + ordering + sub-record validation, never preimages; the preimage is not computed |
| "If the handshake or signature fails, the server MUST return 401" (§6.6) | **ADAPTER** | HTTP status emission is the host |

### 2.4 BRC-182 — Pairwise Authentication (peer-to-peer/0182.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "invoice … `2-admin pairwise-<site key> <version>`" (§1) | **IMPLEMENTED (construction)** | `pairwise_invoice` produces the pinned string for BRC-182 §10's test vector; law `bsv_plan_cat_auth_pairwise_invoice_fixture`; the invoice embeds keys, never keys themselves |
| "The counterparty is `self`, not the site key" (§1) | **IMPLEMENTED** | `derive_pairwise_key` derives the BRC-42 child private & public keys using counterparty `self` (`master_pub`) and invoice `2-admin pairwise-<site_key> <version>`, and `derive_pairwise_payment_public_key` / `derive_pairwise_payment_private_key` execute two-step BRC-29 pairwise payment derivation (`pairwise_derivation_availability() -> Available{}`), reproducing every BRC-182 §10 test vector byte-for-byte (`brc182-v10-*` in `verified_auth.mjs`). |
| "admin-reserved … a wallet MUST refuse any application request that names a protocol ID beginning with `admin`" (§1) | **ADAPTER** | application-request filtering happens at the wallet/BRC-100 boundary; no application protocol is imported at all here |
| "`pairwise: true` together with `identityKey: true` MUST be rejected" (§2.2) | **IMPLEMENTED** | `pairwise_flags_ok`; law `bsv_plan_cat_auth_pairwise_flags_reject_fixture` |
| "`pairwise: true` together with `privileged: true` MUST be rejected" (§2.2) | **IMPLEMENTED** | `pairwise_flags_ok`; law `bsv_plan_cat_auth_pairwise_flags_reject_privileged_fixture` |
| "TOFU: first call \(getPublicKey\) with `counterparty` as the site key… records the pair (domain, site key)" (§2.1) | **ADAPTER** | the wallet records; this module validates the record shape only |
| "different domain already recorded with the same site key ⇒ SHOULD warn" (§2.1) | **ADAPTER** | UI/policy |
| "Wallets MUST NOT store the pairwise key. It is re-derived on every use" (§1) | **ADAPTER** | state management is the wallet's |
| "The pairwise key depends on the site key" (§8) | **IMPLEMENTED (semantic note)** | documented here; no key bytes exist in this module |
| "Test vectors (§10)" | **IMPLEMENTED (cited)** | all keys/invoice are BRC-182 §10 vectors; they are pinned in the laws and fixtures verbatim |

## 3. External material (script files and fixtures)

| Artifact | Path | Notes |
|---|---|---|
| Module | `pkgs/protocols/auth.bend` | the contract boundary |
| Laws | `LAWS.bend`, block `bsv-plan-cat-auth` | closed-vector laws, §cited |
| Proofs | `PROOF.bend`, block `bsv-plan-cat-auth` | `{==}` matches op-by-op against Base |
| Fixture corpus | `conformance/fixtures/auth/contract_fixtures.jsonl` | runner: `conformance/auth_contract_runner.bend` |
| Generator | `conformance/fixtures/auth/generate_contract_fixtures.py` | deterministic; re-derives every expected value from the pinned constants, independent of the implementation |

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | No whole-transcript signature verification | signature check is a BRC-100/wallet operation; a contract must never complete the trust chain silently |
| G2 | `general` BRC-103 message payload validation | coherent boundary chosen for this bead: handshake records + BRC-138 proof + BRC-104 HTTP framing + BRC-182 pairwise rules; `general` messages use the BRC-138 payload binding, so nothing is lost by deferring |
| G3 | Full ASN.1 DER parsing of handshake signatures | DER parsing is a crypto backend (`bsv-plan-der`, closed); only presence/shape is checked here |
| G4 | Session state machine beyond the nonce-echo rule | sessions are read/written by the host; this module provides `PendingSession`/`advance_session` only for the one normative check (echo equality) |
| G5 | HTTP preimage bytes (§6.8/§6.9) | the length-prefix codec and `-1` sentinel are under-specified in the BRC text (see **A2**); refusing to invent one is correct |
| G6 | HTTP preimage bytes (duplicate of G5, recorded for clarity) | as above |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A2 | BRC-104 does not define the length-prefix codec for `method`/`path`/`query`/`body`, nor the negative `-1` sentinel encoding. TS-stack uses VarInt with an **invented** `-1` sentinel (`readVarIntNumStrict(false)`); Go-era code writes 0 bytes for empty and -1 for missing in different layers. This module **does not emit preimage bytes**; only header selection/ordering and record validation are implemented (`http_included_headers`, `http_signing_path`, `Http*Auth` records) | module header; §2.3 rows |
| A3 | BRC-104 requires lexicographic order of included headers but never says whether it compares by raw bytes or Unicode; this module compares lowercased header names as **bytes** (UTF-8 ordering of the lowercased ASCII) | module header comment; `bytes_le` |
| A4 | BRC-138 recommends `120000 ms` window and `30000 ms` skew "RECOMMENDED", not MUST; both are caller inputs here (`window`, `skew` params) | §2.2 table |
| A5 | BRC-103 leaves the `version` string unconstrained ("0.1" in §6 examples, "1.0" in BRC-104 §6.5); module accepts any non-empty printable ASCII 1..32 bytes | module comment; ledger §2.1 row |
| A6 | BRC-182 §1 test vector fixes `version=1`; module accepts 1..10 decimal digits (no leading zero, ≥ 1) — arbitrary bigger accounts possible; cap 10 digits = 10^10-1 possible versions, a policy limit | module comment; §2.4 table |
| A7 | BRC-104 signs `request-id` as base64 **decoded** (reference text §6.8); module validates the **decoded** 32 bytes — caller base64-decodes before signing (`http_request_id_ok`) | §2.3 rows |
| A8 | Alt-auth interpretations of `x-bsv-*` vs `x-bsv-auth-`: the module signs any header beginning `x-bsv-` except those beginning `x-bsv-auth-`, exactly the BRC text, no more features (e.g. no `x-bsv-payment` whitelist addition) | §2.3 rows |

## 6. Pinned constants

Identity test key (BRC-182 §10):
`03defdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34`

Site test key (BRC-182 §10):
`031be68a5a028f2601d0e80d468c344ba331d611b96c358b6032e8b4da0547fc11`

Pairwise invoice for the pinned site key and version `1` (invoice used for the
law `bsv_plan_cat_auth_pairwise_invoice_fixture`):
`2-admin pairwise-031be68a5a028f2601d0e80d468c344ba331d611b96c358b6032e8b4da0547fc11 1`

Pinned nonces: `01..20` (client), `21..40` (peer). Pinned DER encoding: the
B4/SDK reference signature `3045022100ae24efa2d99ca747c3f445ca761675be980da3799dd979ab845a2e3162c6bc8f02204bf93543511f9667850f645dfcb297bf8a144176f702961df2e3cd121209e9be`.

`expiresAt` digit string pinned for the canonical fixture: `2000000000000`
(exact example from BRC-138 §Canonical encoding illustration text; verified
against `@bsv/auth` semantics).

## 7. Base decisions

| Decision | Effect |
|---|---|
| Module scope: handshake (initialRequest/initialResponse) + BRC-138 proof + BRC-104 HTTP framing rules + BRC-182 pairwise rules | the "any ENCRYPTED principal" aspects of BRC-103/104/138/182 are explicitly **outside** (payment headers BRC-105/BRC-182 §5, transport TLS, session persistence — ADAPTER/DEPENDENCY entries above) |
| Typed records instead of JSON | JSON remains an adapter; the module cannot be fed JSON |
| `VarInt` = CompactSize | matches the in-tree encoding used everywhere else; a different codec would be inventing semantics |
| Signatures are ports | this module can never verify a signature; no caller can obtain a false positive from it |
| Freshness/replay consumes supplied state | no implicit wall-clock, no global cache — the host passes `now` and `seen` |

## 8. Scanner & directives for follow-up

- AMBIGUITY (A2-A8) should be revisited when the BRC-104 HTTP preimage is formally specified; the GAP closes then. This bead makes no preimage claim.
- Any future workspec that adds a session table here must replace the `PendingSession` hand-off (not extend it silently).
- The `AuthPortAvailability` enum is not a completeness proof — a wider port table is allowed (adding ports is trivially additive); removing or renaming requires a requirements-ledger edit.
- The law set includes both positive and rejection vectors; extending the law set is additive only.
