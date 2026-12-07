# BRC-31 Authrite legacy authentication messages — requirements ledger

Beads: `bsv-plan-cat-legacy-auth` (Batch XII contract baseline) and `bsv-plan-protocol-wallet-crypto-linkage.1` (verified BRC-31 signatures, on-curve keys, BRC-52 certificates, and byte guards). Contract module:
`pkgs/protocols/legacy_auth.bend`. Retained contract fixture suite:
`conformance/fixtures/legacy-auth/contract_fixtures.jsonl` (39 lanes; executed through `scripts/conformance.py` with `conformance/legacy_auth_contract_runner.bend`). Compiled real-crypto fixture suite:
`conformance/fixtures/legacy-auth/verified_legacy_auth.mjs` (32 cases + 5 altered-expectation negative controls via `conformance/check_receipts_and_positions.mjs`, independently signed/verified in `node:crypto`).

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-31 (Authrite Mutual Authentication) **as far as the named boundary goes**.
**Contract coverage is not whole-BRC conformance.** BRC-31 is the Authrite-era
predecessor of BRC-103/BRC-104; every statement below is assigned to exactly
one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/legacy_auth.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, signing, verification).
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.
- **GAP** — known unimplemented gap; recorded with its reason.

No claim of live nonce freshness, session persistence, key custody, network
delivery, or revocation-chain lookup is made anywhere in this module or ledger:
those remain explicit caller inputs or host adapters. Pure BRC-31 signature
verification (`[2, "authrite message signature"]`), on-curve secp256k1 identity
and certifier validation, and BRC-52 certificate subject/signature/trust checks
are implemented and verified against compiled fixtures.

## Version, message family and identity (BRC-31 §Negotiation Protocol, §General Messages)

| Clause | Assignment | Notes |
|---|---|---|
| `authrite` version is `0.1` | IMPLEMENTED | `legacy_version_ok` (laws `bsv_plan_cat_legacy_auth_version_ok` / `_reject`); any other version rejected as `rejected:unsupported-version` (fixture lanes `legacy-initreq-unsupported-version`, `legacy-initreq-empty-version`, `legacy-initresp-unsupported-version`, `legacy-general-unsupported-version`, `legacy-rescope-unsupported-version`). The BRC pins only `0.1`; no other version is known or guessed. |
| Message family is `initialRequest`, `initialResponse`, `general`, `rescopingTrigger` | IMPLEMENTED | `legacy_known_message_type` (laws `bsv_plan_cat_legacy_auth_message_type_known` / `_brc103_reject`). BRC-103's `certificateRequest` / `certificateResponse` message types are rejected here by construction — pinned by law `bsv_plan_cat_legacy_auth_message_type_brc103_reject` and fixture lanes `legacy-initreq-brc103-type`, `legacy-initresp-brc103-type`. Semantics are kept distinct from BRC-103 per the bead. |
| BRC-31 general messages carry NO `messageType` field | IMPLEMENTED (honored) | The general-message record and decision take no message-type field; a `general` message type is only legal on forms that carry one. Distinct from BRC-103, which pins `messageType == "general"`. AMBIGUITY (spec format) recorded below. |
| `identityKey`: compressed secp256k1 public key | IMPLEMENTED (shape + on-curve verified path) | `hex_identity_key_ok` enforces 66 lowercase hex chars and `0x02`/`0x03` parity; `decode_verified_identity_key` additionally decodes and proves secp256k1 on-curve membership via `Sec.decode_sec_pubkey`, rejecting off-curve points (`x=5`) and `x >= p` (fixtures `brc31-identity-on-curve-valid`, `brc31-identity-off-curve-rejected`, `brc31-identity-x-ge-p-rejected`). |
| Non-canonical (uppercase) hex identity keys rejected | IMPLEMENTED | ts-stack's `assertAuthIdentityKey` uses `/^(02|03)[0-9a-f]{64}$/`; this module enforces the same rejection direction (fixture lane `legacy-initreq-uppercase-identity`). |
| `nonce`: 256-bit number, base64 | IMPLEMENTED | Canonical base64 (strict RFC 4648 with zero trailing pad bits, via `common.bend`) decoding to exactly 32 bytes (laws `bsv_plan_cat_legacy_auth_nonce_ok` / `_nonce_reject_short`; fixture lanes `legacy-initreq-missing-nonce`, `legacy-initreq-short-nonce`, `legacy-initreq-bad-b64-nonce`, `legacy-initresp-bad-nonce`, `legacy-general-missing-nonce`). |
| Nonce missing where the form requires it | IMPLEMENTED | `rejected:missing-nonce` (fixture lanes `legacy-initreq-missing-nonce`, `legacy-initresp-missing-nonce`, `legacy-general-missing-nonce`). Missing and malformed are distinct outcomes. |
| `yourNonce` (general messages): 32-byte base64, the recipient's nonce | IMPLEMENTED | Same checks (`rejected:your-nonce`; lanes `legacy-general-bad-your-nonce`, `legacy-general-missing-your-nonce`). BRC-31 does not carry a `yourNonce` on initialResponse (that is BRC-103's layout); initialResponse decisions ignore it. |

## Transcript construction (BRC-31 §Bob's Initial Message Signing, §General Message Signing)

| Clause | Assignment | Notes |
|---|---|---|
| Initial-response transcript = Alice's nonce ∥ Bob's nonce | IMPLEMENTED (construction) | `legacy_initial_response_transcript` (law `bsv_plan_cat_legacy_auth_transcript_concat`, closed 64-byte vector). The transcript is construction-only; it is never signed or verified here. |
| General-message transcript = the payload | IMPLEMENTED (construction) | `legacy_general_transcript` (law `bsv_plan_cat_legacy_auth_general_transcript`). |
| Message signing protocol/key derivation (BRC-43 `[2, "authrite message signature"]`, security level 2, key id `<alice nonce> <bob nonce>` / `<yourNonce> <nonce>`, counterparty = recipient/sender) | IMPLEMENTED (pure signing & verification) | `authrite_invoice`, `sign_authrite_message`, `verify_authrite_signature`, `sign_initial_response`, `verify_initial_response`, `sign_general_message`, `verify_general_message` execute real BRC-43/BRC-42 child derivation, SHA-256 hashing, strict DER parsing, and secp256k1 ECDSA verification (rejecting BRC-103 `"auth message signature"` cross-protocol signatures, swapped nonces, tampered signatures/payloads, wrong recipient keys, and non-byte inputs). `signature_verification_availability()` returns `LegacyAuthAvailable{}` (law `bsv_plan_cat_legacy_auth_signature_port_available`; 17 compiled cases in `verified_legacy_auth.mjs`). |
| Alice cannot sign the initial request (Bob's key unknown) | IMPLEMENTED (honored) | No signature field exists on the initialRequest record or decision; nothing is verified on that form. |
| Signature structure (BRC-3): DER-encoded ECDSA | IMPLEMENTED (byte-domain + strict DER on verified paths) | `signature_present_ok` enforces `Common.bytes_ok` (law `bsv_plan_cat_legacy_auth_signature_present_rejects_nonbyte`) and `1..1024` byte work bound; `verify_authrite_signature`, `verify_initial_response`, and `verify_general_message` enforce lowercase hex, strict `Der.der_parse`, and real secp256k1 ECDSA verification. |
| Payload (general messages): arbitrary data | IMPLEMENTED (lowercase hex, ≤16 MiB work bound) | `payload_hex_state`; any bytes pass shape checks. The 16 MiB figure is a resource bound, never a protocol maximum; the BRC pins none. |
| `rescopingTrigger`: `{authrite, messageType, message}` | IMPLEMENTED | `legacy_rescoping_trigger_decision` (lanes `legacy-rescope-ok`, `legacy-rescope-message-type-general`, `legacy-rescope-empty-message`, `legacy-rescope-unsupported-version`). Message: nonempty, ≤4096 UTF-8 bytes (work bound). |

## Certificates (BRC-31 §Data Structures; BRC-52)

| Clause | Assignment | Notes |
|---|---|---|
| `RequestedCertificateCertifierList`: array of PublicKeys | IMPLEMENTED (boundary + on-curve verified path) | `legacy_certifiers_state` checks uniqueness, ≤100 bound, and compressed hex shape; `verify_requested_certifiers` additionally enforces on-curve secp256k1 validity for every certifier key (fixtures `brc31-certifiers-on-curve-valid`, `brc31-certifiers-off-curve-rejected`). |
| `RequestedCertificateTypeIDAndFieldList`: CertificateTypeID (32-byte base64) → field-name arrays | IMPLEMENTED (type-id list) + ADAPTER (field names) | `legacy_type_ids_state`: each type-id must be canonical base64 of exactly 32 bytes (laws `bsv_plan_cat_legacy_auth_nonce_ok` pattern via shared decoder; lanes `legacy-reqset-ok`, `legacy-reqset-bad-typeid`, `legacy-reqset-typeid-wrong-length`, `legacy-reqset-dup-typeid`). Field-name arrays are JSON-shape content with no byte-level encoding: they are **host-adapter duty** (no invented encoding), as is the whole JSON object walk (`types` keys → arrays). |
| `CertificateList` (certificates in initialResponse / general) | IMPLEMENTED (subject + BRC-52 signature + supplied trust policy) | `verify_legacy_certificates`, `verify_initial_response_with_certificates`, and `verify_general_with_certificates` check that every provided BRC-52 certificate's `subject` equals the sender's verified `identityKey`, verify the real BRC-52 ECDSA signature via `certificates_real.bend`, and enforce the caller-supplied `Cert.TrustPolicy` (trusted certifiers and revoked serials). `certificate_validation_availability()` returns `LegacyAuthAvailable{}` (law `bsv_plan_cat_legacy_auth_certificate_port_available`; 6 compiled cases in `verified_legacy_auth.mjs`). |
| Certificate field decryption keyring, validationKey, revocation chain lookup | DEPENDENCY + ADAPTER | BRC-52/BRC-53 field decryption lives in `certificates_real.bend`; live revocation outpoint spendability and certifier trust selection remain caller/host policies. |
| Subject of every provided certificate must equal the sender's identityKey | IMPLEMENTED | Enforced by `verify_one_legacy_cert` after message signature verification (fixture `brc31-cert-wrong-subject-rejected`). |
| Re-scoping by re-sending an initial request; Bob's rejection via `rescopingTrigger` | DEPENDENCY (reachable) | `rescopingTrigger` record validated here; negotiation state machine is a host/session duty (see Session section). |

## Sessions, freshness, and replay (BRC-31 §High-level Overview, §General Message Verification)

| Clause | Assignment | Notes |
|---|---|---|
| Nonce freshness (random generation), session state machine, certificate re-scoping state | ADAPTER | `session_state_availability()` returns typed `LegacyAuthUnavailable{}` (law `bsv_plan_cat_legacy_auth_session_port_unavailable`). No session, no store, no clock. |
| `yourNonce` MUST be one the recipient generated (§General Message Verification) | ADAPTER | The check exists only if the host kept its nonces; this module checks shape, not provenance. Ledgered as adapter duty. |
| Replay resistance, multi-use nonce detection | ADAPTER | Same as above. |

## HTTP example (`X-Authrite-*` headers) and JSON encoding (BRC-31 §HTTP Message Example, §JSON Message Example)

| Clause | Assignment | Notes |
|---|---|---|
| JSON encoding of messages (and `X-Authrite-*` header transport) | ADAPTER | The host adapter owns JSON parse/serialize and header transport; this module exposes pure validators over the decoded fields. No encoding is invented here. |
| Content-Type / signature over HTTP body or URL | ADAPTER | HTTP is the host's job; nothing in this module reads or signs bytes. |

## Ports (typed availability, never booleans)

`signature_verification_availability` and `certificate_validation_availability`
return `LegacyAuthAvailable{}` (`"available"`), pinned by laws
`bsv_plan_cat_legacy_auth_signature_port_available` and
`bsv_plan_cat_legacy_auth_certificate_port_available`.
`nonce_generation_availability`, `session_state_availability`,
`certificate_exchange_availability`, and `network_availability` remain
`LegacyAuthUnavailable{}` (`"unavailable"`, law
`bsv_plan_cat_legacy_auth_session_port_unavailable`), marking genuine host
dependencies (CSPRNG, stateful session/replay store, live wire exchange, and
network transport).

## Laws

Closed-vector and port laws:
`bsv_plan_cat_legacy_auth_version_ok`,
`bsv_plan_cat_legacy_auth_version_reject`,
`bsv_plan_cat_legacy_auth_message_type_known`,
`bsv_plan_cat_legacy_auth_message_type_brc103_reject`,
`bsv_plan_cat_legacy_auth_identity_ok`,
`bsv_plan_cat_legacy_auth_identity_reject_parity`,
`bsv_plan_cat_legacy_auth_identity_reject_nonhex`,
`bsv_plan_cat_legacy_auth_nonce_ok`,
`bsv_plan_cat_legacy_auth_nonce_reject_short`,
`bsv_plan_cat_legacy_auth_transcript_concat`,
`bsv_plan_cat_legacy_auth_general_transcript`,
`bsv_plan_cat_legacy_auth_signature_present_ok`,
`bsv_plan_cat_legacy_auth_signature_present_reject_empty`,
`bsv_plan_cat_legacy_auth_error_tag_version`,
`bsv_plan_cat_legacy_auth_signature_port_available`,
`bsv_plan_cat_legacy_auth_certificate_port_available`,
`bsv_plan_cat_legacy_auth_session_port_unavailable`.
Quantified laws:
`bsv_plan_cat_legacy_auth_signature_present_rejects_nonbyte` (all trailing `U32`),
`bsv_plan_cat_legacy_auth_empty_certs_ok` (all sender keys and trust policies).
Retired stub law: `bsv_plan_cat_legacy_auth_signature_port_unavailable`
(logged in `planning/LEGACY-LAW-SCOPE.md`).

## Ambiguities and resolutions (explicit)

1. **BRC-31 general messages lack `messageType`.** The spec's own JSON example
   carries none, and the message family discriminates by field set. Resolution:
   this boundary's general-message record/decision takes no message-type
   field, and `legacy_known_message_type("general")` is accepted only for
   forms that carry a type. BRC-103 pins `messageType == "general"` on this
   form; the two are incompatible where a receiver requires one or the other.
2. **Signature byte bound.** BRC-31 does not pin one. Resolution: presence
   and ≤1024 decoded bytes (ts-stack's `MAX_AUTH_SIGNATURE_BYTES`) as a work
   bound, never a protocol judgment; a limit rejection maps to
   `rejected:resource-limit`.
3. **`payload` size.** No protocol maximum exists. Resolution: ≤16 MiB work
   bound at this boundary; applications choose their own limit.
4. **Base64 alphabet case-insensitivity of the legacy examples.** The module
   requires canonical base64 (strict decode via `common.bend`); the spec's
   example values all decode canonically.
5. **DER/low-S/`S` rules for the message signature.** Unspecified here.
   Nothing about the signature beyond presence/width is checked; DER is a
   BRC-3/BRC-52 host duty.
6. **`rescopingTrigger` message content.** The spec shows a fixed English
   string; this module requires nonempty ≤ 4096 UTF-8 bytes rather than the
   exact text (the text is informative, not a machine-checked constant).

## Dispatch hazards and discoveries (recorded, not fixed here)

- Base commit shipped a duplicate `import ./pkgs/protocols/pcw.bend as Pcw`
  in LAWS.bend and PROOF.bend (introduced by `bsv-plan-cat-pcw`, 9d74dd6),
  which made `bend PROOF.bend` fail before any proof ran. Repaired in a
  separate disclosure commit (`fix(base): drop duplicate pcw.bend import …`)
  on this branch; no law or proof was altered.
- The Bend interpreter cannot evaluate Nat values past 2^48−1
  (see the multicast-data ledger for the same class of failure); no Nat
  magnitudes derived from protocol quantities are used here (nonce/key widths
  are counts, signatures/payloads stay byte lists).
- On-curve checks for identity keys are a port; a wrong-curve but
  well-formed point passes this boundary. This is deliberate: SEC1 point
  decompression/validation belongs to the crypto boundary, and binding a
  half-checked key to identity claims is worse than not binding at all.

## Remaining assumptions (explicit)

1. The legacy shape-only `legacy_*_decision` helpers remain structural
   validators for the retained 39-lane contract runner; callers requiring
   cryptographic authentication use `verify_initial_response`,
   `verify_general_message`, `verify_initial_response_with_certificates`,
   `verify_general_with_certificates`, and `verify_requested_certifiers`.
2. Nonce generation, session/replay storage, live revocation lookups, and
   certifier trust selection remain host adapter inputs (`expected_your_nonce`
   and `Cert.TrustPolicy`).
3. The host adapter owns JSON parsing, `X-Authrite-*` HTTP header extraction,
   and UTF-8 validation of string fields; no binary wire framing is invented.
4. Compiled verification evidence covers 32 independent positive/tamper cases
   (plus 5 altered-expectation negative controls) alongside the 39 retained
   contract lanes and 19 laws (2 quantified).
