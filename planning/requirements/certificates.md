# Identity certificates — requirements ledger

Beads: `bsv-plan-cat-certificates` (Batch V contract baseline) and `bsv-plan-protocol-wallet-crypto-linkage` (direct BRC-52/53 verification, on-curve keys, binary codec, and field decryption wired in `certificates.bend`). Contract module:
`pkgs/protocols/certificates.bend`. Retained contract fixture suite:
`conformance/fixtures/certificates/contract_fixtures.jsonl` (41 lanes; native runner `conformance/certificates_contract_runner.bend`). Compiled real-crypto fixture suite:
`conformance/fixtures/certificates/verified_certificates.mjs` (18 cases + 4 altered-expectation negative controls via `conformance/check_receipts_and_positions.mjs`, independently signed/encrypted in `node:crypto`).
[Executed contract evidence](../evidence/2026-11-28-law-apply-certificate-contracts.md)

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-52 (identity certificates) and BRC-53 (certificate creation and
revelation) as far as the named contract boundary goes. **Contract coverage
is not whole-BRC conformance.** Every normative statement below is assigned
to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/certificates.bend` and/or
  cited fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing (B4
  `bsv-plan-certificates-real` wires the ECDSA/BRC-2 paths for this batch;
  crypto backends are already closed). None are closed by this bead.
- **ADAPTER** — an external operation performed by a host (network, storage,
  chain source, JSON, RFC 8785, CSPRNG, UI, base64 emit). Modeled in the
  module as typed ports / policy records; never a Boolean a caller can
  assert into existence.
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated record is **never** verification in this module. Every port
returns `Unavailable{}` or `Fail{MissingDependency{}}`; nothing else can be
mistaken for a signature check, a decryption or a chain outcome.

**Field order rule.** The field list is the signed order. The module never
reorders fields, never applies Unicode normalization, case folding or
locale-dependent collation. The historical TypeScript serializer's
`Object.keys(fields)` + host-locale `localeCompare` behavior (and the Go
`sort.Strings` difference) is **recorded here, reproduced nowhere**. A
reordering changes the preimage and fails verification; this module preserves
order by construction. The native case
`certificate-core-preserves-input-field-order` checks the full B-before-A record.

**Base64 text rule.** Field values in the preimage are the UTF-8 bytes of
the Base64 ciphertext string. The module treats them as opaque bytes with a
1 MiB cap; it never base64-decodes them, never re-encodes them, and makes no
claim that they are canonical Base64 (**AMBIGUITY A4**).

---

## 1. Boundary implemented (exact quantified scope)

| # | Area | What is checked | What is not |
|---|------|-----------------|-------------|
| 1 | BRC-52 field entries | UTF-8 strict validation of names; 1..50 UTF-8 **byte** length; values opaque ≤ 1 MiB; VarInt length framing `VarInt nameLen ‖ name ‖ VarInt valueLen ‖ value`; field order preserved; duplicate names rejected | base64 canonicalization; AES-256-GCM; the 100_000-field cap source (pinned SDK constant `MAX_CERTIFICATE_FIELDS`, not a BRC number — **AMBIGUITY A5**) |
| 2 | Type / serial | exactly 32 bytes each | curve/DER checks (DEPENDENCY B4) |
| 3 | Identity keys (subject / certifier) | exactly 33 bytes, prefix 02/03 | on-curve validation (crypto backend, **AMBIGUITY A1**) |
| 4 | Revocation outpoint | text form `<64-hex txid>.<decimal vout>` with canonical decimal (no leading zeros, ≤ 4294967295); binary form 32-byte txid + VarInt vout; all-zero txid with vout 0 = disabled sentinel; `Outpoint` record | the UTXO/chain source (**ADAPTER**); who controls the outpoint; policy semantics |
| 5 | Core record | `certificate_core`: sequential validation of type → serial → subject → certifier → revocation outpoint → fields (count ≤ 100_000, framing, uniqueness) → signature presence (1..72 bytes); field order preserved; typed errors per stage | CertificateBinary encode/parse of the whole record (**GAP G1**); ECDSA verify (DEPENDENCY B4); byte retention semantics |
| 6 | Keyrings | keyring entries (name 1..50 UTF-8 bytes, value ≥ 48 bytes = IV(32) ‖ … ‖ tag(16)); master keyring covers every field name; verifier keyring entries are a subset of the fields; duplicate entry names rejected | decryption of keyring values; re-encryption for the verifier; the BRC-2/BRC-100 keyID strings (`<fieldName>` / `<serialNumber> <fieldName>`) (**DEPENDENCY B4**) |
| 7 | Trust / revocation | supplied `TrustPolicy` record: certifiers 33-byte shape, revoked serials 32-byte shape; `is_trusted_certifier` / `is_revoked` are membership checks over the supplied record | deciding trust; chain monitoring; revocation semantics beyond the disabled-sentinel rule |
| 8 | Proof request | `ProofRequest`: requested names are valid 1..50-byte field names, unique; verifier is a 33-byte compressed shape; `proof_request_fields_present` checks the requested names exist in the certificate | BRC-100 `proveCertificate` semantics; permissions/grants; the reveal itself (**DEPENDENCY B4** / ADAPTER) |
| 9 | Ports | all signature/decryption/chain/network/storage/UI ports return `Unavailable{}` / `MissingDependency{}` | — |

---

## 2. Clause ledger

### 2.1 BRC-52 — Identity Certificates (peer-to-peer/0052.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`type` … 32 bytes (base64)" (Core tables) | IMPLEMENTED | `certificate_type`; fixtures `certificate-type-ok/31/33`; law `bsv_plan_cat_certificates_certificate_type_fixture`, `…_certificate_type_length_fixture` |
| "`serialNumber` … 32 bytes (base64)" | IMPLEMENTED | `certificate_serial`; fixtures `certificate-serial-ok/31/33`; law `…_certificate_serial_fixture` |
| "`subject` … 33 bytes, compressed secp256k1" | IMPLEMENTED (shape) | `identity_key`; fixtures `identity-key-even/odd/anyone/uncompressed/32/34`; laws `…_identity_key_fixture`, `…_identity_key_marker_fixture`; curve membership = backend (**A1**) |
| "`certifier` … 33 bytes" | IMPLEMENTED (shape) | same `identity_key` path |
| "`revocationOutpoint` `<txid>.<vout>`" (table) | IMPLEMENTED | `outpoint_from_text` (+ `txid_bytes_ok`, `parse_decimal_go` overflow rules); fixtures `outpoint-text-*` (disabled sentinel, max vout, overflow, leading zero, missing dot, short/long/non-hex txid, empty) |
| disabled sentinel `000…000.0` (Revocation section) | IMPLEMENTED | `revocation_is_disabled`; fixture `outpoint-text-disabled-sentinel`, `revocation-disabled-sentinel`; law `…_outpoint_disabled_sentinel_fixture` |
| "The disabled sentinel … verifiers MUST rely on the policy" (Revocation) | IMPLEMENTED (with supplied policy) | `is_revoked` over caller-supplied `TrustPolicy.revoked_serials`; law `…_is_revoked_fixture`; policy validity = `trust_policy`; law `…_trust_policy_fixture` |
| "If that UTXO has been spent, the certificate MUST be treated as revoked" | **ADAPTER** | chain source port (`revocation_chain_source_availability` → `Unavailable{}`); no chain is read |
| CertificateBinary field table order: type, serialNumber, subject, certifier, revocationOutpoint.txid, revocationOutpoint.vout, fields.count, entries, signature | IMPLEMENTED | `encode_certificate_binary` and `decode_certificate_binary` delegate to `certificates_real.bend` (`serialize_certificate_binary` / `parse_certificate_binary`), closing **GAP G1** right in `certificates.bend` (fixture `cert-binary-roundtrip-valid`). |
| "fields.count — VarInt number of fields" (step 7) | IMPLEMENTED (checked) | `fields_len_ok` bounds the record at 100_000 (pinned SDK constant — **A5**); the count byte itself is never emitted (no codec) |
| "each field … `VarInt nameLength`, name UTF-8 bytes, `VarInt valueLength`, value(base64 text) UTF-8 bytes" (step 8) | IMPLEMENTED | `field_entry`; law `…_field_entry_ac_fixture` (published vector `02 c3 a9 04 41 51 3d 3d`); fixture `field-entry-ac` |
| "`nameLength` and `valueLength` count the UTF-8 **bytes**" | IMPLEMENTED | `list_len` on bytes; fixtures `field-entry-combining-e` (3 bytes vs 2 of U+00E9), `field-entry-50/51-byte-name-ok/51` |
| Field order is the signed order; MUST NOT reorder; MUST NOT normalize | IMPLEMENTED (by construction) | fields are validated and returned in input order; `fields_no_dupes`; fixture `certificate-core-preserves-input-field-order` |
| Malformed UTF-8 names MUST NOT be accepted | IMPLEMENTED | strict UTF-8 decoder (`Common.utf8_validate`: overlongs, surrogates, truncation rejected); fixtures `field-entry-invalid-utf8`, `-overlong-utf8` |
| Duplicate field names MUST NOT be accepted | IMPLEMENTED | `fields_no_dupes`; fixture `certificate-core-duplicate-field-rejected`; error `BadFieldName` |
| "type … 32 bytes hex-decoded in `revocationOutpoint.txid`" | IMPLEMENTED | `outpoint()` gates 32-byte txid; `varint_u32` framing for vout |
| Signature: DER ECDSA over SHA-256(preimage); `protocolID [2, "certificate signature"]`; `keyID <type> <serialNumber>` | IMPLEMENTED | `verify_certificate_signature`, `verify_certificate_with_policy`, and `verify_certificate_trusted` run real BRC-52 ECDSA verification via `certificates_real.bend`, enforcing on-curve keys, strict DER, and exact signed field order (fixtures `cert-signature-node-signed-valid`, `-reordered-fields-rejected`, `-tampered-rejected`, `cert-policy-*`). |
| "A verifier MUST verify the core certificate signature before relying on any decrypted field" | IMPLEMENTED | `reveal_certificate_field` and `verify_certificate_trusted` verify the core BRC-52 ECDSA signature before decrypting or checking trust policy (fixtures `cert-policy-bad-sig-precedes-trust`, `cert-reveal-tampered-sig-refuses-decrypt`). |
| Field encryption: AES-256-GCM, 32-byte revelation key, K_f; Base64(IV(32)‖ct‖tag(16)) | IMPLEMENTED | `reveal_certificate_field` executes real BRC-42 + AES-256-GCM keyring and field decryption in both master (`verifier_kind=False`) and verifier (`verifier_kind=True`) modes (fixtures `cert-reveal-master-decrypt-valid`, `-verifier-decrypt-valid`, `-unauthorized-rejected`, `-wrong-counterparty-rejected`). |
| Keyring protocolID `[2, "certificate field encryption"]`; keyID `<fieldName>` (master) / `<serialNumber> <fieldName>` (verifier) | DEPENDENCY | B4 derives the BRC-42 children for those keyIDs; the parameter table is recorded here (module header) and used by nobody yet |
| Master keyring: exactly one entry per field | IMPLEMENTED (names) | `master_keyring_covers`; laws `…_master_keyring_covers_fixture`, `…_master_keyring_empty_rejects_nonempty_fields`; entry values are NOT opened (DEPENDENCY/B4) |
| Master keyring values are non-empty | IMPLEMENTED (≥ 48 bytes) | `keyring_value_ok`; the ≥48 bound is IV(32)+tag(16) with zero ciphertext |
| Verifier keyring: entries MUST be a subset of the fields; MAY be empty/omitted | IMPLEMENTED | `verifier_keyring` / `keyring_entries_ok`; duplicate entry names rejected; law `…_verifier_keyring_subset_fixture` |
| Verifiable certificate: keyring member may be empty/omitted when no fields are revealed | IMPLEMENTED (empty ok) | empty subset is accepted; the JSON omission is an ADAPTER concern |
| Selective revelation steps 1–5 | **ADAPTER** | interactive request → decrypt → re-encrypt flow; `proof_request` models the ask only |
| Acquisition (direct / issuance) | **ADAPTER** | storage/network/certifier flows; no step is executed here |
| "The verifier MUST decrypt only fields for which keyring entries are present" | DEPENDENCY | B4 enforces at revelation time; documented here |
| Historical serialization ordering (TS `localeCompare`; Go `sort.Strings`) | **AMBIGUITY A2** | recorded, never reproduced; if the original order is lost, the honest outcome is "cannot verify" and this module provides no serialization path to misuse |
| "A field reordering that changes the preimage MUST fail verification under the unchanged signature" | IMPLEMENTED (by construction) | full-record order fixture above; no byte-retain path exists in this module |
| CertificateBinary truncation / length-prefix for extension envelopes | **GAP G1** | handled by the live codec in `certificates_real.bend` |

### 2.2 BRC-53 — Certificate Creation and Revelation (wallet/0053.md)

| Clause | Status | Where / note |
|---|---|---|
| `fieldsToReveal` array of field names | IMPLEMENTED (shape) | `ProofRequest.fields_to_reveal`: each name 1..50 UTF-8 bytes, names unique (`requested_dupes_ok`) |
| `verifierPublicIdentityKey` | IMPLEMENTED (shape) | `ProofRequest.verifier`: 33-byte compressed shape; fixture law path `identity_key` |
| "requested field names are a subset of the certificate fields" | IMPLEMENTED | `proof_request_fields_present`; law `…_proof_request_missing_fixture` |
| Access grants / permissions checks | **ADAPTER** | BRC-100 grant machinery; out of this module |
| Re-encrypt revelation keys for the verifier (`keyID <serialNumber> <fieldName>`) | DEPENDENCY | B4; see BRC-52 keyring rows |
| Return "a valid, fully-signed BRC-52 certificate with the attached keyring" | DEPENDENCY | B4 (signature) + ADAPTER (transport) |
| `BRC-100 proveCertificate` wiring | **ADAPTER** | BRC-100 is the current wallet method set; this module does not implement wallet methods |
| The older `createCertificate`/`findCertificates` naming is deprecated | recorded | BRC-53 preamble; no code uses the old names |
| User denial ("description" / refused reveal) | **ADAPTER** | UI surface; not modeled |

### 2.3 BRC-63 — Genealogical Identity Protocol (peer-to-peer/0063.md)

No genealogical link types, derivation or verification are implemented.
Not assigned to this bead; **GAP G3**.

### 2.4 BRC-200 / BRC-201 / BRC-203

BRC-200 (certifier operating practices) and BRC-201 (social account
certificate profiles) are practice/profile documents, not wire contracts;
nothing here simulates them (**GAP G4**). BRC-203 projects BRC-52 into
W3C VC; the projection is an ADAPTER duty and is explicitly not implemented
(**GAP G5**).

### 2.5 Cross-cutting checked types

- Reuses `Validated.bytes_ok` / `exactly` / `count_at_least` and strict UTF-8
  from `Common`; no byte-domain re-implementation.
- Errors are the typed `CertError` constructors only; there is no generic
  `Error` and no Boolean "valid" bit for certificates.
- `PortAvailability`, `missing_crypto`, `transcript_unavailable` mirror the
  `DerivationAvailability` pattern from `brc43_contract.bend`.
- No JSON anywhere; no base64 anywhere; no serialization of the record.

---

## 3. AMBIGUITY and GAP record

**A1 — Compressed shape vs curve membership.** Identity-key fields validate
33-byte/02|03 shape. Curve membership is the crypto backends' duty (they
decode-and-validate every key consumed); a shape-valid key that fails
on-curve checks fails closed at the backend.

**A2 — Historical serialization ordering is not reproduced.** The signed
representation's field order is preserved verbatim. This ledger records the
TypeScript `localeCompare` behavior and the Go `sort.Strings` divergence as
implementation history; nothing here chooses or applies a comparator. A
caller that discards the original order cannot verify with this module.

**A3 — Signature bound is presence-only.** `certificate_signature` accepts
1..72 bytes (pinned SDK bound `MAX_CERTIFICATE_SIGNATURE_BYTES = 72`).
DER well-formedness and ECDSA validity are B4/backend duties.

**A4 — Base64 text is not canonicalized or validated.** Field values are
opaque bytes ≤ 1 MiB. A value that is not canonical Base64 passes this
module; the BRC-52 JSON layer and the crypto backend are the enforcement
points. Recorded, not fixed here.

**A5 — The 100_000 field cap is an SDK pin, not a BRC number.** The BRC-52
spec defines field-name bounds but no field-count bound; ts-stack pins
`MAX_CERTIFICATE_FIELDS = 100_000`. The module enforces the SDK bound as a
pinned constant and records the provenance here.

**G1 — No whole-record CertificateBinary codec.** Encode/parse of the full
record (and any length-prefixed extension envelope) is not implemented in
this batch; only per-field framing (`field_entry`) exists.

**G2 — No retained-bytes verification path.** The BRC text requires that
malformed inputs MUST NOT be made acceptable by retaining bytes; this module
retains nothing, so the rule is satisfied vacuously here. A future codec
must implement the bind-or-fail rule.

**G3 — BRC-63 genealogical links not covered.**

**G4 — BRC-200/201 operating practices and profiles not covered** (document
obligations, not code).

**G5 — BRC-203 W3C VC projection not covered** (adapter duty).

---

## 4. Ports (typed availability)

`signature_verification_availability` and `field_decryption_availability` return
`Available{}` (laws `bsv_plan_cat_certificates_signature_port_available` and
`bsv_plan_cat_certificates_field_decryption_port_available`), backed by
`verify_certificate_signature`, `verify_certificate_with_policy`,
`verify_certificate_trusted`, `reveal_certificate_field`,
`verify_proof_request`, and `encode/decode_certificate_binary` via
`certificates_real.bend`.

`revocation_chain_source_availability`, `network_availability`,
`storage_availability`, and `ui_availability` remain `Unavailable{}` (with
`missing_crypto` and `transcript_unavailable` retained as explicit typed
`MissingDependency{}` outcomes), marking genuine host/adapter duties (chain
source for revocation outpoints, JSON framing, wallet storage, and user
confirmation UI).

---

## 5. Fixtures and laws (counts, provenance)

- The native certificate contract suite covers the BRC-52 Compatibility and
  Serialization Checks 1 and 2, the core type and serial widths, compressed
  SEC shape, revocation outpoint text and sentinel, keyring value width,
  signature width, and the returned record and duplicate-name error for the
  exact original two structural examples.
- `bsv_plan_cat_certificates_certificate_signature_shape_72_boundary` checks
  the local 72-octet structural wrapper limit. The real suite checks DER and
  signature verification.
- `bsv_plan_cat_certificates_master_keyring_empty_rejects_nonempty_fields`
  proves rejection for any first field and remaining list when the keyring
  is empty. The proof uses `bsv_plan_cat_certificates_master_keyring_empty_false_acc`.
- The remaining `bsv_plan_cat_certificates_*` closed laws are structural
  checkpoints for their particular inputs. [Current law-change rows](../LEGACY-LAW-SCOPE.md#3-change-log)
  [Contract evidence](../evidence/2026-11-28-law-apply-certificate-contracts.md)
- **Compiled BRC-52/53 transcript & selective-revelation interop suite (`bsv-plan-certificates-real`, updated by `bsv-plan-law-apply-certificate-transcripts`, 2026-11-27):**
  `conformance/fixtures/batch-v-worker/certificates-interop/fixtures.jsonl`
  (**35 lanes**, SHA-256 `2caeacd3aa59b7662b6e30069e83afcdac2c399675ead930295518c05ced2ab3`,
  runner `conformance/certificates_real_runner.bend`, generator
  `generate_interop_fixtures.py`). Provenance: pinned `@bsv/sdk@4.0.1`
  (`ReferenceRepos/ts-stack` commit `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`)
  and `ReferenceRepos/BRCs/peer-to-peer/0052.md` / `wallet/0053.md` at
  `99ee33ea5980313a5c2b01a02a1e42569d981fd6`. All 7 closed
  `bsv_plan_certificates_real_*` transcript and early-rejection laws were moved
  to exact native compiled fixture lanes in this gate suite (`cert-sdk-preimage`,
  `cert-sdk-key-id`, `cert-sdk-signature-invoice`,
  `cert-sdk-master-field-invoice-alpha`,
  `cert-sdk-verifier-field-invoice-alpha`,
  `cert-sdk-reveal-original-unauthorized`,
  `cert-sdk-reveal-original-missing`; **35/35 PASS**, negative control **0/7 PASS**,
  exit 1). Explicit BRC-52 semantics preserved across the compiled gate and
  retained proofs:
  - **Signed field ordering:** `CertificateBinary(false)` excludes the signature
    and preserves the signed field sequence (`alpha` then `beta` in
    `cert-sdk-preimage`); duplicate signed field names fail closed
    (`cert-binary-duplicate-field`).
  - **Derivation parameters:** certificate signing uses BRC-43 invoice
    `2-certificate signature-<b64(type)> <b64(serial)>` (`cert-sdk-key-id`,
    `cert-sdk-signature-invoice`); master field encryption uses
    `2-certificate field encryption-<fieldName>`
    (`cert-sdk-master-field-invoice-alpha`); verifier field encryption binds
    the certificate serial via
    `2-certificate field encryption-<b64(serial)> <fieldName>`
    (`cert-sdk-verifier-field-invoice-alpha`).
  - **Quantified fail-closed proof preserved:** `LAWS.bend` retains the
    quantified unsigned-reveal rejection theorem
    `bsv_plan_certs_messages_complete_unsigned_reveal_rejected` and the
    31-byte type boundary check
    `bsv_plan_certs_messages_complete_short_certificate_type_rejected`.
  See `planning/evidence/2026-11-27-certificate-transcripts-law-move.md`.

---

## 6. Scope

The structural boundary checks record shape, supplies typed errors and
preserves field order. The real interop suite covers the listed signature,
decryption and wire cases. Trust and revocation use external inputs.
