# Messages and conditional-release transcripts — requirements ledger

Beads: `bsv-plan-cat-messages` (Batch V contract baseline) and `bsv-plan-protocol-wallet-crypto-linkage` (real BRC-77/78 delegation, BRC-85 PIKE curve/ECDH, and BRC-369 keyed-content verification). Contract module:
`pkgs/protocols/messages.bend`. Retained contract fixture suite:
`conformance/fixtures/messages/contract_fixtures.jsonl` (47 lanes; executed through `scripts/conformance.py` with `conformance/messages_contract_runner.bend`). Compiled real-crypto fixture suite:
`conformance/fixtures/messages/verified_messages.mjs` (30 cases + 5 altered-expectation negative controls via `conformance/check_receipts_and_positions.mjs`, independently generated with `node:crypto`).

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-77, BRC-78, BRC-85 and BRC-369 as far as the named transcript boundary
goes. **Contract coverage is not whole-BRC conformance.** Every normative
statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/messages.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing (all are already
  closed except where noted; none are closed by this bead).
- **ADAPTER** — an external operation performed by a host (network, storage,
  TOTP, clock, UI, RFC 8785 JSON canonicalization, CSPRNG, satoshi amounts).
  Modeled as a typed port in the module (`PortAvailability`,
  `MissingDependency`); never a Boolean a caller can assert.
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A parsed envelope or transcript is **never** authentication in this module.
`missing_crypto`/`transcript_unavailable` return the typed `MissingDependency`
outcome; nothing else can be mistaken for verification.

---

## 1. Implemented contract boundary

The suite covers four forms with positive and malformed fixture inputs.

| # | Form | What is checked | What is not |
|---|------|-----------------|-------------|
| 1 | BRC-77 signing transcript context | version word `42423301`; signer = 33-byte compressed shape; verifier = `0x00` or 33-byte compressed; key ID = exactly 32 bytes; invoice builder `2-message signing-<b64(keyID)>` with mandatory-padding base64 | ECDSA verification; BRC-42 derivation; message hashing; envelope parse (owned by `messages_real.bend`) |
| 2 | BRC-78 encryption transcript context | same shape rules with version words `10334242` (BRC text) and `42421033` (SDK); anyone recipient/sender rejected; key ID = 32 bytes; invoice `2-message encryption-<b64(keyID)>` | ECDH; AES-256-GCM; BRC-42 derivation; ciphertext framing (owned by `messages_real.bend`) |
| 3 | BRC-369 keyed content / conditional release | the two domain strings; `keyID = SHA-256(content id ‖ epoch BE4)`; `2-keyed content release-<b64(keyID)>`; salt‖BE8(index) segment IVs; content id = SHA-256 over caller-supplied canonical bytes; digest commitment (exactly-one-of via type); payees: non-empty, each share ≤ 10000 bp, sum == 10000 bp | RFC 8785 canonicalization; JSON parsing; publisher signature; payee division; uhrp/storage/advertisements; availability verdicts; satoshi amounts |
| 4 | BRC-85 PIKE records | 32-byte hash; 33-byte compressed key shape; paymail identifier (non-empty, printable ASCII 33–126, contains `@`); TOTP code shape (6–8 ASCII digits) | paymail grammar/resolution; ECDH; TOTP generation/validation; the add-contact/accept/reject flow; storage of waiting/accepted state |

Version binding for the four forms is exact, including rejecting the
"wrong" version word in each lane (`signed-transcript-bad-version`,
`encrypted-transcript-sdk-rejects-brc-word`,
`encrypted-transcript-brc-rejects-sdk-word`).

---

## 2. Clause ledger

### 2.1 BRC-77 — Message Signature Creation and Verification (peer-to-peer/0077.md)

| Clause (source section) | Status | Where / note |
|---|---|---|
| "Version ... Currently `0x42423301`" (Serialization format table) | IMPLEMENTED | `signed_version`, `version_bind`; fixture `signed-transcript-ok`, `-bad-version`; law none (binding exercised through `signed_transcript`; see 5 for law scope) |
| "Signer ID ... 33 bytes (DER, compressed)" (table) | IMPLEMENTED (shape) | `compressed_shape`; curve membership is a crypto-backend duty — **AMBIGUITY A1** |
| "Verifier ID ... 1 or 33 bytes ... `0x00` if anyone" (table) | IMPLEMENTED (shape) | `verifier_context`: `0x00` exactly → `Anyone{}`; otherwise 33-byte compressed; fixtures `signed-transcript-anyone`, `signed-transcript-anyone-two-bytes`, `signed-transcript-bad-verifier-prefix` |
| "Key ID ... 32 bytes" (table) | IMPLEMENTED | `key32`; fixture `signed-transcript-short-keyid`, `invoice-sign-short-keyid` |
| "Signature ... DER format" (table) | DEPENDENCY | `pkgs/crypto/der.bend`, `ecdsa_limb.bend` (bsv-plan-ecdsa-sign, closed); DER parse + ECDSA verify are wired in B2 (`messages_real.bend`), not here |
| "We specify `message signing` as the BRC-43 protocol ID, with security level 2" | IMPLEMENTED (binding) | `message_signing_prefix` = `2-message signing-`. Fixture `invoice-sign` checks the exact published invoice. |
| "`2-message signing-<base64(keyID)>` invoice; key ID base64 when added to the invoice number" (steps 1–2) | IMPLEMENTED | `transcript_invoice`/`message_signing_invoice`. Fixtures `invoice-sign` and `invoice-sign-short-keyid`. |
| "Message sender derives a child private key ... using the BRC-42 key derivation" | DEPENDENCY | `pkgs/crypto/brc42_limb.bend` + `brc43_contract.derive_child` (bsv-plan-brc42-real/bsv-plan-brc43-derive, closed) |
| "computes the digital signature using the ECDSA with the derived private key" | DEPENDENCY | `pkgs/crypto/ecdsa_limb.bend` (bsv-plan-ecdsa-sign, closed); invoice-context binding implemented here |
| "recipient ... use their own private key, the public key of the sender, and the computed invoice number to verify the signature over the message" | DEPENDENCY | B2 `messages_real.bend` (this batch, provisional); not duplicated here |
| Serialization order: version, signer, verifier, key ID, signature (table) | DEPENDENCY | Envelope codec `pkgs/protocols/messages_real.bend` (Batch IV landed partial; B2 completes) |
| Anyone-verifiable mode without recipient private key (motivation/scope) | IMPLEMENTED (context) | `VerifierContext.Anyone{}` is a distinct constructor; ECDSA path is B2 |
| Message bytes are application-opaque to the signature structure (scope) | IMPLEMENTED (by construction) | The module never touches message bytes; only key ID/version/identity context are bound |
| "A valid signature ... is not ... proof of purpose or freshness" (TS SDK docstring on verify) | IMPLEMENTED (documented) | module header; ledger non-claims section |

### 2.2 BRC-78 — Serialization Format for Portable Encrypted Messages (peer-to-peer/0078.md)

| Clause | Status | Where / note |
|---|---|---|
| "Version ... `0x42421033`" (table + hex example `10334242`) | **AMBIGUITY A2** | Three byte orders exist in the pinned corpora: BRC text `10334242`, SDK encoder `42421033`, BRC-369 release payload `33104242`. Module exposes `encrypted_version_brc`, `encrypted_version_sdk`, `encrypted_version_brc369_release` and binds them in separate lanes; **no choice is made here**. The envelope codec's choice is recorded in `messages_real.bend` and `conformance/fixtures/messages/README.md` |
| "Sender ID ... 33 bytes" (table) | IMPLEMENTED (shape) | `identity_context` fixtures |
| "Recipient ID ... 33 bytes" (table) | IMPLEMENTED (shape) | `recipient_context`; fixtures `encrypted-transcript-anyone-recipient`, `encrypted-transcript-anyone-sender` |
| "anyone is not permitted for encrypted data" (text below table) | IMPLEMENTED | `recipient_context` rejects the 0x00 marker; fixture `encrypted-transcript-anyone-recipient` |
| "Key ID ... The specific key ID used for the signature" (table) | IMPLEMENTED | `key32` (exactly 32 bytes) |
| "Ciphertext ... AES-256-GCM with IV prepended" (table) | DEPENDENCY | `pkgs/crypto/aes_gcm.bend` (bsv-plan-aesgcm, closed); framing in `messages_real.bend`; IV length 32 bytes is fixed by the SDK encoder — noted, not enforced here |
| "derives their own child private key and the child public key of the recipient using BRC-42" (steps) | DEPENDENCY | `pkgs/crypto/brc42_limb.bend` (closed); invoice context implemented here |
| "computes an ECDH shared secret ... symmetric encryption with AES-256-GCM" | DEPENDENCY | `aes_gcm.bend` (closed); composition in B2 (`messages_real.bend`) |
| "for decryption: recipient computes their own private key and the public key of the sender" | DEPENDENCY | B2 |
| "symmetric key ... X coordinate ... exactly 32 bytes big-endian, no hash of X or Y" (BRC-2) | DEPENDENCY | B2/B4 consume this; `brc42_limb` produces SEC bytes; no hash-of-point here |
| Non-authenticated key exchange note (SDK security note) | IMPLEMENTED (documented) | module header; not "fixed" — the standard is what it is; applications must bind their own purpose/challenge/expiry into plaintext |

### 2.3 BRC-85 — Proven Identity Key Exchange / PIKE (peer-to-peer/0085.md)

| Clause | Status | Where / note |
|---|---|---|
| Flow 1–33 (add-contact, waiting, accept, reject, exchange keys, TOTP both directions, confirm) | **ADAPTER** | The whole flow is an interactive network+storage+TOTP protocol. No step is executed by this library. Recorded here verbatim as adapter obligations; not partially simulated |
| "random hash" (steps 1,4,7,14,22,26) | IMPLEMENTED (shape) | `PikeHash` (32 bytes); fixture `pike-contact-ok`, `pike-contact-short-hash` |
| "generated public key" (steps 2,4,7,14,16,20,27) | IMPLEMENTED (shape) | `compressed_shape` 33-byte rule; fixture `pike-contact-anyone-key`, `pike-contact-uncompressed-key`; on-curve validation is a crypto-backend duty (**AMBIGUITY A1**) |
| "contact paymail address" (steps 3,7) | IMPLEMENTED (weak shape) | `pike_string_ok`: non-empty, printable ASCII, contains `@`. **Not** a paymail grammar; paymail resolution/grammar is an adapter duty (external paymail/alias resolution, out of scope) — **AMBIGUITY A3** |
| Shared secret = ECDH(private key, counterparty public key) | DEPENDENCY | `brc42`-family derive (closed); flow use is adapter |
| TOTP generation and comparison | **ADAPTER** | RFC 6238 port; module validates only code shape: `totp_code` (6–8 ASCII digits) |
| State storage (waiting/accepted contacts) | **ADAPTER** | storage port; unavailability typed |
| The TOTP-comparison result is an unverified peer claim | IMPLEMENTED (documented) | `totp_code` validates shape only; `missing_crypto` is the typed unavailable outcome |
| **No wire encoding is defined by BRC-85** | IMPLEMENTED (by construction) | No serialization is invented. Transport framing is an adapter duty |

### 2.4 BRC-369 — Keyed Content and Conditional Key Release (peer-to-peer/0369.md)

| Clause | Status | Where / note |
|---|---|---|
| §2.1.1 `k` sampled uniformly from [1, n-1] with CSPRNG | **ADAPTER** | CSPRNG port. The module validates only byte length; the range is not checked (a 32-byte all-zero/≥n key is rejected by the crypto backends at derivation time, not here) |
| §2.1.3 symmetric key = SHA-256("metanet keyed content symmetric v1" ‖ k) | IMPLEMENTED | `keyed_symmetric_domain`, `keyed_content_symmetric_key`. Fixture `keyed-symmetric`. |
| §2.1.4 symmetric key MUST NOT be derived from `K` (the point) | IMPLEMENTED (documented + typed) | separate domain strings; nothing in the module derives anything from a point commitment |
| §2.2.1 digest commitment = SHA-256("metanet keyed content commitment v1" ‖ k) (default) | IMPLEMENTED | `keyed_commitment_domain`, `keyed_content_commitment_digest`. Fixture `keyed-commitment`. |
| §2.2.2 point commitment (k·G as 33-byte SEC), REQUIRED iff split | IMPLEMENTED (shape) | `commitment_point` checks 33-byte compressed shape only; on-curve check is crypto backend (**AMBIGUITY A1**); fixture via `pike-contact-*` rules? — point lane: not yet retained (see GAP G5) |
| §2.2.3 commitment domain MUST differ from symmetric domain | IMPLEMENTED (by construction and vectors) | Quantified exact hash inputs differ at offset 22. `keyed-commitment` and `keyed-symmetric` check the published hashes. |
| §2.2.5 "A recipient MUST verify a candidate scalar against the commitment before decrypting anything" | IMPLEMENTED | `verify_keyed_commitment` (both digest and point forms, rejecting zero/out-of-range scalars), `verify_split_key_shares` (BRC-369 §6.4 additive shares `k_1 + ... + k_m = k mod n`), and `verify_and_decrypt_keyed_segment` enforcing §5.3 exact order (`CiphertextHashMismatch` → `CommitmentMismatch` → `DecryptionTagFailed`). |
| §2.3 IV = salt(4B) ‖ index as 8-byte big-endian | IMPLEMENTED | `segment_iv` takes the full U64 index. Native cases cover the published 0/1/2 values, short salt, the first wide index and the maximum index. Salt freshness is a CSPRNG **ADAPTER** obligation. |
| §2.3 "salt MUST be freshly sampled per content key" | **ADAPTER** | CSPRNG port |
| §3.1.1 descriptor MUST carry SHA-256(full ciphertext) and byte length | IMPLEMENTED (hash) | `keyed_content_id` is the same SHA-256; ciphertext length/hash binding = the signed descriptor — canonicalization is **ADAPTER** |
| §3.2 availability verdict before payment (advertisements, host probe) | **ADAPTER** | network/storage ports; three-state verdict is a BRC-190 concern |
| §4.1 descriptor shape table (metanetKeyedContent, author, epoch, content.*, key.*, release.*, signature) | **ADAPTER/GAP** | RFC 8785 + JSON machinery is a port; this module carries only the typed `KeyedContentCommitment`, `ReleaseCondition`, `ReleaseOn`, `KeyedPayee` records. Full descriptor validation: **GAP G2** |
| §4.1 `metanetKeyedContent` version discriminator `"1.0"` | **GAP G6** | version binding for descriptors is part of descriptor validation (G2), not this module |
| §4.2.1 canonicalization per RFC 8785, signature member removed, SHA-256, DER ECDSA | **ADAPTER** | The caller supplies canonical bytes and the signing port. `keyed-content-id` checks the hash of the published canonical bytes. |
| §4.2.3 content id = SHA-256 of canonical form | IMPLEMENTED | `keyed_content_id`. Fixture `keyed-content-id` uses the 694-byte published descriptor. |
| §4.2.4 verifier MUST check signature against resolved `author` key | IMPLEMENTED (pure verification; handle resolution is ADAPTER) | `verify_keyed_descriptor_signature` validates untrusted bytes, checks on-curve `author_sec`, hashes canonical descriptor bytes to `content_id`, parses strict DER, and verifies ECDSA (fixtures `brc369-descriptor-sig-valid`, `-tampered`, `-off-curve-author`). |
| §4.4 withdrawal statement (signed, stops future releases) | **GAP G4** | not modeled |
| §5.1 release request envelope (metanetKeyedRelease 1.0, JSON) | **ADAPTER** | JSON/transport port; nothing invented |
| §5.2 keyID = SHA-256(content id ‖ epoch BE4), epoch as four bytes big-endian | IMPLEMENTED | `keyed_release_key_id`. Fixtures `keyed-release-key-id` and `keyed-release-key-id-epoch1`. The generator independently derives the epoch-1 expectation. |
| §5.2 protocolID `[2, "keyed content release"]` | IMPLEMENTED | `keyed_content_release_prefix`. Fixture `invoice-release` checks the published invoice number. |
| §5.2 "payload carries the 32-byte big-endian scalar and nothing else" | IMPLEMENTED | `open_keyed_release_envelope` validates sender/recipient/derived `keyID`, accepts SDK (`42421033`), BRC-78 (`10334242`), and BRC-369 (`33104242`) version words, runs real BRC-42 ECDH + AES-256-GCM decryption under `[2, "keyed content release"]`, and verifies the decrypted 32-byte scalar `k` against the commitment (fixtures `brc369-release-open-sdk-word-valid`, `-369-word-valid`, `-wrong-epoch-rejected`, `-wrong-protocol-rejected`). |
| §5.3 three checks in order (hash → commitment → tags) | IMPLEMENTED | `verify_and_decrypt_keyed_segment` executes check 1 (`CiphertextHashMismatch`), check 2 (`CommitmentMismatch`), then check 3 (`DecryptionTagFailed`) via real SHA-256, secp256k1, and AES-256-GCM (4 ordered fixtures in `verified_messages.mjs`). |
| §5.4 fraud proof (publish the key if tags fail with first two passing) | DEPENDENCY | same |
| §5.5 BRC-94 Schnorr shared-secret proof (optional dispute path) | **GAP G7** | BRC-94 backend not wired; out of this bead's scope |
| §6.1 releaser delegation certificate | DEPENDENCY | BRC-52/53 → B3/B4 of this batch (certificates); revocation outpoint check is a chain-source adapter |
| §7.1 fiat price conversion (ISO-4217, release-request time, BRC-169 oracle) | **ADAPTER** | oracle port; currency strings are carried opaquely by the offer records (no parsing here) |
| §7.2.1 payees MUST enumerate ≥1 recipient; shares are integer basis points and MUST sum to exactly 10000 | IMPLEMENTED | `KeyedPayee`, `payees_total_share_ok`. `payees-total-original-published-handles` uses the two published records. Both proof directions relate the live fold to a nonempty, bounded mathematical sum. The native wrap control rejects 4294967295 followed by 10001. |
| §7.2.3 integer-satoshi division with remainder one-at-a-time to payees in order | IMPLEMENTED | `divide_payee_satoshis` closes **GAP G3** using overflow-free 16-bit-limb `U64 / 10000` arithmetic up to the full BRC-12 cap (`2,100,000,000,000,000` satoshis), distributing remainder satoshis one at a time in declared payee order (fixtures `brc369-payee-divide-remainder-order`, `-21m-bsv-no-overflow`, `-over-21m-rejected`). |
| §7.3/§7.4 payment + refund behavior | **ADAPTER** | payment construction is BRC-29; out of this bead |
| §8.1 epochs start at 0, +1 each; §8.1.5 `previous` required after epoch 0 | **GAP G2** | descriptor-level validation (with canonicalization port) |
| §8.3 per-participant rekey on rotation | **GAP G4** | release-side; not modeled |
| Release envelope word: the BRC-369 release payload example writes version `33104242` | **AMBIGUITY A2** | exposed as `encrypted_version_brc369_release`; not used to decide the codec's canonical word |

### 2.5 Cross-cutting checked types

- Common checked byte/amount types are reused, not duplicated: `Common.KeyId`
  style "exactly-32" checks here are local pure functions over `List<U32>`
  with `Validated.bytes_ok`/`exactly` (no re-implementation of the byte
  domain). Satoshis are **not** invented — see **GAP G3**.
- `PortAvailability`/`missing_crypto`/`transcript_unavailable` mirror the
  `DerivationAvailability` pattern used by `brc43_contract.bend`.
- Encoding preservation: BRC-77/78 wire framing and JSON/base64 encodings are
  **not** re-implemented; `messages_real.bend` owns envelope framing; JSON is
  an adapter. Where no encoding is defined, pure typed records + validation
  are exposed (PIKE, offers), as required.

---

## 3. AMBIGUITY and GAP record

**A1 — Curve membership vs shape.** Identity-key fields everywhere in this
ledger validate *shape* (33 bytes, 02/03 prefix; or single 0x00). On-curve
validation belongs to the crypto backends (`public_key.decode_sec_pubkey`),
which decode-and-validate every key they consume. A key that passes shape
checks here and fails on-curve checks fails closed at the backend. Nothing in
this module treats shape as curve validity.

**A2 — BRC-78 version word, three byte orders.** BRC-78 text example:
`10334242`. ts-stack @ 4.0.1 encoder (`EncryptedMessage.ts`): `42421033`.
BRC-369 release payload example: `33104242` (byte-reverse of the SDK word).
BRC-77's `42423301` is uncontested. This module exposes all three as named
constants and binds them separately (`encrypted_transcript`,
`encrypted_transcript_sdk`, `encrypted_version_brc369_release`); it picks
none. The envelope codec (`messages_real.bend`) records the BRC-text word as
used for its published roundtrip lanes; the pinned-SDK interop lane is B2's
acceptance. Any global decision is an integration decision, not this bead's.

**A3 — paymail identifier is not a paymail grammar.** `pike_string_ok` accepts
any non-empty printable ASCII string containing `@`. Full paymail syntax and
resolution belongs to the paymail BRC family, which is out of this bead and
not cited here; a resolver must reject what this accepts, but not vice versa.

**G2 — Descriptor validation.** RFC 8785 canonicalization, JSON duplicate-key
detection, and the §4.1 mandatory-member table are a port + a later bead.
Byte-level SHA-256 binding for callers that already hold canonical bytes is
implemented. The `keyed-content-id` fixture checks the published input.

**G3 — Integer-satoshi payee division (§7.2.3).** RESOLVED by `divide_payee_satoshis` using overflow-free 16-bit-limb U64 division by `10000` (enforcing the 21M BSV cap `2,100,000,000,000,000` satoshis).

**G4 — Withdrawal statements and epoch rotation.** Not modeled.

**G5 — Point-commitment lane.** `commitment_point` validates shape; no
published vector is retained yet for the point form (the BRC-369 published
commitment is digest-form); a cited point-form lane is a small follow-up but
is explicitly **not claimed** here.

**G6 — Descriptor version discriminator binding.** Part of G2.

**G7 — BRC-94 Schnorr proof verification.** Not wired; out of scope.

---

## 4. Ports (typed availability)

`signature_verification_availability`, `encryption_availability`, and
`ecdh_availability` return `Available{}` (law
`bsv_plan_cat_messages_signature_port_available`), backed by `messages_real.bend`,
`verify_brc77_envelope`, `decrypt_brc78_envelope`, `pike_shared_secret`,
`verify_keyed_descriptor_signature`, `verify_and_decrypt_keyed_segment`, and
`open_keyed_release_envelope`.

`totp_availability`, `network_availability`, `storage_availability`,
`clock_availability`, and `ui_availability` remain `Unavailable{}` (with
`missing_crypto` / `transcript_unavailable` returning `Fail{MissingDependency{}}`),
marking genuine host/adapter duties (RFC 6238 TOTP clock/secrets, RFC 8785 JSON
canonicalization, CSPRNG entropy, handle/paymail resolution, messagebox
transport, storage, revocation-chain queries, and UI).

---

## 5. Fixtures and laws

- The native contract suite passed 47/47 distinct IDs. Its nine exact
  replacement cases cover the published invoices, domain-separated values,
  descriptor digest, release key ID, segment IV, and original payee records.
  All nine altered expectations failed. [Execution and provenance](../evidence/2026-11-28-law-apply-message-contracts.md)
- The generator embeds the 694-byte published descriptor and checks its
  SHA-256. It derives `keyed-release-key-id-epoch1` from the content ID and
  `0x00000001` bytes independently of Bend.
- `bsv_plan_cat_messages_pike_hash_fixture` checks one local PIKE hash
  record. It provides evidence for the retained 32-byte shape and exact byte
  preservation on that input.

---

The real BRC-77/78 codec also has four
[exact original SDK cases](../../conformance/fixtures/batch-v-worker/messages-interop/codec_fixtures.jsonl)
in the native gate. They independently check the parsed fields and serialized
bytes for the signed designated and encrypted SDK-word envelopes. The
[law-change ledger](../LEGACY-LAW-SCOPE.md#3-ledger) lists the displaced
closed assertions. The quantified rejection laws retain their original scope.

## 6. Non-claims

- No law says any signature, ciphertext, key or transcript is *valid*. The
  word "valid" appears nowhere in the module's outcomes; outcomes are
  shapes, typed errors and `MissingDependency`.
- Contract coverage is not BRC-77/78/85/369 conformance. Nothing here proves
  interoperability with any deployed implementation; the pinned SDK vector
  lanes of `messages_real.bend` (B2) are the interop evidence.
- The BRC-369 release **payload** (version word `33104242`) is not emitted
  by anything here; only its key ID and invoice are.
