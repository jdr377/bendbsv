# Vault records — requirements ledger

Bead: `bsv-plan-cat-vaults` (Batch XI, main lane). Contract module:
`pkgs/protocols/vaults.bend`. Fixture suite:
`conformance/fixtures/vaults/contract_fixtures.jsonl` (22 retained lanes;
runner `conformance/vaults_contract_runner.bend`) — **22/22 PASS under the
interpreter backend** (`bend 2.0.40`; exit 0; ~524 MB peak RSS; ~6.2 s;
`.scratch/vaults-2.json`); native not run and never relabeled.

**Coverage statement.** Exact clause coverage for the vault-record boundary:
backup-service descriptor and lifecycle decisions; account descriptor layout
and core-field widths; the holder record and release-request/accept message
shapes; the device-login host manifest; BRC-208 derivation and
reserved-name refusal mechanics. **Contract coverage is not whole-BRC
conformance** and is never claimed. Crypto (SHA-256, ECDSA, AES-GCM,
KDFs, Groth16) and all remote storage, HTTP transport, device enrollment,
messagebox routing and history providers stay in host adapters or
key-derivation beads. Every clause below is assigned to exactly one of
IMPLEMENTED / DEPENDENCY / ADAPTER / GAP / AMBIGUITY.

## Law evidence

`bsv_plan_cat_vaults_descriptor_legacy_count`,
`bsv_plan_cat_vaults_descriptor_v3_profiles_count`,
`bsv_plan_cat_vaults_core_field_width_salt`,
`bsv_plan_cat_vaults_holder_seq_rejects_zero`,
`bsv_plan_cat_vaults_lifecycle_enroll_rejects_sunset`,
`bsv_plan_cat_vaults_lifecycle_retrieve_allows_sunset`
(`{==}` reflexivity; isolated group_73 ALL PROOFS CHECK; 1818 laws / 1818
proofs after this bead). Module itself: ALL PROOFS CHECK under --check-only.
kernel_checked = 0.

## BRC-154 (Pluggable backup services) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| `GET /info` MUST carry `name` | IMPLEMENTED | `BackupInfo.name`; `string_nonempty`; lane `vault-backup-info-ok` / `invalid:name` contract. |
| `/info` SHOULD carry the constant `role: "backup-service"` | IMPLEMENTED (SHOULD fenced) | `BackupInfo.role`; exact match `s_eq`; lane pinned. |
| `authMethods` MUST be a non-empty array | IMPLEMENTED | `auth_methods ≥ 1`; lane pinned. Identifier charset (reverse-domain form, PHF webauthn) not pinned: GAP (documented, not guessed). |
| `version` SHOULD | ADAPTER | Passed through as `BackupInfo.version` is NOT modeled — field presence is not enforced; SHOULD stays host-side. |
| `lifecycle` MUST; `lifecycle.status ∈ {active, sunset, retired}` | IMPLEMENTED | Closed `BackupLifecycleStatus` discriminants. |
| `sunset` → retrieve allowed; new enrolls MUST be refused | IMPLEMENTED | `lifecycle_allows_enroll/sunset→False{}`; law + lanes. |
| `retired` → retrieve MUST fail | IMPLEMENTED | `lifecycle_allows_retrieve`; law + lanes. |
| `retireAt` SHOULD when sunsetting (RFC 3339 UTC) | IMPLEMENTED (shape) / GAP (time) | `retire_at_present` flag pinned; RFC 3339 parsing and clock math stay in adapters; lane absent intentionally. |
| Share endpoints (`/share/enroll|retrieve|rotate|delete`) auth via bearer session | ADAPTER | HTTP, JSON and transport are adapters; records-only boundary here. |
| ≤ 1 share per service; threshold ≥ 2; deposit topology | ADAPTER / DEPENDENCY | Enrollment topology lives in the wallet; BRC-140/157 owns share math; backups of THAT are out of this bead. |
| `/share/retrieve` response (`share` + `enrolledAt` non-empty) | IMPLEMENTED | `RetrieveResponse` + `retrieve_response_ok`; not pinned in lanes; recorded shape check only. |
| Capability-negotiated `/auth/start`+`/auth/complete` envelope | ADAPTER | Auth method vocabulary and completion semantics are provider-side; not checked. |
| Short-lived bearer token binding to provider-local account | ADAPTER | Token lifecycle is host-side; no claims here. |
| Backup service MUST NOT receive ≥ threshold shares | ADAPTER / GAP | Wallet policy; no bytes produced here. |

## BRC-188 (User Management Protocol) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Descriptor core fields 0–10; field counts (legacy 12, legacy-profiles 13, v3 15, v3-profiles 16) | IMPLEMENTED | `DescriptorLayout` + `descriptor_field_count`; lanes; laws. |
| v3 marker is byte 0x03 at protocol field 11 (bare) / 12 (with profiles) | IMPLEMENTED | `marker_position_ok`; lane `vault-descriptor-marker-position-ok` + `-misplaced`. |
| Core widths: 0/6/7 = 32 bytes; others 80 canonical | IMPLEMENTED | `core_field_width_ok`; lanes; law. |
| Profiles omitted or non-empty authenticated encryption envelope | IMPLEMENTED | `profiles_envelope_ok`; lane. |
| Field signature preimage (SHA256 over F0..F_last), pushed before `OP_2DROP…`, no trailing SIGHASH byte | IMPLEMENTED | `verify_account_descriptor` verifies strict DER ECDSA over the original concatenated fields using the compressed key from the same script. |
| PushDrop lock-before-data framing, minimal pushes, exact drop sequence and no trailing opcodes | IMPLEMENTED | Authenticated layouts enforce §5.3, including the optional final `OP_DROP` after the `OP_2DROP` sequence and the 16 MiB decoded payload bound. |
| PBKDF2 legacy KDF; v3 KDF extension | IMPLEMENTED / DEPENDENCY | Legacy and v3 metadata are distinguished, and the v3 algorithm, UTF-8 JSON and bounded parameters are checked. Running the KDF and authenticating decrypted factors remain separate crypto dependencies. |
| Authenticated encryption envelope math (AES-GCM under K_wrap) | DEPENDENCY | Crypto beads. |
| `tm_users`/`ls_users` overlay admission and priority | GAP | Out of bead scope; separate overlay beads. |
| H_P/H_R discovery hashes are SHA256 over raw P/R | DEPENDENCY | Hash module + key file. |
| Local token/snapshot serializations (§12) | GAP | Local formats are explicitly out of scope (not an on-chain envelope either); adapters may checkpoint them. |
| Revocation / factor-change lifecycle state machine | GAP | Wallet policy; no claims. |

The [BRC-188 §13.4 fixtures](../../conformance/fixtures/vaults/descriptor_vectors.json)
preserve all four published signatures and expected locking-script sizes and hashes.
The [compiled consumer cases](../../conformance/fixtures/vaults/authenticated_descriptor.mjs)
independently frame the scripts and exercise input, framing, signer and tamper rejections.

## BRC-208 (Vault Sub-Accounts) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Derivation master kind: BRC-157 entropy (`profile`) vs root key (`self-child`); wallet MUST record it and MUST NOT change it | IMPLEMENTED (discriminant) / ADAPTER (enforcement) | `DerivationKind{DerivationProfile{}, DerivationSelfChild{}}`; enforcement of "never change it" is wallet policy (GAP). |
| `account` protocol name reserved at every security level; MUST be refused (getPublicKey, signature ops, HMAC ops, linkage ops) | IMPLEMENTED | `reserved_request_refused`; pinned normalisation is BRC-43's (lowercase, strip whitespace — caller-side); lane payload documented. |
| `revealCounterpartyKeyLinkage` / `revealSpecificKeyLinkage` refused when counterparty is `self` or own identity key, under any protocol | IMPLEMENTED | `self_linkage_refused(method, counterparty_is_self)`; `counterparty_is_self` folding (own identity comparison) stays caller-side. |
| Refusal is immediate (no permission prompt) | ADAPTER | Policy layer. |
| Allocation is sequential; indices never reassigned; five consecutive unused means stop | GAP | State model, not record boundary. |
| Invoice `2-account-account-{n}`; BRC-42/BRC-43 derivation; HD `m/0'/n'` | DEPENDENCY | Key-derivation beads. |
| Recovery: master-alone sufficient; index discovery; derivation disambiguation | GAP | Wallet policy + network-side host checks are elsewhere. |
| Test vectors (HD/BRC-42 derivations) | DEPENDENCY | Crypto beads publish them; none republished here. |

## BRC-249 (Vault account holding across devices) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Holder record and account-root signature | IMPLEMENTED | `holder_record_check` verifies compact ECDSA over the SHA-256 of the `account-holder` preimage. The account must match the requested lowercase compressed SEC key. |
| Version 1, positive safe sequence and compact signature | IMPLEMENTED | `seq_ok` accepts 1 through 2^53−1. Signatures carry exactly 64 octets in hex, split into `r` and `s` and verified with the checked secp256k1 implementation. |
| `state ∈ {held, released}` | IMPLEMENTED | Closed `HolderState`. |
| `deviceId` 1–128 characters and exact UTF-8 | IMPLEMENTED / ADAPTER | The verifier checks the length and verifies the received character sequence without normalization. Device ID generation is a wallet responsibility. |
| account binding: reader MUST reject records naming another account | IMPLEMENTED | `HolderAccount{}`; lane. |
| Release-request and release-accept signatures | IMPLEMENTED | Both record checks verify their own domain-separated preimage. A request matches the supplied held sequence and falls within ±600,000 ms of the trusted clock. An accept matches the pending request nonce. |
| Rejected holder lookup | ADAPTER | The caller treats an invalid holder record as an unreachable history host. |
| seq ordering; ETag-conditional writes (create/replace); `412` semantics | ADAPTER | Host concurrency is host-side. |
| Periodic checks and answer and release windows | ADAPTER | The wallet supplies the trusted clock, schedules retries and consumes accepted messages. It ignores its own messages and coordinates the release windows. |
| Held elsewhere ⇒ MUST NOT sign / internalize / acknowledge | ADAPTER / GAP | Wallet policy; no claims. |
| Handover in `account-holding` box (BRC-78 wrapper, BRC-38 export, parts ≤ 150,000 chars) | ADAPTER | Messagebox + export formats are elsewhere. |
| RFC 6979 signing and domain separation | IMPLEMENTED / ADAPTER | Verification uses the pinned `account-holder`, `account-release-request` and `account-release-accept` domains. Key custody and RFC 6979 signing remain with the signer. |

### Signed record evidence

The checked inputs and fixed compact signatures are in
[holding_vectors.json](../../conformance/fixtures/vaults/holding_vectors.json).
Node/OpenSSL generated the P1363 signatures from public test scalars over the
pinned UTF-8 preimages. The compiled suite covers the wrong signer, modified
fields, maximum safe sequence, Unicode device IDs, release freshness,
message-domain separation and the pending nonce. The protocol evidence driver
checks the fixture inventory and altered expectations.

## BRC-250 (Device login and recovery) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| `/.well-known/brc250.json` manifest: `v: 1`, `attesterKey`, `loginMailbox{localPart, domain}`, `googleClientIds` non-empty, `circuits` email-zk/oauth-zk ids+urls | IMPLEMENTED | `DeviceLoginManifest` + `manifest_check`; lane. |
| `attesterKey` is a compressed secp256k1 public key (66 hex) | IMPLEMENTED | `identity_key_ok`; lane covers valid case; suffix/format shape pinned. |
| Device authority key = BRC-42 child of account 0 identity `[2, "brc250 device"]`, key id `1`, `self` | DEPENDENCY | BRC-42 derivation beads. |
| Login proof format (`brc250:` + base64url JSON; method ∈ {email-zk, oauth-zk}) | ADAPTER / GAP | base64url JSON decode stays in the login adapter; not checked here. |
| Groth16 proof verification under pinned circuits; SRP-style salt endpoint `/login/salt` | DEPENDENCY | Crypto / adapter beads. |
| DKIM/RS256/Google JWKS key verification; `email_verified` checks | DEPENDENCY | Verifier is crypto beads + adapter. |
| Email/OAuth flows; `mailto:` handling; "Reply-To" addresses | ADAPTER | Mail transport is host-side. |
| Recovery §9 (shares withdrawn / email withdrawn / from the user's own backup) | AMBIGUITY / GAP | The withdrawn procedures are not implementable as stated; the backup-scalar path is DEPENDENCY on BRC-154/BRC-38/39 (backups). Documented honestly: this bead implements no recovery shares. |
| Manifest pinning at enrollment; changes only via re-enrollment | ADAPTER | Enrollment lifecycle is host-side. |
| §§1, 5, 6.4 Pinned attester signature and identifier binding | IMPLEMENTED / ADAPTER | `verify_login_identifier` checks compact ECDSA under the pinned attester, the expected purpose, account, login key and commitment, and the identifier expiry. It returns the SHA-256 base64url binding. The adapter supplies time and verifies the separate proof. |
| §§1, 7–9 Device-authority signature and freshness | IMPLEMENTED / ADAPTER | `verify_device_login_statement` checks the exact presence, pending, refusal, sent, re-enrollment, restore and restored domains under the enrolled authority. Timestamped requests use the supplied clock and the 300-second bound. The adapter supplies previously authenticated bindings and retains freshness/replay state. |

The [BRC-250 compiled cases](../../conformance/fixtures/vaults/authenticated_device_login.mjs)
use Node/OpenSSL compact ECDSA over the published preimage formats and check the
derived binding, mismatches, deadlines and domain separation.

## Ports and adapters (explicit duties, not implemented here)

- `VaultStorageAvailability{VaultStorageUnavailable{}, VaultStorageAvailable{}}` —
  typed port for remote storage (holder record host, backup services,
  messagebox). Nothing stores or retrieves.
- HTTP, ETag/If-Match `412` handling, WebRTC link setup, messagebox ack
  semantics (`account-holding`), mail receipt and the DNS/DKIM chain:
  all adapters.
- Account-list discovery, index iteration, wallet policy (enforce
  held-elsewhere refusal): adapters.

## Laws, proofs and gates

1818 laws / 1818 proofs after this bead; isolated group_73 ALL PROOFS
CHECK; `pkgs/protocols/vaults.bend` ALL PROOFS CHECK (--check-only); suite
22/22 PASS (interpreter). Native not run; native never relabeled.
kernel_checked = 0. No whole-BRC claims.

## Remaining assumptions

1. Authenticated BRC-188 descriptors establish field integrity under the script key.
   Wallet recovery still authenticates decrypted factors and binds the derived
   token key before accepting an update. BRC-249 holder and release authentication
   uses the shared hash and ECDSA primitives.
2. Width enforcement satisfies the canonical format only; the BRC-188
   compatibility reader that accepts 1–32-byte privileged scalars left-
   padded to 32 bytes is deliberately NOT pinned (recorded as GAP; any
   acceptance path for it is outside this bead's synthetic-records scope).
3. `is_salt_field` covers indices 0, 6, 7. No other indices are 32-byte.
4. `retire_at_present` is a presence flag on the record; RFC 3339/time
   semantics and the sunrise window are adapters.
5. The vault uses the existing checked UTF-8 encoder, U64 decimal formatter,
   SHA-256 and compact secp256k1 verification for the signed record paths.
