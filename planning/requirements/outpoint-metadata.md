# Outpoint metadata — requirements ledger

Bead: `bsv-plan-cat-outpoint-metadata` (Batch VIII, worker lane).
Contract module: `pkgs/protocols/outpoint_metadata.bend`.
Fixture suite: `conformance/fixtures/outpoint-metadata/contract_fixtures.jsonl`
(runner: `conformance/outpoint_metadata_contract_runner.bend`; generator:
`conformance/fixtures/outpoint-metadata/generate_contract_fixtures.py`).

**Coverage statement.** This ledger records the exact named boundary for
BRC-36 verified outpoints and BRC-37 basket association, the BRC-38 outputs portable
row and export header, the BRC-39 `wallet.brc39` header and authenticated opening, and the
BRC-40 sync cursor/delta/idMap/completion fields. **Contract coverage is
not whole-BRC conformance.** Every normative statement below is assigned to
exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/outpoint_metadata.bend` and/or
  cited fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing. Nothing is closed
  by this bead.
- **ADAPTER** — an external operation performed by a host (crypto, storage,
  network, JSON/JCS framing, base64, authentication/authorization).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

The wallet supplies the derived BRC-39 key. Bend authenticates the
ciphertext before releasing plaintext. Password handling, key derivation,
BRC-38 document validation and storage remain wallet responsibilities.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-36 | Base outpoint identity | `txid` exactly 32 bytes (`U32` list); `vout` travels as `U32`; byte equality (order-sensitive) decides "same outpoint"; mismatch → `OutpointMismatch{}` | txid byte order vs chain convention (host boundary); `<txid>.<vout>` text form (ADAPTER — we never parse the text form) |
| 2 | BRC-36 | `satoshis` | carries as checked two-word `U64.U64`; zero legal | VarInt encoding (**GAP G6**); JS-number exactness above 2^53 (ADAPTER) |
| 3 | BRC-36 | `tx` (Atomic BEEF) | `verify_outpoint_evidence` checks the parsed package, exact subject and output index under the supplied chain view and package policy. | Transport encoding and current spendability are wallet responsibilities. |
| 4 | BRC-36 | `lockingScript` | Optional claimed script is compared to the verified output byte-for-byte. The verified result always carries the actual script. | Hex text decoding is a transport responsibility. |
| 5 | BRC-37 | basket association record | `basket` BRC-46-normalized (trim + lowercase, 1..300 UTF-8 bytes, `p ` prefix rejected by `Amounts.valid_brc46_name`); normalization reused, not re-implemented | basket-specific semantics (ADAPTER, basket-defined by definition); permission checks (ADAPTER) |
| 6 | BRC-37 | customInstructions | carried as opaque `String` text; never inspected, never re-serialized by this module; replaced wholesale on explicit update | any "unknown values preserved byte-for-byte on transport" guarantee is upheld **by construction for transport** (this module has no transport path); merge semantics are explicit (**A2/A3**) |
| 7 | BRC-36/37 | exact-outpoint binding of updates | `apply_association_update` / `apply_row_update` / `merge_output_delta` return `Fail{OutpointMismatch{}}` when the update names a different outpoint (txid bytes **or** vout); on match, the outpoint identity is preserved exactly and (for deltas) remote-carried linkage facts refresh | transactionality of the update (ADAPTER/storage); merging arbitrary third records (GAP G2) |
| 8 | BRC-38 | export header (§4) | `brc == 38` (U64), `title == "User Wallet Data Format"` (exact), `formatVersion == 1`; any mismatch → `BadExportHeader{}` | `exportedAt` freshness (ADAPTER); `sourceStorage` / `user` / `tables` closure (**GAP G4**); JCS canonicalization (ADAPTER) |
| 9 | BRC-38 | timestamp form (§5.1) | `YYYY-MM-DDTHH:MM:SS.sssZ`, fixed 24 code points; separators at fixed offsets; `MM` 01..12, `DD` 01..31, `HH` 00..23, `MM` 00..59, `SS` 00..59; `Z` required | month-specific day counts (**A4**); leap/offset forms (out of form by construction) |
| 10 | BRC-38 | outputs portable row (§7.7) | `output_id`/`user_id`/`transaction_id`/`basket_id` U64; `vout` U32; `satoshis` U64; `txid` 32 bytes; `spendable`/`change` Bool; mutable fields `spendable`/`spent_by`/`custom_instructions` updatable under exact-outpoint binding | all other row fields and all other row tables (**GAP G1**); base64 text framing (ADAPTER) |
| 11 | BRC-39 | fixed 33-byte header (§5/§6) | magic `WDAT` (§6.1); format version `0x01` (§6.2); protector `0x01` (§6.3); inner format `0x26`/38 (§6.4); KDF type `0x01` (§6.5/§9); flags `0x00` (§6.6); reserved 12 bytes all zero (§6.7); big-endian 4-byte integers (§5) | file emission, media type, filename (ADAPTER) |
| 12 | BRC-39 | §11 zero/parameter rules | salt length `< 8` refused; nonce length `0` refused; iterations/memoryKiB/parallelism `== 0` refused; `hashLength != 32` refused; `memoryKiB >= 8 * parallelism` (RFC 9106 §3.1) enforced | payload UTF-8/BRC-38 validation (ADAPTER and BRC-38 dependency) |
| 13 | BRC-39 | §11.1 interoperability bounds | iterations `> 14`, memoryKiB `> 262144`, parallelism `> 4` → `Argon2ParamsOutOfBounds{}` **before key derivation** (by construction: `parse_envelope` is pure); within-bounds parameters are **never** refused (pinned by fixture `om-envelope-in-bounds-ok`, the §14.3 "iterations 8" row) | exporter-side emission bounds (ADAPTER); KDF itself (ADAPTER — port `Unavailable{}`) |
| 14 | BRC-39 | envelope layout | total length checked: `>= 33 + saltLength + nonceLength + 16` else `TruncatedEnvelope{}`; `salt`, `nonce`, `ciphertext_and_tag` sliced per header lengths; the opener checks the GCM tag before returning plaintext | canonical file emission (ADAPTER) |
| 15 | BRC-40 | entity order (§Record Model / §Request Rules) | offsets exactly the twelve spec-ordered names, positional compare; anything else → `BadOffsetOrder{}` | producer-side chunk building; per-record decoding (ADAPTER) |
| 16 | BRC-40 | sync cursor (§Sync State) | `since` is `Maybe<&2, String>` (omitted ⇔ initial full sync); when present, must satisfy §5.1 form; `counts` exactly twelve entries (spec order; values unconstrained U32) else `BadCursor{}`; §Advancing Sync State implemented as `sync_cursor_advance` (incomplete ⇒ retain; complete ⇒ `since := cycle max (if validated) else retain`, counts reset to 0) | `storageIdentityKey`/`storageName`/per-entity `maxUpdated_at` (**GAP G3**); durability/resume (ADAPTER) |
| 17 | BRC-40 | inclusive `since` semantics | the *form* of `since` is enforced; the `updated_at >= since` comparison over rows is the producer/consumer's (ADAPTER) | timestamp comparison against rows (ADAPTER) |
| 18 | BRC-40 | idMap consistency (§Consumer Merge Behavior item 3) | known producer ID mapped to a different local ID → `IdMapConflict{}`; same mapping re-applied idempotently; new ID records first mapping | idMap for relationship-based entities (`certificateField`, `txLabelMap`, `outputTagMap`) — not modeled either way (**A6**) |
| 19 | BRC-40 | cycle completion (§Completion Condition) | exactly twelve booleans, `True` ⇔ property present and empty; all twelve `True` ⇒ complete (`Done{True{}}`); otherwise `Done{False{}}`; any other length → `BadCursor{}` | which array is "present" (the host decodes the chunk property presence) |
| 20 | BRC-40 | output-entity delta binding | the delta's `(txid, vout)` must equal the local row's exact outpoint; bounded deltas refresh `transaction_id`/`satoshis`, preserve local identity | cross-entity deltas; convergent-equality rules for other entity types (**GAP G5**); freshness arbitration (**A3**) |
| 21 | BRC-40 | host authentication | not this boundary | (ADAPTER — BRC-40 §Authentication and Authorization) |

## 2. Clause ledger

### 2.1 BRC-36 — Format for Bitcoin Outpoints (outpoints/0036.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`outpoint` (required): the canonical identifier…, form `<txid>.<vout>`" (§Canonical JSON Object) | **IMPLEMENTED (identity)** | identity = `(txid: 32 bytes, vout: U32)`; `outpoint_eq` (byte equality + U32 equality) checks the pair; the text form itself is the host's text framing (**ADAPTER**) |
| "`satoshis` (required): the number of satoshis contained in the output" | **IMPLEMENTED** | `verify_outpoint_evidence` checks the entire U64 amount against the selected transaction output; JSON and VarInt framing have separate boundaries. |
| "`lockingScript` (optional): the hex-encoded Bitcoin locking script" | **IMPLEMENTED / ADAPTER** | The optional decoded script is checked for octets and matched exactly if supplied. The adapter handles hex text framing. |
| "`tx` (required): the transaction-validity payload, encoded in Atomic BEEF format" | **IMPLEMENTED** | The evidence verifier rejects nonbytes and checks the Atomic BEEF wrapper and its inner BEEF. The BRC-37 association constructor checks record shape. |
| "The `tx` field MUST encode an Atomic BEEF whose subject transaction is the transaction identified by the `txid` component of the `outpoint`" | **IMPLEMENTED** | `verify_outpoint_evidence` requires the exact wire-order subject TXID and the claimed `vout` in the verified subject. |
| "The Atomic BEEF payload MUST contain sufficient data to validate the subject transaction according to the rules of the BEEF family" | **IMPLEMENTED / ADAPTER** | The SPV package engine requires trusted anchoring and validates unmined ancestry, value and spends under the installed policy. The caller supplies the trusted chain view. |
| "Implementations MAY derive `txid` and `vout` from this field" | **IMPLEMENTED (absence)** | the derivation boundary is the text form; we keep the pair split and check it directly |
| "BRC-36 standardizes portable output facts only… wallet-internal state… out of scope" (§Scope Boundaries) | **IMPLEMENTED (by construction)** | no spendable/change/purpose/type/spend-link/offset fields exist anywhere in this module's records except `spendable`/`change` on the BRC-38 row (a BRC-38 field, not a BRC-36 one) |
| "Historical representations are not normative: BRC-8 envelopes, `rawTx`, `inputs`, `proof`, `mapiResponses`" | **IMPLEMENTED (absence)** | no such field is representable in this module's types |
| "The binary representation… `outpoint` Byte Array; `satoshis` VarInt; `lockingScript` VarInt Length + Byte Array (or `-1`); `tx` VarInt Length + Byte Array" (§Binary Profile) | **GAP G6** | no binary codec for the BRC-36 binary profile in this bead; `-1` lockingScript encoding is unrepresentable here; the VarInt rule itself is `pkgs/primitives/compactsize.bend`'s concern |
| "The binary profile carries exactly the same semantics as the canonical JSON form" | **GAP G6** | no dual codec in this module; parity unverifiable here |
| "The `tx` field MUST be present" | **IMPLEMENTED** | `BadTxPayload{}` on empty payload; absence is unrepresentable in the typed record |
| "When other standards extend this object, preserve the semantics of the four base fields" (§Implementation) | **IMPLEMENTED (design)** | BRC-37/38/40 records here preserve the base pair/satoshis unchanged under all updates (law-tested) |

#### Atomic BEEF evidence

`verify_outpoint_evidence` returns the verified outpoint, exact satoshis and the
actual locking script. An adapter can use those facts when constructing a BRC-37
basket association. That association's shape check alone establishes no chain
evidence. The wallet supplies trust roots, finality and script policy, and obtains
current UTXO status separately.

The [compiled outpoint cases](../../conformance/fixtures/outpoint-metadata/verified_outpoint.mjs)
use the pinned genesis transaction and header from the wire fixtures, plus
independently encoded BEEF v1/v2 packages around an unmined transaction and its
PoW-anchored parent. They check exact subject, amount and output index, preserve
an omitted or empty script, and reject malformed bytes, missing raw output data,
untrusted anchoring and an invalid ancestor spend. The three BRC-36 altered
expectations exercise genesis, subject mismatch and invalid script verification.

### 2.2 BRC-37 — Basket and Custom Instructions Extension for Bitcoin Outpoints (outpoints/0037.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "`basket` (required): The basket with which the outpoint is associated" (§Specification) | **IMPLEMENTED** | `BasketAssociation.basket`; validated by BRC-46 rules (`Amounts.valid_brc46_name`); normalized via `Amounts.normalize_brc46_name` |
| "`customInstructions` (optional): Basket-defined custom instructions" | **IMPLEMENTED** | `Maybe<&2, String>`; opaque; carried unchanged by this module |
| "The `basket` field identifies the basket context in which the output is to be interpreted" | **IMPLEMENTED (binding)** | association binds basket → outpoint exactly; interpretation itself is basket-defined (**ADAPTER**, by definition of the spec) |
| "The meaning of `customInstructions`, when present, is determined by the basket named in `basket`" | **ADAPTER** | basket-defined semantics are the basket's; this module pins no semantics and invents none |
| "BRC-37 does not define a universal schema for `customInstructions`" | **IMPLEMENTED (by construction)** | no schema, no parse, no validation of contents anywhere |
| "BRC-37 does not require every basket to use `customInstructions`" | **IMPLEMENTED** | `Maybe`; absence is first-class (`None{}`) |
| "Software that does not understand that basket may still transport or store the value unchanged" | **IMPLEMENTED (transport absence)** | this module has no transport path and no code path that inspects/transforms the bytes; transport is the host's (ADAPTER) |
| "Preserve unknown `customInstructions` values unchanged when transporting or storing BRC-37 objects" (§Implementation) | **IMPLEMENTED (for this boundary) / AMBIGUITY A2** | merge semantics are explicit full-field replacement, driven by the caller; clearing requires the caller to pass `None{}`; transport-level preservation is upheld by construction (no inspection path) |
| "BRC-37 does not standardize: wallet-internal state such as `spendable` or `change`; …" (§Scope Boundaries) | **IMPLEMENTED (by construction)** | no such fields in `BasketAssociation` |
| Example guidance: `default` basket + BRC-29 JSON payload example | **AMBIGUITY A5** | illustrative only per the text; this module implements no BRC-29 schema (and must not) |
| "Software that understands a basket's semantics may interpret the corresponding `customInstructions` value" | **ADAPTER** | interpretation is the basket's concern, out of this boundary |
| "`customInstructions` … JSON-serialized object carrying payment-related context" (example) | **AMBIGUITY A5** | example-only; never pinned as a fixture |

### 2.3 BRC-38 — User Wallet Data Format (outpoints/0038.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "The canonical BRC-38 artifact is a UTF-8 JSON document serialized according to RFC 8785 JCS" (§3) | **ADAPTER** | JCS is a host-side JSON concern; not modeled, not checked |
| "The canonical unencrypted file extension SHOULD be `.brc38.json`" | **ADAPTER** | filename conventions are the host's |
| "`brc` MUST equal `38`" (§4) | **IMPLEMENTED** | `export_header`; `BadExportHeader{}` |
| "`title` MUST equal `User Wallet Data Format`" | **IMPLEMENTED** | exact string compare in `export_header` |
| "`formatVersion` MUST equal `1` for this version of the format" | **IMPLEMENTED** | `export_header`; fixture `om-export-header-bad-version`; law `bsv_plan_cat_outpoint_metadata_export_header_bad_version_fixture` |
| "`exportedAt` MUST be the UTC timestamp at which the export payload was finalized" | **ADAPTER** | finalization time is host knowledge; the §5.1 form is enforced by `valid_timestamp` but the *value* is not checked here |
| "`sourceStorage` MUST contain the exported storage's current `settings` row in portable form" | **GAP G4** | portable storage-settings row not modeled (broad export-closure scope; deliberately out of this bead's boundary) |
| "`user` MUST contain exactly one exported user row in portable form" | **GAP G4** | closure/singleton enforcement not modeled |
| "`tables` MUST contain every array listed above, even if empty" | **GAP G4** | table-presence enforcement not modeled |
| "All timestamp values MUST be exported as strings in UTC using the exact form `YYYY-MM-DDTHH:MM:SS.sssZ`" (§5.1) | **IMPLEMENTED (form)** | `valid_timestamp` enforces the exact 24-code-point form, separators and ranges; `Z` only; offsets other than `Z` cannot pass; month-specific day counts not enforced (**A4**) |
| "Offsets other than `Z` MUST NOT be used" | **IMPLEMENTED** | no offset alternative exists in the validator |
| "Fields stored … as `number[]` byte arrays MUST be exported as standard RFC 4648 base64 strings with padding. No whitespace is permitted" (§5.2) | **ADAPTER** | base64 framing and padding are the host's; binary payloads travel as opaque bytes lists here |
| "§5.3 structured JSON-in-String fields (history/notify/syncMap/errorLocal/errorOther) are exported as decoded JSON values" | **GAP G8** | decoded-JSON acceptance not modeled; these payloads are ADAPTER/DEPENDENCY territory (BRC-40 syncMap touches §6.3/§7.14) |
| "If a field is absent or undefined in the source dataset, it MUST be omitted rather than emitted as `null`" (§5.4) | **IMPLEMENTED (by construction)** | the typed records in this module cannot express `null`; absence is `None{}` |
| "§6.1/§6.2/§6.3/§6.4 export closure" (singletons, owned tables, map tables, proof tables) | **GAP G4** | closure analysis is a document-level property; cannot be established at row level; recorded as a Gap with the reason, not waved through |
| "`monitor_events` MUST NOT be included" (§6.5) | **ADAPTER** | exclusion is an exporter property; nothing in this module ever includes storage-global tables |
| §7.1 User row | **GAP G1** | not modeled; the export-singleton row is closure scope |
| §7.2 Proven Transaction (`merklePath`/`rawTx` base64, `height`, `index`, `blockHash`, `merkleRoot`) | **GAP G1** | not modeled; merkle-path checking belongs to merkle/SPV boundaries |
| §7.3 Proven Transaction Request (`status`, `attempts`, `notified`, `history`, `notify`, `rawTx`, `inputBEEF`) | **GAP G1** | not modeled |
| §7.4 Output Basket (`name`, `numberOfDesiredUTXOs`, `minimumDesiredUTXOValue`, `isDeleted`) | **GAP G1** | not modeled; basket naming rules are reused where relevant (BRC-46 via `Amounts`) |
| §7.5 Transaction (`reference`, `isOutgoing`, `status`, `version`, `lockTime`, `txid`, `inputBEEF`, `rawTx`) | **GAP G1** | not modeled |
| §7.6 Commission (`keyOffset`, `isRedeemed`, `lockingScript`) | **GAP G1** | not modeled |
| §7.7 Output (`outputId`, `userId`, `transactionId`, `basketId`, `spendable`, `change`, `vout`, `satoshis`, `txid`, `customInstructions`, `spentBy` and the rest) | **IMPLEMENTED (load-bearing subset)** | `WalletOutputRow` carries exactly `output_id`, `user_id`, `transaction_id`, `basket_id`, `spendable`, `change`, `vout`, `satoshis`, `txid`, `custom_instructions`, `spent_by`; every other field is **GAP G1** (`purpose`, `type`, `providedBy`, `outputDescription`, `sequenceNumber`, `spendingDescription`, `scriptLength`, `scriptOffset`, `lockingScript`, `senderIdentityKey`, `derivationPrefix`, `derivationSuffix`); updates under exact-outpoint binding are checked; row creation checks txid length only |
| §7.8 Output Tag / §7.9 Output Tag Map / §7.10 Transaction Label / §7.11 Transaction Label Map | **GAP G1** | not modeled |
| §7.12 Certificate / §7.13 Certificate Field | **GAP G1** | not modeled; selector validation lives with certificates boundaries |
| §7.14 Sync State (`storageIdentityKey`, `storageName`, `status`, `init`, `refNum`, `syncMap`, `when`, `satoshis`, `errorLocal`, `errorOther`) | **GAP G1/G3** | not modeled in this module; the BRC-40 cursor is modeled instead (§2.5) |
| "§8 Array Ordering … sorted ascending as follows" | **GAP G9** | ordering is an export-time host property; no ordering is enforced here |
| "§9 Relationship Integrity … every exported `transaction.userId` MUST equal `user.userId` …" | **GAP G4** | closure/relationship enforcement is document-level; cannot be established at row level |
| "If `user.activeStorage` does not equal `sourceStorage.storageIdentityKey`, the exporter MUST still preserve the exact value" (§9) | **GAP G4** | preservation of unresolved values is closure scope |
| "§10 Import Semantics … `MAY` remap numeric primary IDs … `MUST` preserve tombstones/status" | **ADAPTER** | import is a host operation; remap behavior is the host's (BRC-40 idMap is the analogous reconciliation, see §2.5) |
| "§11 Privacy and Security … `MUST` treat BRC-38 blobs as highly sensitive user data" | **ADAPTER** | handling discipline is an operational duty; no claim is made here |
| "§12 Implementation Notes … based on the Wallet Toolbox schema … `monitor_events` intentionally excluded" | **ADAPTER** | schema provenance note; no module behavior follows |

### 2.4 BRC-39 — User Wallet Data Format Encryption Extension (outpoints/0039.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "The canonical encrypted export artifact MUST be a binary file" (§3) | **ADAPTER** | file emission is the host's |
| "`.brc39` / `wallet.brc39` filename / media type `application/vnd.brc39.wallet`" (§3) | **ADAPTER** | naming/media type are the host's |
| "The inner plaintext payload MUST be a complete BRC-38 document serialized as canonical UTF-8 JSON" | **DEPENDENCY** | the wallet needs complete BRC-38 document validation in addition to the typed `export_header` and `valid_timestamp` checks |
| "Before key derivation, the user password MUST be: Unicode string; normalized to NFC; encoded as UTF-8" (§4.2) | **ADAPTER** | NFC normalization is ICU/ host work; this module performs no string normalization of secrets |
| "New BRC-39 exports MUST use Argon2id" (§4.3) | **IMPLEMENTED (enforcement in the file, not emission)** | KDF type `0x01` required (`UnsupportedKdfType{}`); the derivation itself (**ADAPTER** — port `argon2id_port_availability` returns `Unavailable{}`); `hashLength == 32` enforced; canonical defaults (iterations 7, memoryKiB 131072, parallelism 1) are within §11.1 bounds and parse successfully |
| "The canonical derived-key length is 32 bytes" (§4.3) | **IMPLEMENTED (shape)** | `hashLength == 32` enforced (`BadArgon2Params{}`) |
| "Implementations MAY use stronger Argon2id parameters within the interoperability bounds of §11.1; MUST encode the exact parameters used" (§4.3) | **IMPLEMENTED (enforcement)** | §11.1 bounds enforced on read (`Argon2ParamsOutOfBounds{}`); emission parameters are the host's (ADAPTER) |
| "The file nonce length is 32 bytes" / "The nonce MUST be generated randomly for each export" (§4.4) | **IMPLEMENTED (shape) / ADAPTER (generation)** | new exports use random 32-byte nonces; import accepts any nonzero nonce length as required by §11 |
| "The GCM authentication tag length MUST be 16 bytes" (§4.4) | **IMPLEMENTED** | `open_envelope` treats the last 16 bytes as the tag after checking the complete serialized file, including the pre-derivation header rules. |
| "Header fields are validated before decryption as specified below" (§4.5) | **IMPLEMENTED (by construction)** | `parse_envelope` is pure; no KDF/GCM path exists in this module; §11 checks run before any crypto could be (there is no crypto call) |
| "All integers in the binary file MUST be unsigned and encoded in big-endian byte order" (§5) | **IMPLEMENTED** | `be4` big-endian decode for `iterations`/`memoryKiB`; byte order checked implicitly by positional gates |
| §5 File layout (33-byte fixed header + salt + nonce + ciphertext_and_tag) | **IMPLEMENTED** | `parse_envelope` slices salt/nonce/ciphertext per header lengths; total-length check (`TruncatedEnvelope{}`) |
| "`Magic` MUST be `WDAT`" (§6.1) | **IMPLEMENTED** | `BadEnvelopeMagic{}`; §14.3 "WDAX" lane `om-envelope-bad-magic`; law `bsv_plan_cat_outpoint_metadata_envelope_bad_magic_fixture` |
| "The current format version is `1`; files with unsupported versions MUST be rejected" (§6.2) | **IMPLEMENTED** | `UnsupportedEnvelopeVersion{}` |
| "Protector type: `0x01` password-based encryption; all others reserved" (§6.3) | **IMPLEMENTED** | `UnsupportedProtector{}` |
| "Inner Format … MUST be `38`" (§6.4) | **IMPLEMENTED** | `UnsupportedInnerFormat{}` |
| "KDF Type … MUST be `0x01` (Argon2id)" / "Implementations MUST reject files whose `KDF Type` is not `0x01`" (§6.5/§9) | **IMPLEMENTED** | `UnsupportedKdfType{}` |
| "`Flags` MUST be `0x00`" (§6.6) | **IMPLEMENTED** | `BadFlags{}` |
| "All reserved bytes MUST be zero on export and MUST be ignored only if zero on import. Non-zero reserved bytes MUST cause rejection" (§6.7) | **IMPLEMENTED** | `ReservedBytesNonZero{}`; §14.3 offset-32 lane `om-envelope-reserved-nonzero` |
| "Salt Length `< 8` … rejected" (§11) | **IMPLEMENTED** | `BadSaltLength{}`; §14.3 salt-7 lane `om-envelope-salt-too-short` |
| "`Nonce Length` is zero … rejected" (§11) | **IMPLEMENTED** | `BadNonceLength{}` |
| "iterations is zero … rejected; memoryKiB is zero … rejected; parallelism is zero … rejected" (§11) | **IMPLEMENTED** | `BadArgon2Params{}` via `zero_params_gate`; §14.3 iterations-0 lane `om-envelope-iterations-zero` |
| "memoryKiB is less than 8 times parallelism (RFC 9106, Section 3.1)" (§11) | **IMPLEMENTED** | `BadArgon2Params{}` via `memory_floor_gate`; §14.3 "memoryKiB 31 with parallelism 4" lane `om-envelope-memory-below-8x-parallelism` |
| "hashLength is not 32" (§11) | **IMPLEMENTED** | `BadArgon2Params{}`; §14.3 hash-31 lane `om-envelope-hash-31` |
| "any Argon2id parameter is outside the interoperability bounds of §11.1" (§11) | **IMPLEMENTED** | `Argon2ParamsOutOfBounds{}` via `bounds_gate` |
| "iterations at most `14`, memoryKiB at most `262144` (256 MiB), and parallelism at most `4`" (§11.1) | **IMPLEMENTED** | all three enforced before key derivation (by construction, `parse_envelope` is pure); §14.3 lanes `om-envelope-iterations-out-of-bounds`, `om-envelope-memory-out-of-bounds`, `om-envelope-parallelism-out-of-bounds`; laws `bsv_plan_cat_outpoint_metadata_envelope_iterations_out_of_bounds_fixture` |
| "An exporter MUST NOT write parameters outside the interoperability bounds" (§11.1) | **ADAPTER** | emission is a host operation; not this boundary |
| "An importer MUST refuse a file whose parameters are outside the interoperability bounds, before deriving any key" (§11.1) | **IMPLEMENTED (by construction)** | `parse_envelope` performs zero key-derivation work; out-of-bounds → `Argon2ParamsOutOfBounds{}` before the KDF port is reachable |
| "An importer MUST NOT refuse a file because of parameters within the interoperability bounds" (§11.1) | **IMPLEMENTED** | within-bounds non-canonical parameters are accepted; pinned by fixture `om-envelope-in-bounds-ok` (the §14.3 "iterations 8 ⇒ authentication fails, not a pre-derivation refusal" row — our parse succeeds; the GCM failure itself is ADAPTER) |
| "AES-GCM authentication fails" (§11, reject path) | **IMPLEMENTED** | `EnvelopeCryptoFailure{AuthenticationFailed{}}` carries the rejection with no plaintext. |
| "the decrypted payload is not valid UTF-8 JSON" (§11, reject path) | **ADAPTER** | UTF-8/JSON validation of decrypted bytes is the host's |
| "the decrypted payload is not a valid BRC-38 document" (§11, reject path) | **DEPENDENCY / ADAPTER** | the predicate is the BRC-38 boundary (`export_header` + full-document validation, which is **GAP G4** for the closure rules); host wiring required |
| §7 Export Procedure (steps 1-10) | **ADAPTER** | exporter duties (random salt/nonce, KDF, GCM, emission) |
| §8 Import Procedure | **IMPLEMENTED / ADAPTER** | Bend performs steps 1–2 and 6–7. The wallet performs password acquisition, NFC, Argon2id, UTF-8/JSON and BRC-38 validation. |
| "An importer MUST NOT refuse a file because of parameters within the interoperability bounds" | **IMPLEMENTED** | see above |
| §12 Privacy and Operational Requirements (warn on weak passwords, SHOULD encourage passphrases, avoid hints) | **ADAPTER** | operational behavior; nothing here emits or displays password material |
| §13 Canonical Example Header Semantics | **IMPLEMENTED (descriptive match)** | the §13 example (`wallet.brc39`, BRC-38 payload, password protection, Argon2id, 32-byte salt, 32-byte nonce) is accepted by `parse_envelope`; pinned by `om-envelope-vector1-ok`/`-in-bounds-ok` |
| §14.1 Vector 1 | **IMPLEMENTED / ADAPTER** | The compiled fixture reconstructs the canonical 987-byte file with Node/OpenSSL and checks its published SHA-256, ciphertext prefix and tag. Bend opens it with the supplied test key. |
| §14.2 Wallet Toolbox 2.14.4 export | **IMPLEMENTED / ADAPTER** | Bend opens the exact published 987-byte file with an independently derived fixture key. The retained header fixture also replays this file. |
| §14.3 Files an importer must refuse | **IMPLEMENTED / ADAPTER** | The retained suite covers malformed headers; the compiled suite covers modified ciphertext, tag, nonce and incorrect key. Derivation using the header belongs to the caller. |
| §14.1 Vector 1 statement "an importer given either form of the password opens it" | **ADAPTER** | NFC vs NFD password handling is host ICU work; no bytes of this lane are passwords |

#### Authenticated opening evidence

The BRC-39 §14 plaintext and files are pinned at
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The
[fixture inputs](../../conformance/fixtures/outpoint-metadata/brc39_vectors.jsonl)
record the published data and public test keys. The WSL reference
`libargon2.so.1` function `argon2id_hash_raw` reproduces the first derived
key and derives the Toolbox key from its published password and file salt.
The [compiled cases](../../conformance/fixtures/outpoint-metadata/authenticated_backup.mjs)
use Node/OpenSSL to reconstruct Vector 1 and independently open the Toolbox
file. They exercise valid noncanonical salt/nonce widths, both byte domains,
the 16-byte tag boundary and authentication failures. The opener passes empty
associated data, as confirmed by both published files.

The catalog records the compiled replay and tag rejection under
BRC-39 in `planning/capability-evidence.json`.

### 2.5 BRC-40 — User Wallet Data Synchronization (outpoints/0040.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "This specification defines the following entity names: 1. provenTx … 12. provenTxReq" (§Record Model) | **IMPLEMENTED** | `sync_entity_names` pins the exact twelve, in order; `validate_offsets` enforces positional equality |
| "Each synchronized entity record MUST belong to the wallet user identified by the request `identityKey`" | **ADAPTER** | authenticity/authorization is the producer's gate (BRC-40 §Authentication and Authorization); not decidable here |
| "Each synchronized entity record … MUST include `created_at` and `updated_at`" | **GAP G10** | `created_at`/`updated_at` are not carried by this module's row type (they are the consumer's ordering witnesses; see GAP) |
| "Each synchronized entity record … MUST NOT contain `null` values" | **IMPLEMENTED (by construction)** | the typed records here cannot express `null`; host-side JSON null rejection is ADAPTER (it happens before decoding) |
| "When serialized through JSON, timestamps SHOULD use RFC 3339 / ISO 8601 date-time strings" | **IMPLEMENTED (form)** | `valid_timestamp` enforces the BRC-38 §5.1 Z-form used by the producer/consumer interop examples (`2026-04-23T12:34:56.789Z` in §Request Structure); offset forms are the host's to map |
| "The consumer MUST maintain a sync state for each pair: wallet user identity / remote producer storage identity" | **ADAPTER** | the state's *existence* and keying is the host's; `SyncCursor` is the carrier for the watermark/counts/idMap |
| "The sync state MUST include: producer `storageIdentityKey`, `storageName`, current `since` watermark, per-entity `count` offsets, per-entity `maxUpdated_at`, per-entity `idMap`" | **GAP G3** | `since` + twelve `count`s are carried (**IMPLEMENTED**); `storageIdentityKey`/`storageName`/`maxUpdated_at` are **not** carried (GAP G3 with reason) |
| "The consumer MUST treat the sync state as durable. If synchronization is interrupted, the next attempt MUST resume" | **ADAPTER** | durability is storage; not checked here |
| `fromStorageIdentityKey` MUST identify the producer; `toStorageIdentityKey` MUST identify the consumer; `identityKey` MUST identify the user | **ADAPTER** | identity fields are request-framing; not modeled |
| "`since` MUST be omitted for an initial full sync" | **IMPLEMENTED** | `SyncCursor.since == None{}` models the omission exactly |
| "`maxItems` MUST bound the total number of records returned … `maxRoughSize` MUST bound the approximate serialized size" | **ADAPTER** | chunk sizing is producer behavior; not modeled |
| "`offsets` MUST be supplied in the exact entity order defined in this specification" | **IMPLEMENTED** | `validate_offsets`; `om-offsets-ok`; law `bsv_plan_cat_outpoint_metadata_offsets_ok_fixture` |
| "If an `offsets` entry is missing, duplicated, or out of order, the producer MUST reject the request" | **IMPLEMENTED** | missing/duplicated/out-of-order all fail positional equality → `BadOffsetOrder{}`; lanes `om-offsets-reversed`, `om-offsets-missing`; law `bsv_plan_cat_outpoint_metadata_offsets_reversed_fixture` |
| Producer Behavior steps 1-7 (initialize response; conditionally include `user`; entity order; inclusive since; skip offsets; stop at maxItems/maxRoughSize; include the record that overflows; omit unattempted entities; deterministic order) | **ADAPTER** | producer-side chunk construction; this module is the validator/consumer-side boundary only |
| "If the producer begins processing an entity type in the response, it MUST include that entity property in the chunk, even if the resulting array is empty" | **ADAPTER** | response-presence framing is the producer's |
| "`undefined` / omitted: the producer did not attempt" / "`[]`: attempted, no records" / "non-empty: records to merge" | **IMPLEMENTED (semantics at the cycle gate)** | `sync_cycle_complete` folds twelve "present and empty" booleans (host supplies presence); the distinction between omitted and empty is therefore preserved rather than collapsed |
| "A sync cycle is complete only when all entity-array properties are present and each of them is empty. The presence or absence of the optional `user` record does not by itself determine completion" (§Completion Condition) | **IMPLEMENTED** | `sync_cycle_complete`; exactly twelve states required (`BadCursor{}` otherwise); all-true ⇒ complete; the `user` record plays no role |
| "The producer MUST treat `since` as an inclusive lower bound: a record matches when `updated_at >= since`" (§Inclusive `since` Semantics) | **IMPLEMENTED (form) / ADAPTER (comparison)** | the watermark's form is checked; the `>=` semantics run host-side against row timestamps |
| "Consumers MUST therefore merge records idempotently and MUST NOT treat repeated records as an error" | **ADAPTER** | idempotent merge is consumer storage behavior |
| §Consumer Merge Behavior item 1 (convergent equality rules) | **IMPLEMENTED (output entity)** | exact-outpoint binding for `output`-entity deltas (`merge_output_delta`); other entities' convergent rules are out of scope (**GAP G5**) |
| item 2 (update existing or insert) | **IMPLEMENTED (output entity) / A3** | remote-carried `transaction_id`/`satoshis` refresh the row; local identity preserved; freshness arbitration between competing remotes cannot be done at this boundary (the delta carries no timestamp) — **A3** |
| item 3 (idMap: producer-local ID → consumer-local ID) | **IMPLEMENTED** | `id_map_advance`; new IDs record first mapping; same mapping idempotent; conflicting remap → `IdMapConflict{}`; law `bsv_plan_cat_outpoint_metadata_id_map_conflict_fixture` |
| item 4 (`maxUpdated_at` per entity with the greatest observed value) | **GAP G3** | per-entity `maxUpdated_at` not carried by `SyncCursor` |
| item 5 (entity `count` increased by records received) | **ADAPTER** | the host increments; `SyncCursor.counts` carries the offsets themselves |
| "If an existing producer ID maps to a different local ID than previously recorded, synchronization MUST fail" | **IMPLEMENTED** | `IdMapConflict{}`; fixtures `om-idmap-conflict` / `om-idmap-repeat-ok` / `om-idmap-new-ok` |
| "For entity types whose identity is relationship-based … MAY omit `idMap` usage. Wallet Toolbox does this for: certificateField, txLabelMap, outputTagMap" | **AMBIGUITY A6** | neither mandated nor implemented here; recorded, not resolved |
| §Advancing Sync State — if the cycle does not complete: retain `since`, retain updated counts | **IMPLEMENTED** | `sync_cursor_advance(+cursor, False{}, cycle_max)` returns the cursor unchanged |
| §Advancing Sync State — if complete: `since` := maximum `updated_at` observed, if any; reset every entity count offset to 0 | **IMPLEMENTED** | `sync_cursor_advance(+cursor, True{}, Some{ts})` sets `since := Some{ts}` (validated against the timestamp form; invalid → `BadTimestamp{}`) and `counts := twelve zeros`; law `bsv_plan_cat_outpoint_metadata_advance_complete_with_max_fixture`; fixture `om-cursor-advance-complete-with-max` |
| "If a completed cycle produced no merged records and no new maximum timestamp, the consumer MAY leave `since` unchanged" | **IMPLEMENTED** | `sync_cursor_advance(+cursor, True{}, None{})` retains `since`, resets counts; fixture `om-cursor-advance-complete-no-max` |
| "A completed cycle … begin the next cycle from the new `since`" | **IMPLEMENTED (carrier)** | the returned cursor is the carrier; beginning the next cycle is host flow (ADAPTER) |
| §Authentication and Authorization (producer MUST only return data for the authenticated wallet identity; MUST reject cross-user sync) | **ADAPTER** | no authentication protocol is mandated; not this boundary |
| §Error Handling — "the `offsets` list is malformed or out of dependency order" | **IMPLEMENTED** | `validate_offsets` |
| §Error Handling — "required timestamps are missing or invalid" | **IMPLEMENTED (watermark)** | `sync_cursor` and `sync_cursor_advance` validate the `since`/cycle-maximum timestamps (`BadTimestamp{}`); missing markers (`None{}`) are legal initial-sync state |
| §Error Handling — "any returned entity contains `null` values" | **IMPLEMENTED (by construction) / ADAPTER** | this module's records cannot express `null`; JSON null rejection happens at the host's decoder (before these typed records exist) |
| §Error Handling — "the consumer detects a conflicting `idMap` assignment" | **IMPLEMENTED** | `IdMapConflict{}` |
| §Error Handling — "On failure, the consumer MUST preserve enough sync state to either retry safely or report the last durable state" | **ADAPTER** | failure-atomicity of storage is the host's |
| §Error Handling — "the requested `identityKey` is unknown or unauthorized" | **ADAPTER** | authorization is the producer's |
| §Interoperability Notes (getSyncChunk / processSyncChunk / syncState / syncMap correspondence) | **ADAPTER** | the Toolbox correspondence is the host's integration duty |

## 3. Laws, proofs, fixtures

Laws in `LAWS.bend` (block `bsv-plan-cat-outpoint-metadata`), proofs in
`PROOF.bend` (`{==}` against Base):

| Law | What it pins |
|---|---|
| `bsv_plan_cat_outpoint_metadata_association_ok_fixture` | BRC-37 positive record |
| `bsv_plan_cat_outpoint_metadata_association_update_matching_fixture` | exact-outpoint binding accepts a matching update and preserves the identity |
| `bsv_plan_cat_outpoint_metadata_association_update_mismatch_fixture` | different txid → `OutpointMismatch{}` |
| `bsv_plan_cat_outpoint_metadata_row_update_matching_fixture` | BRC-38 row update under binding |
| `bsv_plan_cat_outpoint_metadata_row_update_mismatch_fixture` | vout mismatch → `OutpointMismatch{}` |
| `bsv_plan_cat_outpoint_metadata_envelope_vector1_fixture` | parse of the §14.1-derived §5/§6 envelope |
| `bsv_plan_cat_outpoint_metadata_envelope_bad_magic_fixture` | §6.1 rejection |
| `bsv_plan_cat_outpoint_metadata_envelope_iterations_out_of_bounds_fixture` | §11.1 iterations > 14, pre-derivation |
| `bsv_plan_cat_outpoint_metadata_offsets_ok_fixture` | the twelve spec-order names |
| `bsv_plan_cat_outpoint_metadata_offsets_reversed_fixture` | out-of-order rejection |
| `bsv_plan_cat_outpoint_metadata_cursor_bad_since_fixture` | invalid watermark rejected |
| `bsv_plan_cat_outpoint_metadata_id_map_conflict_fixture` | §Consumer Merge item 3 conflict MUST fail |
| `bsv_plan_cat_outpoint_metadata_export_header_bad_version_fixture` | §4 formatVersion rule |
| `bsv_plan_cat_outpoint_metadata_merge_delta_mismatch_fixture` | delta vout mismatch → `OutpointMismatch{}` |
| `bsv_plan_cat_outpoint_metadata_cycle_complete_fixture` | §Completion Condition, all-twelve-empty |
| `bsv_plan_cat_outpoint_metadata_timestamp_ok_fixture` | §5.1 form accepted |
| `bsv_plan_cat_outpoint_metadata_advance_complete_with_max_fixture` | §Advancing Sync State: complete + max ⇒ since := max, counts reset |

**56/56 fixtures PASS** under the interpreter backend
(`--backend interpreter`, exit 0; `cache_hit=false`; `run_seconds≈10.6`;
`peak_rss_kb≈903,184`). Native emission **attempted** and failed with the
documented host behavior for contract runners on this host:
`error: native compilation of conformance/outpoint_metadata_contract_runner.bend failed with exit code 1 … Error: the machine stack overflowed (a deep recursion, or a literal too large to expand)`
(toolchain `bend 2.0.40`, clang present at `/usr/bin/clang`). The interpreter
backend passes; **no native evidence is claimed**. `clang_note` in the
interpreter report additionally reads "clang not found … compile evidence
deferred" — the harness's clang probe and the on-PATH clang disagree; both
facts are recorded verbatim.

| Proofs | `PROOF.bend`, block `bsv-plan-cat-outpoint-metadata` | `{==}` against Base |
| Fixture corpus | `conformance/fixtures/outpoint-metadata/contract_fixtures.jsonl` | runner `conformance/outpoint_metadata_contract_runner.bend` |
| Generator | `conformance/fixtures/outpoint-metadata/generate_contract_fixtures.py` | deterministic; provenance per lane |

Verification receipts:
- `bend pkgs/protocols/outpoint_metadata.bend --check-only` → **ALL PROOFS CHECK** (interpreter/check mode, exit 0, <1 s).
- Module check after every step; targeted law-group probes
  `bend .scratch/proof_groups/group_58_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0, ≈15 s, 22 laws) and
  `bend .scratch/proof_groups/group_59_proof.bend --check-only` → **ALL PROOFS CHECK** (exit 0, ≈1 s, 15 laws).
  Groups re-emitted after the law addition (`canonical: laws=1467 proofs=1467`).
- Runner executed directly against the pipe-delimited batch: **RESULT ok** (56/56).
- No existing law weakened or deleted; `LAWS.bend`/`PROOF.bend` only appended to (CRLF preserved).

## 4. Gap list (with reasons)

| # | Gap | Reason |
|---|-----|--------|
| G1 | BRC-38 row forms other than the outputs row's load-bearing subset (User, Proven Transaction, Proven Transaction Request, Output Basket, Transaction, Commission, Output Tag, Output Tag Map, Transaction Label, Transaction Label Map, Certificate, Certificate Field, Sync State), plus the §7.7 fields `purpose`, `type`, `providedBy`, `outputDescription`, `sequenceNumber`, `spendingDescription`, `scriptLength`, `scriptOffset`, `lockingScript`, `senderIdentityKey`, `derivationPrefix`, `derivationSuffix` | the bead pins the outpoint-binding and update boundary; a complete BRC-38 surface is a document-scale closure problem, not a row validator |
| G2 | Merging non-output entity deltas convergently (provenTx, transaction, outputBasket, …) | their convergent-equality rules differ per entity; only `output` is contractable at the row level within this bead |
| G3 | BRC-40 sync state items `storageIdentityKey`, `storageName`, per-entity `maxUpdated_at`; durability/resume semantics | the cursor models the watermark/counts/idMap; the rest of the §Sync State block is host state management, not a validator |
| G4 | BRC-38 export-closure and document-level integrity (§6 singletons/ownership/maps/proof-tables, §8 ordering, §9 relationship integrity) | document-level property; a row-level module cannot establish it; recorded, never claimed |
| G5 | BRC-40 convergent equality for non-`output` entities | per-entity identity rules differ; out of this bead's coherent boundary |
| G6 | BRC-36 binary profile (field order, `-1` lockingScript, VarInt encoding of the whole object) | no dual binary codec in this module; `CompactSize` owns the VarInt primitive; the binary profile itself is unverified here |
| G7 | BRC-36 hex `lockingScript` transport | The typed verifier checks decoded bytes. JSON and binary transport codecs are separate. |
| G8 | BRC-38 §5.3 structured JSON-in-String fields (`history`, `notify`, `syncMap`, `errorLocal`, `errorOther`) as decoded JSON values | JSON framing/validation is host-side; this module validates the typed succints only |
| G9 | §8 array ordering enforcement | export-time host property; no ordering witness is carried by any record here |
| G10 | `created_at` / `updated_at` on synchronized entity records (§Record Model) | the cursor witnesses watermark/counts/idMap; per-record timestamps ride no field in this module's records |
| G11 | Full password-to-import round trip | The wallet runs NFC and Argon2id using the same parsed file and validates the decrypted BRC-38 document before importing. Both published files pass authenticated opening in Bend. |

## 5. Ambiguities & decisions recorded

| # | Ambiguity / decision | Where recorded |
|---|---|---|
| A1 | `om-envelope-vector1-ok` covers a shortened, synthetic header/slicing example. The compiled `brc39-vector1-authenticated` case separately opens the complete file. | Retained and compiled conformance suites |
| A2 | BRC-37 customInstructions update semantics are **explicit full-field replacement**: the caller always states the new value, including `None{}` to clear. Transport-level "preserve unknown unchanged" (§Implementation) is upheld by construction (this module has no code path that inspects or transforms the bytes); "keep" is the host idiom of passing the old value back | module header (§1 row 6); `apply_association_update`; this row |
| A3 | `merge_output_delta` refreshes `transaction_id`/`satoshis` with the remote-carried values at this boundary. Freshness arbitration between competing remotes (BRC-40 §Consumer Merge item 2 and §Inclusive `since`) requires the delta's `updated_at`, which the delta does not carry here and which the cursor cannot witness per-record; the merge is therefore **remote-refresh**, documented, not silent | `merge_output_delta` doc; §2.5; this row |
| A4 | `valid_timestamp` enforces the exact form and field ranges but **not** month-specific day counts (e.g. Feb 31 passes); offsets other than `Z` cannot match; BRC-38 §5.1 allows no other offset form | `ts_windows`; §2.3; this row |
| A5 | BRC-37 example payloads (BRC-29 `default` basket, JSON-serialized derivation context) are illustrative-only in the BRC text; nothing from them is pinned as a fixture or schema | §2.2; this row |
| A6 | idMap usage for relationship-based entities (`certificateField`, `txLabelMap`, `outputTagMap`) is optional per §Consumer Merge Behavior; this module enforces `IdMapConflict{}` whenever idMap is used and models nothing about its omission | §2.5; this row |
| A7 | The cursor carries `since` + twelve counts + idMap **entries supplied per call**; it does **not** persist `storageIdentityKey`/`storageName`/per-entity `maxUpdated_at` (**GAP G3**) nor decide chunking (`maxItems`/`maxRoughSize` are producer inputs; ADAPTER) | §2.5; this row |
| A8 | The parser accepts parameters within the BRC-39 interoperability bounds. The wallet must derive with the encoded work factors so an edited valid header uses the changed key. | `om-envelope-in-bounds-ok`; §2.4 |
| A9 | The `output` delta merge preserves local `output_id`/`user_id`/`basket_id`/`change`/`spendable`/`spent_by`/`custom_instructions` unconditionally; only remote-carried linkage facts (`transaction_id`, `satoshis`) move. A caller wanting the old values keeps them | `merge_output_delta` doc; §2.5; this row |
| A10 | `vout` travels as `U32` (≤ 2^32−1 outputs per transaction, well past any in-memory record this lane checks); txid is order-sensitive byte equality; no endianness normalization is applied anywhere (BRC-36/37 identity rule; chain convention is the host's text boundary) | §1 rows 1/7; this row |
| A11 | §14.2's Wallet Toolbox artifact is pinned **byte-exactly** (extracted programmatically from the pinned BRC text; SHA-256 `6343ecc88ba3f38228e419fa1803be78a178e13f0f059537b395d9de472f6e6f` verified at fixture-authoring time). Its header matches Vector 1's canonical parameters, so `parse_envelope` accepts it without consulting any crypto path | fixture `om-envelope-vector2-ok`; §2.4; this row |

## 6. Pinned constants (fixture provenance)

| Constant | Value / source |
|---|---|
| txid identity | `01` × 32 / `02` × 32 (synthetic pinned constants; shape only) |
| vout (matching/mismatch) | 3 / 4 (synthetic; exercises the exact-index rule) |
| `satoshis` | 500 (BRC-36 example), 1234, 999 (synthetic) |
| §14.1 assembly | 33-byte header `57 44 41 54 01 01 26 01 00 20 20 00000007 00020000 01 20` ‖ 12 reserved zeros ‖ salt `00 01 … 1e 1f` ‖ nonce `20 21 … 3e 3f` ‖ ct16 `dc61…feb3` ‖ tag `7d5a…a57` — concatenated 129 bytes (all ranges published in §14.1) |
| §14.2 artifact | 987 bytes, SHA-256 `6343ecc88ba3f38228e419fa1803be78a178e13f0f059537b395d9de472f6e6f` (published in §14.2 preamble of the pinned BRC-39 text; verified programmatically) |
| Argon2id bounds | iterations ∈ [1, 14]; memoryKiB ∈ [8·parallelism, 262144]; parallelism ∈ [1, 4]; hashLength == 32 (§11, §11.1) |
| Sync entity order | provenTx, outputBasket, outputTag, txLabel, transaction, output, txLabelMap, outputTagMap, certificate, certificateField, commission, provenTxReq (§Record Model / §Request Rules) |
| Timestamp form | `YYYY-MM-DDTHH:MM:SS.sssZ` (§5.1), e.g. `2026-04-23T20:00:00.000Z` |

Backend: fixtures executed under the **interpreter** backend
(`--backend interpreter`). Native emission attempted and failed with the
host's documented stack-overflow for this toolchain (see §3); the
interpreter backend passes 56/56. Reports: `.scratch/outpoint-metadata-report.json`,
`.scratch/outpoint-metadata-native.json` (scratch, gitignored as appropriate).

## 7. Base decisions

| Decision | Effect |
|---|---|
| Reuse `Amounts.valid_brc46_name` / `normalize_brc46_name` | BRC-46 naming semantics identical to the rest of the tree; no parallel implementation |
| Two-word `U64.U64` everywhere for amounts/IDs; `U32` for vout/offsets/byte lengths | no `Nat` anywhere on magnitudes; consistent with Amounts/CompactSize |
| `parse_envelope` checks untrusted octets and validates the full header before Argon2id | The wallet derives the key using this parsed header and then calls `open_envelope` on the same bytes. |
| Ciphertext is opaque bytes, never inspected | the "encrypted bytes stay opaque" rule cannot be violated by this module; authentication stays ADAPTER |
| The exact-outpoint binding is one shared predicate (`outpoint_eq`) | one rule, three call sites (association/row/delta); updates cannot drift apart in semantics |
| `sync_cycle_complete` folds a host-supplied 12-presence vector rather than interpreting the chunk | completeness semantics stay honest: the host knows which arrays were present; we check the shape |
| `sync_cursor_advance` is a pure transition | §Advancing Sync State is decidable and law-tested without storage |
| Row updates are full-field on the listed mutable fields only | no identity field is rewritable by any update path (law-tested) |
