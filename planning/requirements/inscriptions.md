# Inscriptions — requirements ledger

Bead: `bsv-plan-cat-inscriptions` (Batch VII, worker lane).
Contract module: `pkgs/protocols/inscriptions.bend`.
Fixture suite: `conformance/fixtures/inscriptions/contract_fixtures.jsonl`
(runner: `conformance/inscriptions_contract_runner.bend`; generator:
`conformance/fixtures/inscriptions/generate_contract_fixtures.py`).
Laws: `LAWS.bend`, block `bsv-plan-cat-inscriptions`; proofs `PROOF.bend`
(`Laws.bsv_plan_cat_inscriptions_*_fixture`).

## Wave 2 runtime verification

`envelope_check` parses BRC-160 through the shared Script parser, including
PUSHDATA1/2/4 and OP_0 through OP_16 tags. It preserves unknown field payloads
in order, including tag 5, and decodes the optional parent vout as little
endian. `OrdinalValidate.verify_inscribed_output` checks the selected output
value and looks up the exact parent prevout among the mint's inputs.

`transcript_check` reconstructs the signed bytes and checks the compact
signature record. `verify_author` checks the return/metadata layout, hashes
the raw script prefix with Bitcoin Signed Message framing, recovers and
verifies the SEC key, and requires the corresponding HASH160/Base58Check
address to equal the pushed address. The compact signature header selects the
SEC encoding. Scalar256 and EcdsaLimb enforce nonzero r and s below the group
order and low-S. The result carries the verified address, key and digest.
Script execution, chain ancestry and certificates depend on the caller's
transaction and identity context.

BRC-370 delivery covers the public-reveal and targeted-grant record
checks and canonical signed-byte serialization. The grant record checks
include strict DER, bounded scalars, low-S and BIE1 framing. BRC-370 §5
owner-signature verification, recipient-side key opening and commitment
binding, and chain-linked content verification remain open.

The checked runtime suite includes the pinned BRC-217 Cases A and B, the
published signature-binding rejections, three scalar boundary rejections
and independently signed 91- and 300-byte envelopes. Cases A and B check
the exact BSM digest, recovered SEC key and signing address. The
`wrong-signed-range`, `wrong-author` and `changed-content` cases reject
in that same checked path. Transcript layout rejection remains covered
by `insc-transcript-stranded` and its closed law.
[Runtime fixture ledger](ordinal-provenance-validation.md#wave-2-checked-runtime-base-a712f26),
[Executed case and control verification](../evidence/2026-11-28-law-apply-protocols-b.md)

## Original catalog boundary

The historical baseline prose and timing below document the original
structural contract. The Wave 2 runtime section and updated clause
citations record current evidence. G6–G8 and G10 describe historical
gaps where the checked runtime now supplies the indicated result.

**Coverage statement.** This ledger records the exact named boundary for the
1Sat inscription envelope (BRC-160), the authenticated inscription output
(BRC-217) and the sealed-reveal records (BRC-370: public reveal, targeted
grant, BIE1 wrap shape). **Contract coverage is not whole-BRC conformance.**
Every normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/inscriptions.bend`
  and/or cited fixtures/laws. Scope is exactly the cited inputs; no universal
  claim.
- **DEPENDENCY** — a named module/bead owns the backing. Nothing is closed by
  this bead.
- **ADAPTER** — an external operation performed by a host (chain reads,
  script engine, wallet policy, network, UI).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated record is **never** a performed action and **never** a proven
claim: an `Envelope` is data, a `Transcript` binds the bytes it reports, a
`PublicReveal`/`Grant`/`Bie1Blob` is structure. No validator in this module
can return "verified", "authenticated" or "opening". The ECDSA recovery,
recovered-address equality, on-curve point checks, AES/ECC/HMAC/GCM
operations and the live script interpretation are typed **PORTs**
(`ecdsa_recovery_port_availability()`, `key_release_port_availability()`,
`script_engine_port_availability()`, `needed_backend_result()`) reporting
`Unavailable{}` / `MissingDependency{}`; no caller-supplied boolean stands in
for any of those operations anywhere.

## 0. Scope directives (from the bead)

Line in the sand, kept honestly throughout:

- **The envelope is data; it proves nothing about authorship or ancestry.**
  No ECDSA recovery, no address comparison, no ancestry walk, no BEEF, no
  sat ordering is implemented or sketched here — not even as "reference"
  code.
- **Three DISTINCT validators, one per named boundary.**
  1. `envelope_check` — SYNTAX (BRC-160);
  2. `transcript_check` — AUTHENTICITY (BRC-217);
  3. `reveal_public_check` / `grant_check` / `wrap_shape` — KEY RELEASE
     (BRC-370).
  They share types only (`PublicReveal`, `Grant`, …); each reports its own
  failure family (`InscriptionError` SYNTAX/AUTHENTICITY/KEY RELEASE). An
  error common to all three families is `MissingDependency{}`.
- **Preserve content bytes verbatim.** The content body (`Envelope.content`),
  unknown fields (`Envelope.unknown_fields`, verbatim, in occurrence order),
  and the wire bytes of every pinned record are compared byte-exactly or not
  at all. Nothing is re-encoded, normalized or "repaired".
- **Preserve defined encodings.** The canonical-JSON signed range of BRC-370
  §4.3 is emitted by `canonical_grant_bytes` and byte-compared against the
  pinned Case B vector (law `bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture`);
  the Bitcoin Signed Message framing of BRC-217 §4.3 is emitted by
  `signed_message_hash`/`bsm_preimage` and pinned against both pinned Case A
  and Case B digests (laws `bsv_plan_cat_inscriptions_signed_range_digest_fixture`,
  `bsv_plan_cat_inscriptions_case_b_signed_range_digest_fixture`).

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-160 | Envelope grammar | OP_FALSE OP_IF `<"ord">` field/value* OP_ENDIF over the instruction stream; tag SmallInt OP_0..OP_16 or single-byte-push aliases `01 00`/`01 01`; exactly one push per value; field 0 terminates; unknown fields preserved verbatim; field values last-wins; content type present, valid UTF-8 and non-empty; content MAY be empty; parent (field 3) 32/36 bytes (txid+vout LE) | content authenticity (never claimed); ancestry/origin (out of scope); MAP meaning (GAP) |
| 2 | BRC-217 | Authenticated output | structural parse; at most one bare `OP_RETURN`; `OP_FALSE OP_RETURN` rejected (R15); author section located from the END (selector `-1`, 65-byte recoverable signature, `BITCOIN_ECDSA`, signing address, AIP prefix) — never by AIP-prefix scan; pushes after the `OP_RETURN` only; signed range reconstructed as the output-script bytes before the delimiter (the pipe push, or the AIP-prefix push when there is no pipe), including the `0x6a` byte; signature record checks: header `0x1b..0x22`, `r,s ∈ [1,n-1]`, `s ≤ n/2` (low-s); AIP-prefix position enforced (the generic-AIP order is rejected); the BSM digest of the reconstructed range | the checked recovery and address binding are evidenced separately above; Script interpretation (R4) belongs to the caller; `verify_inscribed_output` checks the one-satoshi amount (R18) |
| 3 | BRC-370 | Public reveal | OP_FALSE OP_RETURN `<PUSH "TKORV1"> <PUSH script_id:32> <PUSH data_key:32> <PUSH outpoint ASCII>` and **nothing further**; each push a direct push (minimal by construction); tag exactly `TKORV1`; outpoint matches `^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$` (≤ 10 vout digits) | matching to a specific sealed ordinal (needs chain, §5.1 — PORT/GAP); commitment/GCM checks (PORT) |
| 4 | BRC-370 | Targeted grant | field-by-field checks in a fixed order (magic, v, ts, script_id, outpoint, recipient, key_commitment, owner, sig, wrap) before any signature processing (§4.2); magic exactly `TKRG1`; `v` exactly integer 1; ts plain integer string, no leading zeros; script_id/key_commitment 64 lowercase hex (32 bytes); outpoint regex; owner/recipient 33-byte compressed SEC shape (02/03 prefix) — **not** on-curve (PORT); sig is DER-framed (`0x30 len 0x02 r_len r 0x02 s_len s`, len 8..72, r_len/s_len 1..33); every string within a sane 1024-byte bound | the ECDSA verification of `sig` (§4.3 — PORT); opening `wrap` (AES/ECDH/HMAC/CBC — PORT); on-curve checks (PORT); the commit-to-ordinal match at chain outpoint (§5.2 — GAP/DEPENDENCY) |
| 5 | BRC-370 | Canonical signed range | `canonical_grant_bytes` emits `domain || 0x00 || canonical(JSON(signed_fields))` byte-exactly, code-point-sorted keys, no whitespace, minimal RFC 8259 escapes (mandatory only), ts as a raw integer string, v as the integer 1; byte-compared against the pinned Case B vector (474 bytes) — law `bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture` | signature verification itself (PORT) |
| 6 | BRC-370 | BIE1 wrap | base64 (RFC 4648, padded) decode; first 4 bytes `BIE1`; ephemeral exactly 33 bytes; ciphertext ≥ 16 bytes and a multiple of 16 (bounded `ge48_and_mod16`); MAC exactly 32 bytes | opening the wrap, unwrapping the envelope, AEAD tag check (PORT) |

## 2. Clause ledger

### 2.1 BRC-160 — Inscription Envelopes (tokens/0160.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| "An inscription is an `ord` envelope inside an output script" worked example `OP_FALSE OP_IF PUSH("ord") OP_1 PUSH("text/plain") OP_0 PUSH("hello ordinal") OP_ENDIF` | **IMPLEMENTED** | `envelope_check`; fixture `insc-envelope-ok`; law `bsv_plan_cat_inscriptions_envelope_case_a_fixture` |
| Field 0 (`content body`) ends the field list; followed by OP_ENDIF; MAY be empty | **IMPLEMENTED** | `envelope.walk.content_ok`/`content_end`; `BadEnvelopeContent{}` when absent (field-0-must terminate rule); law/`insc-envelope-missing-content-type` covers the sibling rule |
| Field 1 (`content type`) "MUST when creating inscriptions" — MIME, UTF-8 | **IMPLEMENTED (strict)** | absent/empty/invalid-UTF-8 → `BadContentType{}`; creation-side requirement enforced as contract fail-closed (see AMBIGUITY A6); fixture `insc-envelope-missing-content-type`; law `bsv_plan_cat_inscriptions_envelope_missing_content_type_fixture` |
| Field 3 (`parent`) — 36 bytes txid+vout LE (preferred) or 32 bytes (txid, vout 0); the child's parent binding | **IMPLEMENTED** | `parent_outpoint`/`parent_outpoint.go`; fixture `insc-envelope-parent-36-ok`; vout consumed as bytes (no number conversion) |
| Tag aliases: single-byte push of `0x00`/`0x01` ≡ OP_0/OP_1 | **IMPLEMENTED** | `field_tag` alias path (DirectPush of exactly one byte); fixture `insc-envelope-alias-tags-ok` |
| "a field MAY appear more than once ... the last occurrence wins" | **IMPLEMENTED** | `resolve.go` last-wins; order of unknown fields preserved verbatim |
| "Unknown fields ... Conforming 1Sat readers MAY ignore unknown fields" — "Additional field/value pairs MAY appear before the body" | **IMPLEMENTED** | preserved verbatim in `Envelope.unknown_fields` (never dropped, never reordered) |
| "A field value or content body MUST be a single push" | **IMPLEMENTED** | one push per value enforced (`BadFieldTag{}` otherwise); never concatenation |
| "BSV does not impose the historical 520-byte push cap" | **CONTEXT** | no 520 cap applied anywhere; length only via the parser limits |
| "Placement in the script ... The envelope sits in the output locking script" (any position incl. after covenant) | **AMBIGUITY A2** | placement accepted anywhere on the script (no positional must pinned for readers); recorded, not resolved by silence |
| "the spend condition MAY be any locking script" (valid 1Sat inscription = 1 sat + envelope) | **DEPENDENCY** | value is the transaction layer's duty (BRC-159/R18); script engine for R4 |
| "Valid 1Sat inscription ... `satoshis === 1`" | **DEPENDENCY** | value absent here (NUMERIC CONTRACT: this module carries no satoshi arithmetic) |
| "Same-transaction spend (proof): If field 3 is set, the parent outpoint MUST appear as an input" | **DEPENDENCY/GAP G6** | requires the transaction view; graph validator/transaction bead; not implemented, not modeled beyond typed records |
| "Inscriptions ... identified by the outpoint of the output" (outpoint id) | **DEPENDENCY/ADAPTER** | inscription id = outpoint string; normalization is the BRC-159 text-outpoint layer (ordinal-provenance bead), not this module |
| MAP metadata (`app`/`type=ord`/`name`) `or any MAP after OP_RETURN` | **GAP G9** | opaque bytes to this module; reading MAP is the application layer's role |

### 2.2 BRC-217 — Authenticated 1Sat Inscription (tokens/0217.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| §2: bare `OP_RETURN` only; `OP_FALSE OP_RETURN` strands the satoshi | **IMPLEMENTED** | `transcript.scan`; stranded → `StrandedReturn{}`; fixture `insc-transcript-stranded`; law `bsv_plan_cat_inscriptions_transcript_stranded_fixture` |
| §2.2 / R2: at most one `OP_RETURN`; a second `OP_RETURN` is unreachable after Genesis | **IMPLEMENTED (fail-closed)** | multiple `OP_RETURN` → `StrandedReturn{}` (fail-closed extension, see AMBIGUITY A7) |
| §4.1: author section is `[ PUSH("|") ] PUSH(AIP-prefix) PUSH(address) PUSH("BITCOIN_ECDSA") PUSH(signature) PUSH("-1")` in that order | **IMPLEMENTED** | `transcript.author.*` walks from the END; fixture `insc-transcript-case-a-ok` passes |
| §4.1 R8: signing address is pushed BEFORE the algorithm name (1Sat order, reverse of generic AIP) | **IMPLEMENTED** | field order enforced; reversed (generic-AIP) order → rejected. Fixture `insc-transcript-reversed-order` (expected `BadAlgorithm{}`: read from the end, the bytes in the algorithm position are the address, not `BITCOIN_ECDSA`); the BRC's own description of the failure is from the front (the address slot reads `BITCOIN_ECDSA`) — both fail closed; the recorded code is the module's error |
| §4.1 / R9: signature is 65 raw bytes, header byte `27 + recid + (4 if compressed)`, in `0x1b..0x22` | **IMPLEMENTED** | `sig_shape`; 65-byte length enforced (`BadSignatureBytes{}`); header byte in `0x1b..0x22` enforced (`BadSignatureHeader{}`) |
| §4.1 / R10: selector is exactly ASCII `-1`, not a numeric encoding | **IMPLEMENTED** | `BadSelector{}` (fail-closed; a non-`-1` selector denotes no defined signed range); fixture `insc-transcript-bad-selector` |
| §4.1: `PUSH("|")` present iff a prior section is present (R7, builder rule) | **AMBIGUITY A4** | pipe placement is a builder rule; the verifier does not reject on pipe placement; delimiter is the pipe iff immediately before the AIP prefix, else the prefix itself (R12); a pipe with no prior pushes is accepted with `metadata_pushes = 0` and the signed range ending at that pipe. Documented, not a rejection |
| §4.2 / R12: signed range = raw output-script bytes before the delimiter; includes the `0x6a`; excludes the pipe and author pushes | **IMPLEMENTED** | `signed_range`; the author-section delimiter is taken from structural position (never by AIP-prefix scan — R17); Case A (125-byte range) and Case B (60-byte range) are pinned by native `auth-brc217-case-a` / `auth-brc217-case-b` and the retained Case A transcript and full-script SHA-256 laws |
| §4.2: "when a metadata section is present, the author section begins at the leading pipe push" / with no pipe: signed range = lock+envelope+`0x6a` (+metadata) | **IMPLEMENTED** | Case A (pipe) and Case B (no metadata, no pipe) both reconstruct expected ranges; the with-metadata-without-pipe path computes the same (delimiter = prefix; metadata included); accepted, per R12 |
| §4.3: Bitcoin Signed Message preimage `VARINT(len(magic)) || magic || VARINT(len(M)) || M`, magic = 24 ASCII bytes `Bitcoin Signed Message:\n` | **IMPLEMENTED** | `bsm_preimage` (VARINT: 1-byte below `0xfd`, `0xfd`+2 LE, `0xfe`+4; 8-byte form not needed below 2⁶⁴); `signed_message_hash` = double-SHA256; native `auth-brc217-case-a` and `auth-brc217-case-b` pin the Case A digest `6770f94345cd6ef1166d86156bcdb3d3c709b813603abbe889fa2315f2f875dd` and the Case B digest `98cf3bf18ab3c60b95908eb1bc52812bc0c6c9f82facaae38126b298e7137fa1` |
| §4.3: signature low-`s` (R13/R17), `r,s ∈ [1, n-1]`, header in `0x1b..0x22` (R17: fail closed) | **IMPLEMENTED** | `sig_rs_ok` (`r,s` non-zero, `< n`, `s ≤ n/2`); `BadSignatureLowS{}`; compare against secp256k1 `n` and `n/2` held as 32-byte big-endian literals (`secp_n`, `secp_n_half`) |
| §4.3 / R17: locate the author section by structural position, never by AIP-prefix scan | **IMPLEMENTED** | the author section is read from the end of the pushes after the `OP_RETURN`; the AIP prefix string is accepted only at its structural position |
| §4.4: divergence from generic Bitcom AIP (1Sat order; raw-script signed range; selector `-1`) | **IMPLEMENTED** | the module implements the 1Sat convention exclusively (R14 verifier reads in 1Sat order) |
| §4.5: inscription binds the content; signature proves the holder of one identity key produced the output | **CONTEXT** | a validated record never expresses "who"; binding is reported structurally, never as identity |
| §5 step 6 / R17: recover the public key, derive the base58check address, require equality with the pushed signing address | **IMPLEMENTED** | `verify_author` recovers and verifies a SEC key and compares its Base58Check address. Native `auth-brc217-case-a`, `auth-brc217-case-b` and `wrong-author`. |
| §5: "A verifier MUST report the signing address as the identity the output binds" | **IMPLEMENTED / ADAPTER** | `VerifiedAuthor` reports the bound address. The host presents it and supplies any external identity context. |
| §5 step 6 / R17: "rejecting if recovery has no solution or yields the identity point" | **IMPLEMENTED** | The checked recovery and verification path returns typed failures. Transcript parsing has its own typed result. |
| R3: a builder MUST use a bare `OP_RETURN`; R4: lock/envelope leave a single true stack item; R18: authenticated output value exactly 1 satoshi | **DEPENDENCY / ADAPTER** | builder-side rules; the transaction-layer check is in `verify_inscribed_output`; stack rule needs the script engine (`script_engine_port_availability()` → `Unavailable{}`) |
| R14: "MUST read the fields in 1Sat order and validate by public-key recovery against the signing address" — reading implemented; validating via recovery | **IMPLEMENTED** | `transcript_check` checks field ordering and `verify_author` recovers the author. The contract suite exercises format rejection and native `wrong-signed-range`, `wrong-author` and `changed-content` exercise the checked author path. |
| R16: minimal pushes throughout the signed range (builder-side) | **AMBIGUITY A5** | counted (`Transcript.nonminimal_pushes`), never enforced; matches the reader rule (count, do not reject) |
| §6 summary R6: metadata placed immediately after the `OP_RETURN` with no leading pipe | **IMPLEMENTED** | the pushes are consumed in order; the pipe, when present, is the delimiter and is not part of the signed range (Case A) |

### 2.3 BRC-370 — Sealed 1Sat Ordinal Reveal (tokens/0370.md)

#### 2.3.1 Public reveal (§3)

| Clause (source) | Status | Where / note |
|---|---|---|
| §3.1 `OP_FALSE OP_RETURN <push "TKORV1"> <push script_id> <push data_key> <push outpoint>` and nothing further | **IMPLEMENTED** | `reveal_public_check`; fixture `insc-reveal-public-ok`; law `bsv_plan_cat_inscriptions_reveal_public_case_a_fixture` |
| §3.2: output carries zero satoshis; provably unspendable | **DEPENDENCY** | zero value is the transaction layer's duty; not modeled here |
| §3.3: `script_id` MUST equal SHA-256 of the sealed ordinal's inscription output script; `data_key` MUST be the ordinal's reveal key; `outpoint` MUST be the genesis outpoint | **GAP G5** | chain read and re-hash are the indexer/graph beads' duty; this module checks only shape |
| §3.4 (MUST): parse accepts only the exact elements of §3.1; exactly four pushes; tag `TKORV1`; pushes 2 and 3 exactly 32 bytes; fourth a well-formed ASCII outpoint matching `^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$`; **each a minimal push**; no trailing data | **IMPLEMENTED** | `reveal_public_check` (direct-push opcodes enforced: `0x06` tag, `0x20` pushes, `h < 76` outpoint direct push — minimal by construction); outpoint regex enforced including the ≤ 10 digit vout; no trailing data (`BadPublicReveal{}`); trailing rejection fixture `insc-reveal-public-trailing`; outpoint regex fixture `insc-reveal-public-bad-outpoint`; wrong tag → `BadPublicReveal{}`; wrong script_id/data_key length → `BadScriptId{}`/`BadDataKey{}` |

#### 2.3.2 Targeted grant (§4)

| Clause (source) | Status | Where / note |
|---|---|---|
| §4.1: grant fields `magic`, `v`, `script_id`, `outpoint`, `owner`, `recipient`, `key_commitment`, `ts`, `sig`, `wrap` | **IMPLEMENTED** | `Grant`/`GrantFields` typed records |
| §4.2 (MUST reject, before any signature processing): magic exactly `"TKRG1"`; `v` == integer 1; `ts` is an integer (plain decimal); `script_id`, `outpoint`, `recipient`, `key_commitment`, `owner`, `sig`, `wrap` are JSON strings; `owner`/`recipient` valid 33-byte compressed keys **on the curve**; `key_commitment` decodes to 32 bytes; `outpoint` matches regex; each string within a sane length bound | **IMPLEMENTED except on-curve** | check order fixed: `grant_check.bounded` (length bound 1024 per string) → magic (`BadGrantMagic{}`, checked FIRST) → v (`BadGrantVersion{}`) → ts (`BadGrantTimestamp{}`, canonical integer, no leading zeros) → script_id (`BadGrantHex{}`) → outpoint (`BadOutpointText{}`) → recipient (`BadRecipientKey{}`) → key_commitment (`BadGrantHex{}`) → owner (`BadOwnerKey{}`) → sig (`BadGrantSignature{}`, DER framing) → wrap (`BadWrapEncoding{}`); fixtures `insc-grant-case-b-ok` / `-bad-magic` / `-bad-ts`; law `bsv_plan_cat_inscriptions_grant_case_b_fixture`; on-curve is **PORT** (`key_release_port_availability()`) |
| §4.2: non-string `ts`/`v` ("a grant in which any binding field is a non-string value ... is malformed") | **IMPLEMENTED** | `GrantFields` carries ts as a string and v as U32 by type; a non-string `ts` cannot be constructed here; `ts` re-emitted verbatim in canonical form |
| §4.3: signed range is the fixed closed tuple of eight fields, reconstructed from the parsed grant; `D = sealed-ordinal-reveal-grant-v1`, `0x00` separator, `canonical(x)` deterministic JSON (sorted keys, no whitespace, integers only, mandatory RFC 8259 escapes only, non-ASCII as literal UTF-8, no duplicate keys); the signature covers `SHA-256` of those bytes | **IMPLEMENTED (emission only)** | `canonical_grant_bytes`; the Case B pinned signed bytes (474 B) are reproduced byte-exactly — law `bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture`; domain precedes `0x00`; sorted order `key_commitment, magic, outpoint, owner, recipient, script_id, ts, v`; `ts` emitted as a raw integer string, `v` as `1` |
| §4.3: ECDSA over secp256k1 by the owner's identity key, RFC 6979 nonce, low-S, DER encoded | **PARTIAL** | Strict DER, bounded scalars and low-S are checked. Owner-signature cryptographic verification remains open. |
| §4.4: `wrap` is base64 of `"BIE1" || E || C || M`; `C` is AES-128-CBC under the ECDH-derived `key_e`; `M` is HMAC-SHA256(key_m, "BIE1" || E || C); ephemeral exactly 33 bytes; C ≥ 16 and a multiple of 16; M exactly 32 bytes | **IMPLEMENTED (shape only)** | `wrap_shape` (base64 → blob; tag `BIE1`; `ephemeral` 33; `ciphertext` ≥ 16, multiple of 16 (`ge48_and_mod16`); `mac` 32); fixtures `insc-wrap-case-c-ok` (the Case C pinned wrap `QklFMQPG0+/I4...` decodes to 229 bytes: tag/33/160/32) and `insc-wrap-bad-prefix` (synthetic `WElF...` blob → `BadWrapEncoding{}`); laws `bsv_plan_cat_inscriptions_wrap_case_c_fixture`; opening is **PORT** |
| §4.5: a sealed ordinal carries no author section | **CONTEXT/DEPENDENCY** | out of scope for this module; the inscriptions lane's BRC-217 validators are siblings, not dependencies |
| §5.2: reject the grant unless §4.2 holds; verify `sig` against `owner`; open `wrap` with the recipient key; commitment compare; read the output at `outpoint` from the chain; SHA-256 of that script == `script_id`; parse the inscription; AES-GCM decrypt; verify tag | **GAP G4/G5/PORT** | verification and opening are the crypto backend and the chain reader; this module performs the §4.2 gate and the shape checks only |

#### 2.3.3 Sealing (§2)

| Clause (source) | Status | Where / note |
|---|---|---|
| §2.1: reveal key is a fresh BRC-369 content key; MUST NOT be derived from identity keys; not reused | **ADAPTER** | sealing-side duty; out of scope |
| §2.2: sealed field is `nonce || gcm_ciphertext || tag || key_commitment`, commitment = `SHA-256("metanet keyed content commitment v1" || k)` | **DEPENDENCY** | the commitment blinding is BRC-369 reuse (tokens/0369.md); not this bead |
| §2.4: no fingerprinting cleartext metadata | **CONTEXT** | out of scope |

### 2.4 Cross-cutting

| Clause (source) | Status | Where / note |
|---|---|---|
| NUMERIC CONTRACT | **IMPLEMENTED** | byte counts as Nat; satoshis absent; outpoint vout is a string boundary with a ≤ 10-digit bound (AMBIGUITY A9); the U32 boundary is not exceeded in indexing |
| Effects via typed ports | **IMPLEMENTED** | `ecdsa_recovery_port_availability()`, `key_release_port_availability()`, `script_engine_port_availability()`, `needed_backend_result()` → `Unavailable{}`/`MissingDependency{}`; laws `bsv_plan_cat_inscriptions_ecdsa_recovery_port_fixture`, `bsv_plan_cat_inscriptions_key_release_port_fixture`; never a caller boolean |

## 3. Pinned constants and test vectors (provenance)

Byte-level cross-checks are recorded here; all were re-derived from the BRC
texts and from the pinned hex using `python3 -c hashlib` against the local
pinned texts (`ReferenceRepos/BRCs/tokens/0217.md`, `ReferenceRepos/BRCs/tokens/0370.md`).

- BRC-217 **Case A** (authenticated output, metadata + author section):
  full output script **280 bytes**;
  SHA-256(full script) = `846278345f60241bda23d9ce7d4a0d294ff7137b0c41cffe4e63b150f6a6883c`
  (matches the BRC's published digest; native fixture `inscriptions-brc217-case-a-output-sha256` in `conformance/fixtures/crypto/fixtures.jsonl`);
  signed range **125 bytes** (lock 25 + envelope 34 + `0x6a` + 65-byte metadata section);
  BSM digest of the signed range = `6770f94345cd6ef1166d86156bcdb3d3c709b813603abbe889fa2315f2f875dd`
  (native fixture `auth-brc217-case-a`);
  65-byte signature (header `0x20`): `20213c2d32b58eb3a2c2813cb909dbd5c66b30877ef8862880304ee8bb3eb7aab76274204b7c0b508ff02aacd26eb1fdfd3e258afc5aa4e41c347be4e73728077e`;
  metadata section: **8 data pushes** (`1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5`, `SET`, `app`, `app`, `type`, `ord`, `name`, `One`) — `Transcript.metadata_pushes == 8n`;
  AIP prefix `15PciHG22SNLQJXMoSUaWVi7WSqc7hCfva`; address `1Che5twEjMQZf4hejsrZ8gkp6SGGTMhXpB`.
- BRC-217 **Case B** (no metadata): full output script **213 bytes**;
  SHA-256(full script) = `62b27c3f0d561070afd76b5d1780d5e42cf5aa4594c681944e331f251766b53a`
  (native fixture `inscriptions-brc217-case-b-output-sha256` in `conformance/fixtures/crypto/fixtures.jsonl`);
  signed range **60 bytes** (ends at the `0x6a`);
  BSM digest of the signed range = `98cf3bf18ab3c60b95908eb1bc52812bc0c6c9f82facaae38126b298e7137fa1`
  (native fixture `auth-brc217-case-b`).
- BRC-370 **Case A** (public reveal): full output is the 142-byte reveal script used in fixture `insc-reveal-public-ok` (byte vector in the runner, literals in laws).
- BRC-370 **Case B** (grant signature): the 474-byte signed bytes `D || 0x00 || canonical(signed_fields)`;
  the pinned DER signature `30440220798faf...1f0f`;
  canonical emission reproduced byte-exactly — law `bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture`.
- BRC-370 **Case C** (wrap): the pinned wrap string
  `QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA==`
  decodes to 229 bytes (`BIE1` || 33 || 160 || 32) — law `bsv_plan_cat_inscriptions_wrap_case_c_fixture`.
- The Case B signed-range tuple in the BRC pins `outpoint` as `ab`×32+`:0`
  (64 lowercase hex; regex-valid). The grant Case B lane and the signed-range
  law both use that form; the signed-range bytes reproduced by the
  canonical-bytes law are the BRC's pinned bytes verbatim.

Provenance cross-checks were run offline with `python3 -c hashlib` against
the pinned hex strings in `ReferenceRepos/BRCs/tokens/0217.md` and
`ReferenceRepos/BRCs/tokens/0370.md` (byte equality, not spot sampling):
SHA-256 of both full scripts, both BSM digests, the 474-byte canonical
signed range, and the 229-byte Case C wrap blob. The constants are inlined
in `conformance/inscriptions_contract_runner.bend` (byte vectors) and in
`LAWS.bend` (law vectors); the generator header documents every constant
and its source clause.

## 4. Ambiguities

- **A1 — Role split (builder vs verifier).** The BRCs distinguish builder RULES (R2/R3/R6/R7/R16, BRC-370 §4.2 magic order is verifier-side) from verifier RULES (R12/R14/R15/R17, §3.4, §5.2). This module implements the verifier-side boundary. Where a builder rule is not a verifier rule, the module does not invent a rejection (e.g. pipe placement, A4); where the BRC fails closed on the verifier side, this module fails closed too (R15, R17 record checks).
- **A2 — Envelope placement relative to the lock.** The BRC shows envelopes before, after, or inside covenants; nothing pins a positional constraint for readers. Accepted anywhere on the output script. Recorded; not resolved by silence.
- **A3 — Canonical decimal.** Used for the outpoint vout (BRC-370 §1 `^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$`) and the grant ts (§4.2 "ts is an integer"): no leading zeros except the single `0`; ≥ 1 digit; ≤ 10 digits (vout) / no explicit bound (ts, bounded only by the 1024-byte string cap). Applied by `is_canonical_integer`/`out_tail`.
- **A4 — A pipe with no prior pushes.** R7 is a builder rule; §4.2/R12 define the delimiter unconditionally. A pipe immediately before the author section is the delimiter even with zero prior pushes; `metadata_pushes = 0`; signed range = bytes before the pipe. **Not rejected.** A rejection here would be an invented verifier duty.
- **A5 — Minimal pushes are counted, never enforced**, in the envelope and the authenticated transcript (`Transcript.nonminimal_pushes`, `Envelope.nonminimal_pushes`), mirroring the reader rule (count, report, do not fail). BRC-370 §3.4 is different: pushes there MUST be minimal and are enforced by construction (direct-push opcodes enforced literally).
- **A6 — Content type required (strict).** BRC-160 §Fields marks the content type "MUST when creating inscriptions". This contract fail-closes on its absence (`BadContentType{}`) rather than accept a reader-parseable-but-creation-invalid envelope. A pure reader could accept; recorded as contract strictness, not as a BRC verifier mandate.
- **A7 — Multiple top-level `OP_RETURN`s.** Rejected (`StrandedReturn{}`). Not a BRC verifier mandate; recorded as a fail-closed extension grounded in R2's rationale (a top-level `OP_RETURN` ends evaluation, so sections after it are unreadable).
- **A8 — Unknown envelope fields preserved verbatim** and never interpreted (e.g. an unknown tag is kept as raw bytes in `unknown_fields`); last-wins resolution applies only to known fields (1, 0, 3).
- **A9 — vout bound.** The outpoint regex allows up to 10 digits; enforced (`Nat.is_le(n, 10n)`). No numeric conversion is applied to the vout anywhere (string boundary by design).
- **A10 — `ts` in the signed range is a raw integer**, emitted verbatim (as carried as a string), never round-tripped through a number; `v` is the integer `1`. A grant whose ts carries leading zeros is rejected by §4.2/A3 before signature processing.
- **A11 — Signing address shape.** Base58 shape only (`addr_shape`): 33/34 ASCII bytes, leading `1`, base58 alphabet. No checksum validation (GAP/PORT); the address is bound to a key only after §5 step 6 (PORT).
- **A12 — Reversed (generic-AIP) order rejection position.** The reversed order is detected from the END: the bytes in the algorithm position are the address (≠ `BITCOIN_ECDSA`), so the module rejects with `BadAlgorithm{}`. The BRC describes the same defect from the front (the address slot reads `BITCOIN_ECDSA`). Either position fails closed; the recorded error is `BadAlgorithm{}`.

## 5. Historical gaps and current status

- **G1** — R4 (stack single-true) and script interpretation: script engine. Not implemented; not modeled beyond the typed port.
- **G2** — On-curve validation of `owner`/`recipient` (BRC-370 §4.2): crypto port.
- **G3** — Signature verification of the grant (`sig` over SHA-256 of the canonical bytes, §4.3): crypto port. This module cannot distinguish owner-signed from synthetic grants.
- **G4** — Opening `wrap` (ECDH/HMAC-SHA256/AES-128-CBC, §4.4): crypto port.
- **G5** — `script_id` recompute at the chain outpoint; matching published reveals; the BRC-369 commitment check; AES-256-GCM decrypt; GCM tag verify (§5.1/§5.2): chain read + crypto port.
- **G6** — BRC-160 "Same-transaction spend (proof)": the parent outpoint must appear as an input of the child mint. Now checked against the supplied mint inputs by `verify_inscribed_output`.
- **G7** — R18: the authenticated output's value is exactly 1 satoshi. Now checked by `verify_inscribed_output`.
- **G8** — BSM signature verification/recovery and recovered-address equality (BRC-217 §5 steps 5–6): now checked by `verify_author`.
- **G9** — MAP interpretation: out of scope; metadata bytes are opaque.
- **G10** — The compact signature-record checks remain in `transcript_check`. The checked signature verification result is available through `verify_author`.
- **G11** — Content autenticity/ancestry for BRC-160 inscriptions: never claimed by any shape check.

## 6. Laws and fixtures

Retained laws (`LAWS.bend`, block `bsv-plan-cat-inscriptions`; proofs `PROOF.bend`) and checked replacement fixtures:

| Law | Pin |
|---|---|
| `bsv_plan_cat_inscriptions_envelope_case_a_fixture` | BRC-160 worked example parses to the `Envelope` record (typed, byte-exact content/type/parent) |
| `bsv_plan_cat_inscriptions_envelope_missing_content_type_fixture` | field-1 absence → `BadContentType{}` |
| `bsv_plan_cat_inscriptions_transcript_case_a_fixture` | BRC-217 Case A parses to `Transcript{signed_range, address, signature, has_pipe=True, metadata_pushes=8n, nonminimal_pushes=0n}` |
| `bsv_plan_cat_inscriptions_transcript_stranded_fixture` | `OP_FALSE OP_RETURN` → `StrandedReturn{}` (R15) |
| `auth-brc217-case-a` (native fixture) | Case A signed range → BSM digest `6770f943…` |
| `inscriptions-brc217-case-a-output-sha256` (native fixture) | Case A full script (280 B) SHA-256 = `84627834…` (vector provenance, `conformance/fixtures/crypto/fixtures.jsonl`) |
| `inscriptions-brc217-case-b-output-sha256` (native fixture) | Case B full script (213 B) SHA-256 = `62b27c3f…` (vector provenance, `conformance/fixtures/crypto/fixtures.jsonl`) |
| `auth-brc217-case-b` (native fixture) | Case B signed range → BSM digest `98cf3bf1…` |
| `bsv_plan_cat_inscriptions_reveal_public_case_a_fixture` | BRC-370 Case A reveal parses to `PublicReveal{script_id, data_key, outpoint}` |
| `bsv_plan_cat_inscriptions_grant_case_b_fixture` | §4.2 gate passes on the synthetic-but-regex-valid Case B grant |
| `bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture` | canonical signed bytes (474 B) reproduced byte-exactly (Case B) |
| `bsv_plan_cat_inscriptions_wrap_case_c_fixture` | Case C wrap decodes to `Bie1Blob{ephemeral, ciphertext, mac}` with the pinned bytes |
| `auth-brc217-case-a`, `auth-brc217-case-b` and checked rejection cases (native fixtures) | Recovered SEC key, bound address and digest, with typed rejection for changes to the signed range, author or content |
| `bsv_plan_cat_inscriptions_key_release_port_fixture` | `key_release_port_availability() == Unavailable{}` |

Fixtures (`conformance/fixtures/inscriptions/contract_fixtures.jsonl`) — 20 lanes, one cited positive plus one meaningful rejection per boundary, all pinned by the local BRC texts:

envelope-ok (BRC-160 worked example), envelope-alias-tags-ok, envelope-parent-36-ok, envelope-missing-content-type (BadContentType),
transcript-case-a-ok, transcript-case-b-ok, transcript-stranded (StrandedReturn), transcript-reversed-order (BadAlgorithm), transcript-bad-selector (BadSelector),
reveal-public-ok, reveal-public-trailing (BadPublicReveal), reveal-public-bad-outpoint (BadOutpointText),
grant-case-b-ok, grant-bad-magic (BadGrantMagic), grant-bad-ts (BadGrantTimestamp),
wrap-case-c-ok, wrap-bad-prefix (BadWrapEncoding),
ecdsa-recovery-port-unavailable (Unavailable), key-release-port-unavailable (Unavailable), needed-backend-missing (MissingDependency).

## 7. Historical Batch VII receipts

Commands (all from the repository root):

| Receipt | Command | Result |
|---|---|---|
| Module type-check | `bend pkgs/protocols/inscriptions.bend --check-only` | `ALL PROOFS CHECK` |
| Isolated laws probe | `bend .scratch/insc_proof_min.bend --check-only` (mirrors the inscriptions block of `LAWS.bend` importing the module + `Hash`) | `ALL PROOFS CHECK` (~22–40 s wall, budget 60 s) |
| Fixture suite — interpreter | `python3 scripts/conformance.py --fixtures conformance/fixtures/inscriptions/contract_fixtures.jsonl --runner conformance/inscriptions_contract_runner.bend --backend interpreter --report .scratch/inscriptions-final2.json` | 20/20 PASS, exit 0, run_seconds ≈ 5.9, peak_rss_kb ≈ 647072, toolchain `bend 2.0.40`, artifact not compiled (`compiler_seconds = 0.0`); `clang not found` note retained |
| Fixture suite — native (disclosure) | `python3 scripts/conformance.py --fixtures … --runner … --backend native --report .scratch/inscriptions-native.json` | 20/20 PASS, exit 0, compile_exit_code 0, compiler_seconds ≈ 23.3, run_seconds ≈ 0.24, native_threads 1, peak_rss_kb ≈ 10220 (artifact `conformance_runner-native-*` in `.scratch/`, gitignored). Recorded as evidence of what this host can compile for THIS runner; it is **not** a relabeling of the interpreter results, and the ordinal-provenance bead's native emission stack-overflow is a separate, already-documented fact — not reproduced here |
| LAWS/PROOF append | no `bend PROOF.bend` run (the global gate is reserved); the isolated probe evaluates exactly the laws this bead added | appended `bsv-plan-cat-inscriptions` block; no existing law weakened or deleted (`git diff --stat LAWS.bend PROOF.bend` = 14 laws / 14 proofs added, additive-only) |

Integrity: fixtures regenerate via
`python conformance/fixtures/inscriptions/generate_contract_fixtures.py`
(deterministic; the runner carries the constants inline and the generator
documents every constant's source clause).

## 8. Out of scope by design

- Content authenticity for BRC-160 inscriptions; origin/ancestry (ordinal-provenance bead); wallet baskets (BRC-147 bead); BEEF/bump decoding.
- Script interpretation, VM semantics, opcode policy (script-codec / script-engine beads).
- Signature/ECDSA recovery, on-curve checks, AES/ECC/HMAC/GCM, Base58Check checksums.
- Network I/O, chain reads, indexers, storage.

## 9. Law provenance appendix

All law IDs `bsv_plan_cat_inscriptions_*_fixture` are closed-vector laws:
the quantification is exactly the cited BRC test vectors and the pinned
constants of §3; no universal claim is made or implied. `bsv-plan-cat-inscriptions`
is a bead id, not a BRC id.
