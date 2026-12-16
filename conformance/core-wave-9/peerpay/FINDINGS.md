# Ember Sweep 9 — N26–N29 findings (worker-f, `bsv-j64p.268` / `bsv-j64p.266`)

Base inspected: `11d5ad5` (parent `313a37e`; the BRC-38 library half landed as
`11d5ad5`), re-read at `1e1631c` because the tree is shared with other workers.
Line numbers are for that revision and can drift. Platform: Windows host +
WSL2; no Bend, proof, fixture-suite, build or `verify.ps1` run was performed in
this slice (coordinator owns the heavy queue). Cheap Python only.

## 0. Evidence that was actually executed here

| Command | Exit | Result |
|---|---:|---|
| `python -B conformance/core-wave-6/B/check_wave6_b.py --validate` | 0 | 8/8 Wave-6 B pins match; 77 frozen fixtures regenerate byte-identically from the independent `oracle.py`. No Bend run. |
| `python -B conformance/core-wave-9/peerpay/oracle_peerpay.py` | 0 | Eight assignment pins verified (56/73/98/99/111/112/117/232); 113 independent vectors written to `vectors.jsonl`; `RESULT ok`. |

`check_wave6_b.py` without `--validate` was **not** run: it compiles and executes
the Bend runner through `scripts/conformance.py`, which is coordinator-owned
heavy queue work. That is the first missing check for every "ALREADY_VERIFIED"
verdict below.

Pin table (all verified against `planning/brc-coverage.json`; SHA-256 matches):

| BRC | Path | Used by |
|---|---|---|
| 56 | `ReferenceRepos/BRCs/wallet/0056.md` | N27 (B05) |
| 73 | `ReferenceRepos/BRCs/wallet/0073.md` | assignment pin; no path in N26–N29 (wallet permissions, library cap 23) |
| 98 | `ReferenceRepos/BRCs/wallet/0098.md` | assignment pin; no path in N26–N29 (wallet cap 23) |
| 99 | `ReferenceRepos/BRCs/wallet/0099.md` | assignment pin; no path in N26–N29 (wallet cap 23) |
| 111 | `ReferenceRepos/BRCs/wallet/0111.md` | assignment pin; no path in N26–N29 |
| 112 | `ReferenceRepos/BRCs/wallet/0112.md` | assignment pin; no path in N26–N29 (library cap 26) |
| 117 | `ReferenceRepos/BRCs/tokens/0117.md` | N27 (B04a) |
| 232 | `ReferenceRepos/BRCs/peer-to-peer/0232.md` | N27 (B04b) |

Additional pins cited by the rows and verified the same way: BRC-125
(`3a169ed1…`), BRC-167 (`9376d384…`), BRC-202 (`cf87965a…`), BRC-370
(`8f606805…`), BRC-38/39 (covered by N08–N20/N37 rows). `conformance/fixtures/brc-fortification.jsonl`
(44 rows) contains **no** row for BRC-56/117/232/125/167/202/370/38, so no
fortification evidence can be reused for these IDs.

## 1. Reachability map (what "reachable" means today)

| Parser | Module | Imported by `library.bend`? | Consumer dispatch? |
|---|---|---|---|
| PeerPay | `pkgs/protocols/pay_identifiers.bend` | yes (`library.bend:89`; capability 1011 `library.bend:192`) | no |
| DID key | `pkgs/protocols/identity_discovery.bend` | **no** | no |
| Grant keys | `pkgs/protocols/inscriptions.bend` | yes (`library.bend:68`) | no |
| CHIRP | `pkgs/protocols/resolution.bend` | yes (`library.bend:90`) | no |
| BRC-117 dest | `pkgs/protocols/proof_tokens.bend` | yes (`library.bend:91`) | no |
| BRC-232 MIME | `pkgs/protocols/relay.bend` | **no** | no |
| BRC-56 HMAC | `pkgs/wallet/interface100.bend` | yes (`library.bend:62`) | no (consumer `OP_HMAC` is raw HMAC, not the BRC-100 engine) |
| BRC-38 documents | `pkgs/protocols/brc38_document.bend` | yes (`library.bend:79`, wrappers `library.bend:402-416`) | no |

`adapters/consumer/bridge.bend` imports none of these modules (imports at
`bridge.bend:1-38`) and its dispatch chain (`bridge.bend:1714-2226`) has no
branch for them. `consumer.mjs:50-77` defines only ops 3–30. So every row above
is a **library** surface today except DID and MIME, which are not even in the
library import graph.

---

## 2. N26 — Wave 6 B/TRACE B01–B03 reconciliation

### N26-B01a PeerPay (BRC-125 R007 + Security Considerations "Key validation")

- **Requirement + pin**: `0125.md:28` "identity-key MUST be exactly 66 lowercase
  hexadecimal characters representing a 33-byte compressed public key (prefix
  byte 02 or 03)"; `0125.md:51` wallet MUST decode/validate; `0125.md:64` wallets
  MUST reject keys that are not valid compressed secp256k1 public keys.
- **Current code path**: `pkgs/protocols/pay_identifiers.bend:1419-1423`
  (`parse_peerpay_uri` → `parse_peerpay_scheme`) → `:1409-1414` (66-char split) →
  `:1399-1402` (length 66) → `:1385-1390` (`all_lower_hex`) →
  `:1371-1376` (`Common.hex_decode`) → `:1357-1362` (`identity_prefix_ok`) →
  `:1343-1348` (`Common.sec_compressed_ok`) → `:1336-1341` (point decode) →
  `:1320-1327` (query/trailing).
- **Verdict**: ALREADY_VERIFIED at library level (the Wave-6 repair is present
  and reachable); PARTIAL at consumer (N28).
- **Existing law evidence**: `bsv_plan_cat_pay_identifiers_peerpay_uppercase_key_rejected`
  (`LAWS.bend:8882-8883`) only; the curve classes are compiled fixtures
  (`conformance/core-wave-6/B/`), not laws.
- **Distinguishing cases** (`vectors.jsonl`, oracle-computed):
  `pp-x-max-valid` (largest on-curve x below p) → `ok:unspecified`;
  `pp-x-eq-p` and `pp-x-eq-p-minus-1` → `rejected:identity-key-not-on-curve`;
  `pp-nonresidue-even/odd` (x=5) → same; `pp-prefix-04/00` →
  `rejected:identity-key-prefix`; `pp-len-32/34/65hex` →
  `rejected:identity-key`; **`pp-len-67hex` → `rejected:trailing-bytes`** (the
  67th hex digit is consumed as trailing input after the 66-char split, so the
  length class is reported as trailing bytes, not identity-key — a nuance the
  original TRACE did not state).
- **Proposed patch**: none to the parser. The consumer exposure is in §4.
- **Remaining gap**: no Bend execution in this slice; no consumer op.

### N26-B01b DID key (BRC-202 R007)

- **Requirement + pin**: `0202.md:59` decoder MUST require exact `did:key:z`,
  decode base58btc canonically, require exactly 35 bytes starting `e7 01`,
  validate P as a compressed secp256k1 point, and re-encoding MUST reproduce the
  input exactly; `0202.md:42` reject out-of-range, off-curve and infinity.
- **Current code path**: `pkgs/protocols/identity_discovery.bend:1411-1414`
  (`brc202_did_key_decision`) → `:1404-1409` (prefix) → `:1397-1402`
  (`didb58.decode`) → `:1390-1395` (35 bytes, `e7 01`,
  `Common.sec_compressed_ok`) → `:1383-1388` (re-encode equality). Base58
  codec `:1317-1329` / `:1373-1374`.
- **Verdict**: PARTIAL. The parser is repaired and independently exercisable,
  but `identity_discovery.bend` is **not** imported by `library.bend`, so no
  public library or consumer caller can reach `brc202_did_key_decision` today.
  Callers are the Wave-6 runner (`conformance/core-wave-6/B/runner.bend:246-250`),
  the identity-discovery contract runner
  (`conformance/identity_discovery_contract_runner.bend:142`) and closed laws
  (`LAWS.bend:9877-9881`).
- **Reconciliation note**: `planning/brc-formalization/reviews/0202.md` and
  `planning/brc-formalization/REQUIREMENTS.jsonl` record a *static
  contradiction* (48-char body/alphabet screen only, no decode or point
  validation) at revision `c468b20d`. That evidence predates the Wave-6 repair
  and is stale for the current parser; the current `:1383-1414` path decodes,
  checks `e7 01 || P`, validates the point and re-encodes.
- **Existing law evidence**: three closed-vector laws only
  (`did:web` prefix, `0` alphabet; `LAWS.bend:9877-9881`). They do not cover the
  wrong-multicodec, size, non-canonical or off-curve classes; no full-width law
  is proposed (AGENTS §3.3 keeps curve vectors in fixtures).
- **Distinguishing cases**: `did-pin-generator` (published vector, accepted);
  `did-valid-odd`; `did-x-max-valid` accepted; `did-x-eq-p`, `did-x-eq-p-minus-1`,
  `did-nonresidue` rejected; `did-size-34/36`; `did-leading-one`; `did-all-ones`;
  `did-fragment/query/path`; `did-wrong-multicodec` (`e8 01` and `e7 02`).
- **Proposed patch**: add `import ./pkgs/protocols/identity_discovery.bend as
  IdentityDiscovery` to `library.bend` and a capability descriptor; or keep the
  DID boundary private and document it. Recommended: import it, so the DID
  decoder sits beside the BRC-169 handle/certificate records this module
  already validates. (Consumer exposure is in §4.)
- **Remaining gap**: public exposure decision + Bend run.
- **Neighbour observation** (not B01): `identity_key_hex_ok`
  (`identity_discovery.bend:381-382`) checks only 66 lowercase hex + 33-byte
  prefix, **not** curve membership. It is used by BRC-68/BRC-169 trust and
  resolution records, which are separate from the BRC-202 DID decoder. That is a
  deliberate shape-only boundary in the header docs; recorded here so it is not
  confused with the DID point check.

### N26-B02 Grant keys (BRC-370 4.2, R014)

- **Requirement + pin**: `0370.md:130` owner and recipient MUST each be a valid
  33-byte compressed secp256k1 public key on the curve, rejected before further
  processing; `0370.md:121/123` fields are lowercase hex.
- **Current code path**: `pkgs/protocols/inscriptions.bend:1218-1223`
  (`grant_check.recipient` → `grant_recipient_ok`) and `:1168-1173`
  (`grant_check.owner` → `grant_owner_ok`) → `:944-945` / `:974-975`
  (`Common.hex_decode`) → `:903-907` (`Common.sec_compressed_ok`). Order:
  magic → version → ts → script_id → outpoint → recipient → commitment → owner →
  sig (`:1317-1348`), so bad keys are rejected before the signature gate.
- **Verdict**: ALREADY_VERIFIED at library level; PARTIAL at consumer.
- **Existing law evidence**: `bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture`
  (`LAWS.bend:6688`) pins canonical grant bytes; there is no grant-key curve
  law, and none is proposed (fixture tier).
- **Distinguishing cases**: `grant-published` (Case B, ok); `grant-owner-odd`;
  `grant-owner-x-max-valid` ok; `grant-owner-x-eq-p/-minus-1/-zero/-nonresidue`
  → `BadOwnerKey`; recipient equivalents → `BadRecipientKey`;
  `grant-owner-32/34`; `grant-owner-prefix-04`.
  `grant-owner-uppercase` is accepted by the parser (`Common.hex_decode` is
  case-insensitive, `common.bend:487-509`) although 4.1 spells the fields
  lowercase. 4.2's normative sentence does not repeat the case rule, so this is
  recorded as a permissive-parse pin ambiguity, not a MUST violation.
- **Proposed patch**: none to the parser.
- **Remaining gap**: Bend run; consumer exposure.

### N26-B03 CHIRP identifier (BRC-167 root identifier)

- **Requirement + pin**: `0167.md:121-124` rootIdentifier MUST be a valid
  BRC-26 UHRP object identifier: Base58Check of `ce00` || 32-byte SHA-256 root
  hash; the "still verify SHA-256 of downloaded bytes" half is a resolver duty,
  not identifier parsing. `0167.md:126-132`: scheme case-insensitive under URI
  rules, producers MUST emit lowercase; no userinfo/port/path/query/fragment;
  compact form MAY be accepted and canonicalized.
- **Current code path**: `pkgs/protocols/resolution.bend:1781-1782`
  (`chirp_uri_id`) → `:1758-1772` (`chirp://` 8 bytes or `chirp:` 6 bytes) →
  `:1755-1756` (`chirp_uri_ident`) → `:1710-1718` (Base58 alphabet, 1..64 chars)
  → `:1748-1753` (`c58.decode`) → `:1734-1739` (exactly 38 bytes, `ce00`,
  double-SHA256 checksum, re-encode equality); `chirp_uri_ok` `:1784-1792`,
  `chirp_to_uhrp_url` `:1794-1802`.
- **Verdict**: ALREADY_VERIFIED at library level; PARTIAL at consumer.
- **Existing law evidence**: `bsv_w6b_brc167_chirp_uri_bad_checksum`,
  `_wrong_prefix`, `_leading_one` (`LAWS.bend:8890-8899`) and the golden
  `bsv_plan_cat_resolution_chirp_uri_ok` (`LAWS.bend:8190-8191`).
- **Distinguishing cases**: three pinned golden identifiers from
  `0167.md:881-932` (all accepted); `chirp-compact` accepted;
  `chirp-wrong-prefix` (ce01, valid checksum), `chirp-bad-checksum`,
  `chirp-size-37/39`, `chirp-leading-one`, `chirp-all-ones`,
  `chirp-invalid-alphabet`, `chirp-path/query/fragment` all rejected.
- **Pin nuance**: `chirp-uppercase-scheme` (`CHIRP://…`) is rejected by the
  current parser. The pin says the scheme is case-insensitive "under ordinary
  URI rules" while producers must emit lowercase. Treating this as a parser gap
  is defensible; the conservative reading (accept case-insensitively, canonicalize
  to lower) would need a parser change. Recorded as a pin ambiguity, not a
  confirmed MUST violation.
- **Proposed patch**: none required for the identifier checks.
- **Remaining gap**: Bend run; consumer exposure.

---

## 3. N27 — Wave 6 B/TRACE B04–B05

### N27-B04a BRC-117 exact destination (R004)

- **Requirement + pin**: `0117.md:77-83` `mint(dest, nonce, workCommitment)`:
  `dest` is 20 bytes (P2PKH hash), `workCommitment` 32 bytes; `:87` validates
  `len(workCommitment) == 32` and `len(nonce) > 0`.
- **Current code path**: `pkgs/protocols/proof_tokens.bend:134-140`
  (`indexing_mint_claim_valid`: `hash32(work)` + `list_len_eq(dest,20n)` +
  `Validated.bytes_ok(dest)` + nonempty nonce + claimed PoW) and `:233-237`
  (`verify_indexing_attestation`: same dest gate, then ECDSA over
  SHA-256(work||dest||nonce) at `:216-217` / `:219-231`). Samples `:255-259`
  now use a 20-byte dest.
- **Verdict**: ALREADY_VERIFIED at library level (both gates); consumer not exposed.
- **Existing law evidence**: `bsv_w6b_brc117_dest_19_rejected` and
  `bsv_w6b_brc117_dest_21_rejected` (`LAWS.bend:8902-8907`); the 20-byte
  positive is the corrected sample `proof_tokens.bend:255-256`.
- **Distinguishing cases**: `idx-dest-20` true; `idx-dest-19/21/empty` false;
  `idx-work-31/33`, `idx-nonce-empty`, `idx-pow-false` false;
  `attest-dest-20` valid with an oracle ECDSA signature; `attest-dest-19/21/empty`
  invalid before ECDSA; `attest-sig-altered` invalid.
- **Nuance**: `Validated.bytes_ok` cannot be distinguished through the hex
  runner or the consumer ABI (hex/uint8 inputs are always 0–255). It only
  matters for a direct Bend caller passing a `U32 > 255`. Recorded so the
  duplicate check is not claimed as executed.
- **Proposed patch**: none.
- **Remaining gap**: Bend run of the `indexing-claim`/`indexing-attest` lanes;
  consumer exposure.

### N27-B04b BRC-232 MIME length accounting (R007)

- **Requirement + pin**: `0232.md:64-78` header lines end CRLF, exactly one
  CRLFCRLF ends the header block, exactly one `Content-Type:
  application/vnd.metanet.transaction+cbor` (no parameters) and one
  `Content-Transfer-Encoding: binary`, no duplicates/folds/multipart; bound
  headers to 8 KiB and the complete entity to 32 MiB before large allocation.
- **Current code path**: `pkgs/protocols/relay.bend:1131-1132`
  (`brc232_mime_decision`) → `:968-1132` (`mime_probe.go`); the header counter is
  incremented on every consumed pre-entity byte (`:989-1113`), the bound is
  checked at `:944-945` (`finish_bad2`, `hlen <= 8192`) and the entity bound at
  `:950-951` (`total <= 33554432`); the entity counter saturates at 33 MiB
  (`:960-966`). Wave-6 repair is present.
- **Verdict**: PARTIAL. The implementation is repaired, but `relay.bend` is not
  imported by `library.bend` and has no consumer op; only the Wave-6 runner
  reaches it.
- **Distinguishing cases**: `mime-exact-8191/8192-ascii` accepted,
  `mime-exact-8193-ascii` rejected; `mime-exact-8192-nonascii` accepted,
  `mime-exact-8193-nonascii` rejected (a 2-byte UTF-8 sequence in an advisory
  value counts 2 header bytes, exercising byte rather than character accounting);
  `mime-missing-cte`, `mime-duplicate-ct`, `mime-wrong-media`,
  `mime-multipart`, `mime-folded`, `mime-nonascii-name`, `mime-no-terminator`
  rejected.
- **Boundary definition**: header block = all bytes through and including the
  blank-line CRLFCRLF, inclusive `<= 8192` (local policy boundary; re-confirmed
  against the Wave-6 exact-8192 fixture, whose CRLFCRLF ends at byte 8192).
- **Remaining gap**: the 32 MiB entity bound is not exercised with a 32 MiB
  fixture (harness cost, unchanged from Wave 6); no library/consumer exposure;
  Bend run.

### N27-B05 BRC-56 HMAC minimal encoding (R009)

- **Requirement + pin**: `0056.md:71-76` generation and verification MUST use
  the minimal-length unsigned big-endian X coordinate (leading zero octets
  omitted, zero is one zero octet), MUST NOT pad to 32, hash the coordinates, or
  accept an alternate encoding through a relaxed verifier; output stays 32
  bytes. `0056.md:107-114` publishes six rows.
- **Current code path**: `pkgs/wallet/interface100.bend:3719-3732`
  (`brc56_minimal`, one-zero guard) applied at `:3920-3932`
  (`exec_create_hmac`) and `:3934-3953` (`exec_verify_hmac`); the BRC-2 AES-GCM
  key `brc2_sym_key` is untouched (`:3706-3717`, `:3779`).
- **Verdict**: ALREADY_VERIFIED at library level (Interface100 is in
  `library.bend`); PARTIAL at consumer: there is no `createHmac`/`verifyHmac`
  consumer export (grep of `adapters/consumer/*.mjs/*.d.ts/*.bend` finds none);
  consumer `OP_HMAC` is raw HMAC over caller bytes and does not perform the
  BRC-42/43 derivation.
- **Existing law evidence**: `bsv_w6b_brc56_minimal_strips` and
  `bsv_w6b_brc56_minimal_zero` (`LAWS.bend:8910-8915`) pin the helper, including
  the one-zero-octet rule that HMAC output cannot distinguish (below).
- **Distinguishing cases**: the oracle parses the six published rows from the
  pinned Markdown and independently recomputes
  `HMAC-SHA256(minimal_key, data)`; all six match. For the four rows with
  omitted = 1 or 2, the fixed-32 padded key produces a different MAC. Note:
  an all-zero X cannot distinguish minimal from fixed-32 in the HMAC output,
  because HMAC zero-pads keys to its block size (`HMAC([0]) == HMAC([0]*32)`);
  the "zero is one octet" rule is therefore only observable through the key
  bytes, while the published k95/k91538/k497/k29510 rows are the real
  distinguishing cases.
- **Proposed patch**: none.
- **Remaining gap**: consumer exposure of the BRC-100 HMAC engine (out of
  N28's PeerPay/DID scope; would ride an existing wallet opcode), and a Bend
  run.

### Partial acceptance vs end-to-end behaviour (N27 requirement)

- BRC-117: the claim parser and the attestation gate share the dest rule, but
  only the attestation path also proves ECDSA. `idx-dest-20` true is a parser
  acceptance; `attest-dest-20` valid is the end-to-end path.
- BRC-232: `brc232_mime_decision` proves the MIME framing only. The complete
  BRC-232 delivery also requires the BRC-169 authenticated envelope,
  `contentHash` over the exact plaintext, and the canonical DAG-CBOR map
  (`0232.md:47-78`); `verify_brc232_delivery_evidence` (`relay.bend:1894`)
  composes the gate with those checks, but none of that is claimed here.
- BRC-56: the published HMAC rows prove the HMAC encoding; they do not prove
  the BRC-42/43 derivation of the shared X, which is exercised indirectly by
  the same rows (they are generated from the label-derived roots).

---

## 4. N28 — PeerPay/DID at the consumer boundary

- **Requirement + pin**: BRC-125 R007 (identity key validation, `0125.md:28,51,64`),
  BRC-202 R007 (`0202.md:59`), BRC-370 R014 (`0370.md:130`), BRC-167
  (`0167.md:121-132`). The consumer adapter is the public C/JS boundary
  (`adapters/consumer/CAPABILITIES.md:29-48`).
- **Current code path**: `bridge.bend:1-38` imports; dispatch
  `bridge.bend:1714-2226`; `consumer.mjs:50-77` op constants; no C symbol for
  any of these in `bendbsv.h`.
- **Verdict**: PARTIAL (absent). PeerPay is a reachable library parser; DID is
  not even in the library graph; grant/CHIRP are library-only.
- **Distinguishing case**: a valid PeerPay URI (`peerpay:` + generator) and a
  DID generator identifier must parse identically through independent C and JS
  callers, and each malformed class (prefix, length, x=p, non-residue,
  non-canonical base58) must return the same typed decision, never a key or a
  document.
- **Exact proposed patch**: `proposed-consumer-patch.md` §1–§9 (three consumer
  opcodes 61–63: `OP_PAY_IDENT`, `OP_CHIRP_URI`, `OP_WALLET_DOCUMENT`).
- **Full-curve evidence disposition per BRC**: contract = the parser boundary
  above; executed vectors = Wave-6 B01/B02 fixtures (frozen, oracle-regenerated)
  plus `vectors.jsonl`; general proof = none added, because AGENTS §3.3 puts
  full-width cryptographic vectors in compiled fixtures, not laws; kernel =
  none. No duplicate curve implementation was introduced: the consumer patch
  calls the existing parser entrypoints and the one shared
  `Common.sec_compressed_ok` / `Sec.decode_sec_pubkey` path.
- **Remaining gap**: the patch is not applied or built (coordinator owns the
  consumer build); `identity_discovery` is not in `library.bend`; the
  `CHIRP://` scheme nuance is unresolved.

---

## 5. N29 — BRC-38 document operations at the consumer boundary

- **Requirement + pin**: BRC-38 (pin in `planning/brc-coverage.json`), BRC-39 for
  the import envelope. Library half landed at `11d5ad5`:
  `library.bend:402-416` exposes `brc38_validate_document`,
  `brc38_canonical_document`, `brc38_validated_canonical_document`,
  `brc38_open_and_validate` over `pkgs/protocols/brc38_document.bend:2109`,
  `:2266`, `:2292`, `:2319`.
- **Current code path**: no consumer dispatch (`bridge.bend` has no BRC-38
  branch); `consumer.mjs`/`consumer.d.ts` have no function; `bendbsv.h` has no
  symbol. The wallet bridge (`wallet_bridge.bend`) is unrelated.
- **Verdict**: PARTIAL (library done, consumer absent).
- **Distinguishing cases** (proposed tests reuse the in-tree independent rows
  instead of copying expectations):
  - valid: `conformance/core-wave-9/brc38/export/wave9_driver_rows.jsonl`
    `validate_brc38` rows with `ok`, the three `canonical_brc38` rows and the one
    `validated_canonical_brc38` row; exact canonical UTF-8 text compared, then
    `validate(canonical)` and `canonical(canonical) == canonical` (byte
    idempotence), plus `JSON.parse` deep-equality (semantic preservation);
  - typed failures: every `Fail:<tag>` row maps to the documented tag and
    returns **no** canonical field;
  - open: `conformance/core-wave-9/brc38/brc39/n37_fixtures.jsonl`
    `w9-n37-vector1-open-validate` (published BRC-39 Vector 1, 987 B) → ok;
    `w9-n37-wrong-key` → `envelope-auth-failed`; authenticated invalid header →
    `bad-export-header`; authenticated empty → `bad-document`;
  - raw ABI: wrong field count, subop 4, subop 3 without a 32-byte key, an entry
    `> 255` in a direct Bend call, and a field over `dataBytes`.
- **Exact proposed patch**: `proposed-consumer-patch.md` §1–§9 (subop 0–3 of
  `OP_WALLET_DOCUMENT`), with the outcome encoding documented there.
- **Scope statement for the contract**: BRC-38 export is **plaintext portable
  JSON**. The BRC-39 envelope path (`open_brc38_and_validate`) authenticates and
  decrypts an envelope under a caller-supplied key before validating, but it is
  not a backup-integrity or custody guarantee, and nothing here claims the
  portable JSON is an encrypted backup. NFC normalization and the Argon2id KDF
  remain host duties (`conformance/core-wave-9/N37-BRC39-READINESS.md`).
- **Remaining gap**: patch not applied/built; the BRC-38 fixtures are other
  workers' uncommitted artifacts, so the final test must re-resolve them from
  the coordinator's committed set; no Bend run.

---

## 6. First missing check per ID

| ID | First missing check |
|---|---|
| N26 | Bend execution of the Wave-6 runner over B01–B03 (or a coordinator-run compiled suite) on the current revision; DID is not reachable from `library.bend`. |
| N27 | Bend execution of B04–B05 lanes; BRC-232 is not reachable from `library.bend`; consumer HMAC engine absent. |
| N28 | Apply and build the proposed consumer opcodes 61–63; DID parser is not in the library graph. |
| N29 | Apply and build the proposed `OP_WALLET_DOCUMENT` dispatch; re-resolve BRC-38 fixture paths from the committed tree. |
