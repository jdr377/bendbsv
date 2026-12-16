# Wave 7 · P09–P12 static audit (BRC-38 canonical document / BRC-39 encrypted export)

- **Packages:** P09 (BRC-38 canonical document), P10 (export closure / import
  integrity), P11 (BRC-39 password + header contract), P12 (BRC-39 authenticated
  round trip). Bead `bsv-j64p.266`.
- **Mode:** static audit only. No `bend`, proofs, `verify.ps1`, `--verdict`, or
  Argon2id was run. Every "exists" below is source inspection; every "pass" is
  a retained lane's stated expectation, not a run by this audit.
- **Observed HEAD:** `ae6a280` (short).
- **Pins** (`planning/brc-coverage.json:448-470`, disposition `planned` for both):
  - BRC-38 `ReferenceRepos/BRCs/outpoints/0038.md`
    SHA-256 `57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6`
  - BRC-39 `ReferenceRepos/BRCs/outpoints/0039.md`
    SHA-256 `2461f3047e7a87ef211fb57e8b94ebcb746d43ce56e8949af9d5fa5811217420`
- **Verdict vocabulary:** `PASS` = implemented + retained lane present (not
  re-run here); `PARTIAL` = bounded slice only; `RED/GAP` = required behaviour
  absent; `BLOCKED` = cannot be exercised until a named dependency exists;
  `HOST_ONLY` = duty belongs to a host/adapter/wallet layer that does not yet
  exist in-tree; `SPEC_GAP` = pin is silent, integrator must freeze a decision
  before a test can encode it.

## 0. Headline verdicts

| Package | Verdict | One-line reason |
|---|---|---|
| P09 BRC-38 document | **RED/GAP** | Only the §4 header triple, §5.1 timestamp shape, and an 11-field §7.7 output-row subset exist. No document type, no JCS, no base64/JSON-in-string encoding, 12 of 13 tables unmodelled. |
| P10 closure/import | **RED/GAP** | §6 closure, §8 ordering, §9 relationships, §10 import semantics are explicitly disclaimed in the module header; there is no store, no transactional import, nothing to leave unchanged. |
| P11 password/header | **PARTIAL + BLOCKED/HOST_ONLY** | §11/§11.1 header validation is genuinely implemented as a pure pre-derivation parser. NFC is absent everywhere. Argon2id is `Unavailable{}` (`argon2id_port_availability`, `outpoint_metadata.bend:1553-1554`); `pkgs/crypto/kdf.bend` is SHA-512/HMAC/PBKDF2 only and may not be substituted (§9). |
| P12 authenticated round trip | **PARTIAL + BLOCKED** | Opening under a *caller-supplied* 32-byte key is implemented and lane-pinned against both published §14 files. There is no Bend seal/exporter (header serializer, salt/nonce, password path), so §7 export and the full §8 import cannot be performed by this stack. |

Neither BRC's §2 conformance bundle (BRC-38: export/parse/lossless-preserve;
BRC-39: serialize-canonical → encrypt → decrypt/validate → recover) is met.
The deliverable slice is an import-side, supplied-key envelope opener plus
three BRC-38 fragments. Do not quote it as whole-spec conformance.

## 1. Evidence inventory (what was actually inspected)

| Artefact | Relevant? | Finding |
|---|---|---|
| `pkgs/protocols/outpoint_metadata.bend` (1610 lines) | Yes — the only BRC-38/39 production module | Header triple (`ExportHeader:147`, `export_header:1121`), timestamp (`valid_timestamp:336`), one row subset (`WalletOutputRow:137`), envelope parser (`parse_envelope_header:1342`), supplied-key opener (`open_envelope:1395`), ports (`:1553-1563`). Module header `:64-84` disclaims NFC, Argon2id, export construction, BRC-38 document validation, JCS, §6/§8/§9 closure. |
| `conformance/outpoint_metadata_contract_runner.bend` + `fixtures/outpoint-metadata/{generate_contract_fixtures.py,contract_fixtures.jsonl}` | Yes | Header/timestamp/row lanes (`om-export-header-*`, `om-timestamp-*`, `om-row-*`) and envelope parse lanes (`om-envelope-*`, incl. a 129-byte §14.1-*derived synthetic assembly*, `env_vector1():110-111`, explicitly "NOT the canonical 987-byte Vector 1 file") plus the full 987 B Toolbox file parse-only (`env_toolbox_vector2():118`). Runner is wired in `scripts/verify.ps1:2363`. Missing lanes noted in §3 below. |
| `conformance/fixtures/outpoint-metadata/authenticated_backup.mjs` + `brc39_vectors.jsonl` | Yes | The real P12 evidence: opens both published files through Bend under *precomputed* keys, tamper/wrong-key/header-before-decrypt lanes (`:63-88`). Consumed by `conformance/check_receipts_and_positions.mjs:51,147`, invoked from `scripts/verify.ps1:3395`. Its encrypt half is Node `createCipheriv` (`:9-14`) — i.e. the harness fabricates Vector 1 because no Bend exporter exists. |
| `conformance/aesgcm_runner.bend` + `fixtures/aesgcm/generate_aesgcm_fixtures.mjs` | Primitive only | Genuine AES-GCM evidence incl. 32-byte IV (`IV32`, generator `:61-74`), 16-byte tag, authenticate-before-reject. Generic AES-128/192/256; BRC-39's AES-256-only width is enforced one layer up (`open_parsed_envelope` `exactly_32`, `:1391`). |
| `conformance/kdf_runner.bend`, `pkgs/crypto/kdf.bend` | **Not Argon2id** | SHA-512 / HMAC-SHA512 / PBKDF2-HMAC-SHA512 lanes only (`kdf.bend:6-21`). Useful primitives, zero Argon2id/Blake2b code anywhere under `pkgs/crypto/` (glob: no `argon2*` file). |
| `conformance/documents_runner.bend` | **Name collision** | Drives `pkgs/protocols/documents.bend` (party / document-hash / SPV-certificate payload). Unrelated to a BRC-38 canonical document. Must not be cited for P09. |
| `planning/brc-reviews/recovery/check.py` | **Not P09–P12 evidence** | Docstring `:1` lists BRC-38/39 among the bead's areas, but the executed steps (`:14-18`) are BRC-75 mnemonic, BRC-157 entropy→root, BRC-32 BIP-32, and BRC-29/155 synthetic receive→spend. No `WDAT`, JCS, Argon2id, or BRC-38/39 vector appears in the file. |
| `library.bend:78` | Exposure partial | Imports `outpoint_metadata.bend as OutpointMetadata` into the v2 graph. No `open_envelope`/`parse_envelope` opcode was found under `adapters/` by name grep; the JS conformance harness reaches `bend.open_envelope` through the generated bundle. There is no password-typed surface at any layer. |
| Prior reviews (corroboration, not re-run) | — | `planning/brc-spot-checks/0038-*.md` ("fails whole-spec conformance; only the filed bounded slice exists"), `0039-*.md` ("import-side header validation + authenticated opening conform; export/KDF/NFC entirely absent"), `planning/brc-reviews/0039.md:14,19`. This audit independently re-verified the symbols above. |

Reusable-in-place primitives worth noting for the integrator (same file):
exact U64 decimal formatting `brc36_u64_to_decimal:663` and hex encoding
`:681` (built for BRC-36 JSON, `:693-709`), and the strict BRC-36 JSON object
decoder (`:743-1051`) whose accumulator pattern rejects duplicate keys — but
that decoder rejects `\` escapes and control characters (`brc36_jstr_step:768`)
and is single-record shaped. It is a pattern to reuse, **not** a JCS/BRC-38
codec. No generic RFC 8785 canonicalizer exists in `pkgs/` (grep: hits are
disclaimers or other BRCs' fixed-order emitters).

## 2. P09 — BRC-38 canonical document, clause map

| Clause | Requirement | Current state | Verdict |
|---|---|---|---|
| §2/§3 | Canonical artifact = UTF-8 JSON per **RFC 8785 JCS**; `.brc38.json` SHOULD | No serializer, no parser, no JCS anywhere in the module (`:75` "No JCS canonicalization — JSON framing is the host's"). No host exists. | **RED/GAP** |
| §4 top level | `brc=38`, exact `title`, `formatVersion=1` MUST; `exportedAt`; `sourceStorage` (settings row); exactly one `user`; `tables` with **all 13 arrays even if empty** | `ExportHeader{brc,title,format_version}` + `export_header:1121-1126` checks only the triple. `exportedAt`, `sourceStorage`, `user`, `tables` are not in any type. No bad-title lane exists in the contract runner (only bad-brc / bad-version). | `PARTIAL` (triple only) |
| §5.1 timestamps | Exact `YYYY-MM-DDTHH:MM:SS.sssZ`, `Z` only | `valid_timestamp:336` / `ts_windows:319`: 24 code points, fixed separators, ranges month 1–12, day 1–31, hour 0–23, min/sec 0–59. Shape-correct but **no calendar validity**: `2026-02-31T…` and `2023-02-29T…` pass; year `0000` passes. | `PARTIAL` (+ calendar `SPEC_GAP`, §6) |
| §5.2 binary | Standard base64 w/ padding, no whitespace, for the 8 listed fields (`lockingScript`×2, `merklePath`, `rawTx`×3, `inputBEEF`×2) | Absent. `WalletOutputRow` carries raw txid bytes and no lockingScript at all. Note the §7 examples also mark `Transaction.reference`, `derivationPrefix/Suffix`, `Certificate.type/serialNumber`, `CertificateField.masterKey` as `<base64>` — the §5.2 list and §7 placeholders do not exactly coincide; the binary-field registry must be frozen per row (§6). | **RED/GAP** |
| §5.3 JSON-in-string | `history`, `notify`, `syncMap`, `errorLocal`, `errorOther` exported as decoded objects, not strings | Absent; module header `:78-80` explicitly invents no schema and inspects none. | **RED/GAP** |
| §5.4 optional | Absent source field ⇒ omit key, never `null` | True only by construction for typed records; there is no document layer to emit/parse `null` or omission. | `PARTIAL` (vacuous) |
| §7 rows | 14 portable row forms (§7.1 user … §7.14 sync state) | Only §7.7 `outputs` subset modelled, 11 fields (`:137-138`): missing timestamps, `outputDescription`, `providedBy`, `purpose`, `type`, `senderIdentityKey`, `derivationPrefix/Suffix`, `sequenceNumber`, `spendingDescription`, `scriptLength/Offset`, `lockingScript`, tombstone handling. Other 12 tables (provenTxs, provenTxReqs, outputBaskets, transactions, commissions, outputTags/Maps, txLabels/Maps, certificates/Fields, syncStates) unmodelled. IDs/satoshis as U64 is the right exactness basis. | **RED/GAP** |
| §1 scope / §11 privacy | Exclude root-key/profile/snapshot material not in Toolbox schema; blobs highly sensitive | Nothing to enforce against (no document parser, no unknown-field policy). | **RED/GAP** |

Numbers: do **not** route amounts/IDs through host floats. A JS
`JSON.parse`/`JSON.stringify` round trip silently rounds integers above
2^53−1. The Bend side already models these as U64; any JCS codec must parse
decimal lexemes straight to U64 and emit decimal from U64 (the
`brc36_u64_to_decimal` pattern), rejecting fraction/exponent/overflow forms
in integer-typed fields rather than rounding them.

### P09 acceptance tests needed (exact)

Golden minimal document — reuse the BRC-39 §14 plaintext as the minimal
synthetic valid document (874 UTF-8 bytes, SHA-256
`e76c1eb7…e48c`, `0039.md:331-333`, mirrored in `brc39_vectors.jsonl:1`).
It is already JCS-canonical (lexicographic key order at every level).

- **P09-01 minimal round trip:** parse §14 plaintext → typed document →
  serialize → bytes identical to the 874-byte original, hash equal. Locks
  top-level shape, all-13-empty-tables rule, and JCS emitter on real data.
- **P09-02 richer interconnected document:** one user linked through
  basket → transaction → output + commission, outputTag/Map, txLabel/Map,
  provenTx + provenTxReq (by txid/`provenTxId`), certificate + field,
  syncState — hand-built expected UTF-8 (independent of the implementation;
  cross-check the generator's sort is UTF-16 code-unit order, §P09-03).
  Include: a tombstoned row (`isDeleted:true`) that must survive; binary
  fields at base64 lengths ≡0,1,2 (mod 3) (e.g. `AQID`, `AQI=`, `AQ==`);
  optional fields both present and omitted (`errorLocal` omitted vs
  present, `customInstructions` absent); a large satoshi value
  (e.g. 21,000,000 BTC = 2.1×10^15, still < 2^53) **and** an ID-sized
  value above 2^53 (9007199254740993) in a U64 field — expected: exact
  preservation via lexeme/U64, or an explicit typed rejection if the frozen
  domain caps at safe-integer. Silent rounding = FAIL either way.
- **P09-03 JCS key ordering incl. non-ASCII:** in a nested opaque object
  (e.g. inside `syncMap`/`history`) keys `Z`, `a`, `é` (U+00E9), `𐀀`
  (U+10000 = UTF-16 `D800 DC00`), `�` (U+FFFD). RFC 8785 order is by
  UTF-16 code units: `Z`(005A) < `a`(0061) < `é`(00E9) < `𐀀`(D800…) <
  `�`(FFFD). A host `sorted()`/codepoint sort or UTF-8 byte sort puts
  `𐀀` after `�` and FAILS this test — that is the point. Also permute
  input key order (pretty-printed, whitespace-bearing equivalent JSON) →
  identical canonical bytes out. **A sorted Python dict is not evidence.**
- **P09-04 string escaping:** values containing `"`, `\`, `/`, LF, CR, TAB,
  BS, FF, U+0001, U+001F, DEL (U+007F, emitted literally), and non-ASCII
  (emitted as literal UTF-8, not `\uXXXX`). Expected JCS bytes use only
  the mandatory escapes (`\" \\ \b \f \n \r \t`, `\u00xx` for other C0).
  `/` must NOT be escaped.
- **P09-05 duplicate keys:** duplicate key at top level and inside a nested
  object → reject (detect at parse, before canonicalization; host parsers
  last-wins by default). Also duplicate row identity is P10-03.
- **P09-06 unknown/missing structure** (per frozen policy, §6): unknown
  top-level key, unknown `tables` key (incl. `monitorEvents` spelled as a
  table), unknown row field, missing one of the 13 `tables` arrays → reject.
- **P09-07 malformed text:** invalid UTF-8 byte (0xFF) in a string;
  lone-surrogate escape `\ud800`; overlong UTF-8; truncated JSON; trailing
  garbage; trailing comma; `NaN`/`Infinity`; numbers `01`, `+1`, `.5`,
  `1.0`, `1e3`, `-0` in integer fields. Each → typed reject, no partial doc.
  (Document strings are **not** NFC-normalized — only the BRC-39 password
  is; code points are preserved as-is.)
- **P09-08 header negatives:** `brc≠38`, wrong `title` (lane missing today —
  add it), `formatVersion≠1`, missing `exportedAt`/`sourceStorage`/`user`.
- **P09-09 timestamps:** valid §5.1 passes; `+00:00` offset, missing
  millis, space separator rejected (current code already does this);
  `2026-02-31…`, `2023-02-29…`, `2026-04-31…` per the frozen calendar
  decision (§6) — today these PASS, so this lane is RED until decided +
  implemented.
- **P09-10 base64 negatives:** whitespace inside value, URL-safe `-_`,
  missing padding, non-canonical trailing bits (`AR==` for `\x01` instead
  of `AQ==`) → reject, per frozen registry in §6.
- **P09-11 omission vs null:** absent optional ⇒ key absent in output
  bytes; explicit `null` for an optional typed field on input → per frozen
  policy (recommend reject). Assert no `":null` is ever emitted for absent.
- **P09-12 type negatives:** string where integer expected, `history` as
  JSON *string* instead of object (§5.3), hex fields (`txid`,
  `identityKey`, `blockHash`…) with odd length / non-hex / wrong length
  where the row schema fixes it (freeze per-field grammars, §6).

Proposed production symbols for the integrator (new module or extension —
decision theirs, not made here): a `WalletDocument` type tree mirroring
§7.1–7.14 + `sourceStorage`/`user`, `parse_brc38_document(bytes) ->
Result<…, Br38Error>`, `canonical_brc38_bytes(doc) -> Result<…, Br38Error>`
(JCS), with typed errors distinguishing `Invalid` / `Unsupported`
(e.g. float-domain, calendar, unknown-field `SPEC_GAP` refusals) /
`ResourceLimit`. Unsupported domains must fail explicitly, never coerce.

## 3. P10 — Export closure and import integrity, clause map

Module header `:81-84` states §8/§9 are "NOT enforceable at this row-level
boundary — recorded as GAP". Confirmed: no tables type, no ordering, no
foreign-key check, no import path exists in any inspected file.

| Clause | Requirement | Current state | Verdict |
|---|---|---|---|
| §6.1 singletons | Exactly one `user`, one `sourceStorage` | Neither type exists | **RED/GAP** |
| §6.2 owned tables | Every row with `userId` = exported user, 9 tables | Unmodelled (except output subset) | **RED/GAP** |
| §6.3 map tables | `txLabelMaps` via `txLabelId`, `outputTagMaps` via `outputTagId`; SHOULD verify the other end | Unmodelled | **RED/GAP** |
| §6.4 proof tables | `provenTxReqs` by txid match; `provenTxs` by referenced `provenTxId` | Unmodelled | **RED/GAP** |
| §6.5 exclusion | `monitor_events` MUST NOT be included | Nothing to exclude from; no parser to reject it | **RED/GAP** |
| §8 ordering | 13 arrays sorted by pinned keys (composite for the two map tables and `certificateFields` by `certificateId` then `fieldName`) | No sorting anywhere | **RED/GAP** |
| §9 relationships | 9 MUST rules: `transaction.userId`/`output.userId` = `user.userId`; `output.transactionId`, `commission.transactionId`, both ends of both map tables, `certificateField.certificateId` resolve in-document; preserve `user.activeStorage` even if ≠ `sourceStorage.storageIdentityKey` | No checks. ("Except optional unresolved references" — which refs are optional is a §6 freeze item.) | **RED/GAP** |
| §10 import | Preserve values/relationships/tombstones/status exactly; IDs MAY be preserved or consistently remapped; parse+preserve `activeStorage`/`syncStates` even if activation deferred | No importer, no store | **RED/GAP** |

**What a BRC-38 document alone recovers (state exactly this in tests/docs):**
the complete Wallet Toolbox dataset for one user — `user` + `sourceStorage`
settings + all 13 tables incl. tombstones, raw txs/BEEF/merkle paths,
certificate rows and fields, sync state. It does **not** carry root/profile
key material, mnemonics, or signing keys (§1 scope exclusion) — identity
recovery additionally needs the BRC-140/BRC-157 leg (P13). `certificateFields`
rows carry their stored `masterKey` base64 values as data; whether field
decryption is possible depends on material outside the document — do not
claim otherwise. A BRC-40 partial sync delta is not a BRC-38 export.

### P10 acceptance tests needed (exact)

- **P10-01 deterministic ordering:** build the P09-02 document with every
  array permuted → canonical bytes identical to the sorted original.
  Cover each §8 key incl. composites (`outputTagMaps` by `outputId` then
  `outputTagId`; `txLabelMaps` by `transactionId` then `txLabelId`;
  `certificateFields` by `certificateId` then `fieldName`).
- **P10-02 closure (§6):** row with foreign `userId` in each owned table →
  reject; map row whose parent is not exported → reject; `provenTxReq`
  whose txid matches no exported transaction / `provenTx` referenced by
  neither → reject per §6.4; document containing a `monitorEvents` table
  or a `rootKey`/`privateKey`-shaped extra field → reject (unknown-field
  policy), proving excluded secrets cannot smuggle in.
- **P10-03 duplicate identities:** duplicate PK in each table (even byte-
  identical duplicates), duplicate `(outputId,outputTagId)` /
  `(txLabelId,transactionId)` map pairs, duplicate
  `(certificateId,fieldName)` → reject.
- **P10-04 relationships (§9):** parametrize all 9 MUST rules — break one
  reference at a time (incl. `userId` mismatch on transaction and on
  output) → reject. Positive control: `user.activeStorage` ≠
  `sourceStorage.storageIdentityKey` preserved verbatim on round trip.
  Optional-reference exceptions only as frozen in §6.
- **P10-05 export→import→export byte equality:** with the test clock frozen
  and `sourceStorage` preserved as imported metadata (freeze, §6 — a
  re-export that regenerates `exportedAt`/`updated_at` can never be byte-
  equal; the test must either freeze both or compare excluding exactly
  those fields, and say which). IDs preserved ⇒ full byte equality.
  If the importer remaps IDs, assert graph isomorphism under a consistent
  renaming instead — pick one semantics and encode it.
- **P10-06 rejected import leaves prior state unchanged (transactional):**
  at the production store layer (Bend validator is pure and returns `Fail`
  before any commit — assert with a counting/commit-spy store: `commits==0`
  on every rejection in P10-02…04 and P12-07), snapshot a pre-populated
  disposable store (hash of all tables), run each failing import, assert
  snapshot identical afterwards; then a successful import, then a failing
  one, assert the successful state intact. Two-phase validate-then-commit;
  no partial rows.
- **P10-07 permutation equivalence:** semantically identical documents
  whose arrays/keys arrive permuted (and pretty-printed) → same imported
  dataset and same re-export bytes as P10-05.
- **P10-08 tombstone/status fidelity:** `isDeleted:true` rows and exact
  `status` strings survive import→export byte-identically (modulo the
  P10-05 frozen fields).

## 4. P11 — BRC-39 password and header contract, clause map

| Clause | Requirement | Current state | Verdict |
|---|---|---|---|
| §4.2 / §11 (R005/R006 in sweep) | Password: Unicode → **NFC → UTF-8**; no trim/case-fold/whitespace normalization | **Absent.** No password-typed input exists (`open_envelope` takes derived-key bytes, `:1395`); no NFC implementation in `pkgs/` (grep hits are disclaimers / a missing-dependency note in `app_provenance.bend`). Full UAX#15 NFC (Hangul composition, combining-class reordering) is a host-port duty — do not hand-roll a subset in Bend and claim equivalence. | **BLOCKED/HOST_ONLY** |
| §4.3 KDF | Argon2id MUST for new exports; 32-byte key; defaults iter 7 / memKiB 131072 / par 1 / hashLen 32 / saltLen 32; stronger allowed within §11.1 and encoded in header | `argon2id_port_availability() = Unavailable{}` (`:1553`); `needed_backend_result() = Fail{MissingDependency{}}` (`:1562`). No Argon2id or Blake2b in `pkgs/`, `adapters/`, `cli/`. PBKDF2 in `kdf.bend` is **not** a substitute (§9: reject KDF type ≠ 0x01, no alternate import mode). | **BLOCKED** |
| §5/§6 header | 33-byte BE header: `WDAT`, ver 1, protector 1, inner 38, KDF 1, flags 0, saltLen, nonceLen, iter BE4, memKiB BE4, par, hashLen, 12 reserved zero; then salt‖nonce‖ct‖tag | `parse_envelope_header:1342-1358` + gates `:1139-1272`: magic, version, protector, inner, KDF, flags, salt≥8, nonce≥1, zero iter/mem/par, hashLen=32, mem≥8·par (RFC 9106 §3.1), §11.1 bounds, reserved all-zero (bytes 21–32), minimum total length (33+salt+nonce+16). `parse_envelope:1365` first rejects non-octet words (`BadEnvelopeByte`). Parser is pure — no KDF/GCM reachable inside. | `PASS` (import side, contract tier) |
| §11.1 bounds | iter ≤14, memKiB ≤262144, par ≤4; importer MUST refuse out-of-bounds **before deriving**, MUST NOT refuse in-bounds | `envelope.bounds_gate:1247` inside the pure parser; in-bounds acceptance lane `om-envelope-in-bounds-ok` (iter 8). Exporter side vacuous (no exporter). | `PASS` import / vacuous export |
| §6.7 reserved | Zero on export; non-zero MUST reject on import | `envelope.reserved_gate:1253` over `all_zero(take 12 (drop 21))` (`:1356`); lanes `om-envelope-reserved-nonzero`, `brc39-invalid-reserved-header`. | `PASS` import |
| §9 KDF compat | Reject KDF type ≠ 0x01; no PBKDF2 fallback | `envelope.kdf_gate` + lane `om-envelope-bad-kdf`. | `PASS` (gate); derivation itself BLOCKED above |

Lane gaps in the existing §14.3 coverage (gates exist, lanes don't):
saltLength 0 (offset 9), memoryKiB 0 (15–18), parallelism 0 (19) have no
contract lane (salt 7, iter 0, hash 31 do); truncation is pinned only at
10 bytes. Error precedence for multi-fault files is the gate order
(min → magic → version → protector → inner → KDF → flags → salt → nonce →
zero-params → mem-floor → bounds → reserved → tail); §14.3 edits are
single-fault, so precedence is unpinned by the spec — accepted as-is, tests
must stay single-fault.

### Counting-KDF-before-allocation test design (P11 core deliverable)

Purpose: prove a malformed header never invokes the KDF (and never triggers
its memory allocation), for the **production importer composition** — Bend
purity proves the Bend-internal sequencing (`open_envelope` parses before
touching the key, `:1395-1396`; a host that derives before calling
`parse_envelope` would bypass it, and no host importer exists yet).

Shape (host language of the future importer; mirror identically if a Bend
Argon2id port with an injected derive function is built):

```
counting = { calls: 0, kibRequested: 0, paramsLog: [] }
fakeDerive(pwBytes, salt, {iterations, memoryKiB, parallelism, hashLength}):
    counting.calls += 1
    counting.kibRequested += memoryKiB        # allocation proxy: the ONLY
    counting.paramsLog.push({...})            # allocation point in the design
    return fixedDummyKey32                     # no real Argon2id work

importBrc39(bytes, passwordText, { derive, store }):
    hdr = parseEnvelope(bytes)                 # production parser, not a copy
    if hdr is Fail: return Fail(hdr.error)     # derive untouched below
    key = derive(nfcUtf8(passwordText), hdr.salt, hdr.argonParams)
    plain = openEnvelope(bytes, key)           # Bend/host GCM step
    ...validate BRC-38, then commit...
```

Acceptance assertions:

1. **Malformed corpus ⇒ `calls==0` and `kibRequested==0`** for every
   pre-derivation row: all §14.3 "before key derivation" edits (magic,
   version 2, protector 2, inner 39, KDF 2, flags 1, saltLen 0 and 7,
   nonceLen 0, iter 0, memKiB 0, par 0, hashLen 31, reserved byte, memKiB
   31 with par 4, iter 15, memKiB 262145, par 5, iter/memKiB `0xFFFFFFFF`)
   plus truncations at lengths 0/3/32/33/64-below-tail and a non-octet
   (`256`) header word. The `0xFFFFFFFF` rows are the hostile-cost cases:
   they must be rejected by counting alone — **never feed them to a real
   Argon2id** (no expensive run, no parallel memory-hard work).
2. **Positive controls ⇒ `calls==1`:** valid Vector-1 header (dummy key
   will fail GCM — fine, the count is the assertion) and in-bounds
   iter-8 header. A vacuous counter that never increments fails here.
3. **Allocation dimension:** `kibRequested` is recorded at the derive call
   site only; parser slicing of the already-in-memory file bytes is not
   Argon2id allocation and is expected. Optionally corroborate on the real
   binding with wall-time/RSS on the `0xFFFFFFFF` rows (secondary; the
   counter is primary evidence).
4. **Bend-side equivalent (if the port lands in Bend):** thread a
   `CountingDerive{calls:Nat, kib:U32}` state through the injected derive
   function; fixture asserts `(Fail{…}, calls==0)` per malformed lane and
   `calls==1` on the valid lane. Mark any host-sequencing claim `HOST_ONLY`
   — a Bend law over `open_parsed_envelope(Fail{…},key)` does not prove a
   host called parse first.

### P11 acceptance tests needed (exact)

- **P11-H1 header table:** every §14.3 single-edit row (`0039.md:385-409`)
  → exact typed error from `parse_envelope` + counting assertions above.
  Add the three missing lanes (saltLen 0, memKiB 0, par 0).
- **P11-H2 truncation:** lengths 0, 3, 4 (magic only), 10 (existing),
  32, 33, 33+salt−1, 33+salt+nonce−1, tail-minus-tag (15-byte tag) →
  `TruncatedEnvelope` (or `BadEnvelopeByte` for >255 words) before derive.
- **P11-H3 byte order:** iter bytes `00000008` parses as 8 (accept);
  `08000000` parses as 134217728 → `Argon2ParamsOutOfBounds`. Same probe
  for memKiB. Proves big-endian (§5) rather than host-order reads.
- **P11-H4 bounds boundaries (parse-only, no derivation):** accept
  iter 1/mem 8/par 1 (mem-floor edge) and iter 14/mem 262144/par 4
  (mem≥32 satisfied); reject iter 15, mem 262145, par 5 (existing lanes),
  each at `calls==0`. MUST-NOT-refuse-in-bounds is asserted by `Done`, not
  by running Argon2id at hostile sizes.
- **P11-P1 NFC equivalence (host port lane, BLOCKED until Argon2id port):**
  Vector-1 password `Café wallet export` NFC (`436166c3a920…`) and NFD
  (`43616665cc81…`) both derive `bf0d243b…bc55` and open the file (§14.1).
  Extra canonical equivalences: `Å` vs `A`+U+030A; U+2126 (Ohm) vs U+03A9.
- **P11-P2 non-equivalence:** trailing/leading space, doubled space, case
  change (`café` vs `Café`), ligature `ﬁ` (U+FB01 — NFKC would fold it,
  NFC must not) vs `fi` → different derived keys → GCM auth failure at the
  importer. Proves no trim/case-fold/compatibility normalization (§4.2).
- **P11-P3 invalid passwords:** lone surrogate in the host string input,
  invalid UTF-8 if password arrives as bytes → explicit typed rejection
  (e.g. `BadPasswordEncoding`) **before** encoding — a JS `TextEncoder`
  would silently substitute U+FFFD; that path must be guarded. Empty
  password: `SPEC_GAP` (§6) — freeze reject-vs-derive, then test it.
- **P11-K1 real Argon2id profile (host port, one bounded run per vector,
  sequential):** RFC 9106 Argon2id vectors through the port boundary
  (tiny parameters, native library), then canonical Vector 1:
  NFC password bytes above, salt `000102…1f`, iter 7 / memKiB 131072 /
  par 1 / hashLen 32 → `bf0d243b3ac3d65758c7b9e133431947463df931b3574a2dc
  8eb3ea70e42bc55` (`0039.md:345`). Second run, Toolbox salt (file bytes
  33–65) + password `Café synthetic pw` → `7fc68375…94ba0`
  (`brc39_vectors.jsonl:2`). Fixture keys in `brc39_vectors.jsonl` are
  precomputed externally today — K1 is what ties in-repo code to them.
  State explicitly what Bend verifies (header parse, key-width, GCM open)
  vs what the port boundary verifies (Argon2id itself).
- **P11-K2 no-substitution:** KDF-type ≠ 1 already gates at `calls==0`;
  assert the PBKDF2 module is never reachable from the BRC-39 importer
  composition (import-graph inspection + counting stub of a distinct type).

## 5. P12 — BRC-39 authenticated round trip, clause map

| Clause | Requirement | Current state | Verdict |
|---|---|---|---|
| §4.4 cipher | AES-256-GCM, 32-byte random nonce, 16-byte tag, key = Argon2id output | Primitive real (`aes_gcm_encrypt/decrypt:3089/3135`; non-96-bit IV via GHASH `j0`, so 32-byte nonce works; decrypt releases plaintext only when `tag_diff==0`, `:3093-3106`). Width enforced at envelope layer (`exactly_32` key, `:1391`; last-16-bytes tag split, `:1382-1385`; empty AAD, `:1385`). | `PASS` primitive + envelope open |
| §7 export | Steps 1–10: valid BRC-38 → canonical serialization → NFC → random salt → Argon2id → random nonce → header → encrypt → emit `wallet.brc39` | **No composed exporter.** `envelope.assemble:1274` builds only the parsed record; no header serializer, no `seal_envelope`, no RNG interface, no file emission. Generic `aes_gcm_encrypt` is unwired. The conformance harness encrypts with Node crypto instead (`authenticated_backup.mjs:9-14`). | **RED/GAP** |
| §8 import | Steps 1–9: parse/validate → password → NFC → derive from **encoded** salt/params → GCM → reject on auth fail → parse UTF-8 JSON → validate BRC-38 → only then commit | Steps 1–2 + 6–7-under-supplied-key implemented (`open_envelope:1395`). Steps 3–5 caller duty (comment `:1393`). Steps 8–9 absent: correctly-keyed empty/garbage plaintext returns `Done` (lane `brc39-authenticated-empty-bytes` pins this). **Key-binding flaw:** `open_parsed_envelope:1390` discards salt/params, so editing a salt byte or iter 7→8 (in bounds) with the *original* key still returns `Done{plaintext}` at the Bend boundary; only a real importer that re-derives from the edited header catches it. | `PARTIAL` + `HOST_ONLY` |
| §10 | Same AES-GCM primitive as BRC-2, nonce in header (not prepended), no AAD | Exactly as built; lane `brc39-header-is-not-aad` pins it. Do not "harden" with AAD — breaks Toolbox/Vector-1 interop. | `PASS` |
| §12 | Weak-password warnings etc. | Host duty, no host. | `HOST_ONLY` |

### Published BRC-39 vectors — where they live

Authoritative source is the pin itself, `0039.md §14` (`:327-409`):
plaintext (874 B, SHA-256 `e76c1eb7…e48c`, `:329-333`), Vector 1 table
(password NFC/NFD bytes, salt, nonce, derived key `bf0d243b…bc55`, header,
ciphertext prefix, tag, 987-byte file SHA-256 `90e7c4cb…30a0`, `:337-351`),
Vector 2 full Toolbox 2.14.4 file hex (987 B, SHA-256 `6343ecc8…6e6f`,
`:353-379`), and the 22-row refusal table (`:385-409`).

In-repo mirrors: `conformance/fixtures/outpoint-metadata/brc39_vectors.jsonl`
(3 lines: Vector-1 fields incl. derived key; Toolbox full file + derived
key `7fc68375…94ba0`; tag-tampered expectation); contract-runner literals
`env_vector1()` (129-byte synthetic assembly, parse-only) and
`env_toolbox_vector2()` (full file, parse-only) in
`outpoint_metadata_contract_runner.bend:110-119`; compiled open lanes in
`authenticated_backup.mjs:66-67` via `check_receipts_and_positions.mjs`.
Note the full Vector-1 file is **never stored** — the harness reconstructs
it with Node crypto and hash-checks it (`:31-34`), which is sound evidence
for import but is not a Bend exporter test.

### P12 acceptance tests needed (exact)

- **P12-01 Vector 1 seal (BLOCKED until a Bend/host `seal_envelope` exists):**
  production seal with stub-entropy salt `000102…1f` / nonce `202122…3f`
  (test fixtures fed through the entropy interface — deterministic inputs
  are test-only) and the K1-derived key → exact 987-byte file, SHA-256
  `90e7c4cb…30a0`, header bytes `57444154…0000`, ciphertext prefix
  `dc61aed5…`, tag `7d5ad6d1…`. Calling Node crypto here (as today's
  harness does) does **not** satisfy this lane.
- **P12-02 Vector 1 + Toolbox open via the password path:** NFC password →
  host Argon2id (K1) → Bend open → plaintext [874, `e76c1eb7…`] → P09
  document parse succeeds. Two expensive derivations, sequential, separate
  bounded invocations. Today's lanes supply precomputed keys — P12-02 is
  the missing composition.
- **P12-03 NFD password opens Vector 1** (P11-P1 at the importer level).
- **P12-04 wrong password / changed salt:** wrong password → different key
  → `EnvelopeCryptoFailure/AuthenticationFailed`. Salt-content byte flip
  (lengths unchanged) and iter 7→8 (in bounds) → importer re-derives →
  auth failure. (At the raw Bend boundary with the stale key these still
  return `Done` — record that as the known `HOST_CONTRACT` limitation;
  P12-04 must run through the production importer.)
- **P12-05 tamper (§14.3):** first ciphertext byte (offset 97, XOR 01),
  last tag byte (offset 986, XOR 01), nonce byte → `AuthenticationFailed`,
  zero plaintext bytes emitted, store commit count 0 (P10-06 spy). Lanes
  exist (`brc39-ciphertext-tampered`, `brc39-tag-tampered` via
  `brc39_vectors.jsonl:3`, `brc39-nonce-tampered`); add the no-partial-
  plaintext + no-commit assertions around them.
- **P12-06 malformed authenticated plaintext:** fabricate with the fixture
  key via a clearly-labelled test-only encryptor: empty plaintext, `not
  json`, valid JSON with `brc:39`, BRC-38 missing a `tables` array,
  duplicate-key document → GCM succeeds but importer rejects at §8 steps
  8–9, store unchanged. (Bend `open_envelope` returning `Done{[]}` for the
  empty case is the pinned boundary behaviour, not a pass.)
- **P12-07 unavailable vs auth failure:** importer with no Argon2id backend
  + valid header → typed `MissingDependency`/`Unavailable` *before* any
  GCM attempt (counting derive/GCM spies 0), distinct from
  `AuthenticationFailed`. Existing pins: `argon2id_port_availability() ==
  Unavailable`, `aes_gcm_port_availability() == Available`
  (`authenticated_backup.mjs:64-65`).
- **P12-08 key-width/profile negatives (existing lanes, retain):**
  16/24/31-byte keys → `BadKeyLength`; non-octet key → `BadByte`;
  header-as-AAD fabrication → `AuthenticationFailed` (no-AAD profile).
- **P12-09 entropy discipline:** production seal draws salt and nonce only
  from the host entropy interface (32 B each, fresh per export — two seals
  of the same document/password differ in salt/nonce/file hash); the
  deterministic stub is confined to tests. Nonce is never truncated to a
  convenient API width (32 B into GCM `j0` is already exercised).
- **P12-10 P09→P12 composition:** feed P09-02 canonical bytes through the
  production export and import paths (not Node fabrication) → recovered
  bytes identical, document validates, P10-05 equality holds end-to-end.

## 6. Decisions the integrator must freeze before tests can encode them

The pin is silent or internally loose on each of these; they are
`SPEC_GAP` items, not auditor inventions. Recommended defaults given, but
each needs one explicit choice recorded with the test:

1. **Unknown fields** — recommend reject at top level / `tables` / row
   level (closed canonical schema); preserve-but-validate-types in the
   open nested objects (`history`, `syncMap`, errors).
2. **Duplicate keys** — reject at every nesting level during parse.
3. **Calendar validity** — recommend reject non-calendar timestamps
   (Feb 31, Feb 29 non-leap, Apr 31); today `valid_timestamp` accepts them.
4. **Number domain** — recommend integer-lexeme → U64/i64 for all schema
   numeric fields; reject fraction/exponent/`-0`/overflow. State whether
   opaque nested numbers follow the same rule (recommended: yes).
5. **Explicit `null`** for optional fields on import — recommend reject
   (absent = omitted, §5.4); never emit `null` for absent on export.
6. **Binary-field registry** — reconcile §5.2's 8 fields with §7's
   `<base64>` placeholders (`reference`, `derivationPrefix/Suffix`,
   `Certificate.type/serialNumber`, `CertificateField.masterKey`); freeze
   the per-row list + strict padding/canonical-bits rules (P09-10).
7. **Per-field grammars** from §7 examples (hex lengths for `txid`/
   `identityKey`/`blockHash`/`merkleRoot`/`certifier`/…; `revocationOutpoint`
   as `<txid>.<vout>`; `chain`/`dbtype` vocabularies) — examples, not a
   type table, so freeze deliberately and label stricter-than-pin rules.
8. **Optional foreign keys** — which §9 references may be unresolved
   ("intentionally stores an optional unresolved reference", §9) per the
   Toolbox schema; and whether §6.2's `userId` scoping extends §9's two
   listed `userId` rules to baskets/commissions/tags/labels/certificates/
   syncStates (recommended: yes, §6.2 is explicit).
9. **Array order on import** — recommend accept any order semantically,
   always emit §8-sorted canonical bytes (P10-01/P10-07 encode this).
10. **Re-export byte equality** — freeze clock + `sourceStorage`
    preservation (P10-05), or define the excluded-fields comparison.
11. **ID remapping on import** — preserve-exact (recommended for the first
    importer; §10 permits it) vs remap-with-isomorphism-test (P10-05).
12. **Empty password** — spec neither forbids nor blesses it; freeze
    reject-vs-derive before P11-P3.
13. **NFC/Argon2id placement** — recommend host port (JS/Rust/wallet
    adapter) supplying NFC-UTF-8 bytes + derived key to the existing Bend
    parser/opener, with a Bend-side `seal_envelope` built on the existing
    AES-GCM primitive for the header/ciphertext half. Whatever is chosen,
    the counting-KDF lane (§4) must wrap the production composition, and
    docs must state what Bend does not verify (NFC equivalence, Argon2id
    correctness, key-to-header binding, plaintext BRC-38 validity).

## 7. Bottom line per package

- **P09: RED.** Header triple + timestamp shape + one row subset exist;
  the canonical document (JCS, schema, encodings) does not. Tests P09-01…12
  are the acceptance bar; P09-01 reuses the §14 golden document.
- **P10: RED.** Closure, ordering, integrity, transactional import are
  entirely absent and disclaimed in-module. Tests P10-01…08, with the
  unchanged-on-reject property proven at a yet-to-exist store layer.
- **P11: PARTIAL (`PASS` header contract / `BLOCKED` NFC+Argon2id).**
  Parser is production-shaped and pure; password handling has no surface.
  Counting-KDF-before-allocation design is specified in §4 above and must
  be built around the real importer once a port exists; hostile-cost
  headers must only ever meet the counter.
- **P12: PARTIAL (`PASS` supplied-key open / `BLOCKED` seal + password
  path).** Both published §14 files open through Bend under fixture keys
  with tamper lanes retained; no file can yet be produced or imported
  end-to-end by this stack. Tests P12-01…10, with published vectors taken
  from `0039.md §14` via `brc39_vectors.jsonl` / the retained runners.
