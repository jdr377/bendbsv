# N08–N15 findings — BRC-38 portable wallet document fields

Package: N08–N15 (bead `bsv-j64p.266`), worker-b, Ember Sweep 9.
Directory: `conformance/core-wave-9/brc38/fields/`.

Pinned source: `ReferenceRepos/BRCs/outpoints/0038.md`,
sha256 `57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6`,
verified at every run and cross-checked against the BRC-38 entry of
`planning/brc-coverage.json`. Requirement IDs: BRC-0038-R001..R025 in
`planning/brc-formalization/REQUIREMENTS.jsonl`.

Deliverables in this directory:

| File | Purpose |
|---|---|
| `inventory.json` | SS2–7 field inventory: 167 entries, each pinned name mapped exactly once to `{table, field, kind, decoder, encoder, optionality, json_type, width, citations, requirements}`, plus 12 syncMap entity names and 9 recorded pin ambiguities. |
| `inventory_check.py` | Independent extraction of the same field set from the pinned markdown; fails on a dropped field, a duplicate mapping, an inventory field the pin does not name, a missing table/syncMap entity, or a citation that is out of section or does not name its field. `--self-test` proves the drop/duplicate/extra mutants are rejected. |
| `gen_fixtures.py` | Independent oracle and fixture generator. Imports only the stdlib and the Wave-7 `jcs_oracle`; never imports or reads `pkgs/protocols/brc38_document.bend`. Row-field metadata is read from `inventory.json` (itself extracted from the pin). |
| `fixtures.jsonl` | 222 JSONL rows: `id, group, capability, status, input.bytes_hex, expected.value, oracle, note, pin`. |

Independence statement: the oracle logic, SS8 sort tuples, SS9 relations and
tag policy were written from the pinned prose. `inventory_check.py` parses the
pin only. No file here imports or parses the Bend codec's schema. The
production codec was read only to fill in the DISCREPANCY rows below; those
are static readings, never executed in this package (no `bend` run was allowed).

## Counts

| Group | Rows | Capabilities |
|---|---|---|
| N09 | 53 | validate (50), canonical (3) |
| N10 | 33 | validate (32), canonical (1) |
| N11 | 35 | validate (30), canonical (3), validated-canonical (2) |
| N12 | 31 | validate |
| N13 | 27 | validate |
| N14 | 17 | validate |
| N15 | 26 | validate (25), validated-canonical (1) |
| **total** | **222** | 213 validate, 7 canonical, 2 validated-canonical |

Expected outcomes: 73 `ok`, 7 `ok:<canonical text>`, 142 tagged failures.

Commands and exit codes (all cheap Python, no Bend):

| Command | Exit |
|---|---|
| `python -B inventory_check.py` | 0 (`167 pin fields == 167 inventory entries`) |
| `python -B inventory_check.py --self-test` | 0 (dropped / duplicate / extra all REJECTED) |
| `python -B gen_fixtures.py` | 0 (writes 222 rows) |
| `python -B gen_fixtures.py --check` | 0 (`222 rows, 746668 B`) |
| `python -B gen_fixtures.py --check <one-byte-altered copy>` | 1 (MISMATCH, tracked file untouched) |
| `python -m py_compile inventory_check.py gen_fixtures.py` | 0 |

## Tag policy used by the oracle

The pin names no machine tags; the mapping is an interface decision and is
recorded here and in `inventory.json` AMB-09:

- unparseable text, duplicate members, non-integer/oversized numbers, invalid
  UTF-8 → `BadDocument`
- `brc`/`title`/`formatVersion` → `BadExportHeader`
- `exportedAt` (missing, non-string, malformed, calendar-invalid) → `BadTimestamp`
- singleton `sourceStorage`/`user` shape → `BadDocument`; a present member of the
  wrong JSON type → `WrongType`; `tables` shape → `MissingTable`/`UnknownTable`
- row field type/grammar (timestamp form, base64 grammar, history/notify/syncMap/
  error shapes) → `WrongType`
- required row key absent (primary key, SS9 foreign key, history/notify/syncMap) → `MissingKey`
- duplicate primary key → `DuplicateIdentity`; SS8 order → `UnsortedTable`
- `userId` disagreement → `UserMismatch`; unresolved SS9 reference → `DanglingReference`
- secret-like member name → `SecretLikeField` (local marker policy: privatekey,
  rootkey, mnemonic, seed, password as case-insensitive substrings)

Every negative row has exactly one defect. `status` is `ok` for rows where the
static reading of the codec agrees, and `DISCREPANCY` for the seven rows listed
below (they were not tuned to the implementation).

## DISCREPANCIES (oracle expectation vs current production codec)

Static reading of `pkgs/protocols/brc38_document.bend` at the sweep base. Two
classes were found.

### Class A — user singleton key type (1 row)

`w9-n12-07-user-id-string`, capability `validate_brc38`, oracle `Fail:WrongType`.

Exact document text (decoded from `bytes_hex`):

```json
{"brc":38,"exportedAt":"2026-04-23T20:00:00.000Z","formatVersion":1,"sourceStorage":{"chain":"main","created_at":"2026-04-23T20:00:00.000Z","dbtype":"SQLite","maxOutputScript":1024,"storageIdentityKey":"028888888888888888888888888888888888888888888888888888888888888888","storageName":"Primary Wallet Storage","updated_at":"2026-04-23T20:00:00.000Z"},"tables":{"certificateFields":[],"certificates":[],"commissions":[],"outputBaskets":[],"outputTagMaps":[],"outputTags":[],"outputs":[],"provenTxReqs":[],"provenTxs":[],"syncStates":[],"transactions":[],"txLabelMaps":[],"txLabels":[]},"title":"User Wallet Data Format","user":{"activeStorage":"022222222222222222222222222222222222222222222222222222222222222222","created_at":"2026-04-23T20:00:00.000Z","identityKey":"021111111111111111111111111111111111111111111111111111111111111111","updated_at":"2026-04-23T20:00:00.000Z","userId":"1"}}
```

The only defect is `"userId":"1"` (string where SS7.1 shows an integer).
Oracle: type defect in a row → `WrongType`. Static codec reading:
`br38_validate.pipeline4` calls `br38_user_of` before the typed row checks;
`br38_field_int` on a string yields `None` and `br38_user_of.int` returns
`Fail{BadDocument}`. So the codec would report `BadDocument`, not `WrongType`.
This is the only row in this package where a *present* singleton key's type is
classified differently. (A missing userId is `BadDocument` in both readings and
is covered by `w9-n12-06`.)

### Class B — SS9 relations not checked beyond outputs (6 rows)

The codec's `br38_fk_check` walks only `tables.outputs` (`transactionId`). The
pin's SS9 minimum list also requires commissions, both map tables and
certificate fields. For these rows the oracle expects `Fail:DanglingReference`
but the codec has no check, so it would return `ok`. This overlaps the N19
(SS8–9) scope and is reported here because the rows live in N13–N15.

| Fixture | Defect | Exact defective row text |
|---|---|---|
| `w9-n13-16-commission-dangling-tx` | `commissions[0].transactionId=999`, transactions only `{42}` | `{"commissionId":3,"created_at":"2026-04-23T20:00:00.000Z","isRedeemed":false,"keyOffset":"offset","lockingScript":"bG9jaw==","satoshis":5,"transactionId":999,"updated_at":"2026-04-23T20:00:00.000Z","userId":1}` |
| `w9-n14-08-output-tag-map-dangling-output` | `outputTagMaps[0].outputId=999`, outputs only `{11}` | `{"created_at":"2026-04-23T20:00:00.000Z","isDeleted":false,"outputId":999,"outputTagId":4,"updated_at":"2026-04-23T20:00:00.000Z"}` |
| `w9-n14-09-output-tag-map-dangling-tag` | `outputTagMaps[0].outputTagId=999`, outputTags only `{4}` | `{"created_at":"2026-04-23T20:00:00.000Z","isDeleted":false,"outputId":11,"outputTagId":999,"updated_at":"2026-04-23T20:00:00.000Z"}` |
| `w9-n14-10-tx-label-map-dangling-label` | `txLabelMaps[0].txLabelId=999`, txLabels only `{5}` | `{"created_at":"2026-04-23T20:00:00.000Z","isDeleted":false,"transactionId":42,"txLabelId":999,"updated_at":"2026-04-23T20:00:00.000Z"}` |
| `w9-n14-11-tx-label-map-dangling-tx` | `txLabelMaps[0].transactionId=999`, transactions only `{42}` | `{"created_at":"2026-04-23T20:00:00.000Z","isDeleted":false,"transactionId":999,"txLabelId":5,"updated_at":"2026-04-23T20:00:00.000Z"}` |
| `w9-n15-09-certificate-field-dangling-cert` | `certificateFields[0].certificateId=999`, certificates only `{6}` | `{"certificateId":999,"created_at":"2026-04-23T20:00:00.000Z","fieldName":"email","fieldValue":"alice@example.com","masterKey":"bWFzdGVy","updated_at":"2026-04-23T20:00:00.000Z","userId":1}` |

The full input bytes for each row are the `bytes_hex` value of that fixture id
in `fixtures.jsonl`.

No other static disagreement was found across the 222 rows. In particular the
row-timestamp tag convention (`WrongType` for a malformed `created_at`/`when`,
`BadTimestamp` for `exportedAt`) matches the codec's check order, and the
`§7`-only base64 fields (`transactions.reference`, `derivationPrefix`,
`derivationSuffix`, `certificate.type`, `serialNumber`, `masterKey`) are
enforced as base64 by both the oracle and the codec even though SS5.2 does not
list them (a pin ambiguity, not a disagreement).

## Per-ID detail

### N08 — inventory (BRC-0038-R005..R019)

- Coverage: all 167 fields named by SS2–SS7, including the 8 SS5.2 binary
  fields and the 5 SS5.3 structured fields, the 13 tables, the document header,
  `sourceStorage` and `user`. Every field is mapped exactly once; the check
  re-derives the set from the pinned markdown.
- Pin citations: SS2 lines 47–54, SS3 55–63, SS4 65–114, SS5 115–165,
  SS6 166–219, SS7 220–516. Each entry also cites its own line(s).
- Discrepancy: none (the extraction never consults the codec).
- First missing check: `inventory_check.py` is not yet wired into a gate or
  runner receipt, so nothing enforces it automatically. Remaining pin
  ambiguities (see `inventory.json` AMB-01..09): which SS7 fields are optional,
  no mandated hex grammar, syncMap inner shape only exemplified, the SS5.2 vs
  SS7 base64 field set, calendar validity, unknown members, empty base64,
  history/notify exactness, and local tag naming.

### N09 — SS5.1/5.4, SS3–4 document shape (BRC-0038-R003,R005,R006,R007,R010)

- Coverage (53 rows): valid minimal and full documents; explicit `null` vs
  omitted for a row field and for `errorLocal`; present `false`, `0` and `""`;
  omitted optional fields; `exportedAt` absent/null/no-millis/1-digit/6-digit/
  offset/lowercase-z/space; leap day valid and invalid, Feb 30, Apr 31, month 13,
  day 00, hour 24, minute 60, second 60; row-level and history-level timestamp
  precision; `2^53-1` vs `2^53`; fraction, exponent, leading zero; duplicate
  member; `-0` (validate and canonical); top-level array; header `brc` string/39,
  wrong title, version 2 and 1.0; tables absent/array/outputs absent/outputs
  null/unknown monitorEvents; unknown top-level member; row not object;
  duplicate primary key; unsorted table; two canonical rows.
- Pin citations: SS3 55–63, SS4 65–114, SS5.1 117–124, SS5.4 162–165.
- Discrepancy: none.
- First missing check: none of the required N09 evidence is absent from the
  fixture set. Residual limits: explicit `null` is only rejected where the
  codec knows a type (unknown members stay untyped), and calendar validity is a
  reading of "UTC" (SS5.1 does not literally list impossible dates).

### N10 — SS5.2 binary fields (BRC-0038-R008)

- Coverage (33 rows): each of the eight SS5.2 fields accepts a valid value;
  0-, 1-, 2- and 3-byte residues (`""`, `QQ==`, `QUI=`, `QUJD`) across fields and
  all eight at once; canonical output preserves the base64 text (no
  re-encoding); missing padding (both residues), excess padding, padding after a
  full quantum, inner/leading/trailing/newline whitespace, URL-safe alphabet,
  `+`/`/` control, `=` placement, pad in the middle, length 1, non-zero trailing
  bits, invalid character, padding-only; hex-looking values, an ungrammared
  hex field, and the SS7-only base64 fields.
- Pin citations: SS5.2 125–141; each row also cites its SS7 line.
- Discrepancy: none.
- First missing check: the SS7-only base64 fields are enforced although SS5.2
  does not mandate them (AMB-04), and the parser's 8192-code-point string limit
  is a local resource bound that can reject large `rawTx`/`inputBEEF` (S16 J06);
  no over-limit row is included here on purpose.

### N11 — SS5.3 structured fields and canonical JSON (BRC-0038-R003,R009)

- Coverage (35 rows): `history` empty/one note/extra member/string/array/
  missing notes/notes non-array/element non-object/missing what/what int/when
  malformed/absent; `notify` empty/element string/missing ids/ids non-array/
  absent; `syncMap` full example/empty object/arbitrary nested/string/array/
  absent; `errorLocal` valid/absent/empty/code int/stack int/null/string;
  `errorOther` valid; canonical escapes, UTF-16 key order (`z < é < U+10000 < U+FFFD`),
  no double encoding, newline parity.
- Pin citations: SS5.3 142–161; SS7.3 253–297; SS7.14 466–516.
- Discrepancy: none.
- First missing check: the deep `syncMap` inner shape (`entityName`, `idMap`,
  `count` types, idMap contents) is not checked by the codec and is only
  exemplified by the pin (AMB-03); the oracle deliberately enforces no more
  than object-ness.

### N12 — SS7.1–7.3 user, proven transaction, request (BRC-0038-R015)

- Coverage (31 rows): each row valid alone and together; `activeStorage`
  mismatch preserved; user id absent/string, user not object, user absent,
  identityKey int, created_at malformed, secret-like user member,
  sourceStorage absent/missing key; provenTx id absent/string, txid int,
  height/index 0, merklePath invalid, rawTx empty; provenTxReq history/notify
  absent, status int, attempts 0/-1, notified false, provenTxId unresolved,
  txid not equal to the transaction's; duplicate and unsorted provenTxs.
- Pin citations: SS6.1 170–175, SS7.1–7.3 224–297, SS8 517–534, SS9 535–552.
- Discrepancy: `w9-n12-07-user-id-string` (Class A above).
- First missing check: `provenTxReq.provenTxId` closure is intentionally not a
  document-integrity rule (SS6.4 is export selection), and the user singleton
  cannot express a cardinality defect beyond "not an object".

### N13 — SS7.4–7.7 baskets, transactions, commissions, outputs (BRC-0038-R016)

- Coverage (27 rows): linked payment (basket + transaction + commission +
  output); basket name int, isDeleted 0, userId 2, id absent; transaction id
  absent, satoshis −1/max-safe/2^53, version float, isOutgoing int, reference
  invalid, txid int, description ""; commission keyOffset int, dangling
  transactionId, transactionId absent, isRedeemed false; output full row,
  spentBy absent/unresolved, basketId unresolved, dangling transactionId,
  lockingScript invalid, derivationPrefix valid, zero boundaries, inverted
  flags.
- Pin citations: SS7.4–7.7 298–381; SS8 523–526; SS9 541–548.
- Discrepancy: `w9-n13-16-commission-dangling-tx` (Class B).
- First missing check: SS9 closure for `commissions.transactionId` (the codec
  only checks outputs).

### N14 — SS7.8–7.11 tags, labels and maps (BRC-0038-R017)

- Coverage (17 rows): all four rows valid; the same numeric id in two tables;
  duplicate composite identities in both maps; unsorted vs sorted output tag
  maps for one output; tag userId mismatch; four dangling map sides; missing
  composite member; `isDeleted` string; label int; tombstones for tag and map;
  missing map transactionId.
- Pin citations: SS7.8–7.11 383–432; SS8 527–530; SS9 545–548; SS10 562.
- Discrepancy: `w9-n14-08`, `-09`, `-10`, `-11` (Class B).
- First missing check: SS9 closure for both map tables (not checked).

### N15 — SS7.12–7.14 certificate, field, sync rows (BRC-0038-R018,R019)

- Coverage (26 rows): all three rows valid; arbitrary revocationOutpoint and
  int; certificate type invalid; signature `""`; duplicate/unsorted/multi-name
  certificate fields; dangling certificate; masterKey invalid; JSON-looking
  fieldValue; syncState valid, errors absent, errorLocal empty, syncMap absent/
  string, status int, init false, satoshis 0, when malformed, errorLocal null,
  duplicate id, errorOther with stack, stack int; inactive operational values
  preserved through validate and canonical.
- Pin citations: SS7.12–7.14 433–516; SS8 531–533; SS9 549; SS10 565–571.
- Discrepancy: `w9-n15-09-certificate-field-dangling-cert` (Class B).
- First missing check: SS9 closure for `certificateFields.certificateId`, and
  the deep syncMap shape (same as N11).
