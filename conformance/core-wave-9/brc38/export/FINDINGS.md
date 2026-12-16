# Ember Sweep 9 - worker C - N17-N20 BRC-38 export closure, proof closure, ordering/integrity and import plan

Package N17-N20, bead `bsv-j64p.266`. All work is under
`conformance/core-wave-9/brc38/export/` only. No Bend, proof, fixture suite or
build was run (the coordinator owns the heavy queue); the executed evidence is
the independent Python oracle in this directory. No database, network or
sibling wallet was touched, nothing was committed.

**Pin verification (computed this session, read-only).**
`Get-FileHash -Algorithm SHA256 ReferenceRepos\BRCs\outpoints\0038.md` =
`57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6`, matching
`planning/brc-coverage.json:452` and the `source.sha256` of every
BRC-0038 requirement in `planning/brc-formalization/REQUIREMENTS.jsonl`.
Inspected codec: `pkgs/protocols/brc38_document.bend` at HEAD `c1cf164`
(working tree clean; the file was last extended by `11c2899`, which only
appends the BRC-39 boundary after line 2294). All line citations below are in
the reviewed §6-§10 region (lines 1-2294) and were taken from the
line-numbered reader.

## Status

| ID | Requirements | Verdict | Executed evidence | First missing check |
|---|---|---|---|---|
| N17 | BRC-0038-R011, R012, R014 | PARTIAL | 11 oracle cases PASS (`--run`), self-test selection IDs | No Bend `select_export` exists; after applying the proposed patch: `bend pkgs/protocols/brc38_document.bend --check-only`, then a Wave 9 runner capability for selection |
| N18 | BRC-0038-R013 | PARTIAL | 9 oracle cases PASS, missing-source-row and importer view modelled | Same: no Bend proof closure; needs the N17 patch dependency plus a runner capability |
| N19 | BRC-0038-R020, R021 | PARTIAL | 36 oracle cases PASS incl. both Wave-8 regressions and a new §8 defect | Six of seven §9 FK edges and two §9 userId obligations are not checked by current Bend; the §8 export sort drops the final table. Run `wave9_driver_rows.jsonl` on current Bend to reproduce, then after the patch |
| N20 | BRC-0038-R022, R023 | PARTIAL | 9 oracle cases PASS including injected late-validation/save failure | No Bend import plan exists; host apply/rollback is a model, not Bend evidence |

Verdicts follow AGENTS.md §4: **contract** (proposed signatures below),
**vectors** (the executed Python oracle), **general proof** (not attempted; the
bounded structural law is stated only), **kernel** (not attempted).

## Conventions used by the model and the proposed patch

- `source` snapshot: a host-supplied object keyed by the 13 BRC-38 table names
  (raw rows for every owner) plus `users`, `settings` and the storage-global
  `monitorEvents`. The host maps Wallet Toolbox names to the portable names;
  Bend never sees a database.
- Selection output is exactly the 13 BRC-38 tables plus one `user` row and one
  `sourceStorage` object. `monitorEvents` is never copied (§6.5).
- Import plan rows are carried verbatim, so numeric primary IDs are preserved
  (§10 MAY; remapping is not mandatory and is not planned).
- The Python model in `oracle_export_plan.py` models the **target** acceptance
  pipeline (after the proposed patches). Document-level cases marked
  `pre_fix_fail: true` in `cases.jsonl` are expected to FAIL on current Bend and
  pass afterwards.

---

## N17 - §6.1-6.3 and §6.5 pure export selection from supplied source tables

### Requirement and pin lines

Pinned text `ReferenceRepos/BRCs/outpoints/0038.md` (sha256 above):

- §6.1 Required Singletons, lines 170-175: exactly one `user` row for the
  requested identity and exactly one `sourceStorage` object from the exporting
  storage's settings row.
- §6.2 User-Owned Tables, lines 177-190: every row of `output_baskets`,
  `transactions`, `commissions`, `outputs`, `output_tags`, `tx_labels`,
  `certificates`, `certificate_fields`, `sync_states` where `userId` equals
  the exported user's `userId`.
- §6.3 User-Linked Map Tables, lines 191-202: every `tx_labels_map` row whose
  `txLabelId` references an exported `tx_labels` row and every
  `output_tags_map` row whose `outputTagId` references an exported
  `output_tags` row; the exporter SHOULD additionally verify the map's
  `transactionId`/`outputId` ends.
- §6.5 Excluded Storage-Global Tables, lines 212-219: `monitor_events` MUST
  NOT be included.

Requirement IDs: BRC-0038-R011 (§6.1-6.2), R012 (§6.3), R014 (§6.5) in
`planning/brc-formalization/REQUIREMENTS.jsonl:490,491,493`.

### Current code path

No selection function exists. The module header explicitly disclaims it:
`pkgs/protocols/brc38_document.bend:23-27` ("the §6 export-selection closure
... NOT checked here"). The only table-name enumeration is
`br38_table_names` (`:505-506`) and `br38_check_document_rows` (`:1969-1973`)
checks supplied rows; it never selects them. No `monitor_events` check exists
(the closed `tables` schema in `br38_no_unknown`, `:1041-1055`, rejects an
unknown key only when the document is validated).

### Verdict

PARTIAL: the pin's selection closure is entirely unimplemented in Bend; the
oracle model executes it and the patch below proposes it. No document-level
`monitor_events` acceptance exists today, so R014 is only vacuously respected.

### Distinguishing evidence

Executed: `python -B oracle_export_plan.py --run cases.jsonl` (65/65 PASS).
N17 cases (11):

- `w9-n17-two-owners`: source has user 1 and user 2 rows in every user-owned
  table. Expected selection is exactly `provenTxs [7,8]`,
  `provenTxReqs [80,81]`, `outputBaskets [2,3]`, `transactions [42,43]`,
  `commissions [3]`, `outputs [11,12]`, `outputTags [4,5]`,
  `outputTagMaps [[11,4],[12,5]]`, `txLabels [5,6]`,
  `txLabelMaps [[42,5],[43,6]]`, `certificates [6]`,
  `certificateFields [[6,"email"]]`, `syncStates [9]`, `user=1`,
  `settings=7`. User-2 rows, user-2 maps and user-2-only proof 19 are absent.
- `w9-n17-no-other-user-data`: asserts every selected row of the nine owned
  tables has `userId == 1`.
- `w9-n17-global-excluded`: `monitorEvents` is supplied and never selected;
  output has exactly the 13 table names.
- `w9-n17-map-cross-owner`: a map row `(output 111, tag 4)` is selected by the
  §6.3 MUST (tag 4 is user 1's) although output 111 belongs to user 2. This is
  the pin's genuine tension: §6.3 MUST include it, §9 MUST resolve the other
  end. Recommended resolution: fail loudly through the §9 validation, never
  silently prune the map row.
- `w9-n17-other-user-only`, `w9-n17-empty-source`: exact empty selections with
  all 13 tables present.
- Singleton omissions: `w9-n17-missing-user` -> `Fail:MissingKey`,
  `w9-n17-duplicate-user` -> `Fail:DuplicateIdentity`,
  `w9-n17-missing-settings` -> `Fail:BadDocument`,
  `w9-n17-missing-settings-key` -> `Fail:MissingKey`,
  `w9-n17-missing-table` -> `Fail:MissingTable`.

### Exact proposed patch

Append to `pkgs/protocols/brc38_document.bend` (UNCHECKED - the coordinator
must run `bend pkgs/protocols/brc38_document.bend --check-only`). It uses only
existing dependencies and helpers (`Sessions`, `U32`, `U64`, `br38_member`,
`br38_array_of`, `br38_members_of`, `br38_field_int`, `br38_int_eq`,
`br38_member_matches`, `br38_table_names`).

```bend
# --- N17: SS6.1-6.3 / SS6.5 export selection over supplied source tables ------
# `source` is a host snapshot object keyed by the 13 BRC-38 table names (raw
# rows for every owner) plus "users", "settings" and the storage-global
# "monitorEvents". Pure: no IO, clock, entropy or database access.

def br38_str_in.go(+xs: +List<String>, +s: String, eq: Bool) -> Bool:
  match xs eq:
    case _ True{}:
      True{}
    case Nil{} _:
      False{}
    case h <> t False{}:
      br38_str_in.go(t, s, String.eq(h, s))

def br38_str_in(+xs: +List<String>, +s: String) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case h <> t:
      br38_str_in.go(t, s, String.eq(h, s))

def br38_rows_at(+tables: +List<Sessions.PacketMember>, +name: String) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  match br38_member(tables, name):
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      match br38_array_of(v):
        case None{}:
          Fail{MissingTable{}}
        case Some{+rows}:
          Done{rows}

def br38_user_tables() -> +List<String>:
  ["outputBaskets", "transactions", "commissions", "outputs", "outputTags", "txLabels", "certificates", "certificateFields", "syncStates"]

def br38_row_uid_ok(+row: Sessions.PacketJson, uid_neg: Bool, +uid_mag: U64.U64) -> Bool:
  match br38_members_of(row):
    case None{}:
      False{}
    case Some{+members}:
      match br38_field_int(members, "userId"):
        case None{}:
          False{}
        case Some{Br38Int{rneg, rmag}}:
          br38_int_eq(uid_neg, uid_mag, rneg, rmag)

def br38_filter_uid.go(+rows: +List<Sessions.PacketJson>, uid_neg: Bool, +uid_mag: U64.U64) -> +List<Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Nil{}
    case h <> t:
      match br38_row_uid_ok(h, uid_neg, uid_mag):
        case True{}:
          Con{h, br38_filter_uid.go(t, uid_neg, uid_mag)}
        case False{}:
          br38_filter_uid.go(t, uid_neg, uid_mag)

def br38_one_row.go(+rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Fail{MissingKey{}}
    case h <> t:
      match t:
        case Nil{}:
          Done{h}
        case _:
          Fail{DuplicateIdentity{}}

def br38_settings_known(+k: String) -> Bool:
  String.eq(k, "created_at") || String.eq(k, "updated_at") || String.eq(k, "storageIdentityKey")
    || String.eq(k, "storageName") || String.eq(k, "chain") || String.eq(k, "dbtype")
    || String.eq(k, "maxOutputScript")

def br38_project_settings.go(+settings: +List<Sessions.PacketMember>, count: U32, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match settings:
    case Nil{}:
      match U32.is_eq(count, 7):
        case True{}:
          Done{acc}
        case False{}:
          Fail{MissingKey{}}
    case Sessions.PacketMember{+k, +v} <> t:
      match br38_settings_known(k):
        case True{}:
          br38_project_settings.go(t, U32.add(count, 1), Con{Sessions.PacketMember{k, v}, acc})
        case False{}:
          br38_project_settings.go(t, count, acc)

def br38_source_settings(+source: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match br38_member(source, "settings"):
    case None{}:
      Fail{BadDocument{}}
    case Some{v}:
      match br38_members_of(v):
        case None{}:
          Fail{BadDocument{}}
        case Some{+settings}:
          match br38_project_settings.go(settings, 0, Nil{}):
            case Fail{e}:
              Fail{e}
            case Done{+projected}:
              Done{Sessions.PacketObject{projected}}

def br38_select_user(+source: +List<Sessions.PacketMember>, uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match br38_rows_at(source, "users"):
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_one_row.go(br38_filter_uid.go(rows, uid_neg, uid_mag))

def br38_rev_members.go(+xs: +List<Sessions.PacketMember>, +acc: +List<Sessions.PacketMember>) -> +List<Sessions.PacketMember>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      br38_rev_members.go(t, Con{h, acc})

def br38_take_tables.go(+names: +List<String>, +source: +List<Sessions.PacketMember>, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match names:
    case Nil{}:
      Done{acc}
    case n <> nt:
      match br38_member(source, n):
        case None{}:
          Fail{MissingTable{}}
        case Some{v}:
          br38_take_tables.go(nt, source, Con{Sessions.PacketMember{n, v}, acc})

def br38_take_tables(+source: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match br38_take_tables.go(br38_table_names(), source, Nil{}):
    case Fail{e}:
      Fail{e}
    case Done{+acc}:
      Done{br38_rev_members.go(acc, Nil{})}

def br38_select_owned.go(+names: +List<String>, uid_neg: Bool, +uid_mag: U64.U64, +source: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match names:
    case Nil{}:
      Done{Nil{}}
    case n <> nt:
      match br38_rows_at(source, n):
        case Fail{e}:
          Fail{e}
        case Done{+rows}:
          match br38_select_owned.go(nt, uid_neg, uid_mag, source):
            case Fail{e}:
              Fail{e}
            case Done{+rest}:
              Done{Con{Sessions.PacketMember{n, Sessions.PacketArray{br38_filter_uid.go(rows, uid_neg, uid_mag)}}, rest}}

def br38_select_owned(+source: +List<Sessions.PacketMember>, uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_select_owned.go(br38_user_tables(), uid_neg, uid_mag, source)

def br38_put.go(+members: +List<Sessions.PacketMember>, +name: String, +value: Sessions.PacketJson, eq: Bool) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match members eq:
    case Nil{} _:
      Fail{MissingTable{}}
    case Sessions.PacketMember{+k, _} <> t True{}:
      Done{Con{Sessions.PacketMember{k, value}, t}}
    case Sessions.PacketMember{+k, +orig} <> t False{}:
      match br38_put.go(t, name, value, br38_member_matches(t, name)):
        case Fail{e}:
          Fail{e}
        case Done{+rest}:
          Done{Con{Sessions.PacketMember{k, orig}, rest}}

def br38_install.go(+selected: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match selected:
    case Nil{}:
      Done{tables}
    case Sessions.PacketMember{+k, +v} <> t:
      match br38_put.go(tables, k, v, br38_member_matches(tables, k)):
        case Fail{e}:
          Fail{e}
        case Done{+t2}:
          br38_install.go(t, t2)
```

### Remaining gap

- The patch is uncompiled; the coordinator must check it and add a Wave 9
  runner capability (suggested `select_export` returning `Sessions.PacketJson`).
  The Wave 9 runner currently exports only `validate_brc38`, `canonical_brc38`
  and `validated_canonical_brc38` (`brc38_runner.bend:42-70`).
- The SHOULD-verify end of map rows is deliberately left to §9 validation; the
  cross-owner tension case above is a pin ambiguity, not silently resolved.
- Source rows lacking `userId` are excluded by the filter (a row whose
  `userId` is absent does not equal the requested id). Local policy; a host
  integrity constraint should make that impossible. The oracle pins this.

---

## N18 - §6.4 proof closure

### Requirement and pin lines

§6.4 User-Linked Proof Tables, `0038.md:203-211`:

- every `proven_tx_reqs` row whose `txid` matches the `txid` of an exported
  transaction;
- every `proven_txs` row whose `provenTxId` is referenced by an exported
  transaction or by an exported `proven_tx_reqs` row.

Requirement ID: BRC-0038-R013 (`REQUIREMENTS.jsonl:492`).

### Current code path

No proof closure exists. `brc38_document.bend:23-24` states "§6.4
provenTxReqs txid closure ... NOT checked". The proof tables are only handled
as generic rows: `br38_table_names` (`:505-506`), order/duplicate via
`br38_pk_fields` (`:498`, `:503`) and the typed schemas
(`br38_schema_proven_txs` `:1177-1187`, `br38_schema_proven_tx_reqs`
`:1189-1202`). Nothing joins `txid` or `provenTxId`.

### Verdict

PARTIAL: unimplemented in Bend; oracle model executed and patch proposed.

### Distinguishing evidence

Executed N18 cases (9), e.g.:

- `w9-n18-request-only-proof`: tx 42 references proof 7; request 80 references
  proof 8 only. Closure selects both 7 and 8 (`provenTxs=[7, 8]`), so a
  request-only proof is not dropped.
- `w9-n18-shared-proof` / `w9-n18-duplicate-references`: proof 7 referenced by
  both tx 42 and request 81 appears once.
- `w9-n18-unrelated-proof`: proof 9 is referenced only by request 82 whose
  `txid` (T2) is not an exported transaction, so 9 is excluded.
- `w9-n18-missing-source-row`: request 83 references proof 99 with no supplied
  row. No row is invented; `unresolved=[99]`.
- `w9-n18-req-txid-join`: requests 80/81 match txid T1 even when the
  transaction has no `provenTxId`.
- `w9-n18-importer-view` -> `ok:unresolved-allowed`: an importer cannot know
  whether the exporter dropped a source row; it can only check that included
  requests join an exported txid and that unresolved proof ids are treated as
  the §9 optional-unresolved exception.
- `w9-n18-importer-bad-req` -> `bad:req-txid`: an importer CAN check that an
  included request joins an exported transaction.
- `w9-n18-no-txid`: a transaction without `txid` matches no request.

The export-completeness property (over supplied source) and the importer
property are therefore separated: completeness is only checkable with the
source snapshot; the importer view is checkable from the document.

### Exact proposed patch

Continues the N17 patch (same module, depends on `br38_rows_at`,
`br38_put.go`, `br38_member_matches`, `br38_pk_in`, `br38_fk_in`):

```bend
# --- N18: SS6.4 proof closure over the selected set --------------------------

def br38_collect_int.go(+rows: +List<Sessions.PacketJson>, +field: String, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match rows:
    case Nil{}:
      acc
    case h <> t:
      match br38_members_of(h):
        case None{}:
          br38_collect_int.go(t, field, acc)
        case Some{+ms}:
          match br38_field_int(ms, field):
            case None{}:
              br38_collect_int.go(t, field, acc)
            case Some{Br38Int{neg, mag}}:
              br38_collect_int.go(t, field, Con{Br38Pk{neg, mag, False{}, U64.U64{0, 0}, False{}, "", False{}}, acc})

def br38_collect_int(+rows: +List<Sessions.PacketJson>, +field: String) -> +List<Br38Pk>:
  br38_collect_int.go(rows, field, Nil{})

def br38_collect_table(+tables: +List<Sessions.PacketMember>, +table: String, +field: String) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match br38_rows_at(tables, table):
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      Done{br38_collect_int(rows, field)}

def br38_collect_str.go(+rows: +List<Sessions.PacketJson>, +field: String, +acc: +List<String>) -> +List<String>:
  match rows:
    case Nil{}:
      acc
    case h <> t:
      match br38_members_of(h):
        case None{}:
          br38_collect_str.go(t, field, acc)
        case Some{+ms}:
          match br38_field_str(ms, field):
            case None{}:
              br38_collect_str.go(t, field, acc)
            case Some{s}:
              br38_collect_str.go(t, field, Con{s, acc})

def br38_collect_str(+rows: +List<Sessions.PacketJson>, +field: String) -> +List<String>:
  br38_collect_str.go(rows, field, Nil{})

def br38_union.go(+xs: +List<Br38Pk>, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      match br38_pk_in(acc, h):
        case True{}:
          br38_union.go(t, acc)
        case False{}:
          br38_union.go(t, Con{h, acc})

def br38_union(+a: +List<Br38Pk>, +b: +List<Br38Pk>) -> +List<Br38Pk>:
  br38_union.go(a, b)

def br38_map_row_ok(+row: Sessions.PacketJson, +field: String, +ids: +List<Br38Pk>) -> Bool:
  match br38_members_of(row):
    case None{}:
      False{}
    case Some{+ms}:
      match br38_field_int(ms, field):
        case None{}:
          False{}
        case Some{Br38Int{neg, mag}}:
          br38_fk_in(ids, neg, mag)

def br38_filter_map.go(+rows: +List<Sessions.PacketJson>, +field: String, +ids: +List<Br38Pk>) -> +List<Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Nil{}
    case h <> t:
      match br38_map_row_ok(h, field, ids):
        case True{}:
          Con{h, br38_filter_map.go(t, field, ids)}
        case False{}:
          br38_filter_map.go(t, field, ids)

def br38_req_row_ok(+row: Sessions.PacketJson, +txids: +List<String>) -> Bool:
  match br38_members_of(row):
    case None{}:
      False{}
    case Some{+ms}:
      match br38_field_str(ms, "txid"):
        case None{}:
          False{}
        case Some{txid}:
          br38_str_in(txids, txid)

def br38_filter_req.go(+rows: +List<Sessions.PacketJson>, +txids: +List<String>) -> +List<Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Nil{}
    case h <> t:
      match br38_req_row_ok(h, txids):
        case True{}:
          Con{h, br38_filter_req.go(t, txids)}
        case False{}:
          br38_filter_req.go(t, txids)

def br38_replace_rows(+tables: +List<Sessions.PacketMember>, +name: String, +rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_put.go(tables, name, Sessions.PacketArray{rows}, br38_member_matches(tables, name))

def br38_select_proofs.tag(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      match br38_collect_table(tables, "outputTags", "outputTagId"):
        case Fail{e}:
          Fail{e}
        case Done{+ids}:
          match br38_rows_at(tables, "outputTagMaps"):
            case Fail{e}:
              Fail{e}
            case Done{+rows}:
              br38_select_proofs.label(br38_replace_rows(tables, "outputTagMaps", br38_filter_map.go(rows, "outputTagId", ids)))

def br38_select_proofs.label(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      match br38_collect_table(tables, "txLabels", "txLabelId"):
        case Fail{e}:
          Fail{e}
        case Done{+ids}:
          match br38_rows_at(tables, "txLabelMaps"):
            case Fail{e}:
              Fail{e}
            case Done{+rows}:
              br38_select_proofs.reqs(br38_replace_rows(tables, "txLabelMaps", br38_filter_map.go(rows, "txLabelId", ids)))

def br38_select_proofs.reqs(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_select_proofs.proofs(br38_replace_rows(tables, "provenTxReqs", br38_filter_req.go(br38_req_rows(tables), br38_txid_strings(tables))))

def br38_req_rows(+tables: +List<Sessions.PacketMember>) -> +List<Sessions.PacketJson>:
  match br38_rows_at(tables, "provenTxReqs"):
    case Fail{_}:
      Nil{}
    case Done{+rows}:
      rows

def br38_txid_strings(+tables: +List<Sessions.PacketMember>) -> +List<String>:
  match br38_rows_at(tables, "transactions"):
    case Fail{_}:
      Nil{}
    case Done{+rows}:
      br38_collect_str(rows, "txid")

def br38_select_proofs.proofs(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      match br38_collect_table(tables, "transactions", "provenTxId"):
        case Fail{e}:
          Fail{e}
        case Done{+tx_refs}:
          match br38_collect_table(tables, "provenTxReqs", "provenTxId"):
            case Fail{e}:
              Fail{e}
            case Done{+req_refs}:
              br38_select_proofs.assemble(tables, br38_union(tx_refs, req_refs))

def br38_select_proofs.assemble(+tables: +List<Sessions.PacketMember>, +refs: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match br38_rows_at(tables, "provenTxs"):
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_replace_rows(tables, "provenTxs", br38_filter_map.go(rows, "provenTxId", refs))

def br38_select_proofs(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_select_proofs.proofs(br38_select_proofs.reqs(br38_select_proofs.label(br38_select_proofs.tag(r))))
```

The final N17+N18 composition (user/settings singletons, owned tables,
installed over the 13 source arrays, then proof closure):

```bend
def br38_select_export.members(+tables: +List<Sessions.PacketMember>, +user: Sessions.PacketJson, +settings: Sessions.PacketJson) -> Sessions.PacketJson:
  Sessions.PacketObject{[Sessions.PacketMember{"tables", Sessions.PacketObject{tables}}, Sessions.PacketMember{"user", user}, Sessions.PacketMember{"sourceStorage", settings}]}

def br38_select_export.closed(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +user: Sessions.PacketJson, +settings: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      Done{br38_select_export.members(tables, user, settings)}

def br38_select_export(+source: +List<Sessions.PacketMember>, uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match br38_select_user(source, uid_neg, uid_mag):
    case Fail{e}:
      Fail{e}
    case Done{+user}:
      match br38_source_settings(source):
        case Fail{e}:
          Fail{e}
        case Done{+settings}:
          match br38_take_tables(source):
            case Fail{e}:
              Fail{e}
            case Done{+base_tables}:
              br38_select_export.closed(br38_select_proofs(br38_install.go(br38_select_owned(source, uid_neg, uid_mag), base_tables)), user, settings)
```

### Remaining gap

- Uncompiled patch; needs the coordinator's `--check-only` and a runner
  capability. The `br38_select_proofs.reqs` draft above collects txids twice
  (`br38_collect_table` result discarded in favour of `br38_txid_strings`);
  the coordinator should collapse it to one helper while applying.
- `unresolved` proof references are visible only in the model; the Bend
  proposal returns the document and lets §9 validation treat them as the
  optional-unresolved exception. A host wanting a diagnostic needs a separate
  pure function returning the unresolved id list.
- Duplicate source proof rows with the same `provenTxId` are both selected and
  then rejected by §8 duplicate identity; the closure never deduplicates rows
  (only references), which is the correct conservative behaviour.

---

## N19 - §8-9 sort and relationship integrity

### Requirement and pin lines

- §8 Array Ordering, `0038.md:517-534`: per-table ascending sort tuples
  (`provenTxId`; `provenTxReqId`; `basketId`; `transactionId`; `commissionId`;
  `outputId`; `outputTagId`; `outputTagMaps` by `outputId` then `outputTagId`;
  `txLabelId`; `txLabelMaps` by `transactionId` then `txLabelId`;
  `certificateId`; `certificateFields` by `certificateId` then `fieldName`;
  `syncStateId`). Requirement BRC-0038-R020 (`REQUIREMENTS.jsonl:499`).
- §9 Relationship Integrity, `0038.md:535-552`: every FK-like reference
  resolves except intentionally optional unresolved references; the minimum
  list plus preserving `user.activeStorage` exactly. Requirement
  BRC-0038-R021 (`REQUIREMENTS.jsonl:500`).

### Current code path

- §8 import order + duplicates: `br38_check_rows.loop`
  (`brc38_document.bend:682-705`), `br38_check_table` (`:707-708`),
  per-table tuples `br38_pk_fields` (`:418-503`), comparison `br38_pk_lt`
  (`:647-650`), equality `br38_pk_eq` (`:609-613`), membership
  `br38_pk_in.go` (`:654-661`, the Wave-8 fix).
- §8 export sort: `br38_insert_row` (`:2121-2157`), `br38_sort_rows`
  (`:2159-2173`), `br38_sort_table` (`:2175-2197`), `br38_replace_member.go`
  (`:2209-2216`, the other Wave-8 fix), `br38_sort_tables.loop`
  (`:2221-2233`), `br38_sort_tables` (`:2235-2236`).
- §9 `userId`: `br38_uid_tables` (`:722-723`), `br38_check_uid_rows.loop`
  (`:732-765`), `br38_check_uid_tables` (`:787-799`).
- §9 foreign keys: `br38_fk_in` (`:803-804`), `br38_fk_rows.loop`
  (`:812-839`, hardcodes `transactionId` at `:827`), `br38_fk_check`
  (`:844-859`, only `outputs`), `br38_validate.pipeline12`
  (`:1975-1983`).

### Verdict

PARTIAL.

- §8 order/duplicate checking is implemented for all 13 tuples and the
  final-element duplicate is covered by the shipped Wave-8 fix.
- §8 export sorting has a **new defect found in this review** (source
  inspection, not executed): `br38_sort_tables.loop` never writes the last
  sorted table back. Trace: iteration k receives `Done{sorted}` for table
  k-1 and `names` starting at table k; it writes table k-1 via
  `br38_replace_member` and recurses with `tables` unchanged except for
  table k-1. On the 14th iteration `names` is `Nil`, so `Done{tables}` returns
  the list where `syncStates` (last of `br38_table_names`) still has its input
  order. `canonical_document` (export form) therefore does not §8-sort the
  final table.
- §9 is largely unimplemented: only `outputs.transactionId` is checked among
  the seven FK edges; `userId` presence is not required for the two tables §9
  names as MUST; `certificateFields` is absent from the uid table list.
  `activeStorage` preservation is not touched by any code (nothing rewrites
  it), so the preservation MUST holds only by absence of an importer.

### Distinguishing evidence

Executed N19 cases (36; document-level rows also emitted to
`wave9_driver_rows.jsonl` for the Wave 9 driver):

- Final-element duplicate (the Wave-8 `br38_pk_in.go` Nil-shadowing
  regression): `w9-n19-dup-final-transactions` (final duplicate on
  `transactions`), `w9-n19-dup-final-proven`, `w9-n19-dup-final-composite`
  (`outputTagMaps`). The `--self-test` also asserts the historical model
  `pk_in_buggy([A]) == False` and `pk_in_buggy([A,B], B) == False` while the
  fixed logic detects both. Current Bend is already fixed here; these cases
  keep it that way.
- One-row membership: `w9-n19-one-row-membership` (single transaction and the
  output referencing it validates).
- Non-target value preservation (the Wave-8 `br38_replace_member` regression):
  `w9-n19-canonical-nontarget` reverses `transactions` and `outputs` and
  expects their sorted forms while every other table keeps its exact value.
  `--self-test` asserts the historical corruption produces different canonical
  bytes for this case.
- Table-specific tuples: one case per table (`w9-n19-sort-<table>`), each
  placing two rows out of order in that table only and expecting
  `Fail:UnsortedTable` (composite tuples swap the second component for
  `outputTagMaps`, `txLabelMaps`, `certificateFields`).
- Final-table sort: `w9-n19-canonical-all-reversed` reverses every table and
  gives `syncStates` two rows; `--self-test` asserts the buggy sort produces
  different canonical bytes. This is the pre-fix reproducer for the new defect.
- Per-edge deletion: `w9-n19-edge-output-tx` (already checked) plus
  `w9-n19-edge-commission-tx`, `w9-n19-edge-txlabelmap-tx`,
  `w9-n19-edge-txlabelmap-label`, `w9-n19-edge-outputtagmap-output`,
  `w9-n19-edge-outputtagmap-tag`, `w9-n19-edge-certfield-cert` (all marked
  `pre_fix_fail: true`: current Bend returns `ok`). Rows were chosen so the
  mutated reference does not also break §8 order (a PK mutation on the last
  row keeps the tuple ascending); otherwise `UnsortedTable` fires first.
- `userId`: `w9-n19-uid-transaction` and `w9-n19-uid-output` already fail today
  when the value is wrong; `w9-n19-uid-transaction-missing`,
  `w9-n19-uid-output-missing` and `w9-n19-uid-certfield` are `pre_fix_fail`
  (current code is if-present and omits `certificateFields`).
- Optional unresolved exception: `w9-n19-optional-unresolved` sets
  `output.basketId=999`, `output.spentBy=99`, `transaction.provenTxId=777`
  and still expects `ok` (nullable references outside the §9 minimum).
- `w9-n19-unknown-table` (`monitorEvents` key -> `Fail:UnknownTable`) and
  `w9-n19-missing-table` (`Fail:MissingTable`) pin §6.5/§4 through validation.
- `w9-n19-validated-unsorted`: the validated canonical path rejects an
  unsorted table before sorting (`Fail:UnsortedTable`).

### Exact proposed patch

**1. §8 final-table sort fix** (in place; `brc38_document.bend:2221-2233`):

```diff
 def br38_sort_tables.loop(fuel: Nat, r: Result<&2, &2, Br38Error, Sessions.PacketJson>, +names: +List<String>, +tables: +List<Sessions.PacketMember>, +h: String) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
   match fuel r:
     case 0n _:
       Fail{BadDocument{}}
     case 1n+p Fail{e}:
       Fail{e}
     case 1n+p Done{+sorted}:
+      +tables2 = br38_replace_member(tables, h, sorted)
       match names:
         case Nil{}:
-          Done{tables}
+          Done{tables2}
         case nh <> nt:
-          +next_tables = br38_replace_member(tables, h, sorted)
-          br38_sort_tables.loop(p, br38_sort_table(next_tables, nh), nt, next_tables, nh)
+          br38_sort_tables.loop(p, br38_sort_table(tables2, nh), nt, tables2, nh)
```

The first iteration passes `h=""`; the fixed `br38_replace_member` leaves all
members unchanged when no member is named `""`.

**2. §9 FK edge closure** (new code; replaces the `outputs`-only call at
`brc38_document.bend:1982-1983`). Depends on `br38_rows_at`/`br38_table_pks`.

```bend
type Br38Edge is Data:
  Br38Edge{src: String, field: String, dst: String}

def br38_fk_edges() -> +List<Br38Edge>:
  [Br38Edge{"outputs", "transactionId", "transactions"},
   Br38Edge{"commissions", "transactionId", "transactions"},
   Br38Edge{"txLabelMaps", "transactionId", "transactions"},
   Br38Edge{"txLabelMaps", "txLabelId", "txLabels"},
   Br38Edge{"outputTagMaps", "outputId", "outputs"},
   Br38Edge{"outputTagMaps", "outputTagId", "outputTags"},
   Br38Edge{"certificateFields", "certificateId", "certificates"}]

type Br38FkFieldStage is Data:
  FkfStart{}
  FkfMembers{r: Maybe<&2, +List<Sessions.PacketMember>>}
  FkfField{r: Maybe<&2, Br38Int>}
  FkfIn{ok: Bool}

def br38_fk_field_rows.loop(fuel: Nat, stage: Br38FkFieldStage, +rows: +List<Sessions.PacketJson>, +field: String, +ids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p FkfStart{}:
      match rows:
        case Nil{}:
          Done{Unit{}}
        case h <> t:
          br38_fk_field_rows.loop(p, FkfMembers{br38_members_of(h)}, t, field, ids)
    case 1n+p FkfMembers{r}:
      match r:
        case None{}:
          Fail{BadDocument{}}
        case Some{+members}:
          br38_fk_field_rows.loop(p, FkfField{br38_field_int(members, field)}, rows, field, ids)
    case 1n+p FkfField{r}:
      match r:
        case None{}:
          Fail{DanglingReference{}}
        case Some{Br38Int{neg, mag}}:
          br38_fk_field_rows.loop(p, FkfIn{br38_fk_in(ids, neg, mag)}, rows, field, ids)
    case 1n+p FkfIn{ok}:
      match ok:
        case True{}:
          br38_fk_field_rows.loop(p, FkfStart{}, rows, field, ids)
        case False{}:
          Fail{DanglingReference{}}

def br38_edge_check.one(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>, +field: String, +src: String) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+ids}:
      match br38_rows_at(tables, src):
        case Fail{e}:
          Fail{e}
        case Done{+rows}:
          br38_fk_field_rows.loop(1000000n, FkfStart{}, rows, field, ids)

def br38_edge_check.go(+tables: +List<Sessions.PacketMember>, +edge: Br38Edge) -> Result<&2, &2, Br38Error, Unit>:
  match edge:
    case Br38Edge{+src, +field, +dst}:
      br38_edge_check.one(br38_table_pks(tables, dst), tables, field, src)

def br38_edge_check.all(+tables: +List<Sessions.PacketMember>, +edges: +List<Br38Edge>, r: Result<&2, &2, Br38Error, Unit>) -> Result<&2, &2, Br38Error, Unit>:
  match edges r:
    case Nil{} _:
      r
    case h <> t Fail{e}:
      Fail{e}
    case h <> t Done{_}:
      br38_edge_check.all(tables, t, br38_edge_check.go(tables, h))

def br38_edge_check(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_edge_check.all(tables, br38_fk_edges(), Done{Unit{}})
```

Pipeline change (`brc38_document.bend:1975-1983`):

```diff
 def br38_validate.pipeline12.go(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
   match r:
     case Fail{e}:
       Fail{e}
-    case Done{+txids}:
-      br38_fk_check(tables, txids)
+    case Done{_}:
+      br38_edge_check(tables)
```

`br38_fk_rows`/`br38_fk_check` can then be retired or kept as the generalized
edge checker's internal loop; AGENTS.md prefers fixing in place, so the
coordinator should replace the hardcoded field at `:827` rather than keep two
loops.

**3. §9 userId requiredness and certificateFields** (new check; `transactions`
and `outputs` are the tables §9 names):

```bend
def br38_uid_row_required.go(+rows: +List<Sessions.PacketJson>, uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match rows:
    case Nil{}:
      Done{Unit{}}
    case h <> t:
      match br38_members_of(h):
        case None{}:
          Fail{BadDocument{}}
        case Some{+ms}:
          match br38_field_int(ms, "userId"):
            case None{}:
              Fail{UserMismatch{}}
            case Some{Br38Int{rneg, rmag}}:
              match br38_int_eq(uid_neg, uid_mag, rneg, rmag):
                case True{}:
                  br38_uid_row_required.go(t, uid_neg, uid_mag)
                case False{}:
                  Fail{UserMismatch{}}
```

Call it for `transactions` and `outputs` before the existing uid table loop
(e.g. from `br38_validate.pipeline11`), and add `"certificateFields"` to
`br38_uid_tables` (`:722-723`).

### Bounded structural law (proposed, not proved)

For `LAWS.bend` (coordinator applies; `Nat` is only a structural count):

```
# Preconditions: t is one of br38_table_names(); xs is a list of SS7-shaped rows
# whose SS8 primary-key fields are present and well-typed; PKs(xs) are pairwise
# distinct and ascending; r is a row with well-typed PK fields; fuel > |xs| + 1;
# no U64 magnitude exceeds 2^64-1 (comparison never overflows).
law br38_insert_member:
  for t xs r:
    br38_check_table(t, xs) == Done{...}
    and (pk(r) in PKs(xs) =>
           br38_check_table(t, br38_insert_row(t, r, xs)) == Fail{DuplicateIdentity{}})
    and (not (pk(r) in PKs(xs)) =>
           exists(ys | br38_check_table(t, br38_insert_row(t, r, xs)) == Done{ys}
                       and sorted(ys) and permutation(ys, r :: xs)))
```

For the selector (bounded by source fuel):

```
# Preconditions: source has the 13 arrays and exactly one user row for u;
# every row of the 9 owned tables carries userId (host integrity).
law select_export_closure:
  for source u:
    br38_select_export(source, u) == Done{d} =>
      every row of d.tables.<9 owned tables> has userId == u
      and every txLabelMaps row references a txLabels row in d.tables
      and every outputTagMaps row references an outputTags row in d.tables
      and every provenTxReqs row has txid in txids(d.tables.transactions)
      and every provenTxs row is referenced by d.tables.transactions or d.tables.provenTxReqs
      and names(d.tables) == br38_table_names()
```

These are stated obligations only; nothing here was run through Bend or Lean.

### Remaining gap

- The sort fix and the FK/uid extensions are uncompiled and the Wave 9 runner
  has no N19-specific export; the document-level cases in
  `wave9_driver_rows.jsonl` can run on the existing runner once the patch is
  applied.
- The pin does not define collation for `certificateFields.fieldName`; current
  code uses Unicode code-point order (`br38_str_lt`, `:575-593`), matching the
  Wave-7 Python oracle. JCS UTF-16 order applies to object keys, not array
  elements. Flagged as a pin ambiguity, not changed.
- §9 says "at minimum"; stricter nullable-reference policy (`basketId`,
  `spentBy`, `provenTxId`) is left to the host because Toolbox stores them
  nullable. `revocationOutpoint` is a string outpoint, not a row reference.
- The bounded laws need the coordinator's proof queue and a ledger row if they
  are added.

---

## N20 - §10 pure import plan and roundtrip after N16-N19

### Requirement and pin lines

§10 Import Semantics, `0038.md:553-571`:

- MUST preserve row values and relationships semantically;
- MAY preserve numeric primary IDs exactly, or remap them with every internal
  reference updated consistently;
- MUST preserve tombstones (`isDeleted`) and status fields exactly;
- `user.activeStorage` and `syncStates` MAY be treated as operationally
  sensitive (deferred activation allowed) but MUST still be parsed and
  preserved.

Requirement IDs: BRC-0038-R022 (core, `REQUIREMENTS.jsonl:501`) and
BRC-0038-R023 (sensitive fields, `:502`).

### Current code path

No import plan or importer exists. `brc38_document.bend:23` lists "§10 import
ID remapping" as an explicit limit. The closest generic acceptance path is
`validated_canonical_document` (`:2292-2293`), which validates and canonicalizes
but produces no ordered insert plan and performs no apply. The host JS wallet
backup is a different format and is out of scope.

### Verdict

PARTIAL: the Bend plan is unimplemented; the host apply/rollback and roundtrip
are modelled and executed in Python, which is HOST_ONLY evidence.

### Distinguishing evidence

Executed N20 cases (9):

- `w9-n20-plan-full` -> `ok:ops=24;ids=preserved;first=user;last=syncStates`:
  the plan is dependency ordered (parents before children) and carries IDs.
- `w9-n20-roundtrip-full` -> `ok:roundtrip=identical;activeStorage=preserved;tombstones=preserved;statuses=preserved;relationships=preserved;syncStates=preserved`. The document deliberately has `activeStorage`
  `"02other"` different from `sourceStorage.storageIdentityKey` `"02abc"`,
  tombstoned rows in baskets/tags/labels/outputTagMaps/certificates and a
  `syncStates` row with `syncMap` and `errorLocal`.
- `w9-n20-roundtrip-minimal`, `w9-n20-roundtrip-sync-sensitive`
  (R023), `w9-n20-roundtrip-same-number-cross-table` (id 42 reused in
  `transactions`, `outputs` and `outputTags`; no mandatory remap, no
  cross-table confusion).
- Atomic refusal: `w9-n20-apply-save-failure` ->
  `Fail:save;store=unchanged`; `w9-n20-apply-late-validation` ->
  `Fail:late-validation;store=unchanged`; `w9-n20-refuse-invalid` ->
  `Fail:DanglingReference;store=unchanged`. The store's live bytes are
  compared before/after and the commit happens only after the final op.
- `w9-n20-composed-source`: the full N17-N20 chain over supplied source,
  `select=user1;ok:roundtrip=identical;...`.

### Exact proposed patch

```bend
# --- N20: SS10 pure import plan (host applies atomically) --------------------

type Br38ImportOp is Data:
  Br38ImportOp{table: String, row: Sessions.PacketJson}

def br38_import_order() -> +List<String>:
  ["certificates", "txLabels", "outputTags", "outputBaskets", "provenTxs", "transactions", "provenTxReqs", "commissions", "outputs", "outputTagMaps", "txLabelMaps", "certificateFields", "syncStates"]

def br38_ops_for.go(+table: String, +rows: +List<Sessions.PacketJson>, +acc: +List<Br38ImportOp>) -> +List<Br38ImportOp>:
  match rows:
    case Nil{}:
      acc
    case h <> t:
      br38_ops_for.go(table, t, Con{Br38ImportOp{table, h}, acc})

def br38_rev_ops.go(+xs: +List<Br38ImportOp>, +acc: +List<Br38ImportOp>) -> +List<Br38ImportOp>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      br38_rev_ops.go(t, Con{h, acc})

def br38_plan_tables.go(+tables: +List<Sessions.PacketMember>, +names: +List<String>, +acc: +List<Br38ImportOp>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match names:
    case Nil{}:
      Done{br38_rev_ops.go(acc, Nil{})}
    case n <> nt:
      match br38_rows_at(tables, n):
        case Fail{e}:
          Fail{e}
        case Done{+rows}:
          br38_plan_tables.go(tables, nt, br38_ops_for.go(n, rows, acc))

def br38_import_plan.go(+tables: +List<Sessions.PacketMember>, +user_row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match br38_plan_tables.go(tables, br38_import_order(), Nil{}):
    case Fail{e}:
      Fail{e}
    case Done{+ops}:
      Done{Con{Br38ImportOp{"user", user_row}, ops}}

def br38_import_plan(+document: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match br38_member(document, "user"):
    case None{}:
      Fail{MissingKey{}}
    case Some{+user_row}:
      match br38_tables_of(document):
        case Fail{e}:
          Fail{e}
        case Done{+tables}:
          br38_import_plan.go(tables, user_row)
```

Proposed signature summary: `br38_import_plan(+document: +List<Sessions.PacketMember>)
-> Result<&2, &2, Br38Error, +List<Br38ImportOp>>`, called only after
`validate_document` returns `Done` (the plan is not a validator). `sourceStorage`
and `exportedAt` are metadata, not row inserts: the host persists the settings
row and regenerates `exportedAt` on re-export. Rows are carried verbatim, so
numeric primary IDs are preserved and remapping is never mandatory.

### Remaining gap

- No Bend apply exists, by design: the disposable store, staged validation,
  commit and rollback are host duties modelled in
  `oracle_export_plan.py` (`Store`, `apply_plan`, `--run`). This is HOST_ONLY
  evidence, not Bend evidence.
- The plan's order is a pure dependency order, not a database transaction
  strategy; the host must still enforce uniqueness, FKs and atomic commit
  (fsync/CAS), including a restart test.
- Remapping (§10 MAY) is not planned; a host choosing it must update every
  internal reference consistently and re-run the §9 edges.
- `syncStates` and `activeStorage` are planned as ordinary rows/values; the
  host decides whether to activate them. Both are preserved by the plan.

---

## Files and commands

Files written (all under `conformance/core-wave-9/brc38/export/`):

| File | Purpose |
|---|---|
| `FINDINGS.md` | this report: per-ID requirement, code path, verdict, evidence, proposed patch, gap |
| `oracle_export_plan.py` | independent Python host model for N17-N20 (§6 selection/closure, §8 model incl. historical-defect models, §9 target validation, §10 plan/atomic apply/roundtrip) |
| `cases.jsonl` | 65 frozen JSONL cases (11 N17, 9 N18, 36 N19, 9 N20) |
| `wave9_driver_rows.jsonl` | 36 document-level rows in the Wave 9 driver format (`input.bytes_hex`, `expected.value`) for `validate_brc38` / `canonical_brc38` / `validated_canonical_brc38` |

Commands (Windows PowerShell, repo root), all executed:

```
python -B conformance\core-wave-9\brc38\export\oracle_export_plan.py --self-test     # exit 0, SELF-TEST ok
python -B conformance\core-wave-9\brc38\export\oracle_export_plan.py --freeze conformance\core-wave-9\brc38\export\cases.jsonl   # exit 0, froze 65 cases
python -B conformance\core-wave-9\brc38\export\oracle_export_plan.py --run conformance\core-wave-9\brc38\export\cases.jsonl      # exit 0, 65 PASS, RESULT ok
python -B conformance\core-wave-9\brc38\export\oracle_export_plan.py --emit-driver conformance\core-wave-9\brc38\export\cases.jsonl conformance\core-wave-9\brc38\export\wave9_driver_rows.jsonl  # exit 0, emitted 36 rows
```

Not run by this worker (coordinator queue): `bend --check-only` on the patched
module/runner, proof prefixes for any added law, the Wave 9 driver on
`wave9_driver_rows.jsonl`, `verify.ps1`, `--verdict`.

## First missing check per ID

- **N17**: no Bend selection function; first check after the patch is
  `bend pkgs/protocols/brc38_document.bend --check-only`, then a runner
  capability returning the selected document.
- **N18**: same, and it depends on the N17 patch.
- **N19**: current Bend lacks six §9 FK edges, two §9 userId presence rules and
  `certificateFields` uid agreement, and its export sort drops the final table.
  First check is running `wave9_driver_rows.jsonl` against the current Wave 9
  runner to reproduce (rows marked `pre_fix_fail`), then against the patched
  module.
- **N20**: no Bend import plan; first check after the patch is the module
  `--check-only`, then a runner capability for `br38_import_plan` (host apply
  remains HOST_ONLY).
