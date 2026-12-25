import Base
import ./overlay_sessions.bend as Sessions
import ./outpoint_metadata.bend as Om
import ./common.bend as Common
import ../primitives/u64.bend as U64
import ./hd.bend as HdProfile

# =============================================================================
# BRC-38 user wallet data document: structural integrity in pure Bend.
# Pinned text: ReferenceRepos/BRCs/outpoints/0038.md (SHA-256 in
# planning/brc-coverage.json). Mirrors the Wave-7 Python oracle
# (conformance/core-wave-7/P09-P12/brc38_oracle.py validate/canonical_export)
# over the generic PacketJson tree parsed with the strict-integer
# PacketBrc38 dialect: header triple (SS4), calendar-true timestamps
# (SS5.1 + calendar validity), all 13 tables present and no unknown
# tables (SS3/SS5 freeze for this profile), secret-like key exclusion,
# SS8 primary-key uniqueness + order, SS6.2/SS9 userId agreement and
# foreign-key closure for the oracle-checked relations.
#
# Canonical export SS8-sorts every table by primary key, then renders the
# generic PacketJson (UTF-16 member order, RFC-8785-style escapes).
#
# SS6 export selection (select_export / select_export_from_source_bytes) and
# the SS10 import plan (import_plan_document, plan only: the host atomic
# apply is not Bend code) are implemented at the end of this module.
# Remaining explicit limits: the deep SS5.3 syncMap inner shape is NOT
# checked (object-ness only, as the pin exemplifies it); BRC-38 carries no
# MAC, so value tampering inside structurally valid rows is undetectable by
# design (fixture w8-s16-d09 pins exactly that).
# =============================================================================

type Br38Error is Data:
  BadDocument{}
  BadExportHeader{}
  BadTimestamp{}
  MissingTable{}
  UnknownTable{}
  MissingKey{}
  DuplicateIdentity{}
  UnsortedTable{}
  DanglingReference{}
  SecretLikeField{}
  UserMismatch{}
  WrongType{}

type Br38Int is Data:
  Br38Int{negative: Bool, magnitude: U64.U64}

def br38_not(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def bool_eq(a: Bool, b: Bool) -> Bool:
  match a b:
    case True{} True{}:
      True{}
    case False{} False{}:
      True{}
    case _ _:
      False{}

# --- signed integer PK components and comparison ---

def br38_int_eq(neg_a: Bool, +mag_a: U64.U64, neg_b: Bool, +mag_b: U64.U64) -> Bool:
  match neg_a neg_b:
    case True{} True{}:
      Common.u64_eq(mag_a, mag_b)
    case False{} False{}:
      Common.u64_eq(mag_a, mag_b)
    case _ _:
      False{}

def br38_int_lt(neg_a: Bool, +mag_a: U64.U64, neg_b: Bool, +mag_b: U64.U64) -> Bool:
  match neg_a neg_b:
    case True{} False{}:
      True{}
    case False{} True{}:
      False{}
    case True{} True{}:
      Common.u64_lt(mag_b, mag_a)
    case False{} False{}:
      Common.u64_lt(mag_a, mag_b)

# --- calendar-valid timestamps (SS5.1 shape via Om + real calendar) ---

def br38_digits2(+xs: +List<U32>) -> U32:
  match xs:
    case [a, b]:
      U32.add(U32.mul(U32.sub(a, 48), 10), U32.sub(b, 48))
    case _:
      0

def br38_digits4(+xs: +List<U32>) -> U32:
  match xs:
    case [a, b, c, d]:
      U32.add(U32.add(U32.mul(U32.sub(a, 48), 1000), U32.mul(U32.sub(b, 48), 100)), U32.add(U32.mul(U32.sub(c, 48), 10), U32.sub(d, 48)))
    case _:
      0

def br38_range.take(count: Nat, +xs: +List<U32>) -> +List<U32>:
  match count:
    case 0n:
      Nil{}
    case 1n+k:
      match xs:
        case h <> t:
          h <> br38_range.take(k, t)
        case Nil{}:
          Nil{}

def br38_range.go(from: Nat, count: Nat, +xs: +List<U32>) -> +List<U32>:
  match from:
    case 0n:
      br38_range.take(count, xs)
    case 1n+k:
      match xs:
        case _ <> t:
          br38_range.go(k, count, t)
        case Nil{}:
          Nil{}

def br38_range(+xs: +List<U32>, from: Nat, count: Nat) -> +List<U32>:
  br38_range.go(from, count, xs)

def br38_leap_ok(v400: Bool, v4: Bool, v100: Bool) -> Bool:
  match v400 v4 v100:
    case True{} _ _:
      True{}
    case _ True{} False{}:
      True{}
    case _ _ _:
      False{}

def br38_leap(+year: U32) -> Bool:
  br38_leap_ok(U32.is_eq(U32.mod(year, 400), 0), U32.is_eq(U32.mod(year, 4), 0), U32.is_eq(U32.mod(year, 100), 0))

def br38_days_ok.go(m2: Bool, m4: Bool, m6: Bool, m9: Bool, m11: Bool, day: U32, leap: Bool) -> Bool:
  match m2 m4 m6 m9 m11:
    case True{} _ _ _ _:
      match leap:
        case True{}:
          U32.is_le(day, 29)
        case False{}:
          U32.is_le(day, 28)
    case _ True{} _ _ _:
      U32.is_le(day, 30)
    case _ _ True{} _ _:
      U32.is_le(day, 30)
    case _ _ _ True{} _:
      U32.is_le(day, 30)
    case _ _ _ _ True{}:
      U32.is_le(day, 30)
    case _ _ _ _ _:
      U32.is_le(day, 31)

def br38_days_ok(+month: U32, day: U32, leap: Bool) -> Bool:
  br38_days_ok.go(U32.is_eq(month, 2), U32.is_eq(month, 4), U32.is_eq(month, 6), U32.is_eq(month, 9), U32.is_eq(month, 11), day, leap)

def br38_calendar_ok.go(ok: Bool, month: U32, day: U32, leap: Bool) -> Bool:
  match ok:
    case True{}:
      br38_days_ok(month, day, leap)
    case False{}:
      False{}

def br38_calendar_ok(+text: String) -> Bool:
  +cps = HdProfile.codepoints(text)
  br38_calendar_ok.go(Om.valid_timestamp(text), br38_digits2(br38_range(cps, 5n, 2n)), br38_digits2(br38_range(cps, 8n, 2n)), br38_leap(br38_digits4(br38_range(cps, 0n, 4n))))

# --- secret-like key scan (case-insensitive substring, oracle markers) ---

def br38_rev_u32.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      br38_rev_u32.go(t, Con{h, acc})

def br38_lower_byte.go(in_range: Bool, h: U32) -> U32:
  match in_range:
    case True{}:
      U32.add(h, 32)
    case False{}:
      h

def br38_lower_byte(+h: U32) -> U32:
  br38_lower_byte.go(U32.is_le(65, h) && U32.is_le(h, 90), h)

def br38_lower.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      br38_rev_u32.go(acc, Nil{})
    case h <> t:
      br38_lower.go(t, Con{br38_lower_byte(h), acc})

def br38_lower(+xs: +List<U32>) -> +List<U32>:
  br38_lower.go(xs, Nil{})

def br38_head_eq(+hay: +List<U32>, +needle: +List<U32>) -> Bool:
  match hay needle:
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case hh <> _ nh <> _:
      U32.is_eq(nh, hh)

def br38_prefix.go(+hay: +List<U32>, +needle: +List<U32>, eq: Bool) -> Bool:
  match hay needle eq:
    case _ Nil{} _:
      True{}
    case Nil{} _ _:
      False{}
    case _ <> ht _ <> nt True{}:
      br38_prefix.go(ht, nt, br38_head_eq(ht, nt))
    case _ _ _:
      False{}

def br38_prefix(+hay: +List<U32>, +needle: +List<U32>) -> Bool:
  br38_prefix.go(hay, needle, br38_head_eq(hay, needle))


def br38_contains.step(+hay: +List<U32>, +needle: +List<U32>, matches: Bool) -> Bool:
  match hay needle matches:
    case _ Nil{} _:
      True{}
    case Nil{} _ _:
      False{}
    case _ <> _ _ True{}:
      True{}
    case _ <> t _ False{}:
      br38_contains.step(t, needle, br38_prefix(t, needle))

def br38_contains(+hay: +List<U32>, +needle: +List<U32>) -> Bool:
  br38_contains.step(hay, needle, br38_prefix(hay, needle))

def br38_secret_key(+key: String) -> Bool:
  +lower = br38_lower(HdProfile.codepoints(key))
  br38_contains(lower, HdProfile.codepoints("privatekey"))
    || br38_contains(lower, HdProfile.codepoints("rootkey"))
    || br38_contains(lower, HdProfile.codepoints("mnemonic"))
    || br38_contains(lower, HdProfile.codepoints("seed"))
    || br38_contains(lower, HdProfile.codepoints("password"))

# --- PacketJson accessors ---

def br38_member_matches(+members: +List<Sessions.PacketMember>, +name: String) -> Bool:
  match members:
    case Nil{}:
      False{}
    case Sessions.PacketMember{+k, _} <> _:
      String.eq(k, name)

def br38_member_loop(+members: +List<Sessions.PacketMember>, matches: Bool, +name: String) -> Maybe<&2, Sessions.PacketJson>:
  match members matches:
    case Nil{} _:
      None{}
    case Sessions.PacketMember{_, +value} <> _ True{}:
      Some{value}
    case _ <> t False{}:
      br38_member_loop(t, br38_member_matches(t, name), name)

def br38_member(+members: +List<Sessions.PacketMember>, +name: String) -> Maybe<&2, Sessions.PacketJson>:
  br38_member_loop(members, br38_member_matches(members, name), name)

def br38_members_of(v: Sessions.PacketJson) -> Maybe<&2, +List<Sessions.PacketMember>>:
  match v:
    case Sessions.PacketObject{+members}:
      Some{members}
    case _:
      None{}

def br38_array_of(v: Sessions.PacketJson) -> Maybe<&2, +List<Sessions.PacketJson>>:
  match v:
    case Sessions.PacketArray{+elements}:
      Some{elements}
    case _:
      None{}

def br38_int_of(v: Sessions.PacketJson) -> Maybe<&2, Br38Int>:
  match v:
    case Sessions.PacketInteger{Sessions.PacketJsonInteger{+magnitude, negative}}:
      Some{Br38Int{negative, magnitude}}
    case _:
      None{}

def br38_str_of(v: Sessions.PacketJson) -> Maybe<&2, String>:
  match v:
    case Sessions.PacketString{+text}:
      Some{text}
    case _:
      None{}

def br38_field_int.go(r: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, Br38Int>:
  match r:
    case None{}:
      None{}
    case Some{v}:
      br38_int_of(v)

def br38_field_int(+members: +List<Sessions.PacketMember>, +name: String) -> Maybe<&2, Br38Int>:
  br38_field_int.go(br38_member(members, name))

def br38_field_str.go(r: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, String>:
  match r:
    case None{}:
      None{}
    case Some{v}:
      br38_str_of(v)

def br38_field_str(+members: +List<Sessions.PacketMember>, +name: String) -> Maybe<&2, String>:
  br38_field_str.go(br38_member(members, name))

# --- walks: timestamps by key name, secret-like keys ---

def br38_is_ts_key(+k: String) -> Bool:
  String.eq(k, "created_at") || String.eq(k, "updated_at") || String.eq(k, "exportedAt") || String.eq(k, "when")

type Br38TsFrame is Data:
  TsVisit{value: Sessions.PacketJson, is_ts: Bool}
  TsStr{r: Maybe<&2, String>, value: Sessions.PacketJson}
  TsCal{ok: Bool}
  TsMembers{members: +List<Sessions.PacketMember>}
  TsElems{elems: +List<Sessions.PacketJson>}

def br38_walk_ts.loop(fuel: Nat, +frames: +List<Br38TsFrame>) -> Bool:
  match fuel frames:
    case 0n _:
      False{}
    case 1n+p Nil{}:
      True{}
    case 1n+p TsVisit{+value, is_ts} <> rest:
      match value is_ts:
        case Sessions.PacketObject{+members} _:
          br38_walk_ts.loop(p, Con{TsMembers{members}, rest})
        case Sessions.PacketArray{+elements} _:
          br38_walk_ts.loop(p, Con{TsElems{elements}, rest})
        case _ True{}:
          br38_walk_ts.loop(p, Con{TsStr{br38_str_of(value), value}, rest})
        case _ False{}:
          br38_walk_ts.loop(p, rest)
    case 1n+p TsStr{r, +value} <> rest:
      match r:
        case None{}:
          False{}
        case Some{text}:
          br38_walk_ts.loop(p, Con{TsCal{br38_calendar_ok(text)}, rest})
    case 1n+p TsCal{ok} <> rest:
      match ok:
        case True{}:
          br38_walk_ts.loop(p, rest)
        case False{}:
          False{}
    case 1n+p TsMembers{+members} <> rest:
      match members:
        case Nil{}:
          br38_walk_ts.loop(p, rest)
        case Sessions.PacketMember{+k, +val} <> t:
          br38_walk_ts.loop(p, Con{TsVisit{val, br38_is_ts_key(k)}, Con{TsMembers{t}, rest}})
    case 1n+p TsElems{+elems} <> rest:
      match elems:
        case Nil{}:
          br38_walk_ts.loop(p, rest)
        case h <> t:
          br38_walk_ts.loop(p, Con{TsVisit{h, False{}}, Con{TsElems{t}, rest}})

def br38_walk_ts.root(+v: Sessions.PacketJson) -> Bool:
  br38_walk_ts.loop(1000000n, [TsVisit{v, False{}}])

type Br38SecFrame is Data:
  SecVisit{value: Sessions.PacketJson}
  SecKey{ok: Bool}
  SecMembers{members: +List<Sessions.PacketMember>}
  SecElems{elems: +List<Sessions.PacketJson>}

def br38_walk_secrets.loop(fuel: Nat, +frames: +List<Br38SecFrame>) -> Bool:
  match fuel frames:
    case 0n _:
      False{}
    case 1n+p Nil{}:
      True{}
    case 1n+p SecVisit{+value} <> rest:
      match value:
        case Sessions.PacketObject{+members}:
          br38_walk_secrets.loop(p, Con{SecMembers{members}, rest})
        case Sessions.PacketArray{+elements}:
          br38_walk_secrets.loop(p, Con{SecElems{elements}, rest})
        case _:
          br38_walk_secrets.loop(p, rest)
    case 1n+p SecKey{ok} <> rest:
      match ok:
        case True{}:
          br38_walk_secrets.loop(p, rest)
        case False{}:
          False{}
    case 1n+p SecMembers{+members} <> rest:
      match members:
        case Nil{}:
          br38_walk_secrets.loop(p, rest)
        case Sessions.PacketMember{+k, +val} <> t:
          br38_walk_secrets.loop(p, Con{SecKey{br38_not(br38_secret_key(k))}, Con{SecVisit{val}, Con{SecMembers{t}, rest}}})
    case 1n+p SecElems{+elems} <> rest:
      match elems:
        case Nil{}:
          br38_walk_secrets.loop(p, rest)
        case h <> t:
          br38_walk_secrets.loop(p, Con{SecVisit{h}, Con{SecElems{t}, rest}})

def br38_walk_secrets(+v: Sessions.PacketJson) -> Bool:
  br38_walk_secrets.loop(1000000n, [SecVisit{v}])

# --- primary keys: spec per table ---

type Br38Pk is Data:
  Br38Pk{neg1: Bool, mag1: U64.U64, neg2: Bool, mag2: U64.U64, has2: Bool, cert_field: String, has_cert: Bool}

def br38_pk_fields.step13(v13: Bool) -> (String & String & U32):
  match v13:
    case True{}:
      ("syncStateId", "", 0)
    case False{}:
      ("", "", 9)

def br38_pk_fields.step12(v12: Bool, +table: String) -> (String & String & U32):
  match v12:
    case True{}:
      ("certificateId", "fieldName", 2)
    case False{}:
      br38_pk_fields.step13(String.eq(table, "syncStates"))

def br38_pk_fields.step11(v11: Bool, +table: String) -> (String & String & U32):
  match v11:
    case True{}:
      ("certificateId", "", 0)
    case False{}:
      br38_pk_fields.step12(String.eq(table, "certificateFields"), table)

def br38_pk_fields.step10(v10: Bool, +table: String) -> (String & String & U32):
  match v10:
    case True{}:
      ("transactionId", "txLabelId", 1)
    case False{}:
      br38_pk_fields.step11(String.eq(table, "certificates"), table)

def br38_pk_fields.step9(v9: Bool, +table: String) -> (String & String & U32):
  match v9:
    case True{}:
      ("txLabelId", "", 0)
    case False{}:
      br38_pk_fields.step10(String.eq(table, "txLabelMaps"), table)

def br38_pk_fields.step8(v8: Bool, +table: String) -> (String & String & U32):
  match v8:
    case True{}:
      ("outputId", "outputTagId", 1)
    case False{}:
      br38_pk_fields.step9(String.eq(table, "txLabels"), table)

def br38_pk_fields.step7(v7: Bool, +table: String) -> (String & String & U32):
  match v7:
    case True{}:
      ("outputTagId", "", 0)
    case False{}:
      br38_pk_fields.step8(String.eq(table, "outputTagMaps"), table)

def br38_pk_fields.step6(v6: Bool, +table: String) -> (String & String & U32):
  match v6:
    case True{}:
      ("outputId", "", 0)
    case False{}:
      br38_pk_fields.step7(String.eq(table, "outputTags"), table)

def br38_pk_fields.step5(v5: Bool, +table: String) -> (String & String & U32):
  match v5:
    case True{}:
      ("commissionId", "", 0)
    case False{}:
      br38_pk_fields.step6(String.eq(table, "outputs"), table)

def br38_pk_fields.step4(v4: Bool, +table: String) -> (String & String & U32):
  match v4:
    case True{}:
      ("transactionId", "", 0)
    case False{}:
      br38_pk_fields.step5(String.eq(table, "commissions"), table)

def br38_pk_fields.step3(v3: Bool, +table: String) -> (String & String & U32):
  match v3:
    case True{}:
      ("basketId", "", 0)
    case False{}:
      br38_pk_fields.step4(String.eq(table, "transactions"), table)

def br38_pk_fields.step2(v2: Bool, +table: String) -> (String & String & U32):
  match v2:
    case True{}:
      ("provenTxReqId", "", 0)
    case False{}:
      br38_pk_fields.step3(String.eq(table, "outputBaskets"), table)

def br38_pk_fields.step0(v0: Bool, +table: String) -> (String & String & U32):
  match v0:
    case True{}:
      ("provenTxId", "", 0)
    case False{}:
      br38_pk_fields.step2(String.eq(table, "provenTxReqs"), table)

def br38_pk_fields(+table: String) -> (String & String & U32):
  br38_pk_fields.step0(String.eq(table, "provenTxs"), table)

def br38_table_names() -> +List<String>:
  ["provenTxs", "provenTxReqs", "outputBaskets", "transactions", "commissions", "outputs", "outputTags", "outputTagMaps", "txLabels", "txLabelMaps", "certificates", "certificateFields", "syncStates"]

def br38_known_matches(+names: +List<String>, +name: String) -> Bool:
  match names:
    case Nil{}:
      False{}
    case h <> _:
      String.eq(h, name)

def br38_known_loop(+names: +List<String>, matches: Bool, +name: String) -> Bool:
  match names matches:
    case Nil{} _:
      False{}
    case _ <> _ True{}:
      True{}
    case _ <> t False{}:
      br38_known_loop(t, br38_known_matches(t, name), name)

def br38_known_table(+names: +List<String>, +name: String) -> Bool:
  br38_known_loop(names, br38_known_matches(names, name), name)

def br38_is_known_table(+name: String) -> Bool:
  br38_known_table(br38_table_names(), name)

def br38_pk_row.ok2(second: Maybe<&2, Br38Int>, neg1: Bool, +mag1: U64.U64) -> Result<&2, &2, Br38Error, Br38Pk>:
  match second:
    case None{}:
      Fail{MissingKey{}}
    case Some{Br38Int{neg2, mag2}}:
      Done{Br38Pk{neg1, mag1, neg2, mag2, True{}, "", False{}}}

def br38_pk_row.okcert(cert: Maybe<&2, String>, neg1: Bool, +mag1: U64.U64) -> Result<&2, &2, Br38Error, Br38Pk>:
  match cert:
    case None{}:
      Fail{MissingKey{}}
    case Some{field}:
      Done{Br38Pk{neg1, mag1, False{}, U64.U64{0, 0}, False{}, field, True{}}}

def br38_pk_row.kind(kind: U32, neg1: Bool, +mag1: U64.U64, second: Maybe<&2, Br38Int>, cert: Maybe<&2, String>) -> Result<&2, &2, Br38Error, Br38Pk>:
  match kind:
    case 1:
      br38_pk_row.ok2(second, neg1, mag1)
    case 2:
      br38_pk_row.okcert(cert, neg1, mag1)
    case _:
      Done{Br38Pk{neg1, mag1, False{}, U64.U64{0, 0}, False{}, "", False{}}}

def br38_pk_row(first: Maybe<&2, Br38Int>, kind: U32, second: Maybe<&2, Br38Int>, cert: Maybe<&2, String>) -> Result<&2, &2, Br38Error, Br38Pk>:
  match first:
    case None{}:
      Fail{MissingKey{}}
    case Some{Br38Int{neg1, mag1}}:
      br38_pk_row.kind(kind, neg1, mag1, second, cert)

def br38_row_pk.spec(spec: (String & String & U32), +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Br38Pk>:
  match spec:
    case (f1, +f2, kind):
      br38_pk_row(br38_field_int(members, f1), kind, br38_field_int(members, f2), br38_field_str(members, f2))

def br38_row_pk.go(r: Maybe<&2, +List<Sessions.PacketMember>>, +table: String) -> Result<&2, &2, Br38Error, Br38Pk>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{+members}:
      br38_row_pk.spec(br38_pk_fields(table), members)

def br38_row_pk(+table: String, +row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Br38Pk>:
  br38_row_pk.go(br38_members_of(row), table)

def br38_str_lt.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b eq:
    case Nil{} Nil{} _:
      False{}
    case Nil{} _ _:
      True{}
    case _ Nil{} _:
      False{}
    case _ <> at _ <> bt True{}:
      br38_str_lt.go(at, bt, br38_head_eq(at, bt))
    case ah <> _ bh <> _ False{}:
      U32.is_lt(ah, bh)
    case _ _ _:
      False{}

def br38_str_lt(+a: String, +b: String) -> Bool:
  +ac = HdProfile.codepoints(a)
  +bc = HdProfile.codepoints(b)
  br38_str_lt.go(ac, bc, br38_head_eq(ac, bc))

def br38_second_eq(has: Bool, neg_a: Bool, +mag_a: U64.U64, neg_b: Bool, +mag_b: U64.U64) -> Bool:
  match has:
    case True{}:
      br38_int_eq(neg_a, mag_a, neg_b, mag_b)
    case False{}:
      True{}

def br38_cert_eq(has: Bool, +a: String, +b: String) -> Bool:
  match has:
    case True{}:
      String.eq(a, b)
    case False{}:
      True{}

def br38_pk_eq(+a: Br38Pk, +b: Br38Pk) -> Bool:
  match a b:
    case Br38Pk{na1, ma1, na2, ma2, ha, ca, hca} Br38Pk{nb1, mb1, nb2, mb2, hb, cb, hcb}:
      br38_int_eq(na1, ma1, nb1, mb1) && bool_eq(ha, hb) && bool_eq(hca, hcb)
        && br38_second_eq(ha, na2, ma2, nb2, mb2) && br38_cert_eq(hca, ca, cb)

def br38_pk_lt.cert(has_cert: Bool, +ca: String, +cb: String) -> Bool:
  match has_cert:
    case True{}:
      br38_str_lt(ca, cb)
    case False{}:
      False{}

def br38_pk_lt.second2(lt2: Bool, eq2: Bool, has_cert: Bool, +ca: String, +cb: String) -> Bool:
  match lt2 eq2:
    case True{} _:
      True{}
    case _ True{}:
      br38_pk_lt.cert(has_cert, ca, cb)
    case _ _:
      False{}

def br38_pk_lt.second(has2: Bool, +neg_a: Bool, +mag_a: U64.U64, +neg_b: Bool, +mag_b: U64.U64, has_cert: Bool, +ca: String, +cb: String) -> Bool:
  match has2:
    case True{}:
      br38_pk_lt.second2(br38_int_lt(neg_a, mag_a, neg_b, mag_b), br38_int_eq(neg_a, mag_a, neg_b, mag_b), has_cert, ca, cb)
    case False{}:
      br38_pk_lt.cert(has_cert, ca, cb)

def br38_pk_lt.first(lt1: Bool, eq1: Bool, has2: Bool, neg_a: Bool, +mag_a: U64.U64, neg_b: Bool, +mag_b: U64.U64, has_cert: Bool, +ca: String, +cb: String) -> Bool:
  match lt1 eq1:
    case True{} _:
      True{}
    case _ True{}:
      br38_pk_lt.second(has2, neg_a, mag_a, neg_b, mag_b, has_cert, ca, cb)
    case _ _:
      False{}

def br38_pk_lt(+a: Br38Pk, +b: Br38Pk) -> Bool:
  match a b:
    case Br38Pk{na1, ma1, na2, ma2, ha, ca, hca} Br38Pk{nb1, mb1, nb2, mb2, hb, cb, hcb}:
      br38_pk_lt.first(br38_int_lt(na1, ma1, nb1, mb1), br38_int_eq(na1, ma1, nb1, mb1), ha, na2, ma2, nb2, mb2, hca, ca, cb)

# --- per-table duplicate/order check (SS8) ---

def br38_pk_in.go(+pks: +List<Br38Pk>, +pk: Br38Pk, eq: Bool) -> Bool:
  match pks eq:
    case _ True{}:
      True{}
    case Nil{} _:
      False{}
    case h <> t False{}:
      br38_pk_in.go(t, pk, br38_pk_eq(h, pk))

def br38_pk_in(+pks: +List<Br38Pk>, +pk: Br38Pk) -> Bool:
  match pks:
    case Nil{}:
      False{}
    case h <> t:
      br38_pk_in.go(t, pk, br38_pk_eq(h, pk))

type Br38RowStage is Data:
  RowStart{}
  RowPk{r: Result<&2, &2, Br38Error, Br38Pk>}
  RowChecked{pk: Br38Pk, in_seen: Bool, lt: Bool}

def br38_pk_lt_maybe(+pk: Br38Pk, prev: Maybe<&2, Br38Pk>) -> Bool:
  match prev:
    case None{}:
      False{}
    case Some{+prev_pk}:
      br38_pk_lt(pk, prev_pk)

def br38_check_rows.loop(fuel: Nat, stage: Br38RowStage, +rows: +List<Sessions.PacketJson>, +table: String, +prev: Maybe<&2, Br38Pk>, +seen: +List<Br38Pk>, +acc: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p RowStart{}:
      match rows:
        case Nil{}:
          Done{acc}
        case h <> t:
          br38_check_rows.loop(p, RowPk{br38_row_pk(table, h)}, t, table, prev, seen, acc)
    case 1n+p RowPk{r}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{+pk}:
          br38_check_rows.loop(p, RowChecked{pk, br38_pk_in(seen, pk), br38_pk_lt_maybe(pk, prev)}, rows, table, prev, seen, acc)
    case 1n+p RowChecked{+pk, in_seen, lt}:
      match in_seen lt:
        case True{} _:
          Fail{DuplicateIdentity{}}
        case _ True{}:
          Fail{UnsortedTable{}}
        case _ _:
          br38_check_rows.loop(p, RowStart{}, rows, table, Some{pk}, Con{pk, seen}, Con{pk, acc})

def br38_check_table(+table: String, +rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  br38_check_rows.loop(1000000n, RowStart{}, rows, table, None{}, Nil{}, Nil{})

def br38_rev_pks.go(+xs: +List<Br38Pk>, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      br38_rev_pks.go(t, Con{h, acc})

def br38_rev_pks(+xs: +List<Br38Pk>) -> +List<Br38Pk>:
  br38_rev_pks.go(xs, Nil{})

# --- userId agreement (SS6.2/SS9) ---

def br38_uid_tables() -> +List<String>:
  ["transactions", "outputs", "commissions", "outputBaskets", "outputTags", "txLabels", "certificates", "certificateFields", "syncStates", "provenTxs", "provenTxReqs"]

type Br38UidReqStage is Data:
  UidStart{}
  UidMembers{r: Maybe<&2, +List<Sessions.PacketMember>>}
  UidValue{r: Maybe<&2, Sessions.PacketJson>}
  UidInt{r: Maybe<&2, Br38Int>}
  UidEq{eq: Bool}

def br38_check_uid_rows.loop(fuel: Nat, stage: Br38UidReqStage, +rows: +List<Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p UidStart{}:
      match rows:
        case Nil{}:
          Done{Unit{}}
        case h <> t:
          br38_check_uid_rows.loop(p, UidMembers{br38_members_of(h)}, t, uid_neg, uid_mag)
    case 1n+p UidMembers{r}:
      match r:
        case None{}:
          Fail{BadDocument{}}
        case Some{+members}:
          br38_check_uid_rows.loop(p, UidValue{br38_member(members, "userId")}, rows, uid_neg, uid_mag)
    case 1n+p UidValue{r}:
      match r:
        case None{}:
          br38_check_uid_rows.loop(p, UidStart{}, rows, uid_neg, uid_mag)
        case Some{v}:
          br38_check_uid_rows.loop(p, UidInt{br38_int_of(v)}, rows, uid_neg, uid_mag)
    case 1n+p UidInt{r}:
      match r:
        case None{}:
          Fail{UserMismatch{}}
        case Some{Br38Int{rneg, rmag}}:
          br38_check_uid_rows.loop(p, UidEq{br38_int_eq(uid_neg, uid_mag, rneg, rmag)}, rows, uid_neg, uid_mag)
    case 1n+p UidEq{eq}:
      match eq:
        case True{}:
          br38_check_uid_rows.loop(p, UidStart{}, rows, uid_neg, uid_mag)
        case False{}:
          Fail{UserMismatch{}}

def br38_check_uid_rows.go(+rows: +List<Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_uid_rows.loop(1000000n, UidStart{}, rows, uid_neg, uid_mag)

def br38_check_uid_table.go(r: Maybe<&2, +List<Sessions.PacketJson>>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      br38_check_uid_rows.go(rows, uid_neg, uid_mag)

def br38_check_uid_table.member(r: Maybe<&2, Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_check_uid_table.go(br38_array_of(v), uid_neg, uid_mag)

def br38_check_uid_table(+tables: +List<Sessions.PacketMember>, +name: String, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_uid_table.member(br38_member(tables, name), uid_neg, uid_mag)

def br38_check_uid_tables.go(fuel: Nat, +names: +List<String>, +uid_neg: Bool, +uid_mag: U64.U64, r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel names r:
    case 0n _ _:
      Fail{BadDocument{}}
    case 1n+p _ Fail{e}:
      Fail{e}
    case 1n+p Nil{} _:
      Done{Unit{}}
    case 1n+p h <> t Done{_}:
      br38_check_uid_tables.go(p, t, uid_neg, uid_mag, br38_check_uid_table(tables, h, uid_neg, uid_mag), tables)

def br38_check_uid_tables(+tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_uid_tables.go(1000000n, br38_uid_tables(), uid_neg, uid_mag, Done{Unit{}}, tables)

# SS9 required userId (transactions/outputs only): SS9 lines 541-542 name
# exactly these two MUSTs. Absent userId there is UserMismatch, not
# MissingKey: the row schema keeps userId at PAny so the typed layer does
# not pre-empt this SS9 stage (validate pipeline order: typed rows, SS8
# order, then this check, then the if-present uid loop above). Precondition:
# rows already passed the typed layer, so a non-integer here is unreachable
# in the validate pipeline and None means absent. certificateFields gets
# only the if-present equality above (SS6.2 owner filter at selection;
# SS9's minimum list has no certificateField.userId edge).
type Br38UidReqRowsStage is Data:
  ReqRows{r: Maybe<&2, +List<Sessions.PacketMember>>}
  ReqField{r: Maybe<&2, Br38Int>}
  ReqEq{eq: Bool}

def br38_uid_required_rows.loop(fuel: Nat, stage: Br38UidReqRowsStage, +rows: +List<Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p ReqRows{r}:
      match r:
        case None{}:
          Fail{BadDocument{}}
        case Some{+ms}:
          br38_uid_required_rows.loop(p, ReqField{br38_field_int(ms, "userId")}, rows, uid_neg, uid_mag)
    case 1n+p ReqField{r}:
      match r:
        case None{}:
          Fail{UserMismatch{}}
        case Some{Br38Int{rneg, rmag}}:
          br38_uid_required_rows.loop(p, ReqEq{br38_int_eq(uid_neg, uid_mag, rneg, rmag)}, rows, uid_neg, uid_mag)
    case 1n+p ReqEq{eq}:
      match eq:
        case True{}:
          match rows:
            case Nil{}:
              Done{Unit{}}
            case h <> t:
              br38_uid_required_rows.loop(p, ReqRows{br38_members_of(h)}, t, uid_neg, uid_mag)
        case False{}:
          Fail{UserMismatch{}}

def br38_uid_required_rows.go(+rows: +List<Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match rows:
    case Nil{}:
      Done{Unit{}}
    case h <> t:
      br38_uid_required_rows.loop(1000000n, ReqRows{br38_members_of(h)}, t, uid_neg, uid_mag)

def br38_uid_required_table.go(r: Maybe<&2, +List<Sessions.PacketJson>>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      br38_uid_required_rows.go(rows, uid_neg, uid_mag)

def br38_uid_required_table.member(r: Maybe<&2, Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_uid_required_table.go(br38_array_of(v), uid_neg, uid_mag)

def br38_uid_required_table(+tables: +List<Sessions.PacketMember>, +name: String, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_uid_required_table.member(br38_member(tables, name), uid_neg, uid_mag)

def br38_uid_required_tables.second(r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_uid_required_table(tables, "outputs", uid_neg, uid_mag)

def br38_uid_required_tables(+tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_uid_required_tables.second(br38_uid_required_table(tables, "transactions", uid_neg, uid_mag), tables, uid_neg, uid_mag)

# --- foreign-key closure ---

def br38_fk_in(+ids: +List<Br38Pk>, neg: Bool, +mag: U64.U64) -> Bool:
  br38_pk_in(ids, Br38Pk{neg, mag, False{}, U64.U64{0, 0}, False{}, "", False{}})

type Br38FkStage is Data:
  FkStart{}
  FkMembers{r: Maybe<&2, +List<Sessions.PacketMember>>}
  FkField{r: Maybe<&2, Br38Int>}
  FkIn{ok: Bool}

def br38_fk_rows.loop(fuel: Nat, stage: Br38FkStage, +rows: +List<Sessions.PacketJson>, +txids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p FkStart{}:
      match rows:
        case Nil{}:
          Done{Unit{}}
        case h <> t:
          br38_fk_rows.loop(p, FkMembers{br38_members_of(h)}, t, txids)
    case 1n+p FkMembers{r}:
      match r:
        case None{}:
          Fail{BadDocument{}}
        case Some{+members}:
          br38_fk_rows.loop(p, FkField{br38_field_int(members, "transactionId")}, rows, txids)
    case 1n+p FkField{r}:
      match r:
        case None{}:
          Fail{DanglingReference{}}
        case Some{Br38Int{neg, mag}}:
          br38_fk_rows.loop(p, FkIn{br38_fk_in(txids, neg, mag)}, rows, txids)
    case 1n+p FkIn{ok}:
      match ok:
        case True{}:
          br38_fk_rows.loop(p, FkStart{}, rows, txids)
        case False{}:
          Fail{DanglingReference{}}

def br38_fk_rows.go(+rows: +List<Sessions.PacketJson>, +txids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  br38_fk_rows.loop(1000000n, FkStart{}, rows, txids)

def br38_fk_check.go(r: Maybe<&2, +List<Sessions.PacketJson>>, +txids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      br38_fk_rows.go(rows, txids)

def br38_fk_check.member(r: Maybe<&2, Sessions.PacketJson>, +txids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_fk_check.go(br38_array_of(v), txids)

def br38_fk_check(+tables: +List<Sessions.PacketMember>, +txids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  br38_fk_check.member(br38_member(tables, "outputs"), txids)

# --- pipeline stages ---

def br38_header_ok.version.go(ok: Bool) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadExportHeader{}}

def br38_header_ok.version_int(r: Maybe<&2, Br38Int>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{BadExportHeader{}}
    case Some{Br38Int{neg, mag}}:
      br38_header_ok.version.go(br38_not(neg) && Common.u64_eq(mag, U64.U64{1, 0}))

def br38_header_ok.title_eq(eq: Bool, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match eq:
    case True{}:
      br38_header_ok.version_int(br38_field_int(members, "formatVersion"), members)
    case False{}:
      Fail{BadExportHeader{}}

def br38_header_ok.title(r: Maybe<&2, String>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{BadExportHeader{}}
    case Some{title}:
      br38_header_ok.title_eq(String.eq(title, "User Wallet Data Format"), members)

def br38_header_ok.brc_go(ok: Bool, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      br38_header_ok.title(br38_field_str(members, "title"), members)
    case False{}:
      Fail{BadExportHeader{}}

def br38_header_ok.brc(r: Maybe<&2, Br38Int>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{BadExportHeader{}}
    case Some{Br38Int{neg, mag}}:
      br38_header_ok.brc_go(br38_not(neg) && Common.u64_eq(mag, U64.U64{38, 0}), members)

def br38_header_ok(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_header_ok.brc(br38_field_int(members, "brc"), members)

def br38_exported_at_ok.go(ok: Bool) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadTimestamp{}}

def br38_exported_at_ok.text(r: Maybe<&2, String>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{BadTimestamp{}}
    case Some{text}:
      br38_exported_at_ok.go(br38_calendar_ok(text))

def br38_exported_at_ok(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_exported_at_ok.text(br38_field_str(members, "exportedAt"))

def br38_source_ok_key.go(r: Maybe<&2, Sessions.PacketJson>) -> Bool:
  match r:
    case None{}:
      False{}
    case Some{_}:
      True{}

def br38_source_ok_key(+members: +List<Sessions.PacketMember>, +name: String) -> Bool:
  br38_source_ok_key.go(br38_member(members, name))

def br38_source_storage_ok.keys_go(ok: Bool) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadDocument{}}

def br38_source_storage_ok.keys(+ss: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_source_storage_ok.keys_go(br38_source_ok_key(ss, "created_at") && br38_source_ok_key(ss, "updated_at") && br38_source_ok_key(ss, "storageIdentityKey") && br38_source_ok_key(ss, "storageName") && br38_source_ok_key(ss, "chain") && br38_source_ok_key(ss, "dbtype") && br38_source_ok_key(ss, "maxOutputScript"))

def br38_source_storage_ok.members(r: Maybe<&2, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{+ss}:
      br38_source_storage_ok.keys(ss)

def br38_source_storage_ok.member(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{v}:
      br38_source_storage_ok.members(br38_members_of(v))

def br38_source_storage_ok(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_source_storage_ok.member(br38_member(members, "sourceStorage"))

# Singleton stage (SS4/SS7.1), decided before the typed row layer: an absent
# userId member is a missing singleton key (BadDocument), while a present
# non-integer userId (SS7.1 shows an integer; explicit null included) is a
# type defect (WrongType). Absent user / non-object user stays BadDocument.
def br38_user_of.int(r: Maybe<&2, Br38Int>) -> Result<&2, &2, Br38Error, Br38Int>:
  match r:
    case None{}:
      Fail{WrongType{}}
    case Some{uid}:
      Done{uid}

def br38_user_of.value(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Br38Int>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{v}:
      br38_user_of.int(br38_int_of(v))

def br38_user_of.members(r: Maybe<&2, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, Br38Int>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{+user}:
      br38_user_of.value(br38_member(user, "userId"))

def br38_user_of.member(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Br38Int>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{v}:
      br38_user_of.members(br38_members_of(v))

def br38_user_of(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Br38Int>:
  br38_user_of.member(br38_member(members, "user"))

def br38_tables_of.members(r: Maybe<&2, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+tables}:
      Done{tables}

def br38_tables_of.member(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_tables_of.members(br38_members_of(v))

def br38_tables_of(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_tables_of.member(br38_member(members, "tables"))

def br38_check_present.array(r: Maybe<&2, +List<Sessions.PacketJson>>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{_}:
      Done{Unit{}}

def br38_check_present.member(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_check_present.array(br38_array_of(v))

def br38_check_present(+tables: +List<Sessions.PacketMember>, +name: String) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_present.member(br38_member(tables, name))

def br38_tables_present.go(fuel: Nat, r: Result<&2, &2, Br38Error, Unit>, +names: +List<String>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel r names:
    case 0n _ _:
      Fail{BadDocument{}}
    case 1n+p Fail{e} _:
      Fail{e}
    case 1n+p Done{_} Nil{}:
      Done{Unit{}}
    case 1n+p Done{_} h <> t:
      br38_tables_present.go(p, br38_check_present(tables, h), t, tables)

def br38_tables_present(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_tables_present.go(1000000n, Done{Unit{}}, br38_table_names(), tables)

def br38_no_unknown_head(+members: +List<Sessions.PacketMember>) -> String:
  match members:
    case Sessions.PacketMember{+k, _} <> _:
      k
    case Nil{}:
      ""

def br38_no_unknown.go(+members: +List<Sessions.PacketMember>, known: Bool) -> Result<&2, &2, Br38Error, Unit>:
  match members known:
    case Nil{} _:
      Done{Unit{}}
    case _ <> t True{}:
      br38_no_unknown.go(t, br38_is_known_table(br38_no_unknown_head(t)))
    case _ _:
      Fail{UnknownTable{}}

def br38_no_unknown(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match tables:
    case Nil{}:
      Done{Unit{}}
    case Sessions.PacketMember{+k, _} <> _:
      br38_no_unknown.go(tables, br38_is_known_table(k))

type Br38CatStage is Data:
  CatStart{}
  CatMember{r: Maybe<&2, Sessions.PacketJson>}
  CatArray{r: Maybe<&2, +List<Sessions.PacketJson>>}
  CatChecked{r: Result<&2, &2, Br38Error, +List<Br38Pk>>}

def br38_check_all_tables.loop(fuel: Nat, stage: Br38CatStage, +tables: +List<Sessions.PacketMember>, +names: +List<String>, +h: String) -> Result<&2, &2, Br38Error, Unit>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p CatStart{}:
      match names:
        case Nil{}:
          Done{Unit{}}
        case nh <> nt:
          br38_check_all_tables.loop(p, CatMember{br38_member(tables, nh)}, tables, nt, nh)
    case 1n+p CatMember{r}:
      match r:
        case None{}:
          Fail{MissingTable{}}
        case Some{v}:
          br38_check_all_tables.loop(p, CatArray{br38_array_of(v)}, tables, names, h)
    case 1n+p CatArray{r}:
      match r:
        case None{}:
          Fail{MissingTable{}}
        case Some{+rows}:
          br38_check_all_tables.loop(p, CatChecked{br38_check_table(h, rows)}, tables, names, h)
    case 1n+p CatChecked{r}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          br38_check_all_tables.loop(p, CatStart{}, tables, names, h)

def br38_check_all_tables(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_all_tables.loop(1000000n, CatStart{}, tables, br38_table_names(), "")

def br38_table_pks.go(r: Result<&2, &2, Br38Error, +List<Br38Pk>>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+pks}:
      Done{br38_rev_pks(pks)}

def br38_table_pks.array(r: Maybe<&2, +List<Sessions.PacketJson>>, +name: String) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      br38_table_pks.go(br38_check_table(name, rows))

def br38_table_pks.member(r: Maybe<&2, Sessions.PacketJson>, +name: String) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_table_pks.array(br38_array_of(v), name)

def br38_table_pks(+tables: +List<Sessions.PacketMember>, +name: String) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  br38_table_pks.member(br38_member(tables, name), name)

# =============================================================================
# Typed portable row layer (Sweep 9 N08-N16). Pinned: BRC-38 SS4-SS7 row forms.
# Every field named by the pin maps exactly once to a kind + presence class:
#   PReq = required in a portable row: primary-key/ordering components, FK
#          fields checked by SS9, and the SS5.3 fields whose shape the pin
#          states MUST conform.
#   POpt = explicitly optional in the pin (SS5.3 errorLocal/errorOther
#          "object or omitted"; SS5.4: omitted, never null).
#   history/notify/syncMap are PReq, not PAny: SS5.3 gives their portable
#   form as "object" with no "or omitted" (unlike the two error fields) and
#   SS7.3 states history/notify MUST conform. SS5.4 is the exporter's
#   encoding rule for absent source values; it does not make an
#   SS5.3-required object optional in a portable row. Absent => MissingKey;
#   present null / wrong shape => WrongType via the kind check.
#   PAny = field shown in the SS7 form. Absent is accepted because SS5.4
#          permits omission when the source lacks it; a present value is
#          still type-checked and preserved exactly.
# Unknown row fields are preserved untouched by the canonical path and are
# not typed here: the pin does not define a closed row schema. Hex-shaped
# example values stay KStr because the pin mandates no hex grammar; the SS5.2
# base64 grammar is enforced for exactly the eight listed binary fields.
# Definitions are dependency-ordered (Bend checks defs in file order).
# =============================================================================

type Br38Kind is Data:
  KInt{}
  KStr{}
  KBool{}
  KTs{}
  KB64{}
  KHistory{}
  KNotify{}
  KSyncMap{}
  KErrLocal{}
  KErrOther{}
  KObj{}
  KArr{}

type Br38Presence is Data:
  PReq{}
  POpt{}
  PAny{}

type Br38FieldSpec is Data:
  Br38FieldSpec{name: String, kind: Br38Kind, presence: Br38Presence}

def br38_spec(+name: String, +kind: Br38Kind, +presence: Br38Presence) -> Br38FieldSpec:
  Br38FieldSpec{name, kind, presence}

def br38_schema_user() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("userId", KInt{}, PReq{}),
   br38_spec("identityKey", KStr{}, PAny{}),
   br38_spec("activeStorage", KStr{}, PAny{})]

def br38_schema_source_storage() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("storageIdentityKey", KStr{}, PAny{}),
   br38_spec("storageName", KStr{}, PAny{}),
   br38_spec("chain", KStr{}, PAny{}),
   br38_spec("dbtype", KStr{}, PAny{}),
   br38_spec("maxOutputScript", KInt{}, PAny{})]

def br38_schema_proven_txs() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("provenTxId", KInt{}, PReq{}),
   br38_spec("txid", KStr{}, PAny{}),
   br38_spec("height", KInt{}, PAny{}),
   br38_spec("index", KInt{}, PAny{}),
   br38_spec("merklePath", KB64{}, PAny{}),
   br38_spec("rawTx", KB64{}, PAny{}),
   br38_spec("blockHash", KStr{}, PAny{}),
   br38_spec("merkleRoot", KStr{}, PAny{})]

def br38_schema_proven_tx_reqs() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("provenTxReqId", KInt{}, PReq{}),
   br38_spec("provenTxId", KInt{}, PAny{}),
   br38_spec("status", KStr{}, PAny{}),
   br38_spec("attempts", KInt{}, PAny{}),
   br38_spec("notified", KBool{}, PAny{}),
   br38_spec("txid", KStr{}, PAny{}),
   br38_spec("batch", KStr{}, PAny{}),
   br38_spec("history", KHistory{}, PReq{}),
   br38_spec("notify", KNotify{}, PReq{}),
   br38_spec("rawTx", KB64{}, PAny{}),
   br38_spec("inputBEEF", KB64{}, PAny{})]

def br38_schema_output_baskets() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("basketId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("name", KStr{}, PAny{}),
   br38_spec("numberOfDesiredUTXOs", KInt{}, PAny{}),
   br38_spec("minimumDesiredUTXOValue", KInt{}, PAny{}),
   br38_spec("isDeleted", KBool{}, PAny{})]

def br38_schema_transactions() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("transactionId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("provenTxId", KInt{}, PAny{}),
   br38_spec("status", KStr{}, PAny{}),
   br38_spec("reference", KB64{}, PAny{}),
   br38_spec("isOutgoing", KBool{}, PAny{}),
   br38_spec("satoshis", KInt{}, PAny{}),
   br38_spec("description", KStr{}, PAny{}),
   br38_spec("version", KInt{}, PAny{}),
   br38_spec("lockTime", KInt{}, PAny{}),
   br38_spec("txid", KStr{}, PAny{}),
   br38_spec("inputBEEF", KB64{}, PAny{}),
   br38_spec("rawTx", KB64{}, PAny{})]

def br38_schema_commissions() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("commissionId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("transactionId", KInt{}, PReq{}),
   br38_spec("satoshis", KInt{}, PAny{}),
   br38_spec("keyOffset", KStr{}, PAny{}),
   br38_spec("isRedeemed", KBool{}, PAny{}),
   br38_spec("lockingScript", KB64{}, PAny{})]

def br38_schema_outputs() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("outputId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("transactionId", KInt{}, PReq{}),
   br38_spec("basketId", KInt{}, PAny{}),
   br38_spec("spendable", KBool{}, PAny{}),
   br38_spec("change", KBool{}, PAny{}),
   br38_spec("outputDescription", KStr{}, PAny{}),
   br38_spec("vout", KInt{}, PAny{}),
   br38_spec("satoshis", KInt{}, PAny{}),
   br38_spec("providedBy", KStr{}, PAny{}),
   br38_spec("purpose", KStr{}, PAny{}),
   br38_spec("type", KStr{}, PAny{}),
   br38_spec("txid", KStr{}, PAny{}),
   br38_spec("senderIdentityKey", KStr{}, PAny{}),
   br38_spec("derivationPrefix", KB64{}, PAny{}),
   br38_spec("derivationSuffix", KB64{}, PAny{}),
   br38_spec("customInstructions", KStr{}, PAny{}),
   br38_spec("spentBy", KInt{}, PAny{}),
   br38_spec("sequenceNumber", KInt{}, PAny{}),
   br38_spec("spendingDescription", KStr{}, PAny{}),
   br38_spec("scriptLength", KInt{}, PAny{}),
   br38_spec("scriptOffset", KInt{}, PAny{}),
   br38_spec("lockingScript", KB64{}, PAny{})]

def br38_schema_output_tags() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("outputTagId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("tag", KStr{}, PAny{}),
   br38_spec("isDeleted", KBool{}, PAny{})]

def br38_schema_output_tag_maps() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("outputTagId", KInt{}, PReq{}),
   br38_spec("outputId", KInt{}, PReq{}),
   br38_spec("isDeleted", KBool{}, PAny{})]

def br38_schema_tx_labels() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("txLabelId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("label", KStr{}, PAny{}),
   br38_spec("isDeleted", KBool{}, PAny{})]

def br38_schema_tx_label_maps() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("txLabelId", KInt{}, PReq{}),
   br38_spec("transactionId", KInt{}, PReq{}),
   br38_spec("isDeleted", KBool{}, PAny{})]

def br38_schema_certificates() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("certificateId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("type", KB64{}, PAny{}),
   br38_spec("serialNumber", KB64{}, PAny{}),
   br38_spec("certifier", KStr{}, PAny{}),
   br38_spec("subject", KStr{}, PAny{}),
   br38_spec("verifier", KStr{}, PAny{}),
   br38_spec("revocationOutpoint", KStr{}, PAny{}),
   br38_spec("signature", KStr{}, PAny{}),
   br38_spec("isDeleted", KBool{}, PAny{})]

def br38_schema_certificate_fields() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("certificateId", KInt{}, PReq{}),
   br38_spec("fieldName", KStr{}, PReq{}),
   br38_spec("fieldValue", KStr{}, PAny{}),
   br38_spec("masterKey", KB64{}, PAny{})]

def br38_schema_sync_states() -> +List<Br38FieldSpec>:
  [br38_spec("created_at", KTs{}, PAny{}),
   br38_spec("updated_at", KTs{}, PAny{}),
   br38_spec("syncStateId", KInt{}, PReq{}),
   br38_spec("userId", KInt{}, PAny{}),
   br38_spec("storageIdentityKey", KStr{}, PAny{}),
   br38_spec("storageName", KStr{}, PAny{}),
   br38_spec("status", KStr{}, PAny{}),
   br38_spec("init", KBool{}, PAny{}),
   br38_spec("refNum", KStr{}, PAny{}),
   br38_spec("syncMap", KSyncMap{}, PReq{}),
   br38_spec("when", KTs{}, PAny{}),
   br38_spec("satoshis", KInt{}, PAny{}),
   br38_spec("errorLocal", KErrLocal{}, POpt{}),
   br38_spec("errorOther", KErrOther{}, POpt{})]

def br38_row_schema.t14(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_certificate_fields()
    case False{}:
      br38_schema_sync_states()

def br38_row_schema.t13(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_certificates()
    case False{}:
      br38_row_schema.t14(String.eq(table, "certificateFields"), table)

def br38_row_schema.t12(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_tx_label_maps()
    case False{}:
      br38_row_schema.t13(String.eq(table, "certificates"), table)

def br38_row_schema.t11(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_tx_labels()
    case False{}:
      br38_row_schema.t12(String.eq(table, "txLabelMaps"), table)

def br38_row_schema.t10(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_output_tag_maps()
    case False{}:
      br38_row_schema.t11(String.eq(table, "txLabels"), table)

def br38_row_schema.t9(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_output_tags()
    case False{}:
      br38_row_schema.t10(String.eq(table, "outputTagMaps"), table)

def br38_row_schema.t8(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_outputs()
    case False{}:
      br38_row_schema.t9(String.eq(table, "outputTags"), table)

def br38_row_schema.t7(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_commissions()
    case False{}:
      br38_row_schema.t8(String.eq(table, "outputs"), table)

def br38_row_schema.t6(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_transactions()
    case False{}:
      br38_row_schema.t7(String.eq(table, "commissions"), table)

def br38_row_schema.t5(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_output_baskets()
    case False{}:
      br38_row_schema.t6(String.eq(table, "transactions"), table)

def br38_row_schema.t4(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_proven_tx_reqs()
    case False{}:
      br38_row_schema.t5(String.eq(table, "outputBaskets"), table)

def br38_row_schema.t3(is_t: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_t:
    case True{}:
      br38_schema_proven_txs()
    case False{}:
      br38_row_schema.t4(String.eq(table, "provenTxReqs"), table)

def br38_row_schema.t2(is_src: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_src:
    case True{}:
      br38_schema_source_storage()
    case False{}:
      br38_row_schema.t3(String.eq(table, "provenTxs"), table)

def br38_row_schema.t1(is_user: Bool, +table: String) -> +List<Br38FieldSpec>:
  match is_user:
    case True{}:
      br38_schema_user()
    case False{}:
      br38_row_schema.t2(String.eq(table, "sourceStorage"), table)

def br38_row_schema(+table: String) -> +List<Br38FieldSpec>:
  br38_row_schema.t1(String.eq(table, "user"), table)

def br38_maybe_int_ok(m: Maybe<&2, Br38Int>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def br38_maybe_str_ok(m: Maybe<&2, String>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def br38_maybe_bool_ok(m: Maybe<&2, Bool>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def br38_maybe_members_ok(m: Maybe<&2, +List<Sessions.PacketMember>>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def br38_maybe_array_ok(m: Maybe<&2, +List<Sessions.PacketJson>>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

# --- strict RFC 4648 base64 (standard alphabet, padding required) ---

type Br38B64State is Data:
  Br38B64State{pos: Nat, pad: Bool, p1: U32, p2: U32, last: U32, bad: Bool}

def br38_b64_alpha(+c: U32) -> Bool:
  (U32.is_le(65, c) && U32.is_le(c, 90)) || (U32.is_le(97, c) && U32.is_le(c, 122))
    || (U32.is_le(48, c) && U32.is_le(c, 57)) || U32.is_eq(c, 43) || U32.is_eq(c, 47)

def br38_b64_val.plus(is_plus: Bool) -> U32:
  match is_plus:
    case True{}:
      62
    case False{}:
      63

def br38_b64_val.digit(is_digit: Bool, +c: U32) -> U32:
  match is_digit:
    case True{}:
      U32.add(U32.sub(c, 48), 52)
    case False{}:
      br38_b64_val.plus(U32.is_eq(c, 43))

def br38_b64_val.lower(is_lower: Bool, +c: U32) -> U32:
  match is_lower:
    case True{}:
      U32.add(U32.sub(c, 97), 26)
    case False{}:
      br38_b64_val.digit(U32.is_le(48, c) && U32.is_le(c, 57), c)

def br38_b64_val.rest(+c: U32) -> U32:
  br38_b64_val.lower(U32.is_le(97, c) && U32.is_le(c, 122), c)

def br38_b64_val.upper(is_upper: Bool, +c: U32) -> U32:
  match is_upper:
    case True{}:
      U32.sub(c, 65)
    case False{}:
      br38_b64_val.rest(c)

def br38_b64_val(+c: U32) -> U32:
  br38_b64_val.upper(U32.is_le(65, c) && U32.is_le(c, 90), c)

def br38_b64_step.alpha(is_alpha: Bool, pos: Nat, p1: U32, p2: U32, +c: U32) -> Br38B64State:
  match is_alpha:
    case True{}:
      match pos:
        case 0n:
          Br38B64State{1n, False{}, c, p1, c, False{}}
        case 1n:
          Br38B64State{2n, False{}, c, p1, c, False{}}
        case 2n:
          Br38B64State{3n, False{}, c, p1, c, False{}}
        case _:
          Br38B64State{0n, False{}, c, p1, c, False{}}
    case False{}:
      Br38B64State{0n, False{}, c, p1, p2, True{}}

def br38_b64_step.data(pad: Bool, bad: Bool, pos: Nat, p1: U32, p2: U32, p3: U32, +c: U32) -> Br38B64State:
  match pad bad:
    case True{} _:
      Br38B64State{0n, pad, c, p1, p2, True{}}
    case False{} True{}:
      Br38B64State{0n, pad, c, p1, p2, True{}}
    case False{} False{}:
      br38_b64_step.alpha(br38_b64_alpha(c), pos, p1, p2, c)

def br38_b64_step.eq(is_eq: Bool, pos: Nat, pad: Bool, p1: U32, p2: U32, p3: U32, bad: Bool, +c: U32) -> Br38B64State:
  match is_eq:
    case True{}:
      match pos:
        case 0n:
          Br38B64State{0n, pad, c, p1, p3, True{}}
        case 1n:
          Br38B64State{0n, pad, c, p1, p3, True{}}
        case 2n:
          Br38B64State{3n, True{}, c, p1, p3, bad}
        case _:
          Br38B64State{0n, True{}, c, p1, p3, bad}
    case False{}:
      br38_b64_step.data(pad, bad, pos, p1, p2, p3, c)

def br38_b64_step(+st: Br38B64State, +c: U32) -> Br38B64State:
  match st:
    case Br38B64State{pos, pad, p1, p2, p3, bad}:
      br38_b64_step.eq(U32.is_eq(c, 61), pos, pad, p1, p2, p3, bad, c)

def br38_b64_finish.pad2(is_pad2: Bool, last: U32) -> Bool:
  match is_pad2:
    case True{}:
      U32.is_eq(U32.mod(br38_b64_val(last), 16), 0)
    case False{}:
      U32.is_eq(U32.mod(br38_b64_val(last), 4), 0)

def br38_b64_finish.pad(is_pad: Bool, p2: U32, last: U32) -> Bool:
  match is_pad:
    case True{}:
      br38_b64_finish.pad2(U32.is_eq(p2, 61), last)
    case False{}:
      True{}

def br38_b64_finish.pos(pos: Nat, pad: Bool, p2: U32, last: U32) -> Bool:
  match pos:
    case 0n:
      br38_b64_finish.pad(pad, p2, last)
    case _:
      False{}

def br38_b64_finish.bad(bad: Bool, pos: Nat, pad: Bool, p2: U32, last: U32) -> Bool:
  match bad:
    case True{}:
      False{}
    case False{}:
      br38_b64_finish.pos(pos, pad, p2, last)

def br38_b64_finish(+st: Br38B64State) -> Bool:
  match st:
    case Br38B64State{pos, pad, _, p2, last, bad}:
      br38_b64_finish.bad(bad, pos, pad, p2, last)

def br38_b64_loop(fuel: Nat, +st: Br38B64State, +xs: +List<U32>) -> Bool:
  match fuel xs:
    case 0n _:
      False{}
    case 1n+p Nil{}:
      br38_b64_finish(st)
    case 1n+p h <> t:
      br38_b64_loop(p, br38_b64_step(st, h), t)

def br38_b64_ok(+s: String) -> Bool:
  br38_b64_loop(1000000n, Br38B64State{0n, False{}, 0, 0, 0, False{}}, HdProfile.codepoints(s))

# --- SS5.3 structured fields ---

def br38_bool_of(v: Sessions.PacketJson) -> Maybe<&2, Bool>:
  match v:
    case Sessions.PacketBoolean{value}:
      Some{value}
    case _:
      None{}

type Br38HistStage is Data:
  HistNotes{notes: +List<Sessions.PacketJson>}
  HistMembers{rest: +List<Sessions.PacketJson>, m: Maybe<&2, +List<Sessions.PacketMember>>}
  HistFields{rest: +List<Sessions.PacketJson>, when: Maybe<&2, String>, what: Maybe<&2, String>}

def br38_history_notes.loop(fuel: Nat, ok: Bool, stage: Br38HistStage) -> Bool:
  match fuel ok:
    case 0n _:
      False{}
    case _ False{}:
      False{}
    case 1n+p True{}:
      match stage:
        case HistNotes{+notes}:
          match notes:
            case Nil{}:
              True{}
            case h <> t:
              br38_history_notes.loop(p, True{}, HistMembers{t, br38_members_of(h)})
        case HistMembers{+rest, m}:
          match m:
            case None{}:
              False{}
            case Some{+ns}:
              br38_history_notes.loop(p, True{}, HistFields{rest, br38_field_str(ns, "when"), br38_field_str(ns, "what")})
        case HistFields{+rest, when, what}:
          match when what:
            case Some{w} Some{_}:
              br38_history_notes.loop(p, br38_calendar_ok(w), HistNotes{rest})
            case _ _:
              False{}

def br38_history_notes.go(+notes: +List<Sessions.PacketJson>, ok: Bool) -> Bool:
  br38_history_notes.loop(1000000n, ok, HistNotes{notes})

def br38_history_array(a: Maybe<&2, +List<Sessions.PacketJson>>) -> Bool:
  match a:
    case None{}:
      False{}
    case Some{+notes}:
      br38_history_notes.go(notes, True{})

def br38_history_notes_of(n: Maybe<&2, Sessions.PacketJson>) -> Bool:
  match n:
    case None{}:
      False{}
    case Some{nv}:
      br38_history_array(br38_array_of(nv))

def br38_history_members(m: Maybe<&2, +List<Sessions.PacketMember>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{+ms}:
      br38_history_notes_of(br38_member(ms, "notes"))

def br38_history_ok(v: Sessions.PacketJson) -> Bool:
  br38_history_members(br38_members_of(v))

def br38_ids_ok.go(+ids: +List<Sessions.PacketJson>, ok: Bool) -> Bool:
  match ids ok:
    case Nil{} True{}:
      True{}
    case Nil{} False{}:
      False{}
    case _ False{}:
      False{}
    case h <> t True{}:
      br38_ids_ok.go(t, br38_maybe_int_ok(br38_int_of(h)))

def br38_notify_array(a: Maybe<&2, +List<Sessions.PacketJson>>) -> Bool:
  match a:
    case None{}:
      False{}
    case Some{+ids}:
      br38_ids_ok.go(ids, True{})

def br38_notify_ids(n: Maybe<&2, Sessions.PacketJson>) -> Bool:
  match n:
    case None{}:
      False{}
    case Some{iv}:
      br38_notify_array(br38_array_of(iv))

def br38_notify_members(m: Maybe<&2, +List<Sessions.PacketMember>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{+ms}:
      br38_notify_ids(br38_member(ms, "transactionIds"))

def br38_notify_ok(v: Sessions.PacketJson) -> Bool:
  br38_notify_members(br38_members_of(v))

def br38_error_stack_str(s: Maybe<&2, String>) -> Bool:
  match s:
    case Some{_}:
      True{}
    case None{}:
      False{}

def br38_error_stack(s: Maybe<&2, Sessions.PacketJson>) -> Bool:
  match s:
    case None{}:
      True{}
    case Some{sv}:
      br38_error_stack_str(br38_str_of(sv))

def br38_error_required(code: Maybe<&2, String>, description: Maybe<&2, String>, +ms: +List<Sessions.PacketMember>) -> Bool:
  match code description:
    case Some{_} Some{_}:
      br38_error_stack(br38_member(ms, "stack"))
    case _ _:
      False{}

def br38_error_members(m: Maybe<&2, +List<Sessions.PacketMember>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{+ms}:
      br38_error_required(br38_field_str(ms, "code"), br38_field_str(ms, "description"), ms)

def br38_error_ok(v: Sessions.PacketJson) -> Bool:
  br38_error_members(br38_members_of(v))

def br38_sync_map_members(m: Maybe<&2, +List<Sessions.PacketMember>>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def br38_sync_map_ok(v: Sessions.PacketJson) -> Bool:
  br38_sync_map_members(br38_members_of(v))

def br38_kind_ts(m: Maybe<&2, String>) -> Bool:
  match m:
    case Some{text}:
      br38_calendar_ok(text)
    case None{}:
      False{}

def br38_kind_b64(m: Maybe<&2, String>) -> Bool:
  match m:
    case Some{text}:
      br38_b64_ok(text)
    case None{}:
      False{}

def br38_kind_ok(+kind: Br38Kind, +v: Sessions.PacketJson) -> Bool:
  match kind:
    case KInt{}:
      br38_maybe_int_ok(br38_int_of(v))
    case KStr{}:
      br38_maybe_str_ok(br38_str_of(v))
    case KBool{}:
      br38_maybe_bool_ok(br38_bool_of(v))
    case KTs{}:
      br38_kind_ts(br38_str_of(v))
    case KB64{}:
      br38_kind_b64(br38_str_of(v))
    case KHistory{}:
      br38_history_ok(v)
    case KNotify{}:
      br38_notify_ok(v)
    case KSyncMap{}:
      br38_sync_map_ok(v)
    case KErrLocal{}:
      br38_error_ok(v)
    case KErrOther{}:
      br38_error_ok(v)
    case KObj{}:
      br38_maybe_members_ok(br38_members_of(v))
    case KArr{}:
      br38_maybe_array_ok(br38_array_of(v))

# --- schema lookup (self-recursive stage loop: no def cycles) ---

type Br38SpecStage is Data:
  SpecScan{specs: +List<Br38FieldSpec>}
  SpecCmp{eq: Bool, sn: String, kind: Br38Kind, presence: Br38Presence, rest: +List<Br38FieldSpec>}

def br38_spec_of.loop(fuel: Nat, stage: Br38SpecStage, +name: String) -> Maybe<&2, Br38FieldSpec>:
  match fuel stage:
    case 0n _:
      None{}
    case 1n+p SpecScan{+specs}:
      match specs:
        case Nil{}:
          None{}
        case h <> t:
          match h:
            case Br38FieldSpec{+sn, +kind, +presence}:
              br38_spec_of.loop(p, SpecCmp{String.eq(sn, name), sn, kind, presence, t}, name)
    case 1n+p SpecCmp{eq, +sn, +kind, +presence, +rest}:
      match eq:
        case True{}:
          Some{Br38FieldSpec{sn, kind, presence}}
        case False{}:
          br38_spec_of.loop(p, SpecScan{rest}, name)

def br38_spec_of(+specs: +List<Br38FieldSpec>, +name: String) -> Maybe<&2, Br38FieldSpec>:
  br38_spec_of.loop(1000000n, SpecScan{specs}, name)

# --- per-member type checks ---

def br38_check_member.kind(ok: Bool) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{WrongType{}}

def br38_check_member.spec(spec: Maybe<&2, Br38FieldSpec>, +v: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Unit>:
  match spec:
    case None{}:
      Done{Unit{}}
    case Some{Br38FieldSpec{_, +kind, _}}:
      br38_check_member.kind(br38_kind_ok(kind, v))

def br38_check_member.r(r: Result<&2, &2, Br38Error, Unit>, +specs: +List<Br38FieldSpec>, +k: String, +v: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_check_member.spec(br38_spec_of(specs, k), v)

def br38_check_member.go(+specs: +List<Br38FieldSpec>, +m: Sessions.PacketMember, r: Result<&2, &2, Br38Error, Unit>) -> Result<&2, &2, Br38Error, Unit>:
  match m:
    case Sessions.PacketMember{+k, +v}:
      br38_check_member.r(r, specs, k, v)

def br38_check_members.loop(fuel: Nat, r: Result<&2, &2, Br38Error, Unit>, +specs: +List<Br38FieldSpec>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel r:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p Fail{e}:
      Fail{e}
    case 1n+p Done{_}:
      match members:
        case Nil{}:
          Done{Unit{}}
        case h <> t:
          br38_check_members.loop(p, br38_check_member.go(specs, h, Done{Unit{}}), specs, t)

# --- required-field presence (self-recursive stage loop) ---

type Br38ReqStage is Data:
  ReqSpecs{specs: +List<Br38FieldSpec>}
  ReqPresence{presence: Br38Presence, name: String, rest: +List<Br38FieldSpec>}
  ReqMember{m: Maybe<&2, Sessions.PacketJson>, rest: +List<Br38FieldSpec>}

def br38_check_required.loop(fuel: Nat, r: Result<&2, &2, Br38Error, Unit>, stage: Br38ReqStage, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel r:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p Fail{e}:
      Fail{e}
    case 1n+p Done{_}:
      match stage:
        case ReqSpecs{+specs}:
          match specs:
            case Nil{}:
              Done{Unit{}}
            case h <> t:
              match h:
                case Br38FieldSpec{+name, _, +presence}:
                  br38_check_required.loop(p, Done{Unit{}}, ReqPresence{presence, name, t}, members)
        case ReqPresence{presence, name, +rest}:
          match presence:
            case PReq{}:
              br38_check_required.loop(p, Done{Unit{}}, ReqMember{br38_member(members, name), rest}, members)
            case _:
              br38_check_required.loop(p, Done{Unit{}}, ReqSpecs{rest}, members)
        case ReqMember{m, +rest}:
          match m:
            case Some{_}:
              br38_check_required.loop(p, Done{Unit{}}, ReqSpecs{rest}, members)
            case None{}:
              Fail{MissingKey{}}

# --- row / table / document drivers ---

def br38_check_row.members(m: Maybe<&2, +List<Sessions.PacketMember>>, +table: String) -> Result<&2, &2, Br38Error, Unit>:
  match m:
    case None{}:
      Fail{WrongType{}}
    case Some{+members}:
      br38_check_required.loop(1000000n,
        br38_check_members.loop(1000000n, Done{Unit{}}, br38_row_schema(table), members),
        ReqSpecs{br38_row_schema(table)}, members)

def br38_check_row(+table: String, +row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_row.members(br38_members_of(row), table)

def br38_check_rows.go(fuel: Nat, r: Result<&2, &2, Br38Error, Unit>, +table: String, +rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel r:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p Fail{e}:
      Fail{e}
    case 1n+p Done{_}:
      match rows:
        case Nil{}:
          Done{Unit{}}
        case h <> t:
          br38_check_rows.go(p, br38_check_row(table, h), table, t)

type Br38TablesStage is Data:
  TablesNames{names: +List<String>}
  TablesMember{name: String, rest: +List<String>, m: Maybe<&2, Sessions.PacketJson>}
  TablesRows{name: String, rest: +List<String>, rows: Maybe<&2, +List<Sessions.PacketJson>>}

def br38_check_tables.loop(fuel: Nat, r: Result<&2, &2, Br38Error, Unit>, stage: Br38TablesStage, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match fuel r:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p Fail{e}:
      Fail{e}
    case 1n+p Done{_}:
      match stage:
        case TablesNames{+names}:
          match names:
            case Nil{}:
              Done{Unit{}}
            case n <> nt:
              br38_check_tables.loop(p, Done{Unit{}}, TablesMember{n, nt, br38_member(tables, n)}, tables)
        case TablesMember{name, +rest, m}:
          match m:
            case None{}:
              Fail{MissingTable{}}
            case Some{v}:
              br38_check_tables.loop(p, Done{Unit{}}, TablesRows{name, rest, br38_array_of(v)}, tables)
        case TablesRows{name, +rest, rows}:
          match rows:
            case None{}:
              Fail{MissingTable{}}
            case Some{+rs}:
              br38_check_tables.loop(p, br38_check_rows.go(1000000n, Done{Unit{}}, name, rs), TablesNames{rest}, tables)

def br38_check_named_row.member(m: Maybe<&2, Sessions.PacketJson>, +name: String) -> Result<&2, &2, Br38Error, Unit>:
  match m:
    case None{}:
      Fail{MissingKey{}}
    case Some{v}:
      br38_check_row(name, v)

def br38_check_named_row.go(+members: +List<Sessions.PacketMember>, +name: String, r: Result<&2, &2, Br38Error, Unit>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_check_named_row.member(br38_member(members, name), name)

def br38_check_document_rows(+members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_check_tables.loop(1000000n,
    br38_check_named_row.go(members, "sourceStorage",
      br38_check_named_row.go(members, "user", Done{Unit{}})),
    TablesNames{br38_table_names()}, tables)

# --- SS9 foreign-key edge closure (all seven minimum edges) ---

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

def br38_edge_check.array(a: Maybe<&2, +List<Sessions.PacketJson>>, +field: String, +ids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match a:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      br38_fk_field_rows.loop(1000000n, FkfStart{}, rows, field, ids)

def br38_edge_check.rows(m: Maybe<&2, Sessions.PacketJson>, +field: String, +ids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match m:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_edge_check.array(br38_array_of(v), field, ids)

def br38_edge_check.one(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>, +field: String, +src: String) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+ids}:
      br38_edge_check.rows(br38_member(tables, src), field, ids)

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


def br38_validate.pipeline12.go(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_edge_check(tables)

def br38_validate.pipeline12(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline12.go(br38_table_pks(tables, "transactions"), tables)

def br38_validate.pipeline11.then(r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline12(tables)

def br38_validate.pipeline11.go(r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline11.then(br38_check_uid_tables(tables, uid_neg, uid_mag), tables)

def br38_validate.pipeline11(+tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline11.go(br38_uid_required_tables(tables, uid_neg, uid_mag), tables, uid_neg, uid_mag)

def br38_validate.pipeline10.go(r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline11(tables, uid_neg, uid_mag)

def br38_validate.pipeline10(+tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline10.go(br38_check_all_tables(tables), tables, uid_neg, uid_mag)

def br38_validate.walk_secrets_go(ok: Bool, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      br38_validate.pipeline10(tables, uid_neg, uid_mag)
    case False{}:
      Fail{SecretLikeField{}}

def br38_validate.pipeline9(+members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.walk_secrets_go(br38_walk_secrets(Sessions.PacketObject{members}), tables, uid_neg, uid_mag)

def br38_validate.walk_ts_go(ok: Bool, +members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match ok:
    case True{}:
      br38_validate.pipeline9(members, tables, uid_neg, uid_mag)
    case False{}:
      Fail{BadTimestamp{}}

def br38_validate.pipeline8(+members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.walk_ts_go(br38_walk_ts.root(Sessions.PacketObject{members}), members, tables, uid_neg, uid_mag)

def br38_validate.pipeline7.go(r: Result<&2, &2, Br38Error, Unit>, +members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline8(members, tables, uid_neg, uid_mag)

def br38_validate.pipeline7(+members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline7.go(br38_no_unknown(tables), members, tables, uid_neg, uid_mag)

def br38_validate.pipeline6.go(r: Result<&2, &2, Br38Error, Unit>, +members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline7(members, tables, uid_neg, uid_mag)

def br38_validate.pipeline6(+members: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline6.go(br38_tables_present(tables), members, tables, uid_neg, uid_mag)

def br38_validate.pipeline5.go(r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline6(members, tables, uid_neg, uid_mag)

def br38_validate.pipeline5(+tables: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline5.go(br38_check_document_rows(members, tables), tables, uid_neg, uid_mag, members)

def br38_validate.pipeline4.tables(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +uid_neg: Bool, +uid_mag: U64.U64, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_validate.pipeline5(tables, uid_neg, uid_mag, members)

def br38_validate.pipeline4.user(r: Result<&2, &2, Br38Error, Br38Int>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Br38Int{uid_neg, uid_mag}}:
      br38_validate.pipeline4.tables(br38_tables_of(members), uid_neg, uid_mag, members)

def br38_validate.pipeline4(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline4.user(br38_user_of(members), members)

def br38_validate.pipeline3.go(r: Result<&2, &2, Br38Error, Unit>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline4(members)

def br38_validate.pipeline3(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline3.go(br38_source_storage_ok(members), members)

def br38_validate.pipeline2.go(r: Result<&2, &2, Br38Error, Unit>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline3(members)

def br38_validate.pipeline2(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline2.go(br38_exported_at_ok(members), members)

def br38_validate.pipeline.go(r: Result<&2, &2, Br38Error, Unit>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_validate.pipeline2(members)

def br38_validate.pipeline(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate.pipeline.go(br38_header_ok(members), members)

def br38_validate_go(r: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, Unit>:
  match r:
    case Fail{_}:
      Fail{BadDocument{}}
    case Done{+members}:
      br38_validate.pipeline(members)

def validate_document(+bytes: +List<U32>) -> Result<&2, &2, Br38Error, Unit>:
  br38_validate_go(Sessions.packet_json_body_utf8(Sessions.PacketBrc38{}, Common.utf8_decode(bytes)))

# --- canonical export: SS8-sort tables, then render ---

type Br38InsStage is Data:
  InsStart{}
  InsPk{r: Result<&2, &2, Br38Error, Br38Pk>}
  InsCmp{hr: Result<&2, &2, Br38Error, Br38Pk>, pk: Br38Pk, h: Sessions.PacketJson, t: +List<Sessions.PacketJson>}
  InsLt{lt: Bool, h: Sessions.PacketJson, t: +List<Sessions.PacketJson>}
  InsRest{r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, h: Sessions.PacketJson}

def br38_insert_row.loop(+fuel: Nat, stage: Br38InsStage, +table: String, +row: Sessions.PacketJson, +sorted: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p InsStart{}:
      br38_insert_row.loop(p, InsPk{br38_row_pk(table, row)}, table, row, sorted)
    case 1n+p InsPk{r}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{+pk}:
          match sorted:
            case Nil{}:
              Done{[row]}
            case h <> t:
              br38_insert_row.loop(p, InsCmp{br38_row_pk(table, h), pk, h, t}, table, row, sorted)
    case 1n+p InsCmp{hr, +pk, +h, +t}:
      match hr:
        case Fail{e}:
          Fail{e}
        case Done{+hpk}:
          br38_insert_row.loop(p, InsLt{br38_pk_lt(pk, hpk), h, t}, table, row, sorted)
    case 1n+p InsLt{lt, +h, +t}:
      match lt:
        case True{}:
          Done{Con{row, h <> t}}
        case False{}:
          br38_insert_row.loop(p, InsRest{br38_insert_row.loop(p, InsStart{}, table, row, t), h}, table, row, sorted)
    case 1n+p InsRest{r, +h}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{+rest}:
          Done{Con{h, rest}}

def br38_insert_row(+table: String, +row: Sessions.PacketJson, +sorted: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  br38_insert_row.loop(1000000n, InsStart{}, table, row, sorted)

def br38_sort_rows.loop(fuel: Nat, r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +table: String, +rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  match fuel r:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p Fail{e}:
      Fail{e}
    case 1n+p Done{+acc}:
      match rows:
        case Nil{}:
          Done{acc}
        case h <> t:
          br38_sort_rows.loop(p, br38_insert_row(table, h, acc), table, t)

def br38_sort_rows.go(+table: String, +rows: +List<Sessions.PacketJson>, +acc: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  br38_sort_rows.loop(1000000n, Done{acc}, table, rows)

def br38_sort_table.sorted(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+sorted}:
      Done{Sessions.PacketArray{sorted}}

def br38_sort_table.go(r: Maybe<&2, +List<Sessions.PacketJson>>, +name: String) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      br38_sort_table.sorted(br38_sort_rows.go(name, rows, Nil{}))

def br38_sort_table.member(r: Maybe<&2, Sessions.PacketJson>, +name: String) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_sort_table.go(br38_array_of(v), name)

def br38_sort_table(+tables: +List<Sessions.PacketMember>, +name: String) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  br38_sort_table.member(br38_member(tables, name), name)

def br38_member_value.go(r: Maybe<&2, Sessions.PacketJson>) -> Sessions.PacketJson:
  match r:
    case None{}:
      Sessions.PacketNull{}
    case Some{v}:
      v

def br38_member_value(+members: +List<Sessions.PacketMember>, +name: String) -> Sessions.PacketJson:
  br38_member_value.go(br38_member(members, name))

def br38_replace_member.go(+members: +List<Sessions.PacketMember>, +name: String, +value: Sessions.PacketJson, eq: Bool) -> +List<Sessions.PacketMember>:
  match members eq:
    case Nil{} _:
      Nil{}
    case Sessions.PacketMember{+k, _} <> t True{}:
      Con{Sessions.PacketMember{k, value}, t}
    case Sessions.PacketMember{+k, +orig} <> t False{}:
      Con{Sessions.PacketMember{k, orig}, br38_replace_member.go(t, name, value, br38_member_matches(t, name))}

def br38_replace_member(+members: +List<Sessions.PacketMember>, +name: String, +value: Sessions.PacketJson) -> +List<Sessions.PacketMember>:
  br38_replace_member.go(members, name, value, br38_member_matches(members, name))

def br38_sort_tables.loop(fuel: Nat, r: Result<&2, &2, Br38Error, Sessions.PacketJson>, +names: +List<String>, +tables: +List<Sessions.PacketMember>, +h: String) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match fuel r:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p Fail{e}:
      Fail{e}
    case 1n+p Done{+sorted}:
      match names:
        case Nil{}:
          Done{br38_replace_member(tables, h, sorted)}
        case nh <> nt:
          +next_tables = br38_replace_member(tables, h, sorted)
          br38_sort_tables.loop(p, br38_sort_table(next_tables, nh), nt, next_tables, nh)

def br38_sort_tables(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_sort_tables.loop(1000000n, Done{Sessions.PacketNull{}}, br38_table_names(), tables, "")

def br38_render_go(r: Result<&2, &2, Sessions.PacketJsonError, String>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{_}:
      Fail{BadDocument{}}
    case Done{text}:
      Done{text}

def br38_canonical_go.sorted(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+sorted_tables}:
      br38_render_go(Sessions.packet_json_render_loop(32768n, [Sessions.PacketRenderValue{Sessions.PacketObject{br38_replace_member(members, "tables", Sessions.PacketObject{sorted_tables})}}], ""))

def br38_canonical_go.tables(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_canonical_go.sorted(br38_sort_tables(tables), members)

def br38_canonical_go(r: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{_}:
      Fail{BadDocument{}}
    case Done{+members}:
      br38_canonical_go.tables(br38_tables_of(members), members)

def canonical_document(+bytes: +List<U32>) -> Result<&2, &2, Br38Error, String>:
  br38_canonical_go(Sessions.packet_json_body_utf8(Sessions.PacketBrc38{}, Common.utf8_decode(bytes)))

# --- validated canonical export: full validation, then SS8 sort + render ---
# Strict acceptance (full validate_document precedence: header, exportedAt,
# sourceStorage, user, typed rows, table presence/closure, timestamp and
# secret walks, SS8 order/duplicates, SS9 userId, SS9 foreign keys) runs
# first; only a Done document is sorted and rendered. Plain
# canonical_document remains the separate sort-without-strict-acceptance
# path: SS8 sorting an unsorted input is export canonicalization, never
# acceptance of that input.

def br38_validated_canonical_bytes.go(r: Result<&2, &2, Br38Error, Unit>, +bytes: +List<U32>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      canonical_document(bytes)

def validated_canonical_document(+bytes: +List<U32>) -> Result<&2, &2, Br38Error, String>:
  br38_validated_canonical_bytes.go(validate_document(bytes), bytes)

# --- BRC-39 import boundary (N37): open under a supplied Argon2id key, then
# validate the authenticated BRC-38 plaintext before any host commit point.
# NFC normalization and Argon2id derivation stay host duties (Om's port is
# Unavailable); this composition proves parse -> derive(host) -> GCM ->
# BRC-38 validate -> commit-decision ordering in pure code.

type Br38ImportError is Data:
  ImportEnvelope{error: Om.EnvelopeOpenError}
  ImportDocument{error: Br38Error}

def br38_import_validate(r: Result<&2, &2, Br38Error, Unit>) -> Result<&2, &2, Br38ImportError, Unit>:
  match r:
    case Fail{error}:
      Fail{ImportDocument{error}}
    case Done{_}:
      Done{Unit{}}

def open_brc38_go(r: Result<&2, &2, Om.EnvelopeOpenError, +List<U32>>) -> Result<&2, &2, Br38ImportError, Unit>:
  match r:
    case Fail{error}:
      Fail{ImportEnvelope{error}}
    case Done{+plaintext}:
      br38_import_validate(validate_document(plaintext))

def open_brc38_and_validate(+bytes: +List<U32>, +key: +List<U32>) -> Result<&2, &2, Br38ImportError, Unit>:
  open_brc38_go(Om.open_envelope(bytes, key))

# BRC-39 §§7-8 document-returning open and validated seal (bsv-79e9.11):
# open_brc38_document returns authenticated plaintext bytes ONLY after full
# BRC-38 document validation succeeds; seal_brc38_document validates the BRC-38
# plaintext FIRST and only then emits the WDAT binary envelope.
def open_brc38_doc.checked(r: Result<&2, &2, Br38Error, Unit>, +plaintext: +List<U32>) -> Result<&2, &2, Br38ImportError, +List<U32>>:
  match r:
    case Fail{error}:
      Fail{ImportDocument{error}}
    case Done{_}:
      Done{plaintext}

def open_brc38_doc.opened(r: Result<&2, &2, Om.EnvelopeOpenError, +List<U32>>) -> Result<&2, &2, Br38ImportError, +List<U32>>:
  match r:
    case Fail{error}:
      Fail{ImportEnvelope{error}}
    case Done{+plaintext}:
      open_brc38_doc.checked(validate_document(plaintext), plaintext)

def open_brc38_document(+bytes: +List<U32>, +key: +List<U32>) -> Result<&2, &2, Br38ImportError, +List<U32>>:
  open_brc38_doc.opened(Om.open_envelope(bytes, key))

def seal_brc38_doc.wrap(r: Result<&2, &2, Om.EnvelopeOpenError, +List<U32>>) -> Result<&2, &2, Br38ImportError, +List<U32>>:
  match r:
    case Fail{error}:
      Fail{ImportEnvelope{error}}
    case Done{out}:
      Done{out}

def seal_brc38_doc.validated(r: Result<&2, &2, Br38Error, Unit>, +plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, Br38ImportError, +List<U32>>:
  match r:
    case Fail{error}:
      Fail{ImportDocument{error}}
    case Done{_}:
      seal_brc38_doc.wrap(Om.seal_envelope(plaintext, key, salt, nonce, iterations, memory_kib, parallelism))

def seal_brc38_document(+plaintext: +List<U32>, +key: +List<U32>, +salt: +List<U32>, +nonce: +List<U32>, +iterations: U32, +memory_kib: U32, +parallelism: U32) -> Result<&2, &2, Br38ImportError, +List<U32>>:
  seal_brc38_doc.validated(validate_document(plaintext), plaintext, key, salt, nonce, iterations, memory_kib, parallelism)

# =============================================================================
# SS6 export selection over a supplied source snapshot, SS10 import plan.
# Pinned SS6.1 lines 170-175, SS6.2 177-190, SS6.3 191-202, SS6.4 203-211,
# SS6.5 212-219; SS10 lines 553-571.
# Source snapshot (host-supplied pure data; no IO, clock, entropy, database):
# an object with the 13 BRC-38 table arrays (raw rows for every owner), a
# "users" array and a "settings" object. Other keys, including the
# storage-global "monitorEvents", are never copied: the output tables object
# is built from exactly the 13 names, so SS6.5 exclusion holds by
# construction. Layering stays separate: selection here is SS6 only; SS8
# ordering is applied by the canonical/render paths and SS9 integrity by
# validate_document on the result, so a cross-owner map row selected under
# SS6.3 fails loudly at SS9 instead of being silently pruned here.
# =============================================================================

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

def br38_rows_at.array(r: Maybe<&2, +List<Sessions.PacketJson>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{+rows}:
      Done{rows}

def br38_rows_at.member(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  match r:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      br38_rows_at.array(br38_array_of(v))

def br38_rows_at(+tables: +List<Sessions.PacketMember>, +name: String) -> Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>:
  br38_rows_at.member(br38_member(tables, name))

def br38_rev_members.go(+xs: +List<Sessions.PacketMember>, +acc: +List<Sessions.PacketMember>) -> +List<Sessions.PacketMember>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      br38_rev_members.go(t, Con{h, acc})

def br38_rev_members(+xs: +List<Sessions.PacketMember>) -> +List<Sessions.PacketMember>:
  br38_rev_members.go(xs, Nil{})

def br38_put.join(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +k: String, +orig: Sessions.PacketJson) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rest}:
      Done{Con{Sessions.PacketMember{k, orig}, rest}}

def br38_put.go(+members: +List<Sessions.PacketMember>, +name: String, +value: Sessions.PacketJson, eq: Bool) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match members eq:
    case Nil{} _:
      Fail{MissingTable{}}
    case Sessions.PacketMember{+k, _} <> t True{}:
      Done{Con{Sessions.PacketMember{k, value}, t}}
    case Sessions.PacketMember{+k, +orig} <> +t False{}:
      br38_put.join(br38_put.go(t, name, value, br38_member_matches(t, name)), k, orig)

def br38_replace_rows(+tables: +List<Sessions.PacketMember>, +name: String, +rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_put.go(tables, name, Sessions.PacketArray{rows}, br38_member_matches(tables, name))

def br38_collect_int.field(f: Maybe<&2, Br38Int>, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match f:
    case None{}:
      acc
    case Some{Br38Int{neg, mag}}:
      Con{Br38Pk{neg, mag, False{}, U64.U64{0, 0}, False{}, "", False{}}, acc}

def br38_collect_int.step(ms: Maybe<&2, +List<Sessions.PacketMember>>, +field: String, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match ms:
    case None{}:
      acc
    case Some{+m}:
      br38_collect_int.field(br38_field_int(m, field), acc)

def br38_collect_int.go(+rows: +List<Sessions.PacketJson>, +field: String, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match rows:
    case Nil{}:
      acc
    case h <> t:
      br38_collect_int.go(t, field, br38_collect_int.step(br38_members_of(h), field, acc))

def br38_collect_int(+rows: +List<Sessions.PacketJson>, +field: String) -> +List<Br38Pk>:
  br38_collect_int.go(rows, field, Nil{})

def br38_collect_str.field(f: Maybe<&2, String>, +acc: +List<String>) -> +List<String>:
  match f:
    case None{}:
      acc
    case Some{s}:
      Con{s, acc}

def br38_collect_str.step(ms: Maybe<&2, +List<Sessions.PacketMember>>, +field: String, +acc: +List<String>) -> +List<String>:
  match ms:
    case None{}:
      acc
    case Some{+m}:
      br38_collect_str.field(br38_field_str(m, field), acc)

def br38_collect_str.go(+rows: +List<Sessions.PacketJson>, +field: String, +acc: +List<String>) -> +List<String>:
  match rows:
    case Nil{}:
      acc
    case h <> t:
      br38_collect_str.go(t, field, br38_collect_str.step(br38_members_of(h), field, acc))

def br38_collect_str(+rows: +List<Sessions.PacketJson>, +field: String) -> +List<String>:
  br38_collect_str.go(rows, field, Nil{})

def br38_collect_table.rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +field: String) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      Done{br38_collect_int(rows, field)}

def br38_collect_table(+tables: +List<Sessions.PacketMember>, +table: String, +field: String) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  br38_collect_table.rows(br38_rows_at(tables, table), field)

def br38_txid_strings.rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>) -> +List<String>:
  match r:
    case Fail{_}:
      Nil{}
    case Done{+rows}:
      br38_collect_str(rows, "txid")

def br38_txid_strings(+tables: +List<Sessions.PacketMember>) -> +List<String>:
  br38_txid_strings.rows(br38_rows_at(tables, "transactions"))

type Br38UnionStage is Data:
  UnionStart{}
  UnionHead{h: Br38Pk, found: Bool}

# Stage loop: each head is checked against the accumulator as it stands when
# reached (later heads see earlier insertions, so duplicates stay deduped) and
# the accumulator order matches the original prepend recursion exactly.
def br38_union.loop(fuel: Nat, stage: Br38UnionStage, +xs: +List<Br38Pk>, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  match fuel stage:
    case 0n _:
      acc
    case 1n+p UnionStart{}:
      match xs:
        case Nil{}:
          acc
        case h <> t:
          br38_union.loop(p, UnionHead{h, br38_pk_in(acc, h)}, t, acc)
    case 1n+p UnionHead{h, found}:
      match found:
        case True{}:
          br38_union.loop(p, UnionStart{}, xs, acc)
        case False{}:
          br38_union.loop(p, UnionStart{}, xs, Con{h, acc})

def br38_union.go(+xs: +List<Br38Pk>, +acc: +List<Br38Pk>) -> +List<Br38Pk>:
  br38_union.loop(1000000n, UnionStart{}, xs, acc)

def br38_union(+a: +List<Br38Pk>, +b: +List<Br38Pk>) -> +List<Br38Pk>:
  br38_union.go(a, b)

def br38_refs_not_in.join(found: Bool, recursed: +List<Br38Pk>, +h: Br38Pk) -> +List<Br38Pk>:
  match found:
    case True{}:
      recursed
    case False{}:
      Con{h, recursed}

def br38_refs_not_in.go(+refs: +List<Br38Pk>, +proof_ids: +List<Br38Pk>) -> +List<Br38Pk>:
  match refs:
    case Nil{}:
      Nil{}
    case +h <> t:
      br38_refs_not_in.join(br38_pk_in(proof_ids, h), br38_refs_not_in.go(t, proof_ids), h)

def br38_missing_proof_refs.proofs(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +refs: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+ids}:
      Done{br38_refs_not_in.go(refs, ids)}

def br38_missing_proof_refs.reqs(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>, +txrefs: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+reqrefs}:
      br38_missing_proof_refs.proofs(br38_collect_table(tables, "provenTxs", "provenTxId"), br38_union(txrefs, reqrefs))

def br38_missing_proof_refs.txs(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+txrefs}:
      br38_missing_proof_refs.reqs(br38_collect_table(tables, "provenTxReqs", "provenTxId"), tables, txrefs)

def br38_missing_proof_refs(+tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Br38Pk>>:
  br38_missing_proof_refs.txs(br38_collect_table(tables, "transactions", "provenTxId"), tables)

def br38_require_proofs_present.list(+missing: +List<Br38Pk>) -> Result<&2, &2, Br38Error, Unit>:
  match missing:
    case Nil{}:
      Done{Unit{}}
    case _ <> _:
      Fail{DanglingReference{}}

def br38_map_row_ok.field(r: Maybe<&2, Br38Int>, +ids: +List<Br38Pk>) -> Bool:
  match r:
    case None{}:
      False{}
    case Some{Br38Int{neg, mag}}:
      br38_fk_in(ids, neg, mag)

def br38_map_row_ok.ms(ms: Maybe<&2, +List<Sessions.PacketMember>>, +field: String, +ids: +List<Br38Pk>) -> Bool:
  match ms:
    case None{}:
      False{}
    case Some{+m}:
      br38_map_row_ok.field(br38_field_int(m, field), ids)

def br38_map_row_ok(+row: Sessions.PacketJson, +field: String, +ids: +List<Br38Pk>) -> Bool:
  br38_map_row_ok.ms(br38_members_of(row), field, ids)

def br38_filter_map.join(ok: Bool, recursed: +List<Sessions.PacketJson>, +h: Sessions.PacketJson) -> +List<Sessions.PacketJson>:
  match ok:
    case True{}:
      Con{h, recursed}
    case False{}:
      recursed

def br38_filter_map.go(+rows: +List<Sessions.PacketJson>, +field: String, +ids: +List<Br38Pk>) -> +List<Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Nil{}
    case +h <> t:
      br38_filter_map.join(br38_map_row_ok(h, field, ids), br38_filter_map.go(t, field, ids), h)

def br38_filter_map(+rows: +List<Sessions.PacketJson>, +field: String, +ids: +List<Br38Pk>) -> +List<Sessions.PacketJson>:
  br38_filter_map.go(rows, field, ids)

def br38_req_row_ok.txid(r: Maybe<&2, String>, +txids: +List<String>) -> Bool:
  match r:
    case None{}:
      False{}
    case Some{txid}:
      br38_str_in(txids, txid)

def br38_req_row_ok.ms(ms: Maybe<&2, +List<Sessions.PacketMember>>, +txids: +List<String>) -> Bool:
  match ms:
    case None{}:
      False{}
    case Some{+m}:
      br38_req_row_ok.txid(br38_field_str(m, "txid"), txids)

def br38_req_row_ok(+row: Sessions.PacketJson, +txids: +List<String>) -> Bool:
  br38_req_row_ok.ms(br38_members_of(row), txids)

def br38_filter_req.join(ok: Bool, recursed: +List<Sessions.PacketJson>, +h: Sessions.PacketJson) -> +List<Sessions.PacketJson>:
  match ok:
    case True{}:
      Con{h, recursed}
    case False{}:
      recursed

def br38_filter_req.go(+rows: +List<Sessions.PacketJson>, +txids: +List<String>) -> +List<Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Nil{}
    case +h <> t:
      br38_filter_req.join(br38_req_row_ok(h, txids), br38_filter_req.go(t, txids), h)

def br38_filter_req(+rows: +List<Sessions.PacketJson>, +txids: +List<String>) -> +List<Sessions.PacketJson>:
  br38_filter_req.go(rows, txids)

def br38_user_tables() -> +List<String>:
  ["outputBaskets", "transactions", "commissions", "outputs", "outputTags", "txLabels", "certificates", "certificateFields", "syncStates"]

def br38_row_uid_ok.uid(r: Maybe<&2, Br38Int>, +uid_neg: Bool, +uid_mag: U64.U64) -> Bool:
  match r:
    case None{}:
      False{}
    case Some{Br38Int{rneg, rmag}}:
      br38_int_eq(uid_neg, uid_mag, rneg, rmag)

def br38_row_uid_ok.ms(ms: Maybe<&2, +List<Sessions.PacketMember>>, +uid_neg: Bool, +uid_mag: U64.U64) -> Bool:
  match ms:
    case None{}:
      False{}
    case Some{+members}:
      br38_row_uid_ok.uid(br38_field_int(members, "userId"), uid_neg, uid_mag)

def br38_row_uid_ok(+row: Sessions.PacketJson, +uid_neg: Bool, +uid_mag: U64.U64) -> Bool:
  br38_row_uid_ok.ms(br38_members_of(row), uid_neg, uid_mag)

def br38_filter_uid.join(ok: Bool, recursed: +List<Sessions.PacketJson>, +h: Sessions.PacketJson) -> +List<Sessions.PacketJson>:
  match ok:
    case True{}:
      Con{h, recursed}
    case False{}:
      recursed

def br38_filter_uid.go(+rows: +List<Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> +List<Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Nil{}
    case +h <> t:
      br38_filter_uid.join(br38_row_uid_ok(h, uid_neg, uid_mag), br38_filter_uid.go(t, uid_neg, uid_mag), h)

def br38_filter_uid(+rows: +List<Sessions.PacketJson>, +uid_neg: Bool, +uid_mag: U64.U64) -> +List<Sessions.PacketJson>:
  br38_filter_uid.go(rows, uid_neg, uid_mag)

type Br38SelectStage is Data:
  SelectRows{}
  SelectRowsDone{r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, n: String}

# Stage loop with an accumulator (final list reversed at the end). The table
# lookup result travels inside the stage, so every match stays on parameters.
def br38_select_owned.loop(fuel: Nat, stage: Br38SelectStage, +names: +List<String>, +uid_neg: Bool, +uid_mag: U64.U64, +source: +List<Sessions.PacketMember>, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p SelectRows{}:
      match names:
        case Nil{}:
          Done{List.reverse(&2, Sessions.PacketMember, acc)}
        case n <> nt:
          br38_select_owned.loop(p, SelectRowsDone{br38_rows_at(source, n), n}, nt, uid_neg, uid_mag, source, acc)
    case 1n+p SelectRowsDone{r, n}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{+rows}:
          br38_select_owned.loop(p, SelectRows{}, names, uid_neg, uid_mag, source, Con{Sessions.PacketMember{n, Sessions.PacketArray{br38_filter_uid(rows, uid_neg, uid_mag)}}, acc})

def br38_select_owned.go(+names: +List<String>, +uid_neg: Bool, +uid_mag: U64.U64, +source: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_select_owned.loop(1000000n, SelectRows{}, names, uid_neg, uid_mag, source, Nil{})

def br38_select_owned(+source: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_select_owned.go(br38_user_tables(), uid_neg, uid_mag, source)

def br38_one_row.go(+rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match rows:
    case Nil{}:
      Fail{MissingKey{}}
    case h <> t:
      match t:
        case Nil{}:
          Done{h}
        case _ <> _:
          Fail{DuplicateIdentity{}}

def br38_select_user.rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_one_row.go(br38_filter_uid(rows, uid_neg, uid_mag))

def br38_select_user(+source: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  br38_select_user.rows(br38_rows_at(source, "users"), uid_neg, uid_mag)

def br38_settings_known(+k: String) -> Bool:
  String.eq(k, "created_at") || String.eq(k, "updated_at") || String.eq(k, "storageIdentityKey")
    || String.eq(k, "storageName") || String.eq(k, "chain") || String.eq(k, "dbtype")
    || String.eq(k, "maxOutputScript")

def br38_project_settings.finish(ok: Bool, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match ok:
    case True{}:
      Done{acc}
    case False{}:
      Fail{MissingKey{}}

type Br38SettingsStage is Data:
  SettingsRows{}
  SettingsKnown{k: String, v: Sessions.PacketJson, known: Bool}

def br38_project_settings.loop(fuel: Nat, stage: Br38SettingsStage, +settings: +List<Sessions.PacketMember>, count: U32, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match fuel stage:
    case 0n _:
      Fail{MissingKey{}}
    case 1n+p SettingsRows{}:
      match settings:
        case Nil{}:
          br38_project_settings.finish(U32.is_eq(count, 7), acc)
        case Sessions.PacketMember{+k, +v} <> t:
          br38_project_settings.loop(p, SettingsKnown{k, v, br38_settings_known(k)}, t, count, acc)
    case 1n+p SettingsKnown{k, v, known}:
      match known:
        case True{}:
          br38_project_settings.loop(p, SettingsRows{}, settings, U32.add(count, 1), Con{Sessions.PacketMember{k, v}, acc})
        case False{}:
          br38_project_settings.loop(p, SettingsRows{}, settings, count, acc)

def br38_project_settings.go(+settings: +List<Sessions.PacketMember>, count: U32, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_project_settings.loop(1000000n, SettingsRows{}, settings, count, acc)

def br38_project_settings.done(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+projected}:
      Done{br38_rev_members(projected)}

def br38_project_settings(+settings: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_project_settings.done(br38_project_settings.go(settings, 0, Nil{}))

def br38_source_settings.projected(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+projected}:
      Done{Sessions.PacketObject{projected}}

def br38_source_settings.members(r: Maybe<&2, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{+settings}:
      br38_source_settings.projected(br38_project_settings(settings))

def br38_source_settings.member(r: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case None{}:
      Fail{BadDocument{}}
    case Some{v}:
      br38_source_settings.members(br38_members_of(v))

def br38_source_settings(+source: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  br38_source_settings.member(br38_member(source, "settings"))

# join prepends the taken member to the already-built tail; acc is a
# final-order prefix (the only caller passes Nil{}).
def br38_take_tables.join(one: Maybe<&2, Sessions.PacketJson>, recursed: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +n: String) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match one:
    case None{}:
      Fail{MissingTable{}}
    case Some{v}:
      match recursed:
        case Fail{e}:
          Fail{e}
        case Done{+xs}:
          Done{Con{Sessions.PacketMember{n, v}, xs}}

def br38_take_tables.go(+names: +List<String>, +source: +List<Sessions.PacketMember>, +acc: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match names:
    case Nil{}:
      Done{acc}
    case +n <> nt:
      br38_take_tables.join(br38_member(source, n), br38_take_tables.go(nt, source, acc), n)

def br38_take_tables.done(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+acc}:
      Done{acc}

def br38_take_tables(+source: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_take_tables.done(br38_take_tables.go(br38_table_names(), source, Nil{}))

type Br38InstallStage is Data:
  InstallRows{}
  InstallPut{r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>}

def br38_install.loop(fuel: Nat, stage: Br38InstallStage, +selected: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p InstallRows{}:
      match selected:
        case Nil{}:
          Done{tables}
        case Sessions.PacketMember{+k, +v} <> t:
          br38_install.loop(p, InstallPut{br38_put.go(tables, k, v, br38_member_matches(tables, k))}, t, tables)
    case 1n+p InstallPut{r}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{+t2}:
          br38_install.loop(p, InstallRows{}, selected, t2)

def br38_install.go(+selected: +List<Sessions.PacketMember>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_install.loop(1000000n, InstallRows{}, selected, tables)

def br38_install.result(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+selected}:
      br38_install.go(selected, tables)

def br38_select_proofs.checked(r: Result<&2, &2, Br38Error, Unit>, +tables: +List<Sessions.PacketMember>, +refs: +List<Br38Pk>, +proof_rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_replace_rows(tables, "provenTxs", br38_filter_map(proof_rows, "provenTxId", refs))

def br38_select_proofs.assemble(+tables: +List<Sessions.PacketMember>, +refs: +List<Br38Pk>, +proof_rows: +List<Sessions.PacketJson>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_select_proofs.checked(br38_require_proofs_present.list(br38_refs_not_in.go(refs, br38_collect_int(proof_rows, "provenTxId"))), tables, refs, proof_rows)

def br38_select_proofs.proof_rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +tables: +List<Sessions.PacketMember>, +refs: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_select_proofs.assemble(tables, refs, rows)

def br38_select_proofs.proof_reqs(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>, +txrefs: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+reqrefs}:
      br38_select_proofs.proof_rows(br38_rows_at(tables, "provenTxs"), tables, br38_union(txrefs, reqrefs))

def br38_select_proofs.proof_txs(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+txrefs}:
      br38_select_proofs.proof_reqs(br38_collect_table(tables, "provenTxReqs", "provenTxId"), tables, txrefs)

def br38_select_proofs.proofs(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_select_proofs.proof_txs(br38_collect_table(tables, "transactions", "provenTxId"), tables)

def br38_select_proofs.req_rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_replace_rows(tables, "provenTxReqs", br38_filter_req(rows, br38_txid_strings(tables)))

def br38_select_proofs.reqs(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_select_proofs.req_rows(br38_rows_at(tables, "provenTxReqs"), tables)

def br38_select_proofs.label_rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +tables: +List<Sessions.PacketMember>, +ids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_replace_rows(tables, "txLabelMaps", br38_filter_map(rows, "txLabelId", ids))

def br38_select_proofs.label_ids(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+ids}:
      br38_select_proofs.label_rows(br38_rows_at(tables, "txLabelMaps"), tables, ids)

def br38_select_proofs.label(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_select_proofs.label_ids(br38_collect_table(tables, "txLabels", "txLabelId"), tables)

def br38_select_proofs.tag_rows(r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, +tables: +List<Sessions.PacketMember>, +ids: +List<Br38Pk>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rows}:
      br38_replace_rows(tables, "outputTagMaps", br38_filter_map(rows, "outputTagId", ids))

def br38_select_proofs.tag_ids(r: Result<&2, &2, Br38Error, +List<Br38Pk>>, +tables: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+ids}:
      br38_select_proofs.tag_rows(br38_rows_at(tables, "outputTagMaps"), tables, ids)

def br38_select_proofs.tag(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_select_proofs.tag_ids(br38_collect_table(tables, "outputTags", "outputTagId"), tables)

def br38_select_proofs(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>:
  br38_select_proofs.proofs(br38_select_proofs.reqs(br38_select_proofs.label(br38_select_proofs.tag(r))))

def br38_select_export.members(+tables: +List<Sessions.PacketMember>, +user: Sessions.PacketJson, +settings: Sessions.PacketJson) -> Sessions.PacketJson:
  Sessions.PacketObject{[Sessions.PacketMember{"tables", Sessions.PacketObject{tables}}, Sessions.PacketMember{"user", user}, Sessions.PacketMember{"sourceStorage", settings}]}

def br38_select_export.closed(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +user: Sessions.PacketJson, +settings: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      Done{br38_select_export.members(tables, user, settings)}

def br38_select_export.tables(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +source: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64, +user: Sessions.PacketJson, +settings: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+base_tables}:
      br38_select_export.closed(br38_select_proofs(br38_install.result(br38_select_owned(source, uid_neg, uid_mag), base_tables)), user, settings)

def br38_select_export.settings(r: Result<&2, &2, Br38Error, Sessions.PacketJson>, +source: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64, +user: Sessions.PacketJson) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+settings}:
      br38_select_export.tables(br38_take_tables(source), source, uid_neg, uid_mag, user, settings)

def br38_select_export.user(r: Result<&2, &2, Br38Error, Sessions.PacketJson>, +source: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+user}:
      br38_select_export.settings(br38_source_settings(source), source, uid_neg, uid_mag, user)

def br38_select_export(+source: +List<Sessions.PacketMember>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, Sessions.PacketJson>:
  br38_select_export.user(br38_select_user(source, uid_neg, uid_mag), source, uid_neg, uid_mag)

def br38_select_export_bytes.tables(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +members: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_canonical_go.sorted(br38_sort_tables(tables), members)

def br38_select_export_bytes.value(+v: Sessions.PacketJson) -> Result<&2, &2, Br38Error, String>:
  match v:
    case Sessions.PacketObject{+members}:
      br38_select_export_bytes.tables(br38_tables_of(members), members)
    case _:
      Fail{BadDocument{}}

def br38_select_export_bytes.selected(r: Result<&2, &2, Br38Error, Sessions.PacketJson>) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      br38_select_export_bytes.value(v)

def select_export_from_source_bytes.members(r: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, String>:
  match r:
    case Fail{_}:
      Fail{BadDocument{}}
    case Done{+members}:
      br38_select_export_bytes.selected(br38_select_export(members, uid_neg, uid_mag))

def select_export_from_source_bytes(+bytes: +List<U32>, +uid_neg: Bool, +uid_mag: U64.U64) -> Result<&2, &2, Br38Error, String>:
  select_export_from_source_bytes.members(Sessions.packet_json_body_utf8(Sessions.PacketBrc38{}, Common.utf8_decode(bytes)), uid_neg, uid_mag)

# --- SS10 import plan: pure, validate-first, rows verbatim (IDs preserved;
# no remapping, no implicit activation). The host applies a Done plan
# atomically; a Fail carries no ops, so late corruption discovered by the
# validate stage yields no partial adoption. Plan order is dependency
# order (parents before children); within a table, document order is kept.

type Br38ImportOp is Data:
  Br38ImportOp{table: String, row: Sessions.PacketJson}

def br38_import_order() -> +List<String>:
  ["certificates", "txLabels", "outputTags", "outputBaskets", "provenTxs", "transactions", "provenTxReqs", "commissions", "outputs", "outputTagMaps", "txLabelMaps", "certificateFields", "syncStates"]

def br38_rev_ops.go(+xs: +List<Br38ImportOp>, +acc: +List<Br38ImportOp>) -> +List<Br38ImportOp>:
  match xs:
    case Nil{}:
      acc
    case h <> t:
      br38_rev_ops.go(t, Con{h, acc})

def br38_rev_ops(+xs: +List<Br38ImportOp>) -> +List<Br38ImportOp>:
  br38_rev_ops.go(xs, Nil{})

def br38_ops_for.go(+table: String, +rows: +List<Sessions.PacketJson>, +acc: +List<Br38ImportOp>) -> +List<Br38ImportOp>:
  match rows:
    case Nil{}:
      acc
    case h <> t:
      br38_ops_for.go(table, t, Con{Br38ImportOp{table, h}, acc})

type Br38PlanStage is Data:
  PlanRows{}
  PlanRowsDone{r: Result<&2, &2, Br38Error, +List<Sessions.PacketJson>>, n: String}

def br38_plan_tables.loop(fuel: Nat, stage: Br38PlanStage, +tables: +List<Sessions.PacketMember>, +names: +List<String>, +acc: +List<Br38ImportOp>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match fuel stage:
    case 0n _:
      Fail{BadDocument{}}
    case 1n+p PlanRows{}:
      match names:
        case Nil{}:
          Done{br38_rev_ops.go(acc, Nil{})}
        case n <> nt:
          br38_plan_tables.loop(p, PlanRowsDone{br38_rows_at(tables, n), n}, tables, nt, acc)
    case 1n+p PlanRowsDone{r, n}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{+rows}:
          br38_plan_tables.loop(p, PlanRows{}, tables, names, br38_ops_for.go(n, rows, acc))

def br38_plan_tables.go(+tables: +List<Sessions.PacketMember>, +names: +List<String>, +acc: +List<Br38ImportOp>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  br38_plan_tables.loop(1000000n, PlanRows{}, tables, names, acc)

def br38_import_plan.ops(r: Result<&2, &2, Br38Error, +List<Br38ImportOp>>, +user_row: Sessions.PacketJson, +settings_row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+ops}:
      Done{Con{Br38ImportOp{"user", user_row}, Con{Br38ImportOp{"sourceStorage", settings_row}, ops}}}

def br38_import_plan.go(+tables: +List<Sessions.PacketMember>, +user_row: Sessions.PacketJson, +settings_row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  br38_import_plan.ops(br38_plan_tables.go(tables, br38_import_order(), Nil{}), user_row, settings_row)

def br38_import_plan.tables(r: Result<&2, &2, Br38Error, +List<Sessions.PacketMember>>, +user_row: Sessions.PacketJson, +settings_row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+tables}:
      br38_import_plan.go(tables, user_row, settings_row)

def br38_import_plan.settings(r: Maybe<&2, Sessions.PacketJson>, +document: +List<Sessions.PacketMember>, +user_row: Sessions.PacketJson) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match r:
    case None{}:
      Fail{MissingKey{}}
    case Some{+settings_row}:
      br38_import_plan.tables(br38_tables_of(document), user_row, settings_row)

def br38_import_plan.user(r: Maybe<&2, Sessions.PacketJson>, +document: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match r:
    case None{}:
      Fail{MissingKey{}}
    case Some{+user_row}:
      br38_import_plan.settings(br38_member(document, "sourceStorage"), document, user_row)

def br38_import_plan(+document: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  br38_import_plan.user(br38_member(document, "user"), document)

def br38_import_plan_bytes.validated(r: Result<&2, &2, Br38Error, Unit>, +document: +List<Sessions.PacketMember>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      br38_import_plan(document)

def br38_import_plan_bytes.parsed(r: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  match r:
    case Fail{_}:
      Fail{BadDocument{}}
    case Done{+members}:
      br38_import_plan_bytes.validated(br38_validate.pipeline(members), members)

def import_plan_document(+bytes: +List<U32>) -> Result<&2, &2, Br38Error, +List<Br38ImportOp>>:
  br38_import_plan_bytes.parsed(Sessions.packet_json_body_utf8(Sessions.PacketBrc38{}, Common.utf8_decode(bytes)))


