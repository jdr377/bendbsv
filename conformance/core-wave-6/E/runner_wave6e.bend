import Base
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/primitives/bytes.bend as Bytes
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/merkle/bump_wire.bend as BW
import ../../../pkgs/merkle/bump_validate.bend as BV
import ../../../pkgs/merkle/bump_ops.bend as BO

# Wave-6 Track E driver for BRC-74 checked BUMP encoding (bsv-av1e.33).
# Thin IO adapter: reads batch lines  id|capability|args...|expected
# and prints PASS/FAIL per line. All expectations live in the frozen
# W6-E*.jsonl fixtures (independent Python hashlib oracle, see
# generate_E6.py); this driver only calls the real pure Bend entries.
#
# Capabilities:
#   enc <descriptor>                 typed Bump -> checked encode
#   tojson <descriptor>              typed Bump -> bump_to_json
#   fromjson <json-text>             BW.json_to_bump -> checked encode hex
#   fromjson-rt <json-text>          BW.json_to_bump -> bump_to_json
#   fromjson-root <json-text>        BW.json_to_bump -> validate -> root hex
#   root <wire-hex>                  parse + validate -> root hex
#   extract-root <wire> <target>     extract -> validate -> root hex
#   combine-root <wire-a> <wire-b>   combine -> validate -> root hex
#   combine-self <wire>              combine(b,b) -> encode hex
#   combine-reparse-root <a> <b>     combine -> encode -> parse -> root hex
#   trim-root <wire>                 trim -> validate -> root hex
#   wire-json-rt <wire>              parse -> to_json -> from_json -> encode hex
#
# Descriptor grammar (driver-local typed-tree construction):
#   desc  := bh "," th "," level0 (";" level)*
#   bh    := u32lo "." u32hi           (decimal U32 limbs)
#   level := "-" | "" | leaf ("," leaf)*     ("-"/"" = empty level)
#   leaf  := u32lo "." u32hi "." flags "." (hex32 | "-")
#
# Outcome strings: "ok:<hex-or-json>" | "fail:<BumpError>" (wire/json lane)
#   | "failwire:<BumpError>" | "fail:<BumpValidateError>" (root lane)
#   | "failops:<BumpOpsError>".
#
# fromjson* lanes call the real BW.json_to_bump entry (W6-E fix lane).

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch got=" ++ got)

def hex_to_bytes_go(parsed: Maybe<&1, List<&1, U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def nib_char_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), SNil{}}})

def to_hex(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def bw_name(+e: BW.BumpError) -> String:
  match e:
    case BW.Truncated{}:
      "Truncated"
    case BW.BadVarint{}:
      "BadVarint"
    case BW.DuplicateOffset{}:
      "DuplicateOffset"
    case BW.BadFlag{}:
      "BadFlag"
    case BW.BadHashLength{}:
      "BadHashLength"
    case BW.BadHeight{}:
      "BadHeight"
    case BW.EmptyLevelZero{}:
      "EmptyLevelZero"
    case BW.Trailing{}:
      "Trailing"
    case BW.Unsupported{}:
      "Unsupported"
    case BW.BadJson{}:
      "BadJson"
    case BW.BadOrder{}:
      "BadOrder"

def bv_name(+e: BV.BumpValidateError) -> String:
  match e:
    case BV.BadShape{}:
      "BadShape"
    case BV.BadOffset{}:
      "BadOffset"
    case BV.BadLeaf{}:
      "BadLeaf"
    case BV.MissingSibling{}:
      "MissingSibling"
    case BV.ConflictingHash{}:
      "ConflictingHash"
    case BV.DuplicateOffset{}:
      "DuplicateOffset"
    case BV.MissingHash{}:
      "MissingHash"
    case BV.NoMarkedTxid{}:
      "NoMarkedTxid"

def bo_name(+e: BO.BumpOpsError) -> String:
  match e:
    case BO.HeightMismatch{}:
      "HeightMismatch"
    case BO.RootMismatch{}:
      "RootMismatch"
    case BO.InvalidPath{}:
      "InvalidPath"
    case BO.ConflictingHash{}:
      "ConflictingHash"
    case BO.ConflictingFlag{}:
      "ConflictingFlag"
    case BO.EmptyTargets{}:
      "EmptyTargets"
    case BO.TargetNotFound{}:
      "TargetNotFound"

# ---- decimal U32 (driver-local; inputs are generator-bounded <= 2^32-1) ----

def dec_u32_done(acc: U32, seen: Bool) -> Maybe<U32>:
  match seen:
    case True{}:
      Some{acc}
    case False{}:
      None{}

def dec_u32.go(fuel: Nat, +s: String, +acc: U32, seen: Bool) -> Maybe<U32>:
  match fuel:
    case 0n:
      dec_u32_done(acc, seen)
    case 1n+q:
      match s:
        case SNil{}:
          dec_u32_done(acc, seen)
        case SCon{Chr{c}, rest}:
          match c:
            case 48:
              dec_u32.go(q, rest, (acc * 10 + 0 : U32), True{})
            case 49:
              dec_u32.go(q, rest, (acc * 10 + 1 : U32), True{})
            case 50:
              dec_u32.go(q, rest, (acc * 10 + 2 : U32), True{})
            case 51:
              dec_u32.go(q, rest, (acc * 10 + 3 : U32), True{})
            case 52:
              dec_u32.go(q, rest, (acc * 10 + 4 : U32), True{})
            case 53:
              dec_u32.go(q, rest, (acc * 10 + 5 : U32), True{})
            case 54:
              dec_u32.go(q, rest, (acc * 10 + 6 : U32), True{})
            case 55:
              dec_u32.go(q, rest, (acc * 10 + 7 : U32), True{})
            case 56:
              dec_u32.go(q, rest, (acc * 10 + 8 : U32), True{})
            case 57:
              dec_u32.go(q, rest, (acc * 10 + 9 : U32), True{})
            case _:
              None{}
        case _:
          None{}

def dec_u32(+s: String) -> Maybe<U32>:
  dec_u32.go(11n, s, 0, False{})

# ---- character splitters (literal separators, self-recursive) ----

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def split_semi_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{59}, rest}:
      split_semi_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_semi_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_semi(+s: String) -> +List<String>:
  split_semi_go(s, SNil{}, Nil{})

def split_comma_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{44}, rest}:
      split_comma_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_comma_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_comma(+s: String) -> +List<String>:
  split_comma_go(s, SNil{}, Nil{})

def split_dot_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{46}, rest}:
      split_dot_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_dot_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_dot(+s: String) -> +List<String>:
  split_dot_go(s, SNil{}, Nil{})

# ---- descriptor parsing ----

def u64_of_pair(mlo: Maybe<U32>, mhi: Maybe<U32>) -> Maybe<U64.U64>:
  match mlo mhi:
    case Some{lo} Some{hi}:
      Some{U64.U64{lo, hi}}
    case _ _:
      None{}

def u64_of_desc.go(+parts: +List<String>) -> Maybe<U64.U64>:
  match parts:
    case lo <> hi <> Nil{}:
      u64_of_pair(dec_u32(lo), dec_u32(hi))
    case _:
      None{}

def u64_of_desc(+s: String) -> Maybe<U64.U64>:
  u64_of_desc.go(split_dot(s))

def hash_of_desc(+s: String) -> Maybe<+List<U32>>:
  match s:
    case "-":
      Some{Nil{}}
    case _:
      hex_to_bytes(s)

def leaf_of_desc_go(moff: Maybe<U64.U64>, mfl: Maybe<U32>, mhx: Maybe<+List<U32>>) -> Maybe<BW.Leaf>:
  match moff mfl mhx:
    case Some{o} Some{f} Some{h}:
      Some{BW.Leaf{o, f, h}}
    case _ _ _:
      None{}

def leaf_of_desc.go(+parts: +List<String>) -> Maybe<BW.Leaf>:
  match parts:
    case oflo <> ofhi <> fl <> hx <> Nil{}:
      leaf_of_desc_go(u64_of_pair(dec_u32(oflo), dec_u32(ofhi)), dec_u32(fl), hash_of_desc(hx))
    case _:
      None{}

def leaf_of_desc(+s: String) -> Maybe<BW.Leaf>:
  leaf_of_desc.go(split_dot(s))

def leaves_loop(+segs: +List<String>, +acc: +List<BW.Leaf>, m: Maybe<BW.Leaf>) -> Maybe<+List<BW.Leaf>>:
  match segs m:
    case Nil{} Some{leaf}:
      Some{List.reverse(&2, BW.Leaf, leaf <> acc)}
    case seg <> rest Some{leaf}:
      leaves_loop(rest, leaf <> acc, leaf_of_desc(seg))
    case _ _:
      None{}

def leaves_start(+segs: +List<String>) -> Maybe<+List<BW.Leaf>>:
  match segs:
    case Nil{}:
      Some{Nil{}}
    case seg <> rest:
      leaves_loop(rest, Nil{}, leaf_of_desc(seg))

def level_of_desc(+seg: String) -> Maybe<+List<BW.Leaf>>:
  match seg:
    case "-":
      Some{Nil{}}
    case "":
      Some{Nil{}}
    case _:
      leaves_start(split_comma(seg))

def levels_loop(+segs: +List<String>, +acc: +List<+List<BW.Leaf>>, m: Maybe<+List<BW.Leaf>>) -> Maybe<+List<+List<BW.Leaf>>>:
  match segs m:
    case Nil{} Some{lvl}:
      Some{List.reverse(&2, +List<BW.Leaf>, lvl <> acc)}
    case seg <> rest Some{lvl}:
      levels_loop(rest, lvl <> acc, level_of_desc(seg))
    case _ _:
      None{}

def levels_start(+segs: +List<String>) -> Maybe<+List<+List<BW.Leaf>>>:
  match segs:
    case Nil{}:
      Some{Nil{}}
    case seg <> rest:
      levels_loop(rest, Nil{}, level_of_desc(seg))

def bump_of_desc_tail(+bh: U64.U64, th: U32, +l0: +List<BW.Leaf>, mrest: Maybe<+List<+List<BW.Leaf>>>) -> Maybe<BW.Bump>:
  match mrest:
    case Some{rest}:
      Some{BW.Bump{bh, th, l0 <> rest}}
    case None{}:
      None{}

def bump_of_desc_go(mbh: Maybe<U64.U64>, mth: Maybe<U32>, ml0: Maybe<+List<BW.Leaf>>, +tail: +List<String>) -> Maybe<BW.Bump>:
  match mbh mth ml0:
    case Some{bh} Some{th} Some{l0}:
      bump_of_desc_tail(bh, th, l0, levels_start(tail))
    case _ _ _:
      None{}

def join_comma_go(+segs: +List<String>, +acc: String) -> String:
  match segs:
    case Nil{}:
      acc
    case seg <> rest:
      join_comma_go(rest, acc ++ "," ++ seg)

def join_comma(+segs: +List<String>) -> String:
  match segs:
    case Nil{}:
      ""
    case seg <> rest:
      join_comma_go(rest, seg)

def bump_of_desc_head.go(+parts: +List<String>, +tail: +List<String>) -> Maybe<BW.Bump>:
  match parts:
    case bh <> th <> rsegs:
      bump_of_desc_go(u64_of_desc(bh), dec_u32(th), level_of_desc(join_comma(rsegs)), tail)
    case _:
      None{}

def bump_of_desc_head(+head: String, +tail: +List<String>) -> Maybe<BW.Bump>:
  bump_of_desc_head.go(split_comma(head), tail)

def bump_of_desc.go(+parts: +List<String>) -> Maybe<BW.Bump>:
  match parts:
    case head <> tail:
      bump_of_desc_head(head, tail)
    case _:
      None{}

def bump_of_desc(+s: String) -> Maybe<BW.Bump>:
  bump_of_desc.go(split_semi(s))

# ---- JSON parser entry ----

def json_parse(+s: String) -> Result<&2, &2, BW.BumpError, BW.Bump>:
  BW.json_to_bump(s)

# ---- capability outcomes ----

def enc_str_bump.go(r: Result<&2, &2, BW.BumpError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      "ok:" ++ to_hex(bs)
    case Fail{e}:
      "fail:" ++ bw_name(e)

def enc_str_bump(b: BW.Bump) -> String:
  enc_str_bump.go(BW.encode_bump(b))

def enc_str.go(m: Maybe<BW.Bump>) -> String:
  match m:
    case Some{b}:
      enc_str_bump(b)
    case None{}:
      "fail:BadDescriptor"

def enc_str(+desc: String) -> String:
  enc_str.go(bump_of_desc(desc))

def tojson_str_result(r: Result<&2, &2, BW.BumpError, String>) -> String:
  match r:
    case Done{s}:
      "ok:" ++ s
    case Fail{e}:
      "fail:" ++ bw_name(e)

def tojson_str.go(m: Maybe<BW.Bump>) -> String:
  match m:
    case Some{b}:
      tojson_str_result(BW.bump_to_json(b))
    case None{}:
      "fail:BadDescriptor"

def tojson_str(+desc: String) -> String:
  tojson_str.go(bump_of_desc(desc))

def fromjson_str.go(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      enc_str_bump(b)
    case Fail{e}:
      "fail:" ++ bw_name(e)

def fromjson_str(+text: String) -> String:
  fromjson_str.go(json_parse(text))

def fromjson_rt_str.go(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      tojson_str_result(BW.bump_to_json(b))
    case Fail{e}:
      "fail:" ++ bw_name(e)

def fromjson_rt_str(+text: String) -> String:
  fromjson_rt_str.go(json_parse(text))

def root_outcome(r: Result<&2, &2, BV.BumpValidateError, BV.ValidateOk>) -> String:
  match r:
    case Done{BV.ValidateOk{bh, th, root}}:
      "ok:" ++ to_hex(root)
    case Fail{e}:
      "fail:" ++ bv_name(e)

def root_str_parse(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      root_outcome(BV.validate_bump(b))
    case Fail{e}:
      "failwire:" ++ bw_name(e)

def root_str.go(m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bs}:
      root_str_parse(BW.parse_bump(bs))
    case None{}:
      "failwire:Truncated"

def root_str(+wire: String) -> String:
  root_str.go(hex_to_bytes(wire))

def fromjson_root_str.go(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      root_outcome(BV.validate_bump(b))
    case Fail{e}:
      "fail:" ++ bw_name(e)

def fromjson_root_str(+text: String) -> String:
  fromjson_root_str.go(json_parse(text))

def ops_root_outcome(r: Result<&2, &2, BO.BumpOpsError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      root_outcome(BV.validate_bump(b))
    case Fail{e}:
      "failops:" ++ bo_name(e)

def extract_root_str3(r: Result<&2, &2, BW.BumpError, BW.Bump>, +t: +List<U32>) -> String:
  match r:
    case Done{b}:
      ops_root_outcome(BO.extract(b, [t]))
    case Fail{e}:
      "failwire:" ++ bw_name(e)

def extract_root_str2.go(+t: +List<U32>, m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bs}:
      extract_root_str3(BW.parse_bump(bs), t)
    case None{}:
      "failwire:Truncated"

def extract_root_str2(+wire: String, +t: +List<U32>) -> String:
  extract_root_str2.go(t, hex_to_bytes(wire))

def extract_root_str.go(+wire: String, m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{t}:
      extract_root_str2(wire, t)
    case None{}:
      "failops:EmptyTargets"

def extract_root_str(+wire: String, +target: String) -> String:
  extract_root_str.go(wire, hex_to_bytes(target))

def combine_root_str3(ra: Result<&2, &2, BW.BumpError, BW.Bump>, rb: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match ra rb:
    case Done{a} Done{b}:
      ops_root_outcome(BO.combine(a, b))
    case Fail{e} _:
      "failwire:" ++ bw_name(e)
    case _ Fail{e}:
      "failwire:" ++ bw_name(e)

def combine_root_str2.go(+ba: +List<U32>, m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bb}:
      combine_root_str3(BW.parse_bump(ba), BW.parse_bump(bb))
    case None{}:
      "failwire:Truncated"

def combine_root_str2(+bhex: String, +ba: +List<U32>) -> String:
  combine_root_str2.go(ba, hex_to_bytes(bhex))

def combine_root_str.go(+b: String, m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{ba}:
      combine_root_str2(b, ba)
    case None{}:
      "failwire:Truncated"

def combine_root_str(+a: String, +b: String) -> String:
  combine_root_str.go(b, hex_to_bytes(a))

def combine_self_ops(r: Result<&2, &2, BO.BumpOpsError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      enc_str_bump(b)
    case Fail{e}:
      "failops:" ++ bo_name(e)

def combine_self_str2(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{+b}:
      combine_self_ops(BO.combine(b, b))
    case Fail{e}:
      "failwire:" ++ bw_name(e)

def combine_self_str.go(m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bs}:
      combine_self_str2(BW.parse_bump(bs))
    case None{}:
      "failwire:Truncated"

def combine_self_str(+wire: String) -> String:
  combine_self_str.go(hex_to_bytes(wire))

def combine_reparse_enc.go(r: Result<&2, &2, BW.BumpError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      root_str_parse(BW.parse_bump(bs))
    case Fail{e}:
      "fail:" ++ bw_name(e)

def combine_reparse_ops(r: Result<&2, &2, BO.BumpOpsError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      combine_reparse_enc.go(BW.encode_bump(b))
    case Fail{e}:
      "failops:" ++ bo_name(e)

def combine_reparse_str3(ra: Result<&2, &2, BW.BumpError, BW.Bump>, rb: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match ra rb:
    case Done{a} Done{b}:
      combine_reparse_ops(BO.combine(a, b))
    case Fail{e} _:
      "failwire:" ++ bw_name(e)
    case _ Fail{e}:
      "failwire:" ++ bw_name(e)

def combine_reparse_str2.go(+ba: +List<U32>, m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bb}:
      combine_reparse_str3(BW.parse_bump(ba), BW.parse_bump(bb))
    case None{}:
      "failwire:Truncated"

def combine_reparse_str2(+bhex: String, +ba: +List<U32>) -> String:
  combine_reparse_str2.go(ba, hex_to_bytes(bhex))

def combine_reparse_str.go(+b: String, m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{ba}:
      combine_reparse_str2(b, ba)
    case None{}:
      "failwire:Truncated"

def combine_reparse_str(+a: String, +b: String) -> String:
  combine_reparse_str.go(b, hex_to_bytes(a))

def trim_root_str2(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      ops_root_outcome(BO.trim(b))
    case Fail{e}:
      "failwire:" ++ bw_name(e)

def trim_root_str.go(m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bs}:
      trim_root_str2(BW.parse_bump(bs))
    case None{}:
      "failwire:Truncated"

def trim_root_str(+wire: String) -> String:
  trim_root_str.go(hex_to_bytes(wire))

def wire_json_rt_str3(r: Result<&2, &2, BW.BumpError, String>) -> String:
  match r:
    case Done{s}:
      fromjson_str(s)
    case Fail{e}:
      "fail:" ++ bw_name(e)

def wire_json_rt_str2(r: Result<&2, &2, BW.BumpError, BW.Bump>) -> String:
  match r:
    case Done{b}:
      wire_json_rt_str3(BW.bump_to_json(b))
    case Fail{e}:
      "failwire:" ++ bw_name(e)

def wire_json_rt_str.go(m: Maybe<+List<U32>>) -> String:
  match m:
    case Some{bs}:
      wire_json_rt_str2(BW.parse_bump(bs))
    case None{}:
      "failwire:Truncated"

def wire_json_rt_str(+wire: String) -> String:
  wire_json_rt_str.go(hex_to_bytes(wire))

# ---- dispatch ----

def lane1(id: String, +a: String, v: String, mode: U32) -> (String & Bool):
  match mode:
    case 0:
      expect_value(id, enc_str(a), v)
    case 1:
      expect_value(id, tojson_str(a), v)
    case 2:
      expect_value(id, fromjson_str(a), v)
    case 3:
      expect_value(id, fromjson_rt_str(a), v)
    case 4:
      expect_value(id, fromjson_root_str(a), v)
    case 5:
      expect_value(id, root_str(a), v)
    case 6:
      expect_value(id, combine_self_str(a), v)
    case 7:
      expect_value(id, trim_root_str(a), v)
    case _:
      expect_value(id, wire_json_rt_str(a), v)

def lane2(id: String, +a: String, +b: String, v: String, mode: U32) -> (String & Bool):
  match mode:
    case 0:
      expect_value(id, extract_root_str(a, b), v)
    case 1:
      expect_value(id, combine_root_str(a, b), v)
    case _:
      expect_value(id, combine_reparse_str(a, b), v)

def lane1m(id: String, +fields: +List<String>, mode: U32) -> (String & Bool):
  match fields:
    case a <> v <> Nil{}:
      lane1(id, a, v, mode)
    case _:
      verdict_go(id, False{}, "bad-field-count")

def lane2m(id: String, +fields: +List<String>, mode: U32) -> (String & Bool):
  match fields:
    case a <> b <> v <> Nil{}:
      lane2(id, a, b, v, mode)
    case _:
      verdict_go(id, False{}, "bad-field-count")

def pick(+id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match cap:
    case "enc":
      lane1m(id, fields, 0)
    case "tojson":
      lane1m(id, fields, 1)
    case "fromjson":
      lane1m(id, fields, 2)
    case "fromjson-rt":
      lane1m(id, fields, 3)
    case "fromjson-root":
      lane1m(id, fields, 4)
    case "root":
      lane1m(id, fields, 5)
    case "combine-self":
      lane1m(id, fields, 6)
    case "trim-root":
      lane1m(id, fields, 7)
    case "wire-json-rt":
      lane1m(id, fields, 8)
    case "extract-root":
      lane2m(id, fields, 0)
    case "combine-root":
      lane2m(id, fields, 1)
    case "combine-reparse-root":
      lane2m(id, fields, 2)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +cap <> rest:
      pick(id, cap, rest)
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: runner_wave6e <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: runner_wave6e <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
