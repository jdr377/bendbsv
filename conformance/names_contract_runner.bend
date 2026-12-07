import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/names.bend as Names

# Contract runner for bsv-plan-cat-names fixtures.
#
# Batch line format: <id>|<capability>|<arg0>|<arg1>|...|<kind>|<value>
# Argument conventions (see fixtures/names/generate_contract_fixtures.py):
#   * Every String field crosses as hex of its UTF-8 bytes, decoded by hex_to_string.
#     Hex-typed String fields (txids, key ids, signatures, the 66-hex identity
#     key) therefore also arrive as hex-of-string.
#   * The BRC-174 identity key argument of the `binding` capability is a
#     +List<U32> of the 33 key bytes on the validator side; it crosses as raw
#     lowercase hex of the BYTES and is decoded by hex_to_bytes.
#   * Presentation slots cross as separate fixed-arity arguments (slots-1/2/3).
#   * `for_self` crosses as hex-of-string "true"/"false"; the runner maps it
#     onto the Bool parameter.

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

def split_csv_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{44}, rest}:
      split_csv_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_csv_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_csv(+s: String) -> +List<String>:
  match s:
    case SNil{}:
      Nil{}
    case _:
      split_csv_go(s, SNil{}, Nil{})

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def bytes_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +h <> +t:
      bytes_to_string_go(t, acc ++ SCon{Chr{h}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string_go(bs, SNil{})

def hex_to_string2(m: Maybe<&1, List<&1, U32>>) -> String:
  match m:
    case Some{bs}:
      bytes_to_string(Common.byte_list_copy(bs))
    case None{}:
      SNil{}

def hex_to_string(+s: String) -> String:
  hex_to_string2(Bytes.from_hex(s))

def hex_to_bytes2(m: Maybe<&1, List<&1, U32>>) -> +List<U32>:
  match m:
    case Some{bs}:
      Common.byte_list_copy(bs)
    case None{}:
      Nil{}

def hex_to_bytes(+s: String) -> +List<U32>:
  hex_to_bytes2(Bytes.from_hex(s))

def u32_parse_dec.go(+s: String, +acc: U32) -> U32:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, rest}:
      u32_parse_dec.go(rest, U32.add(U32.mul(acc, 10), U32.sub(c, 48)))

def u32_parse_dec(+s: String) -> U32:
  u32_parse_dec.go(s, 0)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def expect_kind.pick(ok: Bool, +got: String, +id: String, +evalue: String) -> (String & Bool):
  match ok:
    case True{}:
      expect_value(id, got, evalue)
    case False{}:
      verdict_go(id, False{}, "unknown-kind")

def expect_kind(+ok: Bool, +got: String, +id: String, +evalue: String) -> (String & Bool):
  expect_kind.pick(ok, got, id, evalue)


def simple1(+id: String, +got: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          expect_kind(String.eq(ekind, "value"), got, id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")

def one(+cap: String, +id: String, +a0: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "name":
      simple1(id, Names.brc174_name_decision(hex_to_string(a0)), r)
    case "key-id":
      simple1(id, Names.brc174_key_id_decision(hex_to_string(a0)), r)
    case "confusable-skeleton":
      simple1(id, Names.brc174_confusable_skeleton(hex_to_string(a0)), r)
    case "slots-1":
      simple1(id, Names.brc174_slots_decision([hex_to_string(a0)]), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def two(+cap: String, +id: String, +a0: String, +a1: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "outpoint":
      simple1(id, Names.brc174_outpoint_decision(hex_to_string(a0), hex_to_string(a1)), r)
    case "slots-2":
      simple1(id, Names.brc174_slots_decision([hex_to_string(a0), hex_to_string(a1)]), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def three(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "resolution-request":
      simple1(id, Names.brc174_resolution_request_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2)), r)
    case "candidate":
      simple1(id, Names.brc174_candidate_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2)), r)
    case "slots-3":
      simple1(id, Names.brc174_slots_decision([hex_to_string(a0), hex_to_string(a1), hex_to_string(a2)]), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def bind_with(+for_self: Bool, +id: String, +protocol_id: String, +counterparty: String, +key_id: String, +id_key: +List<U32>, +signature_hex: String, +r: +List<String>) -> (String & Bool):
  simple1(id, Names.brc174_binding_decision(protocol_id, for_self, counterparty, key_id, id_key, signature_hex), r)

def bind_flag(ok: Bool, +id: String, +protocol_id: String, +counterparty: String, +key_id: String, +id_key: +List<U32>, +signature_hex: String, +r: +List<String>) -> (String & Bool):
  match ok:
    case True{}:
      bind_with(True{}, id, protocol_id, counterparty, key_id, id_key, signature_hex, r)
    case False{}:
      bind_with(False{}, id, protocol_id, counterparty, key_id, id_key, signature_hex, r)

def six(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +a5: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "binding":
      bind_flag(String.eq(hex_to_string(a1), "true"), id, hex_to_string(a0), hex_to_string(a2), hex_to_string(a3), hex_to_bytes(a4), hex_to_string(a5), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def six_resolution(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +a5: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "resolution-result":
      simple1(id, Names.brc174_resolution_result_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4), hex_to_string(a5)), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def rest_fields(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "name":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "key-id":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "confusable-skeleton":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "slots-1":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "outpoint":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              two(cap, id, a0, a1, r1)
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "slots-2":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              two(cap, id, a0, a1, r1)
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "resolution-request":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  three(cap, id, a0, a1, a2, r2)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "candidate":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  three(cap, id, a0, a1, a2, r2)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "slots-3":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  three(cap, id, a0, a1, a2, r2)
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "binding":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      match r3:
                        case +a4 <> +r4:
                          match r4:
                            case +a5 <> +r5:
                              six(cap, id, a0, a1, a2, a3, a4, a5, r5)
                            case _:
                              verdict_go(id, False{}, "missing-arg")
                        case _:
                          verdict_go(id, False{}, "missing-arg")
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "resolution-result":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      match r3:
                        case +a4 <> +r4:
                          match r4:
                            case +a5 <> +r5:
                              six_resolution(cap, id, a0, a1, a2, a3, a4, a5, r5)
                            case _:
                              verdict_go(id, False{}, "missing-arg")
                        case _:
                          verdict_go(id, False{}, "missing-arg")
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          rest_fields(cap, id, rest)
        case _:
          verdict_go(id, False{}, "missing-capability")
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
      IO.bind(Unit, Unit, IO.print("usage: names_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: names_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
