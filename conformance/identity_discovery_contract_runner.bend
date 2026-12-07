import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/identity_discovery.bend as Idisc

# Contract runner for bsv-plan-cat-identity-discovery fixtures.
#
# Batch line format: <id>|<capability>|<arg0>|<arg1>|...|<kind>|<value>
# Argument conventions (see fixtures/identity-discovery/generate_contract_fixtures.py):
#   * EVERY String field crosses as hex of its UTF-8 bytes, decoded by hex_to_string.
#     Hex-typed String fields (identity keys, digests, the SIGMA signature)
#     therefore also arrive as hex-of-string; the validators consume the ASCII
#     hex text (from_hex of it happens inside the validators, unaltered).
#   * The one exception: the BRC-248 image byte payload crosses as raw
#     lowercase hex of the BYTES and is decoded by hex_to_bytes.
#   * U32 fields (HTTP status, cert/image counts, serialized length) cross as
#     hex of their canonical decimal ASCII form; u32_parse_dec parses them.
#     Fixtures cite well-formed decimal inputs only.
#   * BRC-247 MAP keys cross as hex of a comma-separated value list.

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

def image_entry(+content_type: String, +bytes: +List<U32>, +sha256_hex: String, +uhrp_hash_hex: String) -> Idisc.ImageEntry:
  Idisc.ImageEntry{content_type, bytes, sha256_hex, uhrp_hash_hex}

def image_tail(+id: String, +images: +List<Idisc.ImageEntry>, +r: +List<String>) -> (String & Bool):
  simple1(id, Idisc.brc248_images_decision(images), r)

def one(+cap: String, +id: String, +a0: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "handle":
      simple1(id, Idisc.brc169_handle_decision(hex_to_string(a0)), r)
    case "skeleton":
      simple1(id, Idisc.brc169_skeleton(hex_to_string(a0)), r)
    case "did-key":
      simple1(id, Idisc.brc202_did_key_decision(hex_to_string(a0)), r)
    case "error-effective":
      simple1(id, Idisc.brc169_effective_error_code(hex_to_string(a0)), r)
    case "map-keys":
      simple1(id, Idisc.brc247_map_keys_decision(split_csv(hex_to_string(a0))), r)
    case "label":
      simple1(id, Idisc.brc248_label_decision(hex_to_string(a0)), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def three(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "error":
      simple1(id, Idisc.brc169_error_decision(hex_to_string(a0), hex_to_string(a1), u32_parse_dec(hex_to_string(a2))), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def four(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "trust-anchor":
      simple1(id, Idisc.brc68_trust_anchor_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3)), r)
    case "image":
      simple1(id, Idisc.brc248_image_decision(hex_to_string(a0), hex_to_bytes(a1), hex_to_string(a2), hex_to_string(a3)), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def five(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "package":
      simple1(id, Idisc.brc248_package_decision(hex_to_string(a0), hex_to_string(a1), u32_parse_dec(hex_to_string(a2)), u32_parse_dec(hex_to_string(a3)), u32_parse_dec(hex_to_string(a4))), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def six(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +a5: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "stamp":
      simple1(id, Idisc.brc247_stamp_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4), hex_to_string(a5)), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def seven(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +a5: String, +a6: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "resolution":
      simple1(id, Idisc.brc169_resolution_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4), hex_to_string(a5), hex_to_string(a6)), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def eight(+cap: String, +id: String, +a0: String, +a1: String, +a2: String, +a3: String, +a4: String, +a5: String, +a6: String, +a7: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "certificate-binding":
      simple1(id, Idisc.brc169_certificate_binding_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4), hex_to_string(a5), hex_to_string(a6), hex_to_string(a7)), r)
    case "deploy-stamp":
      simple1(id, Idisc.brc247_deploy_stamp_decision(hex_to_string(a0), hex_to_string(a1), hex_to_string(a2), hex_to_string(a3), hex_to_string(a4), hex_to_string(a5), hex_to_string(a6), hex_to_string(a7)), r)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def images_zero(+id: String, +r: +List<String>) -> (String & Bool):
  # zero image entries; the tail is the kind/value pair
  simple1(id, Idisc.brc248_images_decision(Nil{}), r)

def images_two(+id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ct0 <> +r0:
      match r0:
        case +b0 <> +r1:
          match r1:
            case +s0 <> +r2:
              match r2:
                case +u0 <> +r3:
                  match r3:
                    case +ct1 <> +r4:
                      match r4:
                        case +b1 <> +r5:
                          match r5:
                            case +s1 <> +r6:
                              match r6:
                                case +u1 <> +r7:
                                  image_tail(id, [image_entry(hex_to_string(ct0), hex_to_bytes(b0), hex_to_string(s0), hex_to_string(u0)), image_entry(hex_to_string(ct1), hex_to_bytes(b1), hex_to_string(s1), hex_to_string(u1))], r7)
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
          verdict_go(id, False{}, "missing-arg")
    case _:
      verdict_go(id, False{}, "missing-arg")

def images_three(+id: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ct0 <> +r0:
      match r0:
        case +b0 <> +r1:
          match r1:
            case +s0 <> +r2:
              match r2:
                case +u0 <> +r3:
                  match r3:
                    case +ct1 <> +r4:
                      match r4:
                        case +b1 <> +r5:
                          match r5:
                            case +s1 <> +r6:
                              match r6:
                                case +u1 <> +r7:
                                  match r7:
                                    case +ct2 <> +r8:
                                      match r8:
                                        case +b2 <> +r9:
                                          match r9:
                                            case +s2 <> +r10:
                                              match r10:
                                                case +u2 <> +r11:
                                                  image_tail(id, [image_entry(hex_to_string(ct0), hex_to_bytes(b0), hex_to_string(s0), hex_to_string(u0)), image_entry(hex_to_string(ct1), hex_to_bytes(b1), hex_to_string(s1), hex_to_string(u1)), image_entry(hex_to_string(ct2), hex_to_bytes(b2), hex_to_string(s2), hex_to_string(u2))], r11)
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

def rest_fields(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "handle":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "skeleton":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "did-key":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "error-effective":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "map-keys":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "label":
      match r:
        case +a0 <> +r0:
          one(cap, id, a0, r0)
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "error":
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
    case "trust-anchor":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      four(cap, id, a0, a1, a2, a3, r3)
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "image":
      match r:
        case +a0 <> +r0:
          match r0:
            case +a1 <> +r1:
              match r1:
                case +a2 <> +r2:
                  match r2:
                    case +a3 <> +r3:
                      four(cap, id, a0, a1, a2, a3, r3)
                    case _:
                      verdict_go(id, False{}, "missing-arg")
                case _:
                  verdict_go(id, False{}, "missing-arg")
            case _:
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "package":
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
                          five(cap, id, a0, a1, a2, a3, a4, r4)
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
    case "stamp":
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
    case "resolution":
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
                              match r5:
                                case +a6 <> +r6:
                                  seven(cap, id, a0, a1, a2, a3, a4, a5, a6, r6)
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
          verdict_go(id, False{}, "missing-arg")
    case "certificate-binding":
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
                              match r5:
                                case +a6 <> +r6:
                                  match r6:
                                    case +a7 <> +r7:
                                      eight(cap, id, a0, a1, a2, a3, a4, a5, a6, a7, r7)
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
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "deploy-stamp":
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
                              match r5:
                                case +a6 <> +r6:
                                  match r6:
                                    case +a7 <> +r7:
                                      eight(cap, id, a0, a1, a2, a3, a4, a5, a6, a7, r7)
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
              verdict_go(id, False{}, "missing-arg")
        case _:
          verdict_go(id, False{}, "missing-arg")
    case "images-zero":
      images_zero(id, r)
    case "images-two":
      images_two(id, r)
    case "images-three":
      images_three(id, r)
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
      IO.bind(Unit, Unit, IO.print("usage: identity_discovery_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: identity_discovery_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
