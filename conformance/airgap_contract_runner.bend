import Base
import ../pkgs/protocols/airgap.bend as Ag

# Contract-boundary runner for the airgap suite (bsv-plan-cat-airgap).
# Fixture lines are pipe-delimited: id|capability|kind|expected.
# TKQR1 frame bytes use hexvalue so the expected field has no delimiter.
#
# The 12 airgap fixture IDs map to the actual pkgs/protocols/airgap.bend
# entrypoints:
#   airgap-crc32-vector-a -> Ag.crc32([49, 50, 51, 52, 53, 54, 55, 56, 57]) -> U32
#   airgap-crc32-vector-b -> Ag.crc32(<Hello, air-gap! payload>) -> U32
#   airgap-frame-tag-len  -> List.length(Ag.frame_tag([1, 2, 3])) -> U32
#   airgap-encode-frames-hello -> Ag.encode_frames(<Hello, air-gap!>, 64)
#   airgap-parse-frame-done -> Ag.parse_frame("TKQR1|46d95be0f89a7ce9|0|1|SGVsbG8sIGFpci1nYXAh")
#   airgap-parse-frame-bad-tag -> Ag.parse_frame("TKQR1|XYZWXYZWXYZWXYZW|0|1|AAAA")
#   airgap-parse-frame-bad-seq -> Ag.parse_frame("TKQR1|8019a1fa7bb0293b|5|2|AAAA")
#   airgap-parse-frame-field-count -> Ag.parse_frame("TKQR1|abc")
#   airgap-encode-frames-bad-chunk-size -> Ag.encode_frames(<Hello, air-gap!>, 0)
#   airgap-part-at-vector-b -> Ag.part_at(<Hello, air-gap!>, 64, [1, 2, 3, 4, 5, 6, 7, 8], 0) -> Ag.part_at_string(p)
#   airgap-part-at-rejects-empty-payload -> Ag.part_at(Nil{}, 64, Nil{}, 0) -> Fail{EmptyPayload{}}
#   airgap-part-crc-ok-hello -> Ag.part_crc_ok(<Hello, air-gap!>, 2249522463)
#
# Outputs are formatted through module helpers where the module exposes one
# (Ag.u32_dec). Compare serialized values exactly.

def hello_payload() -> +List<U32>:
  [72, 101, 108, 108, 111, 44, 32, 97, 105, 114, 45, 103, 97, 112, 33]

def crc_digit_go(d: U32, decimal: Bool) -> Char:
  match decimal:
    case True{}:
      Chr{U32.add(48, d)}
    case False{}:
      Chr{U32.add(55, d)}

def crc_digit(x: U32) -> Char:
  +digit = U32.mod(x, 16)
  crc_digit_go(digit, U32.is_lt(digit, 10))

def crc_hex_go(+v: U32, +i: Nat, +acc: String) -> String:
  match i:
    case 0n:
      acc ++ SCon{crc_digit(v), SNil{}}
    case 1n+p:
      crc_hex_go(v, p, acc ++ SCon{crc_digit(U32.shrn(v, Nat.add(Nat.mul(p, 4n), 4n))), SNil{}})

def crc_hex(+v: U32) -> String:
  "0x" ++ crc_hex_go(v, 7n, SNil{})

def head_str(+xs: +List<String>) -> String:
  match xs:
    case Nil{}:
      "error:empty-frames"
    case Con{h, _}:
      h

def encode_frames_pick(+r: Result<&2, &2, Ag.AirGapFrameError, +List<String>>) -> String:
  match r:
    case Done{frames}:
      head_str(frames)
    case Fail{e}:
      "error:" ++ Ag.framing_error_tag(e)

def encode_frames_str(+payload: +List<U32>, +m: U32) -> String:
  encode_frames_pick(Ag.encode_frames(payload, m))

def parse_frame_pick(+r: Result<&2, &2, Ag.AirGapFrameError, Ag.AirGapFrame>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      "error:" ++ Ag.framing_error_tag(e)

def parse_frame_str(+line: String) -> String:
  parse_frame_pick(Ag.parse_frame(line))

def part_at_pick(+r: Result<&2, &2, Ag.AirGapFountainError, Ag.AirGap141Part>) -> String:
  match r:
    case Done{p}:
      Ag.part_at_string(p)
    case Fail{e}:
      "error:" ++ Ag.fountain_error_tag(e)

def part_at_str(+payload: +List<U32>, +block_bytes: U32, +session_id: +List<U32>, +seq: U32) -> String:
  part_at_pick(Ag.part_at(payload, block_bytes, session_id, seq))

def parse_part_pick(+r: Result<&2, &2, Ag.AirGapFountainError, Ag.AirGap141Part>) -> String:
  match r:
    case Done{part}:
      Ag.part_at_string(part)
    case Fail{e}:
      "error:" ++ Ag.fountain_error_tag(e)

def parse_part_str(+line: String) -> String:
  parse_part_pick(Ag.parse_part(line))

def bool_str(+b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def frame_hex_byte(ascii: Bool, byte: U32) -> String:
  match ascii:
    case True{}:
      Ag.byte_hex_fn(byte)
    case False{}:
      "<non-ascii>"

def frame_hex(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{byte}, rest}:
      frame_hex_byte(U32.is_lt(byte, 128), byte) ++ frame_hex(rest)

def pick_verdict(+cap: String) -> String:
  match cap:
    case "airgap-crc32-vector-a":
      crc_hex(Ag.crc32([49, 50, 51, 52, 53, 54, 55, 56, 57]))
    case "airgap-crc32-vector-b":
      crc_hex(Ag.crc32(hello_payload()))
    case "airgap-frame-tag-len":
      Ag.u32_dec(U32.from_nat(Ag.list_len_u32(Ag.frame_tag([1, 2, 3]))))
    case "airgap-encode-frames-hello":
      encode_frames_str(hello_payload(), 64)
    case "airgap-parse-frame-done":
      parse_frame_str("TKQR1|46d95be0f89a7ce9|0|1|SGVsbG8sIGFpci1nYXAh")
    case "airgap-parse-frame-bad-tag":
      parse_frame_str("TKQR1|XYZWXYZWXYZWXYZW|0|1|AAAA")
    case "airgap-parse-frame-bad-seq":
      parse_frame_str("TKQR1|8019a1fa7bb0293b|5|2|AAAA")
    case "airgap-parse-frame-field-count":
      parse_frame_str("TKQR1|abc")
    case "airgap-parse-frame-interior-space":
      parse_frame_str("TK QR1|46d95be0f89a7ce9|0|1|SGVsbG8sIGFpci1nYXAh")
    case "airgap-encode-frames-bad-chunk-size":
      encode_frames_str(hello_payload(), 0)
    case "airgap-part-at-vector-b":
      part_at_str(hello_payload(), 64, [1, 2, 3, 4, 5, 6, 7, 8], 0)
    case "airgap-part-at-rejects-empty-payload":
      part_at_str(Nil{}, 64, Nil{}, 0)
    case "airgap-part-crc-ok-hello":
      bool_str(Ag.part_crc_ok(hello_payload(), 2249522463))
    case "airgap-parse-part-vector-b":
      parse_part_str("air-gap:AQECAwQFBgcIAAAAAAABAAAAD4YU_R9IZWxsbywgYWlyLWdhcCEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    case "airgap-parse-part-bad-version":
      parse_part_str("air-gap:AgECAwQFBgcIAAAAAAABAAAAD4YU_R9IZWxsbywgYWlyLWdhcCEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    case "airgap-parse-part-bad-k":
      parse_part_str("air-gap:AQECAwQFBgcIAAAAAAACAAAAD4YU_R9IZWxsbywgYWlyLWdhcCEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    case "airgap-parse-part-padding":
      parse_part_str("air-gap:AQECAwQFBgcIAAAAAAABAAAAD4YU_R9IZWxsbywgYWlyLWdhcCEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    case "airgap-parse-part-short":
      parse_part_str("air-gap:AQ")
    case "airgap-encode-part-bad-session":
      part_at_str(hello_payload(), 64, [1], 0)
    case "airgap-encode-part-coded-unavailable":
      part_at_str(hello_payload(), 64, [1, 2, 3, 4, 5, 6, 7, 8], 4294967295)
    case _:
      "UNKNOWN-CAPABILITY"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want),
             "mismatch expected=" ++ want ++ " actual=" ++ got)

def run_expected(+id: String, +kind: String, +want: String) -> (String & Bool):
  match kind:
    case "value":
      expect_value(id, pick_verdict(id), want)
    case "hexvalue":
      expect_value(id, frame_hex(pick_verdict(id)), want)
    case _:
      verdict_go(id, False{}, "unknown-kind")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> "airgap" <> +kind <> +value <> Nil{}:
      run_expected(id, kind, value)
    case +id <> _:
      verdict_go(id, False{}, "invalid-fixture")
    case _:
      ("FAIL bad-line empty", False{})

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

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
      IO.bind(Unit, Unit, IO.print("usage: airgap_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: airgap_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: airgap_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
