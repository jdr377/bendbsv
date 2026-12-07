import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/crypto/kdf.bend as Kdf

# ==============================================================================
# KDF regression runner (bsv-plan-sha512-kdf)
#
# Reads a pipe-delimited batch produced by the KDF fixture generator. One line:
#   <id>|<capability>|<arg hex...>|<expected.kind>|<expected.value>
# Capabilities: sha512, hmac512, pbkdf2 (args: pw|salt|iterations|dklen).
# Verdicts PASS/FAIL per id, final line RESULT ok|fail, exit 0/1/2.
# This runner contains no oracle data; it only drives the pure module and
# compares against expectations produced by python hashlib/hmac.
# ==============================================================================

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

def hex_to_bytes_go(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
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

# Fixed-width big-endian byte count -> Nat (counts only, max 4 bytes).
def bytes_to_nat(+bs: +List<U32>) -> Maybe<Nat>:
  match bs:
    case [b0]:
      Some{U32.to_nat(b0)}
    case [b0, b1]:
      Some{U32.to_nat(U32.add(U32.mul(b0, 256), b1))}
    case [b0, b1, b2]:
      Some{U32.to_nat(U32.add(U32.mul(U32.add(U32.mul(b0, 256), b1), 256), b2))}
    case [b0, b1, b2, b3]:
      Some{U32.to_nat(U32.add(U32.mul(U32.add(U32.mul(U32.add(U32.mul(b0, 256), b1), 256), b2), 256), b3))}
    case _:
      None{}

# Verdict plumbing.
def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def error_name(e: Kdf.KdfError) -> String:
  match e:
    case Kdf.BadByte{}:
      "BadByte"
    case Kdf.BadIterations{}:
      "BadIterations"
    case Kdf.BadDkLen{}:
      "BadDkLen"

def expect_hex.pick(+id: String, +computed: String, +evalue: String, is_hex: Bool, is_error: Bool) -> (String & Bool):
  match is_hex:
    case True{}:
      verdict_go(id, String.eq(computed, evalue), "hex-mismatch")
    case False{}:
      match is_error:
        case True{}:
          verdict_go(id, False{}, "expected-error-got-success")
        case False{}:
          verdict_go(id, False{}, "unknown-expected-kind")

def expect_hex(+id: String, computed: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_hex.pick(id, computed, evalue, String.eq(ekind, "hex"), String.eq(ekind, "error"))

def expect_pbkdf2.fail(+id: String, +name: String, +evalue: String, is_error: Bool) -> (String & Bool):
  match is_error:
    case True{}:
      verdict_go(id, String.eq(name, evalue), "wrong-error")
    case False{}:
      verdict_go(id, False{}, "expected-success-got-error")

def expect_pbkdf2(+id: String, r: Result<&2, &2, Kdf.KdfError, +List<U32>>, +ekind: String, evalue: String) -> (String & Bool):
  match r:
    case Done{bytes}:
      expect_hex(id, hex_str_go(bytes, SNil{}), ekind, evalue)
    case Fail{e}:
      expect_pbkdf2.fail(id, error_name(e), evalue, String.eq(ekind, "error"))

# Capability lanes.
def sha512_lane(+id: String, +ekind: String, evalue: String, pm: Maybe<+List<U32>>) -> (String & Bool):
  match pm:
    case Some{msg}:
      expect_hex(id, hex_str_go(Kdf.sha512(msg), SNil{}), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-msg-hex")

def hmac_lane.msg(+id: String, +key: +List<U32>, +ekind: String, evalue: String, pm: Maybe<+List<U32>>) -> (String & Bool):
  match pm:
    case Some{msg}:
      expect_hex(id, hex_str_go(Kdf.hmac_sha512(key, msg), SNil{}), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-msg-hex")

def hmac_lane(+id: String, +msg_hex: String, +ekind: String, evalue: String, pk: Maybe<+List<U32>>) -> (String & Bool):
  match pk:
    case Some{key}:
      hmac_lane.msg(id, key, ekind, evalue, hex_to_bytes(msg_hex))
    case None{}:
      verdict_go(id, False{}, "bad-key-hex")

def pbkdf2_lane_dk(+id: String, +pw: +List<U32>, +salt: +List<U32>, +iterations: Nat, +dklen: Nat, +ekind: String, evalue: String) -> (String & Bool):
  expect_pbkdf2(id, Kdf.pbkdf2_sha512(pw, salt, iterations, dklen), ekind, evalue)

def pbkdf2_lane.dklen(+id: String, +pw: +List<U32>, +salt: +List<U32>, +iterations: Nat, +ekind: String, evalue: String, pd: Maybe<Nat>) -> (String & Bool):
  match pd:
    case Some{dklen}:
      pbkdf2_lane_dk(id, pw, salt, iterations, dklen, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-dklen")

def pbkdf2_lane.dkbytes(+id: String, +pw: +List<U32>, +salt: +List<U32>, +iterations: Nat, +ekind: String, evalue: String, pd: Maybe<+List<U32>>) -> (String & Bool):
  match pd:
    case Some{db}:
      pbkdf2_lane.dklen(id, pw, salt, iterations, ekind, evalue, bytes_to_nat(db))
    case None{}:
      verdict_go(id, False{}, "bad-dklen")

def pbkdf2_lane.iternat(+id: String, +pw: +List<U32>, +salt: +List<U32>, +dklen_hex: String, +ekind: String, evalue: String, pi: Maybe<Nat>) -> (String & Bool):
  match pi:
    case Some{iterations}:
      pbkdf2_lane.dkbytes(id, pw, salt, iterations, ekind, evalue, hex_to_bytes(dklen_hex))
    case None{}:
      verdict_go(id, False{}, "bad-iterations")

def pbkdf2_lane.iterbytes(+id: String, +pw: +List<U32>, +salt: +List<U32>, +dklen_hex: String, +ekind: String, evalue: String, pi: Maybe<+List<U32>>) -> (String & Bool):
  match pi:
    case Some{ib}:
      pbkdf2_lane.iternat(id, pw, salt, dklen_hex, ekind, evalue, bytes_to_nat(ib))
    case None{}:
      verdict_go(id, False{}, "bad-iterations")

def pbkdf2_lane.salt(+id: String, +pw: +List<U32>, +iter_hex: String, +dklen_hex: String, +ekind: String, evalue: String, ps: Maybe<+List<U32>>) -> (String & Bool):
  match ps:
    case Some{salt}:
      pbkdf2_lane.iterbytes(id, pw, salt, dklen_hex, ekind, evalue, hex_to_bytes(iter_hex))
    case None{}:
      verdict_go(id, False{}, "bad-salt-hex")

def pbkdf2_lane_pw(+id: String, +salt_hex: String, +iter_hex: String, +dklen_hex: String, +ekind: String, evalue: String, pp: Maybe<+List<U32>>) -> (String & Bool):
  match pp:
    case Some{pw}:
      pbkdf2_lane.salt(id, pw, iter_hex, dklen_hex, ekind, evalue, hex_to_bytes(salt_hex))
    case None{}:
      verdict_go(id, False{}, "bad-pw-hex")

# Field dispatch: capability decides how many leading hex/number args to read.
def cap_sha_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +msg <> +r1:
      match r1:
        case +ek <> +r2:
          match r2:
            case +ev <> tail:
              match tail:
                case Nil{}:
                  sha512_lane(id, ek, ev, hex_to_bytes(msg))
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_hmac_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +key <> +r1:
      match r1:
        case +msg <> +r2:
          match r2:
            case +ek <> +r3:
              match r3:
                case +ev <> tail:
                  match tail:
                    case Nil{}:
                      hmac_lane(id, msg, ek, ev, hex_to_bytes(key))
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def cap_pbkdf2_fields(+id: String, +rest: +List<String>) -> (String & Bool):
  match rest:
    case +pw <> +r1:
      match r1:
        case +salt <> +r2:
          match r2:
            case +it <> +r3:
              match r3:
                case +dk <> +r4:
                  match r4:
                    case +ek <> +r5:
                      match r5:
                        case +ev <> tail:
                          match tail:
                            case Nil{}:
                              pbkdf2_lane_pw(id, salt, it, dk, ek, ev, hex_to_bytes(pw))
                            case _:
                              verdict_go(id, False{}, "too-many-fields")
                        case _:
                          verdict_go(id, False{}, "short-line")
                    case _:
                      verdict_go(id, False{}, "short-line")
                case _:
                  verdict_go(id, False{}, "short-line")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      verdict_go(id, False{}, "short-line")

def dispatch.pbk(is_pbk: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_pbk:
    case True{}:
      cap_pbkdf2_fields(id, fields)
    case False{}:
      verdict_go(id, False{}, "unknown-capability")

def dispatch.hmac(is_hmac: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_hmac:
    case True{}:
      cap_hmac_fields(id, fields)
    case False{}:
      dispatch.pbk(String.eq(cap, "pbkdf2"), id, cap, fields)

def dispatch.sha(is_sha: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_sha:
    case True{}:
      cap_sha_fields(id, fields)
    case False{}:
      dispatch.hmac(String.eq(cap, "hmac512"), id, cap, fields)

def dispatch.domain(is_domain: Bool, +id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  match is_domain:
    case True{}:
      match fields:
        case +ekind <> evalue <> Nil{}:
          expect_pbkdf2(id, Kdf.pbkdf2_sha512([256], [0], 1n, 64n), ekind, evalue)
        case _:
          verdict_go(id, False{}, "wrong-field-count")
    case False{}:
    dispatch.sha(String.eq(cap, "sha512"), id, cap, fields)

def dispatch(+id: String, +cap: String, +fields: +List<String>) -> (String & Bool):
  dispatch.domain(String.eq(cap, "kdf-reject-wide-word"), id, cap, fields)

def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case Nil{}:
      ("FAIL bad-line empty", False{})
    case +id <> +rest:
      match rest:
        case Nil{}:
          ("FAIL " ++ id ++ " short-line", False{})
        case +cap <> +args:
          dispatch(id, cap, args)

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

# IO driver.
def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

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

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: kdf_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: kdf_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
