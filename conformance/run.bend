import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/transactions/tx_bytes.bend as TBytes
import ../pkgs/protocols/common.bend as Common

# ==============================================================================
# Conformance fixture runner (bsv-plan-fixture-runner)
#
# Reads a pipe-delimited fixture batch produced by scripts/conformance.py
# (host-side JSON translation; the Bend side never parses JSON). One line per
# fixture:
#   <id>|<capability>|<input_hex>|<expected.kind>|<expected.value>
# Verdicts are PASS <id> / FAIL <id> <reason>; the final line is RESULT ok|fail.
# Exit code: 0 iff no fixture failed, 1 otherwise, 2 on IO/format failure.
# Unsupported capabilities are reported as failures, never as passes.
# Host boundary: arguments come from IO.args(), the batch from File.read_line;
# no value normalization of any kind happens here.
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

def cap_sha256_bytes(+bs: +List<U32>) -> String:
  hex_str_go(Hash.sha256(bs), SNil{})

def cap_tx_txid_go(m: Maybe<TBytes.TransactionBytes>) -> Maybe<String>:
  match m:
    case Some{tx}:
      Some{hex_str_go(TBytes.txid(tx), SNil{})}
    case None{}:
      None{}

def cap_tx_txid(+bs: +List<U32>) -> Maybe<String>:
  cap_tx_txid_go(TBytes.deserialize(bs))

def cap_tx_parse_go(m: Maybe<TBytes.TransactionBytes>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def cap_tx_parse(+bs: +List<U32>) -> Bool:
  cap_tx_parse_go(TBytes.deserialize(bs))

# --------------------------------------------------------------------------
# Verdict plumbing: one helper per decision; every match is on a parameter.
# --------------------------------------------------------------------------






def not(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}


def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})


def cmp_hex(+computed: String, +evalue: String) -> Bool:
  String.eq(computed, evalue)


def hex_case_go(+id: String, computed_hex: String, +ekind: String, evalue: String, is_hex_kind: Bool) -> (String & Bool):
  match is_hex_kind:
    case True{}:
      verdict_go(id, cmp_hex(computed_hex, evalue), "digest-mismatch")
    case False{}:
      verdict_go(id, False{}, "expected-kind-not-hex")


def hex_case(+id: String, computed_hex: String, +ekind: String, evalue: String) -> (String & Bool):
  hex_case_go(id, computed_hex, ekind, evalue, String.eq(ekind, "hex"))


def error_case_ok(+id: String, parsed_ok: Bool, is_ok_kind: Bool) -> (String & Bool):
  match is_ok_kind:
    case True{}:
      verdict_go(id, parsed_ok, "expected-ok-got-error")
    case False{}:
      verdict_go(id, False{}, "unknown-expected-kind")


def error_case_go(+id: String, parsed_ok: Bool, +ekind: String, is_error_kind: Bool) -> (String & Bool):
  match is_error_kind:
    case True{}:
      verdict_go(id, not(parsed_ok), "expected-error-got-success")
    case False{}:
      error_case_ok(id, parsed_ok, String.eq(ekind, "ok"))



def parse_case(+id: String, +input_ok: Bool, parsed_ok: Bool, +ekind: String) -> (String & Bool):
  match input_ok:
    case True{}:
      error_case_go(id, parsed_ok, ekind, String.eq(ekind, "error"))
    case False{}:
      verdict_go(id, False{}, "bad-input-hex")




def run_sha256_go(+id: String, +ekind: String, +evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      hex_case(id, cap_sha256_bytes(bs), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def run_sha256(+id: String, +input_hex: String, +ekind: String, +evalue: String) -> (String & Bool):
  run_sha256_go(id, ekind, evalue, hex_to_bytes(input_hex))

def run_tx_parse_go(+id: String, +ekind: String, +evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      +parsed_ok = cap_tx_parse(bs)
      parse_case(id, True{}, parsed_ok, ekind)
    case None{}:
      parse_case(id, False{}, False{}, ekind)

def run_tx_parse(+id: String, +input_hex: String, +ekind: String, +evalue: String) -> (String & Bool):
  run_tx_parse_go(id, ekind, evalue, hex_to_bytes(input_hex))

def run_tx_txid_go(+id: String, maybe_hex: Maybe<String>, +ekind: String, +evalue: String) -> (String & Bool):
  match maybe_hex:
    case Some{computed}:
      hex_case(id, computed, ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "parse-failed")

def run_tx_txid_input_go(+id: String, +ekind: String, +evalue: String, parsed: Maybe<+List<U32>>) -> (String & Bool):
  match parsed:
    case Some{bs}:
      run_tx_txid_go(id, cap_tx_txid(bs), ekind, evalue)
    case None{}:
      verdict_go(id, False{}, "bad-input-hex")

def run_tx_txid(+id: String, +input_hex: String, +ekind: String, +evalue: String) -> (String & Bool):
  run_tx_txid_input_go(id, ekind, evalue, hex_to_bytes(input_hex))





def run_fixture_txid(+cap: String, +id: String, +input_hex: String, +ekind: String, +evalue: String, is_txid: Bool) -> (String & Bool):
  match is_txid:
    case True{}:
      run_tx_txid(id, input_hex, ekind, evalue)
    case False{}:
      verdict_go(id, False{}, "unknown-capability")
def run_fixture_parse(+cap: String, +id: String, +input_hex: String, +ekind: String, +evalue: String, is_parse: Bool) -> (String & Bool):
  match is_parse:
    case True{}:
      run_tx_parse(id, input_hex, ekind, evalue)
    case False{}:
      run_fixture_txid(cap, id, input_hex, ekind, evalue, String.eq(cap, "tx-txid"))
def run_fixture_sha(+cap: String, +id: String, +input_hex: String, +ekind: String, +evalue: String, is_sha: Bool) -> (String & Bool):
  match is_sha:
    case True{}:
      run_sha256(id, input_hex, ekind, evalue)
    case False{}:
      run_fixture_parse(cap, id, input_hex, ekind, evalue, String.eq(cap, "tx-parse"))
def run_fixture(+cap: String, +id: String, +input_hex: String, +ekind: String, +evalue: String) -> (String & Bool):
  run_fixture_sha(cap, id, input_hex, ekind, evalue, String.eq(cap, "sha256"))
def run_fixture_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case Nil{}:
      ("FAIL bad-line empty", False{})
    case +id <> +rest1:
      match rest1:
        case Nil{}:
          ("FAIL " ++ id ++ " short-line", False{})
        case +cap <> +rest2:
          match rest2:
            case Nil{}:
              ("FAIL " ++ id ++ " short-line", False{})
            case +input_hex <> +rest3:
              match rest3:
                case Nil{}:
                  ("FAIL " ++ id ++ " short-line", False{})
                case +ekind <> +rest4:
                  match rest4:
                    case Nil{}:
                      ("FAIL " ++ id ++ " short-line", False{})
                    case +evalue <> rest5:
                      run_fixture(cap, id, input_hex, ekind, evalue)

def run_fixture_line(+line: String) -> (String & Bool):
  run_fixture_fields(split_pipe(line))

# --------------------------------------------------------------------------
# IO driver
# --------------------------------------------------------------------------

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
                    fixture_loop(p, Some{run_fixture_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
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
      IO.bind(Unit, Unit, IO.print("usage: run <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: run <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)

