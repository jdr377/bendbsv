import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/multicast_anchors.bend as McAnchors

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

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

def hex_to_bytes_go(parsed: Maybe<&1, List<&1, U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def hex_or_empty_go(m: Maybe<+List<U32>>) -> +List<U32>:
  match m:
    case Some{+bs}:
      bs
    case None{}:
      Nil{}

def hex_or_empty(+s: String) -> +List<U32>:
  hex_or_empty_go(hex_to_bytes(s))

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def decision_for(+cap: String, +bs: +List<U32>) -> String:
  match cap:
    case "mc134-anchor":
      McAnchors.mc134_anchor_decision(bs)
    case "mc134-txid":
      McAnchors.mc134_txid_decision(bs)
    case "mc133-coinbase":
      McAnchors.mc133_coinbase_decision(bs)
    case "mc133-coinbase-id":
      McAnchors.mc133_coinbase_id_decision(bs)
    case "mc135-block-header":
      McAnchors.mc135_block_header_decision(bs)
    case "mc135-blockhash":
      McAnchors.mc135_blockhash_decision(bs)
    case "mc135-stream":
      McAnchors.mc135_stream_header_decision(bs)
    case _:
      "UNKNOWN-CAPABILITY"

def run_fixture(+cap: String, +id: String, +input_hex: String, +ekind: String, +evalue: String) -> (String & Bool):
  expect_value(id, decision_for(cap, hex_or_empty(input_hex)), evalue)

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +r2:
          match r2:
            case +input_hex <> +r3:
              match r3:
                case +ekind <> +r4:
                  match r4:
                    case +evalue <> Nil{}:
                      run_fixture(cap, id, input_hex, ekind, evalue)
                    case _:
                      verdict_go(id, False{}, "too-many-fields")
                case _:
                  verdict_go(id, False{}, "missing-kind")
            case _:
              verdict_go(id, False{}, "missing-input-hex")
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
      IO.bind(Unit, Unit, IO.print("usage: multicast_anchors_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: multicast_anchors_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
