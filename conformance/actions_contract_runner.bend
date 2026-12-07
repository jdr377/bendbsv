import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/actions.bend as A
import ../pkgs/protocols/tx_envelopes.bend as Env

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

# --- pinned bytes

def desc_ok() -> +List<U32>:
  [112, 97, 121, 32, 106, 111, 104, 110]

def script_ok() -> +List<U32>:
  [118, 166, 97, 45, 45, 45, 45, 45]

def locking_script_empty() -> +List<U32>:
  Nil{}

def txid_a() -> +List<U32>:
  [170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170]

def txid_short() -> +List<U32>:
  [170, 170, 170]

def txid_b() -> +List<U32>:
  [187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187]

def sender_key_33() -> +List<U32>:
  [3, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121]

def sender_key_short() -> +List<U32>:
  [3, 121, 121]

def note_ok() -> +List<U32>:
  [103, 114, 101, 97, 116, 105, 110, 103]

def amount_opt() -> Maybe<&2, U64.U64>:
  Some{U64.U64{1033, 0}}

def envelope_input() -> Env.EverettEnvelope:
  Env.EverettEnvelope{Nil{}, None{}, Nil{}, Nil{}, Nil{}, False{}}

def redeem_subject() -> A.RedeemSubject:
  A.RedeemSubject{txid_a(), 3n}

def binding_1() -> A.RedeemBinding:
  A.RedeemBinding{txid_a(), 0, script_ok(), Nil{}}

def binding_1_dup() -> A.RedeemBinding:
  A.RedeemBinding{txid_a(), 0, script_ok(), Nil{}}

def binding_short_txid() -> A.RedeemBinding:
  A.RedeemBinding{txid_short(), 0, script_ok(), Nil{}}

def binding_oob() -> A.RedeemBinding:
  A.RedeemBinding{txid_a(), 9, script_ok(), Nil{}}

def output_ok() -> A.CreateOutput:
  A.CreateOutput{script_ok(), U64.U64{3301, 0}}

def output_zero() -> A.CreateOutput:
  A.CreateOutput{script_ok(), U64.U64{0, 0}}

def output_empty_script() -> A.CreateOutput:
  A.CreateOutput{locking_script_empty(), U64.U64{3301, 0}}

def create_str(+req: A.CreateRequest) -> String:
  A.create_verdict_str(A.decide_create(req))

def redeem_str(+req: A.RedeemRequest) -> String:
  A.redeem_verdict_str(A.decide_redeem(req))

def internalize_str(+req: A.InternalizeRequest) -> String:
  A.internalize_verdict_str(A.decide_internalize(req))

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pick_verdict(+cap: String) -> String:
  match cap:
    case "actions-create-ok":
      create_str(A.CreateRequest{desc_ok(), Con{output_ok(), Nil{}}})
    case "actions-create-empty-description":
      create_str(A.CreateRequest{Nil{}, Con{output_ok(), Nil{}}})
    case "actions-create-no-outputs":
      create_str(A.CreateRequest{desc_ok(), Nil{}})
    case "actions-create-zero-satoshis":
      create_str(A.CreateRequest{desc_ok(), Con{output_zero(), Nil{}}})
    case "actions-redeem-ok":
      redeem_str(A.RedeemRequest{redeem_subject(), desc_ok(), Con{binding_1(), Nil{}}})
    case "actions-redeem-duplicate-binding":
      redeem_str(A.RedeemRequest{redeem_subject(), desc_ok(), Con{binding_1(), Con{binding_1_dup(), Nil{}}}})
    case "actions-redeem-binding-txid-length":
      redeem_str(A.RedeemRequest{redeem_subject(), desc_ok(), Con{binding_short_txid(), Nil{}}})
    case "actions-redeem-binding-index-out-of-range":
      redeem_str(A.RedeemRequest{redeem_subject(), desc_ok(), Con{binding_oob(), Nil{}}})
    case "actions-internalize-ok":
      internalize_str(A.InternalizeRequest{[80, 82], envelope_input(), sender_key_33(), [112], note_ok(), amount_opt()})
    case "actions-internalize-sender-identity-key-length":
      internalize_str(A.InternalizeRequest{[80, 82], envelope_input(), sender_key_short(), [112], note_ok(), amount_opt()})
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdict(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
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
      IO.bind(Unit, Unit, IO.print("usage: asset_permissions_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: asset_permissions_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
