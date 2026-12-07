import Base
import ../pkgs/protocols/onboarding.bend as OB

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}: SNil{}
    case SCon{Chr{10}, SNil{}}: SNil{}
    case SCon{c, rest}: SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}: List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}: split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}: split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}: ("PASS " ++ id, True{})
    case False{}: ("FAIL " ++ id ++ " " ++ reason, False{})

def bool_name(b: Bool) -> String:
  match b:
    case True{}: "True"
    case False{}: "False"

def run(+id: String, +cap: String, +evalue: String) -> (String & Bool):
  match cap:
    case "derived-ok": verdict_go(id, String.eq(bool_name(OB.derived_collectible_valid(OB.sample_derived_valid())), evalue), "mismatch")
    case "derived-bad": verdict_go(id, String.eq(bool_name(OB.derived_collectible_valid(OB.sample_derived_invalid())), evalue), "mismatch")
    case "voucher-ok": verdict_go(id, String.eq(bool_name(OB.claimable_voucher_valid(OB.sample_voucher_valid())), evalue), "mismatch")
    case "voucher-bad": verdict_go(id, String.eq(bool_name(OB.claimable_voucher_valid(OB.sample_voucher_invalid())), evalue), "mismatch")
    case "campaign-ok": verdict_go(id, String.eq(bool_name(OB.sponsored_campaign_valid(OB.sample_campaign_valid())), evalue), "mismatch")
    case "campaign-bad": verdict_go(id, String.eq(bool_name(OB.sponsored_campaign_valid(OB.sample_campaign_invalid())), evalue), "mismatch")
    case "signer": verdict_go(id, String.eq(OB.signer_auth_name(OB.signer_auth()), evalue), "mismatch")
    case "sponsor": verdict_go(id, String.eq(OB.sponsor_settle_name(OB.sponsor_settle()), evalue), "mismatch")
    case _: verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +ek <> tail:
          match tail:
            case +ev <> rest:
              match rest:
                case Nil{}: run(id, cap, ev)
                case _: verdict_go(id, False{}, "too-many-fields")
            case _: verdict_go(id, False{}, "short-line")
        case _: verdict_go(id, False{}, "short-line")
    case _: ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n: 0
    case _: 1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n: "RESULT ok\n"
    case _: "RESULT fail\n"

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n: IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}: IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _: fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}: IO.exit(2)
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
    case Done{f}: run_fixtures(f)
    case Fail{_}: IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}: IO.bind(Unit, Unit, IO.print("usage: onboarding_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}: IO.bind(Unit, Unit, IO.print("usage: onboarding_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _: IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)