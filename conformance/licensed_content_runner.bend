import Base
import ../pkgs/protocols/licensed_content.bend as LC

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
    case "licensed-ok": verdict_go(id, String.eq(bool_name(LC.licensed_content_valid(LC.sample_licensed_valid())), evalue), "mismatch")
    case "licensed-bad": verdict_go(id, String.eq(bool_name(LC.licensed_content_valid(LC.sample_licensed_invalid())), evalue), "mismatch")
    case "room-ok": verdict_go(id, String.eq(bool_name(LC.room_access_valid(LC.sample_room_valid())), evalue), "mismatch")
    case "room-bad": verdict_go(id, String.eq(bool_name(LC.room_access_valid(LC.sample_room_invalid())), evalue), "mismatch")
    case "acq-ok": verdict_go(id, String.eq(bool_name(LC.acquisition_evidence_valid(LC.sample_acq_valid())), evalue), "mismatch")
    case "acq-bad": verdict_go(id, String.eq(bool_name(LC.acquisition_evidence_valid(LC.sample_acq_invalid())), evalue), "mismatch")
    case "binding-ok": verdict_go(id, String.eq(bool_name(LC.content_acquisition_consistent(LC.sample_licensed_valid(), LC.sample_acq_context_match())), evalue), "mismatch")
    case "binding-bad": verdict_go(id, String.eq(bool_name(LC.content_acquisition_consistent(LC.sample_licensed_valid(), LC.sample_acq_context_mismatch())), evalue), "mismatch")
    case "entitlement": verdict_go(id, String.eq(LC.entitlement_name(LC.entitlement_check()), evalue), "mismatch")
    case "service": verdict_go(id, String.eq(LC.service_effect_name(LC.service_effect()), evalue), "mismatch")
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
    case Nil{}: IO.bind(Unit, Unit, IO.print("usage: licensed_content_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}: IO.bind(Unit, Unit, IO.print("usage: licensed_content_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _: IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)