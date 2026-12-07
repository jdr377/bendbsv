import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/features.bend as F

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

def wallet() -> +List<U32>:
  [119, 97, 108, 108, 101, 116]

def agent_mcp() -> +List<U32>:
  [97, 103, 101, 110, 116, 45, 109, 99, 112]

def get_public_key() -> +List<U32>:
  [103, 101, 116, 80, 117, 98, 108, 105, 99, 75, 101, 121]

def wal_let() -> +List<U32>:
  [119, 97, 108, 46, 108, 101, 116]

def method_byte_7() -> +List<U32>:
  [103, 101, 116, 7]

def domain_schema_bytes() -> +List<U32>:
  F.domain_schema_bytes()

def other_schema_bytes() -> +List<U32>:
  [111, 116, 104, 101, 114, 47, 118, 49]

def ex_version_ok() -> +List<U32>:
  [101, 120, 97, 109, 112, 108, 101, 45, 49, 46, 50, 46, 51]

def version_base_too_long() -> +List<U32>:
  [97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 45, 49, 46, 48, 46, 48]

def version_empty_vendor() -> +List<U32>:
  [45, 49, 46, 48, 46, 48]

def version_leading_zero() -> +List<U32>:
  [97, 45, 48, 49, 46, 48, 46, 48]

def version_tail_bad() -> +List<U32>:
  [97, 45, 49, 46, 48, 50, 46, 51]

def flag_p() -> +List<U32>:
  [80]

def flag_a() -> +List<U32>:
  [65]

def flag_plus() -> +List<U32>:
  [43]

def capability_ok() -> F.CapabilityRecord:
  F.CapabilityRecord{wallet(), agent_mcp(), get_public_key(), F.TierRead{}, None{}}

def capability_interior_dot() -> F.CapabilityRecord:
  F.CapabilityRecord{wal_let(), agent_mcp(), get_public_key(), F.TierRead{}, None{}}

def capability_unprintable() -> F.CapabilityRecord:
  F.CapabilityRecord{wallet(), agent_mcp(), method_byte_7(), F.TierRead{}, None{}}

def capability_empty_method() -> F.CapabilityRecord:
  F.CapabilityRecord{wallet(), agent_mcp(), Nil{}, F.TierRead{}, None{}}

def registry_ok() -> F.RegistryRecord:
  F.RegistryRecord{F.ProtoMap{}, [49, 2, 34], [98, 115, 118]}

def registry_empty_identity() -> F.RegistryRecord:
  F.RegistryRecord{F.ProtoMap{}, Nil{}, [98, 115, 118]}

def registry_empty_publisher() -> F.RegistryRecord:
  F.RegistryRecord{F.ProtoMap{}, [49, 2, 34], Nil{}}

def capability_str(+c: F.CapabilityDecision) -> String:
  F.capability_decision_str(c)

def schema_str(+bs: +List<U32>) -> String:
  F.manifest_schema_str(bs)

def version_str(+bs: +List<U32>) -> String:
  F.version_check_str(F.decide_version_string(bs))

def flag_str(+d: F.FlagDecision) -> String:
  F.flag_decision_str(d)

def registry_str(+d: F.RegistryDecision) -> String:
  F.registry_decision_str(d)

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
    case "ft-capability-valid":
      capability_str(F.decide_capability(capability_ok()))
    case "ft-capability-interior-dot":
      capability_str(F.decide_capability(capability_interior_dot()))
    case "ft-capability-nonprintable-id":
      capability_str(F.decide_capability(capability_unprintable()))
    case "ft-capability-empty-component":
      capability_str(F.decide_capability(capability_empty_method()))
    case "ft-domain-schema-ok":
      schema_str(domain_schema_bytes())
    case "ft-domain-schema-mismatch":
      schema_str(other_schema_bytes())
    case "ft-version-ok":
      version_str(ex_version_ok())
    case "ft-version-base-too-long":
      version_str(version_base_too_long())
    case "ft-version-empty-vendor":
      version_str(version_empty_vendor())
    case "ft-version-leading-zero":
      version_str(version_leading_zero())
    case "ft-version-tail-bad-part":
      version_str(version_tail_bad())
    case "ft-flag-set":
      flag_str(F.decide_flag(flag_p(), 0n))
    case "ft-flag-clear":
      flag_str(F.decide_flag(flag_a(), 0n))
    case "ft-flag-invalid":
      flag_str(F.decide_flag(flag_plus(), 0n))
    case "ft-registry-valid":
      registry_str(F.decide_registry(registry_ok()))
    case "ft-registry-empty-identity":
      registry_str(F.decide_registry(registry_empty_identity()))
    case "ft-registry-empty-publisher":
      registry_str(F.decide_registry(registry_empty_publisher()))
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
      IO.bind(Unit, Unit, IO.print("usage: features_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: features_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
