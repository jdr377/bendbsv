import Base
import ../pkgs/protocols/modules.bend as Modulos
import ../pkgs/protocols/wallet_assets.bend as WA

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

def profile_one_sat() -> +List<U32>:
  [49, 115, 97, 116]

def profile_bsv() -> +List<U32>:
  [98, 115, 118]

def profile_coin_ltc() -> +List<U32>:
  [99, 111, 105, 110, 58, 108, 116, 99]

def profile_garage() -> +List<U32>:
  [103, 97, 114, 97, 103, 101]

def profile_209_url() -> +List<U32>:
  [104, 116, 116, 112, 115, 58, 47, 47, 98, 114, 99, 46, 100, 101, 118, 47, 50, 48, 57]

def profile_unknown_url() -> +List<U32>:
  [104, 116, 116, 112, 115, 58, 47, 47, 101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109]

def asset_id() -> +List<U32>:
  [97, 49, 98, 50, 99, 51, 100, 52, 101, 53, 102, 54, 48, 55, 49, 56, 57, 48, 97, 49, 98, 50, 99, 51, 100, 52, 101, 53, 102, 54, 48, 55, 49, 56, 57, 48, 166, 95, 48]

# a fake declarationTx: 4-byte non-critical shape (fixtures are self-contained)
def declaration_tx() -> +List<U32>:
  [121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121, 121]

def asset_ok_fields(+profile_id: +List<U32>, +scope: WA.SpendingScope, bnt: Bool) -> WA.ProfileInput:
  WA.ProfileInput{profile_id, scope, bnt}

def decide_asset_str(+input: WA.ProfileInput) -> String:
  WA.asset_check_str(WA.decide_asset(input))

def resource_ok() -> WA.ResourceVerdict:
  WA.decide_resource(WA.ResourceDeclaration{profile_209_url(), asset_id(), declaration_tx(), 1, 1665n})

def resource_too_large() -> WA.ResourceVerdict:
  WA.decide_resource(WA.ResourceDeclaration{profile_209_url(), asset_id(), declaration_tx(), 1, 1666n})

def resource_bad_version() -> WA.ResourceVerdict:
  WA.decide_resource(WA.ResourceDeclaration{profile_209_url(), asset_id(), declaration_tx(), 2, 1665n})

def resource_bad_url() -> WA.ResourceVerdict:
  WA.decide_resource(WA.ResourceDeclaration{profile_unknown_url(), asset_id(), declaration_tx(), 1, 100n})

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
    case "wa-profile-1sat-ok":
      decide_asset_str(asset_ok_fields(profile_one_sat(), WA.ScopePerAction{}, False{}))
    case "wa-profile-bsv-ok":
      decide_asset_str(asset_ok_fields(profile_bsv(), WA.ScopePayment{}, False{}))
    case "wa-profile-coin-ltc-ok":
      decide_asset_str(asset_ok_fields(profile_coin_ltc(), WA.ScopePayment{}, False{}))
    case "wa-profile-unknown":
      decide_asset_str(asset_ok_fields(profile_garage(), WA.ScopePayment{}, False{}))
    case "wa-capability-bnt-mismatch":
      decide_asset_str(asset_ok_fields(profile_one_sat(), WA.ScopePerAction{}, True{}))
    case "wa-capability-scope-mismatch":
      decide_asset_str(asset_ok_fields(profile_coin_ltc(), WA.ScopePerAction{}, False{}))
    case "wa-resource-209-ok":
      WA.resource_verdict_str(resource_ok())
    case "wa-resource-209-too-large":
      WA.resource_verdict_str(resource_too_large())
    case "wa-resource-params-version-2":
      WA.resource_verdict_str(resource_bad_version())
    case "wa-resource-default-url-missing":
      WA.resource_verdict_str(resource_bad_url())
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
