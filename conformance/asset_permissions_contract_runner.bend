import Base
import ../pkgs/protocols/modules.bend as Modulos
import ../pkgs/protocols/asset_permissions.bend as AP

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

def axis_xyz() -> +List<U32>:
  [120, 121, 122]

def axis_xyz_store() -> +List<+List<U32>>:
  Con{axis_xyz(), Nil{}}

def tag_collection_xyz() -> +List<U32>:
  [99, 111, 108, 108, 101, 99, 116, 105, 111, 110, 58, 120, 121, 122]

def tag_app_xyz() -> +List<U32>:
  [97, 112, 112, 58, 120, 121, 122]

def tag_identity_xyz() -> +List<U32>:
  [105, 100, 58, 120, 121, 122]

def registry_all() -> +List<Modulos.RegistryEntry>:
  Modulos.pinned_basket_registry()

def registry_unrelated() -> +List<Modulos.RegistryEntry>:
  Con{Modulos.RegistryEntry{Modulos.BasketScheme{}, [120, 120], Modulos.AssetScheme{}}, Nil{}}

def view_req_collection(+tags: +List<+List<U32>>, +values: +List<+List<U32>>) -> AP.PermRequest:
  AP.PermRequest{AP.ActionView{}, AP.ScopeCollection{}, tags, values}

def view_req_all(+tags: +List<+List<U32>>, +values: +List<+List<U32>>) -> AP.PermRequest:
  AP.PermRequest{AP.ActionView{}, AP.ScopeAll{}, tags, values}

def view_req_identity(+tags: +List<+List<U32>>, +values: +List<+List<U32>>) -> AP.PermRequest:
  AP.PermRequest{AP.ActionView{}, AP.ScopeIdentity{}, tags, values}

def view_req_unknown(+tags: +List<+List<U32>>, +values: +List<+List<U32>>) -> AP.PermRequest:
  AP.PermRequest{AP.ActionView{}, AP.ScopeUnknown{}, tags, values}

def spend_req_identity(+tags: +List<+List<U32>>, +values: +List<+List<U32>>) -> AP.PermRequest:
  AP.PermRequest{AP.ActionSpend{}, AP.ScopeIdentity{}, tags, values}

def event_approve_collection(+values: +List<+List<U32>>) -> Maybe<&2, AP.ApprovalEvent>:
  Some{AP.ApprovalEvent{AP.ActionView{}, AP.ScopeCollection{}, values, True{}, [200]}}

def event_approve_all(+values: +List<+List<U32>>) -> Maybe<&2, AP.ApprovalEvent>:
  Some{AP.ApprovalEvent{AP.ActionView{}, AP.ScopeAll{}, values, True{}, [201]}}

def event_approve_identity(+values: +List<+List<U32>>) -> Maybe<&2, AP.ApprovalEvent>:
  Some{AP.ApprovalEvent{AP.ActionView{}, AP.ScopeIdentity{}, values, True{}, [202]}}

def event_approve_spend_identity(+values: +List<+List<U32>>) -> Maybe<&2, AP.ApprovalEvent>:
  Some{AP.ApprovalEvent{AP.ActionSpend{}, AP.ScopeIdentity{}, values, True{}, [203]}}

def event_approve_creator(+values: +List<+List<U32>>) -> Maybe<&2, AP.ApprovalEvent>:
  Some{AP.ApprovalEvent{AP.ActionView{}, AP.ScopeCreator{}, values, True{}, [204]}}

def event_assert_wrong_values(+values: +List<+List<U32>>) -> Maybe<&2, AP.ApprovalEvent>:
  Some{AP.ApprovalEvent{AP.ActionView{}, AP.ScopeCollection{}, values, True{}, [205]}}

def decide_str(+req: AP.PermRequest, +event: Maybe<&2, AP.ApprovalEvent>, +registry: +List<Modulos.RegistryEntry>) -> String:
  AP.perm_decision_str(AP.decide_perm(req, event, registry))

def port_str(+p: AP.AssetPermissionPortAvailability) -> String:
  match p:
    case AP.AssetPermissionUnavailable{}:
      "unavailable"
    case AP.AssetPermissionAvailable{}:
      "available"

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
    case "ap-view-all-approved":
      decide_str(view_req_all(Nil{}, Nil{}), event_approve_all(Nil{}), registry_all())
    case "ap-view-collection-approved":
      decide_str(view_req_collection(Con{tag_collection_xyz(), Nil{}}, axis_xyz_store()), event_approve_collection(axis_xyz_store()), registry_all())
    case "ap-id-scope-approved":
      decide_str(view_req_identity(Con{tag_identity_xyz(), Nil{}}, axis_xyz_store()), event_approve_identity(axis_xyz_store()), registry_all())
    case "ap-spend-input-id-approved":
      decide_str(spend_req_identity(Con{tag_identity_xyz(), Nil{}}, axis_xyz_store()), event_approve_spend_identity(axis_xyz_store()), registry_all())
    case "ap-view-unknown-scope":
      decide_str(view_req_unknown(Nil{}, Nil{}), event_approve_all(Nil{}), registry_all())
    case "ap-view-mismatched-selector":
      decide_str(view_req_collection(Con{tag_app_xyz(), Nil{}}, axis_xyz_store()), event_approve_collection(axis_xyz_store()), registry_all())
    case "ap-view-missing-selector":
      decide_str(view_req_collection(Nil{}, axis_xyz_store()), event_approve_collection(axis_xyz_store()), registry_all())
    case "ap-view-approval-mismatch":
      decide_str(view_req_collection(Con{tag_collection_xyz(), Nil{}}, axis_xyz_store()), event_assert_wrong_values(Con{[122], Nil{}}), registry_all())
    case "ap-view-approval-missing":
      decide_str(view_req_collection(Con{tag_collection_xyz(), Nil{}}, axis_xyz_store()), None{}, registry_all())
    case "ap-scheme-unregistered":
      decide_str(view_req_all(Nil{}, Nil{}), event_approve_all(Nil{}), registry_unrelated())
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
