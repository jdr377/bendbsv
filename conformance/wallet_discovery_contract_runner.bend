import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/wallet_discovery.bend as WDisc

# Contract-boundary runner for the wallet discovery suite (bsv-plan-cat-wallet-discovery).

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

def instance_ok() -> +List<U32>:
  [160, 110, 155, 79, 62, 182, 74, 171, 159, 165, 156, 86, 161, 127, 150, 0]

def instance_bad_version() -> +List<U32>:
  [160, 110, 155, 79, 62, 182, 58, 171, 159, 165, 156, 86, 161, 127, 150, 0]

def instance_bad_variant() -> +List<U32>:
  [160, 110, 155, 79, 62, 182, 74, 171, 91, 165, 156, 86, 161, 127, 150, 0]

def instance_short() -> +List<U32>:
  [160, 110, 155]

def continuity_ok() -> +List<U32>:
  [201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201]

def origin_ok() -> +List<U32>:
  [104, 116, 116, 112, 115, 58, 47, 47, 101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109]

def challenge_ok() -> +List<U32>:
  [201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201]

def name_ok() -> +List<U32>:
  [69, 120, 97, 109, 112, 108, 101, 32, 87, 97, 108, 108, 101, 116]

def label_ok() -> +List<U32>:
  [68]

def vendor_ok() -> +List<U32>:
  [98, 97, 115, 101, 46, 101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109]

def vendor_bad_char() -> +List<U32>:
  [98, 97, 115, 101, 46, 69, 88, 97, 109, 112, 108, 101]

def endpoint_ok_id() -> +List<U32>:
  [101, 112, 49]

def endpoint_bad_id() -> +List<U32>:
  [101, 112, 32, 49]

def endpoint_ok_address() -> +List<U32>:
  [104, 116, 116, 112, 58, 47, 47, 108, 111, 99, 97, 108, 104, 111, 115, 116, 58, 51, 51, 48, 49]

def endpoints_ok() -> +List<WDisc.EndpointRecord>:
  Con{WDisc.Endpoint{endpoint_ok_id(), WDisc.EpHttpJson{}, endpoint_ok_address()}, Nil{}}

def endpoints_empty() -> +List<WDisc.EndpointRecord>:
  Nil{}

def endpoints_bad_id() -> +List<WDisc.EndpointRecord>:
  Con{WDisc.Endpoint{endpoint_bad_id(), WDisc.EpHttpJson{}, endpoint_ok_address()}, Nil{}}

def endpoints_bad_type() -> +List<WDisc.EndpointRecord>:
  Con{WDisc.Endpoint{endpoint_ok_id(), WDisc.EpUnknown{}, endpoint_ok_address()}, Nil{}}

def addr_long() -> +List<U32>:
  List.replicate(U32, 2049n, 104)

def endpoints_bad_address() -> +List<WDisc.EndpointRecord>:
  Con{WDisc.Endpoint{endpoint_ok_id(), WDisc.EpHttpJson{}, addr_long()}, Nil{}}

def epoch_ok() -> +List<U32>:
  [160, 110, 155, 79, 62, 182, 74, 171, 159, 165, 156, 86, 161, 127, 150, 0]

def descriptor_ok() -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{1, instance_ok(), continuity_ok(), origin_ok(), challenge_ok(), name_ok(), label_ok(), vendor_ok(), endpoints_ok(), epoch_ok()}

def descriptor_with_instance(+instance_id: +List<U32>) -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{1, instance_id, continuity_ok(), origin_ok(), challenge_ok(), name_ok(), label_ok(), vendor_ok(), endpoints_ok(), epoch_ok()}

def descriptor_with_version(v: U32) -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{v, instance_ok(), continuity_ok(), origin_ok(), challenge_ok(), name_ok(), label_ok(), vendor_ok(), endpoints_ok(), epoch_ok()}

def descriptor_with_continuity(+continuity: +List<U32>) -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{1, instance_ok(), continuity, origin_ok(), challenge_ok(), name_ok(), label_ok(), vendor_ok(), endpoints_ok(), epoch_ok()}

def descriptor_with_name(+name: +List<U32>) -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{1, instance_ok(), continuity_ok(), origin_ok(), challenge_ok(), name, label_ok(), vendor_ok(), endpoints_ok(), epoch_ok()}

def descriptor_with_vendor(+vendor: +List<U32>) -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{1, instance_ok(), continuity_ok(), origin_ok(), challenge_ok(), name_ok(), label_ok(), vendor, endpoints_ok(), epoch_ok()}

def descriptor_with_endpoints(+endpoints: +List<WDisc.EndpointRecord>) -> WDisc.HandshakeDescriptor:
  WDisc.HandshakeDescriptor{1, instance_ok(), continuity_ok(), origin_ok(), challenge_ok(), name_ok(), label_ok(), vendor_ok(), endpoints, epoch_ok()}

def handshake_str(+d: WDisc.HandshakeDescriptor) -> String:
  WDisc.handshake_decision_str(WDisc.decide_handshake(d))

def selection_str(+r: WDisc.ConnectionRequestRecord) -> String:
  WDisc.selection_decision_str(WDisc.decide_selection(r))

def browser_str(+r: WDisc.BrowserPermissionRecord) -> String:
  WDisc.browser_permission_decision_str(WDisc.decide_browser_permission(r))

def browser_granted() -> WDisc.BrowserPermissionRecord:
  WDisc.BrowserPerm{origin_ok(), WDisc.PermissionGranted{}}

def browser_prompt() -> WDisc.BrowserPermissionRecord:
  WDisc.BrowserPerm{origin_ok(), WDisc.PermissionPrompt{}}

def browser_denied() -> WDisc.BrowserPermissionRecord:
  WDisc.BrowserPerm{origin_ok(), WDisc.PermissionDenied{}}

def browser_unknown() -> WDisc.BrowserPermissionRecord:
  WDisc.BrowserPerm{origin_ok(), WDisc.PermissionUnknown{}}

def conn_automatic() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{origin_ok(), [97, 112, 112], WDisc.ModeAutomatic{}, None{}}

def conn_ask() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{origin_ok(), [97, 112, 112], WDisc.ModeAsk{}, None{}}

def conn_explicit_ok() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{origin_ok(), [97, 112, 112], WDisc.ModeExplicit{}, Some{[97, 112, 112, 45, 49]}}

def conn_explicit_missing() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{origin_ok(), [97, 112, 112], WDisc.ModeExplicit{}, None{}}

def conn_explicit_empty() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{origin_ok(), [97, 112, 112], WDisc.ModeExplicit{}, Some{Nil{}}}

def conn_empty_originator() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{origin_ok(), Nil{}, WDisc.ModeAutomatic{}, None{}}

def conn_empty_context() -> WDisc.ConnectionRequestRecord:
  WDisc.ConnReq{Nil{}, [97, 112, 112], WDisc.ModeAutomatic{}, None{}}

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
    case "wd-handshake-matched":
      handshake_str(descriptor_ok())
    case "wd-handshake-version-2":
      handshake_str(descriptor_with_version(2))
    case "wd-handshake-instance-not-v4":
      handshake_str(descriptor_with_instance(instance_bad_version()))
    case "wd-handshake-instance-bad-variant":
      handshake_str(descriptor_with_instance(instance_bad_variant()))
    case "wd-handshake-instance-short":
      handshake_str(descriptor_with_instance(instance_short()))
    case "wd-handshake-continuity-key-length":
      handshake_str(descriptor_with_continuity([201]))
    case "wd-handshake-name-empty":
      handshake_str(descriptor_with_name(Nil{}))
    case "wd-handshake-vendor-bad-char":
      handshake_str(descriptor_with_vendor(vendor_bad_char()))
    case "wd-handshake-endpoints-empty":
      handshake_str(descriptor_with_endpoints(endpoints_empty()))
    case "wd-handshake-endpoint-id":
      handshake_str(descriptor_with_endpoints(endpoints_bad_id()))
    case "wd-handshake-endpoint-type":
      handshake_str(descriptor_with_endpoints(endpoints_bad_type()))
    case "wd-handshake-endpoint-address-long":
      handshake_str(descriptor_with_endpoints(endpoints_bad_address()))
    case "wd-browser-granted":
      browser_str(browser_granted())
    case "wd-browser-prompt":
      browser_str(browser_prompt())
    case "wd-browser-denied":
      browser_str(browser_denied())
    case "wd-browser-unknown":
      browser_str(browser_unknown())
    case "wd-selection-automatic":
      selection_str(conn_automatic())
    case "wd-selection-ask":
      selection_str(conn_ask())
    case "wd-selection-explicit-ok":
      selection_str(conn_explicit_ok())
    case "wd-selection-explicit-missing":
      selection_str(conn_explicit_missing())
    case "wd-selection-explicit-empty":
      selection_str(conn_explicit_empty())
    case "wd-selection-empty-originator":
      selection_str(conn_empty_originator())
    case "wd-selection-empty-context":
      selection_str(conn_empty_context())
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
      IO.bind(Unit, Unit, IO.print("usage: wallet_discovery_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: wallet_discovery_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
