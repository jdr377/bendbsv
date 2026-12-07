import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/modules.bend as M

# Contract-boundary runner for the modules registry suite (bsv-plan-cat-modules).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.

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

def err_str(e: M.ModuleError) -> String:
  match e:
    case M.MissingPrefix{}:
      "MissingPrefix"
    case M.EmptyScheme{}:
      "EmptyScheme"
    case M.SchemeTooShort{}:
      "SchemeTooShort"
    case M.SchemeTooLong{}:
      "SchemeTooLong"
    case M.SchemeBadChar{}:
      "SchemeBadChar"
    case M.EmptyPayload{}:
      "EmptyPayload"
    case M.NonBytePayload{}:
      "NonBytePayload"

def extension_str.parsed(+namespace: M.ExtensionNamespace, +r: M.ExtensionResult) -> String:
  match r:
    case M.ExtensionOk{_}:
      "ok"
    case M.ExtensionFail{error}:
      err_str(error)

def extension_str(+namespace: M.ExtensionNamespace, +bs: +List<U32>) -> String:
  extension_str.parsed(namespace, M.parse_extension(namespace, bs))

def reg_str(h: M.RegistryHit) -> String:
  match h:
    case M.Registered{_}:
      "registered"
    case M.Reserved{}:
      "reserved"
    case M.UnknownScheme{}:
      "unknown-scheme"

def supplied_registry() -> +List<M.RegistryEntry>:
  Con{M.RegistryEntry{M.BasketScheme{}, [57, 57, 57, 57], M.AssetScheme{}}, M.pinned_basket_registry()}

def port_str(+p: M.ModulePortAvailability) -> String:
  match p:
    case M.ModuleUnavailable{}:
      "unavailable"
    case M.ModuleAvailable{}:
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
    case "protocol-ok-registered":
      extension_str(M.ProtocolScheme{}, [112, 32, 49, 49, 32, 105, 110, 118, 111, 105, 99, 101])
    case "protocol-rej-prefix":
      extension_str(M.ProtocolScheme{}, [113, 32, 49, 49, 32, 105, 110, 118, 111, 105, 99, 101])
    case "protocol-rej-empty-scheme":
      extension_str(M.ProtocolScheme{}, [112, 32, 32, 105, 110, 118, 111, 105, 99, 101])
    case "protocol-rej-bad-char":
      extension_str(M.ProtocolScheme{}, [112, 32, 88, 88, 32, 102, 111, 111])
    case "protocol-rej-too-long":
      extension_str(M.ProtocolScheme{}, [112, 32, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 32, 102, 111, 111])
    case "protocol-rej-empty-payload":
      extension_str(M.ProtocolScheme{}, [112, 32, 49, 49, 32])
    case "protocol-rej-double-space":
      extension_str(M.ProtocolScheme{}, [112, 32, 32, 105, 110, 118, 111, 105, 99, 101])
    case "protocol-port-ref-lookup-unavailable":
      port_str(M.remote_registry_lookup_availability())
    case "basket-ok-registered-color":
      reg_str(M.handle_basket_scheme(M.pinned_basket_registry(), [99, 111, 108, 111, 114]))
    case "basket-ok-registered-1sat":
      reg_str(M.handle_basket_scheme(M.pinned_basket_registry(), [49, 115, 97, 116]))
    case "basket-ok-reserved-app":
      reg_str(M.handle_basket_scheme(M.pinned_basket_registry(), [97, 112, 112]))
    case "basket-rej-unknown":
      reg_str(M.handle_basket_scheme(M.pinned_basket_registry(), [98, 111, 97, 114, 100, 115]))
    case "basket-rej-prefix-colorx":
      reg_str(M.handle_basket_scheme(M.pinned_basket_registry(), [99, 111, 108, 111, 114, 120]))
    case "basket-rej-prefix-ap":
      reg_str(M.handle_basket_scheme(M.pinned_basket_registry(), [97, 112]))
    case "basket-rej-single-letter":
      extension_str(M.BasketScheme{}, [112, 32, 99, 32, 102, 111, 111])
    case "basket-rej-uppercase":
      extension_str(M.BasketScheme{}, [112, 32, 67, 111, 108, 111, 114, 32, 102, 111, 111])
    case "basket-rej-oversize":
      extension_str(M.BasketScheme{}, [112, 32, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 97, 32, 102, 111, 111])
    case "basket-rej-empty-payload":
      extension_str(M.BasketScheme{}, [112, 32, 99, 111, 108, 111, 114, 32])
    case "basket-rej-decimal-scheme":
      reg_str(M.handle_basket_scheme(supplied_registry(), [57, 57]))
    case "basket-ok-num-scheme-registered":
      reg_str(M.handle_basket_scheme(supplied_registry(), [57, 57, 57, 57]))
    case "basket-lookup-order":
      reg_str(M.handle_basket_scheme(Con{M.RegistryEntry{M.BasketScheme{}, [99, 111, 108, 111, 114], M.ReservedScheme{}}, M.pinned_basket_registry()}, [99, 111, 108, 111, 114]))
    case "label-ok-module":
      extension_str(M.LabelScheme{}, [112, 32, 105, 110, 118, 111, 105, 99, 105, 110, 103, 32, 105, 110, 118, 111, 105, 99, 101, 32, 50, 48, 50, 54, 45, 48, 50, 45, 48, 50])
    case "label-rej-prefix":
      extension_str(M.LabelScheme{}, [113, 32, 105, 110, 118, 111, 105, 99, 105, 110, 103, 32, 105, 110, 118, 111, 105, 99, 101])
    case "label-rej-no-scheme":
      extension_str(M.LabelScheme{}, [112, 32, 32, 105, 110, 118, 111, 105, 99, 101])
    case "label-rej-bad-char":
      extension_str(M.LabelScheme{}, [112, 32, 105, 110, 39, 118, 111, 105, 99, 105, 110, 103, 32, 105, 110, 118, 111, 105, 99, 101])
    case "label-rej-empty-payload":
      extension_str(M.LabelScheme{}, [112, 32, 105, 110, 118, 111, 105, 99, 105, 110, 103])
    case "label-ok-digit-module":
      extension_str(M.LabelScheme{}, [112, 32, 50, 48, 50, 54, 32, 102, 105, 115, 99, 97, 108])
    case "label-port-registry-sync-unavailable":
      port_str(M.registry_sync_availability())
    case _:
      "UNKNOWN-CAPABILITY"

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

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
      IO.bind(Unit, Unit, IO.print("usage: modules_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: modules_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
