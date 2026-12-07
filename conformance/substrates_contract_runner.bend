import Base
import ../pkgs/protocols/substrates.bend as Ss

# Contract-boundary runner for the substrates suite (bsv-plan-cat-substrates).
# Fixture lines pipe-delimited: id|capability|value|<expected>
# BRC citations: BRC-5 (HTTP substrate), BRC-6 (XDM substrate), BRC-7 (window
# CWI), BRC-56 (unified messaging). Provenance: ReferenceRepos/BRCs/wallet/
# {0005,0006,0007,0056}.md.

def hex_digit_pick(+d: Nat, b: Bool) -> Char:
  match b:
    case True{}:
      Chr{U32.from_nat(Nat.add(48n, d))}
    case False{}:
      Chr{U32.from_nat(Nat.add(87n, d))}

def hex_digit_fn(+d: Nat) -> Char:
  hex_digit_pick(d, Nat.is_lt(d, 10n))

def hex_digit_nat(+x: U32) -> Char:
  hex_digit_fn(Nat.mod(U32.to_nat(x), 16n))

def nibble_digit_lower(+b: U32, hi: Bool) -> Char:
  match hi:
    case True{}:
      hex_digit_nat(U32.shrn(b, 4n))
    case False{}:
      hex_digit_nat(b)

def byte_hex_fn(+b: U32) -> String:
  SCon{nibble_digit_lower(b, True{}), SCon{nibble_digit_lower(b, False{}), SNil{}}}

def hex2(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      byte_hex_fn(h) ++ hex2(t)

def err_str(e: Ss.SubstrateKind) -> String:
  "kind"

def http_fault_str(+f: Ss.HttpRequestFault) -> String:
  Ss.http_fault_str(f)

def binding_str(+b: Ss.CwiBinding) -> String:
  Ss.cwi_binding_str(b)

def error_check_str(+c: Ss.CwiErrorCheck) -> String:
  Ss.error_check_str(c)

def verdict_from_fault(+f: Ss.HttpRequestFault) -> String:
  http_fault_str(f)

def verdict_from_binding(+b: Ss.CwiBinding) -> String:
  binding_str(b)

def verdict_from_error(+c: Ss.CwiErrorCheck) -> String:
  error_check_str(c)

def origin_str(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid"

def http_origin_present(+f: Ss.HttpRequestFault, b: Bool) -> String:
  match f:
    case Ss.FaultOk{}:
      origin_str(b)
    case _:
      "invalid"

def xdm_verdict(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid"

def pick_verdict(+cap: String) -> String:
  match cap:
    case "sub-http-binary-route":
      verdict_from_fault(Ss.http_request_validate(Ss.SubstrateHttpBinary{}, Ss.HttpRequestRecord{"POST", "application/octet-stream", "createAction", True{}}))
    case "sub-http-json-route":
      verdict_from_fault(Ss.http_request_validate(Ss.SubstrateHttpJson{}, Ss.HttpRequestRecord{"POST", "application/json", "createAction", True{}}))
    case "sub-http-unknown-route":
      verdict_from_fault(Ss.http_request_validate(Ss.SubstrateHttpJson{}, Ss.HttpRequestRecord{"POST", "application/json", "notARoute", True{}}))
    case "sub-http-versioned-route":
      verdict_from_fault(Ss.http_request_validate(Ss.SubstrateHttpJson{}, Ss.HttpRequestRecord{"POST", "application/json", "/v1/createAction", True{}}))
    case "sub-http-wrong-content-type":
      verdict_from_fault(Ss.http_request_validate(Ss.SubstrateHttpBinary{}, Ss.HttpRequestRecord{"POST", "application/json", "createAction", True{}}))
    case "sub-http-not-post":
      verdict_from_fault(Ss.http_request_validate(Ss.SubstrateHttpBinary{}, Ss.HttpRequestRecord{"GET", "application/octet-stream", "createAction", True{}}))
    case "sub-http-origin-present":
      http_origin_present(Ss.http_request_validate(Ss.SubstrateHttpBinary{}, Ss.HttpRequestRecord{"POST", "application/octet-stream", "createAction", True{}}), True{})
    case "sub-xdm-invocation-valid":
      xdm_verdict(Ss.xdm_invocation_ok(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}))
    case "sub-xdm-invoke-legacy-call":
      xdm_verdict(Ss.xdm_invocation_ok(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "createCertificate"}))
    case "sub-xdm-binding-ok":
      verdict_from_binding(Ss.binding_decide(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}, Ss.XdmResponse{"CWI", False{}, True{}, "0123456789abcdef", "", "", "", True{}}))
    case "sub-xdm-binding-id-mismatch":
      verdict_from_binding(Ss.binding_decide(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}, Ss.XdmResponse{"CWI", False{}, True{}, "ffffffffffffffff", "", "", "", True{}}))
    case "sub-xdm-binding-echo":
      verdict_from_binding(Ss.binding_decide(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}, Ss.XdmResponse{"CWI", True{}, True{}, "0123456789abcdef", "", "", "", True{}}))
    case "sub-xdm-binding-type-wrong":
      verdict_from_binding(Ss.binding_decide(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}, Ss.XdmResponse{"OTHER", False{}, True{}, "0123456789abcdef", "", "", "", True{}}))
    case "sub-xdm-binding-untrusted":
      verdict_from_binding(Ss.binding_decide(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}, Ss.XdmResponse{"CWI", False{}, False{}, "0123456789abcdef", "", "", "", True{}}))
    case "sub-xdm-binding-exclusive":
      verdict_from_binding(Ss.binding_decide(Ss.XdmRequest{"CWI", True{}, "0123456789abcdef", "getPublicKey"}, Ss.XdmResponse{"CWI", False{}, True{}, "0123456789abcdef", "error", "ERR_PERMISSION_DENIED", "The user has denied permission for computing an HMAC over this data.", True{}}))
    case "sub-window-function-known":
      xdm_verdict(Ss.window_cwi_name_ok("getPublicKey"))
    case "sub-window-legacy-alias":
      xdm_verdict(Ss.window_cwi_name_ok("createCertificate"))
    case "sub-error-form-ok":
      verdict_from_error(Ss.error_check(Ss.CwiErrorRecord{"error", "ERR_PERMISSION_DENIED", "The user has denied permission for computing an HMAC over this data."}))
    case "sub-error-form-missing-description":
      verdict_from_error(Ss.error_check(Ss.CwiErrorRecord{"error", "ERR_PERMISSION_DENIED", ""}))
    case "sub-error-form-bad-status":
      verdict_from_error(Ss.error_check(Ss.CwiErrorRecord{"ok", "ERR_PERMISSION_DENIED", "message"}))
    case _:
      "UNKNOWN-CAPABILITY"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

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
      IO.bind(Unit, Unit, IO.print("usage: substrates_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: substrates_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: substrates_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
