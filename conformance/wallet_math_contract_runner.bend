import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/wallet_math.bend as Wm

# Contract-boundary runner for the wallet-math suite (bsv-plan-cat-wallet-math).
# Fixtures carry the capability id of one fixture line |capability|value|<expected>.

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

# --- pinned points

def p_valid() -> +List<U32>:
  Con{3, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]}

# BRC-229 vector 5: x=5 gives a nonresidue; x is smaller than p.
def point_with_x_tail(last: U32) -> +List<U32>:
  [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]

def p_short() -> +List<U32>:
  Con{3, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]}

def p_bad_prefix() -> +List<U32>:
  Con{4, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]}

def p_all_ff() -> +List<U32>:
  Con{2, [255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]}

def key_id(+bs: +List<U32>) -> +List<U32>:
  bs

def ecpm_req_with_method(op: String, point: +List<U32>, identity_key: Bool, for_self: Bool, privileged: Bool, reason: Maybe<&2, +List<U32>>, method: String) -> Wm.EcpmRequest:
  Wm.EcpmReq{method, 1, op, point, [1, 2, 3, 4, 5], Wm.SelfPeer{}, privileged, reason, "mental poker deal", identity_key, for_self}

def rabin_req(op: String, bits: U32, method: String, privileged: Bool, reason: Maybe<&2, +List<U32>>, plaintext: +List<U32>) -> Wm.RabinRequest:
  Wm.RabinReq{method, 1, op, bits, plaintext, [1, 2, 3, 4, 5], Wm.SelfPeer{}, privileged, reason, "mental poker deal"}

def err_str(e: Wm.WalletMathError) -> String:
  match e:
    case Wm.MethodMismatch{}:
      "MethodMismatch"
    case Wm.BadOperation{}:
      "BadOperation"
    case Wm.BadBits{}:
      "BadBits"
    case Wm.BadLogicalId{}:
      "BadLogicalId"
    case Wm.BadKeyId{}:
      "BadKeyId"
    case Wm.BadPlaintext{}:
      "BadPlaintext"
    case Wm.BadPointWidth{}:
      "BadPointWidth"
    case Wm.BadPointPrefix{}:
      "BadPointPrefix"
    case Wm.BadSecurityLevel{}:
      "BadSecurityLevel"
    case Wm.BadPointEncoding{}:
      "BadPointEncoding"
    case Wm.BadPointXRange{}:
      "BadPointXRange"
    case Wm.BadCounterparty{}:
      "BadCounterparty"
    case Wm.BadPrivilegedReason{}:
      "BadPrivilegedReason"
    case Wm.ReservedNamespace{}:
      "ReservedNamespace"

def ok_str(r: Result<&2, &2, Wm.WalletMathError, Wm.WalletMathOk>) -> String:
  match r:
    case Done{o}:
      match o:
        case Wm.RabinOk{}:
          "ok"
        case Wm.EcpmOk{}:
          "ok"
    case Fail{e}:
      err_str(e)

def port_str(+p: Wm.WalletMathPort) -> String:
  match p:
    case Wm.WalletMathUnavailable{}:
      "unavailable"
    case Wm.WalletMathAvailable{}:
      "available"

def tag_str(b: Bool) -> String:
  match b:
    case True{}:
      "ok"
    case False{}:
      "rejected"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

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

def ecpm_req(op: String, point: +List<U32>, identity_key: Bool, for_self: Bool, privileged: Bool, reason: Maybe<&2, +List<U32>>) -> Wm.EcpmRequest:
  ecpm_req_with_method(op, point, identity_key, for_self, privileged, reason, "getPublicKey")

# BRC-229 conformance vectors. All roots below are public test data.
def vector_base() -> +List<U32>:
  [2, 47, 139, 222, 77, 26, 7, 32, 147, 85, 180, 167, 37, 10, 92, 81, 40, 232, 139, 132, 189, 220, 97, 154, 183, 203, 168, 213, 105, 178, 64, 239, 228]

def vector_masked() -> +List<U32>:
  [2, 52, 20, 255, 168, 51, 203, 137, 171, 140, 221, 99, 25, 152, 146, 29, 106, 123, 5, 183, 121, 49, 208, 197, 12, 128, 116, 3, 36, 223, 108, 228, 242]

def vector_peer() -> +List<U32>:
  [2, 249, 48, 138, 1, 146, 88, 195, 16, 73, 52, 79, 133, 248, 157, 82, 41, 181, 49, 200, 69, 131, 111, 153, 176, 134, 1, 241, 19, 188, 224, 54, 249]

def vector_root(last: U32, label: Wm.PermissionLabel) -> Wm.EcpmRoot:
  Wm.AuthorizedRoot{label, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]}

def vector_request(op: String, point: +List<U32>, cp: Wm.Counterparty, privileged: Bool) -> Wm.EcpmRequest:
  Wm.EcpmReq{"getPublicKey", 2, op, point, Wm.string_bytes("deck mask 1"), cp, privileged, Some{Wm.string_bytes("test access")}, "mental poker deal", False{}, False{}}

def point_hex(bs: +List<U32>) -> String:
  match bs:
    case Nil{}: ""
    case h <> t: Bytes.byte_hex(h) ++ point_hex(t)

def vector_output(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> String:
  match r:
    case Done{point}: point_hex(point)
    case Fail{Common.MissingDependency{_}}: "MissingDependency"
    case Fail{Common.Invalid{_}}: "Invalid"
    case Fail{_}: "unexpected error"

def vector_apply(point: +List<U32>, last: U32) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  Wm.execute_ecpm(vector_request("apply", point, Wm.SelfPeer{}, False{}), vector_root(last, Wm.Ordinary{}))

def vector_apply_again(r: Result<&2, &2, Common.Diagnostic, +List<U32>>, last: U32) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{point}: vector_apply(point, last)
    case Fail{err}: Fail{err}

def pick_verdict(+cap: String) -> String:
  match cap:
    case "rabin-ok":
      ok_str(Wm.rabin_request_ok(rabin_req("key", 2048, "encrypt", False{}, None{}, Nil{})))
    case "rabin-sign-ok":
      ok_str(Wm.rabin_request_ok(rabin_req("sign", 4096, "encrypt", False{}, None{}, Con{1, Con{2, Con{3, Nil{}}}})))
    case "rabin-rej-method":
      ok_str(Wm.rabin_request_ok(rabin_req("key", 2048, "getPublicKey", False{}, None{}, Nil{})))
    case "rabin-rej-operation":
      ok_str(Wm.rabin_request_ok(rabin_req("roast", 2048, "encrypt", False{}, None{}, Nil{})))
    case "rabin-rej-bits":
      ok_str(Wm.rabin_request_ok(rabin_req("key", 1024, "encrypt", False{}, None{}, Nil{})))
    case "rabin-rej-key-plaintext":
      ok_str(Wm.rabin_request_ok(rabin_req("key", 2048, "encrypt", False{}, None{}, Con{0, Nil{}})))
    case "rabin-rej-privileged-no-reason":
      ok_str(Wm.rabin_request_ok(rabin_req("sign", 3072, "encrypt", True{}, None{}, Con{1, Con{2, Nil{}}})))
    case "rabin-rej-privileged-reason-short":
      ok_str(Wm.rabin_request_ok(rabin_req("sign", 3072, "encrypt", True{}, Some{[1, 2, 3, 4]}, Con{1, Con{2, Nil{}}})))
    case "ecpm-ok":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", p_valid(), False{}, False{}, False{}, None{})))
    case "ecpm-remove-ok":
      ok_str(Wm.ecpm_request_ok(ecpm_req("remove", p_valid(), False{}, False{}, False{}, None{})))
    case "ecpm-rej-method":
      ok_str(Wm.ecpm_request_ok(ecpm_req_with_method("apply", p_valid(), False{}, False{}, False{}, None{}, "encrypt")))
    case "ecpm-rej-operation":
      ok_str(Wm.ecpm_request_ok(ecpm_req("boost", p_valid(), False{}, False{}, False{}, None{})))
    case "ecpm-rej-point-width":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", p_short(), False{}, False{}, False{}, None{})))
    case "ecpm-rej-point-prefix":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", p_bad_prefix(), False{}, False{}, False{}, None{})))
    case "ecpm-rej-point-x":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", p_all_ff(), False{}, False{}, False{}, None{})))
    case "ecpm-rej-nonresidue":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", point_with_x_tail(5), False{}, False{}, False{}, None{})))
    case "ecpm-rej-nonbyte":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", point_with_x_tail(256), False{}, False{}, False{}, None{})))
    case "ecpm-rej-peer-nonresidue":
      ok_str(Wm.ecpm_request_ok(Wm.EcpmReq{"getPublicKey", 2, "apply", p_valid(), [65], Wm.KeyPeer{point_with_x_tail(5)}, False{}, None{}, "mental poker deal", False{}, False{}}))
    case "rabin-rej-peer-nonresidue":
      ok_str(Wm.rabin_request_ok(Wm.RabinReq{"encrypt", 2, "key", 2048, Nil{}, [65], Wm.KeyPeer{point_with_x_tail(5)}, False{}, None{}, "mental poker deal"}))
    case "rabin-rej-key-byte":
      ok_str(Wm.rabin_request_ok(Wm.RabinReq{"encrypt", 2, "key", 2048, Nil{}, [256], Wm.SelfPeer{}, False{}, None{}, "mental poker deal"}))
    case "ecpm-rej-key-utf8":
      ok_str(Wm.ecpm_request_ok(Wm.EcpmReq{"getPublicKey", 2, "apply", p_valid(), [192, 128], Wm.AnyonePeer{}, False{}, None{}, "mental poker deal", False{}, False{}}))
    case "rabin-rej-reason-byte":
      ok_str(Wm.rabin_request_ok(rabin_req("key", 2048, "encrypt", True{}, Some{[65, 65, 65, 65, 256]}, Nil{})))
    case "ecpm-rej-identity-key":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", p_valid(), True{}, False{}, False{}, None{})))
    case "ecpm-rej-for-self":
      ok_str(Wm.ecpm_request_ok(ecpm_req("apply", p_valid(), False{}, True{}, False{}, None{})))
    case "reserved-rabin-tag":
      tag_str(Wm.reserved_math_tag_ok("p rabin keys"))
    case "rabin-arithmetic-unavailable":
      port_str(Wm.rabin_arithmetic_availability())
    case "ecpm-vector-apply":
      vector_output(vector_apply(vector_base(), 2))
    case "ecpm-vector-remove":
      vector_output(Wm.execute_ecpm(vector_request("remove", vector_masked(), Wm.SelfPeer{}, False{}), vector_root(2, Wm.Ordinary{})))
    case "ecpm-vector-a-then-b":
      vector_output(vector_apply_again(vector_apply(vector_base(), 2), 3))
    case "ecpm-vector-b-then-a":
      vector_output(vector_apply_again(vector_apply(vector_base(), 3), 2))
    case "ecpm-vector-explicit-peer":
      vector_output(Wm.execute_ecpm(vector_request("apply", vector_base(), Wm.KeyPeer{vector_peer()}, False{}), vector_root(2, Wm.Ordinary{})))
    case "ecpm-privileged-root":
      vector_output(Wm.execute_ecpm(vector_request("apply", vector_base(), Wm.SelfPeer{}, True{}), vector_root(3, Wm.Privileged{})))
    case "ecpm-privileged-no-root":
      vector_output(Wm.execute_ecpm(vector_request("apply", vector_base(), Wm.SelfPeer{}, True{}), Wm.NoAuthorizedRoot{}))
    case "ecpm-privileged-wrong-label":
      vector_output(Wm.execute_ecpm(vector_request("apply", vector_base(), Wm.SelfPeer{}, True{}), vector_root(2, Wm.Ordinary{})))
    case "ecpm-ordinary-wrong-label":
      vector_output(Wm.execute_ecpm(vector_request("apply", vector_base(), Wm.SelfPeer{}, False{}), vector_root(2, Wm.Privileged{})))
    case "ecpm-rej-level":
      ok_str(Wm.ecpm_request_ok(Wm.EcpmReq{"getPublicKey", 3, "apply", vector_base(), [65], Wm.SelfPeer{}, False{}, None{}, "mental poker deal", False{}, False{}}))
    case "ecpm-zero-root":
      vector_output(vector_apply(vector_base(), 0))
    case "ecpm-arithmetic-available":
      port_str(Wm.ecpm_arithmetic_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: wallet_math_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: wallet_math_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: wallet_math_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
