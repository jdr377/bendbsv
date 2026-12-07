import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/auth.bend as Auth

# Contract-boundary runner for the auth transcript suites
# (bsv-plan-cat-auth).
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

def nib_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib(+n: U32) -> Char:
  nib_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      hex_str_go(t, acc ++ SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.mod(b, 16)), SNil{}}})

def byte_str(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def bytes_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> t:
      bytes_to_string_go(t, acc ++ SCon{Chr{b}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string_go(bs, SNil{})

def result_tag(e: Auth.AuthError) -> String:
  match e:
    case Auth.BadVersion{}:
      "BadVersion"
    case Auth.BadMessageType{}:
      "BadMessageType"
    case Auth.BadIdentityKey{}:
      "BadIdentityKey"
    case Auth.BadNonce{}:
      "BadNonce"
    case Auth.BadSignature{}:
      "BadSignature"
    case Auth.BadEcho{}:
      "BadEcho"
    case Auth.BadAction{}:
      "BadAction"
    case Auth.BadExpiresAt{}:
      "BadExpiresAt"
    case Auth.BadProof{}:
      "BadProof"
    case Auth.BadNonceBytes{}:
      "BadNonceBytes"
    case Auth.BadRequestId{}:
      "BadRequestId"
    case Auth.BadMethod{}:
      "BadMethod"
    case Auth.BadPath{}:
      "BadPath"
    case Auth.BadQuery{}:
      "BadQuery"
    case Auth.BadHeader{}:
      "BadHeader"
    case Auth.BadStatus{}:
      "BadStatus"
    case Auth.BadPairwise{}:
      "BadPairwise"
    case Auth.BadDomain{}:
      "BadDomain"
    case Auth.NotFresh{}:
      "NotFresh"
    case Auth.Replay{}:
      "Replay"
    case Auth.MissingDependency{}:
      "MissingDependency"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def join_rest(+t: +List<Auth.AuthHeader>) -> String:
  match t:
    case Nil{}:
      SNil{}
    case +h <> t2:
      match h:
        case Auth.AuthHeader{name, value}:
          SCon{Chr{44}, SNil{}} ++ bytes_to_string(name) ++ join_rest(t2)

def join_names(+hs: +List<Auth.AuthHeader>) -> String:
  match hs:
    case Nil{}:
      SNil{}
    case +h <> t:
      match h:
        case Auth.AuthHeader{name, value}:
          bytes_to_string(name) ++ join_rest(t)

def user_identity() -> +List<U32>:
  [3, 222, 253, 234, 76, 219, 103, 119, 80, 164, 32, 254, 232, 7, 234, 207, 33, 235, 152, 152, 174, 121, 185, 118, 135, 102, 228, 250, 160, 74, 45, 74, 52]

def site_key() -> +List<U32>:
  [3, 27, 230, 138, 90, 2, 143, 38, 1, 208, 232, 13, 70, 140, 52, 75, 163, 49, 214, 17, 185, 108, 53, 139, 96, 50, 232, 180, 218, 5, 71, 252, 17]

def client_nonce() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def peer_nonce() -> +List<U32>:
  [33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64]

def bad_echo_nonce() -> +List<U32>:
  [224, 57, 147, 9, 85, 71, 57, 70, 129, 81, 88, 108, 80, 123, 249, 241, 10, 247, 222, 162, 184, 149, 247, 226, 210, 108, 177, 82, 148, 211, 216, 91]

def uncompressed_resp() -> +List<U32>:
  [4, 222, 253, 234, 76, 219, 103, 119, 80, 164, 32, 254, 232, 7, 234, 207, 33, 235, 152, 152, 174, 121, 185, 118, 135, 102, 228, 250, 160, 74, 45, 74, 52]

def sig_der() -> +List<U32>:
  [48, 69, 2, 33, 0, 174, 36, 239, 162, 217, 156, 167, 71, 195, 244, 69, 202, 118, 22, 117, 190, 152, 13, 163, 121, 157, 217, 121, 171, 132, 90, 46, 49, 98, 198, 188, 143, 2, 32, 75, 249, 53, 67, 81, 31, 150, 103, 133, 15, 100, 93, 252, 178, 151, 191, 138, 20, 65, 118, 247, 2, 150, 29, 242, 227, 205, 18, 18, 9, 233, 190]

def version_ok() -> +List<U32>:
  [48, 46, 49]

def empty_version() -> +List<U32>:
  Nil{}

def action_login() -> +List<U32>:
  [108, 111, 103, 105, 110]

def action_lf() -> +List<U32>:
  [104, 10]

def expires_at_digits() -> +List<U32>:
  [50, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48]

def expires_at_leading_zero() -> +List<U32>:
  [48, 50, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48]

def expires_at_far_future() -> +List<U32>:
  [50, 48, 48, 53, 54, 51, 52, 48, 48, 48, 48, 48, 48]

def stale_digits() -> +List<U32>:
  [57, 57]

def bad_b64() -> +List<U32>:
  [33, 64, 35, 36]

def identity_key_hex() -> +List<U32>:
  [48, 51, 100, 101, 102, 100, 101, 97, 52, 99, 100, 98, 54, 55, 55, 55, 53, 48, 97, 52, 50, 48, 102, 101, 101, 56, 48, 55, 101, 97, 99, 102, 50, 49, 101, 98, 57, 56, 57, 56, 97, 101, 55, 57, 98, 57, 55, 54, 56, 55, 54, 54, 101, 52, 102, 97, 97, 48, 52, 97, 50, 100, 52, 97, 51, 52]

def nonce_b64() -> +List<U32>:
  [65, 81, 73, 68, 66, 65, 85, 71, 66, 119, 103, 74, 67, 103, 115, 77, 68, 81, 52, 80, 69, 66, 69, 83, 69, 120, 81, 86, 70, 104, 99, 89, 71, 82, 111, 98, 72, 66, 48, 101, 72, 121, 65, 61]

def now_u64() -> U64.U64:
  U64.U64{2840197360, 465}

def window_u64() -> U64.U64:
  U64.U64{120000, 0}

def skew_u64() -> U64.U64:
  U64.U64{30000, 0}

def far_now_u64() -> U64.U64:
  U64.U64{3670389760, 440}

def payload_bytes() -> +List<U32>:
  [97, 61, 49, 38, 98, 61, 50]

def seen_nonces() -> +List<+List<U32>>:
  Con{client_nonce(), Nil{}}

def headers_all() -> +List<Auth.AuthHeader>:
  Con{Auth.AuthHeader{[97, 117, 116, 104, 111, 114, 105, 122, 97, 116, 105, 111, 110], [66, 101, 97, 114, 101, 114, 32, 97, 98, 99]},
  Con{Auth.AuthHeader{[99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101], [97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 106, 115, 111, 110]},
  Con{Auth.AuthHeader{[120, 45, 98, 115, 118, 45, 112, 97, 121, 109, 101, 110, 116], [48, 48, 98, 101, 101, 102]},
  Con{Auth.AuthHeader{[120, 45, 98, 115, 118, 45, 97, 117, 116, 104, 45, 115, 105, 103, 110, 97, 116, 117, 114, 101], [100, 101, 97, 100, 98, 101, 101, 102]},
  Con{Auth.AuthHeader{[97, 99, 99, 101, 112, 116, 101, 120, 116], [116, 101, 120, 116, 47, 104, 116, 109, 108]},
  Con{Auth.AuthHeader{[120, 45, 99, 117, 115, 116, 111, 109], [118, 97, 108, 117, 101]},
  Con{Auth.AuthHeader{[120, 45, 98, 115, 118, 45, 114, 101, 113, 117, 101, 115, 116, 45, 105, 100], [97, 98, 99]},
  Nil{}}}}}}}}

def headers_payment_only() -> +List<Auth.AuthHeader>:
  Con{Auth.AuthHeader{[120, 45, 98, 115, 118, 45, 112, 97, 121, 109, 101, 110, 116], [48, 48, 98, 101, 101, 102]}, Nil{}}

def proof_data() -> Auth.ProofData:
  Auth.ProofData{action_login(), identity_key_hex(), expires_at_digits(), nonce_b64()}

def proof_data_far() -> Auth.ProofData:
  Auth.ProofData{action_login(), identity_key_hex(), expires_at_far_future(), nonce_b64()}

def u64_from_nat_lo(n: Nat) -> U64.U64:
  U64.U64{U32.from_nat(n), 0}

def run_proof_res(r: Result<&2, &2, Auth.AuthError, Auth.ProofData>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_unit_res(r: Result<&2, &2, Auth.AuthError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_req_res(r: Result<&2, &2, Auth.AuthError, Auth.InitialRequest>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_resp_res(r: Result<&2, &2, Auth.AuthError, Auth.InitialResponse>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_sess_res(r: Result<&2, &2, Auth.AuthError, Auth.PendingSession>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_status_res(r: Result<&2, &2, Auth.AuthError, Auth.HttpResponseAuth>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_maybe_hex(r: Maybe<&2, +List<U32>>) -> String:
  match r:
    case Some{bs}:
      byte_str(bs)
    case None{}:
      "BadVersion"

def msg_go(+b: +List<U32>, +m: Maybe<&2, Auth.AuthMessageType>) -> String:
  match m:
    case Some{+msg}:
      match msg:
        case Auth.InitialRequestType{}:
          "InitialRequest"
        case Auth.InitialResponseType{}:
          "InitialResponse"
        case Auth.CertificateRequestType{}:
          "CertificateRequest"
        case Auth.CertificateResponseType{}:
          "CertificateResponse"
        case Auth.GeneralType{}:
          "General"
    case None{}:
      "BadMessageType"

def run_message_type(+b: +List<U32>) -> String:
  msg_go(b, Auth.message_type(b))



def port_go(m: Auth.AuthPortAvailability) -> String:
  match m:
    case Auth.Unavailable{}:
      "Unavailable"
    case Auth.Available{}:
      "Available"


def pairwise_flags_go(r: Result<&2, &2, Auth.AuthError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def case_pairwise_flags(+pairwise: Bool, +identity_key: Bool, +privileged: Bool) -> String:
  pairwise_flags_go(Auth.pairwise_flags_ok(Auth.PairwiseFlags{pairwise, identity_key, privileged}))

def tofu_go(r: Result<&2, &2, Auth.AuthError, Auth.PairwiseBinding>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def case_tofu_ok() -> String:
  tofu_go(Auth.pairwise_binding_ok([115, 104, 111, 112, 46, 101, 120, 97, 109, 112, 108, 101], site_key()))

def case_tofu_bad_domain() -> String:
  tofu_go(Auth.pairwise_binding_ok([115, 104, 111, 112, 32, 108, 99], site_key()))

def case_tofu_bad_key() -> String:
  tofu_go(Auth.pairwise_binding_ok([115, 104, 111, 112], [1, 2, 3]))


def pick_verdicts(+cap: String) -> String:
  match cap:
    case "auth-initial-request":
      run_req_res(Auth.initial_request(version_ok(), user_identity(), client_nonce()))
    case "auth-initial-response-echo":
      run_sess_res(Auth.advance_session(
        Auth.PendingSession{user_identity(), client_nonce(), Nil{}},
        Auth.InitialResponse{version_ok(), user_identity(), peer_nonce(), client_nonce(), sig_der()}))
    case "auth-response-echo-mismatch":
      run_sess_res(Auth.advance_session(
        Auth.PendingSession{user_identity(), client_nonce(), Nil{}},
        Auth.InitialResponse{version_ok(), user_identity(), peer_nonce(), bad_echo_nonce(), sig_der()}))
    case "auth-response-wrong-version":
      run_req_res(Auth.initial_request(empty_version(), user_identity(), client_nonce()))
    case "auth-response-bad-identity-key":
      run_resp_res(Auth.initial_response(version_ok(), uncompressed_resp(), peer_nonce(), client_nonce(), sig_der()))
    case "auth-response-bad-signature-presence-empty":
      run_resp_res(Auth.initial_response(version_ok(), user_identity(), peer_nonce(), client_nonce(), Nil{}))
    case "auth-proof-data-ok":
      run_proof_res(Auth.proof_data_ok(action_login(), identity_key_hex(), expires_at_digits(), nonce_b64()))
    case "auth-proof-bad-action-lf":
      run_proof_res(Auth.proof_data_ok(action_lf(), identity_key_hex(), expires_at_digits(), nonce_b64()))
    case "auth-proof-bad-identity-key":
      run_proof_res(Auth.proof_data_ok(action_login(), [1, 2, 3], expires_at_digits(), nonce_b64()))
    case "auth-proof-bad-expires-at-leading-zero":
      run_proof_res(Auth.proof_data_ok(action_login(), identity_key_hex(), expires_at_leading_zero(), nonce_b64()))
    case "auth-proof-bad-nonce-base64":
      run_proof_res(Auth.proof_data_ok(action_login(), identity_key_hex(), expires_at_digits(), bad_b64()))
    case "auth-proof-canonical":
      byte_str(Auth.proof_canonical_bytes(proof_data(), False{}, Nil{}))
    case "auth-proof-canonical-payload":
      byte_str(Auth.proof_canonical_bytes(proof_data(), True{}, payload_bytes()))
    case "auth-proof-fresh-ok":
      run_unit_res(Auth.proof_fresh(now_u64(), window_u64(), skew_u64(), proof_data()))
    case "auth-proof-fresh-stale":
      run_unit_res(Auth.proof_fresh(window_u64(), window_u64(), skew_u64(), proof_data()))
    case "auth-proof-fresh-far-future":
      run_unit_res(Auth.proof_fresh(far_now_u64(), window_u64(), skew_u64(), proof_data_far()))
    case "auth-proof-replay":
      run_unit_res(Auth.proof_single_use(client_nonce(), seen_nonces()))
    case "auth-proof-single-use-ok":
      run_unit_res(Auth.proof_single_use(peer_nonce(), seen_nonces()))
    case "auth-headers-client-side":
      join_names(Auth.http_included_headers(headers_all(), False{}))
    case "auth-headers-server-side":
      join_names(Auth.http_included_headers(headers_all(), True{}))
    case "auth-headers-only-x-bsv-payment":
      join_names(Auth.http_included_headers(headers_payment_only(), True{}))
    case "auth-http-signing-path-default":
      byte_str(Auth.http_signing_path(Nil{}))
    case "auth-http-status-ok-200":
      run_status_res(Auth.http_response_ok(client_nonce(), 200, headers_payment_only(), None{}))
    case "auth-http-status-bad-99":
      run_status_res(Auth.http_response_ok(client_nonce(), 99, headers_payment_only(), None{}))
    case "auth-pairwise-invoice-ok":
      run_maybe_hex(Auth.pairwise_invoice(site_key(), [49]))
    case "auth-pairwise-invoice-bad-version-zero":
      run_maybe_hex(Auth.pairwise_invoice(site_key(), [48]))
    case "auth-pairwise-invoice-bad-version-leading-zero":
      run_maybe_hex(Auth.pairwise_invoice(site_key(), [48, 49]))
    case "auth-pairwise-flags-reject-identity-key":
      case_pairwise_flags(True{}, True{}, False{})
    case "auth-pairwise-flags-reject-privileged":
      case_pairwise_flags(True{}, False{}, True{})
    case "auth-pairwise-flags-ok":
      case_pairwise_flags(True{}, False{}, False{})
    case "auth-tofu-binding-ok":
      case_tofu_ok()
    case "auth-tofu-binding-bad-domain":
      case_tofu_bad_domain()
    case "auth-tofu-binding-bad-site-key":
      case_tofu_bad_key()
    case "auth-message-type-parse":
      run_message_type([105, 110, 105, 116, 105, 97, 108, 82, 101, 113, 117, 101, 115, 116])
    case "auth-message-type-parse-general":
      run_message_type([103, 101, 110, 101, 114, 97, 108])
    case "auth-message-type-parse-unknown":
      run_message_type([108, 97, 116, 101, 114, 97, 108])
    case "auth-port-unavailable-proof-signing":
      port_go(Auth.proof_signing_availability())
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
                  expect_value(id, pick_verdicts(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def bool_eq(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}:
      match b:
        case True{}:
          True{}
        case False{}:
          False{}
    case False{}:
      match b:
        case True{}:
          False{}
        case False{}:
          True{}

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
      IO.bind(Unit, Unit, IO.print("usage: auth_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: auth_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
