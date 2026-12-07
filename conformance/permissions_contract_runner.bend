import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/permissions.bend as P

# Contract-boundary runner for the permissions decision suite (bsv-plan-cat-permissions).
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

# --- helpers for the byte lists ---

def b_app() -> +List<U32>:
  [97, 112, 112]

def b_not_app() -> +List<U32>:
  [110, 111, 116, 45, 97, 112, 112]

def b_admin_protocol() -> +List<U32>:
  [97, 100, 109, 105, 110, 32, 115, 112, 101, 110, 100]

def b_peer_messaging() -> +List<U32>:
  [112, 101, 101, 114, 45, 109, 101, 115, 115, 97, 103, 105, 110, 103]

def b_secnotes() -> +List<U32>:
  [112, 101, 101, 114, 45, 110, 111, 116, 101, 115]

def b_mybasket() -> +List<U32>:
  [109, 121, 45, 116, 111, 107, 101, 110, 115]

def b_basket_p() -> +List<U32>:
  [112, 32, 99, 111, 108, 111, 114, 32, 97, 115, 115, 101, 116]

def b_cert_type() -> +List<U32>:
  [97, 103, 45, 98, 55, 55]

def rev.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev.go(t, Con{h, acc})

def rev(+xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  rev.go(xs, acc)

# --- constant forms ---

def thirty_two_base.go(+n: Nat, +start: U32, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      rev(acc, Nil{})
    case 1n+p:
      thirty_two_base.go(p, U32.add(start, 1), Con{start, acc})

def thirty_two_base(+start: U32) -> +List<U32>:
  thirty_two_base.go(32n, start, Nil{})

def b_dummy_key() -> +List<U32>:
  Con{2, thirty_two_base(90)}

def b_pact_key() -> +List<U32>:
  Con{3, thirty_two_base(120)}

def protocol_l1_convo() -> P.ProtocolId:
  P.ProtocolId{1, b_secnotes()}

def protocol_l2_pm() -> P.ProtocolId:
  P.ProtocolId{2, b_peer_messaging()}

def protocol_l2_escrow() -> P.ProtocolId:
  P.ProtocolId{2, [101, 115, 99, 114, 111, 119]}

def protocol_admin() -> P.ProtocolId:
  P.ProtocolId{1, b_admin_protocol()}

def cr_self() -> P.Counterparty:
  P.CpSelf{}

def cr_anyone() -> P.Counterparty:
  P.CpAnyone{}

def cr_dummy() -> P.Counterparty:
  P.CpKey{b_dummy_key()}

def cr_pact() -> P.Counterparty:
  P.CpKey{b_pact_key()}

def tokens_app_l2() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}}, Nil{}}

def field_one() -> +List<U32>:
  [1]

def field_two() -> +List<U32>:
  [2]

def field_three() -> +List<U32>:
  [3]

def field_four() -> +List<U32>:
  [4]

def ask_cert_fields_subset(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.CertificateRequest{b_cert_type(), b_dummy_key(), Con{field_one(), Con{field_two(), Nil{}}}}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_cert_fields_extra(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.CertificateRequest{b_cert_type(), b_dummy_key(), Con{field_one(), Con{field_two(), Con{field_four(), Nil{}}}}}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def tokens_cert_fields_abc() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.CertificateFieldsToken{b_cert_type(), b_dummy_key(), Con{field_one(), Con{field_two(), Con{field_three(), Nil{}}}}}}, Nil{}}

def tokens_cert_fields_cba() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.CertificateFieldsToken{b_cert_type(), b_dummy_key(), Con{field_three(), Con{field_two(), Con{field_one(), Nil{}}}}}}, Nil{}}

def tokens_cert_fields_wrong_verifier() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.CertificateFieldsToken{b_cert_type(), b_pact_key(), Con{field_one(), Con{field_two(), Con{field_three(), Nil{}}}}}}, Nil{}}

def tokens_cert_legacy() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.CertificateToken{b_cert_type(), b_dummy_key()}}, Nil{}}

def tokens_app_pact_full() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}},
      Con{P.Token{b_app(), 0n, P.ProtocolToken{2, [101, 115, 99, 114, 111, 119], cr_pact()}}, Nil{}}}

def tokens_basket_app() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.BasketToken{b_mybasket()}}, Nil{}}

def tokens_app_expired() -> +List<P.Token>:
  Con{P.Token{b_app(), 1000n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}}, Nil{}}

def tokens_app_never() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}}, Nil{}}

def tokens_app_equal_now() -> +List<P.Token>:
  Con{P.Token{b_app(), 2000n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}}, Nil{}}

def tokens_other_originator() -> +List<P.Token>:
  Con{P.Token{b_not_app(), 0n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}}, Nil{}}

def tokens_prefix_originator() -> +List<P.Token>:
  Con{P.Token{[97, 112], 0n, P.ProtocolToken{2, b_peer_messaging(), cr_pact()}}, Nil{}}

def tokens_prefix_basket() -> +List<P.Token>:
  Con{P.Token{b_app(), 0n, P.BasketToken{[109, 121, 45, 116, 111, 107, 101, 110]}}, Nil{}}

def ask_ok_self(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l1_convo(), cr_self()}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_admin(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, True{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_pact_with_token(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_pact_no_token(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_pact_whitelist(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n,
             Con{P.WhitelistEntry{cr_pact(), b_peer_messaging()}, Nil{}},
             Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_pact_deny(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.PactDeny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_reserved_admin(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_admin(), cr_self()}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_reserved_basket(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.BasketRequest{b_basket_p()}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_basket_token(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.BasketRequest{b_mybasket()}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_basket_missing(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.BasketRequest{b_mybasket()}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_cert_missing(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.CertificateRequest{b_cert_type(), b_dummy_key(), Con{[1, 2, 3], Nil{}}}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_spending_disabled(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l1_convo(), cr_self()}, P.AllowAny{}, False{}, True{}, tokens, 2000n, Nil{}, Nil{}}

def ask_spending_missing(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.SpendingRequest{U64.U64{100000, 0}}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_l1_missing(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l1_convo(), cr_self()}, P.AllowAny{}, False{}, False{}, tokens, 2000n, Nil{}, Nil{}}

def ask_expired_token(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_equal_now_token(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_never_token(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_wrong_originator(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def ask_pact_all_matched(+tokens: +List<P.Token>) -> P.AskInput:
  P.AskInput{b_app(), P.ProtocolRequest{protocol_l2_pm(), cr_pact()}, P.RequirePact{}, False{}, False{}, tokens, 2000n, Nil{}, Con{protocol_l2_pm(), Con{protocol_l2_escrow(), Nil{}}}}

def port_str(+p: P.PermissionPortAvailability) -> String:
  match p:
    case P.PermissionUnavailable{}:
      "unavailable"
    case P.PermissionAvailable{}:
      "available"

def decision_str(+d: P.Decision) -> String:
  match d:
    case P.Granted{reason}:
      "granted:" ++ reason
    case P.Denied{reason}:
      "denied:" ++ reason
    case P.PromptNeeded{reason}:
      "prompt-needed:" ++ reason

def decide_str(+ask: P.AskInput) -> String:
  decision_str(P.decide(ask))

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
    case "prm-granted-admin":
      decide_str(ask_admin(Nil{}))
    case "prm-granted-token":
      decide_str(ask_pact_with_token(tokens_app_l2()))
    case "prm-granted-whitelisted":
      decide_str(ask_pact_whitelist(Nil{}))
    case "prm-granted-policy-off":
      decide_str(ask_spending_disabled(Nil{}))
    case "prm-granted-basket-token":
      decide_str(ask_basket_token(tokens_basket_app()))
    case "prm-granted-pact-all-matched":
      decide_str(ask_pact_all_matched(tokens_app_pact_full()))
    case "prm-denied-reserved-admin":
      decide_str(ask_reserved_admin(Nil{}))
    case "prm-denied-reserved-prefix":
      decide_str(ask_reserved_basket(tokens_app_l2()))
    case "prm-denied-pact-deny":
      decide_str(ask_pact_deny(tokens_app_l2()))
    case "prm-prompt-pact-needed":
      decide_str(ask_pact_no_token(Nil{}))
    case "prm-prompt-individual":
      decide_str(ask_l1_missing(Nil{}))
    case "prm-prompt-grouped-missing":
      decide_str(ask_spending_missing(Nil{}))
    case "prm-prompt-basket-missing":
      decide_str(ask_basket_missing(Nil{}))
    case "prm-prompt-cert-missing":
      decide_str(ask_cert_missing(Nil{}))
    case "prm-cert-fields-subset-grant":
      decide_str(ask_cert_fields_subset(tokens_cert_fields_abc()))
    case "prm-cert-fields-reordered-grant":
      decide_str(ask_cert_fields_subset(tokens_cert_fields_cba()))
    case "prm-cert-fields-extra-field":
      decide_str(ask_cert_fields_extra(tokens_cert_fields_abc()))
    case "prm-cert-fields-wrong-verifier":
      decide_str(ask_cert_fields_subset(tokens_cert_fields_wrong_verifier()))
    case "prm-cert-legacy-missing-scope":
      decide_str(ask_cert_fields_subset(tokens_cert_legacy()))
    case "prm-token-expired":
      decide_str(ask_expired_token(tokens_app_expired()))
    case "prm-token-never-expiry":
      decide_str(ask_never_token(tokens_app_never()))
    case "prm-token-expiry-equals-now":
      decide_str(ask_equal_now_token(tokens_app_equal_now()))
    case "prm-token-wrong-originator":
      decide_str(ask_wrong_originator(tokens_other_originator()))
    case "prm-token-prefix-originator":
      decide_str(ask_wrong_originator(tokens_prefix_originator()))
    case "prm-basket-prefix-token":
      decide_str(ask_basket_token(tokens_prefix_basket()))
    case "prm-protocol-granted-level1":
      decide_str(ask_l1_missing(Nil{}))
    case "prm-port-admin-basket-unavailable":
      port_str(P.admin_basket_availability())
    case "prm-port-manifest-unavailable":
      port_str(P.manifest_fetch_availability())
    case "prm-port-pact-write-unavailable":
      port_str(P.pact_write_availability())
    case "prm-port-prompt-unavailable":
      port_str(P.prompt_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: permissions_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: permissions_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
