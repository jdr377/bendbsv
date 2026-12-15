import Base
import ../pkgs/protocols/modules.bend as Modulos
import ../pkgs/protocols/permissions.bend as Perms
import ../pkgs/wallet/permissions.bend as W
import ../pkgs/wallet/method_types.bend as Methods
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the wallet permissions suite (bsv-plan-wallet-permissions).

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

def app_originator() -> +List<U32>:
  [97, 112, 112]

def other_originator() -> +List<U32>:
  [99, 111, 110, 118, 111, 110, 111, 114, 46, 101, 120, 97, 109, 112, 108, 101]

def cert_type() -> +List<U32>:
  [97, 103, 45, 98, 55, 55]

def dummy_key() -> +List<U32>:
  [2, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64]

def other_key() -> +List<U32>:
  [3, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64]

def convo_name() -> +List<U32>:
  [67, 111, 110, 118, 111]

def hello_world() -> +List<U32>:
  [72, 101, 108, 108, 111, 32, 87, 111, 114, 108, 100]

def my_basket() -> +List<U32>:
  [109, 121, 98, 97, 115, 107, 101, 116]

def grant_token(+scope: Perms.TokenScope) -> W.WalletGrant:
  W.WalletGrant{Perms.Token{app_originator(), 0n, scope}, False{}}

def revoked_grant_token(+scope: Perms.TokenScope) -> W.WalletGrant:
  W.WalletGrant{Perms.Token{app_originator(), 0n, scope}, True{}}

def convo_l1() -> Perms.ProtocolId:
  Perms.ProtocolId{1, convo_name()}

def convo_l2() -> Perms.ProtocolId:
  Perms.ProtocolId{2, convo_name()}

def hello_l0() -> Perms.ProtocolId:
  Perms.ProtocolId{0, hello_world()}

def convo_l1_grant() -> +List<W.WalletGrant>:
  Con{grant_token(Perms.ProtocolToken{1, convo_name(), Perms.CpAnyone{}}), Nil{}}

def convo_l2_self_grant() -> +List<W.WalletGrant>:
  Con{grant_token(Perms.ProtocolToken{2, convo_name(), Perms.CpSelf{}}), Nil{}}

def other_app_l2_grant() -> +List<W.WalletGrant>:
  Con{W.WalletGrant{Perms.Token{other_originator(), 0n, Perms.ProtocolToken{2, convo_name(), Perms.CpKey{other_key()}}}, False{}}, Nil{}}

def other_app_l1_grant() -> +List<W.WalletGrant>:
  Con{W.WalletGrant{Perms.Token{other_originator(), 0n, Perms.ProtocolToken{1, convo_name(), Perms.CpAnyone{}}}, False{}}, Nil{}}

def revoked_l2_grant() -> +List<W.WalletGrant>:
  Con{revoked_grant_token(Perms.ProtocolToken{2, convo_name(), Perms.CpKey{dummy_key()}}), Nil{}}

def basket_grant() -> +List<W.WalletGrant>:
  Con{grant_token(Perms.BasketToken{my_basket()}), Nil{}}

def spend_grant_4000() -> +List<W.WalletGrant>:
  Con{grant_token(Perms.SpendingToken{U64.U64{4000, 0}}), Nil{}}

def mt_grants() -> +List<W.WalletGrant>:
  Nil{}

def cert_subset_grant() -> +List<W.WalletGrant>:
  Con{grant_token(Perms.CertificateFieldsToken{cert_type(), dummy_key(), Con{[1], Con{[2], Con{[3], Nil{}}}}}), Nil{}}

def cert_legacy_grant() -> +List<W.WalletGrant>:
  Con{grant_token(Perms.CertificateToken{cert_type(), dummy_key()}), Nil{}}

def approve(+op: W.OperationScope) -> +List<W.ApprovalEvent>:
  Con{W.ApprovalEvent{app_originator(), True{}, op, Methods.CreateAction{}, [201]}, Nil{}}

def deny(+op: W.OperationScope) -> +List<W.ApprovalEvent>:
  Con{W.ApprovalEvent{app_originator(), False{}, op, Methods.CreateAction{}, [202]}, Nil{}}

def approve_other(+op: W.OperationScope) -> +List<W.ApprovalEvent>:
  Con{W.ApprovalEvent{other_originator(), True{}, op, Methods.CreateAction{}, [203]}, Nil{}}

def deny_other(+op: W.OperationScope) -> +List<W.ApprovalEvent>:
  Con{W.ApprovalEvent{other_originator(), False{}, op, Methods.CreateAction{}, [204]}, Nil{}}

def prefix_originator() -> +List<U32>:
  [97, 112]

def approve_prefix(+op: W.OperationScope) -> +List<W.ApprovalEvent>:
  Con{W.ApprovalEvent{prefix_originator(), True{}, op, Methods.CreateAction{}, [205]}, Nil{}}

def pinned_registry() -> +List<Modulos.RegistryEntry>:
  Modulos.pinned_basket_registry()

def registry_with_proto222() -> +List<Modulos.RegistryEntry>:
  Con{Modulos.RegistryEntry{Modulos.ProtocolScheme{}, [50, 50, 50], Modulos.InfrastructureScheme{}}, pinned_registry()}

def basket_color_multi() -> +List<U32>:
  [112, 32, 99, 111, 108, 111, 114, 32, 109, 121, 32, 103, 111, 108, 100, 32, 116, 111, 107, 101, 110]

def basket_color_missing_payload() -> +List<U32>:
  [112, 32, 99, 111, 108, 111, 114]

def basket_reserved_app() -> +List<U32>:
  [112, 32, 97, 112, 112, 32, 105, 116, 101, 109]

def basket_colorx_prefix() -> +List<U32>:
  [112, 32, 99, 111, 108, 111, 114, 120, 32, 105, 116, 101, 109]

def proto_222_multi() -> +List<U32>:
  [112, 32, 50, 50, 50, 32, 109, 121, 32, 112, 114, 111, 116, 111]

def proto_color_cross_ns() -> +List<U32>:
  [112, 32, 99, 111, 108, 111, 114, 32, 109, 121, 32, 112, 114, 111, 116, 111]

def decide_str(+input: W.WalletPermitInput) -> String:
  W.perm_decision_str(W.decide_wallet_perm(input))

def wp_input(+method: Methods.Method, +op: W.OperationScope, +grants: +List<W.WalletGrant>, +events: +List<W.ApprovalEvent>) -> W.WalletPermitInput:
  W.WalletPermitInput{app_originator(), method, op, grants, events, 2000n, pinned_registry(), Nil{}}

def short_dec(+d: W.WalletDecision) -> String:
  match d:
    case W.PermitAuthorized{_}:
      "ok"
    case W.PermitDenied{_}:
      "denied"
    case W.PermitPromptRequired{_}:
      "prompt"
    case W.PermitUnknownExtension{_}:
      "unknown"

def cmp_4000_tag(c: Cmp) -> String:
  match c:
    case EQ{}:
      "spent=4000"
    case _:
      "spent=other"

def sum_tag(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> String:
  match r:
    case Done{v}:
      cmp_4000_tag(U64.cmp_u64(v, U64.U64{4000, 0}))
    case Fail{_}:
      "spent=overflow"

def run_dsap_sequence() -> String:
  +r1 = W.apply_wallet_perm(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{1500, 0}}, spend_grant_4000(), Nil{}, 2000n, pinned_registry(), Nil{}})
  +r2 = W.apply_wallet_perm(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{2000, 0}}, spend_grant_4000(), Nil{}, 2000n, pinned_registry(), W.result_ledger(r1)})
  +r3 = W.apply_wallet_perm(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{600, 0}}, spend_grant_4000(), Nil{}, 2000n, pinned_registry(), W.result_ledger(r2)})
  +r4 = W.apply_wallet_perm(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{500, 0}}, spend_grant_4000(), Nil{}, 2000n, pinned_registry(), W.result_ledger(r3)})
  +r5 = W.apply_wallet_perm(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{1, 0}}, spend_grant_4000(), Nil{}, 2000n, pinned_registry(), W.result_ledger(r4)})
  short_dec(W.result_decision(r1)) ++ "," ++ short_dec(W.result_decision(r2)) ++ "," ++ short_dec(W.result_decision(r3)) ++ "," ++ short_dec(W.result_decision(r4)) ++ "," ++ short_dec(W.result_decision(r5)) ++ "," ++ sum_tag(W.ledger_spent_sum(W.result_ledger(r5), app_originator()))

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pinned_op() -> W.OperationScope:
  W.StatusOp{}

def basket_unknown() -> +List<U32>:
  [112, 32, 122, 122, 116, 111, 112, 32, 120]

def convo_l2_dummy() -> Perms.ProtocolId:
  convo_l2()

def pick_verdict(+cap: String) -> String:
  match cap:
    case "wp-status-no-grant":
      decide_str(wp_input(Methods.GetVersion{}, W.StatusOp{}, mt_grants(), Nil{}))
    case "wp-level1-grant":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{convo_l1(), Perms.CpAnyone{}}, convo_l1_grant(), Nil{}))
    case "wp-level1-no-grant":
      decide_str(wp_input(Methods.Decrypt{}, W.CryptoOp{convo_l1(), Perms.CpAnyone{}}, mt_grants(), Nil{}))
    case "wp-level0-open":
      decide_str(wp_input(Methods.Decrypt{}, W.CryptoOp{hello_l0(), Perms.CpSelf{}}, mt_grants(), Nil{}))
    case "wp-basket-unknown-scheme":
      decide_str(wp_input(Methods.ListOutputs{}, W.BasketOp{basket_unknown()}, mt_grants(), Nil{}))
    case "wp-protocol-unknown-extension":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{Perms.ProtocolId{2, [112, 32, 90, 90, 32, 110, 111, 110, 101]}, Perms.CpSelf{}}, mt_grants(), Nil{}))
    case "wp-origin-mismatch":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{convo_l2(), Perms.CpKey{dummy_key()}}, other_app_l2_grant(), Nil{}))
    case "wp-counterparty-mismatch":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{convo_l2(), Perms.CpKey{dummy_key()}}, convo_l2_self_grant(), Nil{}))
    case "wp-grant-revoked":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{convo_l2(), Perms.CpKey{dummy_key()}}, revoked_l2_grant(), Nil{}))
    case "wp-approval-event-approve":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{1000, 0}}, mt_grants(), approve(W.SpendOp{U64.U64{1000, 0}})))
    case "wp-approval-event-deny":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{1000, 0}}, mt_grants(), deny(W.SpendOp{U64.U64{1000, 0}})))
    case "wp-cert-subset-grant":
      decide_str(wp_input(Methods.ProveCertificate{}, W.CertificateOp{cert_type(), dummy_key(), Con{[1], Con{[2], Nil{}}}}, cert_subset_grant(), Nil{}))
    case "wp-cert-legacy-fieldless":
      decide_str(wp_input(Methods.ProveCertificate{}, W.CertificateOp{cert_type(), dummy_key(), Con{[1], Con{[2], Nil{}}}}, cert_legacy_grant(), Nil{}))
    case "wp-spend-within-grant":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{1000, 0}}, spend_grant_4000(), Nil{}))
    case "wp-spend-over-grant":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{5000, 0}}, spend_grant_4000(), Nil{}))
    case "wp-method-op-mismatch":
      decide_str(wp_input(Methods.ListOutputs{}, W.CryptoOp{convo_l1(), Perms.CpAnyone{}}, convo_l1_grant(), Nil{}))
    case "wp-level2-counterparty-match-grant":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{convo_l2(), Perms.CpKey{dummy_key()}}, Con{grant_token(Perms.ProtocolToken{2, convo_name(), Perms.CpKey{dummy_key()}}), Nil{}}, Nil{}))
    case "wp-approval-event-origin-mismatch":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{1000, 0}}, mt_grants(), approve_other(W.SpendOp{U64.U64{1000, 0}})))
    case "wp-approval-event-deny-origin-mismatch":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{1000, 0}}, spend_grant_4000(), deny_other(W.SpendOp{U64.U64{1000, 0}})))
    case "wp-originator-prefix-no-impersonation":
      decide_str(wp_input(Methods.CreateAction{}, W.SpendOp{U64.U64{1000, 0}}, mt_grants(), approve_prefix(W.SpendOp{U64.U64{1000, 0}})))
    case "wp-basket-multi-token-registered-grant":
      decide_str(wp_input(Methods.ListOutputs{}, W.BasketOp{basket_color_multi()}, Con{grant_token(Perms.BasketToken{basket_color_multi()}), Nil{}}, Nil{}))
    case "wp-basket-multi-token-registered-no-grant":
      decide_str(wp_input(Methods.ListOutputs{}, W.BasketOp{basket_color_multi()}, mt_grants(), Nil{}))
    case "wp-basket-missing-payload-reject":
      decide_str(wp_input(Methods.ListOutputs{}, W.BasketOp{basket_color_missing_payload()}, Con{grant_token(Perms.BasketToken{basket_color_missing_payload()}), Nil{}}, Nil{}))
    case "wp-basket-reserved-app-reject":
      decide_str(wp_input(Methods.ListOutputs{}, W.BasketOp{basket_reserved_app()}, Con{grant_token(Perms.BasketToken{basket_reserved_app()}), Nil{}}, Nil{}))
    case "wp-basket-prefix-collision-reject":
      decide_str(wp_input(Methods.ListOutputs{}, W.BasketOp{basket_colorx_prefix()}, Con{grant_token(Perms.BasketToken{basket_colorx_prefix()}), Nil{}}, Nil{}))
    case "wp-protocol-unregistered-wellformed-reject":
      decide_str(wp_input(Methods.Decrypt{}, W.CryptoOp{Perms.ProtocolId{0, proto_222_multi()}, Perms.CpSelf{}}, mt_grants(), Nil{}))
    case "wp-protocol-registered-multi-token-grant":
      decide_str(W.WalletPermitInput{app_originator(), Methods.Encrypt{}, W.CryptoOp{Perms.ProtocolId{1, proto_222_multi()}, Perms.CpAnyone{}}, Con{grant_token(Perms.ProtocolToken{1, proto_222_multi(), Perms.CpAnyone{}}), Nil{}}, Nil{}, 2000n, registry_with_proto222(), Nil{}})
    case "wp-protocol-cross-namespace-reject":
      decide_str(wp_input(Methods.Encrypt{}, W.CryptoOp{Perms.ProtocolId{1, proto_color_cross_ns()}, Perms.CpAnyone{}}, Con{grant_token(Perms.ProtocolToken{1, proto_color_cross_ns(), Perms.CpAnyone{}}), Nil{}}, Nil{}))
    case "wp-dsap-cumulative-sequence":
      run_dsap_sequence()
    case "wp-dsap-other-originator-spend-isolated":
      decide_str(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{3000, 0}}, spend_grant_4000(), Nil{}, 2000n, pinned_registry(), Con{W.OriginatorSpend{other_originator(), U64.U64{4000, 0}}, Nil{}}})
    case "wp-dsap-cumulative-overflow-reject":
      decide_str(W.WalletPermitInput{app_originator(), Methods.CreateAction{}, W.SpendOp{U64.U64{1, 0}}, Con{grant_token(Perms.SpendingToken{U64.U64{4294967295, 4294967295}}), Nil{}}, Nil{}, 2000n, pinned_registry(), Con{W.OriginatorSpend{app_originator(), U64.U64{4294967295, 4294967295}}, Nil{}}})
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
      IO.bind(Unit, Unit, IO.print("usage: wallet_permissions_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: wallet_permissions_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
