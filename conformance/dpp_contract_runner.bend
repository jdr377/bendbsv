import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/dpp.bend as Dpp

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def rawtx() -> String:
  "010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac00000000"

def beef() -> String:
  "0100beef0001010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac0000000000"

def beef_bad_version() -> String:
  "0200beef0001010000000001e8030000000000001976a914111111111111111111111111111111111111111188ac0000000000"

def beef_truncated() -> String:
  "0100beef0001010000000001e8030000000000001976a914"

def txid() -> String:
  "abababababababababababababababababababababababababababababababab"

def txid_upper() -> String:
  "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"

def pubkey() -> String:
  "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"

def pubkey_g() -> String:
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

def signature() -> String:
  "304402201433492b6713a2f210bbd75c5d57de1085b92193f868e1add7785d35e55fc602022032ee8493f6e7d2273164c22c9ae8d8e59419e56d7ba0445663a17a9513c84c19"

def metadata() -> Dpp.RemittanceMetadata:
  Dpp.RemittanceMetadata{"alice@example.com", pubkey(), signature(), None{}}

def rawtx_request() -> Dpp.RawtxRequest:
  Dpp.RawtxRequest{rawtx(), metadata(), "ref-rawtx"}

def beef_request() -> Dpp.BeefRequest:
  Dpp.BeefRequest{beef(), metadata(), "ref-beef"}

def dst_output_ok(+script: String, sats: U64.U64) -> Dpp.DestinationOutput:
  Dpp.DestinationOutput{script, sats}

def destination_result() -> Dpp.DestinationResult:
  Dpp.DestinationResult{Con{dst_output_ok("76a914111111111111111111111111111111111111111188ac", U64.U64{1000, 0}), Con{dst_output_ok("6a04deadbeef", U64.U64{2000, 0}), Nil{}}}, "ref-dest"}

def destination_result_bad_script() -> Dpp.DestinationResult:
  Dpp.DestinationResult{Con{dst_output_ok("zz", U64.U64{1000, 0}), Nil{}}, "ref-dest"}

def destination_result_bad_reference() -> Dpp.DestinationResult:
  Dpp.DestinationResult{Con{dst_output_ok("76a914111111111111111111111111111111111111111188ac", U64.U64{1000, 0}), Nil{}}, ""}

def destination_result_empty() -> Dpp.DestinationResult:
  Dpp.DestinationResult{Nil{}, "ref-dest"}

def term_mode() -> Dpp.PaymentMode:
  Dpp.PaymentMode{"ef63d9775da5", "hybrid"}

def terms() -> Dpp.PaymentTerms:
  Dpp.PaymentTerms{"bitcoin-sv", "1.0.0", U64.U64{1730000000, 0}, None{}, None{}, "https://pay.example.com/api/v1/payment/abc", None{}, Con{term_mode(), Nil{}}, None{}}

def terms_bad_network() -> Dpp.PaymentTerms:
  Dpp.PaymentTerms{"bitcoin-cashsv", "1.0.0", U64.U64{1730000000, 0}, None{}, None{}, "https://pay.example.com/api/v1/payment/abc", None{}, Con{term_mode(), Nil{}}, None{}}

def terms_bad_url() -> Dpp.PaymentTerms:
  Dpp.PaymentTerms{"bitcoin-sv", "1.0.0", U64.U64{1730000000, 0}, None{}, None{}, "http://pay.example.com/api/v1/payment/abc", None{}, Con{term_mode(), Nil{}}, None{}}

def memo_51() -> String:
  "a memo that is just too long to fit into fifty chars!"

def terms_bad_memo() -> Dpp.PaymentTerms:
  Dpp.PaymentTerms{"bitcoin-sv", "1.0.0", U64.U64{1730000000, 0}, None{}, Some{memo_51()}, "https://pay.example.com/api/v1/payment/abc", None{}, Con{term_mode(), Nil{}}, None{}}

def terms_no_modes() -> Dpp.PaymentTerms:
  Dpp.PaymentTerms{"bitcoin-sv", "1.0.0", U64.U64{1730000000, 0}, None{}, None{}, "https://pay.example.com/api/v1/payment/abc", None{}, Nil{}, None{}}

def originator_ok() -> Dpp.Originator:
  Dpp.Originator{"Alice", None{}, None{}, None{}, None{}}

def originator_bad() -> Dpp.Originator:
  Dpp.Originator{"", None{}, None{}, None{}, None{}}

def payment() -> Dpp.Payment:
  Dpp.Payment{"ef63d9775da5", "{}", Some{originator_ok()}, None{}}

def payment_bad_mode() -> Dpp.Payment:
  Dpp.Payment{"ef63d9775da5", "", None{}, None{}}

def payment_bad_originator() -> Dpp.Payment:
  Dpp.Payment{"ef63d9775da5", "{}", Some{originator_bad()}, None{}}

def peer_channel_ok() -> Dpp.PeerChannel:
  Dpp.PeerChannel{"peerchannels:25009", "token", "channel1"}

def peer_channel_bad() -> Dpp.PeerChannel:
  Dpp.PeerChannel{"peerchannels:25009", "token", ""}

def ack() -> Dpp.PaymentAck:
  Dpp.PaymentAck{"ef63d9775da5", "{\"transactionIds\": [\"abc\"]}", Some{peer_channel_ok()}, None{}}

def ack_bad_peer_channel() -> Dpp.PaymentAck:
  Dpp.PaymentAck{"ef63d9775da5", "{\"transactionIds\": [\"abc\"]}", Some{peer_channel_bad()}, None{}}

def rawtx_response() -> Dpp.RawtxResponse:
  Dpp.RawtxResponse{txid(), None{}}

def rawtx_response_bad() -> Dpp.RawtxResponse:
  Dpp.RawtxResponse{txid_upper(), None{}}

def native_output() -> Dpp.NativeOutput:
  Dpp.NativeOutput{U64.U64{100000, 0}, "76a914111111111111111111111111111111111111111188ac", Some{"memo"}}

def native_output_bad_script() -> Dpp.NativeOutput:
  Dpp.NativeOutput{U64.U64{100000, 0}, "xy", None{}}

def desc_101() -> String:
  "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

def native_output_long_desc() -> Dpp.NativeOutput:
  Dpp.NativeOutput{U64.U64{100000, 0}, "76a914111111111111111111111111111111111111111188ac", Some{desc_101()}}

def hybrid_payment_transactions() -> +List<String>:
  Con{rawtx(), Nil{}}

def hybrid_payment_bad_transactions() -> +List<String>:
  Con{"zz", Nil{}}

def hybrid_ack_ids() -> +List<String>:
  Con{txid(), Nil{}}

def hybrid_ack_bad_ids() -> +List<String>:
  Con{"XYZ", Nil{}}

def hybrid_options() -> +List<String>:
  Con{"choiceID1", Nil{}}

def port_str(+p: Dpp.DppPortAvailability) -> String:
  Dpp.dpp_port_str(p)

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
    case "d-terms-ok":
      Dpp.payment_terms_decision(terms())
    case "d-terms-bad-network":
      Dpp.payment_terms_decision(terms_bad_network())
    case "d-terms-bad-payment-url":
      Dpp.payment_terms_decision(terms_bad_url())
    case "d-terms-bad-memo":
      Dpp.payment_terms_decision(terms_bad_memo())
    case "d-terms-no-modes":
      Dpp.payment_terms_decision(terms_no_modes())
    case "d-payment-ok":
      Dpp.payment_decision(payment())
    case "d-payment-bad-mode":
      Dpp.payment_decision(payment_bad_mode())
    case "d-payment-bad-originator":
      Dpp.payment_decision(payment_bad_originator())
    case "d-ack-ok":
      Dpp.payment_ack_decision(ack())
    case "d-ack-bad-peer-channel":
      Dpp.payment_ack_decision(ack_bad_peer_channel())
    case "d-receive-rawtx-ok":
      Dpp.rawtx_request_decision(rawtx_request())
    case "d-receive-rawtx-bad-hex":
      Dpp.rawtx_request_decision(Dpp.RawtxRequest{"zzzz", metadata(), "ref-rawtx"})
    case "d-rawtx-response-ok":
      Dpp.rawtx_response_decision(rawtx_response())
    case "d-rawtx-response-bad-txid":
      Dpp.rawtx_response_decision(rawtx_response_bad())
    case "d-destination-result-ok":
      Dpp.destination_result_decision(destination_result())
    case "d-destination-result-bad-script":
      Dpp.destination_result_decision(destination_result_bad_script())
    case "d-destination-result-bad-reference":
      Dpp.destination_result_decision(destination_result_bad_reference())
    case "d-destination-result-empty-outputs":
      Dpp.destination_result_decision(destination_result_empty())
    case "d-beef-ok":
      Dpp.beef_request_decision(beef_request())
    case "d-beef-bad-version":
      Dpp.beef_request_decision(Dpp.BeefRequest{beef_bad_version(), metadata(), "ref-beef"})
    case "d-beef-truncated":
      Dpp.beef_request_decision(Dpp.BeefRequest{beef_truncated(), metadata(), "ref-beef"})
    case "d-native-output-ok":
      Dpp.hybrid_native_output_decision(native_output())
    case "d-native-output-bad-script":
      Dpp.hybrid_native_output_decision(native_output_bad_script())
    case "d-native-output-long-description":
      Dpp.hybrid_native_output_decision(native_output_long_desc())
    case "d-hybrid-payment-ok":
      Dpp.hybrid_payment_decision("choiceID1", hybrid_payment_transactions())
    case "d-hybrid-payment-bad-tx":
      Dpp.hybrid_payment_decision("choiceID1", hybrid_payment_bad_transactions())
    case "d-hybrid-ack-ok":
      Dpp.hybrid_ack_decision(hybrid_ack_ids())
    case "d-hybrid-ack-bad-txid":
      Dpp.hybrid_ack_decision(hybrid_ack_bad_ids())
    case "d-hybrid-options-ok":
      Dpp.hybrid_options_decision(hybrid_options())
    case "d-hybrid-options-empty":
      Dpp.hybrid_options_decision(Nil{})
    case "d-port-dns":
      port_str(Dpp.dns_lookup_availability())
    case "d-port-https":
      port_str(Dpp.https_post_availability())
    case "d-port-wallet":
      port_str(Dpp.wallet_execute_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: dpp_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: dpp_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
