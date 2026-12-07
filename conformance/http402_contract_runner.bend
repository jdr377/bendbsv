import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/http402.bend as Http402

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

def pubkey() -> String:
  "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"

def rawtx_paying_script() -> String:
  "0100000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000ffffffff01a0860100000000001976a914111111111111111111111111111111111111111188ac00000000"

def script_11() -> String:
  "76a914111111111111111111111111111111111111111188ac"

def script_22() -> String:
  "76a914222222222222222222222222222222222222222288ac"

def x402_challenge() -> Http402.X402Challenge:
  Http402.X402Challenge{"challenge-doc-1"}

def x402_challenge_empty() -> Http402.X402Challenge:
  Http402.X402Challenge{""}

def x402_proof() -> Http402.X402Proof:
  Http402.X402Proof{"proof-doc-1"}

def x402_proof_empty() -> Http402.X402Proof:
  Http402.X402Proof{""}

def simple_challenge() -> Http402.Simple402Challenge:
  Http402.Simple402Challenge{"10000", pubkey()}

def simple_challenge_bad_sats() -> Http402.Simple402Challenge:
  Http402.Simple402Challenge{"10x", pubkey()}

def simple_challenge_bad_server() -> Http402.Simple402Challenge:
  Http402.Simple402Challenge{"10000", "zz"}

def simple_paid() -> Http402.Simple402Paid:
  Http402.Simple402Paid{"AQID", pubkey(), "cHJvb2Y=", "1719500000000", "0"}

def simple_paid_bad_beef() -> Http402.Simple402Paid:
  Http402.Simple402Paid{"###", pubkey(), "cHJvb2Y=", "1719500000000", "0"}

def simple_paid_bad_nonce() -> Http402.Simple402Paid:
  Http402.Simple402Paid{"AQID", pubkey(), "###", "1719500000000", "0"}

def p2pkh_extra() -> Http402.P2pkhExtra:
  Http402.P2pkhExtra{"bsv", "satoshi", "6f036062ef5f91f526faf7da", script_11(), "2026-12-31T12:00:00.000Z", "p2pkh-rawtx", None{}}

def p2pkh_req() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bsv:mainnet", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, p2pkh_extra()}

def p2pkh_req_bad_scheme() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"Exact", "bsv:mainnet", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, p2pkh_extra()}

def p2pkh_req_bad_network() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bip122:0000000000000000000000000000000000000000000000000000000000000000", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, p2pkh_extra()}

def p2pkh_req_bad_amount() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bsv:mainnet", "abc", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, p2pkh_extra()}

def p2pkh_req_bad_script() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bsv:mainnet", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, Http402.P2pkhExtra{"bsv", "satoshi", "6f036062ef5f91f526faf7da", "zz", "2026-12-31T12:00:00.000Z", "p2pkh-rawtx", None{}}}

def p2pkh_req_bad_expires() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bsv:mainnet", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, Http402.P2pkhExtra{"bsv", "satoshi", "6f036062ef5f91f526faf7da", script_11(), "not-a-time", "p2pkh-rawtx", None{}}}

def p2pkh_req_bad_format() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bsv:mainnet", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, Http402.P2pkhExtra{"bsv", "satoshi", "6f036062ef5f91f526faf7da", script_11(), "2026-12-31T12:00:00.000Z", "brc29-beef", None{}}}

def p2pkh_req_other_script() -> Http402.P2pkhRequirements:
  Http402.P2pkhRequirements{"exact", "bsv:mainnet", "1000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, Http402.P2pkhExtra{"bsv", "satoshi", "6f036062ef5f91f526faf7da", script_22(), "2026-12-31T12:00:00.000Z", "p2pkh-rawtx", None{}}}

def p2pkh_challenge() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req(), Nil{}}}

def p2pkh_challenge_bad_scheme() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_bad_scheme(), Nil{}}}

def p2pkh_challenge_bad_network() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_bad_network(), Nil{}}}

def p2pkh_challenge_bad_amount() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_bad_amount(), Nil{}}}

def p2pkh_challenge_bad_script() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_bad_script(), Nil{}}}

def p2pkh_challenge_bad_expires() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_bad_expires(), Nil{}}}

def p2pkh_challenge_bad_format() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_bad_format(), Nil{}}}

def p2pkh_challenge_empty_accepts() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Nil{}}

def p2pkh_challenge_other_script() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{p2pkh_req_other_script(), Nil{}}}

def p2pkh_challenge_big_amount() -> Http402.P2pkhChallenge:
  Http402.P2pkhChallenge{U64.U64{2, 0}, "https://example.com/pay/hello", Con{Http402.P2pkhRequirements{"exact", "bsv:mainnet", "100000000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, p2pkh_extra()}, Nil{}}}

def p2pkh_payment() -> Http402.P2pkhPaymentPayload:
  Http402.P2pkhPaymentPayload{U64.U64{2, 0}, p2pkh_req(), Http402.P2pkhPayload{script_11(), rawtx_paying_script()}}

def p2pkh_payment_big_amount() -> Http402.P2pkhPaymentPayload:
  Http402.P2pkhPaymentPayload{U64.U64{2, 0}, Http402.P2pkhRequirements{"exact", "bsv:mainnet", "100000000", "BSV", "1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", U64.U64{900, 0}, p2pkh_extra()}, Http402.P2pkhPayload{script_11(), rawtx_paying_script()}}

def p2pkh_payment_other_script() -> Http402.P2pkhPaymentPayload:
  Http402.P2pkhPaymentPayload{U64.U64{2, 0}, p2pkh_req_other_script(), Http402.P2pkhPayload{script_22(), rawtx_paying_script()}}

def p2pkh_payment_bad_rawtx() -> Http402.P2pkhPaymentPayload:
  Http402.P2pkhPaymentPayload{U64.U64{2, 0}, p2pkh_req(), Http402.P2pkhPayload{script_11(), "zz"}}

def evidence_x402() -> Http402.SettlementEvidence:
  Http402.SettlementEvidence{Http402.EvidenceX402{}, Http402.EvidenceVerified{}}

def evidence_x402_missing() -> Http402.SettlementEvidence:
  Http402.SettlementEvidence{Http402.EvidenceX402{}, Http402.EvidenceUnverified{}}

def evidence_simple() -> Http402.SettlementEvidence:
  Http402.SettlementEvidence{Http402.EvidenceSimple402{}, Http402.EvidenceVerified{}}

def evidence_simple_missing() -> Http402.SettlementEvidence:
  Http402.SettlementEvidence{Http402.EvidenceSimple402{}, Http402.EvidenceUnverified{}}

def evidence_p2pkh() -> Http402.SettlementEvidence:
  Http402.SettlementEvidence{Http402.EvidenceP2pkh402{}, Http402.EvidenceVerified{}}

def evidence_p2pkh_missing() -> Http402.SettlementEvidence:
  Http402.SettlementEvidence{Http402.EvidenceP2pkh402{}, Http402.EvidenceUnverified{}}

def port_str(+p: Http402.Http402PortAvailability) -> String:
  Http402.http402_port_str(p)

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
    case "x402-challenge-ok":
      Http402.x402_challenge_decision(x402_challenge())
    case "x402-challenge-missing":
      Http402.x402_challenge_decision(x402_challenge_empty())
    case "x402-proof-ok":
      Http402.x402_proof_decision(x402_proof())
    case "x402-proof-missing":
      Http402.x402_proof_decision(x402_proof_empty())
    case "x402-settlement-grant":
      Http402.x402_settlement_decision(x402_challenge(), x402_proof(), evidence_x402())
    case "x402-settlement-missing":
      Http402.x402_settlement_decision(x402_challenge(), x402_proof(), evidence_x402_missing())
    case "x402-settlement-wrong-profile":
      Http402.x402_settlement_decision(x402_challenge(), x402_proof(), evidence_simple())
    case "simple402-challenge-ok":
      Http402.simple402_challenge_decision(simple_challenge())
    case "simple402-challenge-bad-sats":
      Http402.simple402_challenge_decision(simple_challenge_bad_sats())
    case "simple402-challenge-bad-server":
      Http402.simple402_challenge_decision(simple_challenge_bad_server())
    case "simple402-paid-ok":
      Http402.simple402_paid_decision(simple_paid())
    case "simple402-paid-bad-beef":
      Http402.simple402_paid_decision(simple_paid_bad_beef())
    case "simple402-paid-bad-nonce":
      Http402.simple402_paid_decision(simple_paid_bad_nonce())
    case "simple402-settlement-grant":
      Http402.simple402_settlement_decision(simple_challenge(), simple_paid(), evidence_simple())
    case "simple402-settlement-missing":
      Http402.simple402_settlement_decision(simple_challenge(), simple_paid(), evidence_simple_missing())
    case "simple402-settlement-wrong-profile":
      Http402.simple402_settlement_decision(simple_challenge(), simple_paid(), evidence_p2pkh())
    case "p2pkh-challenge-ok":
      Http402.p2pkh_challenge_decision(p2pkh_challenge())
    case "p2pkh-challenge-bad-scheme":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_bad_scheme())
    case "p2pkh-challenge-bad-network":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_bad_network())
    case "p2pkh-challenge-bad-amount":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_bad_amount())
    case "p2pkh-challenge-bad-locking-script":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_bad_script())
    case "p2pkh-challenge-bad-expires-at":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_bad_expires())
    case "p2pkh-challenge-bad-payload-format":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_bad_format())
    case "p2pkh-challenge-empty-accepts":
      Http402.p2pkh_challenge_decision(p2pkh_challenge_empty_accepts())
    case "p2pkh-payment-ok":
      Http402.p2pkh_payment_decision(p2pkh_payment())
    case "p2pkh-payment-insufficient":
      Http402.p2pkh_payment_decision(p2pkh_payment_big_amount())
    case "p2pkh-payment-wrong-script":
      Http402.p2pkh_payment_decision(p2pkh_payment_other_script())
    case "p2pkh-payment-bad-rawtx":
      Http402.p2pkh_payment_decision(p2pkh_payment_bad_rawtx())
    case "p2pkh-settlement-grant":
      Http402.p2pkh_settlement_decision(p2pkh_payment(), evidence_p2pkh())
    case "p2pkh-settlement-missing":
      Http402.p2pkh_settlement_decision(p2pkh_payment(), evidence_p2pkh_missing())
    case "p2pkh-settlement-wrong-profile":
      Http402.p2pkh_settlement_decision(p2pkh_payment(), evidence_x402())
    case "port-execute":
      port_str(Http402.payment_execute_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: http402_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: http402_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
