import Base
import ../pkgs/protocols/http_payments.bend as HttpPay
import ../pkgs/protocols/pay_identifiers.bend as PayIdent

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

def challenge() -> HttpPay.PaymentChallenge:
  HttpPay.PaymentChallenge{"1.0", "200", "prefix-nonce-1", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", None{}}

def challenge_bad_version() -> HttpPay.PaymentChallenge:
  HttpPay.PaymentChallenge{"2.0", "200", "prefix-nonce-1", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", None{}}

def challenge_bad_sats() -> HttpPay.PaymentChallenge:
  HttpPay.PaymentChallenge{"1.0", "abc", "prefix-nonce-1", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", None{}}

def challenge_bad_prefix() -> HttpPay.PaymentChallenge:
  HttpPay.PaymentChallenge{"1.0", "200", "", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", None{}}

def challenge_bad_key() -> HttpPay.PaymentChallenge:
  HttpPay.PaymentChallenge{"1.0", "200", "prefix-nonce-1", "zz", None{}}

def payment() -> HttpPay.ParsedPayment:
  HttpPay.ParsedPayment{"prefix-nonce-1", None{}, "AQIDBA=="}

def payment_bad_binding() -> HttpPay.ParsedPayment:
  HttpPay.ParsedPayment{"other-prefix", None{}, "AQIDBA=="}

def payment_bad_transaction() -> HttpPay.ParsedPayment:
  HttpPay.ParsedPayment{"prefix-nonce-1", None{}, ""}

def evidence_verified() -> HttpPay.SettlementEvidence:
  HttpPay.SettlementEvidence{HttpPay.SettlementVerified{}}

def evidence_unverified() -> HttpPay.SettlementEvidence:
  HttpPay.SettlementEvidence{HttpPay.SettlementUnverified{}}

def known_txids() -> String:
  "abababababababababababababababababababababababababababababababab, 1111111111111111111111111111111111111111111111111111111111111111"

def known_txids_malformed() -> String:
  "zz!!,, abababababababababababababababababababababababababababababababab"

def txid() -> String:
  "abababababababababababababababababababababababababababababababab"

def nibble_char.pick(lt10: Bool, +n: U32) -> U32:
  match lt10:
    case True{}:
      U32.add(48, n)
    case False{}:
      U32.add(87, n)

def nibble_char(+n: U32) -> U32:
  nibble_char.pick(U32.is_lt(n, 10), n)

def hex4_of(+i: U32) -> +List<U32>:
  Con{nibble_char(U32.and(U32.shrn(i, 12n), 15)), Con{nibble_char(U32.and(U32.shrn(i, 8n), 15)), Con{nibble_char(U32.and(U32.shrn(i, 4n), 15)), Con{nibble_char(U32.and(i, 15)), Nil{}}}}}

def entry_for(+i: U32) -> String:
  "000000000000000000000000000000000000000000000000000000000000" ++ PayIdent.cps_to_string(hex4_of(i))

def too_many_build.go(+n: Nat, +acc: +List<String>, +i: U32) -> +List<String>:
  match n:
    case 0n:
      List.reverse(&2, String, acc)
    case 1n+p:
      too_many_build.go(p, Con{entry_for(i), acc}, U32.add(i, 1))

def too_many_txids.go(+ids: +List<String>, +acc: String, first: Bool) -> String:
  match ids:
    case Nil{}:
      acc
    case Con{+h, +t}:
      match first:
        case True{}:
          too_many_txids.go(t, h, False{})
        case False{}:
          too_many_txids.go(t, acc ++ SCon{Chr{44}, h}, False{})

def too_many_txids() -> String:
  too_many_txids.go(too_many_build.go(257n, Nil{}, 1), SNil{}, True{})


def part_payment(+ct: String) -> HttpPay.MultipartPart:
  HttpPay.MultipartPart{"x-bsv-payment", ct, 42n}

def part_body(+ct: String) -> HttpPay.MultipartPart:
  HttpPay.MultipartPart{"body", ct, 7n}

def part_unknown(+ct: String) -> HttpPay.MultipartPart:
  HttpPay.MultipartPart{"extra", ct, 5n}

def multipart_ok() -> +List<HttpPay.MultipartPart>:
  Con{part_payment("application/json"), Con{part_body("application/json"), Nil{}}}

def multipart_missing_payment() -> +List<HttpPay.MultipartPart>:
  Con{part_body("application/json"), Nil{}}

def multipart_unknown() -> +List<HttpPay.MultipartPart>:
  Con{part_payment("application/json"), Con{part_unknown("text/plain"), Nil{}}}

def multipart_bad_ct() -> +List<HttpPay.MultipartPart>:
  Con{part_payment("text/plain"), Nil{}}

def port_str(+p: HttpPay.HttpPaymentPortAvailability) -> String:
  HttpPay.http_payment_port_str(p)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def bool_pick(+ok: Bool, +a: String, +b: String) -> String:
  match ok:
    case True{}:
      a
    case False{}:
      b

def pick_verdict(+cap: String) -> String:
  match cap:
    case "packet-challenge-ok":
      HttpPay.packet_challenge_decision("200")
    case "packet-challenge-bad":
      HttpPay.packet_challenge_decision("20x")
    case "packet-payment-ok":
      HttpPay.packet_payment_decision("{\"derivationPrefix\":\"p\",\"transaction\":\"AAAA\"}")
    case "packet-payment-bad":
      HttpPay.packet_payment_decision("")
    case "challenge-ok":
      HttpPay.challenge_decision(challenge())
    case "challenge-bad-version":
      HttpPay.challenge_decision(challenge_bad_version())
    case "challenge-bad-sats":
      HttpPay.challenge_decision(challenge_bad_sats())
    case "challenge-bad-prefix":
      HttpPay.challenge_decision(challenge_bad_prefix())
    case "challenge-bad-key":
      HttpPay.challenge_decision(challenge_bad_key())
    case "payment-ok":
      HttpPay.payment_decision(payment())
    case "payment-bad-transaction":
      HttpPay.payment_decision(payment_bad_transaction())
    case "binding-ok":
      HttpPay.binding_decision(challenge(), payment())
    case "binding-mismatch":
      HttpPay.binding_decision(challenge(), payment_bad_binding())
    case "known-txids-ok":
      HttpPay.known_txids_decision(known_txids())
    case "known-txids-too-many":
      HttpPay.known_txids_decision(too_many_txids())
    case "known-txids-malformed":
      HttpPay.known_txids_decision(known_txids_malformed())
    case "settlement-funded":
      HttpPay.settlement_decision(challenge(), payment(), evidence_verified())
    case "settlement-unsettled":
      HttpPay.settlement_decision(challenge(), payment(), evidence_unverified())
    case "settlement-mismatch":
      HttpPay.settlement_decision(challenge(), payment_bad_binding(), evidence_verified())
    case "transports-ok":
      HttpPay.transports_decision("header,multipart")
    case "transports-single":
      HttpPay.transports_decision("multipart")
    case "transports-bad":
      HttpPay.transports_decision("header,carrier-pigeon")
    case "transports-empty":
      HttpPay.transports_decision("")
    case "multipart-ok":
      HttpPay.multipart_body_decision(multipart_ok())
    case "multipart-missing-payment":
      HttpPay.multipart_body_decision(multipart_missing_payment())
    case "multipart-unknown-part":
      HttpPay.multipart_body_decision(multipart_unknown())
    case "multipart-bad-content-type":
      HttpPay.multipart_body_decision(multipart_bad_ct())
    case "boundary-ok":
      bool_pick(HttpPay.boundary_ok("----BsvPayment7a3f9e1b0c4d2e8f"), "accepted", "rejected:boundary")
    case "boundary-bad":
      bool_pick(HttpPay.boundary_ok("----BsvPaymentxyz"), "accepted", "rejected:boundary")
    case "port-payment-verify":
      port_str(HttpPay.payment_verify_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: http_payments_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: http_payments_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
