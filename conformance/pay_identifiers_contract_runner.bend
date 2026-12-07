import Base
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

def canon_uri() -> String:
  "peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4"

def bool_pick(+ok: Bool, +a: String, +b: String) -> String:
  match ok:
    case True{}:
      a
    case False{}:
      b

def field(+n: String, +v: String) -> PayIdent.FieldPair:
  PayIdent.FieldPair{n, v}

def cert_fields() -> +List<PayIdent.FieldPair>:
  Con{field("displayName", "Alice"), Con{field("issuedAt", "2026-10-29T12:00:00.000Z"), Con{field("paymail", "alice@example.com"), Nil{}}}}

def cert_tombstone_fields() -> +List<PayIdent.FieldPair>:
  Con{field("displayName", "Alice"), Con{field("issuedAt", "2026-10-29T12:00:00.000Z"), Con{field("paymail", "alice@example.com"), Con{field("released", "true"), Nil{}}}}}

def cert() -> PayIdent.ProfileCert:
  PayIdent.ProfileCert{"SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "0000000000000000000000000000000000000000000000000000000000000000.0", cert_fields()}

def cert_tombstone() -> PayIdent.ProfileCert:
  PayIdent.ProfileCert{"SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "0000000000000000000000000000000000000000000000000000000000000000.0", cert_tombstone_fields()}

def cert_subject_mismatch() -> PayIdent.ProfileCert:
  PayIdent.ProfileCert{"SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "0000000000000000000000000000000000000000000000000000000000000000.0", cert_fields()}

def cert_bad_revocation() -> PayIdent.ProfileCert:
  PayIdent.ProfileCert{"SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "0000000000000000000000000000000000000000000000000000000000000000.1", cert_fields()}

def cert_bad_serial() -> PayIdent.ProfileCert:
  PayIdent.ProfileCert{"SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=", "AQID", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "0000000000000000000000000000000000000000000000000000000000000000.0", cert_fields()}

def cert_bad_issued_at() -> PayIdent.ProfileCert:
  PayIdent.ProfileCert{"SbatVXXssDW3AO0J9bxIljkHGbPBGCVAXg94gXFf0cE=", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097", "0000000000000000000000000000000000000000000000000000000000000000.0", Con{field("displayName", "Alice"), Con{field("issuedAt", "October 29, 2026"), Con{field("paymail", "alice@example.com"), Nil{}}}}}

def expectation_ok() -> PayIdent.ProfileExpectation:
  PayIdent.ProfileExpectation{"example.com", None{}, None{}}

def expectation_domain_org() -> PayIdent.ProfileExpectation:
  PayIdent.ProfileExpectation{"example.org", None{}, None{}}

def expectation_reverse() -> PayIdent.ProfileExpectation:
  PayIdent.ProfileExpectation{"example.com", None{}, Some{"025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097"}}

def expectation_reverse_other() -> PayIdent.ProfileExpectation:
  PayIdent.ProfileExpectation{"example.com", None{}, Some{"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}}

def expectation_paymail_exact() -> PayIdent.ProfileExpectation:
  PayIdent.ProfileExpectation{"example.com", Some{"bob@example.com"}, None{}}

def port_str(+p: PayIdent.ProfilePortAvailability) -> String:
  PayIdent.profile_port_str(p)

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
    case "peerpay-canonical":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=12345")
    case "peerpay-no-sats":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4")
    case "peerpay-sats-zero":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=0")
    case "peerpay-extension-params":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?extp=xyz&sats=5")
    case "peerpay-uppercase-key":
      PayIdent.peerpay_uri_decision("peerpay:020307452080BABA84B28027A4F4152FD9D29BB4F9C966684F71E7F9427380F2A4")
    case "peerpay-bad-prefix":
      PayIdent.peerpay_uri_decision("peerpay:040307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4")
    case "peerpay-bad-escaping":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=12%2g")
    case "peerpay-lone-percent":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=12%")
    case "peerpay-empty-query":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?")
    case "peerpay-dup-sats":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=1&sats=2")
    case "peerpay-sats-overflow":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=99999999999999999999")
    case "peerpay-sats-format":
      PayIdent.peerpay_uri_decision("peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4?sats=12a3")
    case "handle-ok":
      bool_pick(PayIdent.handle_ok("alice"), "accepted", "rejected:handle")
    case "handle-bad":
      bool_pick(PayIdent.handle_ok("Alice"), "accepted", "rejected:handle")
    case "profile-cert-ok":
      PayIdent.profile_expectation_decision(cert(), expectation_ok())
    case "profile-cert-wrong-domain":
      PayIdent.profile_expectation_decision(cert(), expectation_domain_org())
    case "profile-cert-tombstone":
      PayIdent.profile_expectation_decision(cert_tombstone(), expectation_ok())
    case "profile-cert-subject-mismatch":
      PayIdent.profile_expectation_decision(cert_subject_mismatch(), expectation_ok())
    case "profile-cert-bad-revocation":
      PayIdent.profile_expectation_decision(cert_bad_revocation(), expectation_ok())
    case "profile-cert-bad-serial":
      PayIdent.profile_expectation_decision(cert_bad_serial(), expectation_ok())
    case "profile-cert-bad-issued-at":
      PayIdent.profile_expectation_decision(cert_bad_issued_at(), expectation_ok())
    case "reverse-ok":
      PayIdent.profile_expectation_decision(cert(), expectation_reverse())
    case "reverse-mismatch":
      PayIdent.profile_expectation_decision(cert(), expectation_reverse_other())
    case "paymail-exact-mismatch":
      PayIdent.profile_expectation_decision(cert(), expectation_paymail_exact())
    case "query-ok":
      PayIdent.lookup_query_decision("Alice@Example.com", "example.com")
    case "query-too-short":
      PayIdent.lookup_query_decision("a", "example.com")
    case "query-special-dots":
      PayIdent.lookup_query_decision("..", "example.com")
    case "port-destination-resolution":
      port_str(PayIdent.destination_resolution_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: pay_identifiers_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: pay_identifiers_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
