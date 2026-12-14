import Base
import ../pkgs/protocols/certificates_real.bend as Cert

# Certificate boundary runner (bsv-plan-certificates-real).
# Line: <id>|<cap>|<expected.kind>|<expected.value>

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

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def sig_name(v: Cert.SigValidity) -> String:
  match v:
    case Cert.SigValid{}:
      "SigValid"
    case Cert.SigInvalid{}:
      "SigInvalid"

def trust_name(v: Cert.TrustStatus) -> String:
  match v:
    case Cert.Trusted{}:
      "Trusted"
    case Cert.Untrusted{}:
      "Untrusted"
    case Cert.Revoked{}:
      "Revoked"
    case Cert.UnknownRevocation{}:
      "UnknownRevocation"
    case Cert.DisabledRevocationPolicyRequired{}:
      "DisabledRevocationPolicyRequired"

def reveal_err(e: Cert.RevealError) -> String:
  match e:
    case Cert.FieldNotFound{}:
      "FieldNotFound"
    case Cert.NotAuthorized{}:
      "NotAuthorized"
    case Cert.DecryptionFailed{}:
      "DecryptionFailed"
    case Cert.MissingDependency{}:
      "MissingDependency"
    case Cert.InvalidCertificate{}:
      "InvalidCertificate"
    case Cert.InvalidField{}:
      "InvalidField"
    case Cert.ResourceLimit{}:
      "ResourceLimit"

def fixture_revocation_txid() -> +List<U32>:
  List.replicate(U32, 32n, 0)

# Fixed structural fixture: certifier = [3, 2, 1], serial = [9, 8, 7].
def cert() -> Cert.Certificate:
  Cert.Certificate{
    [1, 1, 1, 1],
    [9, 8, 7],
    [2, 2, 2],
    [3, 2, 1],
    fixture_revocation_txid(),
    1,
    [Cert.CertField{[101, 109, 97, 105, 108], [100, 97, 116, 97]},
     Cert.CertField{[110, 97, 109, 101], [120, 121, 122]}],
    [48, 69]
  }

def policy(trust: Bool, revoke: Bool) -> Cert.TrustPolicy:
  match trust:
    case True{}:
      match revoke:
        case True{}:
          Cert.OutpointTrustPolicy{[[3, 2, 1]], Cert.RevocationView{[Cert.RevocationObservation{fixture_revocation_txid(), 1, Cert.OutpointSpent{}}], Nil{}}}
        case False{}:
          Cert.OutpointTrustPolicy{[[3, 2, 1]], Cert.RevocationView{[Cert.RevocationObservation{fixture_revocation_txid(), 1, Cert.OutpointUnspent{}}], Nil{}}}
    case False{}:
      Cert.TrustPolicy{Nil{}, Nil{}}

def expect(+id: String, got: String, +ekind: String, evalue: String) -> (String & Bool):
  verdict_go(id, String.eq(got, evalue), "mismatch")

def trust_lane(+id: String, trust: Bool, revoke: Bool, +evalue: String) -> (String & Bool):
  expect(id, trust_name(Cert.trust_status(cert(), policy(trust, revoke))), "value", evalue)

def nib_char.pick(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char.pick(n, U32.is_lt(n, 10))

def byte_str(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> t:
      SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), byte_str(t)}}

def reveal_out(+id: String, r: Result<&2, &2, Cert.RevealError, Cert.RevealedField>, +evalue: String) -> (String & Bool):
  match r:
    case Done{field}:
      match field:
        case Cert.RevealedField{+name, +plaintext}:
          verdict_go(id, String.eq(evalue, "Done:" ++ byte_str(name) ++ ":" ++ byte_str(plaintext)), "reveal-mismatch")
    case Fail{e}:
      expect(id, reveal_err(e), "value", evalue)

def email_name() -> +List<U32>:
  [101, 109, 97, 105, 108]

def subject_private() -> +List<U32>:
  List.replicate(U32, 32n, 77)

def certifier_sec() -> +List<U32>:
  [2,187,88,181,254,202,80,92,116,237,192,0,216,40,47,197,86,229,26,16,36,252,142,125,126,86,198,248,135,197,200,213,242]

def signed_fixture.core(master: Cert.MasterFields, +type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>, +certifier: +List<U32>, +txid: +List<U32>) -> Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>:
  match master:
    case Cert.MasterFields{+fields, entries}:
      do Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>:
        signature : +List<U32> <- Cert.sign_certificate(type_id, serial, subject, certifier, txid, 0, fields, List.replicate(U32, 32n, 43))
        return Cert.CertificateWithKeyring{Cert.Certificate{type_id, serial, subject, certifier, txid, 0, fields, signature}, entries}

# Fixed test keys and IVs give the original state-transition lanes real
# signed certificate and authenticated field inputs.
def signed_fixture() -> Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>:
  +type_id = List.replicate(U32, 32n, 1)
  +serial = List.replicate(U32, 32n, 2)
  +txid = List.replicate(U32, 32n, 0)
  +subject : +List<U32> = [3,113,16,47,200,107,92,87,108,114,244,17,224,131,204,3,235,131,209,181,80,101,64,107,162,164,131,32,141,187,80,116,171]
  +certifier = certifier_sec()
  field : Cert.PlainField = Cert.PlainField{email_name(), [80, 76, 65, 73, 78], List.replicate(U32, 32n, 3), List.replicate(U32, 32n, 4), List.replicate(U32, 32n, 5)}
  do Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>:
    master : Cert.MasterFields <- Cert.encrypt_certificate_fields([field], subject_private(), certifier)
    envelope : Cert.CertificateWithKeyring <- signed_fixture.core(master, type_id, serial, subject, certifier, txid)
    return envelope

def sig_lane(+id: String, +evalue: String, fixture: Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>) -> (String & Bool):
  match fixture:
    case Done{Cert.CertificateWithKeyring{certificate, _}}:
      expect(id, sig_name(Cert.verify_certificate_signature(certificate)), "value", evalue)
    case Fail{e}:
      verdict_go(id, False{}, reveal_err(e))

def fixture_reveal.envelope(fixture: Cert.CertificateWithKeyring, name: +List<U32>, auth: Bool, use_keyring: Bool) -> Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  match fixture:
    case Cert.CertificateWithKeyring{certificate, Cert.KeyringEntry{_, wrapped_key} <> Nil{}}:
      Cert.reveal_field_decrypted(certificate, name, auth, Bool.pick(+List<U32>, use_keyring, wrapped_key, Nil{}), certifier_sec(), subject_private(), False{})
    case _:
      Fail{Cert.InvalidField{}}

def fixture_reveal(name: +List<U32>, auth: Bool, use_keyring: Bool, fixture: Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>) -> Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  match fixture:
    case Done{envelope}:
      fixture_reveal.envelope(envelope, name, auth, use_keyring)
    case Fail{e}:
      Fail{e}

def reveal_lane(id: String, expected: String, name: +List<U32>, auth: Bool, use_keyring: Bool) -> (String & Bool):
  reveal_out(id, fixture_reveal(name, auth, use_keyring, signed_fixture()), expected)

def run(+id: String, +cap: String, +evalue: String) -> (String & Bool):
  match cap:
    case "sig-valid":
      sig_lane(id, evalue, signed_fixture())
    case "sig-invalid":
      expect(id, sig_name(Cert.verify_certificate_signature(cert())), "value", evalue)
    case "trust-trusted":
      trust_lane(id, True{}, False{}, evalue)
    case "trust-untrusted":
      trust_lane(id, False{}, False{}, evalue)
    case "trust-revoked":
      trust_lane(id, True{}, True{}, evalue)
    case "reveal-ok":
      reveal_lane(id, evalue, email_name(), True{}, True{})
    case "reveal-unauth":
      reveal_lane(id, evalue, email_name(), False{}, True{})
    case "reveal-decrypt-fail":
      reveal_lane(id, evalue, email_name(), True{}, False{})
    case "reveal-missing":
      reveal_lane(id, evalue, [122, 122, 122], True{}, True{})
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +ek <> tail:
          match tail:
            case +ev <> rest:
              match rest:
                case Nil{}:
                  run(id, cap, ev)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "short-line")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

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

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: certificates_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: certificates_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
