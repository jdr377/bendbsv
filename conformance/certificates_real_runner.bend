import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/certificates_real.bend as Cert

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

def sig_str(v: Cert.SigValidity) -> String:
  match v:
    case Cert.SigValid{}:
      "SigValid"
    case Cert.SigInvalid{}:
      "SigInvalid"

def trust_str(v: Cert.TrustStatus) -> String:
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

def reveal_result(r: Result<&2, &2, Cert.RevealError, Cert.RevealedField>) -> String:
  match r:
    case Done{field}:
      match field:
        case Cert.RevealedField{+name, +plaintext}:
          "Done:" ++ byte_str(name) ++ ":" ++ byte_str(plaintext)
    case Fail{e}:
      reveal_err(e)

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

def expect(+id: String, got: String, evalue: String) -> (String & Bool):
  verdict_go(id, String.eq(got, evalue), "mismatch")

# Generate the fixture-specific certificate from checked hex arguments at
# runtime. This keeps full-width cryptographic operations out of the compiler
# normalizer and preserves all published SDK cases.
def hex_copy(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case None{}:
      None{}
    case Some{bytes}:
      Some{Common.byte_list_copy(bytes)}

def decode_args.cons(head: Maybe<+List<U32>>, tail: Maybe<+List<+List<U32>>>) -> Maybe<+List<+List<U32>>>:
  match head tail:
    case Some{bytes} Some{rest}:
      Some{bytes <> rest}
    case _ _:
      None{}

def decode_args(args: +List<String>) -> Maybe<+List<+List<U32>>>:
  match args:
    case Nil{}:
      Some{Nil{}}
    case head <> tail:
      decode_args.cons(hex_copy(Bytes.from_hex(head)), decode_args(tail))

type FixtureOperation is Data:
  Verify{}
  Preimage{}
  KeyId{}
  Invoice{}
  MasterFieldInvoice{}
  VerifierFieldInvoice{}
  Reveal{}
  Trust{}
  Binary{}
  BinaryPreimage{}
  BinaryReveal{}
  DirectAcquisition{}
  FieldFrame{}
  Roundtrip{}
  Sign{}
  Unknown{}

def op_if(cond: Bool, hit: FixtureOperation, rest: FixtureOperation) -> FixtureOperation:
  match cond:
    case True{}:
      hit
    case False{}:
      rest

def operation.wire(+cap: String) -> FixtureOperation:
  op_if(String.eq(cap, "cert-sdk-trust-seal"), Trust{},
  op_if(String.eq(cap, "direct-acquisition"), DirectAcquisition{},
  op_if(String.eq(cap, "binary"), Binary{},
  op_if(String.eq(cap, "binary-preimage"), BinaryPreimage{},
  op_if(String.eq(cap, "binary-reveal"), BinaryReveal{},
  op_if(String.eq(cap, "field-frame"), FieldFrame{},
  op_if(String.eq(cap, "keyring-roundtrip"), Roundtrip{},
  op_if(String.eq(cap, "sign"), Sign{},
  Unknown{}))))))))

def operation.reveal_b(+cap: String) -> FixtureOperation:
  op_if(String.eq(cap, "cert-sdk-reveal-missing"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-original-missing"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-wrong-counterparty"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-tampered-keyring"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-tampered-field"), Reveal{},
  operation.wire(cap))))))

def operation.reveal_a(+cap: String) -> FixtureOperation:
  op_if(String.eq(cap, "cert-sdk-reveal-alpha-master"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-beta-master"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-alpha-verifier"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-beta-verifier"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-unauthorized"), Reveal{},
  op_if(String.eq(cap, "cert-sdk-reveal-original-unauthorized"), Reveal{},
  operation.reveal_b(cap)))))))

def operation.meta(+cap: String) -> FixtureOperation:
  op_if(String.eq(cap, "cert-sdk-preimage"), Preimage{},
  op_if(String.eq(cap, "cert-sdk-key-id"), KeyId{},
  op_if(String.eq(cap, "cert-sdk-signature-invoice"), Invoice{},
  op_if(String.eq(cap, "cert-sdk-master-field-invoice-alpha"), MasterFieldInvoice{},
  op_if(String.eq(cap, "cert-sdk-verifier-field-invoice-alpha"), VerifierFieldInvoice{},
  operation.reveal_a(cap))))))

def operation(+cap: String) -> FixtureOperation:
  op_if(String.eq(cap, "cert-sdk-verify"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-sig-tampered"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-subject-tampered"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-certifier-tampered"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-serial-tampered"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-txid-tampered"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-vout-tampered"), Verify{},
  op_if(String.eq(cap, "cert-sdk-verify-field-tampered"), Verify{},
  operation.meta(cap)))))))))

def result_bytes(result: Result<&2, &2, Cert.RevealError, +List<U32>>) -> String:
  match result:
    case Done{bytes}:
      byte_str(bytes)
    case Fail{error}:
      reveal_err(error)

def binary(result: Result<&2, &2, Cert.RevealError, Cert.Certificate>) -> String:
  match result:
    case Done{+cert}:
      sig_str(Cert.verify_certificate_signature(cert)) ++ ":" ++ result_bytes(Cert.serialize_certificate_binary(cert))
    case Fail{error}:
      reveal_err(error)

def parsed_preimage(parsed: Result<&2, &2, Cert.RevealError, Cert.Certificate>) -> String:
  match parsed:
    case Done{cert}:
      result_bytes(Cert.certificate_preimage.build(cert))
    case Fail{error}:
      reveal_err(error)

def reveal_binary(parsed: Result<&2, &2, Cert.RevealError, Cert.Certificate>, name: +List<U32>,
  priv: +List<U32>, peer: +List<U32>, wrapped: +List<U32>) -> String:
  match parsed:
    case Done{cert}:
      reveal_result(Cert.reveal_field_decrypted(cert, name, True{}, wrapped, peer, priv, False{}))
    case Fail{error}:
      reveal_err(error)

def with_fields(+cert: Cert.Certificate, fields: +List<Cert.CertField>) -> Cert.Certificate:
  match cert:
    case Cert.Certificate{type_id, serial, subject, certifier, txid, vout, old, signature}:
      Cert.Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}

def reveal_envelope(envelope: Cert.CertificateWithKeyring, +name: +List<U32>, +subject: +List<U32>, verifier_priv: +List<U32>, expected_wrap: +List<U32>) -> Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  match envelope:
    case Cert.CertificateWithKeyring{cert, Cert.KeyringEntry{entry_name, +wrapped} <> Nil{}}:
      do Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
        _ : Unit <- Cert.require_field(Cert.bytes_eq(entry_name, name) && Cert.bytes_eq(wrapped, expected_wrap))
        field : Cert.RevealedField <- Cert.reveal_field_decrypted(cert, name, True{}, wrapped, subject, verifier_priv, True{})
        return field
    case _:
      Fail{Cert.InvalidField{}}

def verifier_roundtrip(envelope: Cert.CertificateWithKeyring, +name: +List<U32>, subject_priv: +List<U32>, verifier_pub: +List<U32>, verifier_priv: +List<U32>, iv: +List<U32>, expected_wrap: +List<U32>) -> Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  match envelope:
    case Cert.CertificateWithKeyring{+cert, keyring}:
      match cert:
        case Cert.Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
          do Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
            entries : +List<Cert.KeyringEntry> <- Cert.create_keyring_for_verifier(cert, keyring, [Cert.RevealRequest{name, iv}], subject_priv, verifier_pub)
            wire : +List<U32> <- Cert.encode_certificate_with_keyring(Cert.CertificateWithKeyring{cert, entries})
            parsed : Cert.CertificateWithKeyring <- Cert.decode_certificate_with_keyring(wire)
            field : Cert.RevealedField <- reveal_envelope(parsed, name, subject, verifier_priv, expected_wrap)
            return field

def master_roundtrip(+cert: Cert.Certificate, master: Cert.MasterFields, name: +List<U32>, subject_priv: +List<U32>, verifier_pub: +List<U32>, verifier_priv: +List<U32>, iv: +List<U32>, expected_wrap: +List<U32>) -> Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  match master:
    case Cert.MasterFields{fields, entries}:
      do Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
        wire : +List<U32> <- Cert.encode_certificate_with_keyring(Cert.CertificateWithKeyring{with_fields(cert, fields), entries})
        parsed : Cert.CertificateWithKeyring <- Cert.decode_certificate_with_keyring(wire)
        result : Cert.RevealedField <- verifier_roundtrip(parsed, name, subject_priv, verifier_pub, verifier_priv, iv, expected_wrap)
        return result

def fixture_roundtrip(parsed: Result<&2, &2, Cert.RevealError, Cert.Certificate>, +input: +List<Cert.PlainField>, selected: +List<U32>, +subject_priv: +List<U32>, verifier_pub: +List<U32>, verifier_priv: +List<U32>, verifier_iv: +List<U32>, expected_wrap: +List<U32>) -> Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  match parsed:
    case Fail{error}:
      Fail{error}
    case Done{+cert}:
      match cert:
        case Cert.Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
          do Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
            master : Cert.MasterFields <- Cert.encrypt_certificate_fields(input, subject_priv, certifier)
            result : Cert.RevealedField <- master_roundtrip(cert, master, selected, subject_priv, verifier_pub, verifier_priv, verifier_iv, expected_wrap)
            return result

def sign_fixture(cert: Cert.Certificate, priv: +List<U32>) -> Result<&2, &2, Cert.RevealError, +List<U32>>:
  match cert:
    case Cert.Certificate{type_id, serial, subject, certifier, txid, vout, fields, signature}:
      Cert.sign_certificate(type_id, serial, subject, certifier, txid, vout, fields, priv)

def direct_entries(parts: +List<+List<U32>>) -> +List<Cert.KeyringEntry>:
  match parts:
    case name <> wrapped <> tail:
      Cert.KeyringEntry{name, wrapped} <> direct_entries(tail)
    case _:
      Nil{}

def direct_result(result: Result<&2, &2, Cert.RevealError, Unit>) -> String:
  match result:
    case Done{_}:
      "Accepted"
    case Fail{e}:
      reveal_err(e)

def fixture_trust(+cert: Cert.Certificate, certifier: +List<U32>) -> String:
  match cert:
    case Cert.Certificate{_, _, _, _, txid, vout, _, _}:
      +obs : Cert.RevocationObservation = Cert.RevocationObservation{txid, vout, Cert.OutpointUnspent{}}
      +policy : Cert.TrustPolicy = Cert.OutpointTrustPolicy{[certifier], Cert.RevocationView{[obs], Nil{}}}
      trust_str(Cert.trust_status(cert, policy)) ++ "/" ++ sig_str(Cert.verify_certificate_signature(cert))

def core.operation(op: FixtureOperation, +id: String, +cert: Cert.Certificate, type_id: +List<U32>, serial: +List<U32>, certifier: +List<U32>, extra: +List<+List<U32>>, expected: String) -> (String & Bool):
  match op extra:
    case Verify{} Nil{}:
      expect(id, sig_str(Cert.verify_certificate_signature(cert)), expected)
    case Preimage{} Nil{}:
      expect(id, byte_str(Cert.certificate_preimage(cert)), expected)
    case KeyId{} Nil{}:
      expect(id, byte_str(Cert.certificate_key_id(type_id, serial)), expected)
    case Invoice{} Nil{}:
      expect(id, byte_str(Cert.certificate_signature_invoice(type_id, serial)), expected)
    case Trust{} Nil{}:
      expect(id, fixture_trust(cert, certifier), expected)
    case Reveal{} name <> priv <> peer <> wrapped <> (verifier <> Nil{}) <> (allowed <> Nil{}) <> Nil{}:
      expect(id, reveal_result(Cert.reveal_field_decrypted(cert, name, U32.is_eq(allowed, 1), wrapped, peer, priv, U32.is_eq(verifier, 1))), expected)
    case Sign{} priv <> Nil{}:
      expect(id, result_bytes(sign_fixture(cert, priv)), expected)
    case _ _:
      verdict_go(id, False{}, "bad-certificate-fixture")

def core(op: FixtureOperation, id: String, +cert: Cert.Certificate, extra: +List<+List<U32>>, expected: String) -> (String & Bool):
  match cert:
    case Cert.Certificate{type_id, serial, subject, +certifier, txid, vout, fields, signature}:
      core.operation(op, id, cert, type_id, serial, certifier, extra, expected)

def decoded(parsed: Maybe<+List<+List<U32>>>, op: FixtureOperation, +id: String, expected: String) -> (String & Bool):
  match parsed op:
    case Some{wire <> Nil{}} Binary{}:
      expect(id, binary(Cert.parse_certificate_binary(wire)), expected)
    case Some{wire <> Nil{}} BinaryPreimage{}:
      expect(id, parsed_preimage(Cert.parse_certificate_binary(wire)), expected)
    case Some{wire <> name <> priv <> peer <> wrapped <> Nil{}} BinaryReveal{}:
      expect(id, reveal_binary(Cert.parse_certificate_binary(wire), name, priv, peer, wrapped), expected)
    case Some{wire <> priv <> peer <> entries} DirectAcquisition{}:
      +result = Result.bind(&2, &2, Cert.RevealError, Cert.Certificate, Unit, Cert.parse_certificate_binary(wire), cert => Cert.validate_direct_acquisition(cert, direct_entries(entries), peer, priv))
      expect(id, direct_result(result), expected)
    case Some{name <> value <> Nil{}} FieldFrame{}:
      expect(id, byte_str(Cert.field_frame(name, value)), expected)
    case Some{name <> Nil{}} MasterFieldInvoice{}:
      expect(id, byte_str(Cert.certificate_field_encryption_invoice_master(name)), expected)
    case Some{serial <> name <> Nil{}} VerifierFieldInvoice{}:
      expect(id, byte_str(Cert.certificate_field_encryption_invoice_verifier(serial, name)), expected)
    case Some{wire <> +name <> first <> key <> iv <> master_iv <> second_name <> second <> second_key <> second_iv <> second_master_iv <> subject_priv <> verifier_pub <> verifier_priv <> verifier_iv <> expected_wrap <> Nil{}} Roundtrip{}:
      +input : +List<Cert.PlainField> = [Cert.PlainField{name, first, key, iv, master_iv}, Cert.PlainField{second_name, second, second_key, second_iv, second_master_iv}]
      expect(id, reveal_result(fixture_roundtrip(Cert.parse_certificate_binary(wire), input, name, subject_priv, verifier_pub, verifier_priv, verifier_iv, expected_wrap)), expected)
    case Some{type_id <> serial <> subject <> certifier <> txid <> (vout <> Nil{}) <> first_name <> first_value <> second_name <> second_value <> signature <> extra} _:
      core(op, id, Cert.Certificate{type_id, serial, subject, certifier, txid, vout, [Cert.CertField{first_name, first_value}, Cert.CertField{second_name, second_value}], signature}, extra, expected)
    case _ _:
      verdict_go(id, False{}, "invalid-certificate-arguments")

def run_fields.expect(kind: String, id: String, cap: String, args: +List<String>, expected: String) -> (String & Bool):
  match kind:
    case "value":
      decoded(decode_args(args), operation(cap), id, expected)
    case _:
      verdict_go(id, False{}, "unknown-expected-kind")

def run_fields.header(fields: +List<String>, kind: String, expected: String) -> (String & Bool):
  match fields:
    case id <> cap <> args:
      run_fields.expect(kind, id, cap, args, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case expected <> kind <> tail:
      run_fields.header(List.reverse(&2, String, tail), kind, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(List.reverse(&2, String, split_pipe(line)))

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
      IO.bind(Unit, Unit, IO.print("usage: certificates_real_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: certificates_real_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), r => run_file(r))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
