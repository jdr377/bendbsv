import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/certificates.bend as Certificates

# Contract-boundary runner for the identity certificate suites
# (bsv-plan-cat-certificates).
# Line: <id>|<cap>|<hex arg>...|<expected.kind>|<expected.value>
# Kinds: ok (value "-" or the expected lowercase hex), error (value = error
# name), bool (value true|false). Every capability has a fixed argument arity.
# Capabilities (arity):
#   field-entry (2), certificate-type (1), certificate-serial (1),
#   identity-key (1), outpoint-text (1), revocation-disabled (2),
#   signature (1), keyring-value (1), certificate-core (11).
# outpoint-text takes the hex of the ASCII text form (`<txid hex>.<vout>`);
# revocation-disabled takes (txid hex, vout as 4-byte big-endian hex).
# certificate-core takes type, serial, subject, certifier, txid, 4-byte
# big-endian vout, two name/value pairs in input order, and signature.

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

def srev(+xs: +List<String>, acc: +List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      srev(t, h <> acc)

def hex_to_bytes_go(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

def hex_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_to_string_go(t, acc ++ SCon{Chr{b}, SNil{}})

def hex_to_string.go(m: Maybe<+List<U32>>) -> Maybe<String>:
  match m:
    case Some{bs}:
      Some{hex_to_string_go(bs, SNil{})}
    case None{}:
      None{}

def hex_to_string(+s: String) -> Maybe<String>:
  hex_to_string.go(hex_to_bytes(s))

def hex_fold(+bs: +List<U32>, acc: U32) -> U32:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_fold(t, (U32.add(U32.mul(acc, 256), b) : U32))

def hex_to_u32.go(m: Maybe<+List<U32>>) -> Maybe<U32>:
  match m:
    case Some{bs}:
      Some{hex_fold(bs, 0)}
    case None{}:
      None{}

def hex_to_u32(+s: String) -> Maybe<U32>:
  hex_to_u32.go(hex_to_bytes(s))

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
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.mod(b, 16)), SNil{}}})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def err_name(e: Certificates.CertError) -> String:
  match e:
    case Certificates.BadType{}:
      "BadType"
    case Certificates.BadSerial{}:
      "BadSerial"
    case Certificates.BadIdentityKey{}:
      "BadIdentityKey"
    case Certificates.BadRevocation{}:
      "BadRevocation"
    case Certificates.BadFieldName{}:
      "BadFieldName"
    case Certificates.BadFieldValue{}:
      "BadFieldValue"
    case Certificates.BadFieldCount{}:
      "BadFieldCount"
    case Certificates.BadField{}:
      "BadField"
    case Certificates.BadSignature{}:
      "BadSignature"
    case Certificates.BadEncoding{}:
      "BadEncoding"
    case Certificates.BadKeyring{}:
      "BadKeyring"
    case Certificates.MissingDependency{}:
      "MissingDependency"
    case Certificates.UnsupportedVersion{}:
      "UnsupportedVersion"

def expect_err.pick(+id: String, +name: String, +evalue: String, is_error: Bool) -> (String & Bool):
  match is_error:
    case True{}:
      verdict_go(id, String.eq(name, evalue), "wrong-error")
    case False{}:
      verdict_go(id, False{}, "expected-error-got-success")

def expect_err(+id: String, +name: String, +ekind: String, evalue: String) -> (String & Bool):
  expect_err.pick(id, name, evalue, String.eq(ekind, "error"))

def expect_ok.pick(+id: String, is_ok: Bool) -> (String & Bool):
  match is_ok:
    case True{}:
      verdict_go(id, True{}, "unexpected")
    case False{}:
      verdict_go(id, False{}, "expected-ok-got-other")

def expect_ok(+id: String, +ekind: String) -> (String & Bool):
  expect_ok.pick(id, String.eq(ekind, "ok"))

def expect_bool(+id: String, b: Bool, +evalue: String) -> (String & Bool):
  match b:
    case True{}:
      verdict_go(id, String.eq(evalue, "true"), "bool-mismatch")
    case False{}:
      verdict_go(id, String.eq(evalue, "false"), "bool-mismatch")

def hex_or_dash.go(+id: String, +ekind: String, evalue: String, +bs: +List<U32>, dash: Bool) -> (String & Bool):
  match dash:
    case True{}:
      expect_ok(id, ekind)
    case False{}:
      verdict_go(id, String.eq(ekind, "ok") && String.eq(evalue, hex_str_go(bs, SNil{})), "hex-mismatch")

def hex_or_dash(+id: String, +ekind: String, +evalue: String, +bs: +List<U32>) -> (String & Bool):
  hex_or_dash.go(id, ekind, evalue, bs, String.eq(evalue, "-"))

def fin_bytes(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Certificates.CertError, +List<U32>>) -> (String & Bool):
  match r:
    case Done{bs}:
      hex_or_dash(id, ekind, evalue, bs)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_gate(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Certificates.CertError, Certificates.CertificateType>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_gate_serial(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Certificates.CertError, Certificates.CertificateSerial>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_gate_key(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Certificates.CertError, +List<U32>>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def fin_gate_outpoint(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Certificates.CertError, Certificates.Outpoint>) -> (String & Bool):
  match r:
    case Done{_}:
      expect_ok(id, ekind)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

# --- capability lanes ---------------------------------------------------------

def cap_field_entry.go2(+id: String, +ekind: String, evalue: String, nm: Maybe<+List<U32>>, vm: Maybe<+List<U32>>) -> (String & Bool):
  match nm:
    case Some{nb}:
      match vm:
        case Some{vb}:
          fin_bytes(id, ekind, evalue, Certificates.field_entry(nb, vb))
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_field_entry.go(+id: String, +ekind: String, evalue: String, +n: String, +v: String) -> (String & Bool):
  cap_field_entry.go2(id, ekind, evalue, hex_to_bytes(n), hex_to_bytes(v))

def cap_field_entry(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +n <> rest:
      match rest:
        case +v <> tail:
          match tail:
            case Nil{}:
              cap_field_entry.go(id, ekind, evalue, n, v)
            case _:
              verdict_go(id, False{}, "too-many-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_certificate_type.go2(+id: String, +ekind: String, evalue: String, m: Maybe<+List<U32>>) -> (String & Bool):
  match m:
    case Some{bs}:
      fin_gate(id, ekind, evalue, Certificates.certificate_type(bs))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_certificate_type.go(+id: String, +ekind: String, evalue: String, +a: String) -> (String & Bool):
  cap_certificate_type.go2(id, ekind, evalue, hex_to_bytes(a))
def cap_certificate_type(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_certificate_type.go(id, ekind, evalue, a)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_certificate_serial.go2(+id: String, +ekind: String, evalue: String, m: Maybe<+List<U32>>) -> (String & Bool):
  match m:
    case Some{bs}:
      fin_gate_serial(id, ekind, evalue, Certificates.certificate_serial(bs))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_certificate_serial.go(+id: String, +ekind: String, evalue: String, +a: String) -> (String & Bool):
  cap_certificate_serial.go2(id, ekind, evalue, hex_to_bytes(a))
def cap_certificate_serial(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_certificate_serial.go(id, ekind, evalue, a)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_identity_key.go2(+id: String, +ekind: String, evalue: String, m: Maybe<+List<U32>>) -> (String & Bool):
  match m:
    case Some{bs}:
      fin_gate_key(id, ekind, evalue, Certificates.identity_key(bs))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_identity_key.go(+id: String, +ekind: String, evalue: String, +a: String) -> (String & Bool):
  cap_identity_key.go2(id, ekind, evalue, hex_to_bytes(a))
def cap_identity_key(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_identity_key.go(id, ekind, evalue, a)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_outpoint_text.go2(+id: String, +ekind: String, evalue: String, m: Maybe<String>) -> (String & Bool):
  match m:
    case Some{text}:
      fin_gate_outpoint(id, ekind, evalue, Certificates.outpoint_from_text(text))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_outpoint_text.go(+id: String, +ekind: String, evalue: String, +a: String) -> (String & Bool):
  cap_outpoint_text.go2(id, ekind, evalue, hex_to_string(a))
def cap_outpoint_text(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_outpoint_text.go(id, ekind, evalue, a)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_revocation_disabled.go3(+id: String, +ekind: String, evalue: String, r: Result<&2, &2, Certificates.CertError, Certificates.Outpoint>) -> (String & Bool):
  match r:
    case Done{o}:
      expect_bool(id, Certificates.revocation_is_disabled(o), evalue)
    case Fail{e}:
      expect_err(id, err_name(e), ekind, evalue)

def cap_revocation_disabled.go2(+id: String, +ekind: String, evalue: String, tm: Maybe<+List<U32>>, em: Maybe<U32>) -> (String & Bool):
  match tm:
    case Some{txb}:
      match em:
        case Some{v32}:
          cap_revocation_disabled.go3(id, ekind, evalue, Certificates.outpoint(txb, v32))
        case None{}:
          verdict_go(id, False{}, "bad-hex")
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_revocation_disabled.go(+id: String, +ekind: String, evalue: String, +t: String, +v: String) -> (String & Bool):
  cap_revocation_disabled.go2(id, ekind, evalue, hex_to_bytes(t), hex_to_u32(v))

def cap_revocation_disabled(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +t <> rest:
      match rest:
        case +v <> tail:
          match tail:
            case Nil{}:
              cap_revocation_disabled.go(id, ekind, evalue, t, v)
            case _:
              verdict_go(id, False{}, "too-many-args")
        case _:
          verdict_go(id, False{}, "short-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_signature.go2(+id: String, +ekind: String, evalue: String, m: Maybe<+List<U32>>) -> (String & Bool):
  match m:
    case Some{bs}:
      fin_bytes(id, ekind, evalue, Certificates.certificate_signature(bs))
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_signature.go(+id: String, +ekind: String, evalue: String, +a: String) -> (String & Bool):
  cap_signature.go2(id, ekind, evalue, hex_to_bytes(a))
def cap_signature(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_signature.go(id, ekind, evalue, a)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

def cap_keyring_value.go2(+id: String, +ekind: String, evalue: String, m: Maybe<+List<U32>>) -> (String & Bool):
  match m:
    case Some{bs}:
      expect_bool(id, Certificates.keyring_value_ok(bs), evalue)
    case None{}:
      verdict_go(id, False{}, "bad-hex")

def cap_keyring_value.go(+id: String, +ekind: String, evalue: String, +a: String) -> (String & Bool):
  cap_keyring_value.go2(id, ekind, evalue, hex_to_bytes(a))
def cap_keyring_value(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match args:
    case +a <> tail:
      match tail:
        case Nil{}:
          cap_keyring_value.go(id, ekind, evalue, a)
        case _:
          verdict_go(id, False{}, "too-many-args")
    case _:
      verdict_go(id, False{}, "short-args")

# Render each member of the structural record as colon-separated hex. The
# four output-index bytes are big-endian in this fixture format.
def core_hex(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def core_fields_hex(+fields: +List<Certificates.CertField>) -> String:
  match fields:
    case Nil{}:
      SNil{}
    case Certificates.CertField{name, value} <> rest:
      core_hex(name) ++ ":" ++ core_hex(value) ++ ":" ++ core_fields_hex(rest)

def core_record_hex(certificate: Certificates.Certificate) -> String:
  match certificate:
    case Certificates.Certificate{type_id, serial, subject, certifier, txid, +vout, fields, signature}:
      core_hex(type_id) ++ ":" ++ core_hex(serial) ++ ":" ++
      core_hex(subject) ++ ":" ++ core_hex(certifier) ++ ":" ++ core_hex(txid) ++ ":" ++
      core_hex([U32.shrn(vout, 24n), U32.mod(U32.shrn(vout, 16n), 256), U32.mod(U32.shrn(vout, 8n), 256), U32.mod(vout, 256)]) ++ ":" ++
      core_fields_hex(fields) ++ core_hex(signature)

def fin_core(+id: String, +ekind: String, evalue: String, result: Result<&2, &2, Certificates.CertError, Certificates.Certificate>) -> (String & Bool):
  match result:
    case Done{certificate}:
      verdict_go(id, String.eq(ekind, "ok") && String.eq(evalue, core_record_hex(certificate)), "record-mismatch")
    case Fail{err}:
      expect_err(id, err_name(err), ekind, evalue)

def decode_core_args.cons(head: Maybe<+List<U32>>, rest: Maybe<+List<+List<U32>>>) -> Maybe<+List<+List<U32>>>:
  match head rest:
    case Some{bs} Some{tail}:
      Some{bs <> tail}
    case _ _:
      None{}

def decode_core_args(+args: +List<String>) -> Maybe<+List<+List<U32>>>:
  match args:
    case Nil{}:
      Some{[]}
    case arg <> rest:
      decode_core_args.cons(hex_to_bytes(arg), decode_core_args(rest))

def cap_certificate_core.decoded(+id: String, +ekind: String, evalue: String, args: Maybe<+List<+List<U32>>>) -> (String & Bool):
  match args:
    case Some{type_id <> serial <> subject <> certifier <> txid <> vout <> name1 <> value1 <> name2 <> value2 <> signature <> []}:
      fields : +List<Certificates.CertField> = [Certificates.CertField{name1, value1}, Certificates.CertField{name2, value2}]
      fin_core(id, ekind, evalue, Certificates.certificate_core(type_id, serial, subject, certifier, txid, hex_fold(vout, 0), fields, signature))
    case _:
      verdict_go(id, False{}, "invalid-core-args")

def cap_certificate_core(+id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  cap_certificate_core.decoded(id, ekind, evalue, decode_core_args(args))

def lane_dispatch(cap: String, +id: String, +ekind: String, evalue: String, +args: +List<String>) -> (String & Bool):
  match cap:
    case "field-entry":
      cap_field_entry(id, ekind, evalue, args)
    case "certificate-type":
      cap_certificate_type(id, ekind, evalue, args)
    case "certificate-serial":
      cap_certificate_serial(id, ekind, evalue, args)
    case "identity-key":
      cap_identity_key(id, ekind, evalue, args)
    case "outpoint-text":
      cap_outpoint_text(id, ekind, evalue, args)
    case "revocation-disabled":
      cap_revocation_disabled(id, ekind, evalue, args)
    case "signature":
      cap_signature(id, ekind, evalue, args)
    case "keyring-value":
      cap_keyring_value(id, ekind, evalue, args)
    case "certificate-core":
      cap_certificate_core(id, ekind, evalue, args)
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_line.dispatch2(+cap: String, +id: String, rev: +List<String>) -> (String & Bool):
  match rev:
    case +evalue <> r1:
      match r1:
        case +ekind <> args_rev:
          +args = srev(args_rev, Nil{})
          lane_dispatch(cap, id, ekind, evalue, args)
        case _:
          ("FAIL short-line", False{})
    case _:
      ("FAIL short-line", False{})

def run_line.fields(+id: String, +cap: String, +rest: +List<String>) -> (String & Bool):
  run_line.dispatch2(cap, id, srev(rest, Nil{}))

def run_line.head(fields: +List<String>) -> (String & Bool):
  match fields:
    case +id <> rest:
      match rest:
        case +cap <> rest2:
          run_line.fields(id, cap, rest2)
        case _:
          ("FAIL bad-line empty", False{})
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_line.head(split_pipe(line))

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
      IO.bind(Unit, Unit, IO.print("usage: certificates_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: certificates_contract_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
