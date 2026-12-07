import Base
import ./messages_runner.bend as Batch
import ../pkgs/protocols/messages_real.bend as Msg

# Compile the exact SDK codec cases separately from the crypto interop entrypoint.

# The separators make field boundaries part of the comparison.
def fields_hex(fields: +List<+List<U32>>) -> String:
  match fields:
    case Nil{}:
      SNil{}
    case field <> Nil{}:
      Batch.hex_str_go(field, SNil{})
    case field <> rest:
      Batch.hex_str_go(field, SNil{}) ++ "," ++ fields_hex(rest)

def expect_fields(+id: String, +kind: String, +expected: String, fields: +List<+List<U32>>) -> (String & Bool):
  +matches = String.eq(kind, "ok") && String.eq(expected, fields_hex(fields))
  Batch.verdict_go(id, matches, "field-mismatch")

def parse_signed_fields(+id: String, +kind: String, +expected: String, result: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> (String & Bool):
  match result:
    case Done{Msg.SignedEnvelope{signer, verifier, key_id, signature}}:
      expect_fields(id, kind, expected, [signer, verifier, key_id, signature])
    case Fail{error}:
      Batch.expect_err(id, Batch.err_name(error), kind, expected)

def parse_encrypted_fields(+id: String, +kind: String, +expected: String, result: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> (String & Bool):
  match result:
    case Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}}:
      expect_fields(id, kind, expected, [version, sender, recipient, key_id, ciphertext])
    case Fail{error}:
      Batch.expect_err(id, Batch.err_name(error), kind, expected)

def decode_fields.go(fields: +List<String>, parsed: Maybe<+List<U32>>, acc: +List<+List<U32>>) -> Maybe<+List<+List<U32>>>:
  match fields parsed:
    case Nil{} Some{bytes}:
      Some{List.reverse(&2, +List<U32>, bytes <> acc)}
    case field <> rest Some{bytes}:
      decode_fields.go(rest, Batch.hex_to_bytes(field), bytes <> acc)
    case _ None{}:
      None{}

def decode_fields(fields: +List<String>) -> Maybe<+List<+List<U32>>>:
  match fields:
    case Nil{}:
      Some{Nil{}}
    case field <> rest:
      decode_fields.go(rest, Batch.hex_to_bytes(field), Nil{})

def direct_serialize.decoded(encrypted: Bool, fields: +List<+List<U32>>, +id: String, +kind: String, +expected: String) -> (String & Bool):
  match encrypted fields:
    case False{} signer <> verifier <> key_id <> signature <> Nil{}:
      Batch.expect_hex(id, kind, expected, Msg.serialize_signed(Msg.SignedEnvelope{signer, verifier, key_id, signature}))
    case True{} version <> sender <> recipient <> key_id <> ciphertext <> Nil{}:
      Batch.expect_hex(id, kind, expected, Msg.serialize_encrypted(Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}))
    case _ _:
      Batch.verdict_go(id, False{}, "bad-envelope-fields")

def direct_serialize.result(parsed: Maybe<+List<+List<U32>>>, encrypted: Bool, +id: String, +kind: String, +expected: String) -> (String & Bool):
  match parsed:
    case Some{fields}:
      direct_serialize.decoded(encrypted, fields, id, kind, expected)
    case None{}:
      Batch.verdict_go(id, False{}, "bad-hex")

def direct_serialize(fields: +List<String>, encrypted: Bool, +id: String, +rev: +List<String>) -> (String & Bool):
  match fields:
    case kind <> expected <> Nil{}:
      direct_serialize.result(decode_fields(List.reverse(&2, String, rev)), encrypted, id, kind, expected)
    case field <> rest:
      direct_serialize(rest, encrypted, id, field <> rev)
    case Nil{}:
      Batch.verdict_go(id, False{}, "short-line")

def parse_fields(parsed: Maybe<+List<U32>>, encrypted: Bool, +id: String, +kind: String, +expected: String) -> (String & Bool):
  match parsed encrypted:
    case Some{wire} False{}:
      parse_signed_fields(id, kind, expected, Msg.parse_signed(wire))
    case Some{wire} True{}:
      parse_encrypted_fields(id, kind, expected, Msg.parse_encrypted(wire))
    case None{} _:
      Batch.verdict_go(id, False{}, "bad-hex")

def parse_case(fields: +List<String>, encrypted: Bool, +id: String) -> (String & Bool):
  match fields:
    case wire <> kind <> expected <> Nil{}:
      parse_fields(Batch.hex_to_bytes(wire), encrypted, id, kind, expected)
    case _:
      Batch.verdict_go(id, False{}, "bad-parse-fields")

def run_case(cap: String, +id: String, fields: +List<String>) -> (String & Bool):
  match cap:
    case "parse-signed-fields":
      parse_case(fields, False{}, id)
    case "parse-encrypted-fields":
      parse_case(fields, True{}, id)
    case "serialize-signed-fields":
      direct_serialize(fields, False{}, id, Nil{})
    case "serialize-encrypted-fields":
      direct_serialize(fields, True{}, id, Nil{})
    case _:
      Batch.verdict_go(id, False{}, "unknown-capability")

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case id <> cap <> rest:
      run_case(cap, id, rest)
    case _:
      ("FAIL bad-line empty", False{})

def run_line(line: String) -> (String & Bool):
  run_fields(Batch.split_pipe(line))

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +fails: Nat) -> IO(Unit):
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
                      IO.bind(Unit, Unit, IO.print(Batch.result_line(fails)), u => IO.exit(Batch.exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_line(Batch.strip_lf(raw))}, (file2, Done{SNil{}}), fails)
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
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (fails + 1n : Nat))))

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: messages_codec_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: messages_codec_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
