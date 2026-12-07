import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/crypto/rabin.bend as Rabin
import ../pkgs/protocols/wallet_math.bend as WalletMath

# Feed retained public fixture arguments and expected outcomes to the real
# verifier, parser, hash and route. Repeat specifications store one byte and
# a 32-bit little-endian count so peak-length inputs stay compact on disk.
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

def hex_to_bytes_go(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def hex_to_bytes(+s: String) -> Maybe<+List<U32>>:
  hex_to_bytes_go(Bytes.from_hex(s))

type Observation is Data:
  Observation{kind: String, value: String}
  BadFixture{}

def invalid_name(reason: Rabin.InvalidReason) -> String:
  match reason:
    case Rabin.InvalidByte{}:
      "InvalidByte"
    case Rabin.MalformedFrame{}:
      "MalformedFrame"
    case Rabin.NonMinimalNumber{}:
      "NonMinimalNumber"
    case Rabin.NegativeNumber{}:
      "NegativeNumber"
    case Rabin.WrongModulusWidth{}:
      "WrongModulusWidth"
    case Rabin.InvalidModulusShape{}:
      "InvalidModulusShape"
    case Rabin.SignatureWidthMismatch{}:
      "SignatureWidthMismatch"
    case Rabin.SignatureOutOfRange{}:
      "SignatureOutOfRange"
    case Rabin.PaddingOutOfRange{}:
      "PaddingOutOfRange"
    case Rabin.SignatureMismatch{}:
      "SignatureMismatch"

def error_outcome(error: Rabin.VerifyError) -> Observation:
  match error:
    case Rabin.Invalid{reason}:
      Observation{"error", invalid_name(reason)}
    case Rabin.Unsupported{Rabin.ShortSignatureEncoding{}}:
      Observation{"error", "ShortSignatureEncoding"}
    case Rabin.ResourceLimit{Rabin.MessageBytes{}}:
      Observation{"error", "MessageBytes"}

def verify_outcome(r: Result<&2, &2, Rabin.VerifyError, Unit>) -> Observation:
  match r:
    case Done{_}:
      Observation{"bool", "true"}
    case Fail{e}:
      error_outcome(e)

def hex_string(bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case h <> t:
      Bytes.byte_hex(h) ++ hex_string(t)

def as_hex(bytes: +List<U32>) -> Observation:
  Observation{"hex", hex_string(bytes)}

def digest_outcome(r: Result<&2, &2, Rabin.VerifyError, +List<U32>>) -> Observation:
  match r:
    case Done{digest}:
      as_hex(digest)
    case Fail{e}:
      error_outcome(e)

def word_bytes(+word: U32) -> +List<U32>:
  [U32.and(word, 255), U32.shrn(word, 8n)]

def limbs_bytes(limbs: +List<U32>) -> +List<U32>:
  match limbs:
    case Nil{}:
      Nil{}
    case h <> t:
      List.append(&2, U32, word_bytes(h), limbs_bytes(t))

def padding_outcome(r: Result<&2, &2, Rabin.VerifyError, Rabin.PublicSig>) -> Observation:
  match r:
    case Done{Rabin.PublicSig{_, _, p}}:
      as_hex(word_bytes(p))
    case Fail{e}:
      error_outcome(e)

def parsed_padding(r: Result<&2, &2, Rabin.VerifyError, Rabin.PublicKey>, signature: +List<U32>) -> Observation:
  match r:
    case Done{key}:
      padding_outcome(Rabin.parse_sign_result(key, signature))
    case Fail{e}:
      error_outcome(e)

def padding_lane(width: Maybe<Rabin.Width>, key: +List<U32>, signature: +List<U32>) -> Observation:
  match width:
    case Some{w}:
      parsed_padding(Rabin.parse_key_result(w, key), signature)
    case None{}:
      BadFixture{}

def keysig_verify(parsed: Result<&2, &2, Rabin.VerifyError, Rabin.PublicKey>, message: +List<U32>, packed: Result<&2, &2, Rabin.VerifyError, Rabin.PublicSig>) -> Observation:
  match parsed packed:
    case Fail{e} _:
      error_outcome(e)
    case Done{_} Fail{e}:
      error_outcome(e)
    case Done{key} Done{sig}:
      verify_outcome(WalletMath.verify_rabin(key, message, sig))

def keysig_residue(parsed: Result<&2, &2, Rabin.VerifyError, Rabin.PublicKey>, packed: Result<&2, &2, Rabin.VerifyError, Rabin.PublicSig>) -> Observation:
  match parsed packed:
    case Fail{e} _:
      error_outcome(e)
    case Done{_} Fail{e}:
      error_outcome(e)
    case Done{Rabin.PublicKey{width, modulus}} Done{Rabin.PublicSig{_, sig, pad}}:
      as_hex(limbs_bytes(Rabin.residue(Rabin.width_limbs(width), modulus, sig, pad)))

def numeric_lane(width: Maybe<Rabin.Width>, sig_width: Maybe<Rabin.Width>, message: +List<U32>, key: +List<U32>, signature: +List<U32>, padding: U32, residue_only: Bool) -> Observation:
  match width sig_width residue_only:
    case Some{w} Some{sw} False{}:
      keysig_verify(Rabin.make_public_key(w, key), message, Rabin.make_public_signature(sw, signature, padding))
    case Some{w} Some{sw} True{}:
      keysig_residue(Rabin.make_public_key(w, key), Rabin.make_public_signature(sw, signature, padding))
    case _ _ _:
      BadFixture{}

def repeat_blocks(n: Nat, +block: +List<U32>, acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_blocks(p, block, List.append(&2, U32, block, acc))

def repeat_message.go(+byte: U32, +count: U32, bounded: Bool) -> Maybe<+List<U32>>:
  match bounded:
    case False{}:
      None{}
    case True{}:
      +block = List.replicate(U32, 64n, byte)
      Some{repeat_blocks(U32.to_nat(U32.div(count, 64)), block, List.replicate(U32, U32.to_nat(U32.mod(count, 64)), byte))}

def repeat_message(spec: +List<U32>) -> Maybe<+List<U32>>:
  match spec:
    case [byte, b0, b1, b2, b3]:
      +count = (b0 + 256 * b1 + 65536 * b2 + 16777216 * b3 : U32)
      repeat_message.go(byte, count, U32.is_le(count, 1048577))
    case _:
      None{}

def word(lo: U32, hi: U32) -> U32:
  (lo + 256 * hi : U32)

def route_request_error(e: WalletMath.WalletMathError) -> String:
  match e:
    case WalletMath.MethodMismatch{}:
      "MethodMismatch"
    case WalletMath.BadOperation{}:
      "BadOperation"
    case WalletMath.BadBits{}:
      "BadBits"
    case WalletMath.BadLogicalId{}:
      "BadLogicalId"
    case WalletMath.BadKeyId{}:
      "BadKeyId"
    case WalletMath.BadPlaintext{}:
      "BadPlaintext"
    case _:
      "InvalidRabinRequest"

def route_outcome(r: Result<&2, &2, WalletMath.RabinRouteError, WalletMath.RabinRoute>) -> Observation:
  match r:
    case Done{WalletMath.StandardWalletProtocol{}}:
      Observation{"status", "ordinary"}
    case Done{WalletMath.ForwardRabin{_}}:
      Observation{"status", "forwarded"}
    case Fail{WalletMath.ReservedProtocol{}}:
      Observation{"error", "ReservedProtocol"}
    case Fail{WalletMath.UnknownPermissionModule{}}:
      Observation{"error", "UnknownPermissionModule"}
    case Fail{WalletMath.InvalidSecurityLevel{}}:
      Observation{"error", "InvalidSecurityLevel"}
    case Fail{WalletMath.SignerUnavailable{}}:
      Observation{"error", "SignerUnavailable"}
    case Fail{WalletMath.InvalidRabinRequest{e}}:
      Observation{"error", route_request_error(e)}

def route_lane(method: +List<U32>, protocol: +List<U32>, plaintext: +List<U32>, key_id: +List<U32>, flags: +List<U32>) -> Observation:
  match flags:
    case [security, 1]:
      route_outcome(WalletMath.route_rabin(WalletMath.carrier_text(protocol),
        WalletMath.RabinCarrierArgs{WalletMath.carrier_text(method), security, plaintext, key_id, WalletMath.SelfPeer{}, False{}, None{}},
        WalletMath.WalletMathAvailable{}))
    case [security, 0]:
      route_outcome(WalletMath.route_rabin(WalletMath.carrier_text(protocol),
        WalletMath.RabinCarrierArgs{WalletMath.carrier_text(method), security, plaintext, key_id, WalletMath.SelfPeer{}, False{}, None{}},
        WalletMath.rabin_arithmetic_availability()))
    case _:
      BadFixture{}

def transcript_input(bits: U32, message: Maybe<+List<U32>>, key_result: +List<U32>, sign_result: +List<U32>) -> Observation:
  match message:
    case Some{bytes}:
      verify_outcome(WalletMath.verify_rabin_transcript(bits, bytes, key_result, sign_result))
    case None{}:
      BadFixture{}

def digest_input(bytes: Maybe<+List<U32>>) -> Observation:
  match bytes:
    case Some{message}:
      digest_outcome(Rabin.message_digest(message))
    case None{}:
      BadFixture{}

def decoded(cap: String, fields: +List<+List<U32>>) -> Observation:
  match cap fields:
    case "transcript" Con{Con{lo, Con{hi, Nil{}}}, Con{message, Con{key, Con{sig, Nil{}}}}}:
      transcript_input(word(lo, hi), Some{message}, key, sig)
    case "transcript-repeat" Con{Con{lo, Con{hi, Nil{}}}, Con{spec, Con{key, Con{sig, Nil{}}}}}:
      transcript_input(word(lo, hi), repeat_message(spec), key, sig)
    case "verify" Con{Con{lo, Con{hi, Nil{}}}, Con{Con{slo, Con{shi, Nil{}}}, Con{message, Con{key, Con{sig, Con{Con{p0, Con{p1, Con{p2, Con{p3, Nil{}}}}}, Nil{}}}}}}}:
      numeric_lane(Rabin.width_from_bits(word(lo, hi)), Rabin.width_from_bits(word(slo, shi)), message, key, sig,
        (p0 + 256 * p1 + 65536 * p2 + 16777216 * p3 : U32), False{})
    case "residue" Con{Con{lo, Con{hi, Nil{}}}, Con{key, Con{sig, Con{Con{p0, Con{p1, Nil{}}}, Nil{}}}}}:
      +bits = word(lo, hi)
      numeric_lane(Rabin.width_from_bits(bits), Rabin.width_from_bits(bits), Nil{}, key, sig, word(p0, p1), True{})
    case "padding" Con{Con{lo, Con{hi, Nil{}}}, Con{key, Con{sig, Nil{}}}}:
      padding_lane(Rabin.width_from_bits(word(lo, hi)), key, sig)
    case "digest" Con{message, Nil{}}:
      digest_input(Some{message})
    case "digest-repeat" Con{spec, Nil{}}:
      digest_input(repeat_message(spec))
    case "route" Con{method, Con{protocol, Con{plaintext, Con{key_id, Con{flags, Nil{}}}}}}:
      route_lane(method, protocol, plaintext, key_id, flags)
    case _ _:
      BadFixture{}

def verdict(+id: String, matches: Bool, +reason: String) -> (String & Bool):
  match matches:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def check_outcome(+id: String, expected_kind: String, expected_value: String, actual: Observation) -> (String & Bool):
  match actual:
    case Observation{kind, +value}:
      verdict(id, String.eq(expected_kind, kind) && String.eq(expected_value, value), "unexpected " ++ value)
    case BadFixture{}:
      verdict(id, False{}, "bad fixture input")

def decode_fields(fields: +List<String>, +acc: +List<+List<U32>>, +id: String, cap: String, preceding: Maybe<+List<U32>>) -> (String & Bool):
  match fields preceding:
    case Con{kind, Con{expected, Nil{}}} None{}:
      check_outcome(id, kind, expected, decoded(cap, List.reverse(&2, +List<U32>, acc)))
    case Con{kind, Con{expected, Nil{}}} Some{bytes}:
      check_outcome(id, kind, expected, decoded(cap, List.reverse(&2, +List<U32>, bytes <> acc)))
    case Con{_, Nil{}} _:
      verdict(id, False{}, "missing fixture fields")
    case Nil{} _:
      verdict(id, False{}, "missing fixture fields")
    case Con{h, tail} Some{bytes}:
      decode_fields(tail, bytes <> acc, id, cap, hex_to_bytes(h))
    case Con{_, _} None{}:
      verdict(id, False{}, "invalid hex fixture argument")

def dispatch(id: String, cap: String, fields: +List<String>) -> (String & Bool):
  match fields:
    case h <> t:
      decode_fields(t, Nil{}, id, cap, hex_to_bytes(h))
    case Nil{}:
      verdict(id, False{}, "missing fixture arguments")

def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case Nil{}:
      ("FAIL bad-line empty", False{})
    case +id <> +rest:
      match rest:
        case Nil{}:
          ("FAIL " ++ id ++ " short-line", False{})
        case +cap <> +args:
          dispatch(id, cap, args)

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

# IO driver.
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
          pair => fixture_loop(512n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: rabin_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: rabin_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
