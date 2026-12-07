import Base
import ./hd_contract_runner.bend as Contract
import ../pkgs/protocols/hd.bend as Profile
import ../pkgs/protocols/common.bend as Common
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/crypto/hd.bend as Runtime

# Data-driven native HD runner. Inputs and independent oracle values come
# from conformance.py's hex-argument fixture batch.

def error_text(error: Runtime.HdError) -> String:
  match error:
    case Runtime.ProfileError{profile}:
      Contract.result_tag(profile)
    case Runtime.InvalidSeed{}:
      "InvalidSeed"
    case Runtime.InvalidMaster{}:
      "InvalidMaster"
    case Runtime.InvalidChild{}:
      "InvalidChild"
    case Runtime.InvalidPublicKey{}:
      "InvalidPublicKey"
    case Runtime.InvalidEncoding{}:
      "InvalidEncoding"
    case Runtime.BadPassphrase{}:
      "BadPassphrase"
    case Runtime.KdfError{_}:
      "KdfError"
    case Runtime.CurveError{}:
      "CurveError"

def show_text(result: Result<&2, &2, Runtime.HdError, String>) -> String:
  match result:
    case Fail{error}:
      error_text(error)
    case Done{text}:
      text

def show_key(result: Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>) -> String:
  match result:
    case Fail{error}:
      error_text(error)
    case Done{key}:
      show_text(Runtime.encode_base58check(key))

def to_ascii(bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case head <> tail:
      SCon{Chr{head}, to_ascii(tail)}

def to_hex(bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case head <> tail:
      String.append(Bytes.byte_hex(head), to_hex(tail))

def show_bytes(result: Result<&2, &2, Runtime.HdError, +List<U32>>) -> String:
  match result:
    case Fail{error}:
      error_text(error)
    case Done{bytes}:
      to_hex(bytes)

def show_binary(result: Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>) -> String:
  match result:
    case Fail{error}:
      error_text(error)
    case Done{key}:
      show_bytes(Runtime.serialize(key))

def show_words(result: Result<&2, &2, Runtime.HdError, +List<String>>) -> String:
  match result:
    case Fail{error}:
      error_text(error)
    case Done{words}:
      Runtime.mnemonic_sentence(words)

def derive.path(master: Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>, path: Result<&2, &2, Profile.HdError, Profile.DerivationPath>) -> Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>:
  match master:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      match path:
        case Fail{error}:
          Fail{Runtime.ProfileError{error}}
        case Done{components}:
          Runtime.derive_path(key, components)

def derive(seed: +List<U32>, path: +List<U32>) -> Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>:
  derive.path(Runtime.master(seed), Profile.parse_path(to_ascii(path)))

def neuter(result: Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>) -> Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      Runtime.neuter(key)

def derive_index(retry: Bool, +key: Profile.ExtendedKey, index: U32) -> Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>:
  match retry:
    case True{}:
      # The cryptographic invalidity is rare. Drive its ordinary retry state
      # with a synthetic error, then run the real CKDpub for the next index.
      Runtime.derive_child_retry.result(1n, Runtime.retry_parent_index(key, index), Fail{Runtime.InvalidChild{}}, key)
    case False{}:
      Runtime.derive_child(key, index)

def child(result: Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>, index_bytes: +List<U32>, retry: Bool) -> Result<&2, &2, Runtime.HdError, Profile.ExtendedKey>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      match index_bytes:
        case [a, b, c, d]:
          derive_index(retry, key, Hash.word4(a, b, c, d))
        case _:
          Fail{Runtime.InvalidEncoding{}}

def split_words(sentence: String, +current: String) -> +List<String>:
  match sentence:
    case SNil{}:
      [current]
    case SCon{Chr{32}, tail}:
      Con{current, split_words(tail, SNil{})}
    case SCon{letter, tail}:
      split_words(tail, String.append(current, SCon{letter, SNil{}}))

def run_case(cap: String, a: +List<U32>, b: +List<U32>) -> Maybe<String>:
  match cap:
    case "xprv":
      Some{show_key(derive(a, b))}
    case "xpub":
      Some{show_key(neuter(derive(a, b)))}
    case "ckd":
      Some{show_key(child(Runtime.decode_base58check(to_ascii(a)), b, False{}))}
    case "retry":
      Some{show_key(child(Runtime.decode_base58check(to_ascii(a)), b, True{}))}
    case "binary-master":
      Some{show_binary(Runtime.master(a))}
    case "binary-text":
      Some{show_binary(Runtime.decode_base58check(to_ascii(a)))}
    case "parse":
      Some{show_key(Runtime.parse(a))}
    case "seed":
      Some{show_bytes(Runtime.seed_from_mnemonic_nfkd(split_words(to_ascii(a), SNil{}), b))}
    case "brc75":
      Some{show_bytes(Runtime.brc75_key_from_mnemonic_nfkd(split_words(to_ascii(a), SNil{}), b))}
    case "words":
      Some{show_words(Runtime.mnemonic_from_entropy(a))}
    case _:
      None{}

def copy_hex(result: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match result:
    case Some{bytes}:
      Some{Common.byte_list_copy(bytes)}
    case None{}:
      None{}

def compare_case(value: Maybe<String>, id: String, expected: String) -> (String & Bool):
  match value:
    case Some{actual}:
      Contract.expect_value(id, actual, expected)
    case None{}:
      Contract.verdict_go(id, False{}, "unknown-capability")
def compare(a: Maybe<+List<U32>>, b: Maybe<+List<U32>>, id: String, cap: String, expected: String) -> (String & Bool):
  match a:
    case Some{bytes_a}:
      match b:
        case Some{bytes_b}:
          compare_case(run_case(cap, bytes_a, bytes_b), id, expected)
        case None{}:
          Contract.verdict_go(id, False{}, "invalid-second-hex-argument")
    case None{}:
      Contract.verdict_go(id, False{}, "invalid-first-hex-argument")

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case [id, cap, a, b, "value", expected]:
      compare(copy_hex(Bytes.from_hex(a)), copy_hex(Bytes.from_hex(b)), id, cap, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_line(line: String) -> (String & Bool):
  run_fields(Contract.split_pipe(Contract.strip_lf(line)))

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
                      fixture_loop(p, Some{run_line(raw)}, (file2, Done{SNil{}}), passes, fails)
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
      IO.bind(Unit, Unit, IO.print("usage: hd_runtime_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: hd_runtime_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
