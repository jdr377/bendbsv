import Base
import ../pkgs/protocols/identity_tokens.bend as IT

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

def bool_name(b: Bool) -> String:
  match b:
    case True{}:
      "True"
    case False{}:
      "False"

def run(+id: String, +cap: String, +evalue: String) -> (String & Bool):
  match cap:
    case "fungible-ok":
      verdict_go(id, String.eq(bool_name(IT.fungible_valid(IT.sample_fungible_valid())), evalue), "mismatch")
    case "fungible-bad":
      verdict_go(id, String.eq(bool_name(IT.fungible_valid(IT.sample_fungible_invalid())), evalue), "mismatch")
    case "nft-ok":
      verdict_go(id, String.eq(bool_name(IT.nft_valid(IT.sample_nft_valid())), evalue), "mismatch")
    case "nft-bad":
      verdict_go(id, String.eq(bool_name(IT.nft_valid(IT.sample_nft_invalid())), evalue), "mismatch")
    case "genesis-ok":
      verdict_go(id, String.eq(bool_name(IT.genesis_valid(IT.sample_genesis_valid())), evalue), "mismatch")
    case "genesis-bad":
      verdict_go(id, String.eq(bool_name(IT.genesis_valid(IT.sample_genesis_invalid())), evalue), "mismatch")
    case "identity-output-ok":
      verdict_go(id, String.eq(bool_name(IT.identity_output_valid(IT.sample_identity_output_valid())), evalue), "mismatch")
    case "identity-output-bad":
      verdict_go(id, String.eq(bool_name(IT.identity_output_valid(IT.sample_identity_output_invalid())), evalue), "mismatch")
    case "compliance-ok":
      verdict_go(id, String.eq(bool_name(IT.compliance_rules_valid(IT.sample_compliance_valid())), evalue), "mismatch")
    case "compliance-bad":
      verdict_go(id, String.eq(bool_name(IT.compliance_rules_valid(IT.sample_compliance_invalid())), evalue), "mismatch")
    case "transfer-ok":
      verdict_go(id, String.eq(bool_name(IT.transfer_request_valid(IT.sample_transfer_valid())), evalue), "mismatch")
    case "transfer-bad":
      verdict_go(id, String.eq(bool_name(IT.transfer_request_valid(IT.sample_transfer_invalid())), evalue), "mismatch")
    case "identity-proof-ok":
      verdict_go(id, String.eq(bool_name(IT.identity_proof_valid(IT.sample_identity_proof_valid())), evalue), "mismatch")
    case "identity-proof-bad":
      verdict_go(id, String.eq(bool_name(IT.identity_proof_valid(IT.sample_identity_proof_invalid())), evalue), "mismatch")
    case "attestation-ok":
      verdict_go(id, String.eq(bool_name(IT.compliance_attestation_valid(IT.sample_attestation_valid())), evalue), "mismatch")
    case "attestation-bad":
      verdict_go(id, String.eq(bool_name(IT.compliance_attestation_valid(IT.sample_attestation_invalid())), evalue), "mismatch")
    case "identity-transfer-ok":
      verdict_go(id, String.eq(bool_name(IT.identity_transfer_valid(IT.sample_identity_transfer_valid())), evalue), "mismatch")
    case "identity-transfer-bad":
      verdict_go(id, String.eq(bool_name(IT.identity_transfer_valid(IT.sample_identity_transfer_invalid())), evalue), "mismatch")
    case "hash32-ok":
      verdict_go(id, String.eq(bool_name(IT.hash32(IT.sample_hash32_valid())), evalue), "mismatch")
    case "hash32-bad-byte":
      verdict_go(id, String.eq(bool_name(IT.hash32(IT.sample_hash32_bad_byte())), evalue), "mismatch")
    case "identity-proof-input-match":
      verdict_go(id, String.eq(bool_name(IT.identity_proof_valid(IT.sample_identity_proof_valid())), evalue), "mismatch")
    case "identity-proof-input-mismatch":
      verdict_go(id, String.eq(bool_name(IT.identity_proof_valid(IT.sample_identity_proof_input_mismatch())), evalue), "mismatch")
    case "identity-transfer-input-match":
      verdict_go(id, String.eq(bool_name(IT.identity_transfer_valid(IT.sample_identity_transfer_input_match())), evalue), "mismatch")
    case "identity-transfer-input-mismatch":
      verdict_go(id, String.eq(bool_name(IT.identity_transfer_valid(IT.sample_identity_transfer_input_mismatch())), evalue), "mismatch")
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
      IO.bind(Unit, Unit, IO.print("usage: identity_tokens_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: identity_tokens_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), run_file)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)