import Base
import ../pkgs/protocols/bsv21.bend as Bsv21
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the bsv-21 suites (bsv-plan-cat-bsv21).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The pinned constants are byte-identical to the BRC texts:
#   BRC-161: operation syntax (0161.md); BRC-163: basket profile (0163.md);
#   BRC-176 §Packet + BRC-233/158/62 (BEEF V1/V2, Subject/Outpoint/Bare);
#   BRC-46: basket name normalization. Local BRC text wins over ts-stack.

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

def result_tag(e: Bsv21.Bsv21Error) -> String:
  match e:
    case Bsv21.BadProtocol{}:
      "BadProtocol"
    case Bsv21.BadOp{}:
      "BadOp"
    case Bsv21.MissingId{}:
      "MissingId"
    case Bsv21.BadTokenId{}:
      "BadTokenId"
    case Bsv21.IdPresence{}:
      "IdPresence"
    case Bsv21.MissingAmount{}:
      "MissingAmount"
    case Bsv21.BadAmount{}:
      "BadAmount"
    case Bsv21.AmountForbidden{}:
      "AmountForbidden"
    case Bsv21.BadDec{}:
      "BadDec"
    case Bsv21.DisplayFieldPresence{}:
      "DisplayFieldPresence"
    case Bsv21.BadIcon{}:
      "BadIcon"
    case Bsv21.BasketNameMismatch{}:
      "BasketNameMismatch"
    case Bsv21.BasketNotValueOp{}:
      "BasketNotValueOp"
    case Bsv21.BasketNotOneSat{}:
      "BasketNotOneSat"
    case Bsv21.BadEnvelopeMagic{}:
      "BadEnvelopeMagic"
    case Bsv21.BadBeefVersion{}:
      "BadBeefVersion"
    case Bsv21.BadEnvelopeLength{}:
      "BadEnvelopeLength"
    case Bsv21.MissingDependency{}:
      "MissingDependency"

def op_result_tag(r: Result<&2, &2, Bsv21.Bsv21Error, Bsv21.Bsv21Operation>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def basket_result_tag(r: Result<&2, &2, Bsv21.Bsv21Error, String>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def eligibility_result_tag(r: Result<&2, &2, Bsv21.Bsv21Error, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def nib_char_go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char_go(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), SNil{}}})

def proof_version_tag(v: Bsv21.ProofVersion) -> String:
  match v:
    case Bsv21.ProofV1{}:
      "V1"
    case Bsv21.ProofV2{}:
      "V2"

def envelope_tag(env: Bsv21.ValidityEnvelope) -> String:
  match env:
    case Bsv21.SubjectEnv{v, txid}:
      "Subject:" ++ proof_version_tag(v) ++ ":" ++ hex_str_go(txid, SNil{})
    case Bsv21.OutpointEnv{v, txid, vout}:
      "Outpoint:" ++ proof_version_tag(v) ++ ":" ++ hex_str_go(txid, SNil{}) ++ ":" ++ hex_str_go(vout, SNil{})
    case Bsv21.BareEnv{v}:
      "Bare:" ++ proof_version_tag(v)

def envelope_result_tag(r: Result<&2, &2, Bsv21.Bsv21Error, Bsv21.ValidityEnvelope>) -> String:
  match r:
    case Done{env}:
      envelope_tag(env)
    case Fail{e}:
      result_tag(e)

def port_tag(p: Bsv21.Bsv21Port) -> String:
  match p:
    case Bsv21.Unavailable{}:
      "Unavailable"
    case Bsv21.Available{}:
      "Available"

def needed_result_tag(r: Result<&2, &2, Bsv21.Bsv21Error, Unit>) -> String:
  match r:
    case Fail{e}:
      result_tag(e)
    case Done{_}:
      "ok"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def good_id() -> String:
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"

def subject_v2_bytes() -> +List<U32>:
  [87, 9, 190, 239, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 2, 0, 190, 239]

def outpoint_v1_bytes() -> +List<U32>:
  [22, 167, 190, 239, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 9, 0, 0, 0, 1, 0, 190, 239]

def bare_v2_bytes() -> +List<U32>:
  [2, 0, 190, 239, 170, 187, 204]

def atomic_bytes() -> +List<U32>:
  [1, 1, 1, 1, 0, 0, 0, 0]

def bad_version_bytes() -> +List<U32>:
  [87, 9, 190, 239, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 3, 0, 190, 239]

def deploy_mint_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "deploy+mint", None{}, Some{"21000000"}, None{}, Some{"8"}, Some{"GOLD"}, Some{"_0"}}

def deploy_auth_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "deploy+auth", None{}, None{}, None{}, Some{"2"}, Some{"STABLE"}, None{}}

def deploy_auth_amt_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "deploy+auth", None{}, Some{"5"}, None{}, None{}, None{}, None{}}

def transfer_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"1000"}, None{}, None{}, None{}, None{}}

def transfer_max_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"18446744073709551615"}, None{}, None{}, None{}, None{}}

def transfer_over_max_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"18446744073709551616"}, None{}, None{}, None{}, None{}}

def transfer_leading_zero_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"01"}, None{}, None{}, None{}, None{}}

def transfer_bad_hex_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abAB_0"}, Some{"5"}, None{}, None{}, None{}, None{}}

def transfer_bad_vout_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_01"}, Some{"5"}, None{}, None{}, None{}, None{}}

def deploy_id_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "deploy+mint", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"100"}, None{}, None{}, None{}, None{}}

def dec19_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "deploy+mint", None{}, Some{"100"}, None{}, Some{"19"}, None{}, None{}}

def dec18_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "deploy+mint", None{}, Some{"100"}, None{}, Some{"18"}, None{}, None{}}

def transfer_sym_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "transfer", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"5"}, None{}, None{}, Some{"GOLD"}, None{}}

def auth_ok_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "auth", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, None{}, None{}, None{}, None{}, None{}}

def auth_amt_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "auth", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, Some{"5"}, None{}, None{}, None{}, None{}}

def mint_missing_amt_op() -> Bsv21.Bsv21Operation:
  Bsv21.Bsv21Operation{"bsv-20", "mint", Some{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_0"}, None{}, None{}, None{}, None{}, None{}}

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "bsv21-op-deploy-mint-ok":
      op_result_tag(Bsv21.operation_check(deploy_mint_op()))
    case "bsv21-op-deploy-auth-ok":
      op_result_tag(Bsv21.operation_check(deploy_auth_op()))
    case "bsv21-op-deploy-auth-forbids-amt":
      op_result_tag(Bsv21.operation_check(deploy_auth_amt_op()))
    case "bsv21-op-transfer-ok":
      op_result_tag(Bsv21.operation_check(transfer_op()))
    case "bsv21-op-auth-ok":
      op_result_tag(Bsv21.operation_check(auth_ok_op()))
    case "bsv21-op-auth-forbids-amt":
      op_result_tag(Bsv21.operation_check(auth_amt_op()))
    case "bsv21-op-mint-missing-amt":
      op_result_tag(Bsv21.operation_check(mint_missing_amt_op()))
    case "bsv21-op-amt-max-ok":
      op_result_tag(Bsv21.operation_check(transfer_max_op()))
    case "bsv21-op-amt-over-max":
      op_result_tag(Bsv21.operation_check(transfer_over_max_op()))
    case "bsv21-op-amt-leading-zero":
      op_result_tag(Bsv21.operation_check(transfer_leading_zero_op()))
    case "bsv21-op-id-bad-hex":
      op_result_tag(Bsv21.operation_check(transfer_bad_hex_op()))
    case "bsv21-op-id-bad-vout":
      op_result_tag(Bsv21.operation_check(transfer_bad_vout_op()))
    case "bsv21-op-deploy-id-presence":
      op_result_tag(Bsv21.operation_check(deploy_id_op()))
    case "bsv21-op-dec-19-reject":
      op_result_tag(Bsv21.operation_check(dec19_op()))
    case "bsv21-op-dec-18-ok":
      op_result_tag(Bsv21.operation_check(dec18_op()))
    case "bsv21-op-display-on-transfer":
      op_result_tag(Bsv21.operation_check(transfer_sym_op()))
    case "bsv21-basket-ok":
      basket_result_tag(Bsv21.basket_check(" bsv21 "))
    case "bsv21-basket-reject":
      basket_result_tag(Bsv21.basket_check("bsv21x"))
    case "bsv21-basket-eligibility-value":
      eligibility_result_tag(Bsv21.basket_eligible("bsv21", "transfer", U64.U64{1, 0}))
    case "bsv21-basket-eligibility-authority":
      eligibility_result_tag(Bsv21.basket_eligible("bsv21", "auth", U64.U64{1, 0}))
    case "bsv21-envelope-subject-v2-ok":
      envelope_result_tag(Bsv21.envelope_check(subject_v2_bytes()))
    case "bsv21-envelope-outpoint-v1-ok":
      envelope_result_tag(Bsv21.envelope_check(outpoint_v1_bytes()))
    case "bsv21-envelope-bare-v2-ok":
      envelope_result_tag(Bsv21.envelope_check(bare_v2_bytes()))
    case "bsv21-envelope-atomic-reject":
      envelope_result_tag(Bsv21.envelope_check(atomic_bytes()))
    case "bsv21-envelope-bad-version":
      envelope_result_tag(Bsv21.envelope_check(bad_version_bytes()))
    case "bsv21-sigma-port-unavailable":
      port_tag(Bsv21.sigma_port_availability())
    case "bsv21-needed-backend-missing":
      needed_result_tag(Bsv21.needed_backend_result())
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
                  expect_value(id, pick_verdicts(cap), value)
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
      IO.bind(Unit, Unit, IO.print("usage: bsv21_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: bsv21_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
