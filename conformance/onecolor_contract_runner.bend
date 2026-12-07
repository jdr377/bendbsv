import Base
import ../pkgs/protocols/onecolor.bend as OneColor
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the 1Color suites (bsv-plan-cat-onecolor).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The constants are re-derived from the BRC-162 wire format rules
# (tokens/0162.md); the BRC pins no byte-level test vectors.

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

def coin_tag(c: OneColor.Coin) -> String:
  match c:
    case OneColor.DeployFixed{_}:
      "ok"
    case OneColor.DeployAuthority{}:
      "ok"
    case OneColor.Value{_, _}:
      "ok"
    case OneColor.Authority{_}:
      "ok"

def result_tag(e: OneColor.OneColorError) -> String:
  match e:
    case OneColor.BadId{}:
      "BadId"
    case OneColor.BadAmount{}:
      "BadAmount"
    case OneColor.BadDrop{}:
      "BadDrop"
    case OneColor.BadPayloadDrop{}:
      "BadPayloadDrop"
    case OneColor.BadCoinRole{}:
      "BadCoinRole"
    case OneColor.OverBalance{}:
      "OverBalance"
    case OneColor.BadOutpoint{}:
      "BadOutpoint"
    case OneColor.ScriptParseFailed{}:
      "ScriptParseFailed"
    case OneColor.MissingDependency{}:
      "MissingDependency"

def balance_result_tag(r: Result<&2, &2, OneColor.OneColorError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def needed_result_tag(r: Result<&2, &2, OneColor.OneColorError, Unit>) -> String:
  match r:
    case Fail{e}:
      result_tag(e)
    case Done{_}:
      "ok"

def coin_result_tag(r: Result<&2, &2, OneColor.OneColorError, OneColor.CoinParse>) -> String:
  match r:
    case Done{p}:
      match p:
        case OneColor.CoinParse{coin, payload}:
          coin_tag(coin)
    case Fail{e}:
      result_tag(e)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def value_32_bytes() -> +List<U32>:
  [32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 2, 136, 19, 109]

def value_36_bytes() -> +List<U32>:
  [36, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 5, 0, 0, 0, 2, 136, 19, 109]

def deploy_fixed_bytes() -> +List<U32>:
  [0, 4, 64, 111, 64, 1, 109, 118, 169, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 136, 172]

def deploy_authority_bytes() -> +List<U32>:
  [0, 0, 109, 118, 169, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 136, 172]

def authority_bytes() -> +List<U32>:
  [32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 0, 109]

def payload_bytes() -> +List<U32>:
  [32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 2, 136, 19, 109, 3, 170, 187, 204, 117, 118, 169, 20, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 136, 172]

def bad_id_len_bytes() -> +List<U32>:
  [33, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 0, 109]

def id_36_vout0_bytes() -> +List<U32>:
  [36, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 0, 0, 0, 0, 2, 136, 19, 109]

def bad_amount_zero_bytes() -> +List<U32>:
  [0, 1, 0, 109]

def negative_amount_bytes() -> +List<U32>:
  [0, 8, 0, 0, 0, 0, 0, 0, 0, 128, 109]

def nonminimal_amount_bytes() -> +List<U32>:
  [0, 2, 5, 0, 109]

def op1_16_amount_bytes() -> +List<U32>:
  [0, 85, 109]

def max_amount_bytes() -> +List<U32>:
  [0, 9, 255, 255, 255, 255, 255, 255, 255, 255, 0, 109]

def txid_bytes() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def ta_max() -> OneColor.TokenAmount:
  OneColor.TokenAmount{U64.U64{4294967295, 4294967295}}

def ta_500() -> OneColor.TokenAmount:
  OneColor.TokenAmount{U64.U64{500, 0}}

def ta_300() -> OneColor.TokenAmount:
  OneColor.TokenAmount{U64.U64{300, 0}}

def ta_400() -> OneColor.TokenAmount:
  OneColor.TokenAmount{U64.U64{400, 0}}

def authority_refs() -> +List<OneColor.CoinId>:
  Con{OneColor.CoinId{txid_bytes(), 0}, Nil{}}

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "onecolor-coin-value-ok":
      coin_result_tag(OneColor.coin_check(value_32_bytes()))
    case "onecolor-coin-value-36-ok":
      coin_result_tag(OneColor.coin_check(value_36_bytes()))
    case "onecolor-coin-deploy-fixed-ok":
      coin_result_tag(OneColor.coin_check(deploy_fixed_bytes()))
    case "onecolor-coin-deploy-authority-ok":
      coin_result_tag(OneColor.coin_check(deploy_authority_bytes()))
    case "onecolor-coin-authority-ok":
      coin_result_tag(OneColor.coin_check(authority_bytes()))
    case "onecolor-coin-payload-ok":
      coin_result_tag(OneColor.coin_check(payload_bytes()))
    case "onecolor-coin-op1-16-amount-ok":
      coin_result_tag(OneColor.coin_check(op1_16_amount_bytes()))
    case "onecolor-coin-max-amount-ok":
      coin_result_tag(OneColor.coin_check(max_amount_bytes()))
    case "onecolor-id-bad-len":
      coin_result_tag(OneColor.coin_check(bad_id_len_bytes()))
    case "onecolor-id-36-vout0-reject":
      coin_result_tag(OneColor.coin_check(id_36_vout0_bytes()))
    case "onecolor-amount-zero-push-reject":
      coin_result_tag(OneColor.coin_check(bad_amount_zero_bytes()))
    case "onecolor-amount-negative-reject":
      coin_result_tag(OneColor.coin_check(negative_amount_bytes()))
    case "onecolor-amount-nonminimal-reject":
      coin_result_tag(OneColor.coin_check(nonminimal_amount_bytes()))
    case "onecolor-id-text-0":
      OneColor.coin_id_text(OneColor.CoinId{txid_bytes(), 0})
    case "onecolor-id-text-7":
      OneColor.coin_id_text(OneColor.CoinId{txid_bytes(), 7})
    case "onecolor-balance-ok":
      balance_result_tag(OneColor.balance_check([ta_500(), ta_300()], [ta_400(), ta_400()], []))
    case "onecolor-balance-over":
      balance_result_tag(OneColor.balance_check([ta_500()], [ta_400(), ta_400()], []))
    case "onecolor-balance-mint-ok":
      balance_result_tag(OneColor.balance_check([], [ta_max(), ta_max()], authority_refs()))
    case "onecolor-balance-u64-max-ok":
      balance_result_tag(OneColor.balance_check([ta_max(), ta_max()], [ta_max(), ta_max()], []))
    case "onecolor-needed-backend-missing":
      needed_result_tag(OneColor.needed_backend_result())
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
      IO.bind(Unit, Unit, IO.print("usage: onecolor_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: onecolor_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
