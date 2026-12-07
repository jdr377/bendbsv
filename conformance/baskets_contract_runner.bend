import Base
import ../pkgs/protocols/baskets.bend as Bk
import ../pkgs/wallet/amounts.bend as Amounts
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the basket suites (bsv-plan-cat-baskets).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.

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
    case +b <> t:
      hex_str_go(t, acc ++ SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.mod(b, 16)), SNil{}}})

def byte_str(+bs: +List<U32>) -> String:
  hex_str_go(bs, SNil{})

def result_tag(e: Bk.BasketsError) -> String:
  match e:
    case Bk.BadBasketName{}:
      "BadBasketName"
    case Bk.BalancePrefixForbidden{}:
      "BalancePrefixForbidden"
    case Bk.BadOutpoint{}:
      "BadOutpoint"
    case Bk.BadCertifier{}:
      "BadCertifier"
    case Bk.BadSerialNumber{}:
      "BadSerialNumber"
    case Bk.BadCertificateType{}:
      "BadCertificateType"
    case Bk.BadOutput{}:
      "BadOutput"
    case Bk.UnsupportedModuleProfile{}:
      "UnsupportedModuleProfile"
    case Bk.BalanceOverflow{}:
      "BalanceOverflow"
    case Bk.BadModuleQuery{}:
      "BadModuleQuery"
    case Bk.BadBalanceQuery{}:
      "BadBalanceQuery"
    case Bk.MissingDependency{}:
      "MissingDependency"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- pinned constants ---

def txid_32() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def txid_31() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def txid_pair_a() -> +List<U32>:
  [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]

def txid_pair_b() -> +List<U32>:
  [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]

def certifier_02() -> +List<U32>:
  [2, 148, 196, 121, 247, 98, 246, 186, 169, 127, 188, 212, 57, 53, 100, 193, 215, 189, 131, 54, 235, 209, 89, 40, 19, 91, 188, 245, 117, 205, 26, 113, 161]

def certifier_03() -> +List<U32>:
  [3, 148, 196, 121, 247, 98, 246, 186, 169, 127, 188, 212, 57, 53, 100, 193, 215, 189, 131, 54, 235, 209, 89, 40, 19, 91, 188, 245, 117, 205, 26, 113, 161]

def certifier_04() -> +List<U32>:
  [4, 148, 196, 121, 247, 98, 246, 186, 169, 127, 188, 212, 57, 53, 100, 193, 215, 189, 131, 54, 235, 209, 89, 40, 19, 91, 188, 245, 117, 205, 26, 113, 161]

def serial_32() -> +List<U32>:
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, 170, 180, 190, 200, 210, 220, 230]

def serial_31() -> +List<U32>:
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, 170, 180, 190, 200, 210, 220]

def type_32() -> +List<U32>:
  [65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65]

def type_31() -> +List<U32>:
  [65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65]

def max_u64() -> U64.U64:
  U64.U64{4294967295, 4294967295}

def max_candidate(+txid : +List<U32>) -> Amounts.WideCandidate:
  Amounts.WideCandidate{txid, 0, max_u64(), Nil{}}

def u64_253() -> U64.U64:
  U64.U64{253, 0}

def u64_252() -> U64.U64:
  U64.U64{252, 0}

def u64_10() -> U64.U64:
  U64.U64{10, 0}

def u64_0() -> U64.U64:
  U64.U64{0, 0}

def two_outputs() -> +List<Bk.BasketOutput>:
  Con{Bk.BasketOutput{txid_pair_a(), 0, u64_253()}, Con{Bk.BasketOutput{txid_pair_b(), 7, u64_10()}, Nil{}}}

def bad_outputs() -> +List<Bk.BasketOutput>:
  Con{Bk.BasketOutput{txid_31(), 0, u64_10()}, Nil{}}

def run_out_res(r: Result<&2, &2, Bk.BasketsError, Bk.BasketOutput>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_rem_res(r: Result<&2, &2, Bk.BasketsError, Bk.BasketRemovalRequest>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_del_res(r: Result<&2, &2, Bk.BasketsError, Bk.CertificateDeletionRequest>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_list_res(r: Result<&2, &2, Bk.BasketsError, Bk.ListOutputsResult>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_sum_res(r: Result<&2, &2, Bk.BasketsError, U64.U64>) -> String:
  match r:
    case Done{t}:
      byte_str(Bk.total_varint(t))
    case Fail{e}:
      result_tag(e)

def run_unit_res(r: Result<&2, &2, Bk.BasketsError, String>) -> String:
  match r:
    case Done{m}:
      m
    case Fail{e}:
      result_tag(e)

def query_go(r: Result<&2, &2, Bk.BasketsError, Bk.QueryKind>) -> String:
  match r:
    case Done{k}:
      match k:
        case Bk.OrdinaryListing{basket}:
          SCon{Chr{108}, SCon{Chr{58}, SNil{}}} ++ basket
        case Bk.OrdinaryBalance{basket}:
          SCon{Chr{98}, SCon{Chr{58}, SNil{}}} ++ basket
        case Bk.ModuleBalance{module, basket}:
          SCon{Chr{109}, SCon{Chr{58}, SNil{}}} ++ module ++ SCon{Chr{44}, SNil{}} ++ basket
    case Fail{e}:
      result_tag(e)

def candidates_max_max() -> +List<Amounts.WideCandidate>:
  Con{max_candidate(txid_pair_a()), Con{max_candidate(txid_pair_b()), Nil{}}}

def candidate_max() -> +List<Amounts.WideCandidate>:
  Con{max_candidate(txid_pair_a()), Nil{}}

def port_go(p: Bk.BasketsPort) -> String:
  match p:
    case Bk.Unavailable{}:
      "Unavailable"
    case Bk.Available{}:
      "Available"

def run_rem_result(r: Bk.BasketRemovalResult) -> String:
  match r:
    case Bk.BasketRemovalResult{removed}:
      match removed:
        case True{}:
          "ok"
        case False{}:
          "false"

def run_del_result(r: Bk.CertificateDeletionResult) -> String:
  match r:
    case Bk.CertificateDeletionResult{deleted}:
      match deleted:
        case True{}:
          "ok"
        case False{}:
          "false"

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "bk-removal-request-ok":
      run_rem_res(Bk.removal_request(txid_32(), 3, "todo tokens"))
    case "bk-removal-balance-prefixed":
      run_rem_res(Bk.removal_request(txid_32(), 3, "balance savings"))
    case "bk-removal-balance-prefixed-casefold":
      run_rem_res(Bk.removal_request(txid_32(), 3, "Balance Tokens"))
    case "bk-removal-bad-txid":
      run_rem_res(Bk.removal_request(txid_31(), 3, "todo tokens"))
    case "bk-removal-p-prefixed":
      run_rem_res(Bk.removal_request(txid_32(), 3, "p module"))
    case "bk-removal-result-ok":
      run_rem_result(Bk.removal_result(True{}))
    case "bk-deletion-request-ok":
      run_del_res(Bk.deletion_request(certifier_02(), serial_32(), type_32()))
    case "bk-deletion-request-03-prefix-ok":
      run_del_res(Bk.deletion_request(certifier_03(), serial_32(), type_32()))
    case "bk-deletion-certifier-bad-prefix":
      run_del_res(Bk.deletion_request(certifier_04(), serial_32(), type_32()))
    case "bk-deletion-short-serial":
      run_del_res(Bk.deletion_request(certifier_02(), serial_31(), type_32()))
    case "bk-deletion-short-type":
      run_del_res(Bk.deletion_request(certifier_02(), serial_32(), type_31()))
    case "bk-deletion-result-ok":
      run_del_result(Bk.deletion_result(True{}))
    case "bk-query-ordinary-ok":
      query_go(Bk.query_kind("todo tokens"))
    case "bk-query-balance-ok":
      query_go(Bk.query_kind("balance savings"))
    case "bk-query-balance-forbidden-p":
      query_go(Bk.query_kind("balance p module basket"))
    case "bk-query-balance-empty-target":
      query_go(Bk.query_kind("balance "))
    case "bk-query-balance-double-space-ok":
      query_go(Bk.query_kind("balance  savings"))
    case "bk-query-module-balance-ok":
      query_go(Bk.query_kind("p foo balance bar"))
    case "bk-query-module-balance-missing-basket":
      query_go(Bk.query_kind("p foo balance"))
    case "bk-query-module-balance-double-space":
      query_go(Bk.query_kind("p  foo balance bar"))
    case "bk-query-module-balance-balance-target":
      query_go(Bk.query_kind("p foo balance balance bar"))
    case "bk-query-module-balance-unsupported":
      run_unit_res(Bk.module_profile_supported(Bk.UnsupportedModule{"foo"}))
    case "bk-query-module-balance-supported-ok":
      run_unit_res(Bk.module_profile_supported(Bk.SupportedModule{"foo"}))
    case "bk-balance-empty":
      run_sum_res(Bk.sum_balance(Nil{}))
    case "bk-balance-supported-limit-ok":
      run_sum_res(Bk.sum_balance(candidate_max()))
    case "bk-balance-overflow":
      run_sum_res(Bk.sum_balance(candidates_max_max()))
    case "bk-balance-varint-252":
      byte_str(Bk.total_varint(u64_252()))
    case "bk-balance-varint-253":
      byte_str(Bk.total_varint(u64_253()))
    case "bk-balance-varint-max":
      byte_str(Bk.total_varint(max_u64()))
    case "bk-ordinary-listing-result-ok":
      run_list_res(Bk.list_outputs_result(u64_10(), two_outputs()))
    case "bk-ordinary-listing-empty-ok":
      run_list_res(Bk.list_outputs_result(u64_0(), Nil{}))
    case "bk-ordinary-listing-result-bad-output":
      run_list_res(Bk.list_outputs_result(u64_10(), bad_outputs()))
    case "bk-output-ok":
      run_out_res(Bk.basket_output(txid_pair_a(), 7, u64_253()))
    case "bk-output-bad-txid":
      run_out_res(Bk.basket_output(txid_31(), 7, u64_253()))
    case "bk-storage-port-unavailable":
      port_go(Bk.storage_port_availability())
    case "bk-module-aggregation-port-unavailable":
      port_go(Bk.module_aggregation_port_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: baskets_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: baskets_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
