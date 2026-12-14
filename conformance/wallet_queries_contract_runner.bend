import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/wallet/permissions.bend as WP
import ../pkgs/wallet/method_types.bend as Methods
import ../pkgs/wallet/queries100.bend as Q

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

# --- pinned bytes

def txid_a() -> +List<U32>:
  [170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170]

def txid_b() -> +List<U32>:
  [187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187]

def savings() -> +List<U32>:
  [115, 97, 118, 105, 110, 103, 115]

def other_basket() -> +List<U32>:
  [111, 116, 104, 101, 114]

def balance_savings() -> +List<U32>:
  [98, 97, 108, 97, 110, 99, 101, 32, 115, 97, 118, 105, 110, 103, 115]

def module_balance() -> +List<U32>:
  [98, 97, 108, 97, 110, 99, 101, 32, 112, 32, 49, 115, 97, 116, 32, 115, 97, 118, 105, 110, 103, 115]

def tag_1() -> +List<U32>:
  [1]

def tag_2() -> +List<U32>:
  [2]

def tag_3() -> +List<U32>:
  [3]

def tags_1_2() -> +List<+List<U32>>:
  Con{tag_1(), Con{tag_2(), Nil{}}}

def tags_1_only() -> +List<+List<U32>>:
  Con{tag_1(), Nil{}}

def consent_authorized() -> WP.WalletDecision:
  WP.PermitAuthorized{"grant-matched"}

def consent_denied() -> WP.WalletDecision:
  WP.PermitDenied{"approval-denied"}

def row_a() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 0, savings(), tags_1_2(), U64.U64{900000000, 0}, True{}, U64.U64{1000000, 0}}

def row_b() -> Q.OutputRow:
  Q.OutputRow{txid_b(), 0, savings(), tags_1_only(), U64.U64{900000000, 0}, True{}, U64.U64{2000000, 0}}

def row_c() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 1, savings(), tags_1_2(), U64.U64{900000000, 0}, True{}, U64.U64{3000000, 0}}

def rows_all() -> +List<Q.OutputRow>:
  Con{row_a(), Con{row_b(), Con{row_c(), Nil{}}}}

def row_dup() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 0, savings(), tags_1_2(), U64.U64{100, 0}, True{}, U64.U64{1000000, 0}}

def rows_with_dup() -> +List<Q.OutputRow>:
  Con{row_a(), Con{row_dup(), Nil{}}}

def row_b_unspendable() -> Q.OutputRow:
  Q.OutputRow{txid_b(), 0, savings(), tags_1_only(), U64.U64{900000000, 0}, False{}, U64.U64{2000000, 0}}

def row_d_unspendable_huge() -> Q.OutputRow:
  Q.OutputRow{txid_b(), 1, savings(), tags_1_only(), U64.U64{4294967295, 4294967295}, False{}, U64.U64{2500000, 0}}

def row_a_unspendable() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 0, savings(), tags_1_2(), U64.U64{100, 0}, False{}, U64.U64{1000000, 0}}

def rows_mixed() -> +List<Q.OutputRow>:
  Con{row_a(), Con{row_b_unspendable(), Con{row_c(), Con{row_d_unspendable_huge(), Nil{}}}}}

def rows_all_unspendable() -> +List<Q.OutputRow>:
  Con{row_b_unspendable(), Con{row_d_unspendable_huge(), Nil{}}}

def rows_unspendable_then_spendable() -> +List<Q.OutputRow>:
  Con{row_a_unspendable(), Con{row_a(), Nil{}}}

def row_overflow_max() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 0, savings(), tags_1_only(), U64.U64{4294967295, 4294967295}, True{}, U64.U64{1000000, 0}}

def row_overflow_one() -> Q.OutputRow:
  Q.OutputRow{txid_b(), 0, savings(), tags_1_only(), U64.U64{1, 0}, True{}, U64.U64{2000000, 0}}

def outputs_overflow_spendable() -> +List<Q.OutputRow>:
  Con{row_overflow_max(), Con{row_overflow_one(), Nil{}}}

def A1() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 0, savings(), tags_1_only(), U64.U64{900000000, 0}, True{}, U64.U64{1000000, 0}}

def A2() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 1, savings(), tags_1_only(), U64.U64{900000000, 0}, True{}, U64.U64{1000000, 0}}

def A3() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 2, savings(), tags_1_only(), U64.U64{900000000, 0}, True{}, U64.U64{1000000, 0}}

def A4() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 3, savings(), tags_1_only(), U64.U64{900000000, 0}, True{}, U64.U64{1000000, 0}}

def A5() -> Q.OutputRow:
  Q.OutputRow{txid_a(), 4, savings(), tags_1_only(), U64.U64{900000000, 0}, True{}, U64.U64{1000000, 0}}

def a_row_a() -> Q.ActionRow:
  Q.ActionRow{[1, 1, 1], Con{tag_1(), Nil{}}, U64.U64{100000, 0}, U64.U64{1000000, 0}, Methods.ActionCompleted{}, Q.ActionHistory{False{}, "query fixture", 2, 0, Nil{}, Nil{}}}

def a_row_b() -> Q.ActionRow:
  Q.ActionRow{[2, 2, 2], Con{tag_2(), Nil{}}, U64.U64{200000, 0}, U64.U64{2000000, 0}, Methods.ActionUnproven{}, Q.ActionHistory{False{}, "query fixture", 2, 0, Nil{}, Nil{}}}

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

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

def outputs_5x_900m() -> +List<Q.OutputRow>:
  Con{A1, Con{A2, Con{A3, Con{A4, Con{A5, Nil{}}}}}}

def outputs_mixed_32bit() -> +List<Q.OutputRow>:
  Con{row_b_unspendable(), Con{A1, Con{A2, Con{row_d_unspendable_huge(), Con{A3, Con{A4, Con{A5, Nil{}}}}}}}}

def if_str(b: Bool, +t: String, +f: String) -> String:
  match b:
    case True{}:
      t
    case False{}:
      f

def hex_nibble(+n: U32) -> String:
  if_str(U32.is_eq(n, 0), "0",
  if_str(U32.is_eq(n, 1), "1",
  if_str(U32.is_eq(n, 2), "2",
  if_str(U32.is_eq(n, 3), "3",
  if_str(U32.is_eq(n, 4), "4",
  if_str(U32.is_eq(n, 5), "5",
  if_str(U32.is_eq(n, 6), "6",
  if_str(U32.is_eq(n, 7), "7",
  if_str(U32.is_eq(n, 8), "8",
  if_str(U32.is_eq(n, 9), "9",
  if_str(U32.is_eq(n, 10), "a",
  if_str(U32.is_eq(n, 11), "b",
  if_str(U32.is_eq(n, 12), "c",
  if_str(U32.is_eq(n, 13), "d",
  if_str(U32.is_eq(n, 14), "e", "f")))))))))))))))

def u32_hex(+x: U32) -> String:
  hex_nibble(U32.and(U32.shrn(x, 28n), 15))
    ++ hex_nibble(U32.and(U32.shrn(x, 24n), 15))
    ++ hex_nibble(U32.and(U32.shrn(x, 20n), 15))
    ++ hex_nibble(U32.and(U32.shrn(x, 16n), 15))
    ++ hex_nibble(U32.and(U32.shrn(x, 12n), 15))
    ++ hex_nibble(U32.and(U32.shrn(x, 8n), 15))
    ++ hex_nibble(U32.and(U32.shrn(x, 4n), 15))
    ++ hex_nibble(U32.and(x, 15))

def u64_hex(+x: U64.U64) -> String:
  match x:
    case U64.U64{lo, hi}:
      u32_hex(hi) ++ u32_hex(lo)

def small_nat_str(n: Nat) -> String:
  match n:
    case 0n:
      "0"
    case 1n:
      "1"
    case 2n:
      "2"
    case 3n:
      "3"
    case 4n:
      "4"
    case 5n:
      "5"
    case _:
      "gt5"

def bool_str(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def list_outputs_detail_str(+o: Q.QueryOutcome) -> String:
  match o:
    case Q.OutcomeOk{rows, total, satoshis}:
      "ok:" ++ small_nat_str(List.length(&2, Q.OutputRow, rows)) ++ ":" ++ small_nat_str(total) ++ ":" ++ u64_hex(satoshis) ++ ":" ++ bool_str(Q.all_spendable(rows))
    case Q.BalanceOk{satoshis}:
      "balance-ok:" ++ u64_hex(satoshis)
    case Q.QueryDenied{reason}:
      "denied:" ++ reason
    case Q.QueryError{reason}:
      "error:" ++ reason

def action_rows() -> +List<Q.ActionRow>:
  Con{a_row_a(), Con{a_row_b(), Nil{}}}

type CapTag is Data:
  Cap0{}
  Cap1{}
  Cap2{}
  Cap3{}
  Cap4{}
  Cap5{}
  Cap6{}
  Cap7{}
  Cap8{}
  Cap9{}
  Cap10{}
  Cap11{}
  Cap12{}
  Cap13{}
  Cap14{}
  Cap15{}
  Cap16{}
  Cap17{}
  Cap18{}
  Cap19{}
  Cap20{}
  Cap21{}
  CapUnknown{}

def cap_pick(eq: Bool, hit: CapTag, fallback: CapTag) -> CapTag:
  match eq:
    case True{}: hit
    case False{}: fallback

def cap_lookup(+cap: String) -> CapTag:
  cap_pick(String.eq(cap, "qb-unauthorized-empty"), Cap0{},
  cap_pick(String.eq(cap, "qb-list-savings"), Cap1{},
  cap_pick(String.eq(cap, "qb-empty-filter"), Cap2{},
  cap_pick(String.eq(cap, "qb-first-page"), Cap3{},
  cap_pick(String.eq(cap, "qb-last-page"), Cap4{},
  cap_pick(String.eq(cap, "qb-offset-beyond"), Cap5{},
  cap_pick(String.eq(cap, "qb-time-window"), Cap6{},
  cap_pick(String.eq(cap, "qb-duplicate-identities"), Cap7{},
  cap_pick(String.eq(cap, "qb-balance-sum-32bit-boundary"), Cap8{},
  cap_pick(String.eq(cap, "qb-balance-module-reject"), Cap9{},
  cap_pick(String.eq(cap, "qb-tags-tagall"), Cap10{},
  cap_pick(String.eq(cap, "qb-actions-basic"), Cap11{},
  cap_pick(String.eq(cap, "qb-actions-tagall-empty"), Cap12{},
  cap_pick(String.eq(cap, "qb-actions-first-page"), Cap13{},
  cap_pick(String.eq(cap, "qb-actions-last-page"), Cap14{},
  cap_pick(String.eq(cap, "qb-actions-unauthorized"), Cap15{},
  cap_pick(String.eq(cap, "qb-list-mixed-spendable-only"), Cap16{},
  cap_pick(String.eq(cap, "qb-list-all-nonspendable-empty"), Cap17{},
  cap_pick(String.eq(cap, "qb-list-unspendable-no-dedup-shadow"), Cap18{},
  cap_pick(String.eq(cap, "qb-balance-mixed-32bit-exact"), Cap19{},
  cap_pick(String.eq(cap, "qb-balance-all-nonspendable-zero"), Cap20{},
  cap_pick(String.eq(cap, "qb-balance-spendable-overflow-reject"), Cap21{},
  CapUnknown{}))))))))))))))))))))))

def pick_verdict.go(tag: CapTag) -> String:
  match tag:
    case Cap0{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{None{}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_denied()}, Nil{}))
    case Cap1{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_all()))
    case Cap2{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{None{}, Some{Nil{}}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_all()))
    case Cap3{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 1, 0, consent_authorized()}, rows_all()))
    case Cap4{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 1, 2, consent_authorized()}, rows_all()))
    case Cap5{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 1, 99, consent_authorized()}, rows_all()))
    case Cap6{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, Some{U64.U64{1500000, 0}}, Some{U64.U64{2500000, 0}}}, 20, 0, consent_authorized()}, rows_all()))
    case Cap7{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_with_dup()))
    case Cap8{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{balance_savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, outputs_5x_900m()))
    case Cap9{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{module_balance()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, outputs_5x_900m()))
    case Cap10{}:
      Q.list_outputs_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, Some{tags_1_only()}, Q.TagAll{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_all()))
    case Cap11{}:
      Q.list_actions_str(Q.query_100_actions(Q.QueryA100{Q.ActFilter{None{}, Q.TagAny{}, None{}, None{}, None{}}, 20, 0, consent_authorized()}, action_rows()))
    case Cap12{}:
      Q.list_actions_str(Q.query_100_actions(Q.QueryA100{Q.ActFilter{Some{Nil{}}, Q.TagAll{}, None{}, None{}, None{}}, 20, 0, consent_authorized()}, action_rows()))
    case Cap13{}:
      Q.list_actions_str(Q.query_100_actions(Q.QueryA100{Q.ActFilter{None{}, Q.TagAny{}, None{}, None{}, None{}}, 1, 0, consent_authorized()}, action_rows()))
    case Cap14{}:
      Q.list_actions_str(Q.query_100_actions(Q.QueryA100{Q.ActFilter{None{}, Q.TagAny{}, None{}, None{}, None{}}, 1, 1, consent_authorized()}, action_rows()))
    case Cap15{}:
      Q.list_actions_str(Q.query_100_actions(Q.QueryA100{Q.ActFilter{None{}, Q.TagAny{}, None{}, None{}, None{}}, 20, 0, consent_denied()}, action_rows()))
    case Cap16{}:
      list_outputs_detail_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_mixed()))
    case Cap17{}:
      list_outputs_detail_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_all_unspendable()))
    case Cap18{}:
      list_outputs_detail_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_unspendable_then_spendable()))
    case Cap19{}:
      list_outputs_detail_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{balance_savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, outputs_mixed_32bit()))
    case Cap20{}:
      list_outputs_detail_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{balance_savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, rows_all_unspendable()))
    case Cap21{}:
      list_outputs_detail_str(Q.query_100_outputs(Q.Query100{Q.OutFilter{Some{balance_savings()}, None{}, Q.TagAny{}, None{}, None{}}, 20, 0, consent_authorized()}, outputs_overflow_spendable()))
    case CapUnknown{}:
      "UNKNOWN-CAPABILITY"

def pick_verdict(+cap: String) -> String:
  pick_verdict.go(cap_lookup(cap))

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdict(cap), value)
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
      IO.bind(Unit, Unit, IO.print("usage: wallet_queries_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: wallet_queries_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
