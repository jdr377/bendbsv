import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/wallet/coin_random.bend as CR
import ../pkgs/wallet/coin_select_v1.bend as CSv1
import ../pkgs/wallet/tx_builder.bend as Builder
import ../pkgs/transactions/outpoint.bend as Outpoint
import ../pkgs/transactions/tx_bytes.bend as TxBytes
import ../pkgs/transactions/ef_bytes.bend as EfBytes

# Contract-boundary runner for the coin-search suite (bsv-plan-coin-search).
# Fixture lines are pipe-delimited: id|capability|value|expected
# Display outpoints are `<txid>.<vout>` with the txid in display order.
# Selections print the comma-joined outpoints of every member of every
# selected group in canonical transaction input order.

def cand_alpha() -> CSv1.Candidate:
  CR.brc221_cand_alpha()

def cand_bravo() -> CSv1.Candidate:
  CR.brc221_cand_bravo()

def cand_charlie() -> CSv1.Candidate:
  CR.brc221_cand_charlie()

def cand_delta() -> CSv1.Candidate:
  CR.brc221_cand_delta()

def cand_echo() -> CSv1.Candidate:
  CR.brc221_cand_echo()

def cand_foxtrot() -> CSv1.Candidate:
  CR.brc221_cand_foxtrot()

def spec_dup_second_bravo() -> +List<CSv1.Candidate>:
  # the same bravo outpoint appears twice with identical data
  Con{cand_alpha(), Con{cand_bravo(), Con{cand_charlie(), Con{cand_delta(), Con{cand_echo(), Con{cand_foxtrot(), Con{cand_bravo(), Nil{}}}}}}}}

def spec_short_txid() -> +List<CSv1.Candidate>:
  Con{CSv1.Cand{[200, 225, 249, 233, 74, 215, 126, 5], 0, U64.U64{1000, 0}, CR.brc221_key_k1()}, Con{cand_echo(), Nil{}}}

def reverse_six() -> +List<CSv1.Candidate>:
  CR.brc221_reverse_six()

def shifted_six() -> +List<CSv1.Candidate>:
  CR.brc221_shifted_six()

def scrambled_six() -> +List<CSv1.Candidate>:
  CR.brc221_scrambled_six()

def spec_six() -> +List<CSv1.Candidate>:
  CR.brc221_spec_six()

def pub_secret() -> +List<U32>:
  CR.brc221_pub_secret()

def second_secret() -> +List<U32>:
  CR.brc221_second_secret()

def u64_6000() -> U64.U64:
  U64.U64{6000, 0}

def u64_9000() -> U64.U64:
  U64.U64{9000, 0}

def u64_9700() -> U64.U64:
  U64.U64{9700, 0}

def u64_12000() -> U64.U64:
  U64.U64{12000, 0}

def u64_20000() -> U64.U64:
  U64.U64{20000, 0}

def u64_999999() -> U64.U64:
  U64.U64{999999, 0}

def target_zero() -> U64.U64:
  U64.U64{0, 0}

def rev_u32.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_u32.go(t, Con{h, acc})

def rev_u32(+xs: +List<U32>) -> +List<U32>:
  rev_u32.go(xs, Nil{})

def hex_digit_pick(+d: Nat, b: Bool) -> Char:
  match b:
    case True{}:
      Chr{U32.from_nat(Nat.add(48n, d))}
    case False{}:
      Chr{U32.from_nat(Nat.add(87n, d))}

def hex_digit_fn(+d: Nat) -> Char:
  hex_digit_pick(d, Nat.is_lt(d, 10n))

def hex_digit_nat(+x: U32) -> Char:
  hex_digit_fn(Nat.mod(U32.to_nat(x), 16n))

def nibble_digit_pick(+b: U32, hi: Bool) -> Char:
  match hi:
    case True{}:
      hex_digit_nat(U32.shrn(b, 4n))
    case False{}:
      hex_digit_nat(b)

def byte_hex_fn(+b: U32) -> String:
  SCon{nibble_digit_pick(b, True{}), SCon{nibble_digit_pick(b, False{}), SNil{}}}

def hex2(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      byte_hex_fn(h) ++ hex2(t)

def zero_done(v: U32) -> Bool:
  Nat.is_eq(U32.to_nat(v), 0n)

def digit_char(rem: U32) -> String:
  SCon{Chr{U32.add(48, rem)}, SNil{}}

def u32_dec_go(fuel: Nat, done: Bool, +v: U32, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match done:
        case True{}:
          acc
        case False{}:
          u32_dec_go(p, zero_done(U32.div(v, 10)), U32.div(v, 10), digit_char(U32.mod(v, 10)) ++ acc)

def u32_dec_start(done: Bool, +v: U32) -> String:
  match done:
    case True{}:
      "0"
    case False{}:
      u32_dec_go(10n, zero_done(v), v, SNil{})

def u32_dec(+v: U32) -> String:
  u32_dec_start(zero_done(v), v)

def join_comma(+a: String, +b: String) -> String:
  match a:
    case SNil{}:
      b
    case _:
      a ++ SCon{Chr{44}, SNil{}} ++ b

def outpoint_str(+c: CSv1.Candidate) -> String:
  match c:
    case CSv1.Cand{txid, vout, _, _}:
      hex2(rev_u32(txid)) ++ SCon{Chr{46}, SNil{}} ++ u32_dec(vout)

def outpoint_list_join(+xs: +List<CSv1.Candidate>, acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      outpoint_list_join(t, join_comma(acc, outpoint_str(h)))

def sel_str.canonical(r: Result<&2, &2, CR.SelectionError, +List<CSv1.Candidate>>) -> String:
  match r:
    case Fail{e}:
      CR.sel_error_str(e)
    case Done{all}:
      match all:
        case Nil{}:
          "empty-selection"
        case Con{_, _}:
          outpoint_list_join(all, SNil{})

def sel_str(r: Result<&2, &2, CR.SelectionError, CR.Selection>) -> String:
  sel_str.canonical(CR.selected_result(r))

def choose_str(+w: +List<U32>, +xs: +List<CSv1.Candidate>, +target: U64.U64) -> String:
  sel_str(CR.choose(w, xs, target))

def budget_str(+w: +List<U32>, +xs: +List<CSv1.Candidate>, +target: U64.U64, cap: Nat) -> String:
  sel_str(CR.choose_with_budget(w, xs, target, cap))

def err_str(e: CR.SelectionError) -> String:
  CR.sel_error_str(e)

def seed_str(+r: Result<&2, &2, CR.StreamError, +List<U32>>) -> String:
  match r:
    case Done{k}:
      hex2(k)
    case Fail{e}:
      CR.error_str(e)

def all_passed(fails: Nat) -> Bool:
  Nat.is_eq(fails, 0n)

def invalid_byte_txid() -> +List<U32>:
  Con{256, CR.drop_list(CR.brc221_txid_alpha(), 1n)}

def stream_read_value(r: Result<&2, &2, CR.StreamError, CR.StreamRead>) -> String:
  match r:
    case Fail{e}:
      CR.error_str(e)
    case Done{CR.StreamRead{bytes, CR.Stream{_, _, _, U64.U64{position, _}}}}:
      hex2(bytes) ++ ":" ++ u32_dec(position)

def seeded_read(n: Nat, cap: Nat, r: Result<&2, &2, CR.StreamError, CR.Stream>) -> String:
  match r:
    case Fail{e}:
      CR.error_str(e)
    case Done{s}:
      stream_read_value(CR.stream_read_bounded(s, n, cap))

def draft_metric(v: U64.U64) -> String:
  match v:
    case U64.U64{lo, _}:
      u32_dec(lo)

def draft_error(e: Builder.BuildError) -> String:
  match e:
    case Builder.FundingLimit{}:
      "funding-limit"
    case Builder.SelectionFailed{reason}:
      CR.sel_error_str(reason)
    case _:
      "build-error"

def draft_summary(r: Result<&2, &2, Builder.BuildError, Builder.Draft>) -> String:
  match r:
    case Fail{e}:
      draft_error(e)
    case Done{Builder.Draft{_, _, input, output, fee, n, change}}:
      draft_metric(input) ++ ":" ++ draft_metric(output) ++ ":" ++ draft_metric(fee) ++ ":" ++ u32_dec(n) ++ ":" ++ draft_metric(change)

def draft_pair.go(matching: Bool, raw_len: U32) -> String:
  match matching:
    case False{}:
      "different-draft-projections"
    case True{}:
      u32_dec(raw_len)

def draft_pair.bytes(+raw: +List<U32>, ef_raw: +List<U32>) -> String:
  draft_pair.go(CSv1.bytes_eq(raw, ef_raw), CR.list_len_u32(raw))

def draft_pair(r: Result<&2, &2, Builder.BuildError, Builder.Draft>) -> String:
  match r:
    case Fail{e}:
      draft_error(e)
    case Done{Builder.Draft{raw, ef, _, _, _, _, _}}:
      draft_pair.bytes(TxBytes.serialize(raw), TxBytes.serialize(EfBytes.to_raw(ef)))

def builder_retry() -> Result<&2, &2, Builder.BuildError, Builder.Draft>:
  Builder.build(pub_secret(),
    [Builder.fixture_source(),
     Builder.FundingInput{CSv1.Cand{CR.brc221_txid_bravo(), 1, Builder.word(11000), [2]}, Builder.fixture_script(), 107, 4294967295}],
    [Builder.Recipient{Builder.word(9900), Builder.fixture_script()}],
    Builder.BuildPolicy{1, 0, 1000, Builder.word(546), Some{Builder.fixture_script()}, 2n})

def repeat_tiny_outputs(n: Nat) -> +List<Builder.Recipient>:
  match n:
    case 0n:
      Nil{}
    case 1n+rest:
      Con{Builder.Recipient{Builder.word(1), [81]}, repeat_tiny_outputs(rest)}

def builder_count_boundary() -> Result<&2, &2, Builder.BuildError, Builder.Draft>:
  Builder.build(pub_secret(), [Builder.fixture_source()], repeat_tiny_outputs(252n),
    Builder.BuildPolicy{1, 0, 1000, Builder.word(546), Some{Builder.fixture_script()}, 2n})

def funding_sources(+candidates: +List<CSv1.Candidate>) -> +List<Builder.FundingInput>:
  match candidates:
    case Nil{}:
      Nil{}
    case Con{c, rest}:
      Con{Builder.FundingInput{c, Builder.fixture_script(), 107, 4294967295}, funding_sources(rest)}

def builder_canonical() -> Result<&2, &2, Builder.BuildError, Builder.Draft>:
  Builder.build(pub_secret(), funding_sources(reverse_six()),
    [Builder.Recipient{Builder.word(8000), Builder.fixture_script()}],
    Builder.BuildPolicy{1, 0, 1000, Builder.word(546), Some{Builder.fixture_script()}, 2n})

def unsigned_outpoints(+inputs: +List<TxBytes.TxInBytes>, acc: String) -> String:
  match inputs:
    case Nil{}:
      acc
    case Con{TxBytes.TxInBytes{Outpoint.Outpoint{txid, vout}, Nil{}, _}, rest}:
      unsigned_outpoints(rest, join_comma(acc, hex2(rev_u32(txid)) ++ "." ++ u32_dec(vout)))
    case Con{_, _}:
      "nonempty-script-sig"

def draft_outpoints(r: Result<&2, &2, Builder.BuildError, Builder.Draft>) -> String:
  match r:
    case Fail{e}:
      draft_error(e)
    case Done{Builder.Draft{TxBytes.TransactionBytes{_, inputs, _, _}, _, _, _, _, _, _}}:
      unsigned_outpoints(inputs, SNil{})

def pick_verdict(+cap: String) -> String:
  match cap:
    case "coin-search-seed-spec":
      seed_str(CR.seed_key(pub_secret(), spec_six()))
    case "coin-search-seed-reversed":
      seed_str(CR.seed_key(pub_secret(), reverse_six()))
    case "coin-search-seed-shifted":
      seed_str(CR.seed_key(pub_secret(), shifted_six()))
    case "coin-search-seed-scrambled":
      seed_str(CR.seed_key(pub_secret(), scrambled_six()))
    case "coin-search-seed-second":
      seed_str(CR.seed_key(second_secret(), spec_six()))
    case "coin-search-target-6000":
      choose_str(pub_secret(), spec_six(), u64_6000())
    case "coin-search-target-6000-reversed":
      choose_str(pub_secret(), reverse_six(), u64_6000())
    case "coin-search-target-6000-shifted":
      choose_str(pub_secret(), shifted_six(), u64_6000())
    case "coin-search-target-6000-scrambled":
      choose_str(pub_secret(), scrambled_six(), u64_6000())
    case "coin-search-target-9000":
      choose_str(pub_secret(), spec_six(), u64_9000())
    case "coin-search-target-9000-reversed":
      choose_str(pub_secret(), reverse_six(), u64_9000())
    case "coin-search-target-9000-shifted":
      choose_str(pub_secret(), shifted_six(), u64_9000())
    case "coin-search-target-9000-scrambled":
      choose_str(pub_secret(), scrambled_six(), u64_9000())
    case "coin-search-target-9700":
      choose_str(pub_secret(), spec_six(), u64_9700())
    case "coin-search-target-9700-reversed":
      choose_str(pub_secret(), reverse_six(), u64_9700())
    case "coin-search-target-9700-shifted":
      choose_str(pub_secret(), shifted_six(), u64_9700())
    case "coin-search-target-9700-scrambled":
      choose_str(pub_secret(), scrambled_six(), u64_9700())
    case "coin-search-target-9700-second":
      choose_str(second_secret(), spec_six(), u64_9700())
    case "coin-search-target-9700-second-reversed":
      choose_str(second_secret(), reverse_six(), u64_9700())
    case "coin-search-target-9700-second-shifted":
      choose_str(second_secret(), shifted_six(), u64_9700())
    case "coin-search-target-9700-second-scrambled":
      choose_str(second_secret(), scrambled_six(), u64_9700())
    case "coin-search-target-12000":
      choose_str(pub_secret(), spec_six(), u64_12000())
    case "coin-search-target-12000-reversed":
      choose_str(pub_secret(), reverse_six(), u64_12000())
    case "coin-search-target-12000-shifted":
      choose_str(pub_secret(), shifted_six(), u64_12000())
    case "coin-search-target-12000-scrambled":
      choose_str(pub_secret(), scrambled_six(), u64_12000())
    case "coin-search-target-20000":
      choose_str(pub_secret(), spec_six(), u64_20000())
    case "coin-search-target-20000-reversed":
      choose_str(pub_secret(), reverse_six(), u64_20000())
    case "coin-search-target-20000-shifted":
      choose_str(pub_secret(), shifted_six(), u64_20000())
    case "coin-search-target-20000-scrambled":
      choose_str(pub_secret(), scrambled_six(), u64_20000())
    case "coin-search-insufficient-999999":
      choose_str(pub_secret(), spec_six(), u64_999999())
    case "coin-search-insufficient-999999-reversed":
      choose_str(pub_secret(), reverse_six(), u64_999999())
    case "coin-search-target-zero":
      choose_str(pub_secret(), spec_six(), target_zero())
    case "coin-search-budget-cap1-target-9000":
      budget_str(pub_secret(), spec_six(), u64_9000(), 1n)
    case "coin-search-budget-cap0-target-9000":
      budget_str(pub_secret(), spec_six(), u64_9000(), 0n)
    case "coin-search-budget-cap100-target-9700-second":
      budget_str(second_secret(), spec_six(), u64_9700(), 100n)
    case "coin-search-duplicate-outpoint":
      choose_str(pub_secret(), spec_dup_second_bravo(), u64_6000())
    case "coin-search-short-txid":
      choose_str(pub_secret(), spec_short_txid(), u64_6000())
    case "coin-search-empty-secret":
      choose_str(Nil{}, spec_six(), u64_6000())
    case "coin-search-short-secret":
      choose_str([1], spec_six(), u64_6000())
    case "coin-search-nonbyte-secret":
      seed_str(CR.seed_key(Con{256, CR.drop_list(pub_secret(), 1n)}, spec_six()))
    case "coin-search-nonbyte-txid":
      choose_str(pub_secret(), [CSv1.Cand{invalid_byte_txid(), 0, Builder.word(7000), [1]}], u64_6000())
    case "coin-search-seed-nonbyte-txid":
      seed_str(CR.seed_key(pub_secret(), [CSv1.Cand{invalid_byte_txid(), 0, Builder.word(7000), [1]}]))
    case "coin-search-multiblock-33":
      seeded_read(33n, 33n, CR.stream_from_seed(pub_secret(), spec_six()))
    case "coin-search-multiblock-65":
      seeded_read(65n, 65n, CR.stream_from_seed(pub_secret(), spec_six()))
    case "coin-search-multiblock-over-budget":
      seeded_read(33n, 32n, CR.stream_from_seed(pub_secret(), spec_six()))
    case "coin-builder-change":
      draft_summary(Builder.fixture_build(9000, 2n))
    case "coin-builder-dust":
      draft_summary(Builder.fixture_build(9300, 2n))
    case "coin-builder-change-at-floor":
      draft_summary(Builder.fixture_build(9228, 2n))
    case "coin-builder-cost-retry":
      draft_summary(builder_retry())
    case "coin-builder-attempt-limit":
      draft_summary(Builder.fixture_build(9900, 1n))
    case "coin-builder-compactsize-output-count":
      draft_summary(builder_count_boundary())
    case "coin-builder-unsigned-raw-ef":
      draft_pair(Builder.fixture_build(9000, 2n))
    case "coin-builder-canonical-input-order":
      draft_outpoints(builder_canonical())
    case _:
      "UNKNOWN-CAPABILITY"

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

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")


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
      IO.bind(Unit, Unit, IO.print("usage: coin_search_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: coin_search_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: coin_search_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
