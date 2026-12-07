import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/wallet/coin_select_v1.bend as CSv1

# Contract-boundary runner for the canonical candidate suite (bsv-plan-coin-canonical).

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

def txid_201() -> +List<U32>:
  List.replicate(U32, 32n, 201)

def txid_187() -> +List<U32>:
  List.replicate(U32, 32n, 187)

def txid_99() -> +List<U32>:
  List.replicate(U32, 32n, 99)

def txid_7() -> +List<U32>:
  List.replicate(U32, 32n, 7)

def txid_9() -> +List<U32>:
  List.replicate(U32, 32n, 9)

def txid_170() -> +List<U32>:
  List.replicate(U32, 32n, 170)

def txid_short() -> +List<U32>:
  List.replicate(U32, 31n, 201)

def key_a() -> +List<U32>:
  [97]

def key_b() -> +List<U32>:
  [98]

def key_c() -> +List<U32>:
  [99]

def key_big1() -> +List<U32>:
  [1]

def key_big2() -> +List<U32>:
  [2]

def cand_a1() -> CSv1.Candidate:
  CSv1.Cand{txid_201(), 0, U64.U64{100000, 0}, key_a()}

def cand_a2() -> CSv1.Candidate:
  CSv1.Cand{txid_187(), 0, U64.U64{200000, 0}, key_a()}

def cand_b1() -> CSv1.Candidate:
  CSv1.Cand{txid_99(), 1, U64.U64{300000, 0}, key_b()}

def cand_b2() -> CSv1.Candidate:
  CSv1.Cand{txid_99(), 256, U64.U64{400000, 0}, key_b()}

def cand_c1() -> CSv1.Candidate:
  CSv1.Cand{txid_7(), 2, U64.U64{500000, 0}, key_c()}

def cand_d1() -> CSv1.Candidate:
  CSv1.Cand{txid_9(), 0, U64.U64{600000, 0}, key_c()}

def perm_set_a() -> +List<CSv1.Candidate>:
  Con{cand_a1(), Con{cand_a2(), Con{cand_b1(), Con{cand_b2(), Con{cand_c1(), Con{cand_d1(), Nil{}}}}}}}

def perm_set_b() -> +List<CSv1.Candidate>:
  Con{cand_d1(), Con{cand_c1(), Con{cand_b2(), Con{cand_b1(), Con{cand_a2(), Con{cand_a1(), Nil{}}}}}}}

def dup_list() -> +List<CSv1.Candidate>:
  Con{cand_a1(), Con{cand_a1(), Con{cand_b1(), Nil{}}}}

def conflict_sats() -> CSv1.Candidate:
  CSv1.Cand{txid_201(), 0, U64.U64{999999, 0}, key_a()}

def conflict_key() -> CSv1.Candidate:
  CSv1.Cand{txid_201(), 0, U64.U64{100000, 0}, key_b()}

def conflict_sats_list() -> +List<CSv1.Candidate>:
  Con{cand_a1(), Con{conflict_sats(), Nil{}}}

def conflict_key_list() -> +List<CSv1.Candidate>:
  Con{cand_a1(), Con{conflict_key(), Nil{}}}

def bad_txid_cand() -> CSv1.Candidate:
  CSv1.Cand{txid_short(), 0, U64.U64{100000, 0}, key_a()}

def bad_txid_list() -> +List<CSv1.Candidate>:
  Con{bad_txid_cand(), Con{cand_b1(), Nil{}}}

def big_cand_1() -> CSv1.Candidate:
  CSv1.Cand{txid_170(), 0, U64.U64{4294967295, 4294967295}, key_big1()}

def big_cand_2() -> CSv1.Candidate:
  CSv1.Cand{txid_187(), 0, U64.U64{1, 0}, key_big2()}

def txid_alpha() -> +List<U32>:
  [200, 225, 249, 233, 143, 75, 107, 181, 8, 52, 34, 206, 165, 66, 172, 57, 51, 239, 48, 141, 187, 13, 176, 197, 5, 94, 244, 106, 135, 175, 195, 96]

def txid_bravo() -> +List<U32>:
  [11, 75, 23, 173, 28, 4, 166, 149, 165, 250, 188, 167, 202, 223, 142, 27, 45, 43, 152, 10, 199, 161, 125, 147, 149, 79, 38, 11, 80, 200, 94, 244]

def txid_charlie() -> +List<U32>:
  [141, 11, 50, 41, 98, 244, 103, 79, 103, 97, 250, 249, 160, 247, 250, 190, 142, 118, 245, 87, 146, 251, 13, 24, 72, 18, 141, 213, 218, 59, 1, 148]

def txid_delta() -> +List<U32>:
  [143, 19, 45, 244, 206, 61, 197, 113, 188, 34, 140, 229, 122, 135, 188, 2, 225, 110, 10, 89, 22, 26, 225, 142, 26, 206, 182, 224, 170, 78, 173, 48]

def txid_echo() -> +List<U32>:
  [2, 9, 0, 151, 31, 29, 141, 225, 44, 200, 38, 190, 108, 221, 191, 197, 218, 164, 159, 95, 159, 77, 119, 112, 96, 128, 8, 167, 181, 201, 22, 185]

def txid_foxtrot() -> +List<U32>:
  [100, 5, 151, 188, 64, 203, 202, 155, 48, 20, 217, 225, 24, 64, 112, 199, 57, 121, 203, 80, 237, 119, 109, 160, 26, 63, 14, 209, 47, 211, 213, 76]

def pub_key(n: U32) -> +List<U32>:
  [75, U32.add(48, n)]

def cand_pub(+name_txid: +List<U32>, vout: U32, sats: U32, +key: +List<U32>) -> CSv1.Candidate:
  CSv1.Cand{name_txid, vout, U64.U64{sats, 0}, key}

def cand_alpha() -> CSv1.Candidate:
  cand_pub(txid_alpha(), 0, 3000, pub_key(1))

def cand_bravo() -> CSv1.Candidate:
  cand_pub(txid_bravo(), 1, 1500, pub_key(1))

def cand_charlie() -> CSv1.Candidate:
  cand_pub(txid_charlie(), 0, 5200, pub_key(2))

def cand_delta() -> CSv1.Candidate:
  cand_pub(txid_delta(), 2, 2100, pub_key(3))

def cand_echo() -> CSv1.Candidate:
  cand_pub(txid_echo(), 0, 2400, pub_key(3))

def cand_foxtrot() -> CSv1.Candidate:
  cand_pub(txid_foxtrot(), 7, 7000, pub_key(4))

def pub_spec_order() -> +List<CSv1.Candidate>:
  Con{cand_alpha(), Con{cand_bravo(), Con{cand_charlie(), Con{cand_delta(), Con{cand_echo(), Con{cand_foxtrot(), Nil{}}}}}}}

def pub_reversed() -> +List<CSv1.Candidate>:
  Con{cand_foxtrot(), Con{cand_echo(), Con{cand_delta(), Con{cand_charlie(), Con{cand_bravo(), Con{cand_alpha(), Nil{}}}}}}}

def pub_shifted() -> +List<CSv1.Candidate>:
  Con{cand_foxtrot(), Con{cand_charlie(), Con{cand_alpha(), Con{cand_delta(), Con{cand_bravo(), Con{cand_echo(), Nil{}}}}}}}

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

def nibble_digit_lower(+b: U32, hi: Bool) -> Char:
  match hi:
    case True{}:
      hex_digit_nat(U32.shrn(b, 4n))
    case False{}:
      hex_digit_nat(b)

def byte_hex_fn(+b: U32) -> String:
  SCon{nibble_digit_lower(b, True{}), SCon{nibble_digit_lower(b, False{}), SNil{}}}

def hex2(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      byte_hex_fn(h) ++ hex2(t)

def inc_u32(x: U32) -> U32:
  U32.add(x, 1)

def count_byte(+ms: +List<CSv1.Candidate>) -> U32:
  match ms:
    case Nil{}:
      0
    case +_ <> rest:
      inc_u32(count_byte(rest))

def count_group_byte(+gs: +List<CSv1.CandidateGroup>) -> U32:
  match gs:
    case Nil{}:
      0
    case +_ <> t:
      inc_u32(count_group_byte(t))

def u64_le_hex(+v: U64.U64) -> String:
  match v:
    case U64.U64{lo, hi}:
      hex2([U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255), U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)])

def group_summary(+g: CSv1.CandidateGroup) -> String:
  match g:
    case CSv1.Group{group_key, members, sort_key, total}:
      "{key=" ++ hex2(group_key) ++ ";min=" ++ hex2(sort_key) ++ ";n=" ++ hex2([count_byte(members)]) ++ ";total=" ++ u64_le_hex(total) ++ "}"

def sep_group(+t: +List<CSv1.CandidateGroup>) -> String:
  match t:
    case Nil{}:
      SNil{}
    case _:
      ","

def groups_str(+gs: +List<CSv1.CandidateGroup>) -> String:
  match gs:
    case Nil{}:
      SNil{}
    case +h <> t:
      group_summary(h) ++ sep_group(t) ++ groups_str(t)

def canonical_digest(+r: CSv1.CanonicalCands) -> String:
  match r:
    case CSv1.CanonOk{groups, total}:
      "groups=" ++ hex2([count_group_byte(groups)]) ++ ";settotal=" ++ u64_le_hex(total) ++ ";" ++ groups_str(groups)
    case CSv1.CanonErr{_}:
      "error"

def pub_digest(+xs: +List<CSv1.Candidate>) -> String:
  canonical_digest(CSv1.canonical_candidates(xs))

def overflow_list() -> +List<CSv1.Candidate>:
  Con{big_cand_1(), Con{big_cand_2(), Nil{}}}

def out_str(+r: +List<CSv1.Candidate>) -> String:
  CSv1.canonical_candidates_str(r)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pick_verdict(+cap: String) -> String:
  match cap:
    case "cc-permutation-a":
      out_str(perm_set_a())
    case "cc-permutation-b":
      out_str(perm_set_b())
    case "cc-duplicate-outpoint":
      out_str(dup_list())
    case "cc-conflicting-outpoint-sats":
      out_str(conflict_sats_list())
    case "cc-conflicting-outpoint-key":
      out_str(conflict_key_list())
    case "cc-bad-txid-length":
      out_str(bad_txid_list())
    case "cc-overflow":
      out_str(overflow_list())
    case "cc-empty-set":
      out_str(Nil{})
    case "cc-brc221-six-spec":
      pub_digest(pub_spec_order())
    case "cc-brc221-six-reversed":
      pub_digest(pub_reversed())
    case "cc-brc221-six-shifted":
      pub_digest(pub_shifted())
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
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: coin_canonical_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: coin_canonical_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
