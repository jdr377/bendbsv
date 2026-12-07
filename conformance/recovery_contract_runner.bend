import Base
import ../pkgs/protocols/recovery.bend as Rr

# Contract-boundary runner for the recovery suite (bsv-plan-cat-recovery).
# Fixture lines pipe-delimited: id|capability|value|<expected>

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

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def base58_verdict(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid:x"

def share_text_decision_str(+d: Rr.ShareTextDecision) -> String:
  Rr.share_text_decision_str(d)

def share_decision_str(+d: Rr.ShareDecision) -> String:
  Rr.share_decision_str(d)

def share_set_decision_str(+d: Rr.ShareSetDecision) -> String:
  Rr.share_set_decision_str(d)

def verdict_entropy(+d: Rr.EntropyDecision) -> String:
  Rr.entropy_decision_str(d)

def verdict_word_count(+d: Rr.WordCountDecision) -> String:
  match d:
    case Rr.WordCountOk{}:
      "valid"
    case Rr.WordCountBad{}:
      "invalid"

def word_count_decision_str(+d: Rr.WordCountDecision) -> String:
  verdict_word_count(d)

def backup_operation_decision_str(+d: Rr.BackupOperation) -> String:
  Rr.backup_operation_decision_str(d)

def verdict_th_pair(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid"

def th_pair_ok(n: Nat, m: Nat) -> String:
  verdict_th_pair(Rr.threshold_pair_ok(n, m))

def verdict_th_text(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid:threshold"

def th_text_ok(+s: String) -> String:
  verdict_th_text(Rr.threshold_ok_text(s))

def verdict_integrity(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid:integrity"

def integrity_ok(+s: String) -> String:
  verdict_integrity(Rr.share_integrity_ok(s))

def entropy_ok(+bytes: +List<U32>) -> String:
  verdict_entropy(Rr.entropy_decision(bytes))

def pick_verdict(+cap: String) -> String:
  match cap:
    case "rec-share-ok":
      share_decision_str(Rr.share_check(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "3", "2f804d43"}))
    case "rec-share-bad-field-count":
      share_text_decision_str(Rr.share_text_decision("45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43.extra"))
    case "rec-share-empty-field":
      share_text_decision_str(Rr.share_text_decision(".A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43"))
    case "rec-share-x-bad-base58":
      share_decision_str(Rr.share_check(Rr.ShareRecord{"0OIl", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "3", "2f804d43"}))
    case "rec-share-integrity-uppercase":
      share_decision_str(Rr.share_check(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "3", "2F804D43"}))
    case "rec-share-bad-threshold-one":
      share_decision_str(Rr.share_check(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "1", "2f804d43"}))
    case "rec-share-bad-threshold-zero":
      share_decision_str(Rr.share_check(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "0", "2f804d43"}))
    case "rec-set-threshold-mismatch":
      share_set_decision_str(Rr.set_cons_ok(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "2", "2f804d43"}, Rr.ShareRecord{"7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3", "CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9", "3", "2f804d43"}))
    case "rec-set-integrity-mismatch":
      share_set_decision_str(Rr.set_cons_ok(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "3", "2f804d43"}, Rr.ShareRecord{"7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3", "CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9", "3", "aaaaaaaa"}))
    case "rec-set-duplicate-index":
      share_set_decision_str(Rr.set_cons_ok(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "3", "2f804d43"}, Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9", "3", "2f804d43"}))
    case "rec-set-consistent":
      share_set_decision_str(Rr.set_cons_ok(Rr.ShareRecord{"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M", "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8", "3", "2f804d43"}, Rr.ShareRecord{"7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3", "CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9", "3", "2f804d43"}))
    case "rec-threshold-pair-2-of-3":
      th_pair_ok(2n, 3n)
    case "rec-threshold-pair-exceeds-m":
      th_pair_ok(5n, 3n)
    case "rec-entropy-zero":
      entropy_ok(List.replicate(U32, 32n, 0))
    case "rec-entropy-length-32":
      entropy_ok(List.replicate(U32, 32n, 1))
    case "rec-mnemonic-word-count-24":
      word_count_decision_str(Rr.word_count_decision(24n))
    case "rec-mnemonic-word-count-13":
      word_count_decision_str(Rr.word_count_decision(13n))
    case "rec-backup-operation-known":
      backup_operation_decision_str(Rr.share_vault_request_decision(Rr.ShareVaultRequest{"retrieve"}))
    case "rec-backup-operation-unknown":
      backup_operation_decision_str(Rr.share_vault_request_decision(Rr.ShareVaultRequest{"explode"}))
    case "rec-share-integrity-len":
      integrity_ok("2f804d4")
    case "rec-share-x-empty":
      base58_verdict(Rr.base58_ok(SNil{}))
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
      IO.bind(Unit, Unit, IO.print("usage: recovery_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: recovery_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: recovery_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
