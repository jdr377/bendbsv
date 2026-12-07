import Base
import ../pkgs/protocols/native_assets.bend as NA
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the native-assets suites (bsv-plan-cat-native-assets).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# Constants are re-derived from the BRC texts (BRC-251/252/253/255);
# every hex vector is synthetic and documented in the generator header.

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

def result_tag(e: NA.NativeAssetError) -> String:
  match e:
    case NA.BadAssetId{}:
      "BadAssetId"
    case NA.BadIndex{}:
      "BadIndex"
    case NA.BadAmount{}:
      "BadAmount"
    case NA.BadMarker{}:
      "BadMarker"
    case NA.Bad2Drop{}:
      "Bad2Drop"
    case NA.DropMismatch{}:
      "DropMismatch"
    case NA.BadHolderKey{}:
      "BadHolderKey"
    case NA.BadCountersign{}:
      "BadCountersign"
    case NA.BadIssuerSet{}:
      "BadIssuerSet"
    case NA.BadReleaseSet{}:
      "BadReleaseSet"
    case NA.ScriptParseFailed{}:
      "ScriptParseFailed"
    case NA.BadStepClaim{}:
      "BadStepClaim"
    case NA.BadStepEnvelope{}:
      "BadStepEnvelope"
    case NA.BadProofPackage{}:
      "BadProofPackage"
    case NA.MissingDependency{}:
      "MissingDependency"

def asset_result_tag(r: Result<&2, &2, NA.NativeAssetError, NA.AssetOutput>) -> String:
  match r:
    case Done{o}:
      match o:
        case NA.Deploy{_, _, _}:
          "deploy"
        case NA.Held{_, _, _}:
          "held"
        case NA.Authority{_, _}:
          "authority"
        case NA.CappedAuthority{_, _, _, _}:
          "capped"
    case Fail{e}:
      result_tag(e)

def claim_result_tag(r: Result<&2, &2, NA.NativeAssetError, NA.StepClaim>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def envelope_result_tag(r: Result<&2, &2, NA.NativeAssetError, NA.StepProof>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def proof_result_tag(r: Result<&2, &2, NA.NativeAssetError, NA.ProofPackage>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def asset_id_hex_tag(r: Result<&2, &2, NA.NativeAssetError, NA.AssetId>) -> String:
  match r:
    case Done{id}:
      NA.asset_id_hex(id)
    case Fail{_}:
      "err"

def needed_result_tag(r: Result<&2, &2, NA.NativeAssetError, Unit>) -> String:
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

def id_bytes() -> +List<U32>:
  [77, 228, 90, 221, 159, 95, 11, 104, 135, 8, 28, 252, 254, 58, 202, 109, 169, 235, 51, 101]

def txid32() -> +List<U32>:
  [170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170]

def one32() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def holder_key() -> +List<U32>:
  [2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33]

def issuer_key() -> +List<U32>:
  [3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33]

def issuer_key2() -> +List<U32>:
  [2, 40, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 34]

def release_key() -> +List<U32>:
  [3, 50, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33]

def push33(x: +List<U32>) -> +List<U32>:
  List.append(&2, U32, [33], x)

def deploy_fixed_bytes() -> +List<U32>:
  List.append(&2, U32, [3, 98, 110, 116, 4, 64, 111, 64, 1, 2, 1, 2, 109, 117], List.append(&2, U32, push33(holder_key()), [172]))

def deploy_authority_bytes() -> +List<U32>:
  List.append(&2, U32, [3, 98, 110, 116, 81, 1, 7, 109, 117], List.append(&2, U32, push33(holder_key()), [172]))

def held_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def authority_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [0, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def capped_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [0, 2, 16, 39, 83, 109, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def max_amount_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [9, 255, 255, 255, 255, 255, 255, 255, 255, 0, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def over_max_amount_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [10, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def bad_marker_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 117], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def marker_id_24_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [24, 98, 110, 116], List.append(&2, U32, id_bytes(), [10, 2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def capped_one_drop_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [0, 2, 16, 39, 83, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def held_bad_2drop_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 98, 110, 116], List.append(&2, U32, id_bytes(), [2, 136, 19])),
    List.append(&2, U32, push33(holder_key()), [172]))

def bnt_clause_ipt_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 105, 112, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()), [172]))

def ipt_one_key_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 105, 112, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()),
      List.append(&2, U32, [173, 99],
        List.append(&2, U32, push33(issuer_key()),
          [172, 103, 169, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 135, 104]))))

def ipt_shared_2of3_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 105, 112, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()),
      List.append(&2, U32, [173, 99],
        List.append(&2, U32, [82],
          List.append(&2, U32, push33(issuer_key()),
            List.append(&2, U32, push33(issuer_key2()),
              List.append(&2, U32, push33(release_key()),
                [83, 174, 103, 169, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 135, 104])))))))

def ipt_release_secret_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 105, 112, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()),
      List.append(&2, U32, [173, 99],
        List.append(&2, U32, push33(issuer_key()),
          [172, 103, 169, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 135, 104]))))

def ipt_release_keyset_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 105, 112, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()),
      List.append(&2, U32, [173, 99],
        List.append(&2, U32, push33(issuer_key()),
          List.append(&2, U32, [172, 103, 81],
            List.append(&2, U32, push33(release_key()),
              [81, 174, 104]))))))

def ipt_release_issuer_dup_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, [23, 105, 112, 116], List.append(&2, U32, id_bytes(), [2, 136, 19, 109])),
    List.append(&2, U32, push33(holder_key()),
      List.append(&2, U32, [173, 99],
        List.append(&2, U32, push33(issuer_key()),
          List.append(&2, U32, [172, 103, 82],
            List.append(&2, U32, push33(issuer_key()),
              List.append(&2, U32, push33(issuer_key2()),
                [82, 174, 104])))))))

def one_bytes() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def claim_bytes() -> +List<U32>:
  List.append(&2, U32, txid32(), List.append(&2, U32, [1, 0], List.append(&2, U32, one_bytes(), [2])))

def claim_ascending_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, txid32(), [2, 0]),
    List.append(&2, U32,
      [10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 2],
      [20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 6, 64, 111, 64, 1, 0, 0, 0, 0]))

def claim_descending_bytes() -> +List<U32>:
  List.append(&2, U32,
    List.append(&2, U32, txid32(), [2, 0]),
    List.append(&2, U32,
      [20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 2],
      [10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 2]))

def claim_unknown_flag_bytes() -> +List<U32>:
  List.append(&2, U32, txid32(), List.append(&2, U32, [1, 0], List.append(&2, U32, one_bytes(), [16])))

def envelope_bytes() -> +List<U32>:
  List.append(&2, U32, [55, 0], List.append(&2, U32, claim_bytes(), [9, 8, 7, 6, 5, 4, 3, 2]))

def proof_package_ok() -> NA.ProofPackage:
  NA.ProofPackage{1n, txid32(), Con{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Nil{}}, Nil{}}

def proof_package_bad_v() -> NA.ProofPackage:
  NA.ProofPackage{2n, txid32(), Con{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Nil{}}, Nil{}}

def aa32() -> +List<U32>:
  [170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170]

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "native-assets-id-derive-aa-0":
      asset_id_hex_tag(NA.asset_id_derive(aa32(), 0))
    case "native-assets-id-derive-aa-5":
      asset_id_hex_tag(NA.asset_id_derive(aa32(), 5))
    case "native-assets-id-derive-one-0":
      asset_id_hex_tag(NA.asset_id_derive(one32(), 0))
    case "native-assets-output-deploy-fixed-ok":
      asset_result_tag(NA.asset_output_check(deploy_fixed_bytes()))
    case "native-assets-output-deploy-authority-ok":
      asset_result_tag(NA.asset_output_check(deploy_authority_bytes()))
    case "native-assets-output-held-ok":
      asset_result_tag(NA.asset_output_check(held_bytes()))
    case "native-assets-output-authority-ok":
      asset_result_tag(NA.asset_output_check(authority_bytes()))
    case "native-assets-output-capped-ok":
      asset_result_tag(NA.asset_output_check(capped_bytes()))
    case "native-assets-output-max-amount-ok":
      asset_result_tag(NA.asset_output_check(max_amount_bytes()))
    case "native-assets-output-over-max-amount":
      asset_result_tag(NA.asset_output_check(over_max_amount_bytes()))
    case "native-assets-output-bad-marker":
      asset_result_tag(NA.asset_output_check(bad_marker_bytes()))
    case "native-assets-output-id-24-push":
      asset_result_tag(NA.asset_output_check(marker_id_24_bytes()))
    case "native-assets-output-capped-one-drop":
      asset_result_tag(NA.asset_output_check(capped_one_drop_bytes()))
    case "native-assets-output-held-bad-2drop":
      asset_result_tag(NA.asset_output_check(held_bad_2drop_bytes()))
    case "native-assets-bnt-ipt-marker-disjoint":
      asset_result_tag(NA.asset_output_check(bnt_clause_ipt_bytes()))
    case "native-assets-ipt-one-key-ok":
      asset_result_tag(NA.asset_output_check(ipt_one_key_bytes()))
    case "native-assets-ipt-shared-2of3-ok":
      asset_result_tag(NA.asset_output_check(ipt_shared_2of3_bytes()))
    case "native-assets-ipt-release-secret-ok":
      asset_result_tag(NA.asset_output_check(ipt_release_secret_bytes()))
    case "native-assets-ipt-release-keyset-ok":
      asset_result_tag(NA.asset_output_check(ipt_release_keyset_bytes()))
    case "native-assets-ipt-release-keyset-issuer-dup":
      asset_result_tag(NA.asset_output_check(ipt_release_issuer_dup_bytes()))
    case "native-assets-claim-ok":
      claim_result_tag(NA.step_claim_check(claim_bytes()))
    case "native-assets-claim-ascending-ok":
      claim_result_tag(NA.step_claim_check(claim_ascending_bytes()))
    case "native-assets-claim-descending":
      claim_result_tag(NA.step_claim_check(claim_descending_bytes()))
    case "native-assets-claim-unknown-flag":
      claim_result_tag(NA.step_claim_check(claim_unknown_flag_bytes()))
    case "native-assets-bnt-step-1-envelope-ok":
      envelope_result_tag(NA.step_envelope_check(envelope_bytes()))
    case "native-assets-proof-package-ok":
      proof_result_tag(NA.proof_package_check(proof_package_ok()))
    case "native-assets-proof-package-bad-v":
      proof_result_tag(NA.proof_package_check(proof_package_bad_v()))
    case "native-assets-needed-backend-missing":
      needed_result_tag(NA.needed_backend_result())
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
      IO.bind(Unit, Unit, IO.print("usage: native_assets_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: native_assets_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
