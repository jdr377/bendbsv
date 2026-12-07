import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/vaults.bend as Vs

# Contract-boundary runner for the vaults suite (bsv-plan-cat-vaults).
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

def verdict_ok(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid"

def verdict_lifecycle(+d: Vs.BackupLifecycleDecision) -> String:
  match d:
    case Vs.LifecycleAllowed{}:
      "allowed"
    case Vs.LifecycleRefused{}:
      "refused"

def decision_str(+d: Vs.BackupInfoDecision) -> String:
  Vs.backup_info_decision_str(d)

def holder_decision_str(+d: Vs.HolderDecision) -> String:
  Vs.holder_decision_str(d)

def release_decision_str(+d: Vs.ReleaseDecision) -> String:
  Vs.release_decision_str(d)

def manifest_decision_str(+d: Vs.ManifestDecision) -> String:
  Vs.manifest_decision_str(d)

def verdict12_pick(b: Bool) -> String:
  match b:
    case True{}:
      "12"
    case False{}:
      "other"

def verdict12(n: U32) -> String:
  verdict12_pick(U32.is_eq(n, 12))

def verdict16_pick(b: Bool) -> String:
  match b:
    case True{}:
      "16"
    case False{}:
      "other"

def verdict16(n: U32) -> String:
  verdict16_pick(U32.is_eq(n, 16))

def marker_ok_verdict(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid:position"

def profiles_envelope_str(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid"

def width_verdict(b: Bool) -> String:
  match b:
    case True{}:
      "valid"
    case False{}:
      "invalid:width"

def self_linkage_verdict(b: Bool) -> String:
  match b:
    case True{}:
      "refused"
    case False{}:
      "allowed"

def pick_verdict(+cap: String) -> String:
  match cap:
    case "vault-backup-info-ok":
      decision_str(Vs.backup_info_check(Vs.BackupInfo{"Example Backup", "backup-service", 2n, Vs.StatusActive{}, False{}}))
    case "vault-backup-info-role-wrong":
      decision_str(Vs.backup_info_check(Vs.BackupInfo{"Example Backup", "some-store", 2n, Vs.StatusActive{}, False{}}))
    case "vault-backup-info-empty-auth":
      decision_str(Vs.backup_info_check(Vs.BackupInfo{"Example Backup", "backup-service", 0n, Vs.StatusActive{}, False{}}))
    case "vault-lifecycle-enroll-sunset":
      verdict_lifecycle(Vs.lifecycle_decision(Vs.StatusSunset{}, True{}))
    case "vault-lifecycle-retrieve-sunset":
      verdict_lifecycle(Vs.lifecycle_decision(Vs.StatusSunset{}, False{}))
    case "vault-lifecycle-retrieve-retired":
      verdict_lifecycle(Vs.lifecycle_decision(Vs.StatusRetired{}, False{}))
    case "vault-descriptor-legacy-count":
      verdict12(Vs.descriptor_field_count(Vs.LegacyBare{}))
    case "vault-descriptor-v3-profiles-count":
      verdict16(Vs.descriptor_field_count(Vs.V3Profiles{}))
    case "vault-descriptor-core-width-salt-ok":
      width_verdict(Vs.core_field_width_ok(0, 32))
    case "vault-descriptor-core-width-wrong":
      width_verdict(Vs.core_field_width_ok(0, 80))
    case "vault-descriptor-marker-position-ok":
      marker_ok_verdict(Vs.marker_position_ok(Vs.V3Profiles{}, 12))
    case "vault-descriptor-marker-misplaced":
      marker_ok_verdict(Vs.marker_position_ok(Vs.V3Profiles{}, 9))
    case "vault-descriptor-profiles-envelope-ok":
      profiles_envelope_str(Vs.profiles_envelope_ok(True{}, 8))
    case "vault-holder-record-ok":
      holder_decision_str(Vs.holder_record_check(Vs.HolderRecord{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "device-1", Vs.HolderHeld{}, U64.U64{7, 0}, U64.U64{1730000000, 0}, "36d49a8d36940b78a5436b19e745ed434cd81b3df99d3db428bcb80389482a7ee4910e85b6d7edf583eb3229ad0d1732b2af26f91d4f9730206e9fa5dd7ef4d0"}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
    case "vault-holder-identity-mismatch":
      holder_decision_str(Vs.holder_record_check(Vs.HolderRecord{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "device-1", Vs.HolderHeld{}, U64.U64{7, 0}, U64.U64{1730000000, 0}, ""}, "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
    case "vault-holder-seq-zero":
      holder_decision_str(Vs.holder_record_check(Vs.HolderRecord{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "device-1", Vs.HolderHeld{}, U64.U64{0, 0}, U64.U64{1730000000, 0}, ""}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
    case "vault-holder-device-id-too-long":
      holder_decision_str(Vs.holder_record_check(Vs.HolderRecord{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Vs.HolderHeld{}, U64.U64{7, 0}, U64.U64{1730000000, 0}, ""}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
    case "vault-release-request-ok":
      release_decision_str(Vs.release_request_check(Vs.ReleaseRequest{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "device-1", U64.U64{3, 0}, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", U64.U64{1730000000, 0}, "469e3901ad8613adfbd6139fd2b76f4ccb5f1b080b7d7d3837d774319301549042affecc5f775e14080ca870ffb1c3b943e3bc57a9396fabbac2f2375d0ba0f6"}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", U64.U64{3, 0}, U64.U64{1730000000, 0}))
    case "vault-release-request-bad-nonce":
      release_decision_str(Vs.release_request_check(Vs.ReleaseRequest{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "device-1", U64.U64{3, 0}, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", U64.U64{1730000000, 0}, ""}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", U64.U64{3, 0}, U64.U64{1730000000, 0}))
    case "vault-release-accept-ok":
      release_decision_str(Vs.release_accept_check(Vs.ReleaseAccept{U64.U64{1, 0}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "device-1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", U64.U64{1730000001, 0}, "23b55753afd037d5c84d0e04792185c12b760993bd30ed9e27b6374c858621ccc1d85f1803a286d792522b2fba56a57952b0e681b64d5a2489775eda7833aab5"}, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
    case "vault-self-linkage-refused":
      self_linkage_verdict(Vs.self_linkage_refused("revealSpecificKeyLinkage", True{}))
        case "vault-host-manifest-ok":
      manifest_decision_str(Vs.manifest_check(Vs.DeviceLoginManifest{U64.U64{1, 0}, "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "login", "example.com", 1n, "aaaaaaaaaaaaaaaa", "https://x.test/vk.json", "bbbbbbbbbbbbbbbb", "https://x.test/vk.json"}))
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
      IO.bind(Unit, Unit, IO.print("usage: vaults_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: vaults_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: vaults_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
