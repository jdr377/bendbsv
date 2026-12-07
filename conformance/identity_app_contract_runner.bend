import Base
import ../pkgs/protocols/identity_app.bend as Ia

# Contract-boundary runner for the identity-app suites (bsv-plan-cat-identity-app).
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

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- pinned constants (published public material where applicable; shape-only
# --- syntheticSEC-looking bytes otherwise) ---

def published_identity_key() -> +List<U32>:
  # BRC-182 §10 user identity public key (published; hex 025ad4...79097)
  [2, 90, 212, 58, 34, 172, 56, 208, 188, 31, 248, 186, 202, 171, 179, 35, 181, 214, 52, 112, 59, 122, 119, 196, 66, 104, 246, 160, 158, 77, 223, 121, 9]

def tiny_key() -> +List<U32>:
  [2, 1, 2, 3]

def bad_prefix_key() -> +List<U32>:
  [4, 90, 212, 58, 34, 172, 56, 208, 188, 31, 248, 186, 202, 171, 179, 35, 181, 214, 52, 112, 59, 122, 119, 196, 66, 104, 246, 160, 158, 77, 223, 121, 9]

def anchor_a() -> +List<U32>:
  [2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def anchor_b() -> +List<U32>:
  [3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]

def anchor_c() -> +List<U32>:
  [2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]

def subject_key() -> +List<U32>:
  [2, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def cert_type_32() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def serial_a() -> +List<U32>:
  [33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64]

def serial_b() -> +List<U32>:
  [65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96]

def serial_31() -> +List<U32>:
  [33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]

def email_attr() -> +List<Ia.AttributeEntry>:
  Con{Ia.AttributeEntry{[101, 109, 97, 105, 108], [97, 108, 105, 99, 101, 64, 101, 120, 97, 109, 112, 108, 101, 46, 105, 110, 118, 97, 108, 105, 100]}, Nil{}}

def email_and_name_attr() -> +List<Ia.AttributeEntry>:
  Con{Ia.AttributeEntry{[101, 109, 97, 105, 108], [97, 108, 105, 99, 101, 64, 101, 120, 97, 109, 112, 108, 101, 46, 105, 110, 118, 97, 108, 105, 100]},
  Con{Ia.AttributeEntry{[110, 97, 109, 101], [65, 108, 105, 99, 101]}, Nil{}}}

def dupe_email_attr() -> +List<Ia.AttributeEntry>:
  Con{Ia.AttributeEntry{[101, 109, 97, 105, 108], [97, 108, 105, 99, 101, 64, 101, 120, 97, 109, 112, 108, 101, 46, 105, 110, 118, 97, 108, 105, 100]},
  Con{Ia.AttributeEntry{[101, 109, 97, 105, 108], [98, 111, 98, 64, 101, 120, 97, 109, 112, 108, 101, 46, 105, 110, 118, 97, 108, 105, 100]}, Nil{}}}

def empty_value_attr() -> +List<Ia.AttributeEntry>:
  Con{Ia.AttributeEntry{[101, 109, 97, 105, 108], Nil{}}, Nil{}}

def attrs.go(+n: Nat, +acc: +List<Ia.AttributeEntry>) -> +List<Ia.AttributeEntry>:
  match n:
    case 0n:
      acc
    case 1n+p:
      attrs.go(p, Con{Ia.AttributeEntry{[U32.from_nat(n)], [97]}, acc})

def attrs_too_many() -> +List<Ia.AttributeEntry>:
  attrs.go(33n, Nil{})

def policy_bob() -> Ia.TrustPolicy:
  Ia.TrustPolicy{5, Con{Ia.TrustAnchor{anchor_a(), 3}, Con{Ia.TrustAnchor{anchor_b(), 2}, Nil{}}}}

def policy_bob_t6() -> Ia.TrustPolicy:
  Ia.TrustPolicy{6, Con{Ia.TrustAnchor{anchor_a(), 3}, Con{Ia.TrustAnchor{anchor_b(), 2}, Nil{}}}}

def policy_bob_t3() -> Ia.TrustPolicy:
  Ia.TrustPolicy{3, Con{Ia.TrustAnchor{anchor_a(), 3}, Con{Ia.TrustAnchor{anchor_b(), 2}, Nil{}}}}

def policy_a_only() -> Ia.TrustPolicy:
  Ia.TrustPolicy{5, Con{Ia.TrustAnchor{anchor_a(), 3}, Nil{}}}

def policy_a_t3() -> Ia.TrustPolicy:
  Ia.TrustPolicy{3, Con{Ia.TrustAnchor{anchor_a(), 3}, Nil{}}}

def policy_dup() -> Ia.TrustPolicy:
  Ia.TrustPolicy{5, Con{Ia.TrustAnchor{anchor_a(), 3}, Con{Ia.TrustAnchor{anchor_a(), 3}, Nil{}}}}

def policy_bad_weight() -> Ia.TrustPolicy:
  Ia.TrustPolicy{5, Con{Ia.TrustAnchor{anchor_a(), 11}, Nil{}}}

def policy_too_high() -> Ia.TrustPolicy:
  Ia.TrustPolicy{2561, Con{Ia.TrustAnchor{anchor_a(), 3}, Nil{}}}

def ev_a_disabled() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_a(), cert_type_32(), serial_a(), Ia.RevocationDisabled{}}

def ev_a() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_a(), cert_type_32(), serial_a(), Ia.NotObservedRevoked{}}

def ev_a_dup() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_a(), cert_type_32(), serial_a(), Ia.NotObservedRevoked{}}

def ev_b() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_b(), cert_type_32(), serial_b(), Ia.NotObservedRevoked{}}

def ev_c() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_c(), cert_type_32(), serial_b(), Ia.NotObservedRevoked{}}

def ev_a_revoked() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_a(), cert_type_32(), serial_a(), Ia.Revoked{}}

def ev_a_unavail() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_a(), cert_type_32(), serial_a(), Ia.StatusUnavailable{}}

def ev_b_unavail() -> Ia.AssertionEvidence:
  Ia.AssertionEvidence{subject_key(), anchor_b(), cert_type_32(), serial_b(), Ia.StatusUnavailable{}}

def evidence_a_b() -> +List<Ia.AssertionEvidence>:
  Con{ev_a(), Con{ev_b(), Nil{}}}

def evidence_a_c() -> +List<Ia.AssertionEvidence>:
  Con{ev_a(), Con{ev_c(), Nil{}}}

def evidence_a_a_b() -> +List<Ia.AssertionEvidence>:
  Con{ev_a(), Con{ev_a_dup(), Con{ev_b(), Nil{}}}}

def evidence_a_revoked_b() -> +List<Ia.AssertionEvidence>:
  Con{ev_a_revoked(), Con{ev_b(), Nil{}}}

def evidence_a() -> +List<Ia.AssertionEvidence>:
  Con{ev_a(), Nil{}}

def evidence_a_b_unavail() -> +List<Ia.AssertionEvidence>:
  Con{ev_a_unavail(), Con{ev_b_unavail(), Nil{}}}

def revocation_str(+r: Ia.RevocationStatus) -> String:
  match r:
    case Ia.RevocationDisabled{}:
      ",RevocationDisabled"
    case Ia.NotObservedRevoked{}:
      ",NotObservedRevoked"
    case Ia.StatusUnavailable{}:
      ",StatusUnavailable"
    case Ia.Revoked{}:
      ",Revoked"

def full_decision_str(+d: Ia.TrustDecision) -> String:
  match d:
    case Ia.Qualifies{weight, revocation}:
      "Qualifies" ++ revocation_str(revocation)
    case Ia.DoesNotQualify{weight, revocation}:
      "DoesNotQualify" ++ revocation_str(revocation)

def result_tag(e: Ia.IdentityError) -> String:
  match e:
    case Ia.BadIdentityKey{}:
      "BadIdentityKey"
    case Ia.BadAttributeName{}:
      "BadAttributeName"
    case Ia.BadAttributeValue{}:
      "BadAttributeValue"
    case Ia.TooFewAttributes{}:
      "TooFewAttributes"
    case Ia.TooManyAttributes{}:
      "TooManyAttributes"
    case Ia.DuplicateAttribute{}:
      "DuplicateAttribute"
    case Ia.BadLimit{}:
      "BadLimit"
    case Ia.BadCertificateType{}:
      "BadCertificateType"
    case Ia.BadSerialNumber{}:
      "BadSerialNumber"
    case Ia.BadCertifierKey{}:
      "BadCertifierKey"
    case Ia.BadFieldName{}:
      "BadFieldName"
    case Ia.EmptyFieldList{}:
      "EmptyFieldList"
    case Ia.DuplicateField{}:
      "DuplicateField"
    case Ia.DuplicateTypeEntry{}:
      "DuplicateTypeEntry"
    case Ia.EmptyRequest{}:
      "EmptyRequest"
    case Ia.BadTrustLevel{}:
      "BadTrustLevel"
    case Ia.DuplicateAnchor{}:
      "DuplicateAnchor"
    case Ia.TooManyAnchors{}:
      "TooManyAnchors"
    case Ia.BadEvidence{}:
      "BadEvidence"
    case Ia.MissingDependency{}:
      "MissingDependency"

def run_key_req(r: Result<&2, &2, Ia.IdentityError, Ia.DiscoverByIdentityKeyRequest>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_attr_req(r: Result<&2, &2, Ia.IdentityError, Ia.DiscoverByAttributesRequest>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_selection(r: Result<&2, &2, Ia.IdentityError, Ia.KeySelection>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_cert_req(r: Result<&2, &2, Ia.IdentityError, Ia.CertificateRequest>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_policy(r: Result<&2, &2, Ia.IdentityError, Ia.TrustPolicy>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_evidence(r: Result<&2, &2, Ia.IdentityError, Ia.AssertionEvidence>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def decision_for(r: Maybe<&2, Ia.TrustDecision>) -> String:
  "impossible"

def port_go(p: Ia.IdentityPort) -> String:
  match p:
    case Ia.Unavailable{}:
      "Unavailable"
    case Ia.Available{}:
      "Available"

def fields_two() -> +List<+List<U32>>:
  Con{[101, 109, 97, 105, 108], Con{[110, 97, 109, 101], Nil{}}}

def digit_of.go(+eq1: Bool, +eq2: Bool, +eq3: Bool) -> String:
  match eq1:
    case True{}:
      "1"
    case False{}:
      match eq2:
        case True{}:
          "2"
        case False{}:
          match eq3:
            case True{}:
              "3"
            case False{}:
              "4"

def digit_of(+r: U32) -> String:
  digit_of.go(U32.is_eq(r, 1), U32.is_eq(r, 2), U32.is_eq(r, 3))

def rank_out() -> String:
  digit_of(Ia.revocation_rank(Ia.RevocationDisabled{})) ++ "," ++ digit_of(Ia.revocation_rank(Ia.NotObservedRevoked{})) ++ "," ++ digit_of(Ia.revocation_rank(Ia.StatusUnavailable{})) ++ "," ++ digit_of(Ia.revocation_rank(Ia.Revoked{}))


def cert_req(+tf: Result<&2, &2, Ia.IdentityError, Ia.TypeFields>, +certifiers: +List<+List<U32>>) -> String:
  match tf:
    case Done{t}:
      run_cert_req(Ia.certificate_request(certifiers, Con{t, Nil{}}))
    case Fail{_}:
      "type_fields_failed"

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "ia-discover-identity-key-ok":
      run_key_req(Ia.discover_by_identity_key(published_identity_key(), Some{25}, 0, Some{True{}}))
    case "ia-discover-identity-key-bad-key":
      run_key_req(Ia.discover_by_identity_key(tiny_key(), Some{25}, 0, None{}))
    case "ia-discover-identity-key-limit-over-max":
      run_key_req(Ia.discover_by_identity_key(published_identity_key(), Some{10001}, 0, None{}))
    case "ia-discover-attributes-ok":
      run_attr_req(Ia.discover_by_attributes(email_and_name_attr(), Some{25}, 0, Some{True{}}))
    case "ia-discover-attributes-empty":
      run_attr_req(Ia.discover_by_attributes(Nil{}, Some{25}, 0, None{}))
    case "ia-discover-attributes-too-many":
      run_attr_req(Ia.discover_by_attributes(attrs_too_many(), Some{25}, 0, None{}))
    case "ia-discover-attributes-bad-value":
      run_attr_req(Ia.discover_by_attributes(empty_value_attr(), Some{25}, 0, None{}))
    case "ia-discover-attributes-duplicate":
      run_attr_req(Ia.discover_by_attributes(dupe_email_attr(), Some{25}, 0, None{}))
    case "ia-discover-attributes-limit-over-max":
      run_attr_req(Ia.discover_by_attributes(email_attr(), Some{10001}, 0, None{}))
    case "ia-key-selection-ok":
      run_selection(Ia.key_selection(published_identity_key()))
    case "ia-certificate-request-ok":
      cert_req(Ia.type_fields(cert_type_32(), fields_two()), Con{published_identity_key(), Nil{}})
    case "ia-certificate-request-no-certifiers":
      cert_req(Ia.type_fields(cert_type_32(), fields_two()), Nil{})
    case "ia-certificate-request-bad-certifier":
      cert_req(Ia.type_fields(cert_type_32(), fields_two()), Con{bad_prefix_key(), Nil{}})
    case "ia-certificate-request-bad-type":
      run_cert_req(Ia.certificate_request(Con{published_identity_key(), Nil{}}, Con{Ia.TypeFields{serial_31(), fields_two()}, Nil{}}))
    case "ia-certificate-request-empty-type-fields":
      run_cert_req(Ia.certificate_request(Con{published_identity_key(), Nil{}}, Con{Ia.TypeFields{cert_type_32(), Nil{}}, Nil{}}))
    case "ia-certificate-request-duplicate-field":
      run_cert_req(Ia.certificate_request(Con{published_identity_key(), Nil{}}, Con{Ia.TypeFields{cert_type_32(), Con{[101, 109, 97, 105, 108], Con{[101, 109, 97, 105, 108], Nil{}}}}, Nil{}}))
    case "ia-certificate-request-field-too-long":
      run_cert_req(Ia.certificate_request(Con{published_identity_key(), Nil{}}, Con{Ia.TypeFields{cert_type_32(), Con{[65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65, 65], Nil{}}}, Nil{}}))
    case "ia-certificate-request-duplicate-type":
      run_cert_req(Ia.certificate_request(Con{published_identity_key(), Nil{}}, Con{Ia.TypeFields{cert_type_32(), fields_two()}, Con{Ia.TypeFields{cert_type_32(), fields_two()}, Nil{}}}))
    case "ia-trust-policy-ok":
      run_policy(Ia.trust_policy(5, Con{Ia.TrustAnchor{anchor_a(), 3}, Con{Ia.TrustAnchor{anchor_b(), 2}, Nil{}}}))
    case "ia-trust-policy-weight-too-high":
      run_policy(Ia.trust_policy(5, Con{Ia.TrustAnchor{anchor_a(), 11}, Nil{}}))
    case "ia-trust-policy-duplicate-anchor":
      run_policy(Ia.trust_policy(5, Con{Ia.TrustAnchor{anchor_a(), 3}, Con{Ia.TrustAnchor{anchor_a(), 3}, Nil{}}}))
    case "ia-trust-policy-threshold-too-high":
      run_policy(Ia.trust_policy(2561, Con{Ia.TrustAnchor{anchor_a(), 3}, Nil{}}))
    case "ia-trust-untrusted-party":
      full_decision_str(Ia.trust_decision(policy_bob(), subject_key(), evidence_a_c()))
    case "ia-trust-a-plus-b-qualifies":
      full_decision_str(Ia.trust_decision(policy_bob(), subject_key(), evidence_a_b()))
    case "ia-trust-threshold-6-rejects":
      full_decision_str(Ia.trust_decision(policy_bob_t6(), subject_key(), evidence_a_b()))
    case "ia-trust-removed-issuer":
      full_decision_str(Ia.trust_decision(policy_a_only(), subject_key(), evidence_a_b()))
    case "ia-trust-repeated-certifier":
      full_decision_str(Ia.trust_decision(policy_bob(), subject_key(), evidence_a_a_b()))
    case "ia-trust-revoked-excluded":
      full_decision_str(Ia.trust_decision(policy_bob(), subject_key(), evidence_a_revoked_b()))
    case "ia-trust-threshold-3-qualifies":
      full_decision_str(Ia.trust_decision(policy_a_t3(), subject_key(), evidence_a()))
    case "ia-trust-status-unavailable-explicit":
      full_decision_str(Ia.trust_decision(policy_bob(), subject_key(), evidence_a_b_unavail()))
    case "ia-trust-revocation-disabled-ok":
      full_decision_str(Ia.trust_decision(policy_bob(), subject_key(), Con{ev_a_disabled(), Con{Ia.AssertionEvidence{subject_key(), anchor_b(), cert_type_32(), serial_b(), Ia.RevocationDisabled{}}, Nil{}}}))
    case "ia-revocation-ranks-explicit":
      rank_out()
    case "ia-overlay-port-unavailable":
      port_go(Ia.overlay_lookup_availability())
    case "ia-certificate-store-port-unavailable":
      port_go(Ia.certificate_store_availability())
    case "ia-assertion-bad-serial":
      run_evidence(Ia.assertion_evidence(subject_key(), anchor_a(), cert_type_32(), serial_31(), Ia.NotObservedRevoked{}))
    case "ia-assertion-bad-certifier":
      run_evidence(Ia.assertion_evidence(subject_key(), bad_prefix_key(), cert_type_32(), serial_a(), Ia.NotObservedRevoked{}))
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
      IO.bind(Unit, Unit, IO.print("usage: identity_app_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: identity_app_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
