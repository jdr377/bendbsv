import Base
import ./cases.bend as Cases
import ../../../pkgs/protocols/app_provenance.bend as App

def status(label: String, matches: Bool) -> IO(Unit):
  match matches:
    case True{}:
      IO.print(label ++ ":pass")
    case False{}:
      IO.print(label ++ ":fail")

def main() -> IO(Unit):
  do IO<Unit>:
    status("deployment", U32.is_eq(Cases.status(App.DeploymentInfo, App.validate_deployment(Cases.deployment("bsv-app", "1.0", Cases.cars()))), 0))
    status("bad-schema", U32.is_eq(Cases.status(App.DeploymentInfo, App.validate_deployment(Cases.deployment("bsv", "1.0", Cases.cars()))), 1))
    status("unsupported-version", U32.is_eq(Cases.status(App.DeploymentInfo, App.validate_deployment(Cases.deployment("bsv-app", "2.0", Cases.cars()))), 2))
    status("uri", App.cloud_uri_matches(Cases.cars(), "http://cloud.example.com"))
    status("uri-mismatch", Bool.not(App.cloud_uri_matches(Cases.cars(), "https://cloud.example.com")))
    status("cannot-deploy-cars-without-uri", U32.is_eq(Cases.status(App.DeploymentInfo, App.validate_deployment(Cases.deployment("bsv-app", "1.0", App.CARS{"production", None{}, "https://", "a", [], None{}}))), 1))
    status("cannot-deploy-lars-without-network", U32.is_eq(Cases.status(App.DeploymentInfo, App.validate_deployment(Cases.deployment("bsv-app", "1.0", App.LARS{"Local", None{}, None{}}))), 1))
    status("typed-anchor", Cases.test_anchor())
    status("malformed-kind", U32.is_eq(Cases.status(+List<U32>, App.anchor_octets([255], [72])), 1))
    status("build", Cases.test_build_result(App.check_build(Cases.provenance_file(), Cases.release_code()), True{}))
    status("digest-mismatch", Cases.test_build_result(App.check_build(Cases.provenance_file(), Cases.release_code_mutated()), False{}))
    status("short-label", U32.is_eq(Cases.status(Bool, App.check_build(Cases.provenance_file(), "ik1549f98f358b1ca9a")), 1))
    status("unknown-code-version", U32.is_eq(Cases.status(App.Code, App.parse_code("ik2549f98f358b1ca9a")), 2))
    status("fingerprint", Cases.test_fingerprint())
    status("adopter-collision-prefix", U32.is_eq(Cases.status(+List<U32>, App.fingerprint_octets([110, 107, 97, 110, 47], 1, [72])), 1))
    status("zero-version", U32.is_eq(Cases.status(+List<U32>, App.fingerprint_octets([97], 0, [72])), 1))
    status("signed-envelope", Cases.test_envelope(App.parse_signed_envelope(Cases.script(73))))
    status("marker-mismatch", U32.is_eq(Cases.status(App.SignedEnvelope, App.parse_signed_envelope(Cases.script(74))), 1))
    status("truncated-push", U32.is_eq(Cases.status(App.SignedEnvelope, App.parse_signed_envelope([106, 7, 73, 78])), 1))
    return Unit{}
