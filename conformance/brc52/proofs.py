#!/usr/bin/env python3
"""Check BRC-52 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc52_",
    "bsv_av1e_brc52_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc52-control",
                             "--", "bend", name, "--check-only"], cwd=tree, capture_output=True, text=True)
    report = json.loads(result.stdout)
    output = "".join(report[stream][side] for stream in ("stdout", "stderr") for side in ("head", "tail"))
    if result.returncode not in (0, 1) or report["stdout"]["truncated"] or report["stderr"]["truncated"]:
        raise SystemExit("Inconclusive check " + name + "\n" + output[-600:])
    return result.returncode, output


def challenge(tree, rel_path, old, new, law, expect_location=None):
    path = tree / rel_path
    source = path.read_bytes()
    if source.count(old) != 1:
        raise SystemExit("Reassess mutation anchor for " + rel_path + f" (count={source.count(old)})")
    groups = [p for p in (tree / ".scratch/proof_groups").glob("group_*_proof.bend")
              if "def Laws." + law + "(" in p.read_text(encoding="utf8")]
    if not groups:
        raise SystemExit("Missing proof " + law)
    try:
        path.write_bytes(source.replace(old, new, 1))
        code, output = check(tree, rel_path)
        if code or "ALL PROOFS CHECK" not in output or "SOME PROOFS FAIL" in output:
            raise SystemExit("Mutant did not type-check\n" + output[-600:])
        _, output = check(tree, str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: (?:Laws\.)?(\w+)", output)
        target = expect_location or law
        if "SOME PROOFS FAIL" not in output or target not in failures:
            raise SystemExit("Expected failure at " + target + f" got {failures}\n" + output[-900:])
        print("MUTATION_CAUGHT", law, flush=True)
    finally:
        path.write_bytes(source)


def main(tree):
    inputs = ["pkgs", "scripts", "cli", "adapters", "conformance/*.bend", "library.bend",
              "LAWS.bend", "PROOF.bend"]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--", *inputs], cwd=ROOT):
        raise SystemExit("Commit proof inputs before replay")
    archive = tree / "proofs.tar"
    subprocess.run(["git", "archive", "-o", archive, revision, *inputs], cwd=ROOT, check=True)
    with tarfile.open(archive) as tf:
        tf.extractall(tree, filter="data")
    cmd = [sys.executable, "-B", "scripts/proof_groups.py"]
    for prefix in PREFIXES:
        cmd.extend(["--check-prefix", prefix])
    output = subprocess.run(cmd, cwd=tree, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if output.returncode or not re.search(r"PREFLIGHT PASSED \(\d+ groups\)\s*$", output.stdout):
        raise SystemExit(output.stdout[-1200:])
    print(revision, output.stdout.strip().splitlines()[-1], flush=True)

    # 1. Bypass certifier identity match in sign_certificate.identity -> caught by bsv_brc52_sign_certifier_mismatch_rejected.
    challenge(
        tree,
        "pkgs/protocols/certificates_real.bend",
        b"def sign_certificate.identity(matches: Bool, +type_id: +List<U32>, +serial: +List<U32>, signer_priv: +List<U32>, wire: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:\n"
        b"  match matches:\n"
        b"    case False{}:\n"
        b"      Fail{InvalidCertificate{}}\n"
        b"    case True{}:\n"
        b"      sign_certificate.anyone2(Hash.sha256(wire), certificate_signature_invoice(type_id, serial), signer_priv, anyone_pub_sec())",
        b"def sign_certificate.identity(matches: Bool, +type_id: +List<U32>, +serial: +List<U32>, signer_priv: +List<U32>, wire: +List<U32>) -> Result<&2, &2, RevealError, +List<U32>>:\n"
        b"  match matches:\n"
        b"    case False{}:\n"
        b"      sign_certificate.anyone2(Hash.sha256(wire), certificate_signature_invoice(type_id, serial), signer_priv, anyone_pub_sec())\n"
        b"    case True{}:\n"
        b"      sign_certificate.anyone2(Hash.sha256(wire), certificate_signature_invoice(type_id, serial), signer_priv, anyone_pub_sec())",
        "bsv_brc52_sign_certifier_mismatch_rejected",
    )

    # 2. Release empty bytes on GCM failure in decrypt_wrapped.done -> caught by bsv_brc52_decrypt_wrapped_gcm_fail_no_plaintext.
    challenge(
        tree,
        "pkgs/protocols/certificates_real.bend",
        b"def decrypt_wrapped.done(r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:\n"
        b"  match r:\n"
        b"    case Fail{_}:\n"
        b"      Fail{DecryptionFailed{}}\n"
        b"    case Done{pt}:\n"
        b"      Done{pt}",
        b"def decrypt_wrapped.done(r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, RevealError, +List<U32>>:\n"
        b"  match r:\n"
        b"    case Fail{_}:\n"
        b"      Done{Nil{}}\n"
        b"    case Done{pt}:\n"
        b"      Done{pt}",
        "bsv_brc52_decrypt_wrapped_gcm_fail_no_plaintext",
    )

    # 3. Allow Trusted certifier to override Revoked in trust_status.issuer -> caught by bsv_brc52_trust_revoked_overrides_certifier.
    challenge(
        tree,
        "pkgs/protocols/certificates_real.bend",
        b"def trust_status.issuer(status: TrustStatus, authorized: Bool) -> TrustStatus:\n"
        b"  match status authorized:\n"
        b"    case Revoked{} _:\n"
        b"      Revoked{}\n"
        b"    case _ False{}:\n"
        b"      Untrusted{}\n"
        b"    case accepted True{}:\n"
        b"      accepted",
        b"def trust_status.issuer(status: TrustStatus, authorized: Bool) -> TrustStatus:\n"
        b"  match status authorized:\n"
        b"    case Revoked{} True{}:\n"
        b"      Trusted{}\n"
        b"    case Revoked{} False{}:\n"
        b"      Revoked{}\n"
        b"    case _ False{}:\n"
        b"      Untrusted{}\n"
        b"    case accepted True{}:\n"
        b"      accepted",
        "bsv_brc52_trust_revoked_overrides_certifier",
    )

    # 4. Accept disabled revocation sentinel unconditionally in revocation_status -> caught by bsv_av1e_brc52_disabled_revocation_without_type_policy.
    challenge(
        tree,
        "pkgs/protocols/certificates_real.bend",
        b"def revocation_status(disabled: Bool, type_id: +List<U32>, txid: +List<U32>, vout: U32, view: RevocationView) -> TrustStatus:\n"
        b"  match disabled view:\n"
        b"    case True{} RevocationView{_, allowed_types}:\n"
        b"      Bool.pick(TrustStatus, contains(allowed_types, type_id), Trusted{}, DisabledRevocationPolicyRequired{})\n"
        b"    case False{} RevocationView{observations, _}:\n"
        b"      revocation_status.outpoint(revocation_outpoint_status(txid, vout, observations))",
        b"def revocation_status(disabled: Bool, type_id: +List<U32>, txid: +List<U32>, vout: U32, view: RevocationView) -> TrustStatus:\n"
        b"  match disabled view:\n"
        b"    case True{} RevocationView{_, allowed_types}:\n"
        b"      Trusted{}\n"
        b"    case False{} RevocationView{observations, _}:\n"
        b"      revocation_status.outpoint(revocation_outpoint_status(txid, vout, observations))",
        "bsv_av1e_brc52_disabled_revocation_without_type_policy",
    )

    print("BRC52_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc52-proof-") as folder:
        main(Path(folder))
