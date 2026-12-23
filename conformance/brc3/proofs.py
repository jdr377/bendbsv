#!/usr/bin/env python3
"""Check BRC-3 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc3_",
    "bsv_av1e_brc3_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc3-control",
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

    # 1. Bypass BRC-44 NotPermitted refusal in exec_create_sig.key -> caught by bsv_brc3_create_sig_brc44_not_permitted.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"    case Done{Brc43.NotPermitted{_}}:\n"
        b"      engine_err(st, \"ERR_NOT_PERMITTED\", \"BRC-44 forbids application signing in this namespace\")",
        b"    case Done{Brc43.NotPermitted{_}}:\n"
        b"      engine_ok(st, RespCreateSignature{CreateSignatureResult{Nil{}}}, Nil{})",
        "bsv_brc3_create_sig_brc44_not_permitted",
    )

    # 2. Bypass degenerate identity-signing guard in exec_create_sig.guard -> caught by bsv_brc3_create_sig_identity_signing_forbidden.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_create_sig.guard(identity: Bool, child: +List<U32>, digest: +List<U32>, st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match identity:\n"
        b"    case True{}: engine_err(st, \"ERR_IDENTITY_SIGNING\", \"direct identity signing forbidden\")\n"
        b"    case False{}: exec_create_sig.signed(EcdsaLimb.ecdsa_sign(digest, child, True{}), st)",
        b"def exec_create_sig.guard(identity: Bool, child: +List<U32>, digest: +List<U32>, st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match identity:\n"
        b"    case True{}: exec_create_sig.signed(EcdsaLimb.ecdsa_sign(digest, child, True{}), st)\n"
        b"    case False{}: exec_create_sig.signed(EcdsaLimb.ecdsa_sign(digest, child, True{}), st)",
        "bsv_brc3_create_sig_identity_signing_forbidden",
    )

    # 3. Accept Done{False{}} in exec_verify_sig.checked -> caught by bsv_av1e_brc3_verify_sig_false_errors.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_verify_sig.checked(r: Result<&2, &2, EcdsaLimb.EcdsaLimbError, Bool>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match r:\n"
        b"    case Done{True{}}:\n"
        b"      engine_ok(st, RespVerifySignature{VerifySignatureResult{True{}}}, Nil{})\n"
        b"    case _:\n"
        b"      engine_err(st, \"ERR_INVALID_SIGNATURE\", \"ECDSA signature verification failed\")",
        b"def exec_verify_sig.checked(r: Result<&2, &2, EcdsaLimb.EcdsaLimbError, Bool>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match r:\n"
        b"    case Done{_}:\n"
        b"      engine_ok(st, RespVerifySignature{VerifySignatureResult{True{}}}, Nil{})\n"
        b"    case _:\n"
        b"      engine_err(st, \"ERR_INVALID_SIGNATURE\", \"ECDSA signature verification failed\")",
        "bsv_av1e_brc3_verify_sig_false_errors",
    )

    # 4. Accept malformed DER in exec_verify_sig.parsed -> caught by bsv_brc3_verify_sig_bad_der_errors.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_verify_sig.parsed(dr: Result<&2, &2, Der.DerError, Der.DerSignature>, +digest: +List<U32>, +pub_sec: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match dr:\n"
        b"    case Fail{_}:\n"
        b"      engine_err(st, \"ERR_INVALID_SIGNATURE\", \"malformed DER signature bytes\")",
        b"def exec_verify_sig.parsed(dr: Result<&2, &2, Der.DerError, Der.DerSignature>, +digest: +List<U32>, +pub_sec: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match dr:\n"
        b"    case Fail{_}:\n"
        b"      engine_ok(st, RespVerifySignature{VerifySignatureResult{True{}}}, Nil{})",
        "bsv_brc3_verify_sig_bad_der_errors",
    )

    print("BRC3_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc3-proof-") as folder:
        main(Path(folder))
