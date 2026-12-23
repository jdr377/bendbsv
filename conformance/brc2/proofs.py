#!/usr/bin/env python3
"""Check BRC-2 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc2_",
    "bsv_av1e_brc2_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc2-control",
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

    # 1. Bypass authenticate-before-release gate in AesGcm.aes_gcm_decrypt.release -> caught by bsv_brc2_gcm_release_false_never_decrypts.
    challenge(
        tree,
        "pkgs/crypto/aes_gcm.bend",
        b"def aes_gcm_decrypt.release(ok: Bool, +ct: +List<U32>, +j0b: +List<U32>, +key: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{gctr(ct, inc32(j0b), key)}\n"
        b"    case False{}:\n"
        b"      Fail{AuthenticationFailed{}}",
        b"def aes_gcm_decrypt.release(ok: Bool, +ct: +List<U32>, +j0b: +List<U32>, +key: +List<U32>) -> Result<&2, &2, GcmError, +List<U32>>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{gctr(ct, inc32(j0b), key)}\n"
        b"    case False{}:\n"
        b"      Done{gctr(ct, inc32(j0b), key)}",
        "bsv_brc2_gcm_release_false_never_decrypts",
    )

    # 2. Bypass 32-byte IV gate in Interface100.exec_encrypt.iv_ok -> caught by bsv_brc2_encrypt_invalid_iv_errors.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_encrypt.iv_ok(ok: Bool, +args: WalletEncryptArgs, +priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      engine_err(st, \"ERR_INVALID_IV\", \"BRC-2 encrypt requires a caller-supplied 32-byte IV\")",
        b"def exec_encrypt.iv_ok(ok: Bool, +args: WalletEncryptArgs, +priv: +List<U32>, +iv: +List<U32>, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      engine_ok(st, RespEncrypt{WalletEncryptResult{iv}}, Nil{})",
        "bsv_brc2_encrypt_invalid_iv_errors",
    )

    # 3. Bypass BRC-44 SymKeyNotPermitted refusal in exec_encrypt.key -> caught by bsv_brc2_encrypt_brc44_not_permitted.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"    case SymKeyNotPermitted{}:\n"
        b"      engine_err(st, \"ERR_NOT_PERMITTED\", \"BRC-44 forbids application encryption in this namespace\")",
        b"    case SymKeyNotPermitted{}:\n"
        b"      engine_ok(st, RespEncrypt{WalletEncryptResult{iv}}, Nil{})",
        "bsv_brc2_encrypt_brc44_not_permitted",
    )

    # 4. Accept mismatched HMAC in exec_verify_hmac.eq -> caught by bsv_av1e_brc2_verify_hmac_mismatch_errors.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def exec_verify_hmac.eq(ok: Bool, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      engine_ok(st, RespVerifyHmac{VerifyHmacResult{True{}}}, Nil{})\n"
        b"    case False{}:\n"
        b"      engine_err(st, \"ERR_INVALID_HMAC\", \"HMAC verification failed against BRC-2 symmetric key\")",
        b"def exec_verify_hmac.eq(ok: Bool, +st: Actions100.WalletState) -> EngineOutcome:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      engine_ok(st, RespVerifyHmac{VerifyHmacResult{True{}}}, Nil{})\n"
        b"    case False{}:\n"
        b"      engine_ok(st, RespVerifyHmac{VerifyHmacResult{True{}}}, Nil{})",
        "bsv_av1e_brc2_verify_hmac_mismatch_errors",
    )

    print("BRC2_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc2-proof-") as folder:
        main(Path(folder))
