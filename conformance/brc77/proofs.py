#!/usr/bin/env python3
"""Check BRC-77 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc77_",
    "bsv_av1e_brc77_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc77-control",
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

    # 1. Bypass compressed-verifier gate on sign_message_designated -> caught by bsv_av1e_brc77_designated_rejects_noncompressed_verifier.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def sign_message_designated.gate(ok: Bool, +message: +List<U32>, +signer_priv: +List<U32>, +verifier_sec: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{BadIdentityKey{}}\n"
        b"    case True{}:\n"
        b"      sign_message(message, signer_priv, verifier_sec, key_id, verifier_sec)",
        b"def sign_message_designated.gate(ok: Bool, +message: +List<U32>, +signer_priv: +List<U32>, +verifier_sec: +List<U32>, +key_id: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      sign_message(message, signer_priv, verifier_sec, key_id, verifier_sec)\n"
        b"    case True{}:\n"
        b"      sign_message(message, signer_priv, verifier_sec, key_id, verifier_sec)",
        "bsv_av1e_brc77_designated_rejects_noncompressed_verifier",
    )

    # 2. Bypass zero-tweak identity-signing guard in sign_message.guard -> caught by bsv_brc77_sign_identity_key_forbidden.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def sign_message.guard(identity: Bool, message: +List<U32>, signer_priv: +List<U32>, verifier_env: +List<U32>, key_id: +List<U32>, child_priv: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:\n"
        b"  match identity:\n"
        b"    case True{}: Fail{BadIdentityKey{}}\n"
        b"    case False{}: sign_message.digest(message, signer_priv, verifier_env, key_id, child_priv)",
        b"def sign_message.guard(identity: Bool, message: +List<U32>, signer_priv: +List<U32>, verifier_env: +List<U32>, key_id: +List<U32>, child_priv: +List<U32>) -> Result<&2, &2, MsgError, SignedEnvelope>:\n"
        b"  match identity:\n"
        b"    case True{}: sign_message.digest(message, signer_priv, verifier_env, key_id, child_priv)\n"
        b"    case False{}: sign_message.digest(message, signer_priv, verifier_env, key_id, child_priv)",
        "bsv_brc77_sign_identity_key_forbidden",
    )

    # 3. Accept False{} ECDSA verdict in verify_signed.verdict -> caught by bsv_av1e_brc77_verify_false_never_authenticates.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def verify_signed.verdict(+message: +List<U32>, ok: Bool, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{AuthenticatedSigned{env, message}}\n"
        b"    case False{}:\n"
        b"      Fail{BadSignature{}}",
        b"def verify_signed.verdict(+message: +List<U32>, ok: Bool, env: SignedEnvelope) -> Result<&2, &2, MsgError, AuthenticatedSigned>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{AuthenticatedSigned{env, message}}\n"
        b"    case False{}:\n"
        b"      Done{AuthenticatedSigned{env, message}}",
        "bsv_av1e_brc77_verify_false_never_authenticates",
    )

    # 4. Bypass designated-recipient match gate in verify_mode_for.match -> caught by bsv_brc77_verify_wrong_recipient_rejected.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def verify_mode_for.match(eq: Bool, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:\n"
        b"  match eq:\n"
        b"    case True{}:\n"
        b"      Done{recipient_priv}\n"
        b"    case False{}:\n"
        b"      Fail{WrongRecipient{}}",
        b"def verify_mode_for.match(eq: Bool, +recipient_priv: +List<U32>) -> Result<&2, &2, MsgError, +List<U32>>:\n"
        b"  match eq:\n"
        b"    case True{}:\n"
        b"      Done{recipient_priv}\n"
        b"    case False{}:\n"
        b"      Done{recipient_priv}",
        "bsv_brc77_verify_wrong_recipient_rejected",
    )

    print("BRC77_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc77-proof-") as folder:
        main(Path(folder))
