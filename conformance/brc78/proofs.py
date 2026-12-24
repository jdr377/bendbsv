#!/usr/bin/env python3
"""Check BRC-78 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc78_",
    "bsv_av1e_brc78_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc78-control",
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

    # 1. Bypass recipient-binding gate in decrypt_encrypted.recip_gate -> caught by bsv_av1e_brc78_wrong_recipient_rejected.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def decrypt_encrypted.recip_gate(eq: Bool, +version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:\n"
        b"  match eq:\n"
        b"    case True{}:\n"
        b"      decrypt_encrypted.invoice(version, sender, key_id, ct, recipient_priv, env)\n"
        b"    case False{}:\n"
        b"      Fail{WrongRecipient{}}",
        b"def decrypt_encrypted.recip_gate(eq: Bool, +version: +List<U32>, +sender: +List<U32>, +key_id: +List<U32>, +ct: +List<U32>, +recipient_priv: +List<U32>, env: EncryptedEnvelope) -> Result<&2, &2, MsgError, DecryptedEnvelope>:\n"
        b"  match eq:\n"
        b"    case True{}:\n"
        b"      decrypt_encrypted.invoice(version, sender, key_id, ct, recipient_priv, env)\n"
        b"    case False{}:\n"
        b"      decrypt_encrypted.invoice(version, sender, key_id, ct, recipient_priv, env)",
        "bsv_av1e_brc78_wrong_recipient_rejected",
    )

    # 2. Release empty plaintext on GCM failure in decrypt_encrypted.gcm2 -> caught by bsv_brc78_decrypt_gcm_fail_no_plaintext.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def decrypt_encrypted.gcm2(env: EncryptedEnvelope, r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:\n"
        b"  match r:\n"
        b"    case Fail{e}:\n"
        b"      Fail{BadCiphertext{}}\n"
        b"    case Done{plaintext}:\n"
        b"      Done{DecryptedEnvelope{env, plaintext}}",
        b"def decrypt_encrypted.gcm2(env: EncryptedEnvelope, r: Result<&2, &2, Aes.GcmError, +List<U32>>) -> Result<&2, &2, MsgError, DecryptedEnvelope>:\n"
        b"  match r:\n"
        b"    case Fail{e}:\n"
        b"      Done{DecryptedEnvelope{env, Nil{}}}\n"
        b"    case Done{plaintext}:\n"
        b"      Done{DecryptedEnvelope{env, plaintext}}",
        "bsv_brc78_decrypt_gcm_fail_no_plaintext",
    )

    # 3. Bypass exact-32-byte IV gate in encrypt_encrypted.iv_gate -> caught by bsv_brc78_encrypt_bad_iv_rejected.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def encrypt_encrypted.iv_gate(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, ok: Bool) -> Result<&2, &2, MsgError, EncryptedEnvelope>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{BadCiphertext{}}\n"
        b"    case True{}:\n"
        b"      encrypt_encrypted.invoice(plaintext, sender_priv, recipient_pub_sec, key_id, iv, invoice_of(message_encryption_prefix(), key_id))",
        b"def encrypt_encrypted.iv_gate(+plaintext: +List<U32>, +sender_priv: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>, ok: Bool) -> Result<&2, &2, MsgError, EncryptedEnvelope>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      encrypt_encrypted.invoice(plaintext, sender_priv, recipient_pub_sec, key_id, iv, invoice_of(message_encryption_prefix(), key_id))\n"
        b"    case True{}:\n"
        b"      encrypt_encrypted.invoice(plaintext, sender_priv, recipient_pub_sec, key_id, iv, invoice_of(message_encryption_prefix(), key_id))",
        "bsv_brc78_encrypt_bad_iv_rejected",
    )

    # 4. Accept unknown version word in parse_encrypted.version_pick -> caught by bsv_brc78_parse_bad_version_rejected.
    challenge(
        tree,
        "pkgs/protocols/messages_real.bend",
        b"def parse_encrypted.version_pick(brc: Bool, sdk: Bool, +bytes: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:\n"
        b"  match brc:\n"
        b"    case True{}:\n"
        b"      parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_brc())\n"
        b"    case False{}:\n"
        b"      match sdk:\n"
        b"        case True{}:\n"
        b"          parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_sdk())\n"
        b"        case False{}:\n"
        b"          Fail{BadVersion{}}",
        b"def parse_encrypted.version_pick(brc: Bool, sdk: Bool, +bytes: +List<U32>) -> Result<&2, &2, MsgError, EncryptedEnvelope>:\n"
        b"  match brc:\n"
        b"    case True{}:\n"
        b"      parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_brc())\n"
        b"    case False{}:\n"
        b"      match sdk:\n"
        b"        case True{}:\n"
        b"          parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_sdk())\n"
        b"        case False{}:\n"
        b"          parse_encrypted.payload(drop_n(4n, bytes), encrypted_version_sdk())",
        "bsv_brc78_parse_bad_version_rejected",
    )

    print("BRC78_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc78-proof-") as folder:
        main(Path(folder))
