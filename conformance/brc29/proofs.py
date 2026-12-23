#!/usr/bin/env python3
"""Check BRC-29 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc29_",
    "bsv_av1e_brc29_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc29-control",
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

    # 1. Bypass BRC-197 fixed-child rejection on ordinary brc29_check_output -> caught by bsv_brc29_brc197_fixed_child_rejected_ordinary.
    challenge(
        tree,
        "pkgs/wallet/actions100.bend",
        b"def brc29_check_output.gate(is_197: Bool, +wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:\n"
        b"  match is_197:\n"
        b"    case True{}:\n"
        b"      Fail{InvalidRemittance{\"BRC-197 fixed-child output requires explicit opt-in\"}}\n"
        b"    case False{}:\n"
        b"      brc29_check_output_unchecked_profile(wallet_priv, prefix, suffix, sender_pub, actual_script)",
        b"def brc29_check_output.gate(is_197: Bool, +wallet_priv: +List<U32>, +prefix: String, +suffix: String, +sender_pub: +List<U32>, +actual_script: +List<U32>) -> Result<&2, &2, ActionError, Unit>:\n"
        b"  match is_197:\n"
        b"    case True{}:\n"
        b"      brc29_check_output_unchecked_profile(wallet_priv, prefix, suffix, sender_pub, actual_script)\n"
        b"    case False{}:\n"
        b"      brc29_check_output_unchecked_profile(wallet_priv, prefix, suffix, sender_pub, actual_script)",
        "bsv_brc29_brc197_fixed_child_rejected_ordinary",
    )

    # 2. Over-reject fixed prefix "brc197" alone regardless of suffix/sender -> caught by bsv_brc29_fixed_prefix_alone_not_brc197.
    challenge(
        tree,
        "pkgs/protocols/brc29_encoding.bend",
        b"def is_brc197_fixed_child(+prefix: String, +suffix: String, +sender_pub: +List<U32>) -> Bool:\n"
        b"  String.eq(prefix, \"brc197\") && String.eq(suffix, \"authority\") && Common.bytes_eq(sender_pub, anyone_pub_sec())",
        b"def is_brc197_fixed_child(+prefix: String, +suffix: String, +sender_pub: +List<U32>) -> Bool:\n"
        b"  String.eq(prefix, \"brc197\")",
        "bsv_brc29_fixed_prefix_alone_not_brc197",
    )

    # 3. Allow empty derivationPrefix in derivation_parts_ok -> caught by bsv_brc29_empty_prefix_rejected.
    challenge(
        tree,
        "pkgs/protocols/brc29_encoding.bend",
        b"def derivation_parts_ok(+prefix: String, +suffix: String) -> Bool:\n"
        b"  match prefix:\n"
        b"    case SNil{}:\n"
        b"      False{}\n"
        b"    case SCon{c1, t1}:",
        b"def derivation_parts_ok(+prefix: String, +suffix: String) -> Bool:\n"
        b"  match prefix:\n"
        b"    case SNil{}:\n"
        b"      True{}\n"
        b"    case SCon{c1, t1}:",
        "bsv_brc29_empty_prefix_rejected",
    )

    # 4. Allow byte value 256 in PeerPay JSON numeric array -> caught by bsv_brc29_peerpay_rejects_gt255_and_negative_and_float_and_str.
    challenge(
        tree,
        "pkgs/protocols/brc29_encoding.bend",
        b"    case False{}:\n"
        b"      pp_step_in_num_end(U32.is_le(val, 255), val, b, rev)",
        b"    case False{}:\n"
        b"      pp_step_in_num_end(U32.is_le(val, 256), val, b, rev)",
        "bsv_brc29_peerpay_rejects_gt255_and_negative_and_float_and_str",
    )

    print("BRC29_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc29-proof-") as folder:
        main(Path(folder))
