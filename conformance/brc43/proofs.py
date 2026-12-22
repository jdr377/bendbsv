#!/usr/bin/env python3
"""Check BRC-43 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = ("bsv_brc43_", "bsv_plan_brc43_", "bsv_av1e_brc43_")


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc43-control",
                             "--", "bend", name, "--check-only"], cwd=tree, capture_output=True, text=True)
    report = json.loads(result.stdout)
    output = "".join(report[stream][side] for stream in ("stdout", "stderr") for side in ("head", "tail"))
    if result.returncode not in (0, 1) or report["stdout"]["truncated"] or report["stderr"]["truncated"]:
        raise SystemExit("Inconclusive check " + name + "\n" + output[-600:])
    return result.returncode, output


def challenge(tree, rel_path, old, new, law):
    path = tree / rel_path
    source = path.read_bytes()
    if source.count(old) != 1:
        raise SystemExit("Reassess mutation anchor for " + rel_path)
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
        failures = re.findall(r"Location: Laws\.(\w+)", output)
        if "SOME PROOFS FAIL" not in output or law not in failures:
            raise SystemExit("Expected failure at " + law + f" got {failures}\n" + output[-900:])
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
    # 1. Invoice delimiter mutation -> caught by quantified invoice grammar law.
    challenge(
        tree,
        "pkgs/crypto/brc43_contract.bend",
        b"List.append(&2, U32, List.append(&2, U32, [level_byte(level), 45], nb), List.append(&2, U32, [45], kb))",
        b"List.append(&2, U32, List.append(&2, U32, [level_byte(level), 58], nb), List.append(&2, U32, [45], kb))",
        "bsv_av1e_brc43_invoice_fields",
    )
    # 2. Level-2 peer-equality bypass -> caught by quantified peer scope law.
    challenge(
        tree,
        "pkgs/wallet/permissions.bend",
        b"def cp_gate_lvl2_go(is_two: Bool, +tc: Perms.Counterparty, +counterparty: Perms.Counterparty) -> Bool:\n  match is_two:\n    case True{}:\n      counterparty_eq(tc, counterparty)",
        b"def cp_gate_lvl2_go(is_two: Bool, +tc: Perms.Counterparty, +counterparty: Perms.Counterparty) -> Bool:\n  match is_two:\n    case True{}:\n      True{}",
        "bsv_av1e_brc43_peer_scope",
    )
    # 3. Level-0 open-decision break -> caught by quantified level-0 decision law.
    challenge(
        tree,
        "pkgs/wallet/permissions.bend",
        b'      match level0:\n        case True{}:\n          PermitAuthorized{"security-level-0"}',
        b'      match level0:\n        case True{}:\n          PermitDenied{"security-level-0"}',
        "bsv_brc43_level0_decision",
    )
    print("BRC43_PROOFS_OK mutations=3", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc43-proof-") as folder:
        main(Path(folder))
