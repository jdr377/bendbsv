#!/usr/bin/env python3
"""Check BRC-74 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc74_",
    "bsv_w6e_bump_",
    "bsv_bump_wire_",
    "bsv_bump_validate_",
    "bsv_plan_bump_merge_",
    "bsv_plan_bump_root_",
    "bsv_plan_bump_spv_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc74-control",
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

    # 1. Accept tree_height == 0 -> caught by bsv_brc74_parse_bad_height_zero.
    challenge(
        tree,
        "pkgs/merkle/bump_wire.bend",
        b"def check_height(h: U32) -> Bool:\n"
        b"  match h:\n"
        b"    case 0:\n"
        b"      False{}\n"
        b"    case _:\n"
        b"      check_height.go(U32.cmp(h, 64))",
        b"def check_height(h: U32) -> Bool:\n"
        b"  match h:\n"
        b"    case 0:\n"
        b"      True{}\n"
        b"    case _:\n"
        b"      check_height.go(U32.cmp(h, 64))",
        "bsv_brc74_parse_bad_height_zero",
    )
    # 2. Ignore adjacent duplicate offset on checked encode -> caught by encode_rejects_dup.
    challenge(
        tree,
        "pkgs/merkle/bump_wire.bend",
        b"def level_order_err.go(dup: Bool, ascending: Bool) -> Maybe<BumpError>:\n"
        b"  match dup ascending:\n"
        b"    case True{} _:\n"
        b"      Some{DuplicateOffset{}}\n"
        b"    case False{} False{}:\n"
        b"      Some{BadOrder{}}\n"
        b"    case False{} True{}:\n"
        b"      None{}",
        b"def level_order_err.go(dup: Bool, ascending: Bool) -> Maybe<BumpError>:\n"
        b"  match dup ascending:\n"
        b"    case True{} _:\n"
        b"      None{}\n"
        b"    case False{} False{}:\n"
        b"      Some{BadOrder{}}\n"
        b"    case False{} True{}:\n"
        b"      None{}",
        "bsv_w6e_bump_encode_rejects_duplicate_offset",
        expect_location="encode_rejects_dup",
    )
    # 3. Misreport height mismatch in combine -> caught by bsv_brc74_combine_height_mismatch_rejected.
    challenge(
        tree,
        "pkgs/merkle/bump_ops.bend",
        b"def combine.heights(+a: BumpWire.Bump, +b: BumpWire.Bump, ok: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{HeightMismatch{}}\n"
        b"    case True{}:\n"
        b"      combine.validate(a, b, Validate.validate_bump(a), Validate.validate_bump(b))",
        b"def combine.heights(+a: BumpWire.Bump, +b: BumpWire.Bump, ok: Bool) -> Result<&2, &2, BumpOpsError, BumpWire.Bump>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{InvalidPath{}}\n"
        b"    case True{}:\n"
        b"      combine.validate(a, b, Validate.validate_bump(a), Validate.validate_bump(b))",
        "bsv_brc74_combine_height_mismatch_rejected",
    )
    # 4. Downgrade flag-02 txid mark when merging flag 00 + flag 02 -> caught by merge_leaves_mark_upgrade.
    challenge(
        tree,
        "pkgs/merkle/bump_ops.bend",
        b"                                    case True{}:\n"
        b"                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hy <> acc), Nil{})}",
        b"                                    case True{}:\n"
        b"                                      Done{leaf_append(List.reverse(&2, BumpWire.Leaf, hx <> acc), Nil{})}",
        "bsv_brc74_combine_mark_upgrade",
        expect_location="merge_leaves_mark_upgrade",
    )
    print("BRC74_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc74-proof-") as folder:
        main(Path(folder))
