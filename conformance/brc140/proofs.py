#!/usr/bin/env python3
"""BRC-140 (bsv-79e9.7) proof check + 3 type-correct Bend mutation controls (native /tmp ext4)."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "bsv_brc140_"


def run_bounded(tree: Path, label: str, name: str):
    proc = subprocess.run(
        [sys.executable, "-B", "scripts/run_bounded.py", "--label", label, "--", "bend", name, "--check-only"],
        cwd=tree,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    rep = json.loads(proc.stdout)
    out = "".join(rep[s][k] for s in ("stdout", "stderr") for k in ("head", "tail"))
    if proc.returncode not in (0, 1) or rep["stdout"]["truncated"] or rep["stderr"]["truncated"]:
        raise SystemExit(f"Inconclusive check {name}\n{out[-600:]}")
    return rep["exit_code"], out


def challenge(tree: Path, rel_path: str, old: bytes, new: bytes, law: str):
    target = tree / rel_path
    source = target.read_bytes()
    if source.count(old) != 1:
        raise SystemExit(f"Reassess mutation anchor for {rel_path} (count={source.count(old)})")
    groups = [
        p for p in (tree / ".scratch/proof_groups").glob("group_*_proof.bend")
        if f"def Laws.{law}(" in p.read_text(encoding="utf-8")
    ]
    if not groups:
        raise SystemExit(f"Missing emitted proof for {law}")
    try:
        target.write_bytes(source.replace(old, new, 1))
        rc, out = run_bounded(tree, f"brc140-mut-{law}-mod", rel_path)
        if rc != 0 or "ALL PROOFS CHECK" not in out or "SOME PROOFS FAIL" in out:
            raise SystemExit(f"Mutant {law} did not type-check:\n{out[-600:]}")
        _, out = run_bounded(tree, f"brc140-mut-{law}-proof", str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: (?:Laws\.)?(\w+)", out)
        if "SOME PROOFS FAIL" not in out or law not in failures:
            raise SystemExit(f"Expected failure at {law}, got {failures}\n{out[-900:]}")
        print(f"PASS mutant caught at {law}", flush=True)
    finally:
        target.write_bytes(source)


def main():
    with tempfile.TemporaryDirectory(prefix="brc140-proofs-") as td:
        tree = Path(td)
        for item in ("pkgs", "scripts", "cli", "adapters", "library.bend", "LAWS.bend", "PROOF.bend"):
            src = ROOT / item
            dst = tree / item
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)
        for p in (ROOT / "conformance").rglob("*.bend"):
            rel = p.relative_to(ROOT)
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, tree / rel)

        def check_pfx(pfx):
            res = subprocess.run(
                [sys.executable, "-B", "scripts/proof_groups.py", "--check-prefix", pfx],
                cwd=tree,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            if res.returncode != 0 or not re.search(r"PREFLIGHT PASSED \(\d+ groups\)\s*$", res.stdout):
                raise SystemExit(f"FAIL baseline {pfx}:\n{res.stdout[-1200:]}")
            print(f"{pfx}: {res.stdout.strip().splitlines()[-1]}", flush=True)

        check_pfx(PREFIX)

        # Mutant 1: weaken threshold_pair_ok to allow threshold n = 1
        challenge(
            tree,
            "pkgs/protocols/recovery.bend",
            b"def threshold_pair_ok(+n: Nat, +m: Nat) -> Bool:\n  andb(andb(ge_nat(n, 2n), ge_nat(m, 2n)), le_nat(n, m))",
            b"def threshold_pair_ok(+n: Nat, +m: Nat) -> Bool:\n  andb(andb(ge_nat(n, 1n), ge_nat(m, 2n)), le_nat(n, m))",
            "bsv_brc140_threshold_one_rejected",
        )

        # Mutant 2: change TooFewShares refusal in reconstruct.enough
        challenge(
            tree,
            "pkgs/protocols/recovery.bend",
            b"def reconstruct.enough(enough: Bool, points: +List<Point140>, n: Nat, tag: String) -> Result<&2, &2, ShareError, +List<U32>>:\n  match enough:\n    case False{}:\n      Fail{TooFewShares{}}",
            b"def reconstruct.enough(enough: Bool, points: +List<Point140>, n: Nat, tag: String) -> Result<&2, &2, ShareError, +List<U32>>:\n  match enough:\n    case False{}:\n      Fail{InvalidShare{}}",
            "bsv_brc140_reconstruct_below_threshold_rejected",
        )

        check_pfx("bsv_av1e_brc140_")

        # Mutant 3: bypass WrongIntegrity check in confirm_match
        challenge(
            tree,
            "pkgs/protocols/recovery.bend",
            b"def confirm_match(ok: Bool, key: +List<U32>) -> Result<&2, &2, ShareError, +List<U32>>:\n  match ok:\n    case False{}:\n      Fail{WrongIntegrity{}}",
            b"def confirm_match(ok: Bool, key: +List<U32>) -> Result<&2, &2, ShareError, +List<U32>>:\n  match ok:\n    case False{}:\n      Done{key}",
            "bsv_av1e_brc140_wrong_integrity_rejected",
        )

    print("BRC140_PROOFS_OK mutations=3")


if __name__ == "__main__":
    main()
