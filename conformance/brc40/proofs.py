#!/usr/bin/env python3
"""BRC-40 (bsv-79e9.12) proof check + 3 type-correct Bend mutation controls (native /tmp ext4)."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "bsv_brc40_"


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
        rc, out = run_bounded(tree, f"brc40-mut-{law}-mod", rel_path)
        if rc != 0 or "ALL PROOFS CHECK" not in out or "SOME PROOFS FAIL" in out:
            raise SystemExit(f"Mutant {law} did not type-check:\n{out[-600:]}")
        _, out = run_bounded(tree, f"brc40-mut-{law}-proof", str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: (?:Laws\.)?(\w+)", out)
        if "SOME PROOFS FAIL" not in out or law not in failures:
            raise SystemExit(f"Expected failure at {law}, got {failures}\n{out[-900:]}")
        print(f"PASS mutant caught at {law}", flush=True)
    finally:
        target.write_bytes(source)


def main():
    with tempfile.TemporaryDirectory(prefix="brc40-proofs-") as td:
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

        res = subprocess.run(
            [sys.executable, "-B", "scripts/proof_groups.py", "--check-prefix", PREFIX],
            cwd=tree,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if res.returncode != 0 or not re.search(r"PREFLIGHT PASSED \(\d+ groups\)\s*$", res.stdout):
            raise SystemExit(f"FAIL baseline {PREFIX}:\n{res.stdout[-1200:]}")
        print(f"{PREFIX}: {res.stdout.strip().splitlines()[-1]}", flush=True)

        # Mutant 1: drop provenTxReq from sync_entity_names
        challenge(
            tree,
            "pkgs/protocols/outpoint_metadata.bend",
            b'  ["provenTx", "outputBasket", "outputTag", "txLabel", "transaction", "output", "txLabelMap", "outputTagMap", "certificate", "certificateField", "commission", "provenTxReq"]',
            b'  ["provenTx", "outputBasket", "outputTag", "txLabel", "transaction", "output", "txLabelMap", "outputTagMap", "certificate", "certificateField", "commission"]',
            "bsv_brc40_entity_names_count_12",
        )

        # Mutant 2: prematurely reset counts on incomplete cycle
        challenge(
            tree,
            "pkgs/protocols/outpoint_metadata.bend",
            b"def advance_complete(+complete: Bool, +since: Maybe<&2, String>, +counts: +List<U32>, +cycle_max: Maybe<&2, String>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:\n  match complete:\n    case False{}:\n      Done{SyncCursor{since, counts}}",
            b"def advance_complete(+complete: Bool, +since: Maybe<&2, String>, +counts: +List<U32>, +cycle_max: Maybe<&2, String>) -> Result<&2, &2, OutpointMetaError, SyncCursor>:\n  match complete:\n    case False{}:\n      Done{SyncCursor{since, twelve_zeros()}}",
            "bsv_brc40_incomplete_cycle_retains_cursor",
        )

        # Mutant 3: silently overwrite conflicting idMap entry
        challenge(
            tree,
            "pkgs/protocols/outpoint_metadata.bend",
            b"def id_map_decide(+same: Bool, +producer_id: U64.U64, +local_id: U64.U64) -> Result<&2, &2, OutpointMetaError, IdMapEntry>:\n  match same:\n    case True{}:\n      Done{IdMapEntry{producer_id, local_id}}\n    case False{}:\n      Fail{IdMapConflict{}}",
            b"def id_map_decide(+same: Bool, +producer_id: U64.U64, +local_id: U64.U64) -> Result<&2, &2, OutpointMetaError, IdMapEntry>:\n  match same:\n    case True{}:\n      Done{IdMapEntry{producer_id, local_id}}\n    case False{}:\n      Done{IdMapEntry{producer_id, local_id}}",
            "bsv_brc40_id_map_conflict_rejected",
        )

    print("BRC40_PROOFS_OK mutations=3")


if __name__ == "__main__":
    main()
