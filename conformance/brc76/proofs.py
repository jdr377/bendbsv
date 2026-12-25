#!/usr/bin/env python3
"""BRC-76 (bsv-79e9.13) proof check + 3 type-correct Bend mutation controls (native /tmp ext4)."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "bsv_brc76_"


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
        rc, out = run_bounded(tree, f"brc76-mut-{law}-mod", rel_path)
        if rc != 0 or "ALL PROOFS CHECK" not in out or "SOME PROOFS FAIL" in out:
            raise SystemExit(f"Mutant {law} did not type-check:\n{out[-600:]}")
        _, out = run_bounded(tree, f"brc76-mut-{law}-proof", str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: (?:Laws\.)?(\w+)", out)
        if "SOME PROOFS FAIL" not in out or law not in failures:
            raise SystemExit(f"Expected failure at {law}, got {failures}\n{out[-900:]}")
        print(f"PASS mutant caught at {law}", flush=True)
    finally:
        target.write_bytes(source)


def main():
    with tempfile.TemporaryDirectory(prefix="brc76-proofs-") as td:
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

        check_pfx("bsv_plan_cat_graph_sync_")
        check_pfx(PREFIX)

        # Mutant 1: return Known instead of Unknown when has_tx == False
        challenge(
            tree,
            "pkgs/protocols/graph_sync.bend",
            b"def gasp_derive_knowledge(has_tx: Bool, metadata_matches: Bool) -> ItemKnowledge:\n  match has_tx metadata_matches:\n    case False{} _:\n      Unknown{}",
            b"def gasp_derive_knowledge(has_tx: Bool, metadata_matches: Bool) -> ItemKnowledge:\n  match has_tx metadata_matches:\n    case False{} _:\n      Known{}",
            "bsv_brc76_next_step_missing_tx_requests_tx",
        )

        # Mutant 2: accept unbound BUMP in scan_inv.bound
        challenge(
            tree,
            "pkgs/protocols/graph_sync.bend",
            b"def scan_inv.bound(bound: Bool, bump: Bump.Bump, view: Spv.ChainView) -> ScanOutcome:\n  match bound:\n    case False{}:\n      Rejected{}",
            b"def scan_inv.bound(bound: Bool, bump: Bump.Bump, view: Spv.ChainView) -> ScanOutcome:\n  match bound:\n    case False{}:\n      Accepted{}",
            "bsv_brc76_scan_unbound_bump_rejected",
        )

        # Mutant 3: accept unparseable raw tx in inv_inputs_bound.parsed
        challenge(
            tree,
            "pkgs/protocols/graph_sync.bend",
            b"def inv_inputs_bound.parsed(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +spent: +List<InvSpentInput>) -> Bool:\n  match tx:\n    case Fail{_}:\n      False{}",
            b"def inv_inputs_bound.parsed(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +spent: +List<InvSpentInput>) -> Bool:\n  match tx:\n    case Fail{_}:\n      True{}",
            "bsv_brc76_inv_inputs_bound_parse_fail_false",
        )

    print("BRC76_PROOFS_OK mutations=3")


if __name__ == "__main__":
    main()
