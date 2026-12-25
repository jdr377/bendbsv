#!/usr/bin/env python3
"""BRC-94 (bsv-79e9.3) proof check + 3 type-correct Bend mutation controls (native /tmp ext4)."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "bsv_brc94_"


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
        rc, out = run_bounded(tree, f"brc94-mut-{law}-mod", rel_path)
        if rc != 0 or "ALL PROOFS CHECK" not in out or "SOME PROOFS FAIL" in out:
            raise SystemExit(f"Mutant {law} did not type-check:\n{out[-600:]}")
        _, out = run_bounded(tree, f"brc94-mut-{law}-proof", str(sorted(groups)[0].relative_to(tree)))
        failures = re.findall(r"Location: (?:Laws\.)?(\w+)", out)
        if "SOME PROOFS FAIL" not in out or law not in failures:
            raise SystemExit(f"Expected failure at {law}, got {failures}\n{out[-900:]}")
        print(f"PASS mutant caught at {law}", flush=True)
    finally:
        target.write_bytes(source)


def main():
    with tempfile.TemporaryDirectory(prefix="brc94-proofs-") as td:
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
        print(res.stdout.strip().splitlines()[-1], flush=True)

        challenge(
            tree,
            "pkgs/crypto/key_linkage.bend",
            b"def schnorr_verify.eq1(ok1: Bool, +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>,\n"
            b"    +b_pt: SecpLimb.Point, +s_pt: SecpLimb.Point, +sp_pt: SecpLimb.Point,\n"
            b"    +z_fe: Fe256.Fe256, +e_fe: Fe256.Fe256, +e_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:\n"
            b"  match ok1:\n"
            b"    case False{}:\n"
            b"      Fail{Equation1Failed{}}\n",
            b"def schnorr_verify.eq1(ok1: Bool, +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>,\n"
            b"    +b_pt: SecpLimb.Point, +s_pt: SecpLimb.Point, +sp_pt: SecpLimb.Point,\n"
            b"    +z_fe: Fe256.Fe256, +e_fe: Fe256.Fe256, +e_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:\n"
            b"  match ok1:\n"
            b"    case False{}:\n"
            b"      Fail{Equation2Failed{}}\n",
            "bsv_brc94_verify_eq1_fail_rejected",
        )
        challenge(
            tree,
            "pkgs/crypto/key_linkage.bend",
            b"def schnorr_verify.eq2(ok2: Bool, +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +e_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:\n"
            b"  match ok2:\n"
            b"    case False{}:\n"
            b"      Fail{Equation2Failed{}}\n",
            b"def schnorr_verify.eq2(ok2: Bool, +a_comp: +List<U32>, +b_comp: +List<U32>, +s_comp: +List<U32>, +e_bytes: +List<U32>) -> Result<&2, &2, KeyLinkError, VerifiedCounterpartyLinkage>:\n"
            b"  match ok2:\n"
            b"    case False{}:\n"
            b"      Fail{Equation1Failed{}}\n",
            "bsv_brc94_verify_eq2_fail_rejected",
        )
        challenge(
            tree,
            "pkgs/crypto/key_linkage.bend",
            b"def schnorr_prove.a_self(is_self: Bool,\n"
            b"    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256,\n"
            b"    +a_comp: +List<U32>, +b_comp: +List<U32>, +b_pk: Sec.SecPubKey) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:\n"
            b"  match is_self:\n"
            b"    case True{}:\n"
            b"      Fail{SelfLinkage{}}\n",
            b"def schnorr_prove.a_self(is_self: Bool,\n"
            b"    +a_sc: Scalar.Scalar256, +r_sc: Scalar.Scalar256,\n"
            b"    +a_comp: +List<U32>, +b_comp: +List<U32>, +b_pk: Sec.SecPubKey) -> Result<&2, &2, KeyLinkError, RevealedProofBundle>:\n"
            b"  match is_self:\n"
            b"    case True{}:\n"
            b"      Fail{BadCounterpartyKey{}}\n",
            "bsv_brc94_prove_self_linkage_rejected",
        )

    print("BRC94_PROOFS_OK mutations=3")


if __name__ == "__main__":
    main()
