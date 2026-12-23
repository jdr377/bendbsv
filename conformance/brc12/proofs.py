#!/usr/bin/env python3
"""Check BRC-12 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc12_",
    "bsv_w6c_brc12_frame_",
    "bsv_plan_raw_wire_",
    "bsv_plan_proof_raw_",
    "bsv_plan_raw_decoder_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc12-control",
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

    # 1. Accept bad network magic -> caught by quantified bsv_brc12_frame_bad_magic.
    challenge(
        tree,
        "pkgs/transactions/tx_frame.bend",
        b"def magic_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, TxFrameError, FMagic>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{FMagic{rest}}\n"
        b"    case False{}:\n"
        b"      Fail{BadMagic{}}",
        b"def magic_go(ok: Bool, rest: Cursor.Cursor) -> Result<&2, &2, TxFrameError, FMagic>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{FMagic{rest}}\n"
        b"    case False{}:\n"
        b"      Done{FMagic{rest}}",
        "bsv_brc12_frame_bad_magic",
    )
    # 2. Ignore trailing bytes in exact frame mode -> caught by bsv_brc12_frame_exact_rejects_trailing.
    challenge(
        tree,
        "pkgs/transactions/tx_frame.bend",
        b"        case False{}:\n"
        b"          Fail{TrailingBytes{}}",
        b"        case False{}:\n"
        b"          Done{slice}",
        "bsv_brc12_frame_exact_rejects_trailing",
    )
    # 3. Ignore TXID mismatch -> caught by bsv_brc12_frame_txid_mismatch_rejected.
    challenge(
        tree,
        "pkgs/transactions/tx_frame.bend",
        b"def txid_stage2(ok: Bool, +slice: FrameSlice) -> Result<&2, &2, TxFrameError, FrameSlice>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{slice}\n"
        b"    case False{}:\n"
        b"      Fail{TxidMismatch{}}",
        b"def txid_stage2(ok: Bool, +slice: FrameSlice) -> Result<&2, &2, TxFrameError, FrameSlice>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{slice}\n"
        b"    case False{}:\n"
        b"      Done{slice}",
        "bsv_brc12_frame_txid_mismatch_rejected",
    )
    # 4. Drop frame_header reserved byte -> caught by frame_header_len (backing bsv_w6c_brc12_frame_header_44).
    challenge(
        tree,
        "pkgs/transactions/tx_frame.bend",
        b"  List.append(&2, U32, [227, 225, 243, 232, 2, 191, 1, 0],",
        b"  List.append(&2, U32, [227, 225, 243, 232, 2, 191, 1],",
        "bsv_w6c_brc12_frame_header_44",
        expect_location="frame_header_len",
    )
    print("BRC12_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc12-proof-") as folder:
        main(Path(folder))
