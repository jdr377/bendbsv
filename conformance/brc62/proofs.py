#!/usr/bin/env python3
"""Check BRC-62 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc62_",
    "w6f_beef_wire_",
    "w6f_beef_ser_v1_",
    "bsv_plan_beef_v1_",
    "bsv_plan_beef_vout_",
    "bsv_plan_proof_beef_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc62-control",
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

    # 1. Accept wrong BEEF V1 version -> caught by bsv_brc62_v1_bad_version_rejected.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def parse_beef.version_check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV1>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{BadVersion{}}\n"
        b"    case True{}:\n"
        b"      parse_beef.n_bumps(read_count_nat(rest))",
        b"def parse_beef.version_check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV1>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      parse_beef.n_bumps(read_count_nat(rest))\n"
        b"    case True{}:\n"
        b"      parse_beef.n_bumps(read_count_nat(rest))",
        "bsv_brc62_v1_bad_version_rejected",
    )
    # 2. Treat invalid presence byte (>1) as NoBump{} -> caught by bsv_brc62_v1_bad_presence_flag_2.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def presence.flag(+tx: TBytes.TransactionBytes, +rest: Cursor.Cursor, flag: U32) -> Result<&2, &2, BeefWireError, TxRecordOut>:\n"
        b"  match flag:\n"
        b"    case 0:\n"
        b"      Done{TxRecordOut{BeefTxBytes{tx, NoBump{}}, rest}}\n"
        b"    case 1:\n"
        b"      presence.index(tx, read_count_nat(rest))\n"
        b"    case _:\n"
        b"      Fail{BadPresenceFlag{}}",
        b"def presence.flag(+tx: TBytes.TransactionBytes, +rest: Cursor.Cursor, flag: U32) -> Result<&2, &2, BeefWireError, TxRecordOut>:\n"
        b"  match flag:\n"
        b"    case 0:\n"
        b"      Done{TxRecordOut{BeefTxBytes{tx, NoBump{}}, rest}}\n"
        b"    case 1:\n"
        b"      presence.index(tx, read_count_nat(rest))\n"
        b"    case _:\n"
        b"      Done{TxRecordOut{BeefTxBytes{tx, NoBump{}}, rest}}",
        "bsv_brc62_v1_bad_presence_flag_2",
    )
    # 3. Ignore trailing bytes after declared transactions -> caught by bsv_brc62_v1_trailing_rejected.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def done_beef(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefTxBytes>, is_nil: Bool) -> Result<&2, &2, BeefWireError, BeefV1>:\n"
        b"  match is_nil:\n"
        b"    case True{}:\n"
        b"      Done{BeefV1{bumps, txs}}\n"
        b"    case False{}:\n"
        b"      Fail{Trailing{}}",
        b"def done_beef(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefTxBytes>, is_nil: Bool) -> Result<&2, &2, BeefWireError, BeefV1>:\n"
        b"  match is_nil:\n"
        b"    case True{}:\n"
        b"      Done{BeefV1{bumps, txs}}\n"
        b"    case False{}:\n"
        b"      Done{BeefV1{bumps, txs}}",
        "bsv_brc62_v1_trailing_rejected",
    )
    # 4. Accept out-of-range BUMP index -> caught by bsv_brc62_v1_check_bump_index_empty_rejected.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def check_record.index(+rec: BeefTxBytes, ok: Bool) -> Result<&2, &2, BeefWireError, BeefTxBytes>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{rec}\n"
        b"    case False{}:\n"
        b"      Fail{BadBumpIndex{}}",
        b"def check_record.index(+rec: BeefTxBytes, ok: Bool) -> Result<&2, &2, BeefWireError, BeefTxBytes>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{rec}\n"
        b"    case False{}:\n"
        b"      Done{rec}",
        "bsv_brc62_v1_check_bump_index_empty_rejected",
    )
    print("BRC62_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc62-proof-") as folder:
        main(Path(folder))
