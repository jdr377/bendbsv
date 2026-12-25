#!/usr/bin/env python3
"""Check BRC-96 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc96_",
    "bsv_plan_beef_v2_",
    "bsv_av1e_spv_known_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc96-control",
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

    # 1. Accept wrong BEEF V2 version -> caught by bsv_brc96_v2_bad_version_rejected.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def parse_beef_v2.version_check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV2>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      Fail{BadVersion{}}\n"
        b"    case True{}:\n"
        b"      parse_beef_v2.n_bumps(read_count_nat(rest))",
        b"def parse_beef_v2.version_check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, BeefWireError, BeefV2>:\n"
        b"  match ok:\n"
        b"    case False{}:\n"
        b"      parse_beef_v2.n_bumps(read_count_nat(rest))\n"
        b"    case True{}:\n"
        b"      parse_beef_v2.n_bumps(read_count_nat(rest))",
        "bsv_brc96_v2_bad_version_rejected",
    )
    # 2. Treat invalid Tx Data Format (>2) as raw tx -> caught by bsv_brc96_v2_bad_format_flag_3.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def tx_v2.format(flag: U32, +rest: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:\n"
        b"  match flag:\n"
        b"    case 0:\n"
        b"      tx_v2.raw(rest)\n"
        b"    case 1:\n"
        b"      tx_v2.bump(rest)\n"
        b"    case 2:\n"
        b"      tx_v2.txid(rest)\n"
        b"    case _:\n"
        b"      Fail{BadFormatFlag{}}",
        b"def tx_v2.format(flag: U32, +rest: Cursor.Cursor) -> Result<&2, &2, BeefWireError, TxV2Out>:\n"
        b"  match flag:\n"
        b"    case 0:\n"
        b"      tx_v2.raw(rest)\n"
        b"    case 1:\n"
        b"      tx_v2.bump(rest)\n"
        b"    case 2:\n"
        b"      tx_v2.txid(rest)\n"
        b"    case _:\n"
        b"      tx_v2.raw(rest)",
        "bsv_brc96_v2_bad_format_flag_3",
    )
    # 3. Ignore trailing bytes after declared V2 records -> caught by bsv_brc96_v2_trailing_rejected.
    challenge(
        tree,
        "pkgs/transactions/beef_wire.bend",
        b"def done_beef_v2(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefV2Record>, is_nil: Bool) -> Result<&2, &2, BeefWireError, BeefV2>:\n"
        b"  match is_nil:\n"
        b"    case True{}:\n"
        b"      Done{BeefV2{bumps, txs}}\n"
        b"    case False{}:\n"
        b"      Fail{Trailing{}}",
        b"def done_beef_v2(+rest: Cursor.Cursor, +bumps: +List<BumpWire.Bump>, +txs: +List<BeefV2Record>, is_nil: Bool) -> Result<&2, &2, BeefWireError, BeefV2>:\n"
        b"  match is_nil:\n"
        b"    case True{}:\n"
        b"      Done{BeefV2{bumps, txs}}\n"
        b"    case False{}:\n"
        b"      Done{BeefV2{bumps, txs}}",
        "bsv_brc96_v2_trailing_rejected",
    )
    # 4. Falsely upgrade KnownAssumedSpv to FullSpv -> caught by bsv_brc96_known_spv_agreement_yields_known_assumed.
    challenge(
        tree,
        "pkgs/merkle/spv_package.bend",
        b"def package_known_result.wrap(assumed: Bool, txid: +List<U32>, fee: U64.U64) -> KnownPackageResult:\n"
        b"  match assumed:\n"
        b"    case False{}:\n"
        b"      FullSpv{txid, fee}\n"
        b"    case True{}:\n"
        b"      KnownAssumedSpv{txid, fee}",
        b"def package_known_result.wrap(assumed: Bool, txid: +List<U32>, fee: U64.U64) -> KnownPackageResult:\n"
        b"  match assumed:\n"
        b"    case False{}:\n"
        b"      FullSpv{txid, fee}\n"
        b"    case True{}:\n"
        b"      FullSpv{txid, fee}",
        "bsv_brc96_known_spv_agreement_yields_known_assumed",
    )
    # 5. Bypass UntrustedAnchor refusal on known-parents SPV -> caught by bsv_brc96_known_spv_untrusted_anchor_rejected.
    challenge(
        tree,
        "pkgs/merkle/spv_package.bend",
        b"def verify_known_graph_status(status: Graph.GraphStatus, beef: Wire.BeefV2, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:\n"
        b"  match status:\n"
        b"    case Graph.GraphVerified{}:\n"
        b"      verify_known_graph_records(False{}, beef, policy, Nil{})\n"
        b"    case Graph.GraphKnownAssumed{}:\n"
        b"      verify_known_graph_records(True{}, beef, policy, known_sources)\n"
        b"    case Graph.GraphStructural{}:\n"
        b"      Fail{UntrustedAnchor{}}\n"
        b"    case Graph.GraphUntrustedAnchor{}:\n"
        b"      Fail{UntrustedAnchor{}}",
        b"def verify_known_graph_status(status: Graph.GraphStatus, beef: Wire.BeefV2, policy: PackagePolicy, +known_sources: +List<Value.SourceOutput>) -> Result<&2, &2, PackageError, KnownPackageResult>:\n"
        b"  match status:\n"
        b"    case Graph.GraphVerified{}:\n"
        b"      verify_known_graph_records(False{}, beef, policy, Nil{})\n"
        b"    case Graph.GraphKnownAssumed{}:\n"
        b"      verify_known_graph_records(True{}, beef, policy, known_sources)\n"
        b"    case Graph.GraphStructural{}:\n"
        b"      Fail{UntrustedAnchor{}}\n"
        b"    case Graph.GraphUntrustedAnchor{}:\n"
        b"      verify_known_graph_records(True{}, beef, policy, known_sources)",
        "bsv_brc96_known_spv_untrusted_anchor_rejected",
    )
    print("BRC96_PROOFS_OK mutations=5", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc96-proof-") as folder:
        main(Path(folder))
