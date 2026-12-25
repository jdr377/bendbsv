#!/usr/bin/env python3
"""Check BRC-46 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc46_",
    "bsv_av1e_hist_brc46_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc46-control",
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

    # 1. Drop "p " prefix exclusion in brc46_basket_bytes_ok -> caught by bsv_brc46_insertion_p_prefix_rejected.
    challenge(
        tree,
        "pkgs/wallet/actions100.bend",
        b"    andb(notb(bytes_starts_with_ci([112, 32], basket)),",
        b"    andb(True{},",
        "bsv_brc46_insertion_p_prefix_rejected",
    )

    # 2. Mark relinquished output Spent instead of preserving status -> caught by bsv_brc46_relinquish_hit_clears_basket_preserves_status.
    challenge(
        tree,
        "pkgs/wallet/actions100.bend",
        b"    case True{} TrackedOutput{op, sats, lock, _, tags, ci, st} RelinquishStep{_, tail}:\n"
        b"      RelinquishStep{True{}, Con{TrackedOutput{op, sats, lock, None{}, tags, ci, st}, tail}}",
        b"    case True{} TrackedOutput{op, sats, lock, _, tags, ci, _} RelinquishStep{_, tail}:\n"
        b"      RelinquishStep{True{}, Con{TrackedOutput{op, sats, lock, None{}, tags, ci, Spent{}}, tail}}",
        "bsv_brc46_relinquish_hit_clears_basket_preserves_status",
    )

    # 3. Ignore DraftOutputSpec match in requested_output.check -> caught by bsv_brc46_create_draft_spec_mismatch_fails.
    challenge(
        tree,
        "pkgs/wallet/interface100.bend",
        b"def requested_output.check(tx_ok: Bool, spec_ok: Bool) -> Bool:\n"
        b"  match tx_ok spec_ok:\n"
        b"    case True{} True{}: True{}\n"
        b"    case _ _: False{}",
        b"def requested_output.check(tx_ok: Bool, spec_ok: Bool) -> Bool:\n"
        b"  match tx_ok spec_ok:\n"
        b"    case True{} _: True{}\n"
        b"    case _ _: False{}",
        "bsv_brc46_create_draft_spec_mismatch_fails",
    )

    # 4. Return True for non-spendable rows in output_filter_match_spendable -> caught by bsv_brc46_list_outputs_nonspendable_excluded.
    challenge(
        tree,
        "pkgs/wallet/queries100.bend",
        b"def output_filter_match_spendable(+row: OutputRow, +filter: OutputFilter, spendable: Bool) -> Bool:\n"
        b"  match spendable:\n"
        b"    case True{}:\n"
        b"      output_filter_match_fields(row, filter)\n"
        b"    case False{}:\n"
        b"      False{}",
        b"def output_filter_match_spendable(+row: OutputRow, +filter: OutputFilter, spendable: Bool) -> Bool:\n"
        b"  match spendable:\n"
        b"    case True{}:\n"
        b"      output_filter_match_fields(row, filter)\n"
        b"    case False{}:\n"
        b"      True{}",
        "bsv_brc46_list_outputs_nonspendable_excluded",
    )

    print("BRC46_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc46-proof-") as folder:
        main(Path(folder))
