#!/usr/bin/env python3
"""Check BRC-95 proof groups, then challenge them with type-correct mutations."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "bsv_brc95_",
    "bsv_av1e_atomic_",
    "w6f_beef_atomic_",
)


def check(tree, name):
    result = subprocess.run([sys.executable, "-B", "scripts/run_bounded.py", "--label", "brc95-control",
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

    # 1. Accept wrong 0x01010101 prefix -> caught by bsv_brc95_parse_bad_prefix_rejected.
    challenge(
        tree,
        "pkgs/transactions/atomic_beef.bend",
        b"def atomic_parse.split.go(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      +subject = take_bytes(32n, Validated.drop_n(4n, bs))\n"
        b"      atomic_parse.subject_ok(Validated.drop_n(36n, bs), subject, Validated.bytes_ok(subject))\n"
        b"    case False{}:\n"
        b"      Fail{BadPrefix{}}",
        b"def atomic_parse.split.go(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      +subject = take_bytes(32n, Validated.drop_n(4n, bs))\n"
        b"      atomic_parse.subject_ok(Validated.drop_n(36n, bs), subject, Validated.bytes_ok(subject))\n"
        b"    case False{}:\n"
        b"      +subject = take_bytes(32n, Validated.drop_n(4n, bs))\n"
        b"      atomic_parse.subject_ok(Validated.drop_n(36n, bs), subject, Validated.bytes_ok(subject))",
        "bsv_brc95_parse_bad_prefix_rejected",
    )
    # 2. Skip <36-byte header truncation guard -> caught by bsv_brc95_parse_too_short_rejected.
    challenge(
        tree,
        "pkgs/transactions/atomic_beef.bend",
        b"def atomic_parse.go2(+bs: +List<U32>, too_short: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:\n"
        b"  match too_short:\n"
        b"    case True{}:\n"
        b"      Fail{Truncated{}}\n"
        b"    case False{}:\n"
        b"      atomic_parse.split(bs)",
        b"def atomic_parse.go2(+bs: +List<U32>, too_short: Bool) -> Result<&2, &2, AtomicError, AtomicParts>:\n"
        b"  match too_short:\n"
        b"    case True{}:\n"
        b"      atomic_parse.split(bs)\n"
        b"    case False{}:\n"
        b"      atomic_parse.split(bs)",
        "bsv_brc95_parse_too_short_rejected",
    )
    # 3. Allow unvisited/unrelated records -> caught by bsv_av1e_atomic_unrelated_rejected.
    challenge(
        tree,
        "pkgs/transactions/atomic_beef.bend",
        b"def verify_atomic.walk.visited(+subject_txid: +List<U32>, +vertices: +List<Vertex>, +n_anchored: Nat, +n_agreement: Nat, any_unverified: Bool, any_agreement: Bool, ok: Bool) -> Result<&2, &2, AtomicError, AtomicOk>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{mk_atomic_ok(subject_txid, vertices, n_anchored, n_agreement, any_unverified, any_agreement)}\n"
        b"    case False{}:\n"
        b"      Fail{UnrelatedTransaction{}}",
        b"def verify_atomic.walk.visited(+subject_txid: +List<U32>, +vertices: +List<Vertex>, +n_anchored: Nat, +n_agreement: Nat, any_unverified: Bool, any_agreement: Bool, ok: Bool) -> Result<&2, &2, AtomicError, AtomicOk>:\n"
        b"  match ok:\n"
        b"    case True{}:\n"
        b"      Done{mk_atomic_ok(subject_txid, vertices, n_anchored, n_agreement, any_unverified, any_agreement)}\n"
        b"    case False{}:\n"
        b"      Done{mk_atomic_ok(subject_txid, vertices, n_anchored, n_agreement, any_unverified, any_agreement)}",
        "bsv_av1e_atomic_unrelated_rejected",
    )
    # 4. Drop MissingSubject rejection when subject vertex is absent -> caught by bsv_av1e_atomic_missing_subject_rejected.
    challenge(
        tree,
        "pkgs/transactions/atomic_beef.bend",
        b"def verify_atomic.subject.seed(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +vertices: +List<Vertex>, +recs: +List<BeefWire.BeefV2Record>, strict: Bool, found: VertexFind) -> Result<&2, &2, AtomicError, AtomicOk>:\n"
        b"  match found:\n"
        b"    case VertexMissing{}:\n"
        b"      Fail{MissingSubject{}}\n"
        b"    case _:\n"
        b"      verify_atomic.subject.walk(view, known, subject_txid, bumps, vertices, strict, ordered_spends.go(recs, Graph.InputsOk{Nil{}}, vertices, verts_txids(vertices)))",
        b"def verify_atomic.subject.seed(+view: Spv.ChainView, +known: +List<+List<U32>>, +subject_txid: +List<U32>, +bumps: +List<BumpWire.Bump>, +vertices: +List<Vertex>, +recs: +List<BeefWire.BeefV2Record>, strict: Bool, found: VertexFind) -> Result<&2, &2, AtomicError, AtomicOk>:\n"
        b"  match found:\n"
        b"    case VertexMissing{}:\n"
        b"      verify_atomic.subject.walk(view, known, subject_txid, bumps, vertices, strict, ordered_spends.go(recs, Graph.InputsOk{Nil{}}, vertices, verts_txids(vertices)))\n"
        b"    case _:\n"
        b"      verify_atomic.subject.walk(view, known, subject_txid, bumps, vertices, strict, ordered_spends.go(recs, Graph.InputsOk{Nil{}}, vertices, verts_txids(vertices)))",
        "bsv_av1e_atomic_missing_subject_rejected",
    )
    print("BRC95_PROOFS_OK mutations=4", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="brc95-proof-") as folder:
        main(Path(folder))
