#!/usr/bin/env python3
"""Lead integration: run the lane C evidence validator in STRICT execution
mode over lane B's ACTUAL outputs.

The fixed cohort is derived before any receipt is read: lane B's pinned
corpus (conformance/core-wave-15/B/corpus.json) supplies the 14 case IDs,
their requirements and the explicit per-surface applicability (`lanes`), and
the public bridge contract supplies the typed malformed error per surface
(JS `bad-argument`; the C normalizer maps BENDBSV_BAD_ARGUMENT to the same
class). That is 40 expected (case, surface) pairs: 12 pure-Bend, 14 JS, 14 C.

No row is selected or dropped because it disagrees with the corpus: every
receipt is mapped and handed to the validator, which requires exactly one
receipt per expected pair, no extras or duplicates, the exact expected
actual value, exit 0, matching tested revisions and hash-bound inputs. A
wrong receipt therefore fails the run; it cannot shrink the denominator.

The manifest is an explicit input (no .scratch default). The validator
success marker is parsed as an exact line, so the historical
`EVIDENCE_OK_STRUCTURE_EXECUTION_UNKNOWN` verdict can never count as success.

    python3 -B conformance/core-wave-15/integration_c_check.py \
        --manifest <manifest.json> [--b-dir DIR] [--receipts FILE] \
        [--controls all] [--work-dir DIR]

Exit 0 with `INTEGRATION_C_OK` only when the positive run is strictly exact
and every requested negative control is rejected for the intended reason.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
B = HERE / "B"
C = HERE / "C"
VALIDATOR = C / "validate_evidence.py"
SOURCE_HASHES = C / "source-hashes-w14.json"
LANE_RUNNERS = {"bend": "b_bend_runner.mjs", "js": "b_js_runner.mjs", "c": "b_caller.c"}

# Surface-specific typed malformed errors are fixed by the public bridge
# contract, not copied from a run: b_js_runner.mjs reports the wallet status
# (`bad-argument` for an undecodable RCV1) and b_check.py's C normalizer maps
# BENDBSV_BAD_ARGUMENT to the same class. The pin itself only requires the
# generic malformed result.
MALFORMED_BY_SURFACE = {
    "js": {"result": "malformed", "status": "bad-argument"},
    "c": {"result": "malformed", "status": "bad-argument"},
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cohort_rows(corpus):
    """Expected (case, surface, requirement, exact expected value), pre-derived."""
    rows = []
    for case in corpus["cases"]:
        for surface in case.get("lanes", ["bend", "js", "c"]):
            expected = case["expected"]
            if expected.get("result") == "malformed":
                expected = MALFORMED_BY_SURFACE[surface]
            rows.append({"case": case["id"], "surface": surface,
                         "requirement_id": case["requirement_id"],
                         "expected": expected})
    return rows


def receipt_pair(r):
    """(case, surface) of a lane B receipt `w15-b-<case>-<surface>`."""
    prefix, surface = "w15-b-", r.get("surface")
    case = r.get("case", "")
    if not case.startswith(prefix) or not surface or not case.endswith("-" + surface):
        return None
    return case[len(prefix):-len("-" + surface)], surface


def adapt(receipts, cohort, corpus, manifest, b_dir, tested):
    """Map every receipt into the validator schema; never filter by result."""
    by_pair = {row["case"] + "\0" + row["surface"]: row for row in cohort}
    adapted = []
    for r in receipts:
        pair = receipt_pair(r)
        row = by_pair.get(pair[0] + "\0" + pair[1]) if pair else None
        surface = pair[1] if pair else r.get("surface")
        case_id = pair[0] if pair else r.get("case")
        hashes = {}
        for name, digest in (r.get("input_hashes") or {}).items():
            target = Path(name)
            hashes[str(target if target.is_absolute() else (ROOT / name).resolve())] = digest
        for path in (b_dir / "corpus.json", manifest, b_dir / "b_check.py"):
            hashes[str(path.resolve())] = sha256(path)
        runner = LANE_RUNNERS.get(surface)
        if runner and (b_dir / runner).exists():
            hashes[str((b_dir / runner).resolve())] = sha256(b_dir / runner)
        adapted.append({
            "lane": surface, "case": case_id,
            "requirement": r.get("requirement") if row is None else row["requirement_id"],
            "surface": surface,
            "expected": r.get("expected") if row is None else row["expected"],
            "actual": r.get("actual"), "exit": r.get("exit"),
            "command": r.get("command"), "tested_revision": r.get("tested_revision", tested),
            "input_hashes": hashes,
        })
    return adapted


def build_delta(cohort, adapted, corpus, tested, manifest):
    entries = []
    for requirement in sorted({row["requirement_id"] for row in cohort}):
        rows = [row for row in cohort if row["requirement_id"] == requirement]
        entries.append({
            "requirement_id": requirement,
            "corpus_cases": sorted({row["case"] for row in rows}),
            "test_ids": sorted(f"x14-{row['surface']}-{row['case']}" for row in rows),
            "outcome": "pass: fixed cohort derived from the pinned corpus and surface applicability",
            "host_assumptions": ["derive/scan/internalize/indexer/proof/persistence stay at the host boundary"],
            "missing_surfaces": ["wallet: no receipt in this adapter"],
        })
    per_surface = {}
    for surface in ("bend", "js", "c", "wallet"):
        expected = [row for row in cohort if row["surface"] == surface]
        passing = [row for row in expected
                   if any(r["surface"] == surface and r["case"] == row["case"]
                          and r["actual"] == row["expected"] and r["exit"] == 0
                          for r in adapted)]
        per_surface[surface] = {"passing": len(passing), "tested": len(expected)}
    return {
        "pin": corpus["pin"],
        "tested_source_revision": tested,
        "input_hashes": {str(manifest.resolve()): sha256(manifest)},
        "cohort_counts": {"reviewed": len(entries), "eligible": len(entries),
                          "per_surface": per_surface},
        "entries": entries,
    }


def verdict(out):
    """Exact final evidence verdict line, never a substring match."""
    lines = [line.strip() for line in out.splitlines() if line.strip().startswith("EVIDENCE_")]
    return lines[-1] if lines else ""


def run_validator(work, receipts, cohort, corpus, manifest, tested, b_dir, label):
    work.mkdir(parents=True, exist_ok=True)
    adapted = adapt(receipts, cohort, corpus, manifest, b_dir, tested)
    delta = build_delta(cohort, adapted, corpus, tested, manifest)
    (work / "export-corpus.json").write_text(json.dumps(corpus), encoding="utf8")
    (work / "export-delta.json").write_text(json.dumps(delta), encoding="utf8")
    (work / "cohort.json").write_text(json.dumps(cohort), encoding="utf8")
    (work / "receipts.jsonl").write_text(
        "\n".join(json.dumps(r) for r in adapted) + "\n", encoding="utf8")
    argv = [sys.executable, "-B", str(VALIDATOR), "--strict",
            "--delta", str(work / "export-delta.json"),
            "--corpus", str(work / "export-corpus.json"),
            "--cohort", str(work / "cohort.json"),
            "--manifest", str(manifest),
            "--source-hashes", str(SOURCE_HASHES),
            "--receipts", str(work / "receipts.jsonl"),
            "--bind", str(manifest),
            "--bind", str(b_dir / "b_check.py")]
    r = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(f"[{label}] exit={r.returncode} verdict={verdict(r.stdout) or '<none>'}", flush=True)
    return r.returncode, r.stdout, adapted


def control_rows(receipts, name):
    rows = json.loads(json.dumps(receipts))
    if name == "pre-selection-actual":
        target = next(r for r in rows if r["case"] == "w15-b-b-alloc-existing-bend")
        target["actual"]["state"]["next_index"] = "999"
    elif name == "removed-first":
        rows = rows[1:]
    elif name == "removed-last":
        rows = rows[:-1]
    elif name == "all-removed":
        rows = []
    elif name == "requirement-absent":
        rows = [r for r in rows if r["requirement"] != "BRC-0155-R013"]
    elif name == "typed-error-mismatch":
        target = next(r for r in rows if r["case"] == "w15-b-b-alloc-invalid-js")
        target["actual"]["status"] = "runtime-failed"
    elif name == "swapped-surface":
        target = next(r for r in rows if r["surface"] == "bend")
        target["surface"] = "js"
    elif name == "copied-prior-run":
        target = rows[0]
        target["tested_revision"] = dict(target["tested_revision"], core="e199657f336b814cb2d97d7e57b82003b0da6bce")
        key = next(iter(target["input_hashes"]))
        target["input_hashes"][key] = "0" * 64
    else:
        raise AssertionError(name)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--b-dir", type=Path, default=B)
    ap.add_argument("--receipts", type=Path)
    ap.add_argument("--controls", choices=("required", "all"), default="required")
    ap.add_argument("--work-dir", type=Path)
    args = ap.parse_args()

    manifest = args.manifest.resolve()
    b_dir = args.b_dir.resolve()
    receipts_path = args.receipts or (b_dir / "receipts.jsonl")
    corpus = json.loads((b_dir / "corpus.json").read_text(encoding="utf8"))
    receipts = [json.loads(l) for l in receipts_path.read_text(encoding="utf8").splitlines()
                if l.strip()]
    cohort = cohort_rows(corpus)
    counts = {s: sum(1 for row in cohort if row["surface"] == s) for s in ("bend", "js", "c")}
    print(f"COHORT expected={len(cohort)} bend={counts['bend']} js={counts['js']} "
          f"c={counts['c']} source=pinned-corpus+explicit-lanes", flush=True)
    if not manifest.exists():
        raise SystemExit(f"manifest not found: {manifest}")
    if not receipts:
        raise SystemExit(f"no receipts: {receipts_path}")
    tested = receipts[0]["tested_revision"]

    failures = []
    with tempfile.TemporaryDirectory(prefix="w15-c-integration-") as tmp:
        base = Path(args.work_dir) if args.work_dir else Path(tmp)
        base.mkdir(parents=True, exist_ok=True)

        code, out, adapted = run_validator(base / "positive", receipts, cohort, corpus,
                                           manifest, tested, b_dir, "positive")
        expected_ok = f"EVIDENCE_OK entries=2 receipts={len(receipts)}"
        ok = code == 0 and verdict(out) == expected_ok
        print(f"{'PASS' if ok else 'FAIL'} integration-positive exact={expected_ok}", flush=True)
        if not ok:
            failures.append("positive")
            print(out, flush=True)

        controls = {
            "pre-selection-actual": "receipt-actual-x14-bend-b-alloc-existing",
            "post-selection-actual": "receipt-actual-x14-bend-b-alloc-empty",
            "removed-first": "receipt-missing-x14-bend-b-alloc-empty",
            "removed-last": "receipt-missing-x14-c-b-recover-invalid-state",
            "all-removed": "strict-receipts-required",
            "requirement-absent": "receipt-missing-x14-bend-b-recover-forced",
            "typed-error-mismatch": "receipt-actual-x14-js-b-alloc-invalid",
            "swapped-surface": "receipt-missing-x14-bend-b-alloc-empty",
            "wrong-manifest": "build-revision-correspondence",
            "copied-prior-run": "receipt-revision-core-x14-bend-b-alloc-empty",
        }
        names = list(controls) if args.controls == "all" else [
            "pre-selection-actual", "post-selection-actual"]
        for name in names:
            work = base / name
            work.mkdir(parents=True, exist_ok=True)
            if name == "post-selection-actual":
                mutated = json.loads(json.dumps(adapted))
                state = mutated[0]["actual"]
                state["state"]["next_index"] = str(int(state["state"]["next_index"]) + 1)
                mutated[0]["actual"] = state
                (work / "export-corpus.json").write_text(json.dumps(corpus), encoding="utf8")
                (work / "cohort.json").write_text(json.dumps(cohort), encoding="utf8")
                (work / "receipts.jsonl").write_text(
                    "\n".join(json.dumps(r) for r in mutated) + "\n", encoding="utf8")
                delta = build_delta(cohort, adapted, corpus, tested, manifest)
                (work / "export-delta.json").write_text(json.dumps(delta), encoding="utf8")
                argv = [sys.executable, "-B", str(VALIDATOR), "--strict",
                        "--delta", str(work / "export-delta.json"),
                        "--corpus", str(work / "export-corpus.json"),
                        "--cohort", str(work / "cohort.json"),
                        "--manifest", str(manifest),
                        "--source-hashes", str(SOURCE_HASHES),
                        "--receipts", str(work / "receipts.jsonl"),
                        "--bind", str(manifest), "--bind", str(b_dir / "b_check.py")]
                r = subprocess.run(argv, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
                code, out = r.returncode, r.stdout
            else:
                use_manifest = manifest
                if name == "wrong-manifest":
                    rows = receipts
                    use_manifest = work / "manifest.json"
                    use_manifest.write_text(json.dumps({"revision": "0" * 40}), encoding="utf8")
                else:
                    rows = control_rows(receipts, name)
                code, out, _ = run_validator(work, rows, cohort, corpus, use_manifest,
                                            tested, b_dir, name)
            reason = controls[name]
            counts_kept = "COUNTS expected=40 " in out
            rejected = code == 1 and f"FAIL {reason}" in out
            print(f"{'PASS' if rejected and counts_kept else 'FAIL'} control-{name} "
                  f"exit={code} reason={reason} denominator_unchanged={counts_kept}", flush=True)
            if not (rejected and counts_kept):
                failures.append(name)
                print(out, flush=True)

    if failures:
        print("INTEGRATION_C_FAIL " + ", ".join(failures), flush=True)
        return 1
    print("INTEGRATION_C_OK actual=strict-exact altered=rejected-exact denominator=fixed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
