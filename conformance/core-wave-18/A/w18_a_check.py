#!/usr/bin/env python3
"""Sweep 18 lane A driver: incremental BRC-155 gap completion.

Runs w18_a_corpus.json through compiled Bend
(pkgs/protocols/receive_discovery.bend) via w18_a_pure_runner.mjs and compares
every case with its hand-derived expectation. Fixed denominator, cohort guard
before result selection, and a mutated-expectation sensitivity control.

The historical before-state (compiled bbfb6a9: prefixes 6, 8 and 9 all
"recovered" with hits 0,2,5) is retained under run/artifact-a-1/ and is not
re-run here.

    python3 -B conformance/core-wave-18/A/w18_a_check.py [--receipts PATH]
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CORPUS = HERE / "w18_a_corpus.json"
RUNNER = HERE / "w18_a_pure_runner.mjs"
MODULE = "pkgs/protocols/receive_discovery.bend"
COORDINATOR_PREFIXES = ("w18-a-prefix-6-incomplete", "w18-a-prefix-8-incomplete", "w18-a-prefix-9-stops")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, label):
    r = subprocess.run([str(a) for a in argv], cwd=ROOT, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    print(f"[{label}] exit={r.returncode}", flush=True)
    if r.returncode != 0:
        print((r.stdout + r.stderr)[-3000:], flush=True)
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--receipts", type=Path, default=None)
    args = ap.parse_args()
    corpus = json.loads(CORPUS.read_text(encoding="utf8"))
    cases = corpus["cases"]
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        print("FAIL duplicate case id in corpus")
        return 1
    for required in COORDINATOR_PREFIXES:
        if required not in ids:
            print(f"FAIL coordinator prefix case missing before selection: {required}")
            return 1

    plan = json.loads(subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", MODULE],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True).stdout)
    r = run(["node", RUNNER, plan["artifact"], CORPUS], "bend")
    if r.returncode != 0:
        print("W18_A_FAIL bend-lane")
        return 1
    rows = {}
    for line in r.stdout.splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        if row["case"] in rows:
            print(f"FAIL duplicate lane row for {row['case']}")
            return 1
        rows[row["case"]] = row["result"]

    expected_ids = set(ids)
    missing = sorted(expected_ids - set(rows))
    extra = sorted(set(rows) - expected_ids)
    if missing or extra:
        print(f"FAIL COHORT expected={len(expected_ids)} rows={len(rows)} missing={missing} extra={extra}")
        return 1
    print(f"PASS COHORT expected={len(expected_ids)} rows={len(rows)}")

    receipts, failures = [], []
    for case in cases:
        actual = rows[case["id"]]
        ok = actual == case["expected"]
        print(f"{'PASS' if ok else 'FAIL'} {case['id']}"
              f"{'' if ok else ' want=' + json.dumps(case['expected']) + ' got=' + json.dumps(actual)}",
              flush=True)
        if not ok:
            failures.append(case["id"])
        receipts.append({
            "lane": "A", "case": case["id"],
            "expected": case["expected"], "actual": actual,
            "exit": 0 if ok else 1,
            "artifact_sha256": sha256(plan["artifact"]),
            "artifact_source_sha256": plan["source_sha256"],
            "corpus_sha256": sha256(CORPUS),
            "command": f"w18_a_check.py compiled-Bend case {case['id']}",
        })

    control = next(c for c in cases if c["id"] == "w18-a-prefix-8-incomplete")
    mutated = json.loads(json.dumps(control["expected"]))
    mutated["done"] = True
    actual = rows[control["id"]]
    ok = actual == control["expected"] and actual != mutated
    print(f"{'PASS' if ok else 'FAIL'} CONTROL w18-a-mutated-expectation", flush=True)
    if not ok:
        failures.append("mutated-expectation")

    if args.receipts is not None:
        args.receipts.parent.mkdir(parents=True, exist_ok=True)
        args.receipts.write_text("\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
        print(f"RECEIPTS {args.receipts} {len(receipts)}")
    if failures:
        print("W18_A_FAIL " + ", ".join(failures))
        return 1
    print("W18_A_COMPLETION_OK partial!=complete transport!=empty sparse=identity-preserved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
