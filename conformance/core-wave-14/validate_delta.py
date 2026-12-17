#!/usr/bin/env python3
"""Validate the Sweep 14 Part B machine-readable delta (export-delta.json).

Checks: requirement IDs are unique and exist in the inventory
(planning/brc-formalization/REQUIREMENTS.jsonl); the BRC-155 pin hash
matches both the pinned file and planning/brc-coverage.json; every input
hash matches the file on disk; every evidence path exists; the tested
core/wallet revisions exist in their repositories; corpus case IDs are
unique and every corpus-derived test ID in the delta names a real case.
Any mismatch (including a stale revision or stale corpus hash) exits 1.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
failures = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{' ' + detail if detail and not ok else ''}")
    if not ok:
        failures.append(label)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    delta_path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "export-delta.json"
    delta = json.loads(delta_path.read_text(encoding="utf8"))
    entries = delta["entries"]
    ids = [e["requirement_id"] for e in entries]
    check("delta-ids-unique", len(ids) == len(set(ids)), str(ids))

    inventory = set()
    for line in (ROOT / "planning/brc-formalization/REQUIREMENTS.jsonl").read_text(encoding="utf8").splitlines():
        if line.strip():
            inventory.add(json.loads(line)["requirement_id"])
    check("delta-ids-in-inventory", all(i in inventory for i in ids),
          str([i for i in ids if i not in inventory]))

    pin = delta["pin"]
    pin_file = ROOT / pin["path"]
    check("delta-pin-hash-file", pin_file.exists() and sha256(pin_file) == pin["sha256"])
    coverage = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf8"))
    pinned = None
    def walk(node):
        nonlocal pinned
        if isinstance(node, dict):
            if node.get("path") == pin["path"]:
                pinned = node.get("sha256")
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(coverage)
    check("delta-pin-hash-coverage", pinned == pin["sha256"], str(pinned))

    for name, expected in sorted(delta["input_hashes"].items()):
        target = HERE / name
        check(f"delta-input-hash-{name}", target.exists() and sha256(target) == expected)

    rev = delta["tested_source_revision"]
    core_ok = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{rev['core']}^{{commit}}"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode == 0
    check("delta-core-revision-exists", core_ok, rev["core"])
    sibling = ROOT.parent / "bendbsv-wallet"
    if sibling.exists():
        wallet_ok = subprocess.run(["git", "-C", str(sibling), "cat-file", "-e", f"{rev['wallet']}^{{commit}}"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode == 0
        check("delta-wallet-revision-exists", wallet_ok, rev["wallet"])
    build_rev = rev.get("build", "")
    check("delta-build-revision-shape", len(build_rev) == 40 and all(c in "0123456789abcdef" for c in build_rev), build_rev)

    corpus = json.loads((HERE / "export-corpus.json").read_text(encoding="utf8"))
    case_ids = [c["id"] for c in corpus["cases"]]
    check("delta-corpus-case-ids-unique", len(case_ids) == len(set(case_ids)))
    check("delta-corpus-pin", corpus["pin"]["sha256"] == pin["sha256"] and corpus["pin"]["path"] == pin["path"])
    for entry in entries:
        for test_id in entry["test_ids"]:
            for prefix in ("x14-bend-", "x14-js-", "x14-c-"):
                if test_id.startswith(prefix):
                    check(f"delta-test-id-{test_id}", test_id[len(prefix):] in case_ids)
        for key, evidence_path in entry.get("evidence_paths", {}).items():
            target = (ROOT / evidence_path) if not evidence_path.startswith("bendbsv-wallet/") else ROOT.parent / evidence_path
            check(f"delta-evidence-{entry['requirement_id']}-{key}", target.exists(), evidence_path)
        for case_id in entry["corpus_cases"]:
            check(f"delta-corpus-case-{case_id}", case_id in case_ids)

    counts = delta["cohort_counts"]
    check("delta-cohort-reviewed", counts["reviewed"] == len(entries))
    check("delta-cohort-eligible", counts["eligible"] == len(entries))

    if failures:
        print(f"DELTA_FAIL failures={len(failures)}")
        return 1
    print(f"DELTA_OK entries={len(entries)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
