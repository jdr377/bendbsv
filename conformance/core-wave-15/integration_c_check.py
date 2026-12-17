#!/usr/bin/env python3
"""Lead integration: run the lane C evidence validator over lane B's ACTUAL
outputs, then independently alter one receipt and require exact rejection.

The adapter maps B's real receipts (conformance/core-wave-15/B/receipts.jsonl,
cases `w15-b-<corpus-case>-<surface>`) into the delta/receipt schema the C
validator consumes, using B's own corpus expectations. It selects only cases
whose B result equals the corpus expectation exactly (malformed-byte cases
carry surface-specific status names and are already reported by B).

    python3 -B conformance/core-wave-15/integration_c_check.py
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "conformance/core-wave-15/B"
C = ROOT / "conformance/core-wave-15/C"
VALIDATOR = C / "validate_evidence.py"
MANIFEST = ROOT / ".scratch/wallet11/run.WjEcuSc6/manifest.json"


def main():
    corpus = json.loads((B / "corpus.json").read_text(encoding="utf8"))
    by_id = {c["id"]: c for c in corpus["cases"]}
    receipts = [json.loads(l) for l in (B / "receipts.jsonl").read_text(encoding="utf8").splitlines() if l.strip()]

    selected = []
    for r in receipts:
        if not r["case"].startswith("w15-b-"):
            continue
        surface = r["surface"]
        case_id = r["case"][len("w15-b-"):-len("-" + surface)]
        case = by_id.get(case_id)
        if case is None or case.get("input_hex"):
            continue
        if r["actual"] != case["expected"]:
            continue
        selected.append({"lane": surface, "case": case_id, "requirement": case["requirement_id"],
                         "surface": surface, "expected": case["expected"],
                         "actual": r["actual"], "exit": r["exit"],
                         "tested_revision": r["tested_revision"], "input_hashes": {}})
    if not selected:
        raise SystemExit("no B receipts selected")

    entries = []
    for requirement in sorted({r["requirement"] for r in selected}):
        rows = [r for r in selected if r["requirement"] == requirement]
        entries.append({
            "requirement_id": requirement,
            "corpus_cases": sorted({r["case"] for r in rows}),
            "test_ids": sorted(f"x14-{r['lane']}-{r['case']}" for r in rows),
            "outcome": "pass: adapted from lane B actual receipts",
            "host_assumptions": ["adapter reuses B's hand-derived corpus expectations"],
            "missing_surfaces": ["wallet: no receipt in this adapter"],
        })
    per_surface = {}
    for surface in ("bend", "js", "c", "wallet"):
        tested = [e for e in entries if any(t.startswith(f"x14-{surface}-") for t in e["test_ids"])]
        per_surface[surface] = {"passing": len(tested) if surface != "wallet" else 0,
                                "tested": len(tested)}
    delta = {
        "pin": corpus["pin"],
        "tested_source_revision": selected[0]["tested_revision"],
        "input_hashes": {},
        "cohort_counts": {"reviewed": len(entries), "eligible": len(entries),
                           "per_surface": per_surface},
        "entries": entries,
    }

    with tempfile.TemporaryDirectory(prefix="w15-c-actual-") as tmp:
        tmp = Path(tmp)
        (tmp / "export-corpus.json").write_text(json.dumps(corpus), encoding="utf8")
        (tmp / "export-delta.json").write_text(json.dumps(delta), encoding="utf8")
        receipts_path = tmp / "receipts.jsonl"
        receipts_path.write_text("\n".join(json.dumps(r) for r in selected) + "\n", encoding="utf8")
        argv = [sys.executable, "-B", str(VALIDATOR), "--delta", str(tmp / "export-delta.json"),
                "--corpus", str(tmp / "export-corpus.json"), "--manifest", str(MANIFEST),
                "--source-hashes", str(C / "source-hashes-w14.json"),
                "--receipts", str(receipts_path)]
        first = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(first.stdout, flush=True)
        ok = first.returncode == 0 and "EVIDENCE_OK" in first.stdout
        print(f"{'PASS' if ok else 'FAIL'} integration-actual-receipts", flush=True)

        altered = [dict(r) for r in selected]
        target = altered[0]
        state = json.loads(json.dumps(target["actual"]))
        state["state"]["next_index"] = str(int(state["state"]["next_index"]) + 1)
        target["actual"] = state
        receipts_path.write_text("\n".join(json.dumps(r) for r in altered) + "\n", encoding="utf8")
        second = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        exact = f"FAIL receipt-actual-x14-{target['lane']}-{target['case']}"
        rejected = second.returncode == 1 and exact in second.stdout
        print(f"{'PASS' if rejected else 'FAIL'} integration-altered-receipt-rejected "
              f"case=x14-{target['lane']}-{target['case']}", flush=True)
        if not rejected:
            print(second.stdout, flush=True)
    if ok and rejected:
        print("INTEGRATION_C_OK actual=validated altered=rejected-exact")
        return 0
    print("INTEGRATION_C_FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())
