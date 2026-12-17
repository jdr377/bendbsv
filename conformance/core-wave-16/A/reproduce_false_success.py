#!/usr/bin/env python3
"""Retain the exact W15 false-success baseline (Sweep 16 lane A).

Runs the historical `integration_c_check.py` (kept verbatim under
`historical/`) against a DISPOSABLE copy of lane B's receipts. Only file paths
in the historical script are redirected (ROOT and B); the receipt mutation is
`actual.state.next_index = "999"` on `w15-b-b-alloc-existing-bend` BEFORE the
adapter selects rows.

The defect: the adapter drops any receipt whose actual disagrees with the
corpus, so the validator sees a self-consistent subset, reports 35 receipts
instead of 36 and exits 0 with `INTEGRATION_C_OK`. The existing W15 control
changes a receipt AFTER selection and is still rejected - both behaviours are
retained in the baseline text.

    python3 -B conformance/core-wave-16/A/reproduce_false_success.py \
        --manifest <manifest.json> [--out baseline-false-success.txt]
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HISTORICAL = HERE / "historical/integration_c_check_8fdd612.py"
B = ROOT / "conformance/core-wave-15/B"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path,
                    help="retain the baseline text here (omit to print only; never overwrite tracked evidence by default)")
    args = ap.parse_args()
    manifest = args.manifest.resolve()
    if not HISTORICAL.exists():
        raise SystemExit(f"missing historical script {HISTORICAL}")

    with tempfile.TemporaryDirectory(prefix="w16a-baseline-") as tmp:
        tmp = Path(tmp)
        b_dir = tmp / "B"
        b_dir.mkdir()
        for name in ("corpus.json", "receipts.jsonl"):
            (b_dir / name).write_bytes((B / name).read_bytes())
        rows = [json.loads(l) for l in (b_dir / "receipts.jsonl").read_text(
            encoding="utf8").splitlines() if l.strip()]
        hits = [r for r in rows if r["case"] == "w15-b-b-alloc-existing-bend"]
        if len(hits) != 1:
            raise SystemExit(f"expected one w15-b-b-alloc-existing-bend receipt, got {len(hits)}")
        hits[0]["actual"]["state"]["next_index"] = "999"
        (b_dir / "receipts.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf8")

        text = HISTORICAL.read_text(encoding="utf8")
        text = text.replace('ROOT = Path(__file__).resolve().parents[2]',
                            f'ROOT = Path(r"{ROOT}")')
        text = text.replace('B = ROOT / "conformance/core-wave-15/B"',
                            f'B = Path(r"{b_dir}")')
        # Use the frozen validator, with the original cohort from the BRC-155 review.
        validator = HERE / "historical/validate_evidence_8fdd612.py"
        inventory = tmp / "inventory.jsonl"
        review = ROOT / "planning/brc-formalization/reviews/0155.json"
        inventory.write_text("".join(json.dumps(r) + "\n" for r in json.loads(review.read_bytes())),
                             encoding="utf8")
        text = text.replace('VALIDATOR = C / "validate_evidence.py"', f"VALIDATOR = Path({str(validator)!r})")
        text = text.replace('MANIFEST = ROOT / ".scratch/wallet11/run.WjEcuSc6/manifest.json"',
                            f"MANIFEST = Path({str(manifest)!r})")
        text = text.replace('"--receipts", str(receipts_path)',
                            f'"--root", {str(ROOT)!r}, "--inventory", {str(inventory)!r}, "--receipts", str(receipts_path)')
        script = tmp / "integration_c_check.py"
        script.write_text(text, encoding="utf8")

        r = subprocess.run([sys.executable, "-B", str(script)], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = r.stdout
        print(out, flush=True)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(out, encoding="utf8")
        exact = (r.returncode == 0
                 and "EVIDENCE_OK entries=2 receipts=35" in out
                 and "INTEGRATION_C_OK actual=validated altered=rejected-exact" in out
                 and "PASS integration-altered-receipt-rejected case=x14-bend-b-alloc-empty" in out)
        print(f"{'PASS' if exact else 'FAIL'} baseline-false-success "
              f"retained={args.out or '<printed-only>'} exit={r.returncode}", flush=True)
        return 0 if exact else 1


if __name__ == "__main__":
    sys.exit(main())
