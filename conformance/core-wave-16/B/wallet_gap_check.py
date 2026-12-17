#!/usr/bin/env python3
"""Sweep 16 lane B (Prompt B completion): the wallet gap-scan loop, a scoped
from-scratch repair and a failing negative control.

Stages the unchanged 0001-0006 series from the clean sibling into a
disposable archive, then:

  before  the wallet gap/progress test fails on `wallet-recover-force-range`
          (a forced recovery with a lower counter kept the old monotonic
          counter and entries instead of rebuilding from scratch, unlike the
          pinned procedure and the pure `recover_full`),
  fix     applies `patches/0001-w16-b-recover-force-rebuild-from-scratch.patch`
          to the disposable archive only (the sibling is never edited),
  after   the same test passes unchanged,
  mutant  removes the `emptyRun = 0` reset in the same archive and requires
          the test to fail on `gap-wallet-scans-through-misses`.

    python3 -B conformance/core-wave-16/B/wallet_gap_check.py <build> <manifest> \
        [--receipts <fresh-run-dir>/receipts.jsonl]
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STAGE = ROOT / "conformance/core-wave-15/A/stage.py"
TEST = HERE / "w16_b_gap_scan_wallet.mjs"
PATCH = HERE / "patches/0001-w16-b-recover-force-rebuild-from-scratch.patch"
RUNTIME = "src/runtime/wallet_runtime.mjs"
NEEDLE = """        if (foundAny) {
          emptyRun = 0;
          if (i + 1 > highestObserved) highestObserved = i + 1;
        } else {"""
MUTANT = """        if (foundAny) {
          if (i + 1 > highestObserved) highestObserved = i + 1;
        } else {"""


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, cwd):
    r = subprocess.run([str(a) for a in argv], cwd=cwd, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode, r.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--receipts", type=Path, default=HERE / "wallet-receipts.jsonl")
    ap.add_argument("--stage", type=Path, default=ROOT / ".scratch/w16-b/stage-0006")
    args = ap.parse_args()
    build, manifest = args.build.resolve(), args.manifest.resolve()
    tested = {
        "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                               text=True, stdout=subprocess.PIPE).stdout.strip(),
        "wallet": "0c2ba702319e7bc243fb93a7f182d04ce8af745b",
        "build": json.loads(manifest.read_text(encoding="utf8").splitlines()[-1]).get("revision"),
    }
    receipts, failures = [], []

    def receipt(case, expected, actual, exit_code, command, inputs=None):
        receipts.append({
            "lane": "B", "case": case, "requirement": "BRC-0155-R013", "surface": "wallet",
            "expected": expected, "actual": actual, "exit": exit_code,
            "command": command, "tested_revision": tested,
            "input_hashes": inputs or {str(TEST.resolve()): sha256(TEST)},
        })

    code, out = run([sys.executable, "-B", STAGE, args.stage, build, manifest,
                     "--with-0006"], ROOT)
    if code != 0:
        print(out[-4000:])
        print("W16_B_WALLET_FAIL staging")
        return 1
    archive = args.stage.resolve()
    (archive / "test/w16_b_gap_scan_wallet.mjs").write_bytes(TEST.read_bytes())

    # --- before: the same test reproduces the forced-recovery divergence ---
    code, out = run(["node", "test/w16_b_gap_scan_wallet.mjs"], archive)
    last = next((l for l in reversed(out.splitlines()) if l.strip()), "")
    before_ok = code == 1 and "W16_B_WALLET_FAIL wallet-recover-force-range" in out
    print(f"{'PASS' if before_ok else 'FAIL'} w16-b-wallet-before exit={code} {last[:120]}")
    receipt("w16-b-wallet-before", "W16_B_WALLET_FAIL wallet-recover-force-range", last, code,
            "node test/w16_b_gap_scan_wallet.mjs (series 0001-0006, before patch)")
    if not before_ok:
        failures.append("wallet-before")
        print(out[-4000:])

    # --- fix: focused patch on the disposable archive only ----------------
    code, out = run(["git", "apply", PATCH], archive)
    applied = code == 0
    print(f"{'PASS' if applied else 'FAIL'} w16-b-wallet-patch-applied "
          f"sha256={sha256(PATCH)[:16]}")
    receipt("w16-b-wallet-patch-applied", "applied", "applied" if applied else out[-200:],
            code, f"git apply {PATCH.name}", {str(PATCH.resolve()): sha256(PATCH)})
    if not applied:
        failures.append("wallet-patch")
        print(out[-4000:])

    # --- after: the same test, unchanged ---------------------------------
    if applied:
        code, out = run(["node", "test/w16_b_gap_scan_wallet.mjs"], archive)
        last = next((l for l in reversed(out.splitlines()) if l.strip()), "")
        after_ok = code == 0 and last.startswith("W16_B_GAP_WALLET_OK")
        print(f"{'PASS' if after_ok else 'FAIL'} w16-b-wallet-after exit={code} {last[:120]}")
        receipt("w16-b-wallet-after", "W16_B_GAP_WALLET_OK", last, code,
                "node test/w16_b_gap_scan_wallet.mjs (series 0001-0006, after patch)")
        if not after_ok:
            failures.append("wallet-after")
            print(out[-4000:])

    # --- mutant: the gap reset removed, same archive ----------------------
    runtime = archive / RUNTIME
    original = runtime.read_text(encoding="utf8")
    if NEEDLE not in original:
        print("FAIL mutant-anchor-missing")
        failures.append("mutant-anchor-missing")
    else:
        runtime.write_text(original.replace(NEEDLE, MUTANT, 1), encoding="utf8")
        try:
            code, out = run(["node", "test/w16_b_gap_scan_wallet.mjs"], archive)
            rejected = (code == 1 and "W16_B_WALLET_FAIL" in out
                        and "gap-wallet-scans-through-misses" in out)
            print(f"{'PASS' if rejected else 'FAIL'} CONTROL w16-b-gap-reset-mutant "
                  f"exit={code} rejected-on=gap-wallet-scans-through-misses")
            receipt("w16-b-gap-reset-mutant", "W16_B_WALLET_FAIL gap-wallet-scans-through-misses",
                    out.strip().splitlines()[-1], code,
                    "node test/w16_b_gap_scan_wallet.mjs (mutant: emptyRun reset removed)")
            if not rejected:
                failures.append("gap-reset-mutant")
                print(out[-4000:])
        finally:
            runtime.write_text(original, encoding="utf8")

    args.receipts.parent.mkdir(parents=True, exist_ok=True)
    args.receipts.write_text("\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {args.receipts} {len(receipts)}")
    if failures:
        print("W16_B_WALLET_FAIL " + ", ".join(failures))
        return 1
    print("W16_B_WALLET_OK gap-loop=executed before=reproduced patch=applied "
          "after=green mutant=rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
