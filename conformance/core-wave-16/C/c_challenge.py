#!/usr/bin/env python3
"""Sweep 16 lane C driver: challenge the 0006 wallet candidate.

Stages the UNCHANGED W15 series (0001-0006) from the clean sibling into a
disposable archive, runs the W15-A single-save suite (crash before
publication, restart with no hint, original-hint redelivery, duplicate), then
runs the store-aliasing challenge. Finally it mutates ONLY the disposable
archive's CAS version check and requires the same challenge to fail on the
same-path stale-write case: the test reaches the actual decision.

    python3 -B conformance/core-wave-16/C/c_challenge.py <build> <manifest> \
        [--receipts <fresh-run-dir>/receipts.jsonl]
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STAGE = ROOT / "conformance/core-wave-15/A/stage.py"
TEST = HERE / "w16_c_store_aliasing.mjs"
STORE = "src/adapters/store_file_cas.mjs"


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
    ap.add_argument("--receipts", type=Path, default=HERE / "receipts.jsonl")
    ap.add_argument("--stage", type=Path, default=ROOT / ".scratch/w16-c/stage-0006")
    args = ap.parse_args()
    build, manifest = args.build.resolve(), args.manifest.resolve()
    tested = {
        "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                               text=True, stdout=subprocess.PIPE).stdout.strip(),
        "wallet": "0c2ba702319e7bc243fb93a7f182d04ce8af745b",
        "build": json.loads(manifest.read_text(encoding="utf8").splitlines()[-1]).get("revision"),
    }
    receipts, failures = [], []

    def receipt(case, requirement, expected, actual, exit_code, command):
        receipts.append({
            "lane": "C", "case": case, "requirement": requirement, "surface": "wallet",
            "expected": expected, "actual": actual, "exit": exit_code,
            "command": command, "tested_revision": tested,
            "input_hashes": {str(TEST.resolve()): sha256(TEST)},
        })

    code, out = run([sys.executable, "-B", STAGE, args.stage, build, manifest,
                     "--with-0006"], ROOT)
    if code != 0:
        print(out[-4000:])
        print("W16_C_FAIL staging")
        return 1
    archive = args.stage.resolve()
    (archive / "test/w16_c_store_aliasing.mjs").write_bytes(TEST.read_bytes())

    # --- retained W15-A single-save sequence (version/balance/status/seen) --
    code, out = run(["node", "test/test_receive_single_save.mjs"], archive)
    trace = [l for l in out.splitlines() if l.startswith("TRACE ")]
    ok = code == 0 and "SINGLE_SAVE_OK cases=10" in out
    print(f"{'PASS' if ok else 'FAIL'} w16-c-single-save-sequence exit={code} {trace}")
    receipt("w16-c-single-save-sequence", "BRC-0155-R017",
            "SINGLE_SAVE_OK cases=10", trace[-1] if trace else out.splitlines()[-1:],
            code, "node test/test_receive_single_save.mjs (series 0001-0006)")
    if not ok:
        failures.append("single-save-sequence")
        print(out[-4000:])

    # --- store aliasing challenge (clean) ----------------------------------
    code, out = run(["node", "test/w16_c_store_aliasing.mjs"], archive)
    last = next((l for l in reversed(out.splitlines()) if l.strip()), "")
    ok = code == 0 and last.startswith("W16_C_CHALLENGE_OK")
    print(f"{'PASS' if ok else 'FAIL'} w16-c-store-aliasing exit={code} {last[:140]}")
    receipt("w16-c-store-aliasing", "BRC-0155-R017", "W16_C_CHALLENGE_OK", last, code,
            "node test/w16_c_store_aliasing.mjs")
    if not ok:
        failures.append("store-aliasing")
        print(out[-4000:])

    # --- mutant negative control: CAS version check bypassed ---------------
    store = archive / STORE
    original = store.read_text(encoding="utf8")
    needle = "if (doc.version !== expectedVersion) {"
    if needle not in original:
        failures.append("mutant-anchor-missing")
        print(f"FAIL mutant-anchor-missing {needle!r}")
    else:
        store.write_text(original.replace(needle, "if (false) {", 1), encoding="utf8")
        try:
            code, out = run(["node", "test/w16_c_store_aliasing.mjs"], archive)
            rejected = code == 1 and "W16_C_FAIL" in out and "same-path-stale-write-refused" in out
            print(f"{'PASS' if rejected else 'FAIL'} CONTROL w16-c-cas-bypass-mutant "
                  f"exit={code} rejected-on=same-path-stale-write-refused")
            receipt("w16-c-cas-bypass-mutant", "BRC-0155-R017",
                    "W16_C_FAIL same-path-stale-write-refused", out.strip().splitlines()[-1],
                    code, "node test/w16_c_store_aliasing.mjs (mutant: CAS version check bypassed)")
            if not rejected:
                failures.append("cas-bypass-mutant")
                print(out[-4000:])
        finally:
            store.write_text(original, encoding="utf8")

    args.receipts.parent.mkdir(parents=True, exist_ok=True)
    args.receipts.write_text("\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {args.receipts} {len(receipts)}")
    if failures:
        print("W16_C_FAIL " + ", ".join(failures))
        return 1
    print("W16_C_OK sequence=retained aliasing=challenged mutant=rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
