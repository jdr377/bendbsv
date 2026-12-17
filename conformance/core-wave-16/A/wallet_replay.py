#!/usr/bin/env python3
"""Sweep 16 lane A/Acceptance: affected wallet checks on the 0006 candidate.

Adapted from conformance/core-wave-15/A/a_replay.py so that receipts go to an
explicit fresh run directory instead of the tracked W15 file. Stages two
disposable archives of the clean sibling (0c2ba70), never touching it: the
pre-0006 series (0001-0005) for the historical W12 trace and the 0006 series
(0001-0006) for the single-save suite plus the nine W14 suites.

    python3 -B conformance/core-wave-16/A/wallet_replay.py <build> <manifest> \
        --receipts <fresh-run-dir>/w16-a-wallet-receipts.jsonl
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
STAGE = ROOT / "conformance/core-wave-15/A/stage.py"
WORK = ROOT / ".scratch/w16-a"
SUITES = {
    "store_writer_ownership": "STORE_WRITER_OK",
    "store_writer_exclusion": "STORE_WRITER_EXCLUSION_OK",
    "receive_store_contract": "RECEIVE_STORE_CONTRACT_OK",
    "bend_receive_transitions": "BEND_RECEIVE_TRANSITIONS_OK",
    "receive_projection": "RECEIVE_PROJECTION_OK",
    "receive_bridge": "RECEIVE_BRIDGE_OK",
    "receive_crash": "RECEIVE_CRASH_OK",
    "reconciler": "RECONCILER_OK",
    "recoverable_flow": "RECOVERABLE_FLOW_OK",
}
receipts = []


def run(argv, cwd):
    r = subprocess.run([str(a) for a in argv], cwd=cwd, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode, r.stdout


def stage(dest, build, manifest, with_0006):
    argv = [sys.executable, "-B", STAGE, dest, build, manifest]
    if with_0006:
        argv.append("--with-0006")
    code, out = run(argv, ROOT)
    if code != 0:
        print(out[-4000:])
        raise SystemExit(f"staging failed for {dest}")
    return dest


def receipt(case, requirement, expected, actual, exit_code, command, tested):
    receipts.append({
        "lane": "A", "case": case, "requirement": requirement, "surface": "wallet",
        "expected": expected, "actual": actual, "exit": exit_code,
        "command": command, "tested_revision": tested, "input_hashes": {},
    })


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--receipts", type=Path, required=True)
    args = ap.parse_args()
    build, manifest = args.build.resolve(), args.manifest.resolve()
    tested = {
        "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                               text=True, stdout=subprocess.PIPE).stdout.strip(),
        "wallet": "0c2ba702319e7bc243fb93a7f182d04ce8af745b",
        "build": json.loads(manifest.read_text(encoding="utf8").splitlines()[-1]).get("revision"),
    }
    failures = []

    hist = stage(WORK / "replay-hist", build, manifest, False)
    code, out = run(["node", "test/test_receive_crash.mjs"], hist)
    versions = [json.loads(line.split(" ", 1)[1])["version"]
                for line in out.splitlines() if line.startswith("R02_STATE ")]
    ok = code == 0 and "RECEIVE_CRASH_OK" in out and versions == [2, 3, 4, 4]
    print(f"{'PASS' if ok else 'FAIL'} w16-a-w12-historical-trace versions={versions} exit={code}")
    receipt("w16-a-w12-historical-trace", "BRC-0155-R017", [2, 3, 4, 4], versions, code,
            "node test/test_receive_crash.mjs (series 0001-0005)", tested)
    if not ok:
        failures.append("w16-a-w12-historical-trace")

    patched = stage(WORK / "replay-stage", build, manifest, True)
    code, out = run(["node", "test/test_receive_single_save.mjs"], patched)
    cases = {}
    for line in out.splitlines():
        m = re.match(r"(PASS|FAIL) (w15-a-[a-z0-9-]+)", line)
        if m:
            cases[m.group(2)] = m.group(1) == "PASS"
    for case, passed in cases.items():
        requirement = ("BRC-0155-R005" if "duplicate" in case or "restart" in case
                       else "BRC-0155-R017")
        receipt(case, requirement, "pass", "pass" if passed else "fail", 0 if passed else 1,
                "node test/test_receive_single_save.mjs", tested)
    ok = code == 0 and cases and all(cases.values()) and "SINGLE_SAVE_OK cases=10" in out
    print(f"{'PASS' if ok else 'FAIL'} w16-a-single-save cases={len(cases)} exit={code}")
    if not ok:
        failures.append("single-save-suite")
        print(out[-4000:])

    for name, marker in SUITES.items():
        code, out = run(["node", f"test/test_{name}.mjs"], patched)
        last = next((l for l in reversed(out.splitlines()) if l.strip()), "")
        ok = code == 0 and last.startswith(marker)
        print(f"{'PASS' if ok else 'FAIL'} w16-a-w14-suite-{name} exit={code} {last[:110]}")
        receipt(f"w16-a-w14-suite-{name}", "BRC-0155-R017", marker, last, code,
                f"node test/test_{name}.mjs (series 0001-0006)", tested)
        if not ok:
            failures.append(f"suite-{name}")
            print(out[-3000:])

    args.receipts.parent.mkdir(parents=True, exist_ok=True)
    args.receipts.write_text("\n".join(json.dumps(r) for r in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {args.receipts} {len(receipts)}")
    if failures:
        print("W16_A_WALLET_FAIL " + ", ".join(failures))
        return 1
    print("W16_A_WALLET_OK historical=2->3->4->4 single-save=one-write suites=9")
    return 0


if __name__ == "__main__":
    sys.exit(main())
