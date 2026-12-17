#!/usr/bin/env python3
"""Sweep 15 lane A bounded one-command replay.

Stages two disposable archives of the clean sibling (0c2ba70), never touching
it: the pre-0006 series (0001-0005) for the historical W12 control, and the
0006 series (0001-0006) for the single-save suite plus all nine W14 suites.
Writes conformance/core-wave-15/A/receipts.jsonl.

    python3 -B conformance/core-wave-15/A/a_replay.py <build> <build.json>
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
STAGE = HERE / "stage.py"
PATCH = HERE / "patches/0006-w15-single-save-receive-publication.patch"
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
REQUIREMENT = {
    "store_writer_ownership": "BRC-0155-R016",
    "store_writer_exclusion": "BRC-0155-R016",
}
receipts = []


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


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


def receipt(case, requirement, expected, actual, exit_code, command):
    receipts.append({
        "lane": "A", "case": case, "requirement": requirement, "surface": "wallet",
        "expected": expected, "actual": actual, "exit": exit_code,
        "command": command,
        "tested_revision": {
            "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                   text=True, stdout=subprocess.PIPE).stdout.strip(),
            "wallet": "0c2ba702319e7bc243fb93a7f182d04ce8af745b",
            "build": "1824326cef3686a911e21376dddf5515ebee06b8",
        },
        "input_hashes": {
            "conformance/core-wave-15/A/patches/0006-w15-single-save-receive-publication.patch": sha256(PATCH),
        },
    })


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    build, manifest = sys.argv[1], sys.argv[2]
    failures = []

    # --- historical W12 control on the pre-0006 series ---------------------
    hist = stage(ROOT / ".scratch/w15-a/replay-hist", build, manifest, False)
    code, out = run(["node", "test/test_receive_crash.mjs"], hist)
    versions = [json.loads(line.split(" ", 1)[1])["version"]
                for line in out.splitlines() if line.startswith("R02_STATE ")]
    ok = code == 0 and "RECEIVE_CRASH_OK" in out and versions == [2, 3, 4, 4]
    print(f"{'PASS' if ok else 'FAIL'} w15-a-w12-historical-trace versions={versions} exit={code}")
    for line in out.splitlines():
        if line.startswith("R02_STATE "):
            print("HIST", line)
    receipt("w15-a-w12-historical-trace", "BRC-0155-R017", [2, 3, 4, 4], versions, code,
            "node test/test_receive_crash.mjs (series 0001-0005)")
    if not ok:
        failures.append("w15-a-w12-historical-trace")

    # --- 0006 series ------------------------------------------------------
    patched = stage(ROOT / ".scratch/w15-a/replay-stage", build, manifest, True)
    code, out = run(["node", "test/test_receive_single_save.mjs"], patched)
    cases = {}
    for line in out.splitlines():
        m = re.match(r"(PASS|FAIL) (w15-a-[a-z0-9-]+)", line)
        if m:
            cases[m.group(2)] = m.group(1) == "PASS"
    for line in out.splitlines():
        if line.startswith("TRACE "):
            print(line)
    for case, passed in cases.items():
        requirement = ("BRC-0155-R005" if "duplicate" in case or "restart" in case
                       else "BRC-0155-R017")
        receipt(case, requirement, "pass", "pass" if passed else "fail", 0 if passed else 1,
                "node test/test_receive_single_save.mjs")
    if code != 0 or not cases or not all(cases.values()):
        failures.append("single-save-suite")
        print(out[-4000:])

    for name, marker in SUITES.items():
        code, out = run(["node", f"test/test_{name}.mjs"], patched)
        last = next((l for l in reversed(out.splitlines()) if l.strip()), "")
        ok = code == 0 and last.startswith(marker)
        print(f"{'PASS' if ok else 'FAIL'} w15-a-w14-suite-{name} exit={code} {last[:110]}")
        receipt(f"w15-a-w14-suite-{name}", REQUIREMENT.get(name, "BRC-0155-R017"),
                marker, last, code, f"node test/test_{name}.mjs (series 0001-0006)")
        if not ok:
            failures.append(f"suite-{name}")
            print(out[-3000:])

    (HERE / "receipts.jsonl").write_text("\n".join(json.dumps(r) for r in receipts) + "\n",
                                        encoding="utf8")
    print(f"RECEIPTS {HERE / 'receipts.jsonl'} {len(receipts)}")
    if failures:
        print("W15_A_REPLAY_FAIL " + ", ".join(failures))
        return 1
    print("W15_A_REPLAY_OK historical=2->3->4->4 single-save=one-write suites=9")
    return 0


if __name__ == "__main__":
    sys.exit(main())
