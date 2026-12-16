"""Bounded I07 replay. Pass only a trusted local build and its build.py JSON."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
W8 = ROOT / "conformance/core-wave-8"
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package

CASES = {
    "S08": ("receive_caller.c", "receive_callers.mjs", "final", [
        "allocate", "discover-verification-failed", "discover-success-candidate",
        "adopt-failed-save-keeps-live", "retry-after-failed-save",
        "persist-adopt-restart", "duplicate-after-restart",
        "unsee-reorg", "rediscover-after-reorg"]),
    "S13": ("offline_recovery_caller.c", "offline_recovery_demo.mjs", "identity", [
        "split", "seed-from-shares", "master", "child-m0h", "child-m0h0h"]),
}


def run(command, key, expected=None, reject=False):
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    lines = proc.stdout.splitlines()
    # Never print raw output. S13 includes a synthetic extended private key.
    if reject:
        if proc.returncode != 1 or [s for s in lines if s.startswith("FAIL ")] != ["FAIL " + expected[0]]:
            raise SystemExit("relative path control failed outside the first assertion")
        return
    ids = [line.split()[1] for line in lines if line.startswith("PASS ")]
    values = [line.split("=", 1)[1] for line in lines if line.startswith(key + "=")]
    if (proc.returncode or not lines or lines[-1] != "RESULT ok" or len(values) != 1
            or not values[0] or any(line.startswith("FAIL ") for line in lines)
            or not ids or (expected and ids != expected)):
        raise SystemExit(f"FAIL {key} exit={proc.returncode} passed={ids}")
    return values[0]


def main(build, manifest):
    build = build.resolve(strict=True)
    native = build / "c"
    meta = json.loads(manifest.read_text().splitlines()[-1])
    for name in ("include/bendbsv.h", "lib/libbendbsv.a",
                 "libexec/bendbsv-worker", "libexec/bendbsv-wallet-worker"):
        if hashlib.sha256((native / name).read_bytes()).hexdigest() != meta["artifacts"]["c/" + name]:
            raise SystemExit("native artifact mismatch " + name)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        copy_package(build, meta, work / "js")
        wallet = native / "libexec/bendbsv-wallet-worker"
        core = native / "libexec/bendbsv-worker"
        for lane, (src, driver, key, cases) in CASES.items():
            binary = work / lane
            subprocess.run(["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
                            "-I", native / "include", W8 / lane / src, native / "lib/libbendbsv.a",
                            "-lpthread", "-lm", "-ldl", "-o", binary], check=True)
            workers = [wallet] if lane == "S08" else [core, wallet]
            store = [work / "receipts"] if lane == "S08" else []
            js_store = [work / "js-receipts"] if lane == "S08" else []
            numbers = [1, 2, 3, 4, 5, 6, 7, 9, 10] if lane == "S08" else [1, 2, 3, 3, 3]
            expected = [f"{lane.lower()}-{n:02d}-{case}" for n, case in zip(numbers, cases)]
            run([binary, *(os.path.relpath(p, ROOT) for p in workers), *store], key, expected, True)
            result = run([binary, *workers, *store], key, expected)
            ref = run(["node", W8 / lane / driver, work / "js/esm", *js_store, "normal"], key)
            if result != ref:
                raise SystemExit(f"FAIL {lane} C/JS mismatch")
            print(f"PASS {lane} relative rejected, absolute {len(expected)} checks, C/JS {key} equal")
    print("RESULT ok")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
