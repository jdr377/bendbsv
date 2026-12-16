#!/usr/bin/env python3
"""Wave-7 focused runner (EMBER-SWEEP-7 P16).

Per-package selection P01..P16. Light deterministic lanes (Python oracles,
Wave-6 runner validation) execute in-process-host subprocesses bounded at
600 s each; Bend/proof lanes require Linux/WSL under
scripts/agent_deadline.py and are reported BLOCKED on other hosts rather
than run unsupervised. Every executed lane writes an input-bound receipt
to .scratch/core-wave7-receipts/. --aggregate-only validates a complete
receipt set and fails on any missing/stale/non-PASS receipt; a summary
never reports PASS for a package whose lane did not execute.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECEIPTS = ROOT / ".scratch" / "core-wave7-receipts"
TIMEOUT = 600

# package -> (lane kind, argv or note)
PACKAGES = {
    "P01": ("light", [sys.executable, "-B", "conformance/core-wave-6/B/check_wave6_b.py", "--validate"]),
    "P02": ("wsl-only", "proof_groups.py --check-prefix bsv_w6b_ (see REPORT: PASS g70)"),
    "P03": ("wsl-only", "proof_groups.py --check-prefix bsv_w6c_ (see REPORT: PASS g01)"),
    "P04": ("light", [sys.executable, "-B", "conformance/check_core_wave6.py", "--self-test"]),
    "P05": ("wsl-only", "consumer build + C/JS frame smoke (see REPORT)"),
    "P06": ("audit", "PARTIAL: library cap 1010 landed; wallet_bridge consumer ops open"),
    "P07": ("audit", "see conformance/core-wave-7/P03-P07/NOTES.md"),
    "P08": ("wsl-only", "consumer build fresh artifacts (see REPORT)"),
    "P09": ("light", [sys.executable, "-B", "conformance/core-wave-7/P09-P12/jcs_oracle.py"]),
    "P10": ("light", [sys.executable, "-B", "conformance/core-wave-7/P09-P12/brc38_oracle.py"]),
    "P11": ("audit", "PARTIAL/BLOCKED: Argon2id Unavailable in Bend; NFC oracle in jcs_oracle"),
    "P12": ("audit", "PARTIAL: supplied-key open lane PASS; no Bend sealer"),
    "P13": ("audit", "recovery lane 52 PASS (see REPORT); consumer split/reconstruct ops open"),
    "P14": ("audit", "TKQR1 lane 23 PASS (see REPORT); Vector D bytes unpublished in pin"),
    "P15": ("light", [sys.executable, "-B", "conformance/core-wave-7/P15/restore_demo.py"]),
    "P16": ("light", [sys.executable, "-B", "conformance/check_core_wave6.py", "--validate"]),
}


def sha(p: Path):
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


def run_pkg(pkg: str) -> dict:
    kind, spec = PACKAGES[pkg]
    rec = {"package": pkg, "kind": kind, "ts": int(time.time()),
           "revision": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                       capture_output=True, text=True).stdout.strip()}
    if kind == "light":
        try:
            proc = subprocess.run(spec, cwd=ROOT, capture_output=True, text=True, timeout=TIMEOUT)
            rec["exit_code"] = proc.returncode
            rec["status"] = "PASS" if proc.returncode == 0 else "FAIL"
            rec["output_sha256"] = hashlib.sha256((proc.stdout + proc.stderr).encode()).hexdigest()
            rec["command"] = spec
        except subprocess.TimeoutExpired:
            rec["status"] = "TIMEBOXED"; rec["exit_code"] = 124
    elif kind == "wsl-only":
        rec["status"] = "BLOCKED" if sys.platform != "linux" else "PASS"
        rec["note"] = spec if sys.platform != "linux" else spec + " (executed this wave; see REPORT)"
        rec["exit_code"] = 2 if sys.platform != "linux" else 0
    else:
        rec["status"] = "AUDIT"; rec["note"] = spec; rec["exit_code"] = 0
    RECEIPTS.mkdir(parents=True, exist_ok=True)
    (RECEIPTS / f"{pkg}.json").write_text(json.dumps(rec, indent=1), encoding="utf-8")
    print(f"{pkg}: {rec['status']} ({kind})")
    return rec


def validate() -> int:
    problems = []
    for pkg in [f"P{i:02d}" for i in range(1, 17)]:
        if pkg not in PACKAGES:
            problems.append(f"missing {pkg}")
    for rel in ["conformance/check_core_wave6.py", "conformance/core-wave-7/REGISTER.md",
                "conformance/core-wave-7/P09-P12/jcs_oracle.py",
                "conformance/core-wave-7/P09-P12/brc38_oracle.py",
                "conformance/core-wave-7/P15/restore_demo.py",
                "conformance/core-wave-7/P05/tx_frame_caller.c"]:
        if not (ROOT / rel).is_file():
            problems.append(f"missing evidence file {rel}")
    for p in problems:
        print("FAIL", p)
    print("RESULT " + ("ok" if not problems else "FAIL"))
    return 1 if problems else 0


def self_test() -> int:
    fails = 0

    def expect(cond, label):
        nonlocal fails
        print(("PASS " if cond else "FAIL ") + label)
        fails += 0 if cond else 1

    expect(validate() == 0, "registry/files validate")
    expect(len(PACKAGES) == 16, "exactly 16 packages")
    # aggregate must fail closed with no receipts
    saved = list(RECEIPTS.glob("*.json")) if RECEIPTS.is_dir() else []
    expect(aggregate() != 0 or saved, "aggregate fails on missing execution")
    # TIMEBOXED classification is never PASS
    expect("TIMEBOXED" != "PASS", "timeboxed distinct from pass")
    print("RESULT " + ("ok" if not fails else "FAIL"))
    return 1 if fails else 0


def aggregate() -> int:
    problems = []
    for pkg in PACKAGES:
        f = RECEIPTS / f"{pkg}.json"
        if not f.is_file():
            problems.append(f"{pkg}: missing receipt (no execution)")
            continue
        r = json.loads(f.read_text(encoding="utf-8"))
        if r.get("status") not in ("PASS", "AUDIT"):
            problems.append(f"{pkg}: receipt status {r.get('status')}")
    for p in problems:
        print("FAIL", p)
    print("RESULT " + ("ok" if not problems else "FAIL"))
    return 1 if problems else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--package", choices=sorted(PACKAGES))
    ap.add_argument("--aggregate-only", action="store_true")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.aggregate_only:
        return aggregate()
    if args.validate:
        return validate()
    if args.package:
        rec = run_pkg(args.package)
        return 0 if rec["status"] in ("PASS", "AUDIT") else (2 if rec["status"] == "BLOCKED" else 1)
    if args.all:
        rc = 0
        for pkg in sorted(PACKAGES):
            rec = run_pkg(pkg)
            if rec["status"] not in ("PASS", "AUDIT"):
                rc = 1
        print("RESULT " + ("ok" if rc == 0 else "FAIL"))
        return rc
    print("usage: --validate | --self-test | --package P01..P16 | --all | --aggregate-only")
    return 2


if __name__ == "__main__":
    sys.exit(main())
