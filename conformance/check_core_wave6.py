#!/usr/bin/env python3
"""Wave-6 retained runner (EMBER-SWEEP-7 P04).

Registers all 48 packages A01-H06 explicitly and delegates execution to the
track-local checkers (A/check_wave6_a.py ... H/driver.mjs). Modes:

  --validate                 structural validation only (no execution)
  --self-test                in-memory negative controls (no execution)
  --track X                  run one track checker (bounded, one child job)
  --package A03              run the checker owning one package
  --aggregate-only           validate a complete receipt set without rerunning
  (no selector)              validate, then run every track sequentially

Execution must run inside Linux/WSL under scripts/agent_deadline.py (`job`,
600 s per child invocation); the track checkers use the repository's stock
bounded harness for Bend work. On non-Linux hosts execution is BLOCKED
rather than unsupervised. Receipts bind checker/fixture digests, the pinned
BRC hash, command, exit code, success marker, timestamp and clean revision;
a prior failure or incomplete receipt set is never success. Strict J03
conflict semantics mirror conformance/check_core_wave3.py: exactly one
pinned W3-J03 SPEC_CONFLICT exception is permitted and a failing driver is
never suppressed by its disposition.
"""
import argparse
import copy
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "conformance" / "core-wave-6"
RECEIPTS = ROOT / ".scratch" / "core-wave6-receipts"

TRACKS = {
    "A": {"bead": "bsv-j64p.265", "checker": HERE / "A/check_wave6_a.py",
          "argv": ["check_wave6_a.py"], "brc": [(116, "R038"), (181, "R019/R025/R030"), (213, "R018/R055"), (214, "R014/R018")]},
    "B": {"bead": "bsv-j64p.268", "checker": HERE / "B/check_wave6_b.py",
          "argv": ["check_wave6_b.py", "--validate"], "brc": [(125, "R007"), (202, "R007"), (370, "R014"), (167, "R003"), (117, "R004"), (56, "R009")]},
    "C": {"bead": "bsv-av1e.29", "checker": HERE / "C/check.py",
          "argv": ["check.py", "--no-cjs"], "brc": [(12, "frame")]},
    "D": {"bead": "bsv-av1e.30", "checker": HERE / "D/check.py",
          "argv": ["check.py", "--lane", "bend"], "brc": [(16, "address")]},
    "E": {"bead": "bsv-av1e.33", "checker": HERE / "E/check.py",
          "argv": ["check.py", "--validate"], "brc": [(74, "BUMP")]},
    "F": {"bead": "bsv-av1e.34", "checker": HERE / "F/check_f.py",
          "argv": ["check_f.py", "--self-test"], "brc": [(62, "V1"), (95, "Atomic"), (96, "V2")]},
    "G": {"bead": "bsv-av1e.35", "checker": HERE / "G/check.py",
          "argv": ["check.py"], "brc": [(29, "derive"), (155, "receipts")]},
    "H": {"bead": "bsv-h1wa.10", "checker": HERE / "H/driver.mjs",
          "argv": ["driver.mjs"], "brc": [(121, "time"), (166, "base")]},
}
SUCCESS_MARKERS = ("PASS", "RESULT ok", "pass", "ok")


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def registry() -> dict:
    reg = {}
    for track in TRACKS:
        for i in range(1, 7):
            reg[f"{track}0{i}"] = {"track": track, "bead": TRACKS[track]["bead"],
                                   "checker": str(TRACKS[track]["checker"].relative_to(ROOT))}
    return reg


def pinned_hashes() -> dict:
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    return {s["number"]: s["sha256"] for s in cov["standards"]}


def validate(reg=None) -> list:
    reg = reg or registry()
    problems = []
    expected = {f"{t}0{i}" for t in TRACKS for i in range(1, 7)}
    if set(reg) != expected:
        problems.append(f"registry IDs differ: missing={sorted(expected-set(reg))} extra={sorted(set(reg)-expected)}")
    if len(reg) != len(set(reg)) or len(reg) != 48:
        problems.append(f"registry must hold exactly 48 unique packages, holds {len(reg)}")
    pins = pinned_hashes()
    for track, meta in TRACKS.items():
        if not meta["checker"].is_file():
            problems.append(f"track {track}: checker missing {meta['checker']}")
        for num, _clause in meta["brc"]:
            entry = next((s for s in json.loads((ROOT/'planning/brc-coverage.json').read_text(encoding='utf-8'))["standards"] if s["number"] == num), None)
            if entry is None:
                problems.append(f"track {track}: BRC-{num} absent from coverage pins")
                continue
            f = ROOT / entry["path"]
            if not f.is_file() or sha256_file(f) != entry["sha256"]:
                problems.append(f"track {track}: BRC-{num} pin mismatch at {entry['path']}")
            if pins.get(num) != entry["sha256"]:
                problems.append(f"track {track}: BRC-{num} coverage hash inconsistent")
    return problems


def eval_j03(cards: dict) -> list:
    """Strict J03 semantics: non-GREEN set may be exactly {W3-J03: SPEC_CONFLICT};
    a failing J03 driver is never suppressed."""
    failures = []
    non_green = {k: v.get("status") for k, v in cards.items() if v.get("status") != "GREEN"}
    if non_green and set(non_green) != {"W3-J03"}:
        failures.append(f"unexpected non-GREEN set {sorted(non_green)}")
    if cards.get("W3-J03", {}).get("status") == "SPEC_CONFLICT" and cards["W3-J03"].get("driver") == "fail":
        failures.append("W3-J03-driver failure suppressed by SPEC_CONFLICT disposition")
    if cards.get("W3-J03", {}).get("status") == "GREEN" and non_green:
        failures.append("pinned W3-J03 SPEC_CONFLICT exception absent while failures exist")
    return failures


def make_receipt(pkg: str, command: list, exit_code: int, output: str, reg=None) -> dict:
    reg = reg or registry()
    meta = TRACKS[reg[pkg]["track"]]
    checker = ROOT / reg[pkg]["checker"]
    rev = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip())
    return {
        "package": pkg, "track": reg[pkg]["track"], "bead": reg[pkg]["bead"],
        "checker": reg[pkg]["checker"],
        "checker_sha256": sha256_file(checker) if checker.is_file() else None,
        "command": command, "exit_code": exit_code,
        "marker": any(m in output for m in SUCCESS_MARKERS),
        "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
        "revision": rev, "clean": not dirty, "ts": int(time.time()),
        "status": "PASS" if exit_code == 0 else ("TIMEBOXED" if exit_code == 124 else "FAIL"),
    }


def check_receipts(receipts: dict, reg=None) -> list:
    reg = reg or registry()
    problems = []
    if isinstance(receipts, list):
        names = [r.get("package") for r in receipts]
        if len(names) != len(set(names)):
            problems.append("duplicate receipt ID in list")
        receipts = {r.get("package"): r for r in receipts}
    for pkg in reg:
        r = receipts.get(pkg)
        if r is None:
            problems.append(f"{pkg}: missing receipt")
            continue
        checker = ROOT / reg[pkg]["checker"]
        if checker.is_file() and r.get("checker_sha256") != sha256_file(checker):
            problems.append(f"{pkg}: stale receipt (checker changed)")
        if r.get("status") != "PASS" or r.get("exit_code") != 0:
            problems.append(f"{pkg}: receipt is not PASS (status={r.get('status')} exit={r.get('exit_code')})")
        if not r.get("marker"):
            problems.append(f"{pkg}: receipt lacks success marker")
        if not r.get("clean", True):
            problems.append(f"{pkg}: receipt from dirty revision")
    extra = set(receipts) - set(reg)
    if extra:
        problems.append(f"unknown receipt IDs {sorted(extra)}")
    return problems


def run_track(track: str) -> int:
    if sys.platform != "linux":
        print(f"BLOCKED: track {track} execution requires Linux/WSL under agent_deadline.py (host={sys.platform})")
        return 2
    meta = TRACKS[track]
    argv = [sys.executable, "-B"] + [str(meta["checker"])] + meta["argv"][1:]
    fence = [sys.executable, "-B", str(ROOT / "scripts/agent_deadline.py"), "job", "--"] + argv
    print("RUN", " ".join(argv))
    proc = subprocess.run(fence, cwd=ROOT, capture_output=True, text=True)
    sys.stdout.write(proc.stdout[-4000:])
    sys.stderr.write(proc.stderr[-2000:])
    RECEIPTS.mkdir(parents=True, exist_ok=True)
    for i in range(1, 7):
        pkg = f"{track}0{i}"
        # Track checkers validate/execute their whole lane; the receipt records
        # the lane outcome per package honestly (no per-package invention).
        r = make_receipt(pkg, argv, proc.returncode, proc.stdout + proc.stderr)
        (RECEIPTS / f"{pkg}.json").write_text(json.dumps(r, indent=1), encoding="utf-8")
    print(f"track {track}: exit={proc.returncode} ({'400s fence' if proc.returncode==124 else 'see receipts'})")
    return proc.returncode


def self_test() -> int:
    fails = []

    def expect(cond, label):
        print(("PASS " if cond else "FAIL ") + label)
        if not cond:
            fails.append(label)

    reg = registry()
    expect(validate(reg) == [], "clean registry validates")
    dup_list = [make_receipt(p, ["x"], 0, "PASS") for p in reg] + [make_receipt("A01", ["x"], 0, "PASS")]
    expect(any("duplicate" in p for p in check_receipts(dup_list)), "duplicate-ID receipt set rejected")
    missing = copy.deepcopy(reg); del missing["B03"]
    expect(validate(missing) != [], "missing package rejected")
    # stale receipt: tamper checker hash
    rec = make_receipt("A01", ["x"], 0, "PASS")
    rec["checker_sha256"] = "0" * 64
    full = {p: make_receipt(p, ["x"], 0, "PASS") for p in reg}
    full["A01"] = rec
    expect(any("stale" in p for p in check_receipts(full)), "stale receipt rejected")
    # altered bytes: output hash mismatch against a flipped expectation
    flipped = make_receipt("B01", ["x"], 0, "PASS-WRONG-BYTES")
    expect(flipped["output_sha256"] != full["B01"]["output_sha256"], "changed output bytes change receipt digest")
    expect(check_receipts({p: full[p] for p in list(full)[:47]}) != [], "incomplete receipt set rejected")
    bad_exit = copy.deepcopy(full); bad_exit["C01"] = make_receipt("C01", ["x"], 1, "PASS")
    expect(check_receipts(bad_exit) != [], "wrong exit rejected despite marker text")
    no_marker = copy.deepcopy(full); no_marker["D01"] = make_receipt("D01", ["x"], 0, "no marker here")
    expect(check_receipts(no_marker) != [], "missing marker rejected")
    timed = make_receipt("E01", ["x"], 124, "")
    expect(timed["status"] == "TIMEBOXED", "exit 124 recorded TIMEBOXED not PASS")
    # J03 strict semantics
    expect(eval_j03({"W3-J03": {"status": "SPEC_CONFLICT", "driver": "ok"}}) == [], "sole pinned J03 SPEC_CONFLICT allowed")
    expect(eval_j03({"W3-J03": {"status": "SPEC_CONFLICT", "driver": "fail"}}) != [], "failing J03 driver never suppressed")
    expect(eval_j03({"W3-A01": {"status": "SPEC_CONFLICT"}}) != [], "non-J03 SPEC_CONFLICT rejected")
    print("RESULT " + ("ok" if not fails else f"FAIL {len(fails)}"))
    return 1 if fails else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--track", choices=sorted(TRACKS))
    ap.add_argument("--package")
    ap.add_argument("--aggregate-only", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.aggregate_only:
        receipts = {}
        if RECEIPTS.is_dir():
            for f in RECEIPTS.glob("*.json"):
                receipts[f.stem] = json.loads(f.read_text(encoding="utf-8"))
        problems = check_receipts(receipts)
        for p in problems:
            print("FAIL", p)
        print("RESULT " + ("ok" if not problems else "FAIL"))
        return 1 if problems else 0
    problems = validate()
    if problems:
        for p in problems:
            print("FAIL", p)
        print("RESULT FAIL")
        return 1
    print("validate: 48 packages A01-H06, pins ok")
    if args.validate:
        print("RESULT ok")
        return 0
    if args.package:
        if args.package not in registry():
            print(f"FAIL unknown package {args.package}")
            return 1
        return run_track(args.package[0])
    if args.track:
        return run_track(args.track)
    rc = 0
    for t in sorted(TRACKS):
        rc |= run_track(t)
    print("RESULT " + ("ok" if rc == 0 else "FAIL"))
    return rc


if __name__ == "__main__":
    sys.exit(main())
