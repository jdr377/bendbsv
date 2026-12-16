#!/usr/bin/env python3
"""Sweep 10 T17: one-command receive integration demo.

Default: build a FRESH consumer package into a new temporary directory, then
run the JS receive/spend example (S09), the new receive extension demo in two
separate processes (restart), the mutant control, and the independent C caller
against the same build. Every run uses a new disposable store directory; no
pre-existing wallet data, sibling install or network is touched.

    python3 -B conformance/core-wave-10/demo.py
    python3 -B conformance/core-wave-10/demo.py --esm DIR --manifest FILE  # reuse verified artifacts

Artifacts are reused only when FILE (the build JSON) matches DIR file hashes
and the recorded clean revision has matching consumer inputs. Exit 0 only when every lane passes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "adapters" / "consumer" / "build.py"
S09 = ROOT / "conformance" / "core-wave-8" / "S09" / "receive_spend_example.mjs"
EXT = ROOT / "conformance" / "core-wave-10" / "receive_ext_demo.mjs"
C_CALLER = ROOT / "conformance" / "core-wave-10" / "receive_ext_caller.c"

failures = []
notes = []


def check(ok, label, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label} {detail}".rstrip())
    if not ok:
        failures.append(label)
    return ok


def run(argv, label, timeout=300, expect=0):
    print(f"$ {' '.join(str(a) for a in argv)}", flush=True)
    try:
        proc = subprocess.run(argv, cwd=ROOT, timeout=timeout)
    except subprocess.TimeoutExpired:
        check(False, label, "timeout")
        return None
    ok = proc.returncode == expect
    check(ok, label, f"exit={proc.returncode} (want {expect})")
    return proc.returncode


def capture(argv, label, timeout=120, expect=0):
    print(f"$ {' '.join(str(a) for a in argv)}", flush=True)
    try:
        proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        check(False, label, "timeout")
        return None
    print(proc.stdout, end="")
    if proc.returncode != expect:
        print(proc.stderr, end="", file=sys.stderr)
    ok = proc.returncode == expect
    check(ok, label, f"exit={proc.returncode} (want {expect})")
    return proc.stdout if ok else None


def altered_only(normal, mutant, expected_failure):
    """Both runs must execute the same checks and differ at exactly one ID."""
    if not normal or not mutant:
        return False

    def rows(text):
        return [line.split(maxsplit=2)[:2] for line in text.splitlines()
                if line.startswith(("PASS ", "FAIL "))]

    baseline = rows(normal)
    target = expected_failure.split()[1]
    ids = [row[1] for row in baseline if len(row) == 2]
    return (len(ids) == len(set(ids)) and target in ids
            and baseline == [["PASS", name] for name in ids]
            and rows(mutant) == [["FAIL" if name == target else "PASS", name] for name in ids]
            and expected_failure in mutant.splitlines()
            and normal.rstrip().endswith("RESULT ok")
            and mutant.rstrip().endswith("RESULT fail"))


def hexline(text, tag):
    if text is None:
        return None
    for line in text.splitlines():
        if line.startswith(tag + "="):
            return line.split("=", 1)[1]
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--esm", type=Path, help="reuse an existing built esm directory")
    parser.add_argument("--manifest", type=Path, help="build JSON whose artifact hashes must match --esm")
    parser.add_argument("--skip-c", action="store_true", help="skip the C caller explicitly")
    args = parser.parse_args()

    work = Path(tempfile.mkdtemp(prefix="bendbsv-w10-demo-"))
    print(f"workdir {work}")
    if args.esm:
        if not args.manifest:
            sys.exit("--esm requires --manifest from a build JSON (verify artifacts before reuse)")
        esm = args.esm.resolve()
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        if esm.name != "esm" or esm.parent.name != "js":
            sys.exit("expected --out build path ending in js/esm")
        anchor = esm.parents[1]
        required = {"js/esm/wallet.mjs", "js/esm/wallet_core.mjs", "js/esm/consumer.mjs",
                    "js/esm/consumer_core.mjs"}
        if not args.skip_c:
            required.update({"c/include/bendbsv.h", "c/lib/libbendbsv.a",
                             "c/libexec/bendbsv-wallet-worker"})
        if manifest.get("source_status") != [] or not required.issubset(manifest["artifacts"]):
            sys.exit("expected a clean --out build with all selected artifacts")
        revision = manifest.get("revision", "")
        if len(revision) != 40 or any(c not in "0123456789abcdef" for c in revision):
            sys.exit("invalid manifest revision")
        inputs = ["pkgs", "adapters/consumer", "scripts/build-manifest.json", "toolchain"]
        if (subprocess.check_output(["git", "status", "--porcelain", "--", *inputs], cwd=ROOT)
                or subprocess.run(["git", "diff", "--quiet", revision, "HEAD", "--", *inputs],
                                  cwd=ROOT).returncode):
            sys.exit("consumer inputs changed since build")
        bad = 0
        for rel, want in manifest["artifacts"].items():
            path = anchor / rel
            got = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "missing"
            if got != want:
                bad += 1
                print(f"MISMATCH {rel} want {want[:16]} got {got[:16]}")
        check(bad == 0, "artifact-manifest-verified", f"{len(manifest['artifacts'])} entries")
        if bad:
            sys.exit(1)
        native = anchor / 'c'
    else:
        build_dir = work / "build"
        code = run([sys.executable, "-B", str(BUILD), "--out", str(build_dir)], "fresh-build", timeout=540)
        if code != 0:
            print("RESULT fail")
            return 1
        esm = build_dir / "js" / "esm"
        native = build_dir / "c"

    # --- prior public baseline (Wave 8 S09): 7000 -> 4000, fee 500 ---
    s09_store = work / "s09-store"
    out = capture(["node", str(S09), str(esm), str(s09_store), "normal"], "s09-receive-spend")
    if out is not None:
        want = [("s09-03-credit", "pending=7000"), ("s09-06-sign-spend", "fee=500"), ("s09-07-final-balance", "pending=4000")]
        for ident, frag in want:
            line = next((l for l in out.splitlines() if l.startswith(f"PASS {ident} ")), "")
            check(frag in line, f"s09-transcript-{ident}", f"want {frag!r}")
    baseline = out
    s09_mut = work / "s09-mutant"
    out = capture(["node", str(S09), str(esm), str(s09_mut), "mutant-balance"], "s09-mutant-control", expect=1)
    if out is not None:
        check(altered_only(baseline, out, "FAIL s09-03-credit want pending=8000 got=7000"),
              "s09-mutant-fails-on-exact-id")

    # --- new receive lanes: decide/finish/prune/deep/recover, withhold+retry ---
    store = work / "ext-store"
    p1 = capture(["node", str(EXT), str(esm), str(store), "phase1"], "s10-ext-phase1")
    p2 = capture(["node", str(EXT), str(esm), str(store), "phase2"], "s10-ext-phase2-restart")
    mut = capture(["node", str(EXT), str(esm), str(work / "ext-mutant"), "mutant"], "s10-ext-mutant-control", expect=1)
    if mut is not None:
        check(altered_only(p1, mut, "FAIL s10-ext-05-decide-accept want decision=reject got accept"),
              "s10-ext-mutant-fails-on-exact-id")

    # --- independent C caller against the same build ---
    if args.skip_c:
        notes.append("C caller: SKIPPED by --skip-c (not claimed)")
    else:
        binary = work / "receive_ext_caller"
        cc = subprocess.run(["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
                             "-I", str(native / "include"), str(C_CALLER),
                             str(native / "lib" / "libbendbsv.a"),
                             "-lpthread", "-lm", "-ldl", "-o", str(binary)],
                            capture_output=True, text=True)
        if not check(cc.returncode == 0, "c-caller-compiles", cc.stderr.strip()[:200]):
            pass
        else:
            cout = capture([str(binary), str(native / "libexec" / "bendbsv-wallet-worker")], "c-caller-runs")
            c_dsv, c_rcv = hexline(cout, "final_dsv1"), hexline(cout, "final_rcv1")
            j_dsv, j_rcv = hexline(p1, "final_dsv1"), hexline(p1, "final_rcv1")
            check(j_dsv is not None and c_dsv == j_dsv, "c-js-dsv1-parity", f"c={str(c_dsv)[:16]} js={str(j_dsv)[:16]}")
            check(j_rcv is not None and c_rcv == j_rcv, "c-js-rcv1-parity", f"c={str(c_rcv)[:16]} js={str(j_rcv)[:16]}")

    print()
    for note in notes:
        print(f"NOTE {note}")
    print("LIVE FIELD VALIDATION: NOT RUN (offline demo; no network, no real keys, no broadcasts)")
    if failures:
        print(f"RESULT fail ({len(failures)} failing checks: {', '.join(failures)})")
        return 1
    print("RESULT ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
