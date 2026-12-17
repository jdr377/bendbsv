#!/usr/bin/env python3
"""Sweep 19 GAP1 canonicality driver: one raw-frame corpus, three boundaries.

The shared corpus (gap_frames.json) is driven through:
  * the public JS helper wallet.decodeGapProgress (check_gap_tags.mjs);
  * the compiled wallet_core.mjs bridge called directly, bypassing the helper;
  * the C boundary: check_gap_tags.c linked against libbendbsv.a (host.c) and
    driving the wallet worker.
The C lane receives the same raw frames as tab-separated lines generated here
from the same JSON, not a re-encoding.

    python3 -B conformance/core-wave-19/check_gap_tags.py <build-dir> \
        [--workdir <fresh-dir>]
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CORPUS = HERE / "gap_frames.json"


def run(argv, cwd=ROOT):
    r = subprocess.run([str(a) for a in argv], cwd=cwd, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(r.stdout, end="", flush=True)
    return r.returncode, r.stdout


def lane(label, code, output, marker):
    ok = code == 0 and marker in output and "FAIL" not in output
    print(f"{'PASS' if ok else 'FAIL'} LANE {label} exit={code} marker={marker}", flush=True)
    return ok


def expect_line(expect):
    kind = expect["kind"]
    if kind == "reject":
        return "reject"
    if kind == "refused":
        return "refused"
    if kind == "recovered":
        return "recovered:" + expect["state_hex"]
    if kind == "incomplete":
        return "incomplete:{}:{}:{}:{}".format(
            expect["cursor"], expect["misses"], expect["gap_limit"], ",".join(expect["hits"]))
    raise SystemExit(f"unknown expectation kind {kind}")


def write_corpus(path):
    doc = json.loads(CORPUS.read_text(encoding="utf8"))
    lines = []
    for c in doc["cases"]:
        lines.append("\t".join([
            c["id"], c["progress_hex"], c["observations_hex"], str(c["gap_limit"]),
            c["frontier"], "1" if c["force"] else "0", expect_line(c["expect"]),
        ]))
    path.write_text("\n".join(lines) + "\n", encoding="utf8")
    return len(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--workdir", type=Path, default=None,
                    help="fresh directory for the compiled C caller (default: a temp dir)")
    args = ap.parse_args()
    build = args.build.resolve()

    worker = build / "c/libexec/bendbsv-wallet-worker"
    archive = build / "c/lib/libbendbsv.a"
    include = build / "c/include"
    for needed in (build / "js/esm/wallet.mjs", build / "js/esm/wallet_core.mjs",
                   worker, archive, include / "bendbsv.h"):
        if not needed.exists():
            print(f"FAIL missing build artifact {needed}")
            return 1

    failures = []
    code, out = run(["node", HERE / "check_gap_tags.mjs", build, CORPUS])
    if not lane("js", code, out, "W19_GAP_TAGS_JS_OK"):
        failures.append("js")

    with tempfile.TemporaryDirectory(prefix="w19-gap-tags-") as tmp:
        work = args.workdir.resolve() if args.workdir else Path(tmp)
        work.mkdir(parents=True, exist_ok=True)
        frames = work / "frames.txt"
        count = write_corpus(frames)
        print(f"CORPUS {frames} lines={count}", flush=True)
        binary = work / "check_gap_tags"
        code, _ = run(["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
                       "-I", include, HERE / "check_gap_tags.c", archive,
                       "-lpthread", "-lm", "-ldl", "-o", binary])
        if code != 0:
            print("FAIL LANE c-compile", flush=True)
            failures.append("c-compile")
        else:
            code, out = run([binary, worker, frames])
            if not lane("c", code, out, "W19_GAP_TAGS_C_OK"):
                failures.append("c")

    if failures:
        print(f"W19_GAP_TAGS_FAIL {', '.join(failures)}")
        return 1
    print("W19_GAP_TAGS_OK js=c wires=canonical bridge=strict")
    return 0


if __name__ == "__main__":
    sys.exit(main())
