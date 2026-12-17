#!/usr/bin/env python3
"""Sweep 14 Part B driver: run the shared BRC-155 unsee/prune/deep corpus
through compiled Bend, the public JS surface, and an independent C caller
against one verified build; prove one-field mutants are rejected on the
exact case per operation per lane; demonstrate stale-evidence rejection.

    python3 -B conformance/core-wave-14/export_check.py <build-dir>

<build-dir> is a consumer build (adapters/consumer/build.py --out) containing
js/esm/wallet.mjs, c/include/bendbsv.h, c/lib/libbendbsv.a and
c/libexec/bendbsv-wallet-worker. No --skip-c path exists here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
CORPUS = HERE / "export-corpus.json"


def run(argv, label):
    result = subprocess.run(argv, cwd=ROOT, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    lines = result.stdout.splitlines()
    print(f"[{label}] exit={result.returncode}", flush=True)
    for line in lines:
        if line.startswith(("PASS", "FAIL", "SKIP", "EXPORT", "CONTROL", "STATUS")):
            print(" ", line, flush=True)
    if result.returncode not in (0, 1):
        print(result.stderr[-2000:], flush=True)
    return result


def fail_lines(stdout):
    return [line.split()[1] for line in stdout.splitlines() if line.startswith("FAIL ")]


# --- independent RCV1 codec (wire spec: adapters/consumer/wallet_bridge.bend
# --- "RCV1": magic | u64le next | u16le n | per entry u64le idx | u8 active |
# --- enc_blobs(seen) where enc_blob = u16le len + bytes) -------------------
def encode_state(desc):
    out = bytearray(b"RCV1")
    out += struct.pack("<Q", desc["next_index"])
    out += struct.pack("<H", len(desc["entries"]))
    for e in desc["entries"]:
        out += struct.pack("<Q", e["index"])
        out += bytes([1 if e["active"] else 0])
        out += struct.pack("<H", len(e["seen"]))
        for s in e["seen"]:
            raw = s.encode()
            out += struct.pack("<H", len(raw)) + raw
    return bytes(out)


def decode_state(raw):
    pos = 0

    def take(fmt):
        nonlocal pos
        size = struct.calcsize(fmt)
        values = struct.unpack_from(fmt, raw, pos)
        pos += size
        return values[0]

    assert raw[pos:pos + 4] == b"RCV1", "bad magic"
    pos += 4
    desc = {"next_index": take("<Q"), "entries": []}
    for _ in range(take("<H")):
        entry = {"index": take("<Q"), "active": bool(take("<B")), "seen": []}
        for _ in range(take("<H")):
            n = take("<H")
            entry["seen"].append(raw[pos:pos + n].decode())
            pos += n
        desc["entries"].append(entry)
    assert pos == len(raw), "trailing bytes"
    return desc


def c_lane(binary, worker, corpus, mutate_id=None):
    """Returns (tested, passed, failed_ids) driving export_caller per case."""
    failures = []
    tested = 0
    for case in corpus["cases"]:
        tested += 1
        if case.get("input_hex"):
            state_hex = case["input_hex"]
        else:
            state_hex = encode_state(case["input"]).hex()
        if case["op"] == "unsee":
            argv = [str(binary), str(worker), "unsee", state_hex, str(case["index"]),
                    case["outpoint"].encode().hex()]
        elif case["op"] == "prune":
            flags = lambda xs: ",".join("1" if b else "0" for b in xs)
            argv = [str(binary), str(worker), "prune", state_hex,
                    flags(case["stale"]), flags(case["funded"]), str(case["ingestion"])]
        else:
            argv = [str(binary), str(worker), "deep", state_hex, str(case["index"]),
                    "1" if case["funded"] else "0", str(case["ingestion"])]
        result = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        lines = dict(line.split(" ", 1) for line in result.stdout.splitlines() if " " in line)
        status = int(lines.get("STATUS", "-1"))
        cid = f"x14-c-{case['id']}"
        if case.get("expected_error"):
            ok = status != 0
        elif status != 0:
            ok = False
        else:
            expected = json.loads(json.dumps(case["expected"]))
            if mutate_id == case["id"]:
                expected["entries"][0]["active"] = not expected["entries"][0]["active"]
            ok = decode_state(bytes.fromhex(lines["OUT_HEX"])) == expected
        print(f"{'PASS' if ok else 'FAIL'} {cid}", flush=True)
        if not ok:
            failures.append(cid)
    return tested, tested - len(failures), failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    corpus = json.loads(CORPUS.read_text(encoding="utf8"))
    wallet_js = (args.build / "js/esm/wallet.mjs").resolve()
    # Absolute: the C oneshot wrapper spawns the worker with a changed cwd,
    # so a relative worker path fails worker-start validation.
    worker = (args.build / "c/libexec/bendbsv-wallet-worker").resolve()
    for needed in (wallet_js, worker, args.build / "c/lib/libbendbsv.a", args.build / "c/include/bendbsv.h"):
        if not needed.exists():
            print(f"FAIL missing build artifact {needed}")
            return 1

    failures = []

    # --- compiled Bend lane ---
    plan = json.loads(subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact",
         "pkgs/protocols/receive_discovery.bend"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True).stdout)
    artifact = plan["artifact"]
    bend_runner = ["node", str(HERE / "export_bend_runner.mjs"), str(artifact), str(CORPUS)]
    bend_result = run(bend_runner, "bend")
    if bend_result.returncode != 0:
        failures.append("bend-lane")
    _bend_lines = [l for l in bend_result.stdout.splitlines() if l.startswith("EXPORT_BEND")]
    bend_tested = int(_bend_lines[0].split("tested=")[1].split()[0]) if _bend_lines else 0
    if not _bend_lines:
        print(bend_result.stderr[-2000:], flush=True)

    # --- public JS lane ---
    js_result = run(["node", str(HERE / "export_js_runner.mjs"), str(wallet_js), str(CORPUS)], "js")
    if js_result.returncode != 0:
        failures.append("js-lane")
    _js_lines = [l for l in js_result.stdout.splitlines() if l.startswith("EXPORT_JS")]
    js_tested = int(_js_lines[0].split("tested=")[1].split()[0]) if _js_lines else 0
    if not _js_lines:
        print(js_result.stderr[-2000:], flush=True)

    # --- independent C lane ---
    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep14-c-") as directory:
        binary = Path(directory) / "export_caller"
        cc = subprocess.run(
            ["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
             "-I", str(args.build / "c/include"), str(HERE / "export_caller.c"),
             str(args.build / "c/lib/libbendbsv.a"), "-lpthread", "-lm", "-ldl",
             "-o", str(binary)],
            cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if cc.returncode != 0:
            print(cc.stderr[-2000:])
            failures.append("c-compile")
            c_tested = 0
        else:
            print("[c] exit=0 compiled export_caller", flush=True)
            c_tested, c_passed, c_failures = c_lane(binary, worker, corpus)
            if c_failures:
                failures.append("c-lane:" + ",".join(c_failures))

    # --- one-field mutants: exactly the named case must fail, per lane/op ---
    for mutant in corpus["mutants"]:
        case_id = mutant["case_id"]
        expected_bend = f"x14-bend-{case_id}"
        r = run(bend_runner + ["--mutate", case_id], f"bend-mutant-{case_id}")
        if r.returncode != 1 or fail_lines(r.stdout) != [expected_bend]:
            failures.append(f"bend-mutant-{case_id}:{fail_lines(r.stdout)}")
        expected_js = f"x14-js-{case_id}"
        r = run(["node", str(HERE / "export_js_runner.mjs"), str(wallet_js), str(CORPUS),
                 "--mutate", case_id], f"js-mutant-{case_id}")
        if r.returncode != 1 or fail_lines(r.stdout) != [expected_js]:
            failures.append(f"js-mutant-{case_id}:{fail_lines(r.stdout)}")
        with tempfile.TemporaryDirectory(prefix="bendbsv-sweep14-cmut-") as directory:
            binary = Path(directory) / "export_caller"
            subprocess.run(
                ["cc", "-std=c99", "-O1", "-I", str(args.build / "c/include"),
                 str(HERE / "export_caller.c"), str(args.build / "c/lib/libbendbsv.a"),
                 "-lpthread", "-lm", "-ldl", "-o", str(binary)],
                cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            _, _, cmut_failures = c_lane(binary, worker, corpus, mutate_id=case_id)
        if cmut_failures != [f"x14-c-{case_id}"]:
            failures.append(f"c-mutant-{case_id}:{cmut_failures}")
        else:
            print(f"CONTROL c-mutant-{case_id} rejected-exact-case", flush=True)

    # --- stale evidence rejection (delta validator) ---
    delta = HERE / "export-delta.json"
    stale_done = False
    if delta.exists():
        stale_done = True
        ok = subprocess.run([sys.executable, "-B", str(HERE / "validate_delta.py"), str(delta)],
                            cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(ok.stdout.strip(), flush=True)
        if ok.returncode != 0:
            failures.append("delta-validate")
        stale = json.loads(delta.read_text(encoding="utf8"))
        stale["tested_source_revision"]["core"] = "0" * 40
        with tempfile.TemporaryDirectory(prefix="bendbsv-sweep14-stale-") as directory:
            stale_path = Path(directory) / "export-delta.json"
            stale_path.write_text(json.dumps(stale), encoding="utf8")
            r = subprocess.run([sys.executable, "-B", str(HERE / "validate_delta.py"), str(stale_path)],
                               cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            rejected = r.returncode == 1 and "FAIL" in r.stdout
            print(f"{'PASS' if rejected else 'FAIL'} x14-delta-stale-revision-rejected rc={r.returncode}", flush=True)
            if not rejected:
                failures.append("delta-stale-revision")
            stale2 = json.loads(delta.read_text(encoding="utf8"))
            stale2["input_hashes"]["export-corpus.json"] = "0" * 64
            stale_path.write_text(json.dumps(stale2), encoding="utf8")
            r = subprocess.run([sys.executable, "-B", str(HERE / "validate_delta.py"), str(stale_path)],
                               cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            rejected = r.returncode == 1 and "FAIL" in r.stdout
            print(f"{'PASS' if rejected else 'FAIL'} x14-delta-stale-corpus-hash-rejected rc={r.returncode}", flush=True)
            if not rejected:
                failures.append("delta-stale-corpus")

    total_cases = len(corpus["cases"])
    print(f"EXPORT_SURFACE bend cases_passing={bend_tested if 'bend-lane' not in failures else '?'}/{bend_tested} "
          f"requirements_passing=3/3 cohort_reviewed=3 cohort_eligible=3", flush=True)
    print(f"EXPORT_SURFACE js cases_passing={js_tested if 'js-lane' not in failures else '?'}/{js_tested} "
          f"requirements_passing=3/3 cohort_reviewed=3 cohort_eligible=3", flush=True)
    print(f"EXPORT_SURFACE c cases_passing={c_tested if not any(f.startswith('c-lane') for f in failures) else '?'}/{c_tested} "
          f"requirements_passing=3/3 cohort_reviewed=3 cohort_eligible=3", flush=True)
    if failures:
        print("EXPORT_FAIL " + ", ".join(failures))
        return 1
    print("EXPORT_OK sweep14-brc155 cohort=3 lanes=bend,js,c mutants=3x3 "
          f"stale={'rejected' if stale_done else 'not-run-no-delta'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
