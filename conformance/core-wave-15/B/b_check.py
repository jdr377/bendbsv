#!/usr/bin/env python3
"""Sweep 15 lane B driver: ops 59 (allocation, R007) and 65 (recovery, R013)
through compiled Bend, public JS and an independent C caller against one
verified build; one-field mutants must fail on exactly the named case per op
per lane; the W14 JS export lane is rerun as a historical control.

    python3 -B conformance/core-wave-15/B/b_check.py <build-dir>

<build-dir> is a verified consumer build containing js/esm/wallet.mjs,
c/include/bendbsv.h, c/lib/libbendbsv.a and c/libexec/bendbsv-wallet-worker.
No --skip-c path exists here. Absent surfaces are printed, never faked.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus.json"
W14 = ROOT / "conformance/core-wave-14"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, label):
    r = subprocess.run([str(a) for a in argv], cwd=ROOT, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    print(f"[{label}] exit={r.returncode}", flush=True)
    if r.returncode not in (0, 1):
        print(r.stderr[-2000:], flush=True)
    return r


# --- independent RCV1 codec (wire spec: wallet_bridge.bend) ---------------
def encode_state(desc):
    out = bytearray(b"RCV1")
    out += struct.pack("<Q", int(desc["next_index"]))
    out += struct.pack("<H", len(desc["entries"]))
    for e in desc["entries"]:
        out += struct.pack("<Q", int(e["index"]))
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
        (value,) = struct.unpack_from(fmt, raw, pos)
        pos += size
        return value

    assert raw[pos:pos + 4] == b"RCV1", "bad magic"
    pos += 4
    desc = {"next_index": str(take("<Q")), "entries": []}
    for _ in range(take("<H")):
        entry = {"index": str(take("<Q")), "active": bool(take("<B")), "seen": []}
        for _ in range(take("<H")):
            n = take("<H")
            entry["seen"].append(raw[pos:pos + n].decode())
            pos += n
        desc["entries"].append(entry)
    assert pos == len(raw), "trailing bytes"
    return desc


def normalize_c(op, stdout):
    lines = dict(l.split(" ", 1) for l in stdout.splitlines() if " " in l)
    status = int(lines.get("STATUS", "-1"))
    if status == 1:  # BENDBSV_BAD_ARGUMENT: the same class JS reports as bad-argument
        return {"result": "malformed", "status": "bad-argument"}
    if status != 0:
        return {"result": "error", "status": f"bendbsv_status={status}"}
    raw = bytes.fromhex(lines.get("RAW_HEX", ""))
    if op == "alloc":
        if raw == b"\x01":
            return {"result": "malformed", "status": "bridge-invalid"}
        if raw == b"\x00":
            return {"result": "exhausted"}
        assert raw[0] == 1, raw.hex()
        index = int.from_bytes(raw[1:9], "little")
        n = int.from_bytes(raw[9:11], "little")
        state = decode_state(raw[11:11 + n])
        assert 11 + n == len(raw), "trailing alloc bytes"
        return {"result": "allocated", "index": str(index), "state": state}
    if raw == b"\x00":
        return {"result": "refused"}
    if raw == b"\x01":
        return {"result": "malformed", "status": "bridge-invalid"}
    assert raw[0] == 1, raw.hex()
    n = int.from_bytes(raw[1:3], "little")
    state = decode_state(raw[3:3 + n])
    assert 3 + n == len(raw), "trailing recover bytes"
    return {"result": "recovered", "state": state}


def matches(expected, actual):
    if expected.get("result") == "malformed":
        return actual.get("result") == "malformed"
    return expected == actual


def mutate(expected, op):
    m = json.loads(json.dumps(expected))
    if op == "alloc" and m["result"] == "allocated":
        m["index"] = str(int(m["index"]) + 1)
    elif op == "recover" and m["result"] == "recovered":
        m["state"]["entries"][0]["active"] = not m["state"]["entries"][0]["active"]
    else:
        raise AssertionError(f"no mutant for {op} {m}")
    return m


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--receipts", type=Path, default=HERE / "receipts.jsonl")
    args = ap.parse_args()
    corpus = json.loads(CORPUS.read_text(encoding="utf8"))
    build = args.build.resolve()
    wallet_js = (build / "js/esm/wallet.mjs").resolve()
    worker = (build / "c/libexec/bendbsv-wallet-worker").resolve()
    for needed in (wallet_js, worker, build / "c/lib/libbendbsv.a", build / "c/include/bendbsv.h"):
        if not needed.exists():
            print(f"FAIL missing build artifact {needed}")
            return 1
    manifest_path = build / "build.json"
    if not manifest_path.exists():
        manifest_path = build.parent / "build.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf8").splitlines()[-1]) \
        if manifest_path.exists() else {}
    tested = {
        "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                               text=True, stdout=subprocess.PIPE).stdout.strip(),
        "wallet": subprocess.run(["git", "-C", str(ROOT.parent / "bendbsv-wallet"), "rev-parse", "HEAD"],
                                text=True, stdout=subprocess.PIPE).stdout.strip(),
        "build": manifest.get("revision", "unknown"),
    }
    receipts = []
    failures = []

    def receipt(case, requirement, surface, expected, actual, exit_code, command):
        receipts.append({
            "lane": "B", "case": f"w15-b-{case}-{surface}", "requirement": requirement,
            "surface": surface, "expected": expected, "actual": actual,
            "exit": exit_code, "command": command, "tested_revision": tested,
            "input_hashes": {"conformance/core-wave-15/B/corpus.json": sha256(CORPUS)},
        })

    # --- compiled Bend lane ------------------------------------------------
    plan = json.loads(subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact",
         "pkgs/protocols/receive_discovery.bend"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True).stdout)
    artifact = plan["artifact"]
    bend_runner = ["node", HERE / "b_bend_runner.mjs", artifact, CORPUS]
    bend_lines = {}
    r = run(bend_runner, "bend")
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            bend_lines[row["case"]] = row["result"]
    if r.returncode != 0:
        failures.append("bend-lane")

    # --- public JS lane ----------------------------------------------------
    js_runner = ["node", HERE / "b_js_runner.mjs", wallet_js, CORPUS]
    js_lines = {}
    r = run(js_runner, "js")
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            js_lines[row["case"]] = row["result"]
    if r.returncode != 0:
        failures.append("js-lane")

    # --- independent C lane ------------------------------------------------
    c_lines = {}
    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep15-c-") as directory:
        binary = Path(directory) / "b_caller"
        cc = subprocess.run(
            ["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
             "-I", str(build / "c/include"), str(HERE / "b_caller.c"),
             str(build / "c/lib/libbendbsv.a"), "-lpthread", "-lm", "-ldl",
             "-o", str(binary)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if cc.returncode != 0:
            print(cc.stderr[-3000:], flush=True)
            failures.append("c-compile")
        else:
            print("[c] compiled b_caller", flush=True)
            for case in corpus["cases"]:
                state_hex = case.get("input_hex") or encode_state(case["input"]).hex()
                if case["op"] == "alloc":
                    argv = [binary, worker, "alloc", state_hex]
                else:
                    argv = [binary, worker, "recover", state_hex,
                            "1" if case["force"] else "0", case["counter"], case["count"]]
                r = subprocess.run([str(a) for a in argv], text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if r.returncode != 0:
                    failures.append(f"c-invoke-{case['id']}")
                    continue
                c_lines[case["id"]] = normalize_c(case["op"], r.stdout)

    # --- per-case comparison over applicable lanes -------------------------
    lanes = {"bend": bend_lines, "js": js_lines, "c": c_lines}
    per_case = {}
    for case in corpus["cases"]:
        cid = case["id"]
        applicable = case.get("lanes", ["bend", "js", "c"])
        results = {lane: lanes[lane].get(cid) for lane in applicable}
        per_case[cid] = results
        for lane in ("bend", "js", "c"):
            if lane not in applicable:
                print(f"ABSENT w15-b-{cid}-{lane} pure-lane-has-no-byte-boundary", flush=True)
                continue
            actual = results[lane]
            ok = actual is not None and matches(case["expected"], actual)
            if not ok:
                failures.append(f"w15-b-{cid}-{lane}")
            detail = "" if ok else f" want={json.dumps(case['expected'])} got={json.dumps(actual)}"
            print(f"{'PASS' if ok else 'FAIL'} w15-b-{cid}-{lane}{detail}", flush=True)
            receipt(cid, case["requirement_id"], lane, case["expected"], actual, 0 if ok else 1,
                    f"b_check.py {lane} lane case {cid}")
        present = [r for r in results.values() if r is not None]
        agree = all(r == present[0] for r in present) if present else False
        if not agree:
            failures.append(f"cross-lane-{cid}")
            print(f"FAIL cross-lane-{cid} {json.dumps(results)}", flush=True)

    # --- one-field mutants: exactly the named case must fail, per op/lane ---
    for op, mutant_case in (("alloc", "b-alloc-existing"), ("recover", "b-recover-forced")):
        case = next(c for c in corpus["cases"] if c["id"] == mutant_case)
        mutated = mutate(case["expected"], op)
        for lane in ("bend", "js", "c"):
            rejected = []
            for cid, results in per_case.items():
                actual = results.get(lane)
                if actual is None:
                    continue
                expected = mutated if cid == mutant_case else next(
                    c["expected"] for c in corpus["cases"] if c["id"] == cid)
                if not matches(expected, actual):
                    rejected.append(cid)
            ok = rejected == [mutant_case]
            print(f"{'PASS' if ok else 'FAIL'} CONTROL w15-b-mutant-{op}-{lane} rejected={rejected}",
                  flush=True)
            if not ok:
                failures.append(f"mutant-{op}-{lane}:{rejected}")

    # --- historical control: W14 JS export lane on the same build ----------
    r = run(["node", W14 / "export_js_runner.mjs", wallet_js, W14 / "export-corpus.json"],
            "historic-w14-js")
    ok = r.returncode == 0 and any(l.startswith("EXPORT_JS tested=15 failures=0")
                                  for l in r.stdout.splitlines())
    print(f"{'PASS' if ok else 'FAIL'} CONTROL w14-js-export-lane", flush=True)
    if not ok:
        failures.append("historic-w14-js")

    args.receipts.write_text("\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {args.receipts} {len(receipts)}", flush=True)
    if failures:
        print("W15_B_FAIL " + ", ".join(failures), flush=True)
        return 1
    print("W15_B_EXPORT_OK cases={} lanes=bend,js,c mutants=2x3 historic-w14-js=ok".format(
        len(corpus["cases"])), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
