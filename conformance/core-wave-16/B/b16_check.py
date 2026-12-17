#!/usr/bin/env python3
"""Sweep 16 lane B driver: BRC-155 R013 recovery beyond the known counter.

Runs the hand-derived recovery corpus through:
  * compiled Bend (recover_full, gap_scan, and composed allocate/discover),
  * public JS op 65 receiveRecover,
  * an independent C caller of op 65.
Gap scan has no ABI, so it is pure-Bend only; the public lanes cover the
counter-supplied recover cases and the malformed byte boundary.

    python3 -B conformance/core-wave-16/B/b16_check.py <build-dir> \
        [--receipts <fresh-run-dir>/receipts.jsonl]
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
CORPUS = HERE / "recovery-corpus.json"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, label):
    r = subprocess.run([str(a) for a in argv], cwd=ROOT, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    print(f"[{label}] exit={r.returncode}", flush=True)
    if r.returncode != 0:
        print((r.stdout + r.stderr)[-3000:], flush=True)
    return r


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


def normalize_c(stdout):
    lines = dict(l.split(" ", 1) for l in stdout.splitlines() if " " in l)
    status = int(lines.get("STATUS", "-1"))
    if status == 1:
        return {"result": "malformed", "status": "bad-argument"}
    if status != 0:
        return {"result": "error", "status": f"bendbsv_status={status}"}
    raw = bytes.fromhex(lines.get("RAW_HEX", ""))
    if raw == b"\x00":
        return {"result": "refused"}
    if raw == b"\x01":
        return {"result": "malformed", "status": "bridge-invalid"}
    assert raw[0] == 1, raw.hex()
    n = int.from_bytes(raw[1:3], "little")
    return {"result": "recovered", "state": decode_state(raw[3:3 + n])}


def expected_for(case, surface):
    return (case.get("expected_by_surface") or {}).get(surface, case.get("expected"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--receipts", type=Path, default=HERE / "receipts.jsonl")
    args = ap.parse_args()
    build = args.build.resolve()
    corpus = json.loads(CORPUS.read_text(encoding="utf8"))
    manifest_path = build / "build.json"
    if not manifest_path.exists():
        manifest_path = build.parent / "build.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf8").splitlines()[-1])
    tested = {
        "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                               text=True, stdout=subprocess.PIPE).stdout.strip(),
        "wallet": subprocess.run(["git", "-C", str(ROOT.parent / "bendbsv-wallet"), "rev-parse", "HEAD"],
                                text=True, stdout=subprocess.PIPE).stdout.strip(),
        "build": manifest.get("revision"),
    }
    wallet_js = (build / "js/esm/wallet.mjs").resolve()
    worker = (build / "c/libexec/bendbsv-wallet-worker").resolve()
    for needed in (wallet_js, worker, build / "c/lib/libbendbsv.a", build / "c/include/bendbsv.h"):
        if not needed.exists():
            print(f"FAIL missing build artifact {needed}")
            return 1

    receipts, failures = [], []

    def receipt(case, surface, expected, actual, exit_code, command):
        receipts.append({
            "lane": "B", "case": f"w16-b-{case}-{surface}",
            "requirement": next(c["requirement_id"] for c in corpus["cases"] if c["id"] == case),
            "surface": surface, "expected": expected, "actual": actual,
            "exit": exit_code, "command": command, "tested_revision": tested,
            "input_hashes": {str(CORPUS.resolve()): sha256(CORPUS)},
        })

    # --- compiled Bend lane ------------------------------------------------
    plan = json.loads(subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact",
         "pkgs/protocols/receive_discovery.bend"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True).stdout)
    r = run(["node", HERE / "b16_pure_runner.mjs", plan["artifact"], CORPUS], "bend")
    pure = {}
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            if row.get("absent"):
                print(f"ABSENT w16-b-{row['case']}-bend pure-lane-has-no-byte-boundary", flush=True)
                continue
            pure[row["case"]] = row.get("result")
    if r.returncode != 0:
        failures.append("bend-lane")

    # --- public JS lane ----------------------------------------------------
    r = run(["node", HERE / "b16_js_runner.mjs", wallet_js, CORPUS], "js")
    js = {}
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            js[row["case"]] = row["result"]
    if r.returncode != 0:
        failures.append("js-lane")

    # --- independent C lane ------------------------------------------------
    c_results = {}
    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep16-c-") as directory:
        binary = Path(directory) / "b16_caller"
        cc = subprocess.run(
            ["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
             "-I", str(build / "c/include"), str(HERE / "b16_caller.c"),
             str(build / "c/lib/libbendbsv.a"), "-lpthread", "-lm", "-ldl",
             "-o", str(binary)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if cc.returncode != 0:
            print(cc.stderr[-3000:], flush=True)
            failures.append("c-compile")
        else:
            print("[c] compiled b16_caller", flush=True)
            for case in corpus["cases"]:
                if case["kind"] != "recover":
                    continue
                if case.get("lanes") and "c" not in case["lanes"]:
                    continue
                state_hex = case.get("input_hex") or encode_state(case["input"]).hex()
                r = subprocess.run([str(binary), str(worker), "recover", state_hex,
                                    "1" if case["force"] else "0", case["counter"],
                                    str(case["count"])], text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if r.returncode != 0:
                    failures.append(f"c-invoke-{case['id']}")
                    continue
                c_results[case["id"]] = normalize_c(r.stdout)

    lanes = {"bend": pure, "js": js, "c": c_results}
    for case in corpus["cases"]:
        cid = case["id"]
        if case["kind"] == "recover":
            applicable = case.get("lanes", ["bend", "js", "c"])
        else:
            applicable = ["bend"]
        for surface in applicable:
            expected = expected_for(case, surface)
            actual = lanes[surface].get(cid)
            ok = actual == expected
            if not ok:
                failures.append(f"w16-b-{cid}-{surface}")
            print(f"{'PASS' if ok else 'FAIL'} w16-b-{cid}-{surface}"
                  f"{'' if ok else ' want=' + json.dumps(expected) + ' got=' + json.dumps(actual)}",
                  flush=True)
            receipt(cid, surface, expected, actual, 0 if ok else 1,
                    f"b16_check.py {surface} lane case {cid}")
        present = [lanes[s].get(cid) for s in applicable if lanes[s].get(cid) is not None]
        if case["kind"] == "recover" and len(present) > 1 and not all(p == present[0] for p in present):
            failures.append(f"cross-lane-{cid}")
            print(f"FAIL cross-lane-{cid} {json.dumps(present)}", flush=True)

    # --- comparator sensitivity controls ----------------------------------
    controls = [("b16-gap-separated", "gap", ["0", "2"]),
                ("b16-recover-three-keeps-empty", "recover",
                 {"result": "recovered", "state": {"next_index": "99", "entries": []}})]
    for cid, kind, mutated in controls:
        actual = pure.get(cid)
        expected = next(expected_for(c, "bend") for c in corpus["cases"] if c["id"] == cid)
        ok = actual == expected and mutated != actual
        print(f"{'PASS' if ok else 'FAIL'} CONTROL w16-b-mutant-{kind}-{cid}", flush=True)
        if not ok:
            failures.append(f"mutant-{kind}-{cid}")

    args.receipts.parent.mkdir(parents=True, exist_ok=True)
    args.receipts.write_text("\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {args.receipts} {len(receipts)}", flush=True)
    if failures:
        print("W16_B_FAIL " + ", ".join(failures), flush=True)
        return 1
    print("W16_B_RECOVERY_OK cases={} pure={} js={} c={} controls=2".format(
        len(corpus["cases"]), len(pure), len(js), len(c_results)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
