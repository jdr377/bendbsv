#!/usr/bin/env python3
"""Sweep 17 lane B driver: the sparse BRC-155 recovery decision.

Runs one hand-derived corpus through:
  * compiled Bend: gap_scan -> recover_gap (sparse identities + frontier),
    recover_full (counter supplied), allocate_next, discover;
  * public JS on the verified build: RCV1 roundtrip, op 59 allocate, op 65
    full-range recover;
  * an independent C caller of ops 59/65.

The sparse gap-recovery decision has no C/JS ABI in the verified build. That
is recorded as a gap (the js/c lanes cover only the operations that exist) and
is never replaced by op 65 full-range coverage.

    python3 -B conformance/core-wave-17/B/w17_b_check.py <build-dir> \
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


def parse_rows(stdout):
    rows = {}
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        if row["case"] in rows:
            raise SystemExit(f"duplicate lane row for {row['case']}")
        rows[row["case"]] = row["result"]
    return rows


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


def normalize_c_recover(stdout):
    lines = dict(l.split(" ", 1) for l in stdout.splitlines() if " " in l)
    status = int(lines.get("STATUS", "-1"))
    if status != 0:
        return {"result": "error", "status": f"bendbsv_status={status}"}
    raw = bytes.fromhex(lines.get("RAW_HEX", ""))
    if raw == b"\x00":
        return {"result": "refused"}
    assert raw[0] == 1, raw.hex()
    n = int.from_bytes(raw[1:3], "little")
    return {"result": "recovered", "state": decode_state(raw[3:3 + n])}


def normalize_c_alloc(stdout):
    lines = dict(l.split(" ", 1) for l in stdout.splitlines() if " " in l)
    status = int(lines.get("STATUS", "-1"))
    if status != 0:
        return {"result": "error", "status": f"bendbsv_status={status}"}
    raw = bytes.fromhex(lines.get("RAW_HEX", ""))
    if raw == b"\x00":
        return {"result": "exhausted"}
    assert raw[0] == 1, raw.hex()
    index = int.from_bytes(raw[1:9], "little")
    n = int.from_bytes(raw[9:11], "little")
    return {"index": str(index), "state": decode_state(raw[11:11 + n])}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--manifest", type=Path, default=None,
                    help="consumer manifest JSON (defaults to <build>/build.json)")
    ap.add_argument("--receipts", type=Path, default=HERE / "receipts.jsonl")
    args = ap.parse_args()
    build = args.build.resolve()
    corpus = json.loads(CORPUS.read_text(encoding="utf8"))
    manifest_path = args.manifest.resolve() if args.manifest else build / "build.json"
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
            "lane": "B", "case": f"{case}-{surface}",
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
    r = run(["node", HERE / "w17_b_pure_runner.mjs", plan["artifact"], CORPUS], "bend")
    pure = parse_rows(r.stdout)
    if r.returncode != 0:
        failures.append("bend-lane")

    # --- public JS lane ----------------------------------------------------
    r = run(["node", HERE / "w17_b_js_runner.mjs", wallet_js, CORPUS], "js")
    js = parse_rows(r.stdout)
    if r.returncode != 0:
        failures.append("js-lane")

    # --- independent C lane ------------------------------------------------
    c_results = {}
    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep17-c-") as directory:
        binary = Path(directory) / "w17_b_caller"
        cc = subprocess.run(
            ["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
             "-I", str(build / "c/include"), str(HERE / "w17_b_caller.c"),
             str(build / "c/lib/libbendbsv.a"), "-lpthread", "-lm", "-ldl",
             "-o", str(binary)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if cc.returncode != 0:
            print(cc.stderr[-3000:], flush=True)
            failures.append("c-compile")
        else:
            print("[c] compiled w17_b_caller", flush=True)
            for case in corpus["cases"]:
                if "c" not in (case.get("lanes") or []):
                    continue
                state_hex = encode_state(corpus["states"][case["state"]]).hex()
                if case["kind"] == "bridge_bad":
                    if case.get("suffix_hex"):
                        state_hex += case["suffix_hex"]
                    else:
                        state_hex = state_hex[:-2 * case["truncate"]]
                    argv = [str(binary), str(worker), "alloc", state_hex]
                elif case["kind"] == "allocate":
                    argv = [str(binary), str(worker), "alloc", state_hex]
                else:
                    argv = [str(binary), str(worker), "recover", state_hex,
                            "1" if case["force"] else "0", case["counter"], str(case["count"])]
                r = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if r.returncode != 0:
                    failures.append(f"c-invoke-{case['id']}")
                    continue
                if case["kind"] == "bridge_bad":
                    status = int(dict(l.split(" ", 1) for l in r.stdout.splitlines()
                                      if " " in l).get("STATUS", "-1"))
                    c_results[case["id"]] = ({"result": "rejected"} if status != 0
                                             else {"result": "ACCEPTED", "status": status})
                else:
                    c_results[case["id"]] = (normalize_c_alloc(r.stdout) if case["kind"] == "allocate"
                                             else normalize_c_recover(r.stdout))

    lanes = {"bend": pure, "js": js, "c": c_results}
    expected_pairs = 0
    for case in corpus["cases"]:
        cid = case["id"]
        for surface in case.get("lanes") or []:
            expected_pairs += 1
            expected = (case.get("expected_by_surface") or {}).get(surface, case.get("expected"))
            actual = lanes[surface].get(cid)
            ok = actual == expected
            if not ok:
                failures.append(f"{cid}-{surface}")
            print(f"{'PASS' if ok else 'FAIL'} {cid}-{surface}"
                  f"{'' if ok else ' want=' + json.dumps(expected) + ' got=' + json.dumps(actual)}",
                  flush=True)
            receipt(cid, surface, expected, actual, 0 if ok else 1,
                    f"w17_b_check.py {surface} lane case {cid}")

    # --- cohort guards: no missing/extra case before result selection -----
    for surface, rows in lanes.items():
        expected_ids = {c["id"] for c in corpus["cases"] if surface in (c.get("lanes") or [])}
        missing = sorted(expected_ids - set(rows))
        extra = sorted(set(rows) - expected_ids)
        ok = not missing and not extra
        print(f"{'PASS' if ok else 'FAIL'} COHORT {surface} expected={len(expected_ids)} "
              f"rows={len(rows)} missing={missing} extra={extra}", flush=True)
        if not ok:
            failures.append(f"cohort-{surface}")

    # --- comparator sensitivity: a mutated expectation must be rejected ---
    control = next(c for c in corpus["cases"] if c["id"] == "w17-b-absent-counter-hits-0-2-5")
    mutated = json.loads(json.dumps(control["expected"]))
    mutated["state"]["entries"][1]["index"] = "3"
    actual = pure.get(control["id"])
    ok = actual == control["expected"] and actual != mutated
    print(f"{'PASS' if ok else 'FAIL'} CONTROL w17-b-mutated-expectation", flush=True)
    if not ok:
        failures.append("mutated-expectation")

    # Mutants are checked independently on each applicable surface that
    # actually runs the case (Bend decision, JS codec/allocation, C caller).
    for surface, cid in (("bend", "w17-b-absent-counter-hits-0-2-5"),
                        ("js", "w17-b-roundtrip-sparse"),
                        ("c", "w17-b-explicit-six-full-range")):
        case = next(c for c in corpus["cases"] if c["id"] == cid)
        expected = (case.get("expected_by_surface") or {}).get(surface, case["expected"])
        mutated = json.loads(json.dumps(expected))
        if "state" in mutated:
            mutated["state"]["entries"][0]["index"] = "999"
        else:
            mutated["index"] = "999"
        actual = lanes[surface].get(cid)
        ok = actual == expected and actual != mutated
        print(f"{'PASS' if ok else 'FAIL'} CONTROL w17-b-mutant-{surface}-{cid}", flush=True)
        if not ok:
            failures.append(f"mutant-{surface}-{cid}")

    args.receipts.parent.mkdir(parents=True, exist_ok=True)
    args.receipts.write_text("\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {args.receipts} {len(receipts)} (denominator {expected_pairs})", flush=True)
    if failures:
        print("W17_B_FAIL " + ", ".join(failures), flush=True)
        return 1
    print("W17_B_RECOVERY_OK sparse=identity-preserved frontier=policy "
          "absent!=zero stops-after-gap full-range-kept", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
