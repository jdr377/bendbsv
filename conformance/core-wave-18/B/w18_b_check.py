#!/usr/bin/env python3
"""Sweep 18 lane B driver: public gap decision through Bend, C and JS.

Runs one hand-derived corpus (w18_b_corpus.json) through:
  * compiled Bend: gap_begin/gap_fold/gap_decide, recover_full, allocate_next;
  * the public JS wallet on the fresh consumer build (op 69 receiveGap with
    GAP1 codec, op 65 recover, op 59 allocate);
  * an independent C caller of the same ops, with an absolute worker path and
    RCV1/GAP1 inputs encoded by this driver (not by the implementation).

Fixed denominator, cohort guards reject a missing or extra step before result
selection, and one mutated expectation per lane must be rejected.

    python3 -B conformance/core-wave-18/B/w18_b_check.py <build-dir> \
        [--manifest <manifest.json>] [--receipts <fresh-run-dir>/receipts.jsonl]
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
CORPUS = HERE / "w18_b_corpus.json"
BEND_RUNNER = HERE / "w18_b_bend_runner.mjs"
JS_RUNNER = HERE / "w18_b_js_runner.mjs"
CALLER = HERE / "w18_b_caller.c"
MODULE = "pkgs/protocols/receive_discovery.bend"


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
        key = (row["case"], row["step"])
        if key in rows:
            raise SystemExit(f"duplicate lane row for {key}")
        rows[key] = row["result"]
    return rows


# --- independent wire codecs -------------------------------------------------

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


def encode_gap1(desc):
    out = bytearray(b"GAP1")
    out += bytes([1 if desc.get("done") else 0])
    out += struct.pack("<Q", int(desc["cursor"]))
    out += struct.pack("<H", int(desc.get("misses", 0)))
    out += struct.pack("<H", int(desc.get("gapLimit", 0)))
    hits = desc.get("hits", [])
    out += struct.pack("<H", len(hits))
    for h in hits:
        out += struct.pack("<Q", int(h))
    return bytes(out)


def decode_gap1(raw):
    assert raw[:4] == b"GAP1", "bad GAP1 magic"
    tag = raw[4]
    pos = 5
    cursor = struct.unpack_from("<Q", raw, pos)[0]
    pos += 8
    misses, gap_limit, count = struct.unpack_from("<HHH", raw, pos)
    pos += 6
    hits = []
    for _ in range(count):
        hits.append(str(struct.unpack_from("<Q", raw, pos)[0]))
        pos += 8
    assert pos == len(raw), "trailing GAP1 bytes"
    return {"done": tag == 1, "cursor": str(cursor), "misses": misses,
            "gapLimit": gap_limit, "hits": hits}


def observations_bytes(step):
    if "observations_hex" in step:
        return bytes.fromhex(step["observations_hex"])
    code = {"empty": 0, "activity": 1, "unavailable": 2}
    return bytes(code[v] for v in step["observations"])


def progress_out(p):
    return {"result": "incomplete", "done": p["done"],
            "next": None if p["done"] else p["cursor"],
            "misses": 0 if p["done"] else p["misses"],
            "hits": p["hits"]}


def decode_gap_reply(payload):
    if not payload:
        raise ValueError("empty gap reply")
    tag = payload[0]
    if tag == 2:
        assert len(payload) == 1, "trailing refused bytes"
        return {"result": "refused"}
    assert len(payload) >= 3, "short gap reply"
    n = struct.unpack_from("<H", payload, 1)[0]
    body = payload[3:3 + n]
    assert len(body) == n and len(payload) == 3 + n, "inexact gap reply"
    if tag == 0:
        return progress_out(decode_gap1(body))
    if tag == 1:
        return {"result": "recovered", "state": decode_state(body)}
    raise ValueError(f"bad gap reply tag {tag}")


def decode_alloc_reply(payload):
    if payload == b"\x00":
        return {"result": "exhausted"}
    assert payload[0] == 1, payload.hex()
    index = int.from_bytes(payload[1:9], "little")
    n = int.from_bytes(payload[9:11], "little")
    return {"index": str(index), "state": decode_state(payload[11:11 + n])}


def decode_recover_reply(payload):
    if payload == b"\x00":
        return {"result": "refused"}
    assert payload[0] == 1, payload.hex()
    n = int.from_bytes(payload[1:3], "little")
    return {"result": "recovered", "state": decode_state(payload[3:3 + n])}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--receipts", type=Path, default=None)
    args = ap.parse_args()
    build = args.build.resolve()
    corpus = json.loads(CORPUS.read_text(encoding="utf8"))
    manifest_path = args.manifest.resolve() if args.manifest else build / "build.json"
    if not manifest_path.exists():
        manifest_path = build.parent / "build.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf8").splitlines()[-1])
    wallet_js = (build / "js/esm/wallet.mjs").resolve()
    worker = (build / "c/libexec/bendbsv-wallet-worker").resolve()
    for needed in (wallet_js, worker, build / "c/lib/libbendbsv.a", build / "c/include/bendbsv.h"):
        if not needed.exists():
            print(f"FAIL missing build artifact {needed}")
            return 1
    tested = {
        "core": subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                               text=True, stdout=subprocess.PIPE).stdout.strip(),
        "wallet": subprocess.run(["git", "-C", str(ROOT.parent / "bendbsv-wallet"), "rev-parse", "HEAD"],
                                text=True, stdout=subprocess.PIPE).stdout.strip(),
        "build": manifest.get("revision"),
    }

    # --- compiled Bend lane ------------------------------------------------
    plan = json.loads(subprocess.run(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", MODULE],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True).stdout)
    r = run(["node", BEND_RUNNER, plan["artifact"], CORPUS], "bend")
    lanes = {"bend": parse_rows(r.stdout)}
    failures = [] if r.returncode == 0 else ["bend-lane"]

    # --- public JS lane ----------------------------------------------------
    r = run(["node", JS_RUNNER, wallet_js, CORPUS], "js")
    lanes["js"] = parse_rows(r.stdout)
    if r.returncode != 0:
        failures.append("js-lane")

    # --- independent C lane ------------------------------------------------
    lanes["c"] = {}
    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep18-c-") as directory:
        binary = Path(directory) / "w18_b_caller"
        cc = subprocess.run(
            ["cc", "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror",
             "-I", str(build / "c/include"), str(CALLER),
             str(build / "c/lib/libbendbsv.a"), "-lpthread", "-lm", "-ldl",
             "-o", str(binary)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if cc.returncode != 0:
            print(cc.stderr[-3000:], flush=True)
            failures.append("c-compile")
        else:
            print("[c] compiled w18_b_caller", flush=True)
            for case in corpus["cases"]:
                if "c" not in (case.get("lanes") or []):
                    continue
                state_hex = encode_state(corpus["states"][case["state"]]).hex()
                if case["kind"] == "gap":
                    progress = b""
                    for n, step in enumerate(case["steps"]):
                        argv = [str(binary), str(worker), "gap", state_hex,
                                "1" if case["force"] else "0", progress.hex(),
                                str(case["gap_limit"]), observations_bytes(step).hex(),
                                case["frontier"]]
                        r = subprocess.run(argv, text=True, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE)
                        if r.returncode != 0:
                            failures.append(f"c-invoke-{case['id']}-{n}")
                            continue
                        lines = dict(l.split(" ", 1) for l in r.stdout.splitlines() if " " in l)
                        status = int(lines.get("STATUS", "-1"))
                        if status != 0:
                            lanes["c"][(case["id"], n)] = {"result": "rejected"}
                            continue
                        payload = bytes.fromhex(lines.get("RAW_HEX", ""))
                        out = decode_gap_reply(payload)
                        lanes["c"][(case["id"], n)] = out
                        if out["result"] == "incomplete":
                            progress = payload[3:]
                elif case["kind"] == "bad_gap":
                    progress = encode_gap1(case["progress"])
                    if case.get("suffix_hex"):
                        progress += bytes.fromhex(case["suffix_hex"])
                    if case.get("truncate"):
                        progress = progress[:-case["truncate"]]
                    argv = [str(binary), str(worker), "gap", state_hex,
                            "1" if case["force"] else "0", progress.hex(),
                            str(case["gap_limit"]), observations_bytes({"observations": case["observations"]}).hex(),
                            case["frontier"]]
                    r = subprocess.run(argv, text=True, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
                    if r.returncode != 0:
                        failures.append(f"c-invoke-{case['id']}")
                        continue
                    lines = dict(l.split(" ", 1) for l in r.stdout.splitlines() if " " in l)
                    status = int(lines.get("STATUS", "-1"))
                    lanes["c"][(case["id"], 0)] = ({"result": "rejected"} if status != 0
                                                  else {"result": "ACCEPTED", "status": status})
                elif case["kind"] == "allocate":
                    r = subprocess.run([str(binary), str(worker), "alloc", state_hex],
                                       text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    if r.returncode != 0:
                        failures.append(f"c-invoke-{case['id']}")
                        continue
                    lines = dict(l.split(" ", 1) for l in r.stdout.splitlines() if " " in l)
                    status = int(lines.get("STATUS", "-1"))
                    lanes["c"][(case["id"], 0)] = ({"result": "rejected"} if status != 0
                                                  else decode_alloc_reply(bytes.fromhex(lines.get("RAW_HEX", ""))))
                elif case["kind"] == "recover":
                    r = subprocess.run([str(binary), str(worker), "recover", state_hex,
                                        "1" if case["force"] else "0", case["counter"], str(case["count"])],
                                       text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    if r.returncode != 0:
                        failures.append(f"c-invoke-{case['id']}")
                        continue
                    lines = dict(l.split(" ", 1) for l in r.stdout.splitlines() if " " in l)
                    status = int(lines.get("STATUS", "-1"))
                    lanes["c"][(case["id"], 0)] = ({"result": "rejected"} if status != 0
                                                  else decode_recover_reply(bytes.fromhex(lines.get("RAW_HEX", ""))))

    # --- fixed denominator and cohort guards -------------------------------
    expected = {}
    for case in corpus["cases"]:
        for lane in case.get("lanes") or []:
            for n, exp in enumerate(case["expected"]):
                expected[(lane, case["id"], n)] = exp
    denominator = len(expected)
    receipts = []
    for lane, rows in lanes.items():
        want = {(cid, n) for (ln, cid, n) in expected if ln == lane}
        have = set(rows)
        missing, extra = sorted(want - have), sorted(have - want)
        ok = not missing and not extra
        print(f"{'PASS' if ok else 'FAIL'} COHORT {lane} expected={len(want)} rows={len(have)} "
              f"missing={missing} extra={extra}", flush=True)
        if not ok:
            failures.append(f"cohort-{lane}")
    for (lane, cid, n), exp in expected.items():
        actual = lanes[lane].get((cid, n))
        ok = actual == exp
        print(f"{'PASS' if ok else 'FAIL'} {cid}[{n}]-{lane}"
              f"{'' if ok else ' want=' + json.dumps(exp) + ' got=' + json.dumps(actual)}", flush=True)
        if not ok:
            failures.append(f"{cid}[{n}]-{lane}")
        receipts.append({
            "lane": lane, "case": cid, "step": n,
            "expected": exp, "actual": actual, "exit": 0 if ok else 1,
            "tested_revision": tested,
            "corpus_sha256": sha256(CORPUS),
            "command": f"w18_b_check.py {lane} lane step {n} of {cid}",
        })

    # --- comparator sensitivity: one mutated expectation per lane ---------
    controls = {
        "bend": ("w18-b-prefix-8", 0, lambda e: e.update({"misses": 3})),
        "js": ("w18-b-prefix-9", 0, lambda e: e["state"]["entries"][1].update({"index": "3"})),
        "c": ("w18-b-resume-8-then-9", 1, lambda e: e.update({"result": "refused"})),
    }
    for lane, (cid, n, mutate) in controls.items():
        exp = expected[(lane, cid, n)]
        mutated = json.loads(json.dumps(exp))
        mutate(mutated)
        actual = lanes[lane].get((cid, n))
        ok = actual == exp and actual != mutated
        print(f"{'PASS' if ok else 'FAIL'} CONTROL w18-b-mutant-{lane}-{cid}[{n}]", flush=True)
        if not ok:
            failures.append(f"mutant-{lane}")

    if args.receipts is not None:
        args.receipts.parent.mkdir(parents=True, exist_ok=True)
        args.receipts.write_text("\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
        print(f"RECEIPTS {args.receipts} {len(receipts)} (denominator {denominator})")
    if len(receipts) != denominator:
        print(f"FAIL denominator receipts={len(receipts)} expected={denominator}")
        failures.append("denominator")
    if failures:
        print("W18_B_FAIL " + ", ".join(failures))
        return 1
    print("W18_B_GAP_OK bend=c-js complete!=partial sparse=identity-preserved "
          "op65=full-range op69=incremental")
    return 0


if __name__ == "__main__":
    sys.exit(main())
