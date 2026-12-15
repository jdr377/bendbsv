#!/usr/bin/env python3
"""Track D local runner (bsv-av1e.30, BRC-16 P2PKH/Base58Check).

Lanes (select with --lane, default all):
  bend     compile pkgs/script/address.bend to ESM (scripts/conformance.py
           --prepare-artifact) and run driver.mjs over fixtures.jsonl.
  altered  negative control: mutate one frozen expectation in a temp copy;
           the driver must FAIL exactly that id with RESULT fail.
  js       built consumer JS (consumer_check.mjs) over bridge_vectors.json.
  c        built consumer C library over the same vectors (generated
           header); requires a Linux/WSL shell with clang.

Usage (from repo root):
  python -B conformance/core-wave-6/D/check.py --lane bend,altered
  python -B conformance/core-wave-6/D/check.py --consumer-dir .scratch/w6d-consumer
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENTRY = "pkgs/script/address.bend"

STATUS_C = {
    "ok": "BENDBSV_OK",
    "bad-argument": "BENDBSV_BAD_ARGUMENT",
    "too-long": "BENDBSV_TOO_LONG",
    "invalid-format": "BENDBSV_INVALID_FORMAT",
    "script-invalid": "BENDBSV_SCRIPT_INVALID",
    "address-bad-checksum": "BENDBSV_ADDRESS_BAD_CHECKSUM",
    "address-wrong-version": "BENDBSV_ADDRESS_WRONG_VERSION",
    "address-network-mismatch": "BENDBSV_ADDRESS_NETWORK_MISMATCH",
}
NETWORK_BYTE = {"mainnet": 0, "testnet": 1}


def run(cmd, **kw):
    proc = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def lane_bend(fixtures: Path):
    code, out = run([sys.executable, "-B", "scripts/conformance.py",
                     "--prepare-artifact", ENTRY], cwd=ROOT)
    plan = None
    try:
        plan = json.loads(out)
    except ValueError:
        for line in reversed(out.splitlines()):
            try:
                plan = json.loads(line)
                break
            except ValueError:
                continue
    if code != 0 or not plan or not plan.get("artifact"):
        print(f"FAIL bend-prepare-artifact\n{out[-2000:]}")
        return False
    artifact = Path(plan["artifact"])
    if not artifact.is_absolute():
        artifact = (ROOT / artifact).resolve()
    node = shutil.which("node") or "node"
    code, out = run([node, str(HERE / "driver.mjs"), str(artifact), str(fixtures)], cwd=ROOT)
    print(out, end="" if out.endswith("\n") else "\n")
    return code == 0 and "RESULT ok" in out


def lane_altered(fixtures: Path):
    rows = [json.loads(l) for l in fixtures.read_text(encoding="utf-8").splitlines() if l.strip()]
    first_ok = next(r for r in rows if r["expected"].get("status") == "ok")
    mutated = dict(first_ok)
    mutated["expected"] = dict(first_ok["expected"])
    addr = mutated["expected"]["address"]
    mutated["expected"]["address"] = ("2" if addr[0] != "2" else "3") + addr[1:]
    with tempfile.TemporaryDirectory() as td:
        mpath = Path(td) / "fixtures.jsonl"
        mpath.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows
                                 if r["id"] != first_ok["id"]) +
                         json.dumps(mutated, sort_keys=True) + "\n", encoding="utf-8")
        code, out = run([sys.executable, "-B", str(HERE / "check.py"), "--lane", "bend",
                         "--fixtures", str(mpath), "--altered-child"], cwd=ROOT)
    ok = code != 0 and f"FAIL {first_ok['id']} " in out and "RESULT fail" in out \
        and out.count("FAIL ") == 1
    print(f"{'PASS altered-control' if ok else 'FAIL altered-control'} "
          f"(mutated {first_ok['id']}, exit={code})")
    if not ok:
        print(out[-2000:])
    return ok


def c_array(name, hexstr):
    bs = bytes.fromhex(hexstr or "")
    body = ",".join(str(b) for b in bs) or "0"
    return f"static const unsigned char {name}[] = {{{body}}};"


def write_vectors_header(path: Path):
    data = json.loads((HERE / "bridge_vectors.json").read_text(encoding="utf-8"))
    lines = ["typedef struct {",
             "  const char *id; int op; int network;",
             "  const unsigned char *hash; size_t hash_len;",
             "  const unsigned char *expected_hash;",
             "  const unsigned char *expected_script;",
             "  const unsigned char *script; size_t script_len;",
             "  const char *address; const char *expected_address;",
             "  int expected_status; int expected_version;",
             "} w6d_vector;"]
    entries = []
    for i, v in enumerate(data["vectors"]):
        exp = v["expected"]
        op = {"encode": 0, "decode": 1, "script_to_address": 2}[v["op"]]
        if v["op"] == "encode":
            lines.append(c_array(f"v{i}_hash", v.get("hash_hex", "")))
            hash_ref, hash_len = f"v{i}_hash", len(bytes.fromhex(v.get("hash_hex", "")))
            exp_hash = exp_script = script_ref = "NULL"
            script_len = 0
        elif v["op"] == "decode":
            lines.append(c_array(f"v{i}_hash", exp.get("hash_hex", "")))
            lines.append(c_array(f"v{i}_script", exp.get("script_hex", "")))
            hash_ref = f"v{i}_hash"
            hash_len = len(bytes.fromhex(exp.get("hash_hex", "")))
            exp_hash, exp_script = hash_ref, f"v{i}_script"
            script_ref, script_len = "NULL", 0
        else:
            lines.append(c_array(f"v{i}_script", v.get("script_hex", "")))
            hash_ref = exp_hash = exp_script = "NULL"
            hash_len = 0
            script_ref = f"v{i}_script"
            script_len = len(bytes.fromhex(v.get("script_hex", "")))
            lines.append(f"static const unsigned char v{i}_dummy[] = {{0}};")
            if exp_hash == "NULL":
                exp_hash = f"v{i}_dummy"
            if exp_script == "NULL":
                exp_script = f"v{i}_dummy"
        if v["op"] == "encode":
            lines.append(f"static const unsigned char v{i}_dummy[] = {{0}};")
            exp_hash = exp_script = f"v{i}_dummy"
        network = -1 if v.get("network") is None else NETWORK_BYTE[v["network"]]
        ver = NETWORK_BYTE.get(exp.get("network"), network)
        addr = json.dumps(v.get("address", ""))
        exp_addr = json.dumps(exp.get("address", ""))
        entries.append(
            f'{{"{v["id"]}", {op}, {network}, {hash_ref}, {hash_len}, '
            f'{exp_hash}, {exp_script}, {script_ref}, {script_len}, '
            f'{addr}, {exp_addr}, {STATUS_C[exp["status"]]}, {ver}}}')
    lines.append("static const w6d_vector w6d_vectors[] = {")
    lines.append(",\n".join(entries))
    lines.append("};")
    lines.append(f"static const size_t W6D_VECTOR_COUNT = {len(entries)};")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def lane_js(consumer_dir: Path):
    esm = consumer_dir / "js/esm/consumer.mjs"
    if not esm.exists():
        esm = consumer_dir / "consumer.mjs"
    if not esm.exists():
        print(f"FAIL js-consumer-missing {esm}")
        return False
    node = shutil.which("node") or "node"
    code, out = run([node, str(HERE / "consumer_check.mjs"), str(esm),
                     str(HERE / "bridge_vectors.json")], cwd=ROOT)
    print(out, end="" if out.endswith("\n") else "\n")
    return code == 0 and "RESULT ok" in out


def lane_c(consumer_dir: Path):
    if os.name == "nt":
        print("FAIL c-lane-requires-linux-wsl (rerun check.py inside WSL)")
        return False
    consumer_dir = consumer_dir.resolve()  # worker paths must be absolute
    inc = consumer_dir / "c/include"
    lib = consumer_dir / "c/lib/libbendbsv.a"
    worker = consumer_dir / "c/libexec/bendbsv-worker"
    wworker = consumer_dir / "c/libexec/bendbsv-wallet-worker"
    for p in (inc / "bendbsv.h", lib, worker, wworker):
        if not p.exists():
            print(f"FAIL c-artifact-missing {p}")
            return False
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        write_vectors_header(td / "w6d_vectors.h")
        exe = td / "consumer_check"
        code, out = run(["clang", "-std=c99", "-Wall", "-Wextra", "-Werror",
                         "-I", str(td), "-I", str(inc),
                         str(HERE / "consumer_check.c"), str(lib), "-pthread", "-o", str(exe)])
        if code != 0:
            print(f"FAIL c-compile\n{out[-3000:]}")
            return False
        code, out = run([str(exe), str(worker), str(wworker)])
        print(out, end="" if out.endswith("\n") else "\n")
        return code == 0 and "RESULT ok" in out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lane", default="bend,altered,js,c")
    ap.add_argument("--fixtures", type=Path, default=HERE / "fixtures.jsonl")
    ap.add_argument("--consumer-dir", type=Path, default=ROOT / ".scratch/w6d-consumer")
    ap.add_argument("--altered-child", action="store_true",
                    help="internal: run only the bend lane (altered control)")
    args = ap.parse_args()
    if args.altered_child:
        lanes = ["bend"]
    else:
        lanes = [x.strip() for x in args.lane.split(",") if x.strip()]
    ok = True
    for lane in lanes:
        if lane == "bend":
            ok = lane_bend(args.fixtures) and ok
        elif lane == "altered":
            ok = lane_altered(args.fixtures) and ok
        elif lane == "js":
            ok = lane_js(args.consumer_dir) and ok
        elif lane == "c":
            ok = lane_c(args.consumer_dir) and ok
        else:
            print(f"FAIL unknown-lane {lane}")
            ok = False
    print("RESULT ok" if ok else "RESULT fail")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
