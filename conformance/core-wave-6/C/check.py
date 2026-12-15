#!/usr/bin/env python3
"""Wave-6 Track C checker (bsv-av1e.29, BRC-12 transaction frame).

Run from the repository root:  python -B conformance/core-wave-6/C/check.py
Optional: --legacy also runs the retained wire/raw conformance suite
(conformance/wire_runner.bend over conformance/fixtures/wire/fixtures.jsonl)
to show legacy raw decoding stayed green. --no-cjs skips the native C / JS
consumer drivers. No resource-limit overrides are passed anywhere; every
compile/run uses the repositories' bounded harness defaults.

Layers, kept separate:
  1. Frozen-oracle validation: vectors.json is recomputed with the
     independent Python oracle in gen_vectors.py (hashlib double-SHA256);
     any drift (including the deliberate altered-expectation control) fails.
  2. Bend contract runner (frame_contract_runner.bend) through
     scripts/conformance.py, native backend and ESM backend.
  3. Independent JS caller (consumer.mjs over the ESM frame_driver) and
     independent native C caller (worker.c over Bend-emitted C), compared
     byte-for-byte on status codes and payload envelopes.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCRATCH = ROOT / ".scratch"


def load_gen():
    spec = importlib.util.spec_from_file_location("w6c_gen", HERE / "gen_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def linux_path(p) -> str:
    s = str(p)
    if len(s) >= 2 and s[1] == ":":
        return "/mnt/" + s[0].lower() + s[2:].replace("\\", "/")
    return s.replace("\\", "/")


def validate_frozen(gen, doc):
    errors = []
    fresh = gen.build()
    if doc.get("pin", {}).get("sha256") != gen.PIN_SHA256:
        errors.append("pin sha256 mismatch")
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    entry = next((s for s in cov["standards"] if s["number"] == 12), None)
    if entry is None or entry["sha256"] != gen.PIN_SHA256:
        errors.append("brc-coverage.json BRC-12 pin disagree with oracle")
    pin_file = ROOT / gen.PIN_PATH
    if pin_file.exists():
        raw = pin_file.read_bytes()
        if gen.PIN_SHA256 not in {hashlib.sha256(raw).hexdigest(),
                                  hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()}:
            errors.append("pinned BRC-12 file hash mismatch")
    else:
        print("note: pinned BRC-12 file absent in this worktree (submodule not checked out); "
              "pin sha256 checked against planning/brc-coverage.json only")
    if doc.get("transactions") != fresh["transactions"]:
        errors.append("transactions section differs from independent recomputation")
    if doc.get("frames") != fresh["frames"]:
        errors.append("frames/header-offset section differs from independent recomputation")
    doc_cases = {c["id"]: c for c in doc.get("cases", [])}
    fresh_cases = {c["id"]: c for c in fresh["cases"]}
    if set(doc_cases) != set(fresh_cases):
        errors.append(f"case id sets differ: only-frozen={sorted(set(doc_cases)-set(fresh_cases))} "
                      f"only-fresh={sorted(set(fresh_cases)-set(doc_cases))}")
    for cid in sorted(set(doc_cases) & set(fresh_cases)):
        got, want = doc_cases[cid], fresh_cases[cid]
        for field in ("capability", "kind", "input_hex", "expected"):
            if got.get(field) != want.get(field):
                errors.append(f"{cid}: frozen {field}={got.get(field)!r} != oracle {want.get(field)!r}")
        if got.get("driver") != want.get("driver"):
            errors.append(f"{cid}: frozen driver envelope differs from oracle")
    return errors


def structural(gen, doc):
    errors = []
    cases = doc["cases"]
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        errors.append("duplicate case ids")
    for card in ("C01", "C02", "C03", "C04", "C05", "C06"):
        n = sum(1 for c in cases if c["card"] == card)
        if n < 5:
            errors.append(f"{card} has only {n} cases")
    kinds = {c["kind"] for c in cases}
    if not {"permitted", "forbidden", "boundary"} <= kinds:
        errors.append(f"missing neighbour kinds: {kinds}")
    for name, info in doc["frames"].items():
        data = bytes.fromhex(info["hex"])
        hdr = info["header"]
        if info["offsets"]["payload"][0] != 44 or len(data) < 44:
            errors.append(f"{name}: payload offset is not 44")
        rebuilt = (bytes.fromhex(hdr["magic"]) + bytes.fromhex(hdr["proto_be"])
                   + bytes([hdr["frame_version"], hdr["reserved"]])
                   + bytes.fromhex(hdr["txid_internal"])
                   + hdr["payload_len_be"].to_bytes(4, "big"))
        if data[:44] != rebuilt:
            errors.append(f"{name}: header bytes do not rebuild from pinned offset fields")
    return errors


def run_json(cmd, **kw):
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, **kw)
    return proc


def conformance_suite(label, runner, fixtures, backend, extra=()):
    report = SCRATCH / f"w6c-{label}-{backend}.json"
    cmd = [sys.executable, "-B", "scripts/conformance.py",
           "--runner", runner, "--fixtures", fixtures,
           "--backend", backend, "--report", str(report), *extra]
    print(f"== conformance ({label}, {backend}): {' '.join(cmd[3:])}")
    proc = run_json(cmd)
    data = None
    if report.exists():
        data = json.loads(report.read_text(encoding="utf-8"))
    if proc.returncode != 0 or not data or data.get("exit_code") != 0:
        print(proc.stdout[-4000:])
        print(proc.stderr[-2000:])
        raise SystemExit(f"FAIL conformance {label}/{backend} rc={proc.returncode} "
                         f"failures={data.get('failures') if data else 'no report'}")
    print(f"PASS {label}/{backend}: {data['pass']}/{data['fixtures']} fixtures "
          f"(backend={data['backend']}, cache_hit={data['cache_hit']})")
    return data


def prepare_driver_esm():
    runner = "conformance/core-wave-6/C/frame_driver.bend"
    proc = run_json([sys.executable, "-B", "scripts/conformance.py",
                     "--prepare-artifact", runner])
    if proc.returncode != 0:
        print(proc.stdout[-4000:], proc.stderr[-2000:])
        raise SystemExit("FAIL preparing frame_driver ESM artifact")
    plan = json.loads(proc.stdout)
    print(f"PASS frame_driver ESM prepared (cache_hit={plan['cache_hit']}, "
          f"source_sha256={plan['source_sha256'][:12]}...)")
    return plan["artifact"]


def js_driver(artifact, driver_cases):
    SCRATCH.mkdir(exist_ok=True)
    cases_file = SCRATCH / "w6c-js-cases.json"
    rows = [{"id": c["id"], "mode": c["driver"]["mode"], "hex": c["input_hex"]}
            for c in driver_cases]
    rows.append({"id": "c06-js-bad-byte", "mode": 0,
                 "bytes": [227, 225, 243, 232, 2, 191, 1, 0, 256]})
    cases_file.write_text(json.dumps(rows), encoding="utf-8")
    proc = run_json(["node", "conformance/core-wave-6/C/consumer.mjs",
                     str(artifact), str(cases_file)])
    if proc.returncode != 0:
        print(proc.stdout[-4000:], proc.stderr[-2000:])
        raise SystemExit("FAIL JS consumer driver crashed")
    out = {}
    for line in proc.stdout.splitlines():
        if "|" in line:
            cid, hx = line.split("|", 1)
            out[cid] = hx.strip()
    errors = []
    for c in driver_cases:
        if out.get(c["id"]) != c["driver"]["expected_hex"]:
            errors.append(f"JS {c['id']}: got {out.get(c['id'])} want {c['driver']['expected_hex']}")
    if out.get("c06-js-bad-byte") != "02":
        errors.append(f"JS bad-byte case: got {out.get('c06-js-bad-byte')} want 02 (bad-byte)")
    if errors:
        raise SystemExit("FAIL JS parity:\n" + "\n".join(errors[:10]))
    print(f"PASS JS consumer driver: {len(driver_cases)} frame cases + bad-byte, byte-identical replies")
    return out


def c_driver(driver_cases):
    outdir = SCRATCH / "w6c-cdriver"
    outdir.mkdir(parents=True, exist_ok=True)
    gen_c = linux_path(outdir / "frame_driver.generated.c")
    worker = linux_path(outdir / "worker.c")
    binary = linux_path(outdir / "frame_worker")
    bash = (
        f"export PATH=\"$HOME/.bend/bin:$PATH\"; mkdir -p '{linux_path(outdir)}' && "
        f"bend '{linux_path(HERE / 'frame_driver.bend')}' -o '{gen_c}' && "
        f"cp '{linux_path(HERE / 'worker.c')}' '{worker}' && "
        f"clang -std=c99 -O2 -pthread -I'{linux_path(outdir)}' '{worker}' -lm -ldl -o '{binary}'"
    )
    proc = run_json([sys.executable, "scripts/run_bounded.py", "--label", "w6c-c-build",
                     "--", "bash", "-c", bash])
    try:
        report = json.loads(proc.stdout)
        rc = report["exit_code"]
        detail = (report.get("stdout") or {}).get("tail", "") + (report.get("stderr") or {}).get("tail", "")
    except Exception:
        rc, detail = proc.returncode, proc.stdout + proc.stderr
    if rc != 0:
        print(detail[-4000:])
        raise SystemExit("FAIL native C build (bend emit + clang)")
    print("PASS native C build (Bend-emitted C + worker.c via clang, bounded harness)")
    out = {}
    errors = []
    for c in driver_cases:
        hexin = c["input_hex"] or "-"
        if sys.platform.startswith("win"):
            cmd = ["wsl.exe", "--", binary, str(c["driver"]["mode"]), hexin]
        else:
            cmd = [binary, str(c["driver"]["mode"]), hexin]
        proc = run_json(cmd)
        got = proc.stdout.strip()
        out[c["id"]] = got
        if proc.returncode != 0 or got != c["driver"]["expected_hex"]:
            errors.append(f"C {c['id']}: rc={proc.returncode} got={got!r} "
                          f"want={c['driver']['expected_hex']}")
    if errors:
        raise SystemExit("FAIL C parity:\n" + "\n".join(errors[:10]))
    print(f"PASS native C consumer driver: {len(driver_cases)} frame cases, byte-identical replies")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-cjs", action="store_true", help="skip JS/C consumer drivers")
    ap.add_argument("--legacy", action="store_true",
                    help="also run the retained wire conformance suite (legacy raw decoding)")
    ap.add_argument("--contract-backends", default="native,esm",
                    help="comma list: native,esm (default both)")
    args = ap.parse_args()

    gen = load_gen()
    doc = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
    errors = validate_frozen(gen, doc) + structural(gen, doc)
    # Altered-expectation control: mutating a frozen expectation must be
    # detected by the oracle comparison above.
    mutated = copy.deepcopy(doc)
    for c in mutated["cases"]:
        if c["kind"] == "permitted":
            c["expected"] = c["expected"][:-1] + ("0" if c["expected"][-1] != "0" else "1")
            break
    if not validate_frozen(gen, mutated):
        errors.append("altered-expectation control was NOT detected")
    else:
        print("PASS altered-expectation control detected by independent oracle")
    if errors:
        raise SystemExit("FAIL frozen oracle validation:\n" + "\n".join(errors[:20]))
    counts = {}
    for c in doc["cases"]:
        counts[c["card"]] = counts.get(c["card"], 0) + 1
    print(f"PASS frozen vectors ({len(doc['cases'])} cases, per-card {counts})")

    runner = "conformance/core-wave-6/C/frame_contract_runner.bend"
    fixtures = "conformance/core-wave-6/C/fixtures.jsonl"
    for backend in [b.strip() for b in args.contract_backends.split(",") if b.strip()]:
        extra = ["--esm-line-driver"] if backend == "esm" else []
        conformance_suite("frame", runner, fixtures, backend, extra)

    if not args.no_cjs:
        driver_cases = [c for c in doc["cases"] if "driver" in c]
        artifact = prepare_driver_esm()
        js_out = js_driver(artifact, driver_cases)
        c_out = c_driver(driver_cases)
        if js_out != {k: v for k, v in c_out.items()}:
            for c in driver_cases:
                if js_out.get(c["id"]) != c_out.get(c["id"]):
                    raise SystemExit(f"FAIL JS/C divergence on {c['id']}")
        print("PASS JS == C replies on every driver case (status bytes + payloads)")
        # Round-trip chain across callers: JS-encoded frame, fed to the C
        # caller as a decode input, must give the JS decode envelope whose
        # payload slice is the original raw tx1.
        encoded = js_out["c05-encode-tx1"][2:]
        by_id = {c["id"]: c for c in doc["cases"]}
        if encoded != bytes.fromhex(by_id["c01-frame-tx1-exact"]["input_hex"]).hex():
            raise SystemExit("FAIL JS encode(tx1) != independently framed tx1")
        c_dec = c_out["c01-frame-tx1-exact"]
        payload_hex = c_dec[2 + 64 + 16:]
        if payload_hex != doc["transactions"]["tx1"]["raw_hex"]:
            raise SystemExit("FAIL C decode payload slice != original tx1 bytes")
        print("PASS round-trip: JS encode -> independently pinned frame -> C decode payload == tx1")

    if args.legacy:
        conformance_suite("wire-legacy", "conformance/wire_runner.bend",
                          "conformance/fixtures/wire/fixtures.jsonl", "auto")
    print("RESULT ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
