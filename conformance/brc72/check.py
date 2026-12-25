#!/usr/bin/env python3
"""BRC-72 (bsv-79e9.2) end-to-end verification across pinned spec, C, JS, and Bend-bypass control."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0072.md"
PIN_SHA = "5f40845de0b05abc231eca86ac8434617646516e7f591e52f6b2c7871348c9b0"

def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    # 1. Verify pinned spec hash
    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0072 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0072")

    # 2. Compile and run independent C99 caller against libbendbsv.a
    with tempfile.TemporaryDirectory(prefix="brc72-c-") as td:
        exe = Path(td) / "consumer_brc72"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc72/consumer_brc72.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc72.c:\n{cc.stderr}")
        c_run = run([
            str(exe),
            str(build / "c/libexec/bendbsv-worker"),
            str(build / "c/libexec/bendbsv-wallet-worker"),
        ])
        if c_run.returncode != 0 or "C_BRC72_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc72:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    # 3. Run independent JS caller + node:crypto oracle
    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc72/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC72_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc72 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # 4. Bend-bypass control: patch wallet_brc69.mjs encryptCounterpartyPayload72 to skip Bend error check
    with tempfile.TemporaryDirectory(prefix="brc72-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        w69 = pkg_copy / "esm/wallet_brc69.mjs"
        orig = w69.read_text(encoding="utf-8")
        needle = "Uint8Array.of(5), priv, cp, ver, rtime, ivL,"
        if needle not in orig:
            raise SystemExit("FAIL control-setup: needle not found in wallet_brc69.mjs")
        idx = orig.index(needle)
        sub_needle = "if (!r.ok) return r.res;"
        pos = orig.index(sub_needle, idx)
        mutated = orig[:pos] + "if (!r.ok) return { status: 'ok', type: 'counterparty-revelation', prover: '', verifier: '', counterparty: '', revelationTime: '', encryptedLinkage: new Uint8Array() };" + orig[pos + len(sub_needle):]
        w69.write_text(mutated, encoding="utf-8")
        ctrl = run(["node", str(ROOT / "conformance/brc72/client.mjs"), str(pkg_copy)])
        if ctrl.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc72: bypassed JS wrapper unexpectedly passed!")
        print("PASS control-bend-bypass-brc72")

    rev = manifest.get("revision", "unknown")
    print(f"BRC72_OK rev={rev} op76=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc72")

if __name__ == "__main__":
    main()
