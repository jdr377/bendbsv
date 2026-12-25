#!/usr/bin/env python3
"""BRC-140 (bsv-79e9.7) end-to-end verification across pinned spec, C, JS/Oracle, and Bend-bypass."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0140.md"
PIN_SHA = "bc0140ee806eeeab5052f29c6b7ceaa9e26279d255dbdb685dde140d1831b9f8"


def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0140 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0140")

    with tempfile.TemporaryDirectory(prefix="brc140-c-") as td:
        exe = Path(td) / "consumer_brc140"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc140/consumer_brc140.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc140.c:\n{cc.stderr}")
        c_run = run([
            str(exe),
            str(build / "c/libexec/bendbsv-worker"),
            str(build / "c/libexec/bendbsv-wallet-worker"),
        ])
        if c_run.returncode != 0 or "C_BRC140_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc140:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc140/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC140_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc140 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # Bend-bypass control: patch reconstructRecoveryShares in disposable package copy to ignore Bend failure
    with tempfile.TemporaryDirectory(prefix="brc140-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        cm = pkg_copy / "esm/consumer.mjs"
        orig = cm.read_text(encoding="utf-8")
        needle = "export function reconstructRecoveryShares("
        idx = orig.index(needle)
        sub_needle = "return r.ok ? { status: 'ok', key: r.payload } : r.res;"
        sub_idx = orig.index(sub_needle, idx)
        patched = (
            orig[:sub_idx]
            + "return { status: 'ok', key: r.ok ? r.payload : new Uint8Array(32) };"
            + orig[sub_idx + len(sub_needle):]
        )
        cm.write_text(patched, encoding="utf-8", newline="\n")
        bp = run(["node", str(ROOT / "conformance/brc140/client.mjs"), str(pkg_copy)])
        if bp.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc140: bypassed client unexpectedly passed!")
        print("PASS control-bend-bypass-brc140")

    rev = manifest.get("revision", "unknown")
    print(f"BRC140_OK rev={rev} op11=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc140")


if __name__ == "__main__":
    main()
