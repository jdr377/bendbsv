#!/usr/bin/env python3
"""BRC-154 (bsv-79e9.9) end-to-end verification across pinned spec, C, JS/Oracle, and Bend-bypass."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/wallet/0154.md"
PIN_SHA = "16f2569886d3b6c7b0faaeea0fa5c527d4b5e85e0978aa09195143b66e7156c5"


def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0154 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0154")

    with tempfile.TemporaryDirectory(prefix="brc154-c-") as td:
        exe = Path(td) / "consumer_brc154"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc154/consumer_brc154.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc154.c:\n{cc.stderr}")
        c_run = run([str(exe), str(build / "c/libexec/bendbsv-worker")])
        if c_run.returncode != 0 or "C_BRC154_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc154:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc154/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC154_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc154 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # Bend-bypass control: patch vault154CheckInfo to ignore Bend policy denial
    with tempfile.TemporaryDirectory(prefix="brc154-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        cm = pkg_copy / "esm/consumer.mjs"
        orig = cm.read_text(encoding="utf-8")
        needle = "export function vault154CheckInfo("
        idx = orig.index(needle)
        sub_needle = "return r.ok ? { status: 'ok' } : r.res;"
        sub_idx = orig.index(sub_needle, idx)
        patched = orig[:sub_idx] + "return { status: 'ok' };" + orig[sub_idx + len(sub_needle):]
        cm.write_text(patched, encoding="utf-8", newline="\n")
        bp = run(["node", str(ROOT / "conformance/brc154/client.mjs"), str(pkg_copy)])
        if bp.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc154: bypassed client unexpectedly passed!")
        print("PASS control-bend-bypass-brc154")

    rev = manifest.get("revision", "unknown")
    print(f"BRC154_OK rev={rev} op78=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc154")


if __name__ == "__main__":
    main()
