#!/usr/bin/env python3
"""BRC-39 (bsv-79e9.11) end-to-end verification across pinned spec, C, JS/Oracle, and Bend-bypass."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/outpoints/0039.md"
PIN_SHA = "2461f3047e7a87ef211fb57e8b94ebcb746d43ce56e8949af9d5fa5811217420"


def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0039 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0039")

    with tempfile.TemporaryDirectory(prefix="brc39-c-") as td:
        exe = Path(td) / "consumer_brc39"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc39/consumer_brc39.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc39.c:\n{cc.stderr}")
        c_run = run([str(exe), str(build / "c/libexec/bendbsv-worker")])
        if c_run.returncode != 0 or "C_BRC39_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc39:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc39/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC39_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc39 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # Bend-bypass control: patch brc39ParseHeader to bypass Bend §11.1 validation
    with tempfile.TemporaryDirectory(prefix="brc39-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        cm = pkg_copy / "esm/consumer.mjs"
        orig = cm.read_text(encoding="utf-8")
        needle = "export function brc39ParseHeader("
        idx = orig.index(needle)
        sub_needle = "if (!r.ok) return r.res;"
        sub_idx = orig.index(sub_needle, idx)
        patched = orig[:sub_idx] + "if (!r.ok) return { status: 'ok', header: {} };" + orig[sub_idx + len(sub_needle):]
        cm.write_text(patched, encoding="utf-8", newline="\n")
        bp = run(["node", str(ROOT / "conformance/brc39/client.mjs"), str(pkg_copy)])
        if bp.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc39: bypassed client unexpectedly passed!")
        print("PASS control-bend-bypass-brc39")

    rev = manifest.get("revision", "unknown")
    print(f"BRC39_OK rev={rev} op79=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc39")


if __name__ == "__main__":
    main()
