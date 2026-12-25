#!/usr/bin/env python3
"""BRC-32 (bsv-79e9.5) end-to-end verification across pinned spec, C, JS/Oracle, and Bend-bypass control."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0032.md"
PIN_SHA = "c45ec48910a0fe5bc1fce73e964ad2e94a6475dfe9bc33168b82afa5bfe9e4fc"


def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0032 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0032")

    with tempfile.TemporaryDirectory(prefix="brc32-c-") as td:
        exe = Path(td) / "consumer_brc32"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc32/consumer_brc32.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc32.c:\n{cc.stderr}")
        c_run = run([
            str(exe),
            str(build / "c/libexec/bendbsv-worker"),
            str(build / "c/libexec/bendbsv-wallet-worker"),
        ])
        if c_run.returncode != 0 or "C_BRC32_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc32:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc32/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC32_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc32 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # Bend-bypass control: patch consumer.mjs hdDeriveChild to ignore Bend failure
    with tempfile.TemporaryDirectory(prefix="brc32-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        cm = pkg_copy / "esm/consumer.mjs"
        orig = cm.read_text(encoding="utf-8")
        needle = "export function hdDeriveChild("
        idx = orig.index(needle)
        sub_needle = "if (!r.ok) return r.res;"
        pos = orig.index(sub_needle, idx)
        mutated = orig[:pos] + "if (!r.ok) return { status: 'ok', key: 'xpub_forged' };" + orig[pos + len(sub_needle):]
        cm.write_text(mutated, encoding="utf-8")
        ctrl = run(["node", str(ROOT / "conformance/brc32/client.mjs"), str(pkg_copy)])
        if ctrl.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc32: bypassed JS wrapper unexpectedly passed!")
        print("PASS control-bend-bypass-brc32")

    rev = manifest.get("revision", "unknown")
    print(f"BRC32_OK rev={rev} op11=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc32")


if __name__ == "__main__":
    main()
