#!/usr/bin/env python3
"""BRC-157 (bsv-79e9.8) end-to-end verification across pinned spec, C, JS/Oracle, and Bend-bypass."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0157.md"
PIN_SHA = "72a519f7df9428f5ebc68a689478d28435659a90474c5c6be967ce1e13f6715c"


def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0157 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0157")

    with tempfile.TemporaryDirectory(prefix="brc157-c-") as td:
        exe = Path(td) / "consumer_brc157"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc157/consumer_brc157.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc157.c:\n{cc.stderr}")
        c_run = run([
            str(exe),
            str(build / "c/libexec/bendbsv-worker"),
            str(build / "c/libexec/bendbsv-wallet-worker"),
        ])
        if c_run.returncode != 0 or "C_BRC157_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc157:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc157/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC157_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc157 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # Bend-bypass control: route brc157SeedFromMnemonic to ungated sub-op 4 (skipping Recovery.import_mnemonic)
    with tempfile.TemporaryDirectory(prefix="brc157-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        cm = pkg_copy / "esm/consumer.mjs"
        orig = cm.read_text(encoding="utf-8")
        old = "export function brc157SeedFromMnemonic(mnemonic, passphrase = new Uint8Array(0)) {\n  return mnemonicSeed(6, mnemonic, passphrase);\n}"
        new = "export function brc157SeedFromMnemonic(mnemonic, passphrase = new Uint8Array(0)) {\n  return mnemonicSeed(4, mnemonic, passphrase);\n}"
        if orig.count(old) != 1:
            raise SystemExit("FAIL control-bend-bypass-brc157: anchor not unique")
        cm.write_text(orig.replace(old, new, 1), encoding="utf-8", newline="\n")
        bp = run(["node", str(ROOT / "conformance/brc157/client.mjs"), str(pkg_copy)])
        if bp.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc157: bypassed client unexpectedly passed!")
        print("PASS control-bend-bypass-brc157")

    rev = manifest.get("revision", "unknown")
    print(f"BRC157_OK rev={rev} op11=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc157")


if __name__ == "__main__":
    main()
