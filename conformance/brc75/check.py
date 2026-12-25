#!/usr/bin/env python3
"""BRC-75 (bsv-79e9.6) end-to-end verification across pinned spec, wordlist integrity, C, JS/Oracle, and Bend-bypass."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = ROOT / "ReferenceRepos/BRCs/key-derivation/0075.md"
PIN_SHA = "fdd0f883f019dbf4102ee8ff9694e5a6584c7f7db9ef81e87d6ae271a19bd871"
# Official BIP-39 English wordlist SHA-256 (2048 newline-joined words, trailing newline)
BIP39_EN_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def check_embedded_wordlist():
    src = (ROOT / "pkgs/protocols/hd.bend").read_text(encoding="utf-8")
    # Extract the 32 wordlist chunks wordlist_c00 .. wordlist_c31
    words = []
    for i in range(32):
        m = re.search(rf"def wordlist_c{i:02d}\(\) -> \+List<String>:\s*\[([^\]]+)\]", src, re.S)
        if not m:
            raise SystemExit(f"FAIL wordlist_c{i:02d} missing in pkgs/protocols/hd.bend")
        chunk = re.findall(r'"([a-z]+)"', m.group(1))
        if len(chunk) != 64:
            raise SystemExit(f"FAIL wordlist_c{i:02d} expected 64 words, got {len(chunk)}")
        words.extend(chunk)
    if len(words) != 2048 or len(set(words)) != 2048 or words[0] != "abandon" or words[-1] != "zoo":
        raise SystemExit(f"FAIL wordlist count/uniqueness/endpoints: len={len(words)} uniq={len(set(words))}")
    digest = hashlib.sha256(("\n".join(words) + "\n").encode("ascii")).hexdigest()
    if digest != BIP39_EN_SHA256:
        raise SystemExit(f"FAIL BIP-39 English wordlist SHA-256 mismatch: {digest} != {BIP39_EN_SHA256}")
    print(f"PASS bip39-wordlist-2048 sha256={digest[:16]}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest_json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    actual_sha = hashlib.sha256(PIN_PATH.read_bytes()).hexdigest()
    if actual_sha != PIN_SHA:
        raise SystemExit(f"FAIL pin-0075 expected={PIN_SHA} actual={actual_sha}")
    print("PASS pin-0075")

    check_embedded_wordlist()

    with tempfile.TemporaryDirectory(prefix="brc75-c-") as td:
        exe = Path(td) / "consumer_brc75"
        cc = run([
            "cc", "-std=c99", "-O2", "-Wall", "-Wextra",
            f"-I{build}/c/include",
            str(ROOT / "conformance/brc75/consumer_brc75.c"),
            str(build / "c/lib/libbendbsv.a"),
            "-o", str(exe),
        ])
        if cc.returncode != 0:
            raise SystemExit(f"FAIL compile consumer_brc75.c:\n{cc.stderr}")
        c_run = run([
            str(exe),
            str(build / "c/libexec/bendbsv-worker"),
            str(build / "c/libexec/bendbsv-wallet-worker"),
        ])
        if c_run.returncode != 0 or "C_BRC75_OK" not in c_run.stdout:
            raise SystemExit(f"FAIL consumer_brc75:\n{c_run.stdout}{c_run.stderr}")
        print(c_run.stdout.strip())

    pkg_dir = build / "js"
    js_run = run(["node", str(ROOT / "conformance/brc75/client.mjs"), str(pkg_dir)])
    if js_run.returncode != 0 or "JS_BRC75_OK" not in js_run.stdout:
        raise SystemExit(f"FAIL brc75 client.mjs:\n{js_run.stdout}{js_run.stderr}")
    print(js_run.stdout.strip())

    # Bend-bypass control: patch consumer.mjs brc75KeyFromMnemonic to ignore Bend failure
    with tempfile.TemporaryDirectory(prefix="brc75-bypass-") as td:
        pkg_copy = Path(td) / "js"
        shutil.copytree(pkg_dir, pkg_copy)
        cm = pkg_copy / "esm/consumer.mjs"
        orig = cm.read_text(encoding="utf-8")
        needle = "export function brc75KeyFromMnemonic("
        idx = orig.index(needle)
        sub_needle = "return r.ok ? { status: 'ok', privateKey: r.payload } : r.res;"
        pos = orig.index(sub_needle, idx)
        mutated = orig[:pos] + "return { status: 'ok', privateKey: new Uint8Array(32) };" + orig[pos + len(sub_needle):]
        cm.write_text(mutated, encoding="utf-8")
        ctrl = run(["node", str(ROOT / "conformance/brc75/client.mjs"), str(pkg_copy)])
        if ctrl.returncode == 0:
            raise SystemExit("FAIL control-bend-bypass-brc75: bypassed JS wrapper unexpectedly passed!")
        print("PASS control-bend-bypass-brc75")

    rev = manifest.get("revision", "unknown")
    print(f"BRC75_OK rev={rev} op11=yes lanes=Bend,C,JS,Oracle controls=bend-bypass-brc75")


if __name__ == "__main__":
    main()
