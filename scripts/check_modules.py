#!/usr/bin/env python3
"""
scripts/check_modules.py -- content-hashed, fail-closed Bend module type-checker.

Replaces the uncached per-file `bend <mod> --check-only` loop in verify.ps1
stage [2/7]. For every `.bend` file under `pkgs/` (or explicit `--paths`),
computes a full cryptographic closure key over:
  - the module and EVERY transitive Bend import (`conformance.source_fingerprint`),
  - the Bend toolchain version (`conformance.bend_version()`, fail-closed if unknown),
  - this checker script and `scripts/conformance.py`.

A module is skipped ONLY if `.scratch/module-check-cache.json` holds a valid
passing receipt (`exit_code == 0`, `marker_ok == True`) whose exact closure key
matches the current working tree and `--fresh` / `BSV_FRESH_MODULES=1` is not set.
Any missing import, unknown toolchain, corrupted cache, or failing module fails
closed. Never writes a failing module into the cache.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import conformance  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_CACHE = REPO / ".scratch" / "module-check-cache.json"


def _checker_fingerprint() -> str:
    h = hashlib.sha256()
    for p in (Path(__file__).resolve(), SCRIPTS_DIR / "conformance.py"):
        h.update(p.name.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def _entry_key(rel_posix: str, source_sha256: str, toolchain: str, checker_sha256: str) -> str:
    payload = {
        "schema": SCHEMA_VERSION,
        "module": rel_posix,
        "source_sha256": source_sha256,
        "toolchain": toolchain,
        "checker_sha256": checker_sha256,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _load_cache(path: Path) -> dict[str, dict]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    if not isinstance(data, dict) or data.get("schema") != SCHEMA_VERSION:
        return {}
    entries = data.get("entries")
    if not isinstance(entries, dict):
        return {}
    return {k: v for k, v in entries.items() if isinstance(k, str) and isinstance(v, dict)}


def _save_cache(path: Path, entries: dict[str, dict], toolchain: str, checker_sha256: str) -> None:
    payload = {
        "schema": SCHEMA_VERSION,
        "toolchain": toolchain,
        "checker_sha256": checker_sha256,
        "entries": dict(sorted(entries.items())),
    }
    conformance._atomic_write_json(path, payload)


def _is_valid_hit(entry: dict | None, expected_key: str, source_sha256: str, toolchain: str) -> bool:
    if not isinstance(entry, dict):
        return False
    return (
        entry.get("schema") == SCHEMA_VERSION
        and entry.get("entry_key") == expected_key
        and entry.get("source_sha256") == source_sha256
        and entry.get("toolchain") == toolchain
        and entry.get("exit_code") == 0
        and entry.get("marker_ok") is True
    )


def _run_bend_check(mod_path: Path) -> tuple[int, str]:
    if os.name == "nt":
        wsl_mod = conformance.wsl_path(mod_path)
        cmd = [
            *conformance._wsl_prefix(),
            "--",
            "bash",
            "-c",
            'export PATH="$HOME/.bend/bin:/usr/local/bin:/usr/bin:/bin"; bend "$1" --check-only',
            "_",
            wsl_mod,
        ]
    else:
        cmd = [conformance.bend_command(), str(mod_path), "--check-only"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    combined = ((proc.stdout or "") + ("\n" if proc.stdout and proc.stderr else "") + (proc.stderr or "")).strip()
    return proc.returncode, combined


def _rel_key(mod_path: Path) -> str:
    resolved = mod_path.resolve()
    try:
        return resolved.relative_to(REPO.resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()


def main() -> int:
    ap = argparse.ArgumentParser(description="Content-hashed Bend module type-checker.")
    ap.add_argument("--root", type=Path, default=REPO / "pkgs",
                    help="Root directory to recursively scan for *.bend modules (default: pkgs)")
    ap.add_argument("--paths", type=Path, nargs="+", default=None,
                    help="Explicit list of .bend files to check instead of scanning --root")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE,
                    help="Cache JSON file path (default: .scratch/module-check-cache.json)")
    ap.add_argument("--fresh", action="store_true",
                    help="Ignore cached module receipts and re-check every module live")
    ap.add_argument("--quiet-hits", action="store_true",
                    help="Do not print individual cached module lines")
    args = ap.parse_args()

    fresh = args.fresh or os.environ.get("BSV_FRESH_MODULES") == "1"
    toolchain = conformance.bend_version()
    if not toolchain or toolchain == "unknown":
        print("FAILED: unable to determine Bend toolchain version; refusing to check or cache.", file=sys.stderr)
        return 2

    if args.paths is not None:
        modules = [p.resolve() for p in args.paths]
        full_scan = False
    else:
        root = args.root.resolve()
        if not root.is_dir():
            print(f"FAILED: module root directory not found: {root}", file=sys.stderr)
            return 2
        modules = sorted(root.rglob("*.bend"), key=lambda p: p.as_posix())
        full_scan = True

    if not modules:
        print("FAILED: no .bend modules found to check.", file=sys.stderr)
        return 2

    checker_sha = _checker_fingerprint()
    cache_entries = _load_cache(args.cache)
    if full_scan:
        active_keys = {_rel_key(m) for m in modules}
        cache_entries = {k: v for k, v in cache_entries.items() if k in active_keys}

    t0 = time.perf_counter()
    checked = 0
    cached = 0
    failed = 0
    dirty_since_save = 0

    for mod in modules:
        rel = _rel_key(mod)
        try:
            src_fp = conformance.source_fingerprint(mod)
        except conformance.HarnessError as exc:
            print(f"Checking {rel}... [FAIL] ({exc})", flush=True)
            failed += 1
            continue

        ekey = _entry_key(rel, src_fp, toolchain, checker_sha)
        if not fresh and _is_valid_hit(cache_entries.get(rel), ekey, src_fp, toolchain):
            cached += 1
            if not args.quiet_hits:
                print(f"Checking {rel}... [CACHED]", flush=True)
            continue

        print(f"Checking {rel}...", end="", flush=True)
        rc, output = _run_bend_check(mod)
        marker_ok = ("ALL PROOFS CHECK" in output) and ("SOME PROOFS FAIL" not in output)
        if rc == 0 and marker_ok:
            print(" [PASS]", flush=True)
            checked += 1
            cache_entries[rel] = {
                "schema": SCHEMA_VERSION,
                "entry_key": ekey,
                "source_sha256": src_fp,
                "toolchain": toolchain,
                "exit_code": 0,
                "marker_ok": True,
            }
            dirty_since_save += 1
            if dirty_since_save >= 10:
                _save_cache(args.cache, cache_entries, toolchain, checker_sha)
                dirty_since_save = 0
        else:
            print(" [FAIL]", flush=True)
            if rc != 0:
                print(f"  child process exited with code {rc}", flush=True)
            if not marker_ok:
                print("  expected success marker not found: ALL PROOFS CHECK", flush=True)
            if output:
                print(output, flush=True)
            cache_entries.pop(rel, None)
            failed += 1

    if dirty_since_save > 0 or (full_scan and failed == 0):
        _save_cache(args.cache, cache_entries, toolchain, checker_sha)

    elapsed = time.perf_counter() - t0
    total = len(modules)
    print(
        f"modules: total={total} checked={checked} cached={cached} failed={failed} "
        f"toolchain={toolchain!r} wall={elapsed:.2f}s",
        flush=True,
    )
    if failed > 0 or (checked + cached) != total:
        print(f"FAILED: {failed} module(s) failed type check.", file=sys.stderr)
        return 1

    print("ALL_MODULES_CHECK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
