#!/usr/bin/env python3
"""
scripts/contract_check_cache.py -- fail-closed content-hashed runner for
retained contract fixture check scripts (verify.ps1 Invoke-ContractFixtureCheck).

Only scripts explicitly listed in MANIFEST with their complete input closure
(exact fixture files + full transitive Bend source closures + runtime versions
+ harness scripts + required output marker) are eligible for caching. Any
unlisted script, missing file, unknown toolchain, corrupted cache receipt,
`--fresh`, or `BSV_FRESH_FIXTURES=1` fails closed and executes live.
Failing runs are never cached.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import conformance  # noqa: E402

SCHEMA_VERSION = 1
CACHE_DIR = REPO / ".scratch" / "contract-check-cache"

# Complete, explicit input closures for every Invoke-ContractFixtureCheck script.
MANIFEST: dict[str, dict] = {
    "conformance/fixtures/timed-reveal/check.py": {
        "files": ["LAWS.bend", "PROOF.bend"],
        "bend_roots": [
            "pkgs/protocols/timed_reveal.bend",
            "pkgs/protocols/common.bend",
            "conformance/fixtures/timed-reveal/vectors.bend",
        ],
    },
    "conformance/fixtures/app-provenance/check.py": {
        "files": ["LAWS.bend", "PROOF.bend"],
        "bend_roots": [
            "conformance/fixtures/app-provenance/runner.bend",
            "conformance/fixtures/app-provenance/cases.bend",
            "pkgs/protocols/app_provenance.bend",
            "pkgs/protocols/common.bend",
        ],
    },
    "conformance/fixtures/commands/check.py": {
        "files": [],
        "bend_roots": ["conformance/fixtures/commands/run.bend"],
        "js_runtime": "bun_or_node",
    },
    "conformance/fixtures/media/check_laws.py": {
        "files": ["LAWS.bend", "PROOF.bend"],
        "bend_roots": [
            "pkgs/protocols/media.bend",
            "pkgs/protocols/common.bend",
            "pkgs/primitives/u64.bend",
            "conformance/fixtures/media/vectors.bend",
        ],
    },
    "conformance/fixtures/basic/check.py": {
        "files": [
            "LAWS.bend",
            "PROOF.bend",
            "conformance/fixtures/basic/expected.json",
        ],
        "bend_roots": [
            "conformance/fixtures/basic/runner.bend",
            "conformance/fixtures/basic/cases.bend",
            "pkgs/protocols/basic.bend",
        ],
        "js_runtime": "node_or_win_node",
    },
    "conformance/check_identity_batch.py": {
        "files": [
            "conformance/fixtures/identity-tokens/identity_tokens_batch.txt",
            "conformance/fixtures/proof-tokens/proof_tokens_batch.txt",
            "conformance/fixtures/onboarding/onboarding_batch.txt",
            "conformance/fixtures/token-markets/token_markets_batch.txt",
            "conformance/fixtures/licensed-content/licensed_content_batch.txt",
        ],
        "bend_roots": [
            "conformance/identity_tokens_runner.bend",
            "conformance/proof_tokens_runner.bend",
            "conformance/onboarding_runner.bend",
            "conformance/token_markets_runner.bend",
            "conformance/licensed_content_runner.bend",
        ],
    },
    "conformance/check_cat_batch.py": {
        "files": [
            "conformance/fixtures/state-machines/state_machines_batch.txt",
            "conformance/fixtures/documents/documents_batch.txt",
            "conformance/fixtures/app-compute/app_compute_batch.txt",
        ],
        "bend_roots": [
            "conformance/state_machines_runner.bend",
            "conformance/documents_runner.bend",
            "conformance/app_compute_runner.bend",
        ],
    },
    "conformance/fixtures/overlay-transitions/check.py": {
        "files": ["LAWS.bend", "PROOF.bend"],
        "bend_roots": [
            "pkgs/protocols/overlay_validate.bend",
            "pkgs/protocols/common.bend",
        ],
    },
    "conformance/fixtures/ordinal-provenance/check.py": {
        "files": ["conformance/fixtures/ordinal-provenance/runtime_fixtures.jsonl"],
        "bend_roots": ["conformance/ordinal_runtime_runner.bend"],
    },
}


def _runtime_version(mode: str | None) -> str | None:
    if mode is None:
        return None
    if mode == "bun_or_node":
        exe = shutil.which("bun") or shutil.which("node") or str(Path.home() / ".bun/bin/bun")
    elif mode == "node_or_win_node":
        exe = shutil.which("node") or shutil.which("node.exe")
    else:
        return "unknown"
    if not exe:
        return "unknown"
    try:
        proc = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            return "unknown"
        ver = (proc.stdout or proc.stderr or "").strip().splitlines()[0]
        return f"{Path(exe).name}:{ver}" if ver else "unknown"
    except Exception:
        return "unknown"


def compute_key(script_rel: str, marker: str) -> tuple[str | None, dict]:
    spec = MANIFEST.get(script_rel)
    if spec is None:
        return None, {}

    toolchain = conformance.bend_version()
    if not toolchain or toolchain == "unknown":
        return None, {}

    js_ver = _runtime_version(spec.get("js_runtime"))
    if spec.get("js_runtime") is not None and (not js_ver or js_ver == "unknown"):
        return None, {}

    file_hashes: dict[str, str] = {}
    base_files = [
        "scripts/contract_check_cache.py",
        "scripts/conformance.py",
        "scripts/run_bounded.py",
        script_rel,
        *spec.get("files", []),
    ]
    for rel in sorted(set(base_files)):
        p = REPO / rel
        if not p.is_file():
            return None, {}
        file_hashes[rel] = conformance._file_sha256(p)

    bend_hashes: dict[str, str] = {}
    for rel in sorted(set(spec.get("bend_roots", []))):
        p = REPO / rel
        if not p.is_file():
            return None, {}
        try:
            bend_hashes[rel] = conformance.source_fingerprint(p)
        except conformance.HarnessError:
            return None, {}

    payload = {
        "schema": SCHEMA_VERSION,
        "script": script_rel,
        "marker": marker,
        "toolchain": toolchain,
        "js_runtime": js_ver,
        "python_version": sys.version.split()[0],
        "platform": f"{sys.platform}/{platform.machine()}",
        "files": file_hashes,
        "bend_roots": bend_hashes,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest(), payload


def load_cached(key: str, script_rel: str, marker: str, cache_dir: Path = CACHE_DIR) -> str | None:
    receipt = cache_dir / f"{key}.json"
    if not receipt.is_file():
        return None
    try:
        data = json.loads(receipt.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if (
        data.get("schema") != SCHEMA_VERSION
        or data.get("key") != key
        or data.get("script") != script_rel
        or data.get("marker") != marker
        or data.get("exit_code") != 0
        or not isinstance(data.get("output"), str)
    ):
        return None
    if marker and re.search(marker, data["output"], re.MULTILINE) is None:
        return None
    return data["output"]


def save_cached(key: str, script_rel: str, marker: str, manifest: dict,
                output: str, cache_dir: Path = CACHE_DIR) -> None:
    conformance._atomic_write_json(
        cache_dir / f"{key}.json",
        {
            "schema": SCHEMA_VERSION,
            "key": key,
            "script": script_rel,
            "marker": marker,
            "exit_code": 0,
            "manifest": manifest,
            "output": output,
        },
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Fail-closed cache wrapper for contract fixture scripts.")
    ap.add_argument("script", help="Repo-relative POSIX path to the check script")
    ap.add_argument("--marker", default="", help="Required regex success marker")
    ap.add_argument("--fresh", action="store_true", help="Bypass cache and run live")
    ap.add_argument("--cache-dir", type=Path, default=CACHE_DIR, help="Cache directory")
    args = ap.parse_args()

    script_rel = args.script.replace("\\", "/")
    fresh = args.fresh or os.environ.get("BSV_FRESH_FIXTURES") == "1"

    key, manifest = compute_key(script_rel, args.marker)
    if key and not fresh:
        cached_output = load_cached(key, script_rel, args.marker, cache_dir=args.cache_dir)
        if cached_output is not None:
            print(f"[contract-cache HIT {key[:12]}]", flush=True)
            print(cached_output, flush=True)
            return 0

    proc = subprocess.run(
        [sys.executable, script_rel],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    combined = ((proc.stdout or "") + ("\n" if proc.stdout and proc.stderr else "") + (proc.stderr or "")).strip()
    if combined:
        print(combined, flush=True)

    marker_ok = (not args.marker) or (re.search(args.marker, combined, re.MULTILINE) is not None)
    if proc.returncode == 0 and marker_ok and key is not None:
        save_cached(key, script_rel, args.marker, manifest, combined, cache_dir=args.cache_dir)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
