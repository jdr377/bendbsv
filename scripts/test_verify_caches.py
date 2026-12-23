#!/usr/bin/env python3
"""
scripts/test_verify_caches.py -- adversarial integrity test suite for the
verify.ps1 content-hashed caches:
  1. scripts/check_modules.py (Cache A: module type-checking)
  2. scripts/conformance.py (Cache B: conformance fixture execution + batch prepare)
  3. scripts/contract_check_cache.py (Cache D: contract fixture check scripts)
  4. conformance/check_receipts_and_positions.mjs (Cache C: syntax + batch prepare)

Proves cache hit on unchanged inputs, cache MISS + failure on 1-byte mutations
of transitive Bend imports or fixture expectations, fail-closed re-execution on
tampered/corrupted cache JSON, bypass under --fresh / BSV_FRESH_FIXTURES=1, and
that failing runs are never cached.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO / "scripts"
SCRATCH = REPO / ".scratch"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import conformance  # noqa: E402
import contract_check_cache  # noqa: E402


def _run_py(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run([sys.executable, "-B", *args], cwd=REPO, capture_output=True, text=True, env=merged)


def _run_wsl_py(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    if os.name != "nt":
        return _run_py(args, env=env)
    wsl_repo = conformance.wsl_path(REPO)
    cmd = [*conformance._wsl_prefix(), "--cd", wsl_repo, "-e", "python3", "-B", *args]
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, env=merged)


def test_module_cache(tmp: Path) -> None:
    print("[1/4] Testing scripts/check_modules.py (Cache A)...", flush=True)
    dep = tmp / "dep.bend"
    main_mod = tmp / "main.bend"
    cache_file = tmp / "module-cache.json"

    dep_good = "import Base\n\ndef id_nat(x: Nat) -> Nat:\n  x\n\ndef dep_ok() -> {0n == 0n : Nat}:\n  {==}\n"
    dep_bad = "import Base\n\ndef id_nat(x: Nat) -> Nat:\n  x\n\ndef dep_ok() -> {0n == 1n : Nat}:\n  {==}\n"
    main_src = (
        "import Base\n"
        "import ./dep.bend as Dep\n\n"
        "def main_ok() -> {Dep.id_nat(0n) == 0n : Nat}:\n"
        "  {==}\n"
    )
    dep.write_text(dep_good, encoding="utf-8", newline="\n")
    main_mod.write_text(main_src, encoding="utf-8", newline="\n")

    w_main = conformance.wsl_path(main_mod)
    w_cache = conformance.wsl_path(cache_file)

    # Cold run
    r1 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r1.returncode == 0 and "ALL_MODULES_CHECK" in r1.stdout, f"cold run failed:\n{r1.stdout}\n{r1.stderr}"
    assert "checked=1 cached=0 failed=0" in r1.stdout, f"expected cold check:\n{r1.stdout}"

    # Warm repeat run -> cache hit
    r2 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r2.returncode == 0 and "ALL_MODULES_CHECK" in r2.stdout, f"warm run failed:\n{r2.stdout}\n{r2.stderr}"
    assert "checked=0 cached=1 failed=0" in r2.stdout, f"expected cache hit:\n{r2.stdout}"

    # --fresh bypasses cache
    r3 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache, "--fresh"])
    assert r3.returncode == 0 and "checked=1 cached=0 failed=0" in r3.stdout, f"expected --fresh bypass:\n{r3.stdout}"

    # Mutate TRANSITIVE dependency dep.bend ONLY (main.bend untouched!) -> MUST miss cache and FAIL!
    dep.write_text(dep_bad, encoding="utf-8", newline="\n")
    r4 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r4.returncode != 0 and "ALL_MODULES_CHECK" not in r4.stdout, (
        f"CRITICAL: transitive dependency break was NOT caught!\n{r4.stdout}\n{r4.stderr}"
    )
    assert "cached=0 failed=1" in r4.stdout, f"expected live failure:\n{r4.stdout}"

    # Second run while dep.bend is STILL broken -> MUST NOT have cached the failure!
    r4b = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r4b.returncode != 0 and "cached=0 failed=1" in r4b.stdout, (
        f"CRITICAL: failing run was cached or skipped!\n{r4b.stdout}\n{r4b.stderr}"
    )

    # New valid edit to dep.bend -> must miss cache, check live, and pass
    dep_good2 = "import Base\n\ndef id_nat(x: Nat) -> Nat:\n  x\n\ndef dep_ok() -> {1n == 1n : Nat}:\n  {==}\n"
    dep.write_text(dep_good2, encoding="utf-8", newline="\n")
    r5 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r5.returncode == 0 and "checked=1 cached=0 failed=0" in r5.stdout, f"expected live check on new valid dep:\n{r5.stdout}"

    # Corrupt cache JSON -> fail closed to live re-check
    cache_file.write_text("{corrupt json", encoding="utf-8")
    r6 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r6.returncode == 0 and "checked=1 cached=0 failed=0" in r6.stdout, f"corrupt cache did not fail closed:\n{r6.stdout}"

    # Tamper with stored exit_code in cache JSON -> fail closed to live re-check
    data = json.loads(cache_file.read_text(encoding="utf-8"))
    for v in data["entries"].values():
        v["marker_ok"] = False
    cache_file.write_text(json.dumps(data), encoding="utf-8")
    r7 = _run_wsl_py(["scripts/check_modules.py", "--paths", w_main, "--cache", w_cache])
    assert r7.returncode == 0 and "checked=1 cached=0 failed=0" in r7.stdout, f"tampered marker_ok did not fail closed:\n{r7.stdout}"
    print("  PASS: module cache (cold/warm/fresh/transitive-mutation/corrupt/tamper)", flush=True)


def test_conformance_exec_cache(tmp: Path) -> None:
    print("[2/4] Testing scripts/conformance.py execution cache (Cache B)...", flush=True)
    fixtures = REPO / "conformance" / "fixtures" / "fixtures.jsonl"
    report_path = tmp / "conf-report.json"

    # Cold run via --fresh-fixtures (forces live run + populates cache)
    r1 = _run_py([
        "scripts/conformance.py",
        "--fixtures", str(fixtures),
        "--report", str(report_path),
        "--fresh-fixtures",
    ])
    assert r1.returncode == 0, f"cold conformance run failed:\n{r1.stdout}\n{r1.stderr}"
    rep1 = json.loads(report_path.read_text(encoding="utf-8"))
    assert rep1["exec_cache_hit"] is False and rep1["fail_count"] == 0, f"unexpected cold report: {rep1}"
    key = rep1["exec_cache_key"]
    assert isinstance(key, str) and len(key) == 64

    # Warm repeat run -> cache hit
    r2 = _run_py([
        "scripts/conformance.py",
        "--fixtures", str(fixtures),
        "--report", str(report_path),
    ])
    assert r2.returncode == 0, f"warm conformance run failed:\n{r2.stdout}\n{r2.stderr}"
    rep2 = json.loads(report_path.read_text(encoding="utf-8"))
    assert rep2["exec_cache_hit"] is True and rep2["run_seconds"] == 0.0, f"expected cache hit: {rep2}"
    assert rep2["fixture_ids"] == rep1["fixture_ids"]
    assert rep2["source_sha256"] == rep1["source_sha256"]
    assert rep2["pass"] == rep1["pass"] and rep2["fail_count"] == 0

    # BSV_FRESH_FIXTURES=1 forces live re-run
    r3 = _run_py(
        ["scripts/conformance.py", "--fixtures", str(fixtures), "--report", str(report_path)],
        env={"BSV_FRESH_FIXTURES": "1"},
    )
    assert r3.returncode == 0, f"BSV_FRESH_FIXTURES run failed:\n{r3.stdout}\n{r3.stderr}"
    rep3 = json.loads(report_path.read_text(encoding="utf-8"))
    assert rep3["exec_cache_hit"] is False, f"expected env bypass: {rep3}"

    # Mutate 1 byte of fixture expectation -> MUST miss cache, exit 1, and NEVER cache failure!
    mutated = tmp / "mutated-fixtures.jsonl"
    rows = [json.loads(line) for line in fixtures.read_text(encoding="utf-8").splitlines() if line.strip()]
    for row in rows:
        if row["id"] == "sha256-abc":
            v = row["expected"]["value"]
            row["expected"]["value"] = ("0" if v[0] != "0" else "1") + v[1:]
            break
    mutated.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8", newline="\n")
    mut_report = tmp / "mut-report.json"
    r4 = _run_py(["scripts/conformance.py", "--fixtures", str(mutated), "--report", str(mut_report)])
    assert r4.returncode == 1, f"CRITICAL: mutated fixture did not fail!\n{r4.stdout}\n{r4.stderr}"
    rep4 = json.loads(mut_report.read_text(encoding="utf-8"))
    assert rep4["exec_cache_hit"] is False and rep4["fail_count"] > 0
    mut_key = rep4.get("exec_cache_key")
    assert mut_key and not (conformance.EXEC_CACHE_DIR / f"{mut_key}.json").exists(), (
        "CRITICAL: failing fixture run was written to execution cache!"
    )

    # Tamper with cached receipt -> fail closed to live re-run
    receipt = conformance.EXEC_CACHE_DIR / f"{key}.json"
    orig_bytes = receipt.read_bytes()
    try:
        receipt.write_text('{"schema":1,"exec_cache_key":"bad","report":{"exit_code":0}}', encoding="utf-8")
        r5 = _run_py(["scripts/conformance.py", "--fixtures", str(fixtures), "--report", str(report_path)])
        assert r5.returncode == 0, f"tampered receipt run failed:\n{r5.stdout}\n{r5.stderr}"
        rep5 = json.loads(report_path.read_text(encoding="utf-8"))
        assert rep5["exec_cache_hit"] is False, "tampered receipt did not fail closed to live run"
    finally:
        # Ensure clean valid receipt remains
        if not receipt.exists():
            receipt.write_bytes(orig_bytes)

    # Test --prepare-artifacts batch mode
    r6 = _run_py([
        "scripts/conformance.py",
        "--prepare-artifacts",
        "pkgs/primitives/hash.bend",
        "pkgs/primitives/hash_extra.bend",
    ])
    assert r6.returncode == 0, f"--prepare-artifacts failed:\n{r6.stdout}\n{r6.stderr}"
    prep = json.loads(r6.stdout)
    for k in ("pkgs/primitives/hash.bend", "pkgs/primitives/hash_extra.bend"):
        assert k in prep and len(prep[k]["source_sha256"]) == 64 and len(prep[k]["artifact_sha256"]) == 64
        assert Path(prep[k]["artifact"]).is_file()
    print("  PASS: conformance execution cache + --prepare-artifacts", flush=True)


def test_contract_check_cache(tmp: Path) -> None:
    print("[3/4] Testing scripts/contract_check_cache.py (Cache D)...", flush=True)
    # Every declared manifest entry must compute a valid 64-char hex key inside WSL
    r_manifest = _run_wsl_py([
        "-c",
        (
            "import sys; sys.path.insert(0, 'scripts'); import contract_check_cache as c; "
            "bad=[s for s in c.MANIFEST if not c.compute_key(s, 'M')[0]]; "
            "assert not bad, f'missing/invalid manifest keys: {bad}'; "
            "assert c.compute_key('conformance/unlisted.py', 'M')[0] is None; "
            "print(f'manifest_ok={len(c.MANIFEST)}')"
        ),
    ])
    assert r_manifest.returncode == 0 and "manifest_ok=9" in r_manifest.stdout, (
        f"contract manifest check failed:\n{r_manifest.stdout}\n{r_manifest.stderr}"
    )

    cache_dir = tmp / "contract-cache"
    w_cache_dir = conformance.wsl_path(cache_dir)
    script = "conformance/fixtures/ordinal-provenance/check.py"
    marker = r"Ordinal provenance compiled fixture pass 13; altered expectations rejected \(3\)"

    # Cold run
    r1 = _run_wsl_py(["scripts/contract_check_cache.py", script, "--marker", marker, "--cache-dir", w_cache_dir])
    assert r1.returncode == 0 and "[contract-cache HIT" not in r1.stdout, f"cold contract check failed:\n{r1.stdout}\n{r1.stderr}"
    assert "Ordinal provenance compiled fixture pass 13" in r1.stdout

    # Warm hit
    r2 = _run_wsl_py(["scripts/contract_check_cache.py", script, "--marker", marker, "--cache-dir", w_cache_dir])
    assert r2.returncode == 0 and "[contract-cache HIT" in r2.stdout, f"expected contract cache hit:\n{r2.stdout}\n{r2.stderr}"
    assert "Ordinal provenance compiled fixture pass 13" in r2.stdout

    # --fresh bypass
    r3 = _run_wsl_py(["scripts/contract_check_cache.py", script, "--marker", marker, "--cache-dir", w_cache_dir, "--fresh"])
    assert r3.returncode == 0 and "[contract-cache HIT" not in r3.stdout, f"expected --fresh bypass:\n{r3.stdout}"

    # Marker change -> cache miss (different key)
    r4 = _run_wsl_py(["scripts/contract_check_cache.py", script, "--marker", "Ordinal provenance", "--cache-dir", w_cache_dir])
    assert r4.returncode == 0 and "[contract-cache HIT" not in r4.stdout, f"marker change did not miss cache:\n{r4.stdout}"

    # Corrupt receipt -> fail closed to live run
    for f in cache_dir.glob("*.json"):
        f.write_text("{corrupt", encoding="utf-8")
    r5 = _run_wsl_py(["scripts/contract_check_cache.py", script, "--marker", marker, "--cache-dir", w_cache_dir])
    assert r5.returncode == 0 and "[contract-cache HIT" not in r5.stdout, f"corrupt contract receipt did not fail closed:\n{r5.stdout}"
    print("  PASS: contract check cache (manifest/cold/warm/fresh/marker-change/corrupt)", flush=True)


def test_receipts_and_ps1_syntax() -> None:
    print("[4/4] Testing check_receipts_and_positions.mjs (Cache C) and verify.ps1 syntax...", flush=True)
    node = shutil.which("node")
    assert node, "node not found on PATH"
    script = str(REPO / "conformance" / "check_receipts_and_positions.mjs")
    r_js = subprocess.run([node, "--check", script], capture_output=True, text=True)
    assert r_js.returncode == 0, f"JS syntax check failed:\n{r_js.stdout}\n{r_js.stderr}"

    # Live end-to-end test of Cache C using --only-suite large_script_hash (fast 2-case suite)
    r_cold = subprocess.run(
        [node, script, "--only-suite", "large_script_hash", "--fresh"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r_cold.returncode == 0 and "SINGLE SUITE CHECK PASS" in r_cold.stdout, (
        f"Cache C cold run failed:\n{r_cold.stdout}\n{r_cold.stderr}"
    )
    assert "fresh=1 cached=0" in r_cold.stdout and "[cached]" not in r_cold.stdout, (
        f"Cache C cold run unexpected output:\n{r_cold.stdout}"
    )
    assert "PROTOCOL EVIDENCE FIXTURES PASS" not in r_cold.stdout, (
        "CRITICAL: --only-suite must never emit full-suite success marker!"
    )

    r_warm = subprocess.run(
        [node, script, "--only-suite", "large_script_hash"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r_warm.returncode == 0 and "SINGLE SUITE CHECK PASS" in r_warm.stdout, (
        f"Cache C warm run failed:\n{r_warm.stdout}\n{r_warm.stderr}"
    )
    assert "fresh=0 cached=1" in r_warm.stdout and "[cached]" in r_warm.stdout, (
        f"Cache C warm run did not hit cache:\n{r_warm.stdout}"
    )

    env_fresh = os.environ.copy()
    env_fresh["BSV_FRESH_FIXTURES"] = "1"
    r_env = subprocess.run(
        [node, script, "--only-suite", "large_script_hash"],
        cwd=REPO, capture_output=True, text=True, env=env_fresh,
    )
    assert r_env.returncode == 0 and "fresh=1 cached=0" in r_env.stdout, (
        f"Cache C BSV_FRESH_FIXTURES bypass failed:\n{r_env.stdout}\n{r_env.stderr}"
    )

    if os.name == "nt":
        ps_cmd = (
            "$errs = $null; "
            "$null = [System.Management.Automation.Language.Parser]::ParseFile("
            "'" + str(REPO / "scripts" / "verify.ps1") + "', [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }; "
            "Write-Output 'PS1_PARSE_OK'"
        )
        r_ps = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True)
        assert r_ps.returncode == 0 and "PS1_PARSE_OK" in r_ps.stdout, f"verify.ps1 parse failed:\n{r_ps.stdout}\n{r_ps.stderr}"
    print("  PASS: receipts cache (cold/warm/env-fresh) & PowerShell syntax checks", flush=True)


def main() -> int:
    SCRATCH.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="verify-cache-test-", dir=SCRATCH) as td:
        tmp = Path(td)
        test_module_cache(tmp)
        test_conformance_exec_cache(tmp)
        test_contract_check_cache(tmp)
        test_receipts_and_ps1_syntax()
    print("\nALL VERIFY CACHE INTEGRITY TESTS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
