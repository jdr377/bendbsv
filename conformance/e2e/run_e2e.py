#!/usr/bin/env python3
"""
Dual-build End-to-End Verification Orchestrator (bsv-plan-e2e-fixtures).

Builds fresh public artifacts into .scratch/e2e-build/ (using scripts/run_bounded.py
with its default resource guards — no --timeout/--max-rss-mb/--mem-mb overrides):
  1. JS/ESM:  conformance/e2e/e2e_core.bend -> e2e_core.mjs
              library.bend                  -> library.mjs
              cli/verify_core.bend          -> verify_core.mjs
  2. Native:  conformance/e2e/e2e_native.bend -> e2e_native.c -> e2e_native (Clang 18)

Then executes:
  - Exact same 50 real-parameter E2E fixtures across:
      * JS/ESM   (Node 22 via conformance/e2e/run_e2e_esm.mjs + library.mjs smoke)
      * Native C (+RTS --threads 1)
      * Native C (+RTS --threads 4)
    and asserts 100% PASS and 100% byte-for-byte stdout parity across all three.
  - Public offline CLI (`node cli/verify.mjs --core verify_core.mjs --stdin`) on
    all requests in conformance/e2e/cli_requests.ndjson against cli_expected.json
    (requiring exact, unique expected case IDs), plus a forbidden-key rejection
    check (`expected` key -> exit 1).
  - Mutated negative controls (8 mutated expectations, 1 per E2E domain) run
    through BOTH JS/ESM and Native C, asserting exit 1, exact unique FAIL IDs,
    and 0/8 PASS on both.
  - `--self-test` exercises duplicate-ID, missing-ID, unexpected-ID, order,
    verdict-mismatch, and terminal-marker controls on both batch and CLI
    verifiers without requiring a full rebuild.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
E2E_DIR = Path(__file__).resolve().parent
BUILD_DIR = ROOT / ".scratch" / "e2e-build"
BOUNDED = ROOT / "scripts" / "run_bounded.py"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return s.replace("\\", "/")


def run_wsl_bounded(cmd_inside_wsl: str, label: str, extra_env: list[str] | None = None) -> dict:
    env_flags = " ".join(f"--env {e}" for e in (extra_env or []))
    wsl_script = (
        'export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"; '
        f'cd {to_wsl_path(ROOT)} && '
        f'python3 {to_wsl_path(BOUNDED)} {env_flags} -- bash -lc {json.dumps(cmd_inside_wsl)}'
    )
    t0 = time.perf_counter()
    p = subprocess.run(
        ["wsl", "-e", "bash", "-lc", wsl_script],
        capture_output=True,
        text=True,
    )
    elapsed = round(time.perf_counter() - t0, 3)
    telemetry = {}
    if p.stdout.strip().startswith("{"):
        try:
            telemetry = json.loads(p.stdout)
        except Exception:
            telemetry = {}
    if p.returncode != 0:
        sys.stderr.write(f"[{label}] FAILED (exit {p.returncode})\n")
        if p.stdout:
            sys.stderr.write("--- stdout ---\n" + p.stdout[-4000:] + "\n")
        if p.stderr:
            sys.stderr.write("--- stderr ---\n" + p.stderr[-4000:] + "\n")
        raise RuntimeError(f"{label} failed with exit {p.returncode}")
    return {
        "label": label,
        "exit_code": p.returncode,
        "elapsed_s": elapsed,
        "peak_rss_kb": telemetry.get("group_rss_hwm_kb", telemetry.get("peak_rss_kb")),
        "swap_hwm_kb": telemetry.get("group_swap_hwm_kb", 0),
        "stdout": p.stdout,
        "stderr": p.stderr,
    }


def write_batch_file(fixtures: list[dict], dest: Path) -> None:
    lines = []
    for row in fixtures:
        parts = [row["id"], row["capability"], *row["args"], row["expected"]["kind"], row["expected"]["value"]]
        for part in parts:
            if "|" in part or "\n" in part or "\r" in part:
                raise ValueError(f"illegal delimiter in fixture {row['id']}: {part!r}")
        lines.append("|".join(parts))
    dest.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def run_node(args: list[str], stdin_text: str | None = None) -> tuple[int, str, str, float]:
    t0 = time.perf_counter()
    p = subprocess.run(["node", *args], input=stdin_text, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr, round(time.perf_counter() - t0, 3)


def run_native_wsl(bin_path: Path, batch_path: Path, threads: int, out_file: Path) -> tuple[int, str, str, float, dict]:
    if out_file.exists():
        out_file.unlink()
    cmd = (
        f"{to_wsl_path(bin_path)} +RTS --threads {threads} -RTS "
        f"{to_wsl_path(batch_path)} > {to_wsl_path(out_file)}"
    )
    wsl_script = (
        f'cd {to_wsl_path(ROOT)} && '
        f'python3 {to_wsl_path(BOUNDED)} -- bash -lc {json.dumps(cmd)}'
    )
    t0 = time.perf_counter()
    p = subprocess.run(["wsl", "-e", "bash", "-lc", wsl_script], capture_output=True, text=True)
    elapsed = round(time.perf_counter() - t0, 3)
    telemetry = {}
    if p.stdout.strip().startswith("{"):
        try:
            telemetry = json.loads(p.stdout)
        except Exception:
            telemetry = {}
    captured = out_file.read_text(encoding="utf-8") if out_file.exists() else ""
    return p.returncode, captured, p.stderr, elapsed, telemetry


def verify_unique_expected_ids(expected_ids: list[str], label: str) -> tuple[bool, str]:
    seen: set[str] = set()
    dups: list[str] = []
    for cid in expected_ids:
        if not isinstance(cid, str) or not cid or " " in cid:
            return False, f"{label}: invalid expected case id {cid!r}"
        if cid in seen:
            dups.append(cid)
        seen.add(cid)
    if dups:
        return False, f"{label}: duplicate expected case id(s): {sorted(set(dups))}"
    return True, "ok"


def verify_batch_output(
    out_text: str,
    expected_ids: list[str],
    expect_all_pass: bool = True,
) -> tuple[bool, str]:
    """Verify E2E batch stdout accounts for every expected case ID exactly once."""
    ok_exp, msg_exp = verify_unique_expected_ids(expected_ids, "batch-input")
    if not ok_exp:
        return False, msg_exp

    norm = out_text.replace("\r\n", "\n")
    if not norm.endswith("\n"):
        return False, "batch stdout missing trailing newline"
    lines = norm.splitlines()
    if not lines:
        return False, "batch stdout is empty"

    expected_terminal = "RESULT ok" if expect_all_pass else "RESULT fail"
    if lines[-1] != expected_terminal:
        return False, f"unexpected terminal marker: got {lines[-1]!r}, expected {expected_terminal!r}"

    expected_prefix = "PASS" if expect_all_pass else "FAIL"
    seen_ids: list[str] = []
    seen_set: set[str] = set()
    duplicates: list[str] = []

    for idx, line in enumerate(lines[:-1], start=1):
        parts = line.split(" ")
        if len(parts) < 2 or parts[0] != expected_prefix or not parts[1]:
            return False, f"line {idx}: expected '{expected_prefix} <id>...', got {line!r}"
        if expect_all_pass and len(parts) != 2:
            return False, f"line {idx}: unexpected trailing tokens on PASS line: {line!r}"
        cid = parts[1]
        if cid in seen_set:
            duplicates.append(cid)
        seen_set.add(cid)
        seen_ids.append(cid)

    expected_set = set(expected_ids)
    if duplicates:
        return False, f"duplicate case ID(s) in batch output: {sorted(set(duplicates))}"
    missing = sorted(expected_set - seen_set)
    if missing:
        return False, f"missing case ID(s) in batch output: {missing}"
    unexpected = sorted(seen_set - expected_set)
    if unexpected:
        return False, f"unexpected case ID(s) in batch output: {unexpected}"
    if seen_ids != expected_ids:
        return False, "case ID order mismatch in batch output"
    return True, "ok"


def verify_cli_output(
    out_text: str,
    cli_expected: dict[str, dict],
    expected_request_ids: list[str] | None = None,
) -> tuple[bool, str]:
    """Verify CLI NDJSON stdout accounts for every expected request ID exactly once with exact verdicts."""
    if expected_request_ids is not None:
        ok_req, msg_req = verify_unique_expected_ids(expected_request_ids, "cli-requests")
        if not ok_req:
            return False, msg_req
        req_set = set(expected_request_ids)
        exp_set = set(cli_expected.keys())
        if req_set != exp_set:
            return False, (
                f"cli_requests.ndjson vs cli_expected.json mismatch: "
                f"missing_in_expected={sorted(req_set - exp_set)} "
                f"extra_in_expected={sorted(exp_set - req_set)}"
            )

    raw_lines = [line for line in out_text.replace("\r\n", "\n").splitlines() if line.strip()]
    seen_ids: list[str] = []
    seen_set: set[str] = set()
    duplicates: list[str] = []
    unexpected: list[str] = []
    mismatches: list[dict] = []

    for idx, line in enumerate(raw_lines, start=1):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, f"CLI line {idx}: invalid JSON ({exc})"
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]:
            return False, f"CLI line {idx}: missing or invalid string 'id': {row!r}"
        cid = row["id"]
        if cid in seen_set:
            duplicates.append(cid)
        seen_set.add(cid)
        seen_ids.append(cid)
        if cid not in cli_expected:
            unexpected.append(cid)
        elif row != cli_expected[cid]:
            mismatches.append({"id": cid, "got": row, "expected": cli_expected[cid]})

    if duplicates:
        return False, f"duplicate CLI response ID(s): {sorted(set(duplicates))}"
    if unexpected:
        return False, f"unexpected CLI response ID(s): {sorted(set(unexpected))}"
    missing = sorted(set(cli_expected.keys()) - seen_set)
    if missing:
        return False, f"missing CLI response ID(s): {missing}"
    if mismatches:
        return False, "CLI verdict mismatches: " + json.dumps(mismatches)
    if expected_request_ids is not None and seen_ids != expected_request_ids:
        return False, "CLI response ID order mismatch"
    return True, "ok"


def run_self_test() -> int:
    """Exercise positive and negative case-accounting controls on batch and CLI verifiers."""
    expected_batch_ids = ["case-a", "case-b", "case-c"]
    good_pass = "PASS case-a\nPASS case-b\nPASS case-c\nRESULT ok\n"
    ok, msg = verify_batch_output(good_pass, expected_batch_ids, expect_all_pass=True)
    assert ok, f"batch positive failed: {msg}"

    # Duplicate ID masking a missing ID with identical line count (3 lines)
    dup_pass = "PASS case-a\nPASS case-a\nPASS case-c\nRESULT ok\n"
    ok, msg = verify_batch_output(dup_pass, expected_batch_ids, expect_all_pass=True)
    assert not ok and "duplicate" in msg, f"batch duplicate-ID control failed: ok={ok} msg={msg!r}"

    # Missing ID
    miss_pass = "PASS case-a\nPASS case-b\nRESULT ok\n"
    ok, msg = verify_batch_output(miss_pass, expected_batch_ids, expect_all_pass=True)
    assert not ok and "missing" in msg, f"batch missing-ID control failed: ok={ok} msg={msg!r}"

    # Unexpected ID
    extra_pass = "PASS case-a\nPASS case-b\nPASS case-x\nRESULT ok\n"
    ok, msg = verify_batch_output(extra_pass, expected_batch_ids, expect_all_pass=True)
    assert not ok and ("missing" in msg or "unexpected" in msg), f"batch unexpected-ID control failed: ok={ok} msg={msg!r}"

    # Bad terminal marker
    bad_term = "PASS case-a\nPASS case-b\nPASS case-c\nRESULT fail\n"
    ok, msg = verify_batch_output(bad_term, expected_batch_ids, expect_all_pass=True)
    assert not ok and "terminal" in msg, f"batch terminal control failed: ok={ok} msg={msg!r}"

    # Negative-control batch: duplicate FAIL ID masking missing FAIL ID
    good_fail = "FAIL case-a bad\nFAIL case-b bad\nFAIL case-c bad\nRESULT fail\n"
    ok, msg = verify_batch_output(good_fail, expected_batch_ids, expect_all_pass=False)
    assert ok, f"batch negative positive failed: {msg}"
    dup_fail = "FAIL case-a bad\nFAIL case-a bad\nFAIL case-c bad\nRESULT fail\n"
    ok, msg = verify_batch_output(dup_fail, expected_batch_ids, expect_all_pass=False)
    assert not ok and "duplicate" in msg, f"batch negative duplicate-ID control failed: ok={ok} msg={msg!r}"

    # CLI verifier controls
    cli_exp = {
        "req-1": {"id": "req-1", "status": "valid"},
        "req-2": {"id": "req-2", "status": "invalid"},
        "req-3": {"id": "req-3", "status": "valid"},
    }
    req_ids = ["req-1", "req-2", "req-3"]
    good_cli = "\n".join(json.dumps(cli_exp[k]) for k in req_ids) + "\n"
    ok, msg = verify_cli_output(good_cli, cli_exp, req_ids)
    assert ok, f"CLI positive failed: {msg}"

    # Duplicate CLI response masking omitted request with identical total count (3 rows)
    dup_cli = "\n".join(json.dumps(cli_exp[k]) for k in ["req-1", "req-1", "req-3"]) + "\n"
    ok, msg = verify_cli_output(dup_cli, cli_exp, req_ids)
    assert not ok and "duplicate" in msg, f"CLI duplicate-ID control failed: ok={ok} msg={msg!r}"

    # Missing CLI response
    miss_cli = "\n".join(json.dumps(cli_exp[k]) for k in ["req-1", "req-2"]) + "\n"
    ok, msg = verify_cli_output(miss_cli, cli_exp, req_ids)
    assert not ok and "missing" in msg, f"CLI missing-ID control failed: ok={ok} msg={msg!r}"

    # Unexpected CLI response
    extra_cli = "\n".join(
        [json.dumps(cli_exp["req-1"]), json.dumps(cli_exp["req-2"]), json.dumps({"id": "req-9", "status": "valid"})]
    ) + "\n"
    ok, msg = verify_cli_output(extra_cli, cli_exp, req_ids)
    assert not ok and "unexpected" in msg, f"CLI unexpected-ID control failed: ok={ok} msg={msg!r}"

    # Verdict mismatch
    bad_verdict_cli = "\n".join(
        [json.dumps(cli_exp["req-1"]), json.dumps({"id": "req-2", "status": "valid"}), json.dumps(cli_exp["req-3"])]
    ) + "\n"
    ok, msg = verify_cli_output(bad_verdict_cli, cli_exp, req_ids)
    assert not ok and "mismatch" in msg, f"CLI verdict-mismatch control failed: ok={ok} msg={msg!r}"

    # Validate live fixture/CLI definitions on disk have unique 1-to-1 IDs
    fixtures = [
        json.loads(line)
        for line in (E2E_DIR / "fixtures.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ok, msg = verify_unique_expected_ids([r["id"] for r in fixtures], "fixtures.jsonl")
    assert ok, msg
    cli_reqs = [
        json.loads(line)
        for line in (E2E_DIR / "cli_requests.ndjson").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    cli_expected = json.loads((E2E_DIR / "cli_expected.json").read_text(encoding="utf-8"))
    ok, msg = verify_unique_expected_ids([r["id"] for r in cli_reqs], "cli_requests.ndjson")
    assert ok, msg
    assert set(r["id"] for r in cli_reqs) == set(cli_expected.keys()), "live cli_requests vs cli_expected ID mismatch"

    print(
        f"E2E_SELF_TEST OK (12 accounting controls passed; "
        f"live_fixtures={len(fixtures)} unique, live_cli_requests={len(cli_reqs)} unique)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep-build", action="store_true", help="Keep .scratch/e2e-build after run")
    ap.add_argument("--self-test", action="store_true", help="Run verifier accounting controls and exit")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    e2e_core_mjs = BUILD_DIR / "e2e_core.mjs"
    library_mjs = BUILD_DIR / "library.mjs"
    verify_core_mjs = BUILD_DIR / "verify_core.mjs"
    e2e_native_c = BUILD_DIR / "e2e_native.c"
    e2e_native_bin = BUILD_DIR / "e2e_native"
    batch_file = BUILD_DIR / "e2e_batch.txt"
    neg_batch_file = BUILD_DIR / "e2e_neg_batch.txt"

    fixtures = [
        json.loads(line)
        for line in (E2E_DIR / "fixtures.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    write_batch_file(fixtures, batch_file)

    report: dict = {"fixture_count": len(fixtures), "steps": {}, "artifacts": {}}

    # 1. Build public JS/ESM artifacts and Native C binary (bounded defaults)
    bend_env = ["JSC_maxPerThreadStackUsage=50331648"]
    keep_keys = ("exit_code", "elapsed_s", "peak_rss_kb", "swap_hwm_kb")
    report["steps"]["emit_e2e_core_mjs"] = {
        k: v for k, v in run_wsl_bounded(
            f"bend conformance/e2e/e2e_core.bend -o {to_wsl_path(e2e_core_mjs)}",
            "emit_e2e_core_mjs",
            bend_env,
        ).items() if k in keep_keys
    }
    report["steps"]["emit_library_mjs"] = {
        k: v for k, v in run_wsl_bounded(
            f"bend library.bend -o {to_wsl_path(library_mjs)}",
            "emit_library_mjs",
            bend_env,
        ).items() if k in keep_keys
    }
    report["steps"]["emit_verify_core_mjs"] = {
        k: v for k, v in run_wsl_bounded(
            f"bend cli/verify_core.bend -o {to_wsl_path(verify_core_mjs)}",
            "emit_verify_core_mjs",
            bend_env,
        ).items() if k in keep_keys
    }
    report["steps"]["emit_e2e_native_c"] = {
        k: v for k, v in run_wsl_bounded(
            f"bend conformance/e2e/e2e_native.bend -o {to_wsl_path(e2e_native_c)}",
            "emit_e2e_native_c",
            bend_env,
        ).items() if k in keep_keys
    }
    report["steps"]["compile_e2e_native"] = {
        k: v for k, v in run_wsl_bounded(
            f"clang -std=c99 -O2 -w -o {to_wsl_path(e2e_native_bin)} {to_wsl_path(e2e_native_c)}",
            "compile_e2e_native",
        ).items() if k in keep_keys
    }

    for name, path in [
        ("e2e_core.mjs", e2e_core_mjs),
        ("library.mjs", library_mjs),
        ("verify_core.mjs", verify_core_mjs),
        ("e2e_native.c", e2e_native_c),
        ("e2e_native", e2e_native_bin),
    ]:
        report["artifacts"][name] = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}

    # 2. Run JS/ESM E2E batch + standalone library.mjs smoke
    rc_esm, out_esm, err_esm, t_esm = run_node([
        str(E2E_DIR / "run_e2e_esm.mjs"),
        "--core", str(e2e_core_mjs),
        "--library", str(library_mjs),
        "--batch", str(batch_file),
    ])
    out_esm_norm = out_esm.replace("\r\n", "\n")
    report["steps"]["run_esm"] = {
        "exit_code": rc_esm,
        "elapsed_s": t_esm,
        "stdout_sha256": sha256_bytes(out_esm_norm.encode("utf-8")),
        "library_smoke": err_esm.strip(),
    }
    if rc_esm != 0:
        sys.stderr.write("ESM E2E FAILED:\n" + out_esm_norm + "\n" + err_esm + "\n")
        return 1

    # 3. Run Native C E2E batch (+RTS --threads 1 and +RTS --threads 4)
    rc_c1, out_c1, err_c1, t_c1, tel_c1 = run_native_wsl(e2e_native_bin, batch_file, 1, BUILD_DIR / "out_c1.txt")
    out_c1_norm = out_c1.replace("\r\n", "\n")
    report["steps"]["run_native_t1"] = {
        "exit_code": rc_c1,
        "elapsed_s": t_c1,
        "peak_rss_kb": tel_c1.get("group_rss_hwm_kb", tel_c1.get("peak_rss_kb")),
        "swap_hwm_kb": tel_c1.get("group_swap_hwm_kb", 0),
        "stdout_sha256": sha256_bytes(out_c1_norm.encode("utf-8")),
    }
    if rc_c1 != 0:
        sys.stderr.write("NATIVE C (t1) E2E FAILED:\n" + out_c1_norm + "\n" + err_c1 + "\n")
        return 1

    rc_c4, out_c4, err_c4, t_c4, tel_c4 = run_native_wsl(e2e_native_bin, batch_file, 4, BUILD_DIR / "out_c4.txt")
    out_c4_norm = out_c4.replace("\r\n", "\n")
    report["steps"]["run_native_t4"] = {
        "exit_code": rc_c4,
        "elapsed_s": t_c4,
        "peak_rss_kb": tel_c4.get("group_rss_hwm_kb", tel_c4.get("peak_rss_kb")),
        "swap_hwm_kb": tel_c4.get("group_swap_hwm_kb", 0),
        "stdout_sha256": sha256_bytes(out_c4_norm.encode("utf-8")),
    }
    if rc_c4 != 0:
        sys.stderr.write("NATIVE C (t4) E2E FAILED:\n" + out_c4_norm + "\n" + err_c4 + "\n")
        return 1

    # 4. Assert 100% byte-for-byte parity AND exact unique expected case-ID accounting
    expected_fixture_ids = [row["id"] for row in fixtures]
    for target_name, target_out in [
        ("ESM", out_esm_norm),
        ("Native-t1", out_c1_norm),
        ("Native-t4", out_c4_norm),
    ]:
        ok_b, msg_b = verify_batch_output(target_out, expected_fixture_ids, expect_all_pass=True)
        if not ok_b:
            sys.stderr.write(f"BATCH ACCOUNTING FAILURE ({target_name}): {msg_b}\n")
            return 1
    if not (out_esm_norm == out_c1_norm == out_c4_norm):
        sys.stderr.write("PARITY FAILURE: ESM / Native-t1 / Native-t4 stdout diverged!\n")
        return 1
    report["parity"] = {
        "esm_equals_native_t1": out_esm_norm == out_c1_norm,
        "esm_equals_native_t4": out_esm_norm == out_c4_norm,
        "passed": len(expected_fixture_ids),
        "total": len(expected_fixture_ids),
        "unique_ids_verified": True,
        "stdout_sha256": sha256_bytes(out_esm_norm.encode("utf-8")),
    }

    # 5. Run public CLI (cli/verify.mjs) over cli_requests.ndjson + exact unique ID accounting + forbidden-key check
    cli_reqs_text = (E2E_DIR / "cli_requests.ndjson").read_text(encoding="utf-8")
    cli_req_ids = [json.loads(line)["id"] for line in cli_reqs_text.splitlines() if line.strip()]
    cli_expected = json.loads((E2E_DIR / "cli_expected.json").read_text(encoding="utf-8"))
    rc_cli, out_cli, err_cli, t_cli = run_node(
        [str(ROOT / "cli" / "verify.mjs"), "--core", str(verify_core_mjs), "--stdin"],
        stdin_text=cli_reqs_text,
    )
    if rc_cli != 0:
        sys.stderr.write(f"CLI FAILED (exit {rc_cli}):\n{out_cli}\n{err_cli}\n")
        return 1
    ok_cli, msg_cli = verify_cli_output(out_cli, cli_expected, cli_req_ids)
    if not ok_cli:
        sys.stderr.write(f"CLI ACCOUNTING/VERDICT FAILURE: {msg_cli}\n")
        return 1

    # Forbidden-key rejection test (desired-verdict key must exit 1)
    rc_forb, out_forb, err_forb, _ = run_node(
        [str(ROOT / "cli" / "verify.mjs"), "--core", str(verify_core_mjs), "--stdin"],
        stdin_text='{"id":"forb-1","op":"tx","tx_hex":"00","expected":"valid"}\n',
    )
    if rc_forb != 1 or "forbidden-key-expected" not in out_forb:
        sys.stderr.write(f"CLI forbidden-key check failed: rc={rc_forb} out={out_forb!r}\n")
        return 1
    report["cli"] = {
        "exit_code": rc_cli,
        "elapsed_s": t_cli,
        "requests_verified": len(cli_req_ids),
        "unique_ids_verified": True,
        "forbidden_key_exit_code": rc_forb,
    }

    # 6. Mutated negative controls: pick 1 fixture per domain (8 total), mutate expected value,
    #    assert exit 1 and exact unique FAIL IDs on BOTH JS/ESM and Native C!
    seen_caps: set[str] = set()
    neg_rows = []
    for row in fixtures:
        cap = row["capability"]
        if cap not in seen_caps:
            seen_caps.add(cap)
            mut = json.loads(json.dumps(row))
            mut["id"] = f"neg-{row['id']}"
            mut["expected"]["value"] = row["expected"]["value"] + "__MUTATED"
            neg_rows.append(mut)
    write_batch_file(neg_rows, neg_batch_file)

    rc_neg_esm, out_neg_esm, _, _ = run_node([
        str(E2E_DIR / "run_e2e_esm.mjs"),
        "--core", str(e2e_core_mjs),
        "--batch", str(neg_batch_file),
    ])
    rc_neg_c, out_neg_c, _, _, _ = run_native_wsl(e2e_native_bin, neg_batch_file, 1, BUILD_DIR / "out_neg_c.txt")
    neg_ids = [r["id"] for r in neg_rows]
    ok_neg_esm, msg_neg_esm = verify_batch_output(out_neg_esm, neg_ids, expect_all_pass=False)
    ok_neg_c, msg_neg_c = verify_batch_output(out_neg_c, neg_ids, expect_all_pass=False)
    if rc_neg_esm != 1 or rc_neg_c != 1 or not ok_neg_esm or not ok_neg_c:
        sys.stderr.write(
            f"NEGATIVE CONTROL FAILED: esm(rc={rc_neg_esm}, ok={ok_neg_esm}, msg={msg_neg_esm!r}) "
            f"native(rc={rc_neg_c}, ok={ok_neg_c}, msg={msg_neg_c!r})\n"
        )
        return 1
    report["negative_controls"] = {
        "count": len(neg_rows),
        "esm_exit_code": rc_neg_esm,
        "esm_failed": len(neg_rows),
        "native_exit_code": rc_neg_c,
        "native_failed": len(neg_rows),
        "unique_ids_verified": True,
        "parity": out_neg_esm.replace("\r\n", "\n") == out_neg_c.replace("\r\n", "\n"),
    }

    if not args.keep_build and BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR, ignore_errors=True)

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
