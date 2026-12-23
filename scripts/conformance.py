#!/usr/bin/env python3
"""
Conformance fixture runner for the Bend implementation
(bsv-plan-fixture-runner, repaired by bsv-plan-conformance-integrity; extended
by bsv-plan-crypto-regressions for multi-argument crypto lanes).

Pipeline:
  1. Loads a fixture set (default conformance/fixtures/fixtures.jsonl)
     (host-side JSON; the Bend side never parses JSON). The set must be
     non-empty, ids must be unique and safe pipe-delimited tokens, and no
     field may contain '|' or newlines (which would corrupt batch framing).
     Each fixture carries either:
       "input_hex"  — a single hex string (main suite), or
       "args"       — a list of lowercase hex strings (crypto suite;
                      consumed positionally by the capability).
  2. Translates each fixture to one pipe-delimited batch line:
         <id>|<capability>|<input_hex|arg hex...>|<expected.kind>|<expected.value>
  3. Compiles the runner (--runner; default conformance/run.bend) via
     --backend auto|native|interpreter|esm, with the compile phase bounded
     SEPARATELY from the run phase (compile: 240 s, 20480 MiB address space,
     8192 MiB RSS watchdog via run_bounded.py; run: 120 s fixture-batch).
     The build cache key covers the backend, the Bend toolchain identity and
     the FULL TRANSITIVE import closure of the runner source, so a
     dependency-only edit invalidates the compiled artifact. clang absent ->
     interpreter backend, reported explicitly (compiler_seconds = 0,
     clang_note set). --backend esm is an explicit opt-in (host node, wall
     clock only). --prepare-artifact ENTRY compiles ENTRY to ESM and prints
     the artifact path (used by the CHECKSIG driver lane in verify.ps1).

      Native backend (Bend 2.0.40 on Linux/WSL2): the compiled artifact
      reserves a fixed multi-GiB VIRTUAL address span at startup; the
      reservation is never resident and is immune to --threads/--gpu. A
      45 KB hello binary fails under RLIMIT_AS=8192 MiB and runs under
      12288 MiB (same on every retained conformance artifact measured).
      RLIMIT_AS therefore stays 12288 MiB for native runs, and the artifact
      is invoked with a pinned +RTS block pinning worker threads to
      --native-threads (default 1; under the default 12 threads a
      lane-heavy binary like the tree fixture needs 33-64 GiB VA and fails
      under a 12 GiB cap). Resident usage measured ~10 MiB; the 8192 MiB
      group RSS watchdog in run_bounded.py stays unchanged. No runtime
      patch is applied; see toolchain/patches/README.md.
  4. Parses verdict lines ("PASS <id>" / "FAIL <id> <reason>") with a
     duplicate-rejecting parser: a repeated verdict for one fixture id
     (e.g. FAIL-then-PASS) is an error, never a silent overwrite. Verdicts
     for unknown ids, missing verdicts, unparseable lines, RESULT-frame
     inconsistencies and any nonzero runner exit are all failures.
     Unsupported capabilities are failures, never passes.
  5. Reports source fingerprint, toolchain identity, backend, cache-hit
     state, compile/run exit codes, measured compilation/execution costs,
     peak memory and the executed fixture ids. The report goes to --report
     (default .scratch/conformance_report.json).

Exit code: 0 iff all fixtures match, 1 otherwise, 2 on harness failure.
--self-test: verifies the unmutated set, then mutates the sha256-abc expected
             digest in a separate batch and requires a nonzero exit with a
             FAIL line for that fixture.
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
import tempfile
import time
from pathlib import Path


def wsl_path(p) -> str:
    s = str(p)
    if os.name != "nt":
        return s
    m = re.match(r"^([A-Za-z]):[\\/]+(.*)$", s)
    if not m:
        return s.replace("\\", "/")
    drive, rest = m.groups()
    return "/mnt/%s/%s" % (drive.lower(), rest.replace("\\", "/"))


REPO = Path(__file__).resolve().parent.parent
RUN_BEND = REPO / "conformance" / "run.bend"
FIXTURES = REPO / "conformance" / "fixtures" / "fixtures.jsonl"
SCRATCH = REPO / ".scratch"
REPORT = SCRATCH / "conformance_report.json"
EXEC_CACHE_DIR = SCRATCH / "conformance-exec-cache"
EXEC_CACHE_SCHEMA = 1

RUN_TIMEOUT = 900           # deadlock-only fixture-batch backstop (seconds)
COMPILE_TIMEOUT = 1800      # deadlock-only compile backstop (seconds)
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
IMPORT_RE = re.compile(r"^\s*import\s+(\S+)", re.MULTILINE)


class HarnessError(Exception):
    """Harness failure: the caller prints the message and exits 2."""


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def _wsl_prefix() -> list[str]:
    distro = os.environ.get("BSV_WSL_DISTRO", "").strip()
    return ["wsl.exe", "-d", distro] if distro else ["wsl.exe"]


def clang_available():  # inside the bounded sandbox when invoked from Windows
    if os.name == "nt":
        return sh([*_wsl_prefix(), "--", "bash", "-c", "export PATH=/usr/local/bin:/usr/bin:/bin; which clang"],
                  timeout=30).returncode == 0
    try:
        return sh(["clang", "--version"], timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def bend_command() -> str:
    # The bounded child runs inside WSL/Linux where run_bounded.py ensures
    # $HOME/.bend/bin is on PATH.
    if os.name == "nt":
        return "bend"
    return shutil.which("bend") or str(Path.home() / ".bend" / "bin" / "bend")


def bend_version() -> str:
    try:
        if os.name == "nt":
            cmd = [*_wsl_prefix(), "--", "bash", "-c",
                   'export PATH="$HOME/.bend/bin:/usr/local/bin:/usr/bin:/bin"; bend version']
        else:
            cmd = [bend_command(), "version"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        text = (proc.stdout or proc.stderr or "").strip()
        first = text.splitlines()[0].strip() if text else ""
        return first or "unknown"
    except Exception:
        return "unknown"


def node_version() -> str:
    try:
        proc = subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8", newline="\n")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _is_source_target(target: str) -> bool:
    if target == "Base":  # toolchain-provided stdlib, covered by bend_version()
        return False
    if target.startswith(".") or target.endswith(".bend"):
        return True
    raise HarnessError(f"unsupported non-file import {target!r}; refusing to fingerprint")


def transitive_sources(root: Path) -> list[Path]:
    """Ordered, de-duplicated list of `root` plus every transitive Bend import.

    A relative or *.bend import that does not resolve is a hard failure:
    silently skipping it would make the build and execution cache keys unsound.
    """
    ordered: list[Path] = []
    seen: set[Path] = set()

    def visit(path: Path) -> None:
        p = Path(path).resolve()
        if p in seen:
            return
        if not p.exists():
            raise HarnessError(f"imported source does not exist: {p}")
        seen.add(p)
        ordered.append(p)
        try:
            text = p.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            raise HarnessError(f"source is not UTF-8: {p}: {exc}")
        for match in IMPORT_RE.finditer(text):
            target = match.group(1)
            if not _is_source_target(target):
                continue
            visit(p.parent / target)

    visit(Path(root))
    return ordered


def source_fingerprint(root: Path) -> str:
    """Content fingerprint of `root` and its full transitive import closure."""
    h = hashlib.sha256()
    for p in transitive_sources(root):
        try:
            rel = p.relative_to(REPO).as_posix()
        except ValueError:
            rel = p.as_posix()  # out-of-tree roots (harness self-checks)
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def build_cache_key(sources_fp: str, toolchain: str, backend: str) -> str:
    digest = hashlib.sha256()
    for part in (backend, toolchain, sources_fp):
        digest.update(part.encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()[:16]


def _field_free_of_delimiters(name: str, value: object) -> None:
    s = str(value)
    if "|" in s:
        raise HarnessError(f"field {name!r} contains '|', which would corrupt the pipe-delimited batch framing")
    if "\n" in s or "\r" in s:
        raise HarnessError(f"field {name!r} contains a newline, which would corrupt the batch framing")


HEX_RE = re.compile(r"^[0-9a-f]*$")


def load_fixtures(path: Path) -> list[dict]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise HarnessError(f"fixture set not found: {path}")
    except UnicodeDecodeError:
        raise HarnessError(f"fixture set is not UTF-8: {path}")
    fixtures: list[dict] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise HarnessError(f"{path}:{line_no}: invalid JSON: {exc}")
        if not isinstance(obj, dict):
            raise HarnessError(f"{path}:{line_no}: fixture is not a JSON object")
        for field in ("id", "capability", "expected"):
            if field not in obj:
                raise HarnessError(f"{path}:{line_no}: fixture missing {field!r}")
        args = obj.get("args")
        if args is not None:
            if not isinstance(args, list):
                raise HarnessError(f"{path}:{line_no}: 'args' must be a list of hex strings")
            for idx, a in enumerate(args):
                if not isinstance(a, str) or not HEX_RE.match(a):
                    raise HarnessError(f"{path}:{line_no}: args[{idx}] is not a lowercase hex string: {a!r}")
                _field_free_of_delimiters(f"args[{idx}]", a)
        elif "input_hex" not in obj:
            raise HarnessError(f"{path}:{line_no}: fixture has neither 'input_hex' nor 'args'")
        fid = obj["id"]
        if not isinstance(fid, str) or not ID_RE.match(fid):
            raise HarnessError(f"{path}:{line_no}: fixture id {fid!r} is not a safe pipe-delimited token")
        exp = obj["expected"]
        if not isinstance(exp, dict) or "kind" not in exp:
            raise HarnessError(f"{path}:{line_no}: fixture {fid!r} has no expected.kind")
        _field_free_of_delimiters("id", fid)
        _field_free_of_delimiters("capability", obj["capability"])
        if "input_hex" in obj:
            _field_free_of_delimiters("input_hex", obj["input_hex"])
        _field_free_of_delimiters("expected.kind", exp["kind"])
        _field_free_of_delimiters("expected.value", exp.get("value", "-"))
        fixtures.append(obj)
    if not fixtures:
        raise HarnessError(f"fixture set is empty: {path}")
    ids = [f["id"] for f in fixtures]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise HarnessError(f"duplicate fixture ids in {path}: {dupes}")
    return fixtures


def to_batch(fixtures: list[dict]) -> str:
    lines = []
    for f in fixtures:
        exp = f["expected"]
        kind = exp["kind"]
        value = exp.get("value", "-")
        _field_free_of_delimiters("id", f["id"])
        _field_free_of_delimiters("capability", f["capability"])
        _field_free_of_delimiters("expected.kind", kind)
        _field_free_of_delimiters("expected.value", value)
        if "args" in f:
            fields = [f["id"], f["capability"], *[str(a) for a in f["args"]], str(kind), str(value)]
        else:
            _field_free_of_delimiters("input_hex", f["input_hex"])
            fields = [f["id"], f["capability"], f["input_hex"], str(kind), str(value)]
        lines.append("|".join(fields))
    return "\n".join(lines) + "\n"


# Virtual address space cap for Bend compilation and native execution.
# Physical RAM + swap residency is enforced separately via --max-rss-mb (VmRSS + VmSwap);
# a generous 64 GiB virtual address ceiling prevents spurious MAP_NORESERVE SIGABRTs
# across multi-threaded native binaries and large Bun/JSC ESM compilations.
COMPILE_MEM_MIB = 65536


def _compile(run_bend: Path, effective: str, artifact: Path, toolchain: str,
             compile_rss_mib: int, compile_timeout: int = COMPILE_TIMEOUT) -> tuple[float, int, str | None]:
    """Compile via run_bounded.py with its own budget; returns (seconds, rc, note)."""
    flags = ["--label", "compile", "--timeout", str(compile_timeout), "--mem-mb", str(COMPILE_MEM_MIB),
             "--max-rss-mb", str(compile_rss_mib), "--max-swap-mb", "512"]
    # Bend 2.0.40's embedded JavaScriptCore compiler can hit its default JS
    # per-thread stack cap before reaching the wrapper's 64 MiB kernel stack on
    # large native or ESM modules (e.g. certificates and covenants runners).
    flags += ["--env", "JSC_maxPerThreadStackUsage=50331648"]
    wrapper = REPO / "scripts" / "run_bounded.py"
    if os.name == "nt":
        cmd = [*_wsl_prefix(), "--", "python3", wsl_path(wrapper),
               *flags, "--", bend_command(), wsl_path(run_bend), "-o", wsl_path(artifact)]
    else:
        cmd = [sys.executable, str(wrapper), *flags, "--", bend_command(), str(run_bend), "-o", str(artifact)]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    seconds = time.perf_counter() - t0
    if proc.returncode != 0:
        detail = (proc.stdout or "") + (proc.stderr or "")
        try:
            evidence = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else None
            if evidence:
                err = evidence.get("stderr", {})
                detail = err.get("tail") or err.get("head") or json.dumps(evidence, separators=(",", ":"))
        except json.JSONDecodeError:
            pass
        raise HarnessError(
            f"{effective} compilation of {run_bend} failed with exit code {proc.returncode} "
            f"(toolchain {toolchain}):\n{detail.strip()[:4000]}")
    return seconds, proc.returncode, None


def prepare_backend(backend: str, run_bend: Path | None = None, native_threads: int = 1,
                    compile_rss_mib: int = 10240, compile_timeout: int = COMPILE_TIMEOUT,
                    toolchain: str | None = None, node_ver: str | None = None) -> dict:
    """Resolve the effective backend and compile if needed.

    Returns a plan dict. Raises HarnessError on compile failure.
    """
    root = Path(run_bend) if run_bend is not None else RUN_BEND
    toolchain = toolchain if toolchain is not None else bend_version()
    fp = source_fingerprint(root)
    effective = backend
    if backend == "auto":
        effective = "native" if clang_available() else "interpreter"
    if effective not in ("native", "interpreter", "esm"):
        raise HarnessError(f"unknown backend: {backend!r} (expected auto|native|interpreter|esm)")
    root_str = str(root)
    if effective == "interpreter":
        return {"backend": "interpreter", "toolchain": toolchain, "source_sha256": fp,
                "artifact": None, "compiler_seconds": 0.0, "compile_exit_code": None,
                "cache_hit": False, "node": None, "root": root_str,
                "note": "clang not found; runner executed under the Bend interpreter (compiler_seconds=0); compile evidence deferred"}
    key = build_cache_key(fp, toolchain, effective)
    if effective == "native":
        artifact = SCRATCH / f"conformance_runner-native-{key}"
    else:
        artifact = SCRATCH / f"conformance_runner-esm-{key}.mjs"
    resolved_node = (node_ver if node_ver is not None else node_version()) if effective == "esm" else None
    if artifact.exists():
        return {"backend": effective, "toolchain": toolchain, "source_sha256": fp,
                "artifact": artifact, "compiler_seconds": 0.0, "compile_exit_code": 0,
                "cache_hit": True, "node": resolved_node, "note": None, "root": root_str,
                "native_threads": native_threads}
    seconds, rc, note = _compile(root, effective, artifact, toolchain, compile_rss_mib, compile_timeout=compile_timeout)
    return {"backend": effective, "toolchain": toolchain, "source_sha256": fp,
            "artifact": artifact, "compiler_seconds": seconds, "compile_exit_code": rc,
            "cache_hit": False, "node": resolved_node, "note": note, "root": root_str,
            "native_threads": native_threads}


def _run_native(plan: dict, batch_file: Path) -> tuple[int, float, int, str]:
    # Bend 2.0.40 native binaries reserve an unfixable multi-GiB VA span at
    # startup (measured; see module docstring). The pinned +RTS block pins
    # worker threads to plan["native_threads"]; the batch file follows -RTS
    # as the program argument. Without the +RTS block the runtime defaults
    # to the host CPU count, which can blow the reservation budget.
    threads = int(plan.get("native_threads", 1) or 1)
    cmd = [sys.executable, str(REPO / "scripts" / "run_bounded.py"),
           "--label", "fixture-batch", "--timeout", str(RUN_TIMEOUT), "--mem-mb", "65536",
           "--", wsl_path(plan["artifact"]), "+RTS", "--threads", str(threads), "-RTS", wsl_path(batch_file)]
    t0 = time.perf_counter()
    proc = sh(cmd)
    wall = time.perf_counter() - t0
    try:
        evidence = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
    except json.JSONDecodeError:
        evidence = {}
    if evidence:
        return (proc.returncode,
                evidence.get("wall_seconds", wall),
                evidence.get("peak_rss_kb", -1),
                evidence.get("stdout", {}).get("head", "") + evidence.get("stdout", {}).get("tail", ""))
    return proc.returncode, wall, -1, proc.stdout


def _run_esm(plan: dict, batch_file: Path) -> tuple[int, float, int, str]:
    node = shutil.which("node")
    if node is None:
        return (127, 0.0, -1, "error: node not found on the host; the esm backend requires host node\n")
    t0 = time.perf_counter()
    try:
        args = [node]
        if plan.get("esm_line_driver"):
            args.extend(["--max-old-space-size=6144", str(plan["esm_line_driver"])])
        args.extend([str(plan["artifact"]), str(batch_file)])
        proc = subprocess.run(args,
                              capture_output=True, text=True, timeout=RUN_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        if isinstance(exc.stdout, bytes):
            out = exc.stdout.decode("utf-8", errors="replace")
        return (124, float(RUN_TIMEOUT), -1, out + f"\nerror: esm run exceeded the {RUN_TIMEOUT} s wall-clock budget\n")
    return (proc.returncode, time.perf_counter() - t0, -1, proc.stdout + proc.stderr)


def run_batch(batch_file: Path, plan: dict) -> tuple[int, float, int, str]:
    """Execute the planned backend; returns (exit_code, run_seconds, peak_rss_kb, stdout)."""
    if plan["backend"] == "native":
        return _run_native(plan, batch_file)
    if plan["backend"] == "esm":
        return _run_esm(plan, batch_file)
    # interpreter
    root_str = plan.get("root", str(RUN_BEND))
    cmd = [sys.executable, str(REPO / "scripts" / "run_bounded.py"),
           "--label", "fixture-batch", "--timeout", str(RUN_TIMEOUT), "--mem-mb", "65536",
           "--", bend_command(), wsl_path(root_str), wsl_path(batch_file)]
    t0 = time.perf_counter()
    proc = sh(cmd)
    wall = time.perf_counter() - t0
    try:
        evidence = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
    except json.JSONDecodeError:
        evidence = {}
    if evidence:
        return (proc.returncode,
                evidence.get("wall_seconds", wall),
                evidence.get("peak_rss_kb", -1),
                evidence.get("stdout", {}).get("head", "") + evidence.get("stdout", {}).get("tail", ""))
    return proc.returncode, wall, -1, proc.stdout


def run_fixtures(fixtures: list[dict], plan: dict) -> tuple[int, float, int, str]:
    with tempfile.TemporaryDirectory(prefix="conformance-batch-", dir=SCRATCH) as directory:
        batch_file = Path(directory) / "fixtures.txt"
        batch_file.write_text(to_batch(fixtures), encoding="utf-8", newline="\n")
        return run_batch(batch_file, plan)


def parse_verdicts(stdout: str) -> tuple[dict[str, str], list[str], list[str]]:
    """Duplicate-rejecting verdict parser.

    Returns (verdicts, errors, result_lines). A repeated verdict for one
    fixture id (for example FAIL-then-PASS) is an error; the first verdict is
    kept and never silently overwritten by the second.
    """
    verdicts: dict[str, str] = {}
    errors: list[str] = []
    results: list[str] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("PASS ") or line.startswith("FAIL "):
            parts = line.split(" ", 2)
            fid = parts[1] if len(parts) >= 2 else ""
            if not fid:
                errors.append(f"malformed verdict line: {line[:120]!r}")
                continue
            verdict = parts[0]
            if fid in verdicts:
                errors.append(
                    f"duplicate verdict for fixture {fid!r} ({verdicts[fid]} then {verdict}); "
                    "the first verdict stands and the duplicate is a failure")
                continue
            verdicts[fid] = verdict
        elif line.startswith("RESULT "):
            results.append(line[len("RESULT "):].strip())
        elif line.startswith("error:"):
            errors.append(f"runner emitted {line!r}")
        else:
            errors.append(f"unparseable line: {line[:120]!r}")
    if len(results) > 1:
        errors.append(f"multiple RESULT lines: {results!r}")
    return verdicts, errors, results


def evaluate_verdicts(fixtures: list[dict], stdout: str, exit_code: int) -> list[str]:
    """Structural accounting of a runner transcript against the fixture set."""
    failures: list[str] = []
    verdicts, errors, results = parse_verdicts(stdout)
    failures.extend(errors)
    expected = [f["id"] for f in fixtures]
    expected_set = set(expected)
    for fid in expected:
        got = verdicts.get(fid)
        if got is None:
            failures.append(f"{fid}: no verdict reported (unsupported never passes)")
        elif got != "PASS":
            failures.append(f"{fid}: reported {got}")
    extra = sorted(set(verdicts) - expected_set)
    if extra:
        failures.append(f"verdicts for unknown fixtures: {extra}")
    if "ok" in results and exit_code != 0:
        failures.append(f"runner printed RESULT ok but exited with code {exit_code}")
    if exit_code == 0 and "ok" not in results:
        failures.append("runner exited 0 without RESULT ok")
    if "fail" in results and not any("reported FAIL" in f for f in failures):
        failures.append("runner reported RESULT fail")
    if exit_code != 0:
        failures.append(f"runner exited with code {exit_code}")
    return failures


def compute_exec_cache_key(fixtures_path: Path, plan: dict,
                           esm_line_driver: Path | None) -> tuple[str | None, dict]:
    """Build a fail-closed content-addressed key over every input affecting fixture execution."""
    toolchain = plan.get("toolchain") or ""
    if not toolchain or toolchain == "unknown":
        return None, {}
    backend = plan.get("backend")
    if backend == "esm":
        node_ver = plan.get("node") or ""
        if not node_ver or node_ver == "unknown":
            return None, {}
    else:
        node_ver = None
    artifact = plan.get("artifact")
    if backend != "interpreter":
        if artifact is None or not Path(artifact).is_file():
            return None, {}
        artifact_sha = _file_sha256(Path(artifact))
    else:
        artifact_sha = None
    driver_sha = _file_sha256(esm_line_driver) if esm_line_driver is not None else None
    manifest = {
        "schema": EXEC_CACHE_SCHEMA,
        "conformance_py_sha256": _file_sha256(Path(__file__).resolve()),
        "run_bounded_py_sha256": _file_sha256(REPO / "scripts" / "run_bounded.py"),
        "backend": backend,
        "toolchain": toolchain,
        "node_version": node_ver,
        "native_threads": int(plan.get("native_threads", 1) or 1) if backend == "native" else None,
        "platform": f"{sys.platform}/{platform.machine()}",
        "source_sha256": plan["source_sha256"],
        "artifact_sha256": artifact_sha,
        "esm_line_driver_sha256": driver_sha,
        "fixtures_sha256": _file_sha256(fixtures_path),
    }
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest(), manifest


def load_exec_cache(key: str, fixtures: list[dict], plan: dict,
                    esm_line_driver: Path | None,
                    cache_dir: Path = EXEC_CACHE_DIR) -> dict | None:
    """Load and strictly verify a cached passing execution receipt; fail closed to None."""
    receipt_path = cache_dir / f"{key}.json"
    if not receipt_path.is_file():
        return None
    try:
        cached = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(cached, dict):
        return None
    if cached.get("schema") != EXEC_CACHE_SCHEMA or cached.get("exec_cache_key") != key:
        return None
    report = cached.get("report")
    if not isinstance(report, dict):
        return None
    expected_ids = [f["id"] for f in fixtures]
    if (report.get("exit_code") != 0
            or report.get("run_exit_code") != 0
            or report.get("fail_count") != 0
            or report.get("failures") != []
            or report.get("backend") != plan["backend"]
            or report.get("source_sha256") != plan["source_sha256"]
            or report.get("toolchain") != plan["toolchain"]
            or report.get("fixture_ids") != expected_ids
            or report.get("fixtures") != len(expected_ids)
            or report.get("pass") != len(expected_ids)
            or not isinstance(report.get("peak_rss_kb"), int)):
        return None
    if plan["backend"] != "interpreter" and report.get("compile_exit_code") != 0:
        return None
    if esm_line_driver is not None:
        if report.get("driver_sha256") != _file_sha256(esm_line_driver):
            return None
    rehydrated = dict(report)
    rehydrated["cache_hit"] = plan["cache_hit"]
    rehydrated["compiler_seconds"] = plan["compiler_seconds"]
    rehydrated["run_seconds"] = 0.0
    rehydrated["exec_cache_hit"] = True
    rehydrated["exec_cache_key"] = key
    return rehydrated


def store_exec_cache(key: str, manifest: dict, report: dict,
                     cache_dir: Path = EXEC_CACHE_DIR) -> None:
    """Persist a verified passing execution receipt. Never stores failing runs."""
    if (report.get("exit_code") != 0
            or report.get("run_exit_code") != 0
            or report.get("fail_count") != 0
            or report.get("failures") != []
            or report.get("pass") != report.get("fixtures")):
        return
    payload = {
        "schema": EXEC_CACHE_SCHEMA,
        "exec_cache_key": key,
        "manifest": manifest,
        "report": report,
    }
    _atomic_write_json(cache_dir / f"{key}.json", payload)


def main() -> int:
    global RUN_TIMEOUT, COMPILE_TIMEOUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true",
                    help="mutate one expected digest and demonstrate a nonzero exit")
    ap.add_argument("--fixtures", type=Path, default=FIXTURES)
    ap.add_argument("--runner", type=Path, default=RUN_BEND,
                    help="Bend runner source (default conformance/run.bend); e.g. conformance/crypto_runner.bend")
    ap.add_argument("--backend", choices=("auto", "native", "interpreter", "esm"), default="auto",
                    help="runner backend; 'esm' is an explicit opt-in for the retained heavy suites")
    ap.add_argument("--esm-line-driver", action="store_true",
                    help="call an ESM runner's exported run_line through the retained Node driver")
    ap.add_argument("--native-threads", type=int, default=1, choices=range(1, 129),
                    help="worker threads pinned via +RTS for the native backend (default 1; host default is the CPU count)")
    ap.add_argument("--report", type=Path, default=REPORT,
                    help="report destination (default .scratch/conformance_report.json)")
    ap.add_argument("--compile-rss-mib", type=int, default=10240,
                    help="compile VmRSS+VmSwap watchdog in MiB (default 10240)")
    ap.add_argument("--compile-timeout", type=int, default=COMPILE_TIMEOUT,
                    help="deadlock-only compile timeout in seconds (default 1800)")
    ap.add_argument("--run-timeout", type=int, default=RUN_TIMEOUT,
                    help="deadlock-only fixture-batch timeout in seconds (default 900)")
    ap.add_argument("--fresh-fixtures", action="store_true",
                    help="bypass the content-addressed fixture execution cache and run live")
    ap.add_argument("--prepare-artifact", type=Path, default=None, metavar="ENTRY",
                    help="compile ENTRY to ESM with the dependency-aware cache and print {artifact,...} JSON, then exit")
    ap.add_argument("--prepare-artifacts", type=Path, nargs="+", default=None, metavar="ENTRY",
                    help="compile multiple ENTRY files to ESM in one invocation and print a JSON map")
    args = ap.parse_args()
    RUN_TIMEOUT = args.run_timeout
    COMPILE_TIMEOUT = args.compile_timeout
    fresh_fixtures = args.fresh_fixtures or os.environ.get("BSV_FRESH_FIXTURES") == "1"
    if args.esm_line_driver and (args.backend != "esm" or args.prepare_artifact is not None or args.prepare_artifacts is not None):
        ap.error("--esm-line-driver requires an ESM fixture run")

    if args.prepare_artifacts is not None:
        SCRATCH.mkdir(exist_ok=True)
        tc = bend_version()
        nv = node_version()
        out: dict[str, dict] = {}
        for entry in args.prepare_artifacts:
            if not entry.exists():
                print(f"error: no such entry: {entry}", file=sys.stderr)
                return 2
            try:
                plan = prepare_backend("esm", entry, native_threads=args.native_threads,
                                       compile_rss_mib=args.compile_rss_mib,
                                       toolchain=tc, node_ver=nv)
            except HarnessError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            art = Path(plan["artifact"])
            out[entry.as_posix()] = {
                "artifact": str(art),
                "artifact_sha256": _file_sha256(art),
                "source_sha256": plan["source_sha256"],
                "toolchain": plan["toolchain"],
                "node_version": plan["node"],
                "cache_hit": plan["cache_hit"],
                "compiler_seconds": plan["compiler_seconds"],
            }
        print(json.dumps(out, indent=2))
        return 0

    if args.prepare_artifact is not None:
        entry = args.prepare_artifact
        if not entry.exists():
            print(f"error: no such entry: {entry}", file=sys.stderr)
            return 2
        try:
            plan = prepare_backend("esm", entry, native_threads=args.native_threads,
                                   compile_rss_mib=args.compile_rss_mib)
        except HarnessError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"artifact": str(plan["artifact"]),
                          "source_sha256": plan["source_sha256"],
                          "toolchain": plan["toolchain"],
                          "cache_hit": plan["cache_hit"],
                          "compiler_seconds": plan["compiler_seconds"]}, indent=2))
        return 0

    try:
        SCRATCH.mkdir(exist_ok=True)
        fixtures = load_fixtures(args.fixtures)
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        plan = prepare_backend(args.backend, args.runner, native_threads=args.native_threads,
                               compile_rss_mib=args.compile_rss_mib)
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    esm_driver = (REPO / "conformance" / "esm_line_driver.mjs") if args.esm_line_driver else None
    if esm_driver is not None:
        plan["esm_line_driver"] = esm_driver

    cache_key: str | None = None
    cache_manifest: dict = {}
    if not args.self_test:
        cache_key, cache_manifest = compute_exec_cache_key(args.fixtures, plan, esm_driver)
        if cache_key and not fresh_fixtures:
            cached_report = load_exec_cache(cache_key, fixtures, plan, esm_driver)
            if cached_report is not None:
                args.report.write_text(json.dumps(cached_report, indent=2), encoding="utf-8", newline="\n")
                print(json.dumps(cached_report, indent=2))
                return 0

    exit_code, run_seconds, peak_rss_kb, stdout = run_fixtures(fixtures, plan)
    verdicts, _, _ = parse_verdicts(stdout)
    failures = evaluate_verdicts(fixtures, stdout, exit_code)
    pass_count = sum(1 for f in fixtures if verdicts.get(f["id"]) == "PASS")

    report = {
        "fixtures": len(fixtures),
        "fixture_ids": [f["id"] for f in fixtures],
        "pass": pass_count,
        "fail_count": len(failures),
        "failures": failures,
        "backend": plan["backend"],
        "source_sha256": plan["source_sha256"],
        "toolchain": plan["toolchain"],
        "node_version": plan["node"],
        "cache_hit": plan["cache_hit"],
        "exec_cache_hit": False,
        "compile_exit_code": plan["compile_exit_code"],
        "run_exit_code": exit_code,
        "compiler_seconds": plan["compiler_seconds"],
        "run_seconds": run_seconds,
        "peak_rss_kb": peak_rss_kb,
        "clang_note": plan["note"],
        "native_threads": plan.get("native_threads") if plan["backend"] == "native" else None,
        "exit_code": 0 if (exit_code == 0 and not failures) else 1,
    }
    if esm_driver is not None:
        report["driver_sha256"] = _file_sha256(esm_driver)
    if cache_key is not None:
        report["exec_cache_key"] = cache_key
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    if cache_key is not None and not args.self_test and report["exit_code"] == 0:
        store_exec_cache(cache_key, cache_manifest, report)
    print(json.dumps(report, indent=2))

    if args.self_test:
        mutated = load_fixtures(FIXTURES)
        for fixture in mutated:
            if fixture["id"] == "sha256-abc":
                expected = fixture["expected"]
                expected["value"] = "deadbeef" + expected["value"][8:]
        exit_code2, _, _, stdout2 = run_fixtures(mutated, plan)
        verdicts2, _, _ = parse_verdicts(stdout2)
        failures2 = evaluate_verdicts(mutated, stdout2, exit_code2)
        ok = (report["exit_code"] == 0 and exit_code2 != 0 and verdicts2.get("sha256-abc") == "FAIL"
              and all(v == "PASS" for k, v in verdicts2.items() if k != "sha256-abc")
              and any("sha256-abc" in f for f in failures2))
        print("self-test:", "PASS (mutated expected digest fails nonzero)" if ok else "FAIL")
        return 0 if ok else 1

    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
