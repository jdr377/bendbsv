#!/usr/bin/env python3
"""Wave-6 track B checker (bsv-j64p.268, packages B01-B06).

Usage (from repo root):
    python -B conformance/core-wave-6/B/check_wave6_b.py --validate
    python -B conformance/core-wave-6/B/check_wave6_b.py

--validate: pin-hash check (where ReferenceRepos is present) plus the
independent Python oracle regeneration check. No Bend runs.
Default: validate, then compile+run the Bend runner over the frozen
fixtures via scripts/conformance.py (ESM backend + line driver), then
an altered-expectation negative control (one mutated expected value
must fail for exactly that id). Exit 0 iff all stages pass.
"""
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN_NUMBERS = [2, 56, 117, 125, 167, 202, 232, 370]
RUNNER = "conformance/core-wave-6/B/runner.bend"
FIXTURES = "conformance/core-wave-6/B/fixtures.jsonl"
SCRATCH = ROOT / ".scratch" / "wave6b"

FAILURES = []


def record(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + (f" {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label)
    return ok


def load_oracle():
    spec = importlib.util.spec_from_file_location("w6b_oracle", HERE / "oracle.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_pins():
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    by_num = {s["number"]: s for s in cov["standards"]}
    for n in PIN_NUMBERS:
        entry = by_num.get(n)
        if entry is None:
            record(False, f"pin-b{1000+n}", f"BRC-{n} absent from brc-coverage.json")
            continue
        p = ROOT / entry["path"]
        if not p.exists():
            print(f"INFO pin BRC-{n:04d} local file absent in this worktree "
                  f"({entry['path']}); pinned hash recorded, verification not feasible here")
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        record(h == entry["sha256"], f"pin BRC-{n:04d}",
               f"{entry['path']} sha256={'match' if h == entry['sha256'] else 'MISMATCH'}")


def check_oracle():
    oracle = load_oracle()
    fixtures = oracle.build_fixtures()
    text = "".join(json.dumps(f, ensure_ascii=False, separators=(",", ":")) + "\n"
                   for f in fixtures)
    current = (ROOT / FIXTURES).read_text(encoding="utf-8")
    ok = current == text
    record(ok, "oracle-fixtures-frozen",
           f"{len(fixtures)} fixtures; frozen file {'matches' if ok else 'DIFFERS FROM'} oracle regeneration")
    # oracle self-checks already asserted inside build_fixtures/brc56_rows
    info = oracle.brc2_shared_x_info()
    print(f"INFO BRC-2 control shared X: leading_zero_bytes={info['leading_zero_bytes']} "
          f"published_matches_minimal={info['published_matches_minimal']} "
          f"published_matches_fixed32={info['published_matches_fixed32']}")
    return fixtures


def run_conformance(fixture_path, report_path, label, backend="esm"):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-B", "scripts/conformance.py",
           "--runner", RUNNER, "--fixtures", str(fixture_path),
           "--backend", backend,
           "--report", str(report_path)]
    if backend == "esm":
        cmd.insert(cmd.index("--report"), "--esm-line-driver")
    print("RUN " + " ".join(cmd))
    cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                        encoding="utf-8", errors="replace")
    out = cp.stdout + cp.stderr
    # conformance.py prints its JSON report last; also read the file.
    report = None
    if report_path.exists():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:
            report = None
    print(f"INFO {label} exit={cp.returncode} "
          f"pass={(report or {}).get('pass')} fail_count={(report or {}).get('fail_count')}")
    for f in ((report or {}).get("failures") or [])[:40]:
        print(f"INFO {label} failure: {f}")
    return cp.returncode, report, out


def check_run(fixtures):
    # Large MIME entities (8 KiB headers hex-encoded) overflow the JS
    # stack in the ESM backend's non-tail hex decode; those fixtures run
    # on the interpreter backend (no crypto on that path). All other
    # fixtures run on ESM for speed (limb HMAC derivation).
    large = [f for f in fixtures
             if f["capability"] == "mime" and any(len(a) > 4096 for a in f.get("args", []))]
    large_ids = {f["id"] for f in large}
    small = [f for f in fixtures if f["id"] not in large_ids]
    SCRATCH.mkdir(parents=True, exist_ok=True)
    small_path = SCRATCH / "fixtures_esm.jsonl"
    small_path.write_text(
        "".join(json.dumps(f, ensure_ascii=False, separators=(",", ":")) + "\n"
                for f in small), encoding="utf-8")
    code1, rep1, _ = run_conformance(str(small_path.relative_to(ROOT)),
                                     SCRATCH / "report.json", "wave6b-run-esm")
    code2, rep2 = 0, None
    if large:
        large_path = SCRATCH / "fixtures_mime_large.jsonl"
        large_path.write_text(
            "".join(json.dumps(f, ensure_ascii=False, separators=(",", ":")) + "\n"
                    for f in large), encoding="utf-8")
        code2, rep2, _ = run_conformance(str(large_path.relative_to(ROOT)),
                                         SCRATCH / "report_mime_large.json",
                                         "wave6b-run-mime-interpreter",
                                         backend="interpreter")
    total_pass = ((rep1 or {}).get("pass") or 0) + ((rep2 or {}).get("pass") or 0)
    got_ids = list((rep1 or {}).get("fixture_ids") or []) + list((rep2 or {}).get("fixture_ids") or [])
    ok = (code1 == 0 and code2 == 0 and total_pass == len(fixtures)
          and set(got_ids) == {f["id"] for f in fixtures}
          and not ((rep1 or {}).get("failures") or [])
          and not ((rep2 or {}).get("failures") or []))
    record(ok, "wave6b-bend-run",
           f"esm_exit={code1} interp_exit={code2} pass={total_pass}/{len(fixtures)} "
           f"(large-mime fixtures: {len(large)} on interpreter)")
    return ok


def check_negative_control(fixtures):
    target = next(f for f in fixtures if f["id"] == "w6b-b01-pp-valid-even")
    mutated = dict(target)
    mutated = json.loads(json.dumps(mutated))
    mutated["expected"] = {"kind": "value", "value": "ok:sats"}  # deliberately wrong
    mut_path = SCRATCH / "mutated.jsonl"
    mut_path.parent.mkdir(parents=True, exist_ok=True)
    mut_path.write_text(json.dumps(mutated, ensure_ascii=False) + "\n", encoding="utf-8")
    report_path = SCRATCH / "report_mutated.json"
    code, report, _out = run_conformance(str(mut_path.relative_to(ROOT)), report_path,
                                         "wave6b-negative-control")
    failures = (report or {}).get("failures") or []
    ok = (code != 0 and (report or {}).get("pass") == 0
          and any(f.startswith(target["id"]) for f in failures))
    record(ok, "wave6b-altered-expectation-control",
           f"exit={code} failures={failures}")


def main():
    validate_only = "--validate" in sys.argv[1:]
    check_pins()
    fixtures = check_oracle()
    if not validate_only:
        check_run(fixtures)
        check_negative_control(fixtures)
    print("RESULT " + ("ok" if not FAILURES else "fail"))
    if FAILURES:
        print("failures: " + ", ".join(FAILURES))
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    raise SystemExit(main())
