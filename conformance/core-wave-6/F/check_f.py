"""Wave-6 Track F checker (bsv-av1e.34): structural validation, altered-
expectation controls, and execution of the frozen F fixtures against
freshly prepared Bend artifacts (bounded repo harness defaults).

Stages (run separately, one heavy job each; --stage all runs all three):
  --stage core     f_runner.bend artifact + f_driver.mjs vs fixtures.jsonl
  --stage cli      cli/verify_core.bend artifact + cli/verify.mjs vs cli_fixtures.jsonl
  --stage retained fresh verify_core artifact + retained test-cli.mjs (F06)
  --self-test      altered-expectation controls ONLY (no execution credit)

Execution receipts (T03): every execution stage emits one
``F-RECEIPT {json}`` line binding the exact ordered expected/pass/fail ID
lists, the altered-expectation control target and its rejected verdict,
the invocation command, SHA-256 of every input (fixtures, entries,
drivers, this checker, retained lane), the prepared artifact plan hash,
and the tested git revision + clean flag. A stage passes only when the
pass ID list equals the fixture ID list exactly (missing, duplicated,
extra, or reordered IDs fail), the driver/CLI exit and RESULT line are
correct, the altered control is rejected on exactly its target ID, and
the input digests are unchanged after the run. ``execution_credit`` is
additionally false on a dirty tree or missing revision. The self-test
receipt is scope_kind ``self-test-only`` with ``execution_credit``
false and empty ID lists: it never substitutes for execution.

Never invokes scripts/verify.ps1 or --verdict. Resource limits are the
defaults of scripts/conformance.py / scripts/run_bounded.py.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = shutil.which("node")
RETAINED_DIR = ROOT / "conformance" / "fixtures" / "batch-v-main" / "verify"
RETAINED_FIXTURES = RETAINED_DIR / "fixtures.jsonl"
RETAINED_DRIVER = RETAINED_DIR / "test-cli.mjs"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")


def load_jsonl(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rel(path):
    try:
        return Path(path).resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def git_revision():
    """(HEAD sha or None, clean or None) for the tested revision."""
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, timeout=60)
        status = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                                capture_output=True, text=True, timeout=60)
    except Exception:  # noqa: BLE001
        return None, None
    rev = head.stdout.strip() if head.returncode == 0 else ""
    clean = (status.returncode == 0 and not status.stdout.strip()) if status.returncode == 0 else None
    return (rev or None), clean


def input_hashes(fixtures, cli_fixtures):
    """(digests by repo-relative path, missing paths) over every input a
    receipt must bind. Recomputed before and after a stage; any drift is a
    stale stage and fails it."""
    paths = [Path(fixtures), Path(cli_fixtures),
             HERE / "f_runner.bend", HERE / "f_driver.mjs", HERE / "check_f.py",
             ROOT / "cli" / "verify_core.bend", ROOT / "cli" / "verify.mjs",
             RETAINED_FIXTURES, RETAINED_DRIVER]
    digests, missing = {}, []
    for p in paths:
        if p.is_file():
            digests[rel(p)] = sha256_file(p)
        else:
            missing.append(rel(p))
    return digests, missing


def validate(rows, cli_rows):
    errs = []
    ids = [r["id"] for r in rows] + [r["id"] for r in cli_rows]
    if len(ids) != len(set(ids)):
        errs.append("duplicate fixture ids")
    cards = Counter(r.get("card") for r in rows + cli_rows)
    for c in ["F01", "F02", "F03", "F04", "F05"]:
        if cards.get(c, 0) < 3:
            errs.append(f"card {c} has only {cards.get(c, 0)} rows (need >=3: permitted + forbidden + boundary)")
    for r in rows + cli_rows:
        if not r.get("id"):
            errs.append("fixture row missing id")
        if not r.get("expected"):
            errs.append(f"{r.get('id')}: missing expected")
        if not r.get("source"):
            errs.append(f"{r.get('id')}: missing source/oracle")
    return errs


def prepare(entry):
    out = subprocess.run([sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", entry],
                         cwd=ROOT, capture_output=True, text=True, timeout=3600)
    if out.returncode != 0:
        raise RuntimeError(f"prepare-artifact failed for {entry}: {out.stdout[-500:]} {out.stderr[-500:]}")
    candidates = [out.stdout]
    for line in reversed(out.stdout.splitlines()):
        candidates.append(line)
    for cand in candidates:
        try:
            plan = json.loads(cand)
        except ValueError:
            continue
        if isinstance(plan, dict) and plan.get("artifact"):
            p = Path(plan["artifact"])
            return str(p if p.is_absolute() else (ROOT / p).resolve()), plan
    raise RuntimeError(f"prepare-artifact returned no artifact for {entry}: {out.stdout[-500:]}")


def artifact_info(entry, artifact, plan):
    if not isinstance(plan.get("source_sha256"), str) or not HEX64.match(plan["source_sha256"]):
        raise RuntimeError(f"prepare-artifact plan for {entry} lacks a source_sha256 hash (cannot bind inputs)")
    apath = Path(artifact)
    if not apath.is_file() or apath.stat().st_size == 0:
        raise RuntimeError(f"prepared artifact for {entry} missing/empty: {artifact}")
    return {"entry": entry, "path": str(apath), "source_sha256": plan["source_sha256"],
            "artifact_sha256": sha256_file(apath)}


def run_core(artifact, fixtures):
    r = subprocess.run([NODE, str(HERE / "f_driver.mjs"), artifact, str(fixtures)],
                       cwd=ROOT, capture_output=True, text=True, timeout=3600)
    passes = [l[5:].strip() for l in r.stdout.splitlines() if l.startswith("PASS ")]
    fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL ")]
    return r.returncode, passes, fails, r.stdout + r.stderr


def run_cli(artifact, cli_rows):
    passes, fails = [], []
    for row in cli_rows:
        r = subprocess.run([NODE, "cli/verify.mjs", "--core", artifact, "--stdin"],
                           cwd=ROOT, input=json.dumps(row["request"]) + "\n",
                           capture_output=True, text=True, timeout=600)
        ok, why = False, ""
        try:
            got = json.loads(r.stdout.strip().splitlines()[0])
            exp = row["expected"]
            ok = (r.returncode == 0 and got.get("id") == row["request"]["id"] and
                  all(got.get(k) == exp[k] for k in ("outcome", "scope", "detail")) and
                  not r.stderr.strip())
            why = f"exit={r.returncode} got={got} stderr={r.stderr.strip()[:160]}"
        except Exception as e:  # noqa: BLE001
            why = f"exit={r.returncode} stdout={r.stdout[:160]} stderr={r.stderr[:160]} ({e})"
        if ok:
            passes.append(row["id"])
        else:
            fails.append(f"FAIL {row['id']} {why}")
    return passes, fails


def run_retained(artifact, fixtures=None):
    argv = [NODE, str(RETAINED_DRIVER), "--core", artifact]
    if fixtures is not None:
        argv += ["--fixtures", str(fixtures)]
    r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=3600)
    passes = [l[5:].strip() for l in r.stdout.splitlines() if l.startswith("PASS ")]
    fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL ")]
    result_ok = any(l.strip() == "RESULT ok" for l in r.stdout.splitlines())
    return r.returncode, passes, fails, result_ok, r.stdout, r.stderr


def id_of_fail(line):
    parts = line.split()
    return parts[1] if len(parts) > 1 else ""


def exact_id_problems(label, expected, passes, fails):
    """Shortened, duplicated, extra, or reordered ID sets all fail."""
    problems = []
    if len(passes) != len(set(passes)):
        dups = sorted({i for i in passes if passes.count(i) > 1})
        problems.append(f"{label}: duplicate PASS ids {dups}")
    if passes != list(expected):
        missing = [i for i in expected if i not in passes]
        extra = [i for i in passes if i not in expected]
        if missing:
            problems.append(f"{label}: missing/shortened PASS ids {missing}")
        if extra:
            problems.append(f"{label}: unexpected PASS ids {extra}")
        if not missing and not extra:
            problems.append(f"{label}: PASS id order differs from fixture order")
    if fails:
        problems.append(f"{label}: {len(fails)} FAIL line(s), first: {fails[0][:160]}")
    return problems


def mutated(rows, kind):
    import copy
    rows = copy.deepcopy(rows)
    if kind == "core":
        rows[0]["expected"]["value"] = rows[0]["expected"]["value"] + "-ALTERED"
    else:
        rows[0]["expected"]["detail"] = "ALTERED-DETAIL"
    return rows


def core_control(core_art, rows):
    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "fixtures.jsonl"
        bad.write_text("".join(json.dumps(r) + "\n" for r in mutated(rows, "core")))
        code, passes, fails, _ = run_core(core_art, bad)
    rejected = code != 0 and len(fails) == 1 and id_of_fail(fails[0]) == rows[0]["id"] \
        and rows[0]["id"] not in passes
    return {"target": rows[0]["id"], "rejected": bool(rejected)}


def cli_control(cli_art, cli_rows):
    _, fails = run_cli(cli_art, mutated(cli_rows, "cli"))
    rejected = len(fails) == 1 and id_of_fail(fails[0]) == cli_rows[0]["id"]
    return {"target": cli_rows[0]["id"], "rejected": bool(rejected)}


def retained_control(cli_art, retained_rows):
    import copy
    if not retained_rows:
        return {"target": None, "rejected": False, "note": "no retained rows"}
    bad = copy.deepcopy(retained_rows)
    exp = bad[0].get("expected") or {}
    if "outcome" in exp:
        exp["outcome"] = "ALTERED-OUTCOME"
    elif "detail" in exp:
        exp["detail"] = "ALTERED-DETAIL"
    else:
        return {"target": bad[0].get("id"), "rejected": False,
                "note": "first retained row has no outcome/detail field to alter"}
    target = bad[0]["id"]
    with tempfile.TemporaryDirectory() as td:
        bad_path = Path(td) / "fixtures.jsonl"
        bad_path.write_text("".join(json.dumps(r) + "\n" for r in bad))
        code, passes, fails, result_ok, _out, _err = run_retained(cli_art, bad_path)
    rejected = code != 0 and not result_ok and [id_of_fail(f) for f in fails] == [target] \
        and target not in passes
    return {"target": target, "rejected": bool(rejected)}


def emit_receipt(record):
    print("F-RECEIPT " + json.dumps(record, sort_keys=True, separators=(",", ":")))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["core", "cli", "retained", "all"], default="all")
    ap.add_argument("--self-test", action="store_true", help="run altered-expectation controls only (no execution credit)")
    ap.add_argument("--fixtures", default=str(HERE / "fixtures.jsonl"))
    ap.add_argument("--cli-fixtures", default=str(HERE / "cli_fixtures.jsonl"))
    a = ap.parse_args()
    if not NODE:
        print("FAIL harness node not found"); return 1
    rows, cli_rows = load_jsonl(a.fixtures), load_jsonl(a.cli_fixtures)
    errs = validate(rows, cli_rows)
    if errs:
        for e in errs:
            print(f"FAIL structure {e}")
        print("RESULT fail"); return 1
    print(f"structure ok: {len(rows)} core rows, {len(cli_rows)} CLI rows")

    revision, clean = git_revision()
    inputs_pre, missing_inputs = input_hashes(a.fixtures, a.cli_fixtures)
    if missing_inputs:
        print(f"FAIL inputs missing (cannot bind receipt): {missing_inputs}")
        print("RESULT fail"); return 1
    if revision is None or not HEX40.match(revision):
        print("FAIL tested revision missing/not a git hash (cannot bind receipt)")
        print("RESULT fail"); return 1

    stages = ["core", "cli", "retained"] if a.stage == "all" else [a.stage]
    core_art = cli_art = core_info = cli_info = None
    if "core" in stages or a.self_test:
        core_art, plan = prepare("conformance/core-wave-6/F/f_runner.bend")
        core_info = artifact_info("conformance/core-wave-6/F/f_runner.bend", core_art, plan)
        print(f"f_runner artifact: {core_art} sha={plan.get('source_sha256')}")
    if any(s in stages for s in ("cli", "retained")) or a.self_test:
        cli_art, plan = prepare("cli/verify_core.bend")
        cli_info = artifact_info("cli/verify_core.bend", cli_art, plan)
        print(f"verify_core artifact: {cli_art} sha={plan.get('source_sha256')}")

    def base_receipt(stage, scope_kind):
        return {"receipt": "w6f-check", "track": "F", "stage": stage,
                "scope_kind": scope_kind, "command": list(sys.argv),
                "revision": revision, "clean": clean,
                "input_sha256": inputs_pre,
                "artifact": {"core": core_info, "cli": cli_info}}

    if a.self_test:
        # Altered-expectation controls only. Distinct from execution: the
        # receipt claims no fixture IDs and earns no execution credit.
        c_core = core_control(core_art, rows)
        print(f"{'PASS' if c_core['rejected'] else 'FAIL'} altered-core-control")
        c_cli = cli_control(cli_art, cli_rows)
        print(f"{'PASS' if c_cli['rejected'] else 'FAIL'} altered-cli-control")
        ok_all = c_core["rejected"] and c_cli["rejected"]
        rec = base_receipt("self-test", "self-test-only")
        rec.update({"execution_credit": False, "status": "PASS" if ok_all else "FAIL",
                    "expected_ids": [], "pass_ids": [], "fail_ids": [],
                    "controls": {"core": c_core, "cli": c_cli}})
        emit_receipt(rec)
        print("RESULT ok" if ok_all else "RESULT fail")
        return 0 if ok_all else 1

    retained_rows = load_jsonl(RETAINED_FIXTURES)
    retained_ids = [r["id"] for r in retained_rows]
    core_ids = [r["id"] for r in rows]
    cli_ids = [r["id"] for r in cli_rows]

    ok_all = True
    for stage in stages:
        problems, expected, passes, fail_ids, controls = [], [], [], [], {}
        if stage == "core":
            expected = core_ids
            code, passes, fails, tail = run_core(core_art, a.fixtures)
            fail_ids = [id_of_fail(f) for f in fails]
            problems += exact_id_problems("core", expected, passes, fails)
            if code != 0:
                problems.append(f"core: driver exit {code} != 0")
            if not any(l.strip() == "RESULT ok" for l in tail.splitlines()):
                problems.append("core: driver lacks exact RESULT ok line")
            if fails:
                print(tail[-3000:])
            controls["core"] = core_control(core_art, rows) if not problems else \
                {"target": core_ids[0] if core_ids else None, "rejected": False, "note": "skipped: unmutated run failed"}
            if not controls["core"]["rejected"]:
                problems.append(f"core: altered control not rejected on exactly {controls['core'].get('target')}")
        elif stage == "cli":
            expected = cli_ids
            passes, fails = run_cli(cli_art, cli_rows)
            fail_ids = [id_of_fail(f) for f in fails]
            problems += exact_id_problems("cli", expected, passes, fails)
            controls["cli"] = cli_control(cli_art, cli_rows) if not problems else \
                {"target": cli_ids[0] if cli_ids else None, "rejected": False, "note": "skipped: unmutated run failed"}
            if not controls["cli"]["rejected"]:
                problems.append(f"cli: altered control not rejected on exactly {controls['cli'].get('target')}")
        else:  # retained
            expected = retained_ids
            code, passes, fails, result_ok, out, err = run_retained(cli_art)
            fail_ids = [id_of_fail(f) for f in fails]
            problems += exact_id_problems("retained", expected, passes, fails)
            if code != 0:
                problems.append(f"retained: driver exit {code} != 0")
            if not result_ok:
                problems.append("retained: driver lacks exact RESULT ok line")
            if problems:
                print(out[-3000:])
                if err.strip():
                    print(err[-1000:])
            controls["retained"] = retained_control(cli_art, retained_rows) if not problems else \
                {"target": retained_ids[0] if retained_ids else None, "rejected": False, "note": "skipped: unmutated run failed"}
            if not controls["retained"]["rejected"]:
                problems.append(f"retained: altered control not rejected on exactly {controls['retained'].get('target')}")

        inputs_post, missing_post = input_hashes(a.fixtures, a.cli_fixtures)
        if missing_post or inputs_post != inputs_pre:
            problems.append(f"{stage}: inputs changed during run (stale stage: missing={missing_post})")

        credit = not problems and clean is True
        rec = base_receipt(stage, "execution")
        rec.update({"execution_credit": bool(credit),
                    "status": "PASS" if not problems else "FAIL",
                    "expected_ids": expected, "pass_ids": passes, "fail_ids": fail_ids,
                    "controls": controls, "problems": problems})
        emit_receipt(rec)
        for p in problems:
            print(f"FAIL {p}")
        print(f"{stage}: {len(passes)}/{len(expected)} pass")
        ok_all &= not problems
    print("RESULT ok" if ok_all else "RESULT fail")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
