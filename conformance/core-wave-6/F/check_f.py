"""Wave-6 Track F checker (bsv-av1e.34): structural validation, altered-
expectation controls, and execution of the frozen F fixtures against
freshly prepared Bend artifacts (bounded repo harness defaults).

Stages:
  --stage core     f_runner.bend artifact + f_driver.mjs vs fixtures.jsonl
  --stage cli      cli/verify_core.bend artifact + cli/verify.mjs vs cli_fixtures.jsonl
  --stage retained fresh verify_core artifact + retained test-cli.mjs (F06)
  (default: all)   plus --self-test altered-expectation controls

Never invokes scripts/verify.ps1 or --verdict. Resource limits are the
defaults of scripts/conformance.py / scripts/run_bounded.py.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = shutil.which("node")


def load_jsonl(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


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


def run_core(artifact, fixtures):
    r = subprocess.run([NODE, str(HERE / "f_driver.mjs"), artifact, str(fixtures)],
                       cwd=ROOT, capture_output=True, text=True, timeout=3600)
    passes = [l[5:] for l in r.stdout.splitlines() if l.startswith("PASS ")]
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


def mutated(rows, kind):
    import copy
    rows = copy.deepcopy(rows)
    if kind == "core":
        rows[0]["expected"]["value"] = rows[0]["expected"]["value"] + "-ALTERED"
    else:
        rows[0]["expected"]["detail"] = "ALTERED-DETAIL"
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["core", "cli", "retained", "all"], default="all")
    ap.add_argument("--self-test", action="store_true", help="run altered-expectation controls only")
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

    core_art = cli_art = None
    if a.stage in ("core", "all") or a.self_test:
        core_art, plan = prepare("conformance/core-wave-6/F/f_runner.bend")
        print(f"f_runner artifact: {core_art} sha={plan.get('source_sha256')}")
    if a.stage in ("cli", "retained", "all") or a.self_test:
        cli_art, plan = prepare("cli/verify_core.bend")
        print(f"verify_core artifact: {cli_art} sha={plan.get('source_sha256')}")

    ok_all = True
    if a.self_test:
        # Altered-expectation control (core): exactly the mutated row fails.
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "fixtures.jsonl"
            bad.write_text("".join(json.dumps(r) + "\n" for r in mutated(rows, "core")))
            code, passes, fails, _ = run_core(core_art, bad)
            good = code != 0 and len(fails) == 1 and fails[0].startswith(f"FAIL {rows[0]['id']} ")
            print(f"{'PASS' if good else 'FAIL'} altered-core-control")
            ok_all &= good
            # Altered-expectation control (CLI): exactly the mutated row fails.
            p2, f2 = run_cli(cli_art, mutated(cli_rows, "cli"))
            good2 = len(f2) == 1 and f2[0].startswith(f"FAIL {cli_rows[0]['id']} ")
            print(f"{'PASS' if good2 else 'FAIL'} altered-cli-control")
            ok_all &= good2
        print("RESULT ok" if ok_all else "RESULT fail")
        return 0 if ok_all else 1

    if a.stage in ("core", "all"):
        code, passes, fails, tail = run_core(core_art, a.fixtures)
        for l in fails:
            print(l)
        print(f"core: {len(passes)}/{len(rows)} pass")
        ok_all &= code == 0 and len(passes) == len(rows) and not fails
        if fails:
            print(tail[-3000:])
    if a.stage in ("cli", "all"):
        passes, fails = run_cli(cli_art, cli_rows)
        for l in fails:
            print(l)
        print(f"cli: {len(passes)}/{len(cli_rows)} pass")
        ok_all &= len(passes) == len(cli_rows) and not fails
    if a.stage in ("retained", "all"):
        r = subprocess.run([NODE, "conformance/fixtures/batch-v-main/verify/test-cli.mjs", "--core", cli_art],
                           cwd=ROOT, capture_output=True, text=True, timeout=3600)
        print(r.stdout[-3000:])
        if r.returncode != 0:
            print(r.stderr[-1000:])
        ok_all &= r.returncode == 0 and "RESULT ok" in r.stdout
    print("RESULT ok" if ok_all else "RESULT fail")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
