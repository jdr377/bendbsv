#!/usr/bin/env python3
"""Wave-6 Track E retained checker (bsv-av1e.33, BRC-74).

Usage:
    python -B conformance/core-wave-6/E/check.py [--items E01,E02,E03,E04,E06]
    python -B conformance/core-wave-6/E/check.py --validate
    python -B conformance/core-wave-6/E/check.py --self-test

Compiles runner_wave6e.bend to a native binary and runs the frozen
W6-E*.jsonl fixtures through it (one Bend run at a time, bounded-harness
defaults, no resource overrides). Every case must PASS with
"RESULT ok"; an altered-expectation control batch (one expected value
flipped) must FAIL exactly on the flipped id. Exit nonzero otherwise.
Artifacts stay under .scratch/core-wave-6-E/ (never committed).
"""
import argparse, json, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCRATCH = ROOT / ".scratch" / "core-wave-6-E"
RUNNER_SRC = "conformance/core-wave-6/E/runner_wave6e.bend"
BEND = "bend"  # resolved on the WSL PATH by run_bounded (cf. scripts/proof_groups.py)
ALL_ITEMS = ("E01", "E02", "E03", "E04", "E06")

def load_rows(items):
    rows = []
    for it in items:
        p = HERE / f"W6-{it}.jsonl"
        if not p.is_file():
            raise SystemExit(f"missing fixture file {p}")
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows

def validate(rows, items):
    errs = []
    seen = set()
    want_items = set(items)
    for r in rows:
        rid = r.get("id", "?")
        for k in ("id", "item", "cap", "args", "expected", "note"):
            if k not in r:
                errs.append(f"{rid}: missing field {k}")
        if r.get("item") not in want_items:
            errs.append(f"{rid}: unexpected item {r.get('item')}")
        if rid in seen:
            errs.append(f"{rid}: duplicate id")
        seen.add(rid)
        for a in r.get("args", []):
            if "|" in a or "\n" in a:
                errs.append(f"{rid}: arg contains pipe/newline")
        if not r.get("expected"):
            errs.append(f"{rid}: empty expected")
        if "|" in r.get("expected", "") or "\n" in r.get("expected", ""):
            errs.append(f"{rid}: expected contains pipe/newline")
    for it in items:
        if not any(r["item"] == it for r in rows):
            errs.append(f"item {it}: no rows")
    return errs

def bounded(label, *argv):
    run = subprocess.run(
        [sys.executable, "scripts/run_bounded.py", "--label", label, "--", *argv],
        cwd=ROOT, text=True, capture_output=True, check=False,
    )
    try:
        report = json.loads(run.stdout)
    except ValueError:
        raise RuntimeError(f"{label} failed with {run.returncode}\n{run.stdout[-2000:]}\n{run.stderr[-2000:]}")
    if report["exit_code"] not in (0, 1) or report["stdout"]["truncated"]:
        raise RuntimeError(f"{label}: invalid report exit={report['exit_code']} trunc={report['stdout']['truncated']}")
    if report["exit_code"] == 1 and "compile" in label:
        raise RuntimeError(f"{label} compiler failed\n{report['stderr']['head']}")
    print(f"{label}: exit {report['exit_code']}, {report['wall_seconds']:.3f} s, "
          f"group RSS HWM {report['group_rss_hwm_kb']} KiB")
    return report["exit_code"], report["stdout"]["head"]

def batch_text(rows):
    lines = []
    for r in rows:
        lines.append("|".join([r["id"], r["cap"], *r["args"], r["expected"]]))
    return "\n".join(lines) + "\n"

def parse_verdicts(out):
    verdicts = {}
    result = None
    for line in out.splitlines():
        if line.startswith("PASS "):
            verdicts[line[5:].strip()] = True
        elif line.startswith("FAIL "):
            verdicts[line[5:].split(" ", 1)[0]] = False
        elif line.startswith("RESULT "):
            result = line.strip()
    return verdicts, result

def run_batch(rows, tag):
    text = batch_text(rows)
    batch_rel = f".scratch/core-wave-6-E/batch-{tag}.txt"
    (ROOT / batch_rel).write_text(text, encoding="utf-8", newline="\n")
    code, out = bounded(f"w6e-run-{tag}", ".scratch/core-wave-6-E/runner_wave6e", batch_rel)
    return code, out

def self_test():
    rows = load_rows(ALL_ITEMS)
    assert validate(rows, ALL_ITEMS) == [], "clean fixtures must validate"
    dup = rows + [dict(rows[0])]
    assert any("duplicate id" in e for e in validate(dup, ALL_ITEMS)), "duplicate id not caught"
    bad = [dict(r) for r in rows]
    bad[0] = dict(bad[0], args=["a|b"])
    assert any("pipe" in e for e in validate(bad, ALL_ITEMS)), "pipe arg not caught"
    bad2 = [dict(r) for r in rows]
    bad2[0] = dict(bad2[0], expected="")
    assert any("empty expected" in e for e in validate(bad2, ALL_ITEMS)), "empty expected not caught"
    print(f"self-test ok ({len(rows)} fixture rows structurally checked)")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--items", default=",".join(ALL_ITEMS))
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    items = tuple(s.strip() for s in args.items.split(",") if s.strip())
    rows = load_rows(items)
    errs = validate(rows, items)
    if errs:
        for e in errs:
            print("INVALID", e)
        return 1
    print(f"fixtures valid: {len(rows)} rows across {','.join(items)}")
    if args.validate:
        return 0
    if args.self_test:
        self_test()
        return 0
    SCRATCH.mkdir(parents=True, exist_ok=True)
    bounded("w6e-compile", BEND, RUNNER_SRC, "-o", ".scratch/core-wave-6-E/runner_wave6e")
    if not (SCRATCH / "runner_wave6e").is_file():
        print("FAIL compile produced no binary")
        return 1
    code, out = run_batch(rows, "main")
    verdicts, result = parse_verdicts(out)
    want_ids = {r["id"] for r in rows}
    got_ids = set(verdicts)
    failed = sorted(i for i, ok in verdicts.items() if not ok)
    missing = sorted(want_ids - got_ids)
    extra = sorted(got_ids - want_ids)
    per_item = {}
    for r in rows:
        per_item.setdefault(r["item"], [0, 0])
        per_item[r["item"]][0] += 1
        if verdicts.get(r["id"]):
            per_item[r["item"]][1] += 1
    for it in sorted(per_item):
        tot, ok = per_item[it]
        print(f"{it}: {ok}/{tot} PASS")
    ok_all = (code == 0 and result == "RESULT ok" and not failed and not missing and not extra)
    # altered-expectation control: flip the first row's expectation
    flipped = [dict(r) for r in rows]
    flipped[0] = dict(flipped[0], expected=flipped[0]["expected"] + "x")
    ccode, cout = run_batch(flipped, "control")
    cverdicts, cresult = parse_verdicts(cout)
    control_ok = (cverdicts.get(rows[0]["id"]) is False and cresult == "RESULT fail")
    print(f"altered-expectation control (flipped {rows[0]['id']}): "
          f"{'rejected as required' if control_ok else 'NOT rejected'}")
    if failed:
        print("FAIL ids:", ", ".join(failed[:20]), "..." if len(failed) > 20 else "")
    if missing:
        print("missing verdicts:", ", ".join(missing[:20]))
    if extra:
        print("unexpected verdicts:", ", ".join(extra[:20]))
    print("RESULT", "ok" if (ok_all and control_ok) else "fail",
          f"({len(want_ids) - len(failed)}/{len(want_ids)} pass, control={'ok' if control_ok else 'BAD'})")
    return 0 if (ok_all and control_ok) else 1

if __name__ == "__main__":
    raise SystemExit(main())
