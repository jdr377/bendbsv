#!/usr/bin/env python3
"""Historical W17 baseline on its original revision.

Builds a disposable archive of bbfb6a9 (pkgs + scripts only), compiles
receive_discovery.bend with that revision's own conformance harness, and runs
the unmodified W17 pure runner on the three coordinator prefixes (funded cut
to lengths 6, 8 and 9; frontier 6, gap_limit 3).

It asserts the OLD defect, which is why the semantics changed: all three
prefixes are indistinguishable - each reports "recovered" with hits 0,2,5 -
even though only the nine-observation prefix reaches the pin's stop rule.
This is a retained historical control, not a claim about the current tree.

    python3 -B conformance/core-wave-18/A/w18_a_baseline.py <fresh-run-dir>
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REVISION = "bbfb6a9087de0555af18675e59a9204603fe751a"
W17_RUNNER = ROOT / "conformance/core-wave-17/B/w17_b_pure_runner.mjs"
PREFIX_CORPUS = HERE / "w18_a_prefix_corpus.json"


def run(argv, cwd):
    r = subprocess.run([str(a) for a in argv], cwd=cwd, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise SystemExit(f"FAIL {argv[0]} in {cwd}:\n{(r.stdout + r.stderr)[-3000:]}")
    return r.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run_dir", type=Path)
    args = ap.parse_args()
    out = args.run_dir.resolve()
    if out.exists() and any(out.iterdir()):
        print(f"FAIL run-dir-not-fresh {out}")
        return 1
    out.mkdir(parents=True, exist_ok=True)
    src = out / "src"
    src.mkdir()
    archive = out / "bbfb6a9.tar"
    run(["git", "archive", "--format=tar", "-o", str(archive), REVISION, "pkgs", "scripts"], ROOT)
    with tarfile.open(archive) as tf:
        tf.extractall(src, filter="data")
    (src / ".scratch").mkdir(exist_ok=True)
    plan = json.loads(run([sys.executable, "-B", "scripts/conformance.py",
                           "--prepare-artifact", "pkgs/protocols/receive_discovery.bend"], src))
    rows = [json.loads(line) for line in
            run(["node", W17_RUNNER, plan["artifact"], PREFIX_CORPUS], ROOT).splitlines()
            if line.startswith("{")]
    (out / "baseline-rows.jsonl").write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf8")
    expected = {"w18-a-before-prefix-6", "w18-a-before-prefix-8", "w18-a-before-prefix-9"}
    if {r["case"] for r in rows} != expected:
        print("FAIL baseline case cohort")
        return 1
    for row in rows:
        result = row["result"]
        if result.get("result") != "recovered" or result.get("hits") != ["0", "2", "5"]:
            print(f"FAIL baseline {row['case']} is not the retained W17 behaviour: {json.dumps(result)}")
            return 1
    # The archive and its extraction are disposable; the rows and the artifact
    # source hash are the evidence.
    (out / "artifact.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf8")
    for leftover in (archive, src):
        if leftover.is_dir():
            import shutil
            shutil.rmtree(leftover)
        elif leftover.exists():
            leftover.unlink()
    print(f"W17_BASELINE_OK revision={REVISION[:7]} prefixes=3 indistinguishable=3 "
          f"artifact_source={plan['source_sha256'][:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
