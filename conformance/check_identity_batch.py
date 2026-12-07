"""Run the retained identity batch and require the exact negative-control failure."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    "identity-tokens": ("fungible-ok-lane", 24),
    "proof-tokens": ("merkle-ok-lane", 6),
    "onboarding": ("derived-ok-lane", 8),
    "token-markets": ("exchange-ok-lane", 6),
    "licensed-content": ("licensed-ok-lane", 10),
}


def check(runner, batch, name, ids, rejected=None):
    proc = subprocess.run(
        [sys.executable, "scripts/run_bounded.py", "--label", name, "--",
         str(Path.home() / ".bend/bin/bend"), str(runner), str(batch)],
        cwd=ROOT, capture_output=True, text=True,
    )
    report = json.loads(proc.stdout)
    stdout = report["stdout"]
    lines = [line for line in stdout["head"].splitlines() if line.strip()]
    expected = [f"FAIL {case} mismatch" if case == rejected else f"PASS {case}" for case in ids]
    expected.append("RESULT fail" if rejected else "RESULT ok")
    exit_code = 1 if rejected else 0
    if (proc.returncode != exit_code or report["exit_code"] != exit_code
            or stdout["truncated"] or lines != expected):
        raise SystemExit(f"{name}: unexpected fixture result\n{proc.stdout}\n{proc.stderr}")
    print(f"{name}: exit {exit_code}, {report['wall_seconds']:.2f}s, "
          f"peak {report['group_rss_hwm_kb']} KiB", flush=True)


def main():
    with TemporaryDirectory(prefix="identity-batch-") as scratch:
        for name, (control, count) in SUITES.items():
            stem = name.replace("-", "_")
            runner = ROOT / "conformance" / f"{stem}_runner.bend"
            batch = ROOT / "conformance/fixtures" / name / f"{stem}_batch.txt"
            rows = [line.split("|") for line in batch.read_text(encoding="utf-8-sig").splitlines()
                    if line.strip()]
            if any(len(row) != 4 for row in rows):
                raise SystemExit(f"{name}: malformed fixture row")
            ids = [row[0] for row in rows]
            if len(ids) != count:
                raise SystemExit(f"{name}: expected {count} fixture rows, found {len(ids)}")
            if len(set(ids)) != count:
                raise SystemExit(f"{name}: duplicate fixture IDs")
            if control not in ids:
                raise SystemExit(f"{name}: missing positive control {control}")
            check(runner, batch, name, ids)
            target = rows[ids.index(control)]
            if target[2:] != ["value", "True"]:
                raise SystemExit(f"{name}: expected boolean positive control {control}")
            target[3] = "False"
            mutant = Path(scratch) / f"{stem}-negative.txt"
            mutant.write_text("\n".join("|".join(row) for row in rows) + "\n", encoding="utf-8")
            check(runner, mutant, f"{name}-negative", ids, rejected=control)
    total = sum(count for _, count in SUITES.values())
    print(f"IDENTITY BATCH FIXTURES PASS ({total} cases, {len(SUITES)} negative controls)")


if __name__ == "__main__":
    main()
