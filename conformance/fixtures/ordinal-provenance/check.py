"""Verify the compiled replacements for the nine reviewed ordinal examples."""

from copy import deepcopy
from pathlib import Path
import sys


FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from conformance import load_fixtures, parse_verdicts, prepare_backend, run_fixtures


REPLACEMENTS = (
    "auth-brc217-case-a",
    "auth-brc217-case-b",
    "wrong-signed-range",
    "wrong-author",
    "changed-content",
    "envelope-body-91",
    "envelope-body-300",
    "parent-outpoint-missing",
    "auth-body-300",
    "path-transfer",
    "path-chain-end",
    "path-burn",
    "path-wrong-prevout",
)
CONTROLS = ("auth-brc217-case-a", "envelope-body-91", "path-transfer")


def check_batch(fixtures, plan, changed):
    exit_code, seconds, peak_rss, stdout = run_fixtures(fixtures, plan)
    verdicts, errors, markers = parse_verdicts(stdout)
    expected = {case["id"]: "FAIL" if case["id"] in changed else "PASS" for case in fixtures}
    expected_exit, marker = (1, "fail") if changed else (0, "ok")
    if (exit_code != expected_exit or markers != [marker] or errors
            or verdicts != expected or stdout.rstrip().splitlines()[-1:] != [f"RESULT {marker}"]):
        raise RuntimeError(
            f"ordinal fixture batch expected exit {expected_exit}, got {exit_code}:\n{stdout}"
        )
    print(f"ordinal fixture batch exit {exit_code}, {seconds:.3f} s, peak RSS {peak_rss} KiB")


def main():
    by_id = {case["id"]: case for case in load_fixtures(FIXTURES / "runtime_fixtures.jsonl")}
    fixtures = [by_id[case_id] for case_id in REPLACEMENTS]
    plan = prepare_backend("native", ROOT / "conformance" / "ordinal_runtime_runner.bend")
    check_batch(fixtures, plan, ())
    altered = [deepcopy(by_id[case_id]) for case_id in CONTROLS]
    for case in altered:
        value = case["expected"]["value"]
        case["expected"]["value"] = value[:-1] + ("1" if value.endswith("0") else "0")
    check_batch(altered, plan, CONTROLS)
    print(f"Ordinal provenance compiled fixture pass {len(fixtures)}; altered expectations rejected ({len(altered)})")


if __name__ == "__main__":
    main()
