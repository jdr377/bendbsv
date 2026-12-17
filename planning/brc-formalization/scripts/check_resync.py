"""Replay the pre-pilot resync evidence offline. Run via agent_job.sh job in Linux."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import validate


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL " + message)


def run(*cmd, code=0):
    result = subprocess.run(cmd, cwd=validate.ROOT, stdout=subprocess.PIPE, text=True)
    require(result.returncode == code, f"{cmd} exited {result.returncode}\n{result.stdout[-1800:]}")
    return result.stdout.strip()


def negative_controls(directory):
    ref = directory / "reference.bend"
    ref.write_text("def check() -> Bool:\n  True{}\n", encoding="utf8")
    expected = validate.binding(ref, "def check")
    for name, body, same in [("moved", "True", True), ("changed", "False", False)]:
        path = directory / (name + ".bend")
        path.write_text(f"# new line\ndef check() -> Bool:\n  {body}{{}}\n", encoding="utf8")
        require((validate.binding(path, "def check") == expected) == same, name)
    cases = directory / "cases.jsonl"
    cases.write_text('{"id":"a"}\n{"id":"a"}\n', encoding="utf8")
    for case_id in ("a", "absent"):
        try:
            validate.binding(cases, case_id)
        except ValueError as err:
            require("exactly one case" in str(err), str(err))
        else:
            raise SystemExit("unexpected case binding " + case_id)
    print("PASS binding controls", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()
    py = (sys.executable, "-B")
    harness = (*py, "scripts/conformance.py")
    with TemporaryDirectory() as tmp:
        negative_controls(Path(tmp))
        print(run(*py, Path(validate.__file__)), flush=True)
        b = run(*py, "conformance/core-wave-6/B/check_wave6_b.py")
        require(b.endswith("RESULT ok") and "pass=77/77" in b and "PASS wave6b-altered-expectation-control" in b, b[-1200:])
        print("PASS B identifiers and neighbours 77", flush=True)
        h = run(*py, "conformance/check_core_wave6.py", "--track", "H")
        require(all(f"H0{i}: PASS ({count}/{count} case IDs)" in h
                    for i, count in enumerate([12, 14, 7, 10, 5, 5], 1))
                and "track H: exit=0" in h, h[-1200:])
        print("PASS H typed payment checks 53", flush=True)
        for suite, runner, count in [
            ("pay-identifiers/contract", "pay_identifiers_contract", 28),
            ("ordinal-provenance/runtime", "ordinal_runtime", 24),
        ]:
            fixture = Path("conformance/fixtures") / (suite + "_fixtures.jsonl")
            ids = [json.loads(line)["id"] for line in (validate.ROOT / fixture).read_bytes().splitlines()]
            report = Path(tmp) / "report.json"
            run(*harness, "--runner", f"conformance/{runner}_runner.bend", "--fixtures", fixture,
                "--backend", "native", "--report", report)
            data = json.loads(report.read_bytes())
            require(data["fixture_ids"] == ids and len(set(ids)) == len(ids) == data["pass"] == count
                    and data["fail_count"] == 0, suite)
            print("PASS", suite, count, flush=True)
    artifact = json.loads(run(*harness, "--prepare-artifact", "pkgs/protocols/airgap.bend"))["artifact"]
    command = ("node", "conformance/check_receipts_and_positions.mjs", "airgap", artifact)
    require(not run(*command), "unexpected airgap output")
    result = run(*command, "tkqr-collect-102", code=1).splitlines()
    require(len(result) == 1 and result[0].startswith("FAIL tkqr-collect-102 got "), "TKQR control")
    print("PASS airgap 23 and altered TKQR collection", flush=True)
    wallet = run(*py, "scripts/check_wallet_snapshot.py", args.build.resolve(), args.manifest.resolve(),
                 "--test", "wave6_approval")
    require(wallet.endswith("RESULT ok (offline compatibility only)") and "Rejected implicit approval:" in wallet, wallet)
    print(wallet)
    print("RESYNC_OK offline, staged wallet only")


if __name__ == "__main__":
    main()
