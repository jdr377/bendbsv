"""Compile and run BRC-102/145 cases and check the isolated root law block."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
SOURCE = "conformance/fixtures/app-provenance/runner.bend"
MARKER = "# BRC-102/145 deployment and typed content provenance.\n"
BEND = sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / ".bend/bin/bend")

CASE_IDS = (
    "deployment", "bad-schema", "unsupported-version", "uri", "uri-mismatch",
    "cannot-deploy-cars-without-uri", "cannot-deploy-lars-without-network",
    "typed-anchor", "malformed-kind", "build", "digest-mismatch", "short-label",
    "unknown-code-version", "fingerprint", "adopter-collision-prefix", "zero-version",
    "signed-envelope", "marker-mismatch", "truncated-push",
)


def bounded(label, *argv):
    run = subprocess.run(
        [sys.executable, "scripts/run_bounded.py", "--label", label, "--", *argv],
        cwd=ROOT, text=True, capture_output=True, check=False,
    )
    if run.returncode:
        raise RuntimeError(f"{label} failed with {run.returncode}\n{run.stdout}\n{run.stderr}")
    report = json.loads(run.stdout)
    if report["exit_code"] or report["stdout"]["truncated"]:
        raise RuntimeError(f"{label}: invalid report {report}")
    print(f"{label} exit 0, {report['wall_seconds']:.3f} s, "
          f"group RSS HWM {report['group_rss_hwm_kb']} KiB")
    return report["stdout"]["head"]


def extract(name):
    source = (ROOT / name).read_text(encoding="utf-8-sig")
    imports = [
        line.replace("./pkgs/", "../../../../pkgs/").replace(
            "./conformance/fixtures/app-provenance/", "../"
        )
        for line in source.splitlines()
        if line.startswith("import ") and (" as AppProvenance" in line or
            (name == "LAWS.bend" and line.endswith(" as Common")))
    ]
    block = source.split(MARKER, 1)[1].split("\n# ", 1)[0]
    return "\n".join(imports) + "\n\n" + block


def mismatches(lines, expected):
    return [identifier for identifier, actual, want in zip(CASE_IDS, lines, expected, strict=True)
            if actual != want]


def main():
    with TemporaryDirectory(prefix=".targeted-", dir=FIXTURES) as temporary:
        stage = Path(temporary)
        (stage / "laws.bend").write_text("import Base\n" + extract("LAWS.bend"), encoding="utf-8")
        proof = stage / "proof.bend"
        proof.write_text(
            "import Base\nimport ./laws.bend as Laws\n" + extract("PROOF.bend"),
            encoding="utf-8",
        )
        if "ALL PROOFS CHECK" not in bounded("app-provenance-laws", BEND, str(proof), "--check-only"):
            raise RuntimeError("missing isolated-law success marker")
        runner = stage / "runner"
        bounded("app-provenance-compile", BEND, SOURCE, "-o", str(runner))
        if not runner.is_file():
            raise RuntimeError("missing compiled fixture runner")
        output = bounded("app-provenance-fixtures", str(runner), "+RTS", "--threads", "1", "-RTS").splitlines()
        expected = [f"{case}:pass" for case in CASE_IDS]
        invalid = mismatches(output, expected)
        if invalid:
            raise RuntimeError(f"unexpected Bend results for {invalid}")
        negative_expected = expected.copy()
        negative_expected[CASE_IDS.index("digest-mismatch")] = "digest-mismatch:fail"
        if mismatches(output, negative_expected) != ["digest-mismatch"]:
            raise RuntimeError("altered digest-mismatch expectation was not detected")
        print(f"App provenance fixture pass {len(expected)}; altered expectation rejected (digest-mismatch)")


if __name__ == "__main__":
    main()
