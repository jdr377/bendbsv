"""Check the pinned BRC-173 closed laws and run the compiled Bend vectors."""

import json
from pathlib import Path
import shutil
import subprocess
from time import monotonic
import sys
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
BEND = sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / ".bend/bin/bend")
MARKER = "# BRC-173 closed BASIC contract vectors.\n"
RUNNER = "conformance/fixtures/basic/runner.bend"


def bounded(label, *argv):
    process = subprocess.run(
        [
            sys.executable, "scripts/run_bounded.py", "--label", label, "--", *argv,
        ],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    report = json.loads(process.stdout)
    print(f"{label} exit {process.returncode}, {report['wall_seconds']:.3f} s, "
          f"group RSS HWM {report['group_rss_hwm_kb']} KiB")
    if process.returncode or report["exit_code"] or report["stdout"]["truncated"]:
        raise RuntimeError(f"{label} failed:\n{process.stdout}\n{process.stderr}")
    return report["stdout"]["head"]


def extract(name):
    source = (ROOT / name).read_text(encoding="utf-8-sig")
    imports = [
        line.replace("./pkgs/", "../../../../pkgs/").replace("./conformance/fixtures/basic/", "../")
        for line in source.splitlines()
        if line.startswith("import ") and line.rsplit(" ", 1)[-1] in {"Basic", "BasicVectors"}
    ]
    block = source.split(MARKER, 1)[1].split("\n# ", 1)[0]
    return "\n".join(imports) + "\n\n" + block


def check_output(output, expected):
    observed = {}
    for line in output.splitlines():
        identifier, separator, value = line.partition(":")
        if not separator or identifier in observed:
            raise RuntimeError(f"invalid or duplicate runner result: {line!r}")
        observed[identifier] = value
    if observed.keys() != expected.keys():
        raise RuntimeError(f"fixture IDs differ: {expected.keys() ^ observed.keys()}")
    return [identifier for identifier in expected if expected[identifier] != observed[identifier]]


def main():
    with TemporaryDirectory(prefix=".targeted-", dir=FIXTURES) as scratch:
        stage = Path(scratch)
        laws = stage / "laws.bend"
        laws.write_text("import Base\n" + extract("LAWS.bend"), encoding="utf-8")
        proof = stage / "proof.bend"
        proof.write_text("import Base\nimport ./laws.bend as Laws\n" + extract("PROOF.bend"), encoding="utf-8")
        if "ALL PROOFS CHECK" not in bounded("basic-laws", BEND, str(proof), "--check-only"):
            raise RuntimeError("missing BASIC isolated laws success marker")
        binary = stage / "runner.js"
        bounded("basic-compile", BEND, RUNNER, "-o", str(binary))
        if not binary.is_file():
            raise RuntimeError("missing compiled BASIC fixture runner")
        native_node = shutil.which("node")
        if native_node:
            output = bounded("basic-fixtures", native_node, "--max-old-space-size=768", str(binary))
        else:
            windows_node = shutil.which("node.exe")
            if windows_node is None:
                raise RuntimeError("Node.js is required for compiled BASIC fixtures")
            windows_path = subprocess.check_output(["wslpath", "-w", str(binary)], text=True).strip()
            start = monotonic()
            checked = subprocess.run(
                [windows_node, "--max-old-space-size=768", windows_path],
                cwd=ROOT, text=True, capture_output=True, timeout=120, check=False,
            )
            print(f"basic-fixtures exit {checked.returncode}, {monotonic() - start:.3f} s (Windows Node)")
            if checked.returncode:
                raise RuntimeError(f"compiled BASIC fixtures failed: {checked.stderr}")
            output = checked.stdout
        expected = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
        mismatch = check_output(output, expected)
        if mismatch:
            raise RuntimeError(f"BASIC fixture mismatch: {mismatch}")
        control = "published-compile"
        changed = dict(expected, **{control: "010379010379010379969376"})
        if check_output(output, changed) != [control]:
            raise RuntimeError("altered BASIC compile expectation did not fail uniquely")
        print(f"BASIC fixture pass {len(expected)}; altered expectation rejected ({control})")


if __name__ == "__main__":
    main()
