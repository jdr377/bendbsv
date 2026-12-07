"""Compile and run the retained BRC-218 command fixtures (positive + negative control)."""

import json
from pathlib import Path
import shutil
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
RUNNER = FIXTURES / "run.bend"

# Call exports from the generated module and propagate any fixture failure.
ESM_DRIVER = """\
const [modulePath, mode] = process.argv.slice(2);
const { default: entry } = await import(modulePath);
const verdicts = entry[mode]();
process.stdout.write(verdicts);
process.exit(verdicts.includes("FAIL ") ? 1 : 0);
"""


def bounded(label, *argv):
    result = subprocess.run(
        [sys.executable, "scripts/run_bounded.py", "--label", label, "--", *map(str, argv)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)
    return json.loads(result.stdout)


def output(record):
    return record["stdout"]["head"] + record["stdout"]["tail"]


def require(record, exit_code):
    if record["exit_code"] != exit_code:
        raise SystemExit(f"{record['label']}: expected exit {exit_code}, got {record['exit_code']}")


def observed(record):
    return re.findall(r"^(PASS|FAIL) ([\w-]+)$", output(record), re.MULTILINE)


def main():
    bend = sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / ".bend/bin/bend")
    js = shutil.which("bun") or shutil.which("node") or str(Path.home() / ".bun/bin/bun")
    with TemporaryDirectory(prefix="bsv-commands-") as compiled:
        stage = Path(compiled)
        module = stage / "vectors.mjs"
        driver = stage / "driver.mjs"
        driver.write_text(ESM_DRIVER, encoding="utf-8")
        require(bounded("commands-compile", bend, RUNNER, "-o", module), 0)
        positive = bounded("commands-vectors", js, driver, module, "main")
        negative = bounded("commands-negative-control", js, driver, module, "negative_main")
        require(positive, 0)
        require(negative, 1)
        names = re.findall(r'Vector\{"([\w-]+)",', RUNNER.read_text(encoding="utf-8"))
        expected = [("PASS", name) for name in names]
        expected_negative = [("FAIL", "negative-control"), *expected[1:]]
        if "negative-control" not in names or len(names) != len(set(names)):
            raise SystemExit("commands-vectors: invalid fixture names")
        if observed(positive) != expected or observed(negative) != expected_negative:
            raise SystemExit("commands-vectors: unexpected reported outcomes")
        print(f"Commands fixture pass {len(expected)}; altered expectation rejected (negative-control)")


if __name__ == "__main__":
    main()
