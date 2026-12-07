"""Check the retained overlay transition vectors."""

import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
MARKER = "# BRC overlay transitions closed vectors.\n"
CONTROL_LAW = "bsv_plan_cat_overlay_transitions_transition_ok"


def extract(filename):
    source = (ROOT / filename).read_text(encoding="utf-8-sig")
    imports = [
        line.replace("./pkgs/", "../../../../pkgs/")
        for line in source.splitlines()
        if line.startswith("import ") and (" as OverlayValidate" in line or
            (filename == "LAWS.bend" and line.endswith(" as Common")))
    ]
    block = source.split(MARKER, 1)[1].split("\n# ", 1)[0]
    return "\n".join(imports) + "\n\n" + block


def bounded(bend, proof, label):
    process = run(
        [
            sys.executable, "scripts/run_bounded.py",
            "--label", label,
            "--", bend, str(proof), "--check-only",
        ],
        cwd=ROOT, check=False, text=True, capture_output=True,
    )
    report = json.loads(process.stdout)
    if report["timed_out"] or report["killed_for_rss"]:
        raise RuntimeError(f"{label} exceeded its budget: {report}")
    print(f"{label} exit {report['exit_code']}, {report['wall_seconds']:.3f} s, "
          f"group RSS HWM {report['group_rss_hwm_kb']} KiB")
    text = "".join(report[stream][part]
                   for stream in ("stdout", "stderr") for part in ("head", "tail"))
    return process.returncode, text


def main():
    bend = sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / ".bend/bin/bend")
    with TemporaryDirectory(prefix=".targeted-", dir=FIXTURES) as scratch:
        stage = Path(scratch)
        laws = stage / "laws.bend"
        source = "import Base\n" + extract("LAWS.bend")
        laws.write_text(source, encoding="utf-8")
        proof = stage / "proof.bend"
        proof.write_text(
            "import Base\nimport ./laws.bend as Laws\n" + extract("PROOF.bend"),
            encoding="utf-8",
        )
        positive_exit, positive = bounded(bend, proof, "overlay-transitions-laws")
        if positive_exit != 0 or "ALL PROOFS CHECK" not in positive:
            raise RuntimeError(f"overlay transitions laws did not check:\n{positive}")
        start = source.index(f"law {CONTROL_LAW}:")
        target = "True{}"
        parts = source[start:].split("\n\nlaw ", 1)
        clause = parts[0]
        after = parts[1] if len(parts) > 1 else ""
        if clause.count(target) != 1:
            raise RuntimeError(f"cannot uniquely mutate the result of {CONTROL_LAW}: {clause.count(target)}")
        mutated = clause.replace(target, "False{}", 1)
        if after:
            laws.write_text(source[:start] + mutated + "\n\nlaw " + after, encoding="utf-8")
        else:
            laws.write_text(source[:start] + mutated, encoding="utf-8")
        negative_exit, negative = bounded(bend, proof, "overlay-transitions-altered")
        if negative_exit != 1 or "SOME PROOFS FAIL" not in negative or CONTROL_LAW not in negative:
            raise RuntimeError(f"altered overlay transitions expectation was not rejected:\n{negative}")
        count = sum(line.startswith("law ") for line in source.splitlines())
        print(f"Overlay transitions fixture pass {count}; altered expectation rejected ({CONTROL_LAW})")


if __name__ == "__main__":
    main()
