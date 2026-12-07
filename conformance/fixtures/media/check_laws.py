"""Check the retained BRC-224 laws and their canonical Bend proofs."""

from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parent
ROOT = FIXTURES.parents[2]
MARKER = "# BRC-224 closed media contract vectors.\n"


def extract(filename):
    source = (ROOT / filename).read_text(encoding="utf-8-sig")
    block = source.split(MARKER, 1)[1].split("\n# ", 1)[0]
    return block


def main():
    bend = sys.argv[1] if len(sys.argv) > 1 else str(Path.home() / ".bend/bin/bend")
    with TemporaryDirectory(prefix=".targeted-", dir=FIXTURES) as scratch:
        stage = Path(scratch)
        imports = (
            "import Base\n"
            "import ../../../../pkgs/protocols/media.bend as Media\n"
            "import ../../../../pkgs/protocols/common.bend as Common\n"
            "import ../../../../pkgs/primitives/u64.bend as U64\n"
            "import ../vectors.bend as MediaVectors\n\n"
        )
        (stage / "laws.bend").write_text(imports + extract("LAWS.bend"), encoding="utf-8")
        proof = stage / "proof.bend"
        proof.write_text(
            "import Base\nimport ./laws.bend as Laws\n\n" + extract("PROOF.bend"),
            encoding="utf-8",
        )
        return run(
            [
                sys.executable, "scripts/run_bounded.py",
                "--label", "media-laws",
                "--", bend, str(proof), "--check-only",
            ],
            cwd=ROOT,
            check=False,
        ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
