"""Independent offline C & JS consumer authorization-gate checks for bsv-av1e.14
(BRC-73, BRC-98, BRC-99, BRC-116).

Verifies exact C/JS parity on the consumer surfaces that enforce authorization
gates directly (`listOutputs`, `listActions`, `brc43Derive` BRC-44 guard), and
demonstrates where lower-level consumer primitives remain host-gated.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def parse_kv(stdout):
    out = {}
    for line in stdout.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def main():
    if len(sys.argv) < 2:
        print("usage: check.py <consumer-artifacts-dir> [node-bin]", file=sys.stderr)
        sys.exit(2)
    art = Path(sys.argv[1]).resolve()
    node_bin = sys.argv[2] if len(sys.argv) > 2 else "node"
    c_dir = art / "c"
    js_dir = art / "js" / "esm"

    with tempfile.TemporaryDirectory() as tmp:
        c_bin = Path(tmp) / "consumer_c"
        subprocess.run(
            [
                "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                f"-I{c_dir / 'include'}",
                str(HERE / "consumer.c"), str(c_dir / "lib" / "libbendbsv.a"),
                "-pthread", "-o", str(c_bin),
            ],
            check=True,
        )
        c_res = subprocess.run(
            [str(c_bin), str(c_dir / "libexec" / "bendbsv-worker"), str(c_dir / "libexec" / "bendbsv-wallet-worker")],
            capture_output=True, text=True,
        )
        if c_res.returncode != 0:
            print("C consumer failed:", c_res.stderr, c_res.stdout, file=sys.stderr)
            sys.exit(c_res.returncode)
        c_out = parse_kv(c_res.stdout)

        js_script = str(HERE / "consumer.mjs")
        js_esm = str(js_dir)
        if node_bin.endswith(".exe"):
            js_script = subprocess.check_output(["wslpath", "-w", js_script], text=True).strip()
            js_esm = subprocess.check_output(["wslpath", "-w", js_esm], text=True).strip()
        js_res = subprocess.run([node_bin, js_script, js_esm], capture_output=True, text=True)
        if js_res.returncode != 0:
            print("JS consumer failed:", js_res.stderr, js_res.stdout, file=sys.stderr)
            sys.exit(js_res.returncode)
        js_out = parse_kv(js_res.stdout)

    if c_out != js_out:
        print("MISMATCH between C and JS outputs!", file=sys.stderr)
        print("C :", c_out, file=sys.stderr)
        print("JS:", js_out, file=sys.stderr)
        sys.exit(1)

    for k, v in c_out.items():
        print(f"  {k}: {v}")
    print(f"OK: {len(c_out)} consumer authorization-gate checks match identically across C and JS.")


if __name__ == "__main__":
    main()
