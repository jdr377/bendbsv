#!/usr/bin/env python3
"""Stage the ABI v1 consumer artifacts with the pinned Linux Bend toolchain."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
MANIFEST = ROOT / "scripts/build-manifest.json"
BOUNDED = ROOT / "scripts/run_bounded.py"


def run(label, *args):
    command = [
        sys.executable, BOUNDED, "--label", label,
        "--env", "JSC_maxPerThreadStackUsage=50331648", "--", *args,
    ]
    process = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    report = json.loads(process.stdout)
    print(json.dumps(report), flush=True)
    process.check_returncode()
    return report["stdout"]["head"] + report["stdout"]["tail"]


def build(native, esm):
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    spec = manifest["consumer_artifacts"]
    pins = manifest["toolchain_pins"]
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("Run the consumer build from an x86-64 Linux shell.")
    bend = shutil.which("bend") or str(Path.home() / ".bend/bin/bend")
    if not re.search(rf"\b{re.escape(pins['bend'])}\b", run("consumer-bend", bend, "version")):
        raise SystemExit(f"Bend {pins['bend']} is required.")
    if not re.search(rf"\bversion {pins['clang_major']}\.", run("consumer-clang", "clang", "--version")):
        raise SystemExit(f"Clang {pins['clang_major']} is required.")

    esm.mkdir(parents=True, exist_ok=True)
    for directory in ("include", "lib", "libexec"):
        (native / directory).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bendbsv-build-") as build_dir:
        work = Path(build_dir)
        run("consumer-emit-js", bend, spec["bridge"], "-o", work / spec["esm_core"])
        run("consumer-emit-c", bend, spec["bridge"], "-o", work / "bridge.generated.c")
        run("wallet-emit-js", bend, "adapters/consumer/wallet_bridge.bend", "-o", work / "wallet_core.mjs")
        run("wallet-emit-c", bend, "adapters/consumer/wallet_bridge.bend", "-o", work / "wallet_bridge.generated.c")
        run("consumer-build-host", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            "-c", SOURCE / "host.c", "-o", work / "host.o")
        run("consumer-archive", "ar", "rcs", work / spec["native_archive"], work / "host.o")
        run("consumer-build-worker", "clang", "-std=c99", "-O2", "-pthread", "-I", work,
            SOURCE / "worker.c", "-lm", "-ldl", "-o", work / spec["native_worker"])
        run("wallet-build-worker", "clang", "-std=c99", "-O2", "-pthread", "-I", work,
            SOURCE / "wallet_worker.c", "-lm", "-ldl", "-o", work / "bendbsv-wallet-worker")

        files = {
            native / "include" / spec["native_header"]: SOURCE / spec["native_header"],
            native / "lib" / spec["native_archive"]: work / spec["native_archive"],
            native / "libexec" / spec["native_worker"]: work / spec["native_worker"],
            native / "libexec" / "bendbsv-wallet-worker": work / "bendbsv-wallet-worker",
            esm / "consumer.mjs": ROOT / spec["esm_adapter"],
            esm / "consumer.d.ts": SOURCE / "consumer.d.ts",
            esm / spec["esm_core"]: work / spec["esm_core"],
            esm / "wallet.mjs": SOURCE / "wallet.mjs",
            esm / "wallet.d.ts": SOURCE / "wallet.d.ts",
            esm / "wallet_core.mjs": work / "wallet_core.mjs",
        }
        for destination, source in files.items():
            if destination.exists():
                raise SystemExit(f"Refusing to replace an existing artifact: {destination}")
            shutil.copy2(source, destination)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Stage the standalone consumer preview.")
    parser.add_argument("--native-to", type=Path, help="Native root in an existing v2 build.")
    parser.add_argument("--esm-to", type=Path, help="ESM module directory in an existing v2 build.")
    args = parser.parse_args()
    if args.out and not args.native_to and not args.esm_to:
        root = args.out.resolve()
        if root.exists() and (not root.is_dir() or any(root.iterdir())):
            parser.error("--out must be fresh or empty")
        native, esm = root / "c", root / "js/esm"
        files = build(native, esm)
        index = root / "js/index.mjs"
        index.write_text(
            "import * as consumer from './esm/consumer.mjs';\n"
            "import * as wallet from './esm/wallet.mjs';\n"
            "export { consumer, wallet };\nexport default { consumer, wallet };\n",
            encoding="utf-8", newline="\n",
        )
        index_dts = root / "js/index.d.ts"
        index_dts.write_text(
            "import * as consumer from './esm/consumer.js';\n"
            "import * as wallet from './esm/wallet.js';\n"
            "export { consumer, wallet };\nexport default { consumer, wallet };\n",
            encoding="utf-8", newline="\n",
        )
        pkg_json = root / "js/package.json"
        pkg_json.write_text(
            json.dumps({
                "name": "@bendbsv/core",
                "version": "2.0.0-wave2",
                "type": "module",
                "main": "./index.mjs",
                "types": "./index.d.ts",
                "exports": {
                    ".": {
                        "types": "./index.d.ts",
                        "import": "./index.mjs",
                    },
                    "./consumer": {
                        "types": "./esm/consumer.d.ts",
                        "import": "./esm/consumer.mjs",
                    },
                    "./wallet": {
                        "types": "./esm/wallet.d.ts",
                        "import": "./esm/wallet.mjs",
                    },
                },
                "sideEffects": False,
                "dependencies": {},
            }, indent=2) + "\n",
            encoding="utf-8", newline="\n",
        )
        files[index] = None
        files[index_dts] = None
        files[pkg_json] = None
        anchor = root
    elif not args.out and args.native_to and args.esm_to:
        native, esm = args.native_to.resolve(), args.esm_to.resolve()
        files = build(native, esm)
        anchor = Path(os.path.commonpath([native, esm]))
    else:
        parser.error("use --out or the pair --native-to/--esm-to")
    print(json.dumps({
        "abi_version": 1,
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_status": subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).splitlines(),
        "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
        "platform": platform.platform(), "libc": platform.libc_ver(),
        "artifacts": {
            str(path.relative_to(anchor)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in files
        },
    }), flush=True)


if __name__ == "__main__":
    main()
