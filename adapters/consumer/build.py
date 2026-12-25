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
DEFAULT_VERSION = "2.0.0"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")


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


def render_pkg_config(version):
    return (
        "prefix=${pcfiledir}/../..\n"
        "exec_prefix=${prefix}\n"
        "includedir=${prefix}/include\n"
        "libdir=${prefix}/lib\n"
        "workerdir=${exec_prefix}/libexec\n"
        "worker=${workerdir}/bendbsv-worker\n"
        "wallet_worker=${workerdir}/bendbsv-wallet-worker\n"
        "\n"
        "Name: bendbsv\n"
        "Description: Pure-Bend BSV protocol core and BRC-100 wallet C99 consumer library (ABI v1)\n"
        "URL: https://github.com/jdr377/bendbsv\n"
        f"Version: {version}\n"
        "Cflags: -I${includedir}\n"
        "Libs: -L${libdir} -lbendbsv -pthread\n"
    )


def render_cmake_config(version):
    return (
        "# Relocatable CMake package configuration for BendBSV (ABI v1)\n"
        "include(CMakeFindDependencyMacro)\n"
        "find_dependency(Threads)\n"
        "\n"
        "get_filename_component(_BENDBSV_PREFIX \"${CMAKE_CURRENT_LIST_DIR}/../../..\" ABSOLUTE)\n"
        f"set(BENDBSV_VERSION \"{version}\")\n"
        "set(BENDBSV_ABI_VERSION 1)\n"
        "set(BENDBSV_INCLUDE_DIR \"${_BENDBSV_PREFIX}/include\")\n"
        "set(BENDBSV_LIBRARY \"${_BENDBSV_PREFIX}/lib/libbendbsv.a\")\n"
        "set(BENDBSV_WORKER_PATH \"${_BENDBSV_PREFIX}/libexec/bendbsv-worker\")\n"
        "set(BENDBSV_WALLET_WORKER_PATH \"${_BENDBSV_PREFIX}/libexec/bendbsv-wallet-worker\")\n"
        "\n"
        "if(NOT TARGET BendBSV::bendbsv)\n"
        "  add_library(BendBSV::bendbsv STATIC IMPORTED)\n"
        "  set_target_properties(BendBSV::bendbsv PROPERTIES\n"
        "    IMPORTED_LOCATION \"${BENDBSV_LIBRARY}\"\n"
        "    INTERFACE_INCLUDE_DIRECTORIES \"${BENDBSV_INCLUDE_DIR}\"\n"
        "    INTERFACE_LINK_LIBRARIES \"Threads::Threads\"\n"
        "  )\n"
        "endif()\n"
        "\n"
        "unset(_BENDBSV_PREFIX)\n"
    )


def render_cmake_version(version):
    major = version.split(".", 1)[0]
    return (
        f"set(PACKAGE_VERSION \"{version}\")\n"
        "if(PACKAGE_VERSION VERSION_LESS PACKAGE_FIND_VERSION)\n"
        "  set(PACKAGE_VERSION_COMPATIBLE FALSE)\n"
        "else()\n"
        f"  if(PACKAGE_FIND_VERSION_MAJOR STREQUAL \"{major}\")\n"
        "    set(PACKAGE_VERSION_COMPATIBLE TRUE)\n"
        "  else()\n"
        "    set(PACKAGE_VERSION_COMPATIBLE FALSE)\n"
        "  endif()\n"
        "  if(PACKAGE_FIND_VERSION STREQUAL PACKAGE_VERSION)\n"
        "    set(PACKAGE_VERSION_EXACT TRUE)\n"
        "  endif()\n"
        "endif()\n"
    )


def build(native, esm, version=DEFAULT_VERSION):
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
    for directory in ("include", "lib", "libexec", "lib/pkgconfig", "lib/cmake/BendBSV", "share/doc/bendbsv"):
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

        pc_file = work / "bendbsv.pc"
        pc_file.write_text(render_pkg_config(version), encoding="utf-8", newline="\n")
        cmake_cfg = work / "BendBSVConfig.cmake"
        cmake_cfg.write_text(render_cmake_config(version), encoding="utf-8", newline="\n")
        cmake_ver = work / "BendBSVConfigVersion.cmake"
        cmake_ver.write_text(render_cmake_version(version), encoding="utf-8", newline="\n")

        files = {
            native / "include" / spec["native_header"]: SOURCE / spec["native_header"],
            native / "lib" / spec["native_archive"]: work / spec["native_archive"],
            native / "libexec" / spec["native_worker"]: work / spec["native_worker"],
            native / "libexec" / "bendbsv-wallet-worker": work / "bendbsv-wallet-worker",
            native / "lib/pkgconfig/bendbsv.pc": pc_file,
            native / "lib/cmake/BendBSV/BendBSVConfig.cmake": cmake_cfg,
            native / "lib/cmake/BendBSV/BendBSVConfigVersion.cmake": cmake_ver,
            native / "share/doc/bendbsv/README.md": SOURCE / "README.md",
            native / "share/doc/bendbsv/CAPABILITIES.md": SOURCE / "CAPABILITIES.md",
            native / "share/doc/bendbsv/capabilities.json": SOURCE / "capabilities.json",
            esm / "consumer.mjs": ROOT / spec["esm_adapter"],
            esm / "consumer.d.ts": SOURCE / "consumer.d.ts",
            esm / spec["esm_core"]: work / spec["esm_core"],
            esm / "wallet.mjs": SOURCE / "wallet.mjs",
            esm / "wallet_certificates.mjs": SOURCE / "wallet_certificates.mjs",
            esm / "wallet_brc103.mjs": SOURCE / "wallet_brc103.mjs",
            esm / "wallet_brc104.mjs": SOURCE / "wallet_brc104.mjs",
            esm / "wallet_brc116.mjs": SOURCE / "wallet_brc116.mjs",
            esm / "wallet_brc69.mjs": SOURCE / "wallet_brc69.mjs",
            esm / "wallet_brc100.mjs": SOURCE / "wallet_brc100.mjs",
            esm / "wallet.d.ts": SOURCE / "wallet.d.ts",
            esm / "wallet_core.mjs": work / "wallet_core.mjs",
        }
        for destination, source in files.items():
            if destination.exists():
                raise SystemExit(f"Refusing to replace an existing artifact: {destination}")
            shutil.copy2(source, destination)
    return files


def stage_js_package_files(js_root, version):
    index = js_root / "index.mjs"
    index.write_text(
        "import * as consumer from './esm/consumer.mjs';\n"
        "import * as wallet from './esm/wallet.mjs';\n"
        "export { consumer, wallet };\nexport default { consumer, wallet };\n",
        encoding="utf-8", newline="\n",
    )
    index_dts = js_root / "index.d.ts"
    index_dts.write_text(
        "import * as consumer from './esm/consumer.js';\n"
        "import * as wallet from './esm/wallet.js';\n"
        "export { consumer, wallet };\nexport default { consumer, wallet };\n",
        encoding="utf-8", newline="\n",
    )
    readme = js_root / "README.md"
    shutil.copy2(SOURCE / "README.md", readme)
    caps_md = js_root / "CAPABILITIES.md"
    shutil.copy2(SOURCE / "CAPABILITIES.md", caps_md)
    caps_json = js_root / "capabilities.json"
    shutil.copy2(SOURCE / "capabilities.json", caps_json)
    pkg_json = js_root / "package.json"
    pkg_json.write_text(
        json.dumps({
            "name": "@bendbsv/core",
            "version": version,
            "description": "Zero-dependency pure-Bend BSV protocol core, SPV verifier, and scoped BRC-100 wallet engine (ESM + TypeScript).",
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
                "./capabilities.json": "./capabilities.json",
                "./package.json": "./package.json",
            },
            "files": [
                "index.mjs",
                "index.d.ts",
                "esm/",
                "README.md",
                "CAPABILITIES.md",
                "capabilities.json",
            ],
            "engines": {
                "node": ">=20.0.0",
            },
            "repository": {
                "type": "git",
                "url": "https://github.com/jdr377/bendbsv.git",
            },
            "homepage": "https://github.com/jdr377/bendbsv#readme",
            "keywords": [
                "bsv",
                "bitcoin-sv",
                "brc-100",
                "brc-42",
                "brc-43",
                "spv",
                "beef",
                "wallet",
                "zero-dependency",
            ],
            "sideEffects": False,
            "dependencies": {},
        }, indent=2) + "\n",
        encoding="utf-8", newline="\n",
    )
    return [index, index_dts, readme, caps_md, caps_json, pkg_json]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Stage the standalone consumer preview.")
    parser.add_argument("--native-to", type=Path, help="Native root in an existing v2 build.")
    parser.add_argument("--esm-to", type=Path, help="ESM module directory in an existing v2 build.")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="SemVer package version (default: 2.0.0).")
    args = parser.parse_args()
    if not SEMVER_RE.fullmatch(args.version):
        parser.error(f"invalid SemVer --version: {args.version}")
    if args.out and not args.native_to and not args.esm_to:
        root = args.out.resolve()
        if root.exists() and (not root.is_dir() or any(root.iterdir())):
            parser.error("--out must be fresh or empty")
        native, esm = root / "c", root / "js/esm"
        files = build(native, esm, version=args.version)
        for extra in stage_js_package_files(root / "js", args.version):
            files[extra] = None
        anchor = root
    elif not args.out and args.native_to and args.esm_to:
        native, esm = args.native_to.resolve(), args.esm_to.resolve()
        files = build(native, esm, version=args.version)
        anchor = Path(os.path.commonpath([native, esm]))
    else:
        parser.error("use --out or the pair --native-to/--esm-to")
    print(json.dumps({
        "abi_version": 1,
        "version": args.version,
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_status": subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).splitlines(),
        "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
        "platform": platform.platform(), "libc": platform.libc_ver(),
        "artifacts": {
            str(path.relative_to(anchor)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(files)
        },
    }), flush=True)


if __name__ == "__main__":
    main()
