#!/usr/bin/env python3
"""Verify packaged @bendbsv/core (.tgz) and libbendbsv (.tar.gz) release archives from a clean temp dir."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERIFY_CONSUMER = HERE / "verify.py"
BOUNDED = ROOT / "scripts/run_bounded.py"


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cwd, label, *args):
    proc = subprocess.run(
        [sys.executable, str(BOUNDED), "--label", label, "--cwd", str(cwd), "--", *(str(a) for a in args)],
        capture_output=True, check=False, text=True,
    )
    report = json.loads(proc.stdout)
    print(json.dumps(report), flush=True)
    proc.check_returncode()
    return report["stdout"]["head"] + report["stdout"]["tail"]


def check_archive_determinism(archive_path, expected_prefix, expected_execs):
    raw = archive_path.read_bytes()
    assert raw[:2] == b"\x1f\x8b", f"{archive_path} is not gzip"
    gzip_mtime = int.from_bytes(raw[4:8], "little")
    assert gzip_mtime == 0, f"{archive_path} gzip mtime={gzip_mtime}, expected 0"
    names = []
    exec_seen = set()
    with tarfile.open(archive_path, "r:gz") as tf:
        for m in tf.getmembers():
            assert m.isfile(), f"unexpected non-file member {m.name}"
            assert m.name.startswith(expected_prefix + "/"), f"bad prefix {m.name}"
            assert m.mtime == 0 and m.uid == 0 and m.gid == 0, f"non-deterministic header on {m.name}"
            rel = m.name[len(expected_prefix) + 1:]
            names.append(rel)
            if m.mode & 0o111:
                assert (m.mode & 0o777) == 0o755, f"bad exec mode {oct(m.mode)} on {rel}"
                exec_seen.add(rel)
            else:
                assert (m.mode & 0o777) == 0o644, f"bad file mode {oct(m.mode)} on {rel}"
    assert names == sorted(names), f"{archive_path} members not sorted"
    assert exec_seen == set(expected_execs), f"{archive_path} execs {exec_seen} != {expected_execs}"


def check_dts_export_parity(mjs_path, dts_path):
    mjs_text = mjs_path.read_text(encoding="utf-8")
    dts_text = dts_path.read_text(encoding="utf-8")
    runtime_exports = set(re.findall(r"^export (?:const|function) (\w+)", mjs_text, flags=re.M))
    dts_exports = set(re.findall(r"^export declare (?:const|function) (\w+)", dts_text, flags=re.M))
    missing = runtime_exports - dts_exports
    assert not missing, f"{dts_path.name} missing runtime exports from {mjs_path.name}: {sorted(missing)}"
    assert runtime_exports, f"no exports detected in {mjs_path.name}"


def parse_pkg_config(pc_path):
    """Expand a relocatable .pc file (matching pkg-config variable rules)."""
    vars_map = {"pcfiledir": str(pc_path.parent.resolve())}
    fields = {}
    var_pat = re.compile(r"\$\{([A-Za-z0-9_]+)\}")

    def expand(val):
        for _ in range(16):
            nxt = var_pat.sub(lambda m: vars_map[m.group(1)], val)
            if nxt == val:
                return nxt
            val = nxt
        raise ValueError(f"cyclic pkg-config variable in {val}")

    for raw_line in pc_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line and (":" not in line or line.index("=") < line.index(":")):
            k, v = line.split("=", 1)
            vars_map[k.strip()] = expand(v.strip())
        elif ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = expand(v.strip())
    return vars_map, fields


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", type=Path, required=True, help="Directory produced by package_release.py.")
    parser.add_argument("--wsl-node", type=Path, help="Windows Node path for WSL2 execution.")
    args = parser.parse_args()

    rel_dir = args.release_dir.resolve()
    manifest_path = rel_dir / "release-manifest.json"
    sums_path = rel_dir / "SHA256SUMS"
    assert manifest_path.is_file() and sums_path.is_file(), "missing release-manifest.json or SHA256SUMS"

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    version = manifest["version"]
    assert manifest["abi_version"] == 1
    npm_name = f"bendbsv-core-{version}.tgz"
    c_stem = f"libbendbsv-{version}-{manifest['target_triple']}"
    c_name = f"{c_stem}.tar.gz"
    npm_archive = rel_dir / npm_name
    c_archive = rel_dir / c_name
    assert npm_archive.is_file() and c_archive.is_file()

    # 1. Verify SHA256SUMS (via sha256sum -c + manifest cross-check)
    run(rel_dir, "release-sha256sum", "sha256sum", "-c", "SHA256SUMS")
    assert sha256_file(npm_archive) == manifest["archives"][npm_name]["sha256"]
    assert sha256_file(c_archive) == manifest["archives"][c_name]["sha256"]

    # 2. Verify archive determinism & permissions
    check_archive_determinism(npm_archive, "package", expected_execs=[])
    check_archive_determinism(
        c_archive, c_stem, expected_execs=["libexec/bendbsv-worker", "libexec/bendbsv-wallet-worker"]
    )

    with tempfile.TemporaryDirectory(prefix="bendbsv-release-verify-") as tmp:
        outside = Path(tmp)
        js_extract = outside / "js_extract"
        c_extract = outside / "c_extract"
        js_extract.mkdir()
        c_extract.mkdir()

        # Extract via system tar just as end users do
        run(outside, "extract-npm", "tar", "-xzf", npm_archive, "-C", js_extract)
        run(outside, "extract-c", "tar", "-xzf", c_archive, "-C", c_extract)

        pkg_dir = js_extract / "package"
        c_prefix = c_extract / c_stem
        assert pkg_dir.is_dir() and c_prefix.is_dir()

        # 3. Verify @bendbsv/core package.json & .d.ts export parity
        pkg = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))
        assert pkg["name"] == "@bendbsv/core"
        assert pkg["version"] == version
        assert pkg["type"] == "module"
        assert pkg["dependencies"] == {}
        assert set(pkg["exports"]) == {".", "./consumer", "./wallet", "./capabilities.json", "./package.json"}
        for doc in ("README.md", "CAPABILITIES.md", "capabilities.json", "index.mjs", "index.d.ts"):
            assert (pkg_dir / doc).is_file(), f"missing {doc} in npm archive"
        check_dts_export_parity(pkg_dir / "esm/consumer.mjs", pkg_dir / "esm/consumer.d.ts")
        check_dts_export_parity(pkg_dir / "esm/wallet.mjs", pkg_dir / "esm/wallet.d.ts")

        # 4. Real Node.js package.json "exports" resolution test (subpaths + root + capabilities.json)
        consumer_app = outside / "consumer_app"
        nm_pkg = consumer_app / "node_modules/@bendbsv/core"
        nm_pkg.parent.mkdir(parents=True)
        shutil.copytree(pkg_dir, nm_pkg)
        (consumer_app / "package.json").write_text('{"name":"release-smoke","type":"module"}\n', encoding="utf-8")
        smoke_mjs = consumer_app / "smoke.mjs"
        smoke_mjs.write_text(
            "import assert from 'node:assert/strict';\n"
            "import rootDefault, { consumer as rootC, wallet as rootW } from '@bendbsv/core';\n"
            "import * as subC from '@bendbsv/core/consumer';\n"
            "import * as subW from '@bendbsv/core/wallet';\n"
            "import caps from '@bendbsv/core/capabilities.json' with { type: 'json' };\n"
            "assert.equal(rootDefault.consumer.ABI_VERSION, 1);\n"
            "assert.equal(rootC.ABI_VERSION, 1);\n"
            "assert.equal(subC.ABI_VERSION, 1);\n"
            "assert.equal(rootW.ABI_VERSION, 1);\n"
            "assert.equal(subW.ABI_VERSION, 1);\n"
            "assert.equal(caps.abi_version, 1);\n"
            "assert.equal(caps.exports.c_symbol_count, 76);\n"
            "assert.equal(subC.limits.rawBytes, 65536);\n"
            "assert.equal(subC.limits.receiptBytes, 131072);\n"
            "assert.equal(subC.limits.headers, 256);\n"
            "assert.equal(typeof subC.headerChainVerifyBatch, 'function');\n"
            "assert.equal(typeof subC.headerChainCompareFork, 'function');\n"
            "assert.deepEqual(caps.runtime_dependencies.js, []);\n"
            "const priv = new Uint8Array(32); priv[31] = 1;\n"
            "const pub = subC.publicKeyFromPrivate(priv);\n"
            "assert.equal(pub.status, 'ok');\n"
            "assert.equal(pub.publicKey.length, 33);\n"
            "const d = subW.brc43Derive({ securityLevel: 2, protocolName: 'payments', keyId: '1',\n"
            "  counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: priv });\n"
            "assert.equal(d.status, 'ok');\n"
            "assert.equal(d.publicKey.length, 33);\n"
            "console.log('NPM_EXPORTS_OK');\n",
            encoding="utf-8", newline="\n",
        )
        node = args.wsl_node.resolve() if args.wsl_node else "node"
        smoke_arg = subprocess.check_output(["wslpath", "-w", str(smoke_mjs)], text=True).strip() if args.wsl_node else str(smoke_mjs)
        js_smoke_out = run(consumer_app, "release-npm-exports-smoke", node, smoke_arg).strip()
        assert js_smoke_out == "NPM_EXPORTS_OK", js_smoke_out

        # 5. Relocatable pkg-config + CMake config verification + external C99 compile/run using .pc flags
        pc_path = c_prefix / "lib/pkgconfig/bendbsv.pc"
        assert pc_path.is_file()
        pc_vars, pc_fields = parse_pkg_config(pc_path)
        assert pc_fields["Name"] == "bendbsv"
        assert pc_fields["Version"] == version
        worker_path = Path(pc_vars["worker"])
        wallet_worker_path = Path(pc_vars["wallet_worker"])
        assert worker_path.is_file() and (worker_path.stat().st_mode & stat.S_IXUSR)
        assert wallet_worker_path.is_file() and (wallet_worker_path.stat().st_mode & stat.S_IXUSR)
        if shutil.which("pkg-config"):
            env_pc = subprocess.check_output(
                ["pkg-config", "--cflags", "--libs", "bendbsv"],
                env={"PKG_CONFIG_PATH": str(pc_path.parent), "PATH": "/usr/bin:/bin"},
                text=True,
            ).strip()
            assert "-lbendbsv" in env_pc

        cmake_cfg = (c_prefix / "lib/cmake/BendBSV/BendBSVConfig.cmake").read_text(encoding="utf-8")
        cmake_ver = (c_prefix / "lib/cmake/BendBSV/BendBSVConfigVersion.cmake").read_text(encoding="utf-8")
        assert "add_library(BendBSV::bendbsv STATIC IMPORTED)" in cmake_cfg
        assert "BENDBSV_WORKER_PATH" in cmake_cfg and "BENDBSV_WALLET_WORKER_PATH" in cmake_cfg
        assert f'set(PACKAGE_VERSION "{version}")' in cmake_ver
        for doc in ("README.md", "CAPABILITIES.md", "capabilities.json"):
            assert (c_prefix / "share/doc/bendbsv" / doc).is_file()

        c_smoke_src = outside / "pc_smoke.c"
        c_smoke_src.write_text(
            "#include <bendbsv.h>\n"
            "#include <stdio.h>\n"
            "int main(int argc, char **argv) {\n"
            "    if (argc != 3) return 2;\n"
            "    uint8_t priv[32] = {0}; priv[31] = 1;\n"
            "    uint8_t pub[33], child[33];\n"
            "    size_t n = 0;\n"
            "    if (bendbsv_public_key_from_private(argv[1], priv, pub) != BENDBSV_OK) return 3;\n"
            "    if (bendbsv_brc43_derive(argv[2], 2, \"payments\", \"1\", BENDBSV_CP_SELF,\n"
            "                             NULL, 0, 0, 0, priv, child, sizeof child, &n) != BENDBSV_OK || n != 33) return 4;\n"
            "    puts(\"C_PKGCONFIG_OK\");\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8", newline="\n",
        )
        cflags = shlex.split(pc_fields["Cflags"])
        libs = shlex.split(pc_fields["Libs"])
        c_smoke_bin = outside / "pc_smoke"
        run(outside, "release-c-pc-build", "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
            *cflags, c_smoke_src, *libs, "-o", c_smoke_bin)
        c_smoke_out = run(outside, "release-c-pc-run", c_smoke_bin, worker_path, wallet_worker_path).strip()
        assert c_smoke_out == "C_PKGCONFIG_OK", c_smoke_out

        # 6. Run full external consumer gate (34 symbols, 21 ABI v1, 8 faults, 4 accounting, Wave 1, Wave 2, E2E)
        gate_cmd = [
            sys.executable, str(VERIFY_CONSUMER),
            "--c-prefix", str(c_prefix),
            "--js-prefix", str(pkg_dir),
        ]
        if args.wsl_node:
            gate_cmd.extend(["--wsl-node", str(args.wsl_node)])
        gate_proc = subprocess.run(gate_cmd, cwd=outside, capture_output=True, text=True)
        if gate_proc.returncode != 0:
            sys.stderr.write(gate_proc.stdout + "\n" + gate_proc.stderr)
            raise SystemExit(gate_proc.returncode)
        gate_tail = gate_proc.stdout.strip().splitlines()[-1]
        assert gate_tail.startswith("RESULT ok C/JS "), gate_tail

        print(json.dumps({
            "ok": True,
            "version": version,
            "npm_archive": npm_name,
            "c_archive": c_name,
            "npm_exports_smoke": js_smoke_out,
            "c_pkgconfig_smoke": c_smoke_out,
            "consumer_gate": gate_tail,
        }), flush=True)
        print(f"RESULT ok RELEASE v{version} ({npm_name} + {c_name})")


if __name__ == "__main__":
    main()
