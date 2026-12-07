#!/usr/bin/env python3
"""Package reproducible @bendbsv/core (.tgz) and libbendbsv (.tar.gz) release artifacts."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile


SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parents[1]
MANIFEST = ROOT / "scripts/build-manifest.json"
BUILD_SCRIPT = SOURCE / "build.py"
DEFAULT_VERSION = "2.0.0"
TARGET_TRIPLE = "x86_64-linux-gnu"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_deterministic_tgz(src_dir, archive_path, top_prefix, exec_paths=(), mtime=0):
    """Create a bit-for-bit reproducible gzip-compressed POSIX tar archive."""
    src_dir = src_dir.resolve()
    exec_set = set(exec_paths)
    entries = sorted(p for p in src_dir.rglob("*") if p.is_file())
    if not entries:
        raise SystemExit(f"No files found to archive in {src_dir}")
    file_hashes = {}
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path in entries:
            rel = path.relative_to(src_dir).as_posix()
            arcname = f"{top_prefix}/{rel}"
            data = path.read_bytes()
            file_hashes[rel] = hashlib.sha256(data).hexdigest()
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mtime = mtime
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o755 if rel in exec_set else 0o644
            tf.addfile(info, io.BytesIO(data))
    raw_tar = tar_buf.getvalue()
    with archive_path.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=9, mtime=mtime) as gz:
            gz.write(raw_tar)
    return file_hashes


def stage_fresh(stage_dir, version):
    subprocess.run(
        [sys.executable, str(BUILD_SCRIPT), "--out", str(stage_dir), "--version", version],
        cwd=ROOT, check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Fresh or empty release output directory.")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="SemVer release version (default: 2.0.0).")
    parser.add_argument(
        "--from-stage", type=Path,
        help="Optional pre-staged directory from adapters/consumer/build.py --out (skips rebuilding Bend/C).",
    )
    parser.add_argument(
        "--check-reproducible", action="store_true",
        help="Pack both archives twice into a temp check and assert identical SHA-256 digests.",
    )
    args = parser.parse_args()
    if not SEMVER_RE.fullmatch(args.version):
        parser.error(f"invalid SemVer --version: {args.version}")

    out_dir = args.out.resolve()
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        parser.error("--out must be fresh or empty")
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="bendbsv-release-stage-") as tmp:
        if args.from_stage:
            stage = args.from_stage.resolve()
        else:
            stage = Path(tmp) / "stage"
            stage_fresh(stage, args.version)

        c_root = stage / "c"
        js_root = stage / "js"
        if not (c_root.is_dir() and js_root.is_dir()):
            raise SystemExit(f"Stage directory must contain c/ and js/: {stage}")

        pkg_meta = json.loads((js_root / "package.json").read_text(encoding="utf-8"))
        if pkg_meta.get("version") != args.version:
            raise SystemExit(
                f"Stage package.json version ({pkg_meta.get('version')}) != --version ({args.version})"
            )
        if pkg_meta.get("dependencies") != {}:
            raise SystemExit("Refusing to package @bendbsv/core with non-empty dependencies")

        npm_name = f"bendbsv-core-{args.version}.tgz"
        c_stem = f"libbendbsv-{args.version}-{TARGET_TRIPLE}"
        c_name = f"{c_stem}.tar.gz"
        npm_path = out_dir / npm_name
        c_path = out_dir / c_name

        c_execs = ("libexec/bendbsv-worker", "libexec/bendbsv-wallet-worker")
        js_files = write_deterministic_tgz(js_root, npm_path, top_prefix="package", exec_paths=(), mtime=0)
        c_files = write_deterministic_tgz(c_root, c_path, top_prefix=c_stem, exec_paths=c_execs, mtime=0)

        npm_sha = sha256_file(npm_path)
        c_sha = sha256_file(c_path)

        if args.check_reproducible:
            npm_check = Path(tmp) / ("check-" + npm_name)
            c_check = Path(tmp) / ("check-" + c_name)
            write_deterministic_tgz(js_root, npm_check, top_prefix="package", exec_paths=(), mtime=0)
            write_deterministic_tgz(c_root, c_check, top_prefix=c_stem, exec_paths=c_execs, mtime=0)
            if sha256_file(npm_check) != npm_sha or sha256_file(c_check) != c_sha:
                raise SystemExit("Reproducibility check failed: second archive hash differed")

        sums_text = f"{npm_sha}  {npm_name}\n{c_sha}  {c_name}\n"
        (out_dir / "SHA256SUMS").write_text(sums_text, encoding="utf-8", newline="\n")

        build_manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        caps = json.loads((SOURCE / "capabilities.json").read_text(encoding="utf-8"))
        release_manifest = {
            "schema_version": 1,
            "version": args.version,
            "abi_version": 1,
            "target_triple": TARGET_TRIPLE,
            "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "source_status": subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).splitlines(),
            "toolchain_pins": build_manifest["toolchain_pins"],
            "platform": platform.platform(),
            "libc": list(platform.libc_ver()),
            "reproducible_verified": bool(args.check_reproducible),
            "archives": {
                npm_name: {
                    "kind": "npm-esm-zero-dep",
                    "package_name": "@bendbsv/core",
                    "top_prefix": "package",
                    "size_bytes": npm_path.stat().st_size,
                    "sha256": npm_sha,
                    "files": js_files,
                },
                c_name: {
                    "kind": "c99-static-and-workers",
                    "library_name": "libbendbsv",
                    "top_prefix": c_stem,
                    "size_bytes": c_path.stat().st_size,
                    "sha256": c_sha,
                    "files": c_files,
                },
            },
            "capabilities": caps,
        }
        (out_dir / "release-manifest.json").write_text(
            json.dumps(release_manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        print(json.dumps({
            "ok": True,
            "version": args.version,
            "out": str(out_dir),
            "reproducible_verified": bool(args.check_reproducible),
            "archives": {
                npm_name: {"size_bytes": npm_path.stat().st_size, "sha256": npm_sha},
                c_name: {"size_bytes": c_path.stat().st_size, "sha256": c_sha},
            },
        }), flush=True)


if __name__ == "__main__":
    main()
