#!/usr/bin/env python3
"""Stage a disposable wallet archive for Sweep 15 lane A.

Copies the W14 staging logic (conformance/core-wave-14/replay.py::stage):
git archive of the clean sibling at 0c2ba70, apply the ordered series
(0001-0005, optionally 0006), install the verified core package. The sibling
checkout itself is never modified.

    python3 -B conformance/core-wave-15/A/stage.py <dest> <build> <manifest> [--with-0006]
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package, git, require  # noqa: E402

WALLET_REVISION = "0c2ba702319e7bc243fb93a7f182d04ce8af745b"
W13_SERIES = ROOT / "conformance/core-wave-13/patches/series"
W14_SERIES = ROOT / "conformance/core-wave-14/patches/series"
W15_SERIES = ROOT / "conformance/core-wave-15/A/patches"
SERIES = [
    W13_SERIES / "0001-W11-test-fixtures.patch",
    W13_SERIES / "0002-W11-receive-bridge.patch",
    W13_SERIES / "0003-W12-receive-atomicity.patch",
    W13_SERIES / "0004-W13-enforceable-single-writer-store-ownership-and-op.patch",
    W14_SERIES / "0005-W14-sqlite-exclusive-writer-exclusion.patch",
]
ARCHIVE_PATHS = ["src", "test", "extension", "scripts", "package.json", "index.mjs", "browser.mjs"]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dest", type=Path)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--with-0006", action="store_true")
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    wallet = args.wallet.resolve()
    sha = git(wallet, "rev-parse", "HEAD")
    require(sha == WALLET_REVISION, f"wallet snapshot must be {WALLET_REVISION}, got {sha}")
    require(not git(wallet, "status", "--porcelain"), "wallet checkout is dirty")

    patches = list(SERIES)
    if args.with_0006:
        found = sorted(W15_SERIES.glob("0006-*.patch"))
        require(found, "no 0006 patch present")
        patches.append(found[-1])

    dest = args.dest.resolve()
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    archive = dest.parent / (dest.name + ".tar")
    subprocess.run(["git", "archive", "--format=tar", "-o", str(archive), sha, *ARCHIVE_PATHS],
                   cwd=wallet, check=True)
    with tarfile.open(archive) as tf:
        tf.extractall(dest, filter="data")
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    for patch in patches:
        print("PATCH", patch.name, flush=True)
        subprocess.run(["git", "apply", "--check", str(patch)], cwd=dest, check=True)
        subprocess.run(["git", "apply", str(patch)], cwd=dest, check=True)
    manifest = json.loads(args.manifest.read_text(encoding="utf8").splitlines()[-1])
    copy_package(args.build.resolve(), manifest, dest / "node_modules/@bendbsv/core")
    print(f"STAGED {dest} patches={len(patches)}")


if __name__ == "__main__":
    main()
