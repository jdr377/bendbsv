#!/usr/bin/env python3
"""Replay the Sweep 14 wallet package: W13 series + W14 writer exclusion.

Stages a disposable snapshot of wallet 0c2ba70, clean-applies the retained
ordered patch series (0001-0005), installs the hash-checked JS package, and
runs the selected offline tests including the new deterministic exclusion
suite. No sibling checkout, store or network is touched.

    python -B conformance/core-wave-14/replay.py <build-dir> <build-json>
    python -B conformance/core-wave-14/replay.py <build-dir> <build-json> --audit-lock
    python -B conformance/core-wave-14/replay.py <build-dir> <build-json> --full-npm
    python -B conformance/core-wave-14/replay.py <build-dir> <build-json> --export

--audit-lock stages only the W13 series (0001-0004) and runs the historical
counterexample probe; it must exit 1 with the COUNTEREXAMPLE line. --export
additionally runs the Part B corpus driver (export_check.py) against the
same verified build (Bend + JS + C lanes, no --skip-c).
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package, git, require

WALLET_REVISION = "0c2ba702319e7bc243fb93a7f182d04ce8af745b"
SERIES_DIR = ROOT / "conformance/core-wave-14/patches/series"
W13_SERIES_DIR = ROOT / "conformance/core-wave-13/patches/series"
SERIES = [
    W13_SERIES_DIR / "0001-W11-test-fixtures.patch",
    W13_SERIES_DIR / "0002-W11-receive-bridge.patch",
    W13_SERIES_DIR / "0003-W12-receive-atomicity.patch",
    W13_SERIES_DIR / "0004-W13-enforceable-single-writer-store-ownership-and-op.patch",
    SERIES_DIR / "0005-W14-sqlite-exclusive-writer-exclusion.patch",
]
TESTS = {
    "store_writer_ownership": "STORE_WRITER_OK",
    "store_writer_exclusion": "STORE_WRITER_EXCLUSION_OK",
    "receive_store_contract": "RECEIVE_STORE_CONTRACT_OK",
    "bend_receive_transitions": "BEND_RECEIVE_TRANSITIONS_OK",
    "receive_projection": "RECEIVE_PROJECTION_OK",
    "receive_bridge": "RECEIVE_BRIDGE_OK",
    "receive_crash": "RECEIVE_CRASH_OK",
    "reconciler": "RECONCILER_OK",
    "recoverable_flow": "RECOVERABLE_FLOW_OK",
}
ARCHIVE_PATHS = ["src", "test", "extension", "scripts", "package.json", "index.mjs", "browser.mjs"]


def stage(dest, wallet, sha, patches):
    archive = dest / "wallet.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", str(archive), sha, *ARCHIVE_PATHS],
                   cwd=wallet, check=True)
    with tarfile.open(archive) as tf:
        tf.extractall(dest, filter="data")
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    for patch in patches:
        digest = hashlib.sha256(patch.read_bytes()).hexdigest()
        print("PATCH", patch.name, digest, flush=True)
        # Clean-apply check on the fresh archive before applying.
        subprocess.run(["git", "apply", "--check", str(patch)], cwd=dest, check=True)
        subprocess.run(["git", "apply", str(patch)], cwd=dest, check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("build", type=Path)
    p.add_argument("manifest", type=Path, help="JSON emitted by adapters/consumer/build.py --out")
    p.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--test", choices=TESTS)
    mode.add_argument("--audit-lock", action="store_true",
                      help="Historical W13 counterexample only (series 0001-0004). Exit 1 with COUNTEREXAMPLE.")
    p.add_argument("--full-npm", action="store_true",
                   help="also run the sibling's full offline npm test scope in the staged tree")
    p.add_argument("--export", action="store_true",
                   help="also run the Part B export corpus driver against the same build")
    args = p.parse_args()
    full_npm = args.full_npm
    export = args.export

    wallet = args.wallet.resolve()
    sha = git(wallet, "rev-parse", "HEAD")
    require(sha == WALLET_REVISION, f"wallet snapshot must be {WALLET_REVISION}, got {sha}")
    require(not git(wallet, "status", "--porcelain"), "wallet checkout is dirty")
    manifest = json.loads(args.manifest.read_text(encoding="utf8").splitlines()[-1])

    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep14-") as directory:
        dest = Path(directory)
        patches = SERIES[:4] if args.audit_lock else SERIES
        stage(dest, wallet, sha, patches)
        copy_package(args.build, manifest, dest / "node_modules/@bendbsv/core")

        if args.audit_lock:
            probe = "audit-lock-adoption.mjs"
            src = ROOT / "conformance/core-wave-13" / probe
            (dest / "test" / probe).write_bytes(src.read_bytes())
            raise SystemExit(subprocess.run(["node", f"test/{probe}"], cwd=dest).returncode)

        failed = []
        for name, marker in TESTS.items():
            if args.test and name != args.test:
                continue
            result = subprocess.run(["node", f"test/test_{name}.mjs"], cwd=dest,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            lines = result.stdout.splitlines()
            ok = result.returncode == 0 and lines and lines[-1].startswith(marker)
            if not ok:
                failed.append(name)
                print("FAIL", name, "exit", result.returncode, flush=True)
                print("\n".join(lines[-20:]), flush=True)
            else:
                print(lines[-1], flush=True)
        require(not failed, "wallet tests " + ", ".join(failed))

        if full_npm:
            result = subprocess.run(["npm", "test"], cwd=dest,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            print("\n".join(result.stdout.splitlines()[-6:]), flush=True)
            require(result.returncode == 0, f"full npm test scope failed exit {result.returncode}")
            print("FULL_NPM_OK", flush=True)

    if export:
        result = subprocess.run([sys.executable, "-B",
                                 str(ROOT / "conformance/core-wave-14/export_check.py"),
                                 str(args.build.resolve())], cwd=ROOT)
        require(result.returncode == 0, f"export check failed exit {result.returncode}")
        print("EXPORT_REPLAY_OK", flush=True)
    print("RESULT ok (offline Sweep 14 package)")


if __name__ == "__main__":
    main()
