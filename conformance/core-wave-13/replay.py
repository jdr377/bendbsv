#!/usr/bin/env python3
"""Replay the Sweep 13 wallet store-ownership and receive-control package.

Stages a disposable snapshot of wallet 0c2ba70 with the retained patch series,
installs the verified local @bendbsv/core JS package, and runs the selected
offline tests. No sibling checkout, store or network is touched.

    python -B conformance/core-wave-13/replay.py <build-dir> <build-json>

Run under scripts/run_bounded.py for a long standalone invocation. The build
must be the trusted local build whose manifest revision matches the current
consumer inputs; check_wallet_snapshot.copy_package enforces that.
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
SERIES = [
    ROOT / "conformance/core-wave-13/patches/series/0001-W11-test-fixtures.patch",
    ROOT / "conformance/core-wave-13/patches/series/0002-W11-receive-bridge.patch",
    ROOT / "conformance/core-wave-13/patches/series/0003-W12-receive-atomicity.patch",
    ROOT / "conformance/core-wave-13/patches/series/0004-W13-enforceable-single-writer-store-ownership-and-op.patch",
]
TESTS = {
    "store_writer_ownership": "STORE_WRITER_OK",
    "receive_store_contract": "RECEIVE_STORE_CONTRACT_OK",
    "bend_receive_transitions": "BEND_RECEIVE_TRANSITIONS_OK",
    "receive_projection": "RECEIVE_PROJECTION_OK",
    "receive_bridge": "RECEIVE_BRIDGE_OK",
    "receive_crash": "RECEIVE_CRASH_OK",
    "reconciler": "RECONCILER_OK",
    "recoverable_flow": "RECOVERABLE_FLOW_OK",
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("build", type=Path)
    p.add_argument("manifest", type=Path, help="JSON emitted by adapters/consumer/build.py --out")
    p.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--test", choices=TESTS)
    mode.add_argument("--audit-lock", action="store_true",
                      help="Historical W13 counterexample only. Exit 1 with COUNTEREXAMPLE on lost update.")
    args = p.parse_args()

    wallet = args.wallet.resolve()
    sha = git(wallet, "rev-parse", "HEAD")
    require(sha == WALLET_REVISION, f"wallet snapshot must be {WALLET_REVISION}, got {sha}")
    require(not git(wallet, "status", "--porcelain"), "wallet checkout is dirty")
    manifest = json.loads(args.manifest.read_text(encoding="utf8").splitlines()[-1])

    with tempfile.TemporaryDirectory(prefix="bendbsv-sweep13-") as directory:
        dest = Path(directory)
        archive = dest / "wallet.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", str(archive), sha,
                        "src", "test", "package.json", "index.mjs", "browser.mjs"],
                       cwd=wallet, check=True)
        with tarfile.open(archive) as tf:
            tf.extractall(dest, filter="data")
        # The staging directory may sit under a home-directory git repo (or any
        # parent repo). Give it its own repository root so `git apply` resolves
        # patch paths here instead of skipping them as outside the parent.
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        for patch in SERIES:
            digest = hashlib.sha256(patch.read_bytes()).hexdigest()
            print("PATCH", patch.name, digest, flush=True)
            subprocess.run(["git", "apply", str(patch)], cwd=dest, check=True)
        copy_package(args.build, manifest, dest / "node_modules/@bendbsv/core")

        if args.audit_lock:
            probe = "audit-lock-adoption.mjs"
            (dest / "test" / probe).write_bytes(Path(__file__).with_name(probe).read_bytes())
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
    print("RESULT ok (offline Sweep 13 package)")


if __name__ == "__main__":
    main()
