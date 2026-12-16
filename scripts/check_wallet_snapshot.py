"""Offline compatibility check for a committed wallet and a clean local --out build.

Run in Linux under agent_job.sh job and run_bounded.py. Copy the committed
wallet sources and hash-checked JS package into a temporary directory. This
checks existing wallet tests, not use of any specific bridge operation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ("pkgs", "adapters/consumer", "scripts/build-manifest.json", "toolchain")
TESTS = {
    "reconciler": "RECONCILER_OK",
    "recoverable_flow": "RECOVERABLE_FLOW_OK",
    "receive_bridge": "RECEIVE_BRIDGE_OK",
    "receive_projection": "RECEIVE_PROJECTION_OK",
    "receive_crash": "RECEIVE_CRASH_OK",
    "receive_store_contract": "RECEIVE_STORE_CONTRACT_OK",
    "bend_receive_transitions": "BEND_RECEIVE_TRANSITIONS_OK",
}
INTEGRATION_TESTS = {"receive_bridge", "receive_projection"}
SWEEP12_TESTS = {"receive_crash", "receive_store_contract", "bend_receive_transitions"}


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def require(ok, reason):
    if not ok:
        raise SystemExit("FAIL " + reason)


def copy_package(build, manifest, target):
    rev = manifest["revision"]
    require(len(rev) == 40 and all(c in "0123456789abcdef" for c in rev), "invalid revision")
    require(manifest["source_status"] == [], "dirty build")
    require(not git(ROOT, "status", "--porcelain", "--", *INPUTS), "dirty consumer inputs")
    require(not git(ROOT, "diff", "--name-only", rev, "HEAD", "--", *INPUTS), "stale consumer inputs")
    files = manifest["artifacts"]
    for name in ("package.json", "esm/consumer.mjs", "esm/wallet.mjs",
                 "esm/consumer_core.mjs", "esm/wallet_core.mjs"):
        require("js/" + name in files, f"missing manifest entry {name}")
    for name, expected in files.items():
        if not name.startswith("js/"):
            continue
        rel = Path(name[3:])
        require(not rel.is_absolute() and ".." not in rel.parts, "package path")
        data = (build / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == expected, f"artifact mismatch {name}")
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print("PASS verified local JS package", rev, files["js/esm/wallet.mjs"], flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("build", type=Path)
    p.add_argument("manifest", type=Path, help="JSON emitted by adapters/consumer/build.py --out")
    p.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    p.add_argument("--test", choices=TESTS)
    p.add_argument("--fixture-patch", action="store_true",
                   help="apply the two Sweep 11 test corrections only to the temporary copy")
    p.add_argument("--integration-patch", action="store_true",
                   help="apply the retained Sweep 11 receive-bridge patch to the temporary copy")
    p.add_argument("--sweep12-patch", action="store_true",
                   help="apply the retained Sweep 12 receive-atomicity patch to the temporary copy")
    args = p.parse_args()
    if args.test in INTEGRATION_TESTS and not args.integration_patch:
        raise SystemExit(f"--test {args.test} requires --integration-patch")
    if args.test in SWEEP12_TESTS and not args.sweep12_patch:
        raise SystemExit(f"--test {args.test} requires --sweep12-patch")
    wallet = args.wallet.resolve()
    sha = git(wallet, "rev-parse", "HEAD")
    print("Wallet snapshot", sha, "core checkout", git(ROOT, "rev-parse", "HEAD"), flush=True)
    with tempfile.TemporaryDirectory(prefix="bendbsv-offline-") as directory:
        dest = Path(directory)
        archive = dest / "wallet.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", str(archive), sha,
                        "src", "test", "package.json", "index.mjs", "browser.mjs"],
                       cwd=wallet, check=True)
        with tarfile.open(archive) as tf:
            require(all(m.isfile() or m.isdir() for m in tf), "unexpected archive links")
            tf.extractall(dest, filter="data")
        if args.fixture_patch:
            patch = ROOT / "planning/brc-reviews/sweep11-wallet-fixtures.patch"
            print("TEST FIXTURES PATCHED IN TEMP ONLY", hashlib.sha256(patch.read_bytes()).hexdigest(), flush=True)
            subprocess.run(["git", "apply", str(patch)], cwd=dest, check=True)
        if args.integration_patch:
            patch = ROOT / "conformance/core-wave-11/wallet-receive-bridge.patch"
            print("INTEGRATION PATCH APPLIED IN TEMP ONLY", hashlib.sha256(patch.read_bytes()).hexdigest(), flush=True)
            subprocess.run(["git", "apply", str(patch)], cwd=dest, check=True)
        if args.sweep12_patch:
            patch = ROOT / "conformance/core-wave-12/wallet-receive-atomicity.patch"
            print("SWEEP 12 PATCH APPLIED IN TEMP ONLY", hashlib.sha256(patch.read_bytes()).hexdigest(), flush=True)
            subprocess.run(["git", "apply", str(patch)], cwd=dest, check=True)
        copy_package(args.build, json.loads(args.manifest.read_text(encoding="utf8")),
                     dest / "node_modules/@bendbsv/core")
        failed = []
        tests = [args.test] if args.test else [
            name for name in TESTS
            if (args.integration_patch or name not in INTEGRATION_TESTS)
            and (args.sweep12_patch or name not in SWEEP12_TESTS)
        ]
        for name in tests:
            result = subprocess.run(["node", f"test/test_{name}.mjs"], cwd=dest,
                                    text=True, stdout=subprocess.PIPE)
            lines = result.stdout.splitlines()
            if result.returncode or not lines or lines[-1].split()[:1] != [TESTS[name]]:
                failed.append(name)
                print("FAIL", name, "exit", result.returncode, flush=True)
            else:
                print(lines[-1], flush=True)
        require(not failed, "wallet tests " + ", ".join(failed))
    print("RESULT ok (offline compatibility only)")


if __name__ == "__main__":
    main()
