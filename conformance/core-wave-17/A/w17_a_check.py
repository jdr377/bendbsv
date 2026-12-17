#!/usr/bin/env python3
"""Sweep 17 lane A driver: address-keyed oracle plus exact mutants.

Stages a fresh disposable 0c2ba70 archive (0001-0006), applies the W16 force
patch and the W17 C repair patch, then runs the W17 wallet oracle unchanged.
Mutants are string replacements in the staged src/runtime/wallet_runtime.mjs;
each must produce EXACTLY its recorded set of failing check IDs. The W16-only
archive is also run (before evidence) and its failure set is retained.

    python3 -B conformance/core-wave-17/A/w17_a_check.py <build> <manifest> \
        --run-dir <fresh-directory>
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
STAGE = ROOT / "conformance/core-wave-15/A/stage.py"
TEST = HERE / "w17_a_address_oracle.mjs"
W16_PATCH = ROOT / "conformance/core-wave-16/B/patches/0001-w16-b-recover-force-rebuild-from-scratch.patch"
W17_PATCH = ROOT / "conformance/core-wave-17/C/patches/0001-w17-c-sparse-recovery-isolation-and-restore-merge.patch"
RUNTIME = "src/runtime/wallet_runtime.mjs"
UNIQUE_CALL = "scanAndAbsorb({ address: derived.address, deriv: derived.deriv })"
DERIVE_CALL = "const derived = this._deriveIndexedAddress(role, i);"
NOTIFY_CALL = "await notifyDiscovery(onProgress, { role, index: i, address: derived.address });"

MUTANTS = [
    {
        "id": "constant-destination",
        "old": UNIQUE_CALL,
        "new": "scanAndAbsorb({ address: '1BitcoinEaterAddressDontSendf59kuE', deriv: derived.deriv })",
        "expected_failures": [
            "gap-ordered-lookups",
            "gap-unique-destinations",
            "gap-progress-fields",
            "gap-index-step",
        ],
    },
    {
        "id": "index-swap",
        "old": DERIVE_CALL,
        "new": "const derived = this._deriveIndexedAddress(role, i === 1 ? 2 : i === 2 ? 1 : i);",
        "expected_failures": [
            "gap-ordered-lookups",
            "gap-progress-fields",
            "gap-index-step",
        ],
    },
    {
        "id": "receive-change-confusion",
        "old": UNIQUE_CALL,
        "new": ("scanAndAbsorb({ address: this._deriveIndexedAddress("
                "derived.deriv.role === 'receive' ? 'change' : 'receive', derived.deriv.index).address, "
                "deriv: derived.deriv })"),
        "expected_failures": [
            "gap-ordered-lookups",
            "gap-progress-fields",
            "gap-role-monotone",
        ],
    },
    {
        "id": "progress-after-lookup",
        "old": (NOTIFY_CALL + "\n"
                "        if (role === 'receive') scannedReceive += 1;\n"
                "        else scannedChange += 1;\n"
                "        const { foundAny } = await scanAndAbsorb({ address: derived.address, deriv: derived.deriv });"),
        "new": ("        if (role === 'receive') scannedReceive += 1;\n"
                "        else scannedChange += 1;\n"
                "        const { foundAny } = await scanAndAbsorb({ address: derived.address, deriv: derived.deriv });\n"
                "        await notifyDiscovery(onProgress, { role, index: i, address: derived.address });"),
        "expected_failures": ["gap-progress-before-each-lookup"],
    },
    {
        "id": "progress-wrong-address",
        "old": NOTIFY_CALL,
        "new": "await notifyDiscovery(onProgress, { role, index: i, address: 'wrong-progress-address' });",
        "expected_failures": ["gap-progress-fields"],
    },
]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, cwd=None):
    r = subprocess.run([str(a) for a in argv], cwd=cwd, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode, r.stdout


def failures_of(log):
    return [m.group(1) for m in re.finditer(r"^FAIL (\S+)", log, re.M)]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--stage", type=Path, default=None)
    args = ap.parse_args()
    build, manifest = args.build.resolve(), args.manifest.resolve()
    out = args.run_dir.resolve()
    if out.exists() and any(out.iterdir()):
        print(f"FAIL run-dir-not-fresh {out}")
        return 1
    out.mkdir(parents=True, exist_ok=True)
    stage = args.stage.resolve() if args.stage else ROOT / ".scratch/w17/A/check-stage"
    receipts, failures = [], []
    tested = {
        "core": run(["git", "-C", str(ROOT), "rev-parse", "HEAD"])[1].strip(),
        "wallet": run(["git", "-C", str(ROOT.parent / "bendbsv-wallet"), "rev-parse", "HEAD"])[1].strip(),
        "build": json.loads(manifest.read_text(encoding="utf8").splitlines()[-1]).get("revision"),
    }

    def receipt(case, expected, actual, exit_code, command):
        receipts.append({
            "lane": "A", "case": case, "surface": "wallet",
            "expected": expected, "actual": actual, "exit": exit_code,
            "command": command, "tested_revision": tested,
            "input_hashes": {str(TEST.resolve()): sha256(TEST),
                             str(W17_PATCH.resolve()): sha256(W17_PATCH)},
        })

    def run_test(env_extra=None):
        env = dict(**__import__("os").environ)
        env.update(env_extra or {})
        r = subprocess.run(["node", "test/w17_a_address_oracle.mjs"], cwd=stage,
                           env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.returncode, r.stdout

    def stage_archive(with_w17):
        code, log = run([sys.executable, "-B", STAGE, stage, build, manifest, "--with-0006"], ROOT)
        if code != 0:
            raise SystemExit(f"staging failed:\n{log[-3000:]}")
        for patch in ([W16_PATCH, W17_PATCH] if with_w17 else [W16_PATCH]):
            code, log = run(["git", "apply", patch], stage)
            if code != 0:
                raise SystemExit(f"patch {patch.name} failed:\n{log[-3000:]}")
        shutil.copy2(TEST, stage / "test" / TEST.name)

    # --- before: W16 series only, final test unchanged ---------------------
    stage_archive(with_w17=False)
    code, log = run_test()
    before = failures_of(log)
    if code != 0 and ("Node.js v" in log or not before):
        before = before + ["<aborted>"]
    (out / "before-w16-only.log").write_text(log, encoding="utf8")
    print(f"BEFORE w16-only exit={code} failures={before}")
    receipt("w16-only-before", "wallet recovery failures", before, code,
            "node test/w17_a_address_oracle.mjs (W16 series only)")

    # --- after: W17 patch, full oracle ------------------------------------
    stage_archive(with_w17=True)
    code, log = run_test()
    after = failures_of(log)
    (out / "after-w17-full.log").write_text(log, encoding="utf8")
    full_ok = code == 0 and "W17_A_ORACLE_OK" in log
    print(f"{'PASS' if full_ok else 'FAIL'} after-w17-full exit={code} failures={after}")
    if not full_ok:
        failures.append("after-w17-full")
    receipt("after-w17-full", "W17_A_ORACLE_OK", after or log.strip().splitlines()[-1:], code,
            "node test/w17_a_address_oracle.mjs (W16 series + W17 C patch)")

    # --- oracle-only baseline: minimal surface for exact mutants ----------
    code, log = run_test({"W17_CASES": "oracle"})
    oracle_ok = code == 0 and "W17_A_ORACLE_OK mode=oracle" in log
    print(f"{'PASS' if oracle_ok else 'FAIL'} after-w17-oracle exit={code}")
    if not oracle_ok:
        failures.append("after-w17-oracle")
    receipt("after-w17-oracle", "W17_A_ORACLE_OK mode=oracle", failures_of(log) or log.strip().splitlines()[-1:], code,
            "W17_CASES=oracle node test/w17_a_address_oracle.mjs")

    # --- exact mutants ----------------------------------------------------
    runtime = stage / RUNTIME
    pristine = runtime.read_text(encoding="utf8")
    for mutant in MUTANTS:
        if pristine.count(mutant["old"]) != 1:
            print(f"FAIL mutant-anchor-{mutant['id']} count={pristine.count(mutant['old'])}")
            failures.append(f"mutant-anchor-{mutant['id']}")
            continue
        runtime.write_text(pristine.replace(mutant["old"], mutant["new"], 1), encoding="utf8")
        try:
            code, log = run_test({"W17_CASES": "oracle"})
        finally:
            runtime.write_text(pristine, encoding="utf8")
        observed = failures_of(log)
        ok = observed == mutant["expected_failures"] and code == 1
        print(f"{'PASS' if ok else 'FAIL'} CONTROL {mutant['id']} exit={code} "
              f"expected={mutant['expected_failures']} observed={observed}")
        if not ok:
            failures.append(f"mutant-{mutant['id']}")
        (out / f"mutant-{mutant['id']}.log").write_text(log, encoding="utf8")
        receipt(f"mutant-{mutant['id']}", mutant["expected_failures"], observed, code,
                f"node test/w17_a_address_oracle.mjs (mutant {mutant['id']})")

    (out / "receipts.jsonl").write_text(
        "\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {out / 'receipts.jsonl'} {len(receipts)}")
    if failures:
        print("W17_A_FAIL " + ", ".join(failures))
        return 1
    print("W17_A_OK oracle=address-keyed mutants=exact before=retained")
    return 0


if __name__ == "__main__":
    sys.exit(main())
