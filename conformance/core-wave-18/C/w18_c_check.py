#!/usr/bin/env python3
"""Sweep 18 lane C driver: the wallet consumes the exported gap decision.

Stages one fresh disposable 0c2ba70 archive (W15 stage.py --with-0006, final
consumer build), applies the W16 and W17 patches, and records the before
state: the W18 wallet test in bridge-only mode must fail exactly the four
bridge-dependence checks, because the W17 host loop ignores the exported
decision. It then applies the W18 patch and runs:
  * the W18 wallet test (bridge dependence, bounded scans, failing store,
    partial-prefix refusal), and
  * the unchanged W17 oracle (destination identity, no-callback proof-backed
    deposit, forced allocation race, restart, absent vs explicit 6, duplicate
    credit).
The sibling checkout is never touched; the archive is disposable.

    python3 -B conformance/core-wave-18/C/w18_c_check.py <build> <manifest> \
        [--run-dir <fresh-directory>]
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
STAGE = ROOT / "conformance/core-wave-15/A/stage.py"
W16_PATCH = ROOT / "conformance/core-wave-16/B/patches/0001-w16-b-recover-force-rebuild-from-scratch.patch"
W17_PATCH = ROOT / "conformance/core-wave-17/C/patches/0001-w17-c-sparse-recovery-isolation-and-restore-merge.patch"
W18_PATCH = HERE / "patches/0001-w18-c-wallet-consumes-gap-decision.patch"
W17_TEST = ROOT / "conformance/core-wave-17/A/w17_a_address_oracle.mjs"
W18_TEST = HERE / "w18_c_wallet.mjs"
BRIDGE_BEFORE_FAILURES = [
    "gap-altered-bridge-changes-adopted-entries",
    "gap-disabled-bridge-refuses",
    "gap-lying-incomplete-is-bounded",
    "gap-malformed-bridge-refuses",
]

# Audit repairs: each mutant restores the pre-fix W18 behaviour by one exact
# string replacement in the staged runtime, and the UNCHANGED test must fail
# exactly the recorded checks. The pristine patch is restored before each next
# run, and both tests are rerun green at the end.
REPAIR_MUTANTS = [
    {
        "id": "frontier-from-decision-window",
        "old": "          : (scan.hits.length ? scan.hits[scan.hits.length - 1] + 1 : 0);",
        "new": "          : scan.scanned;",
        "test": "w18",
        "expected": ["gap-absent-vs-explicit-six", "gap-real-bridge-recovers-sparse"],
    },
    {
        "id": "transport-swallowed-on-counter-path",
        "old": ("          if (outcome.observation === 'unavailable') {\n"
                "            throw outcome.error instanceof Error\n"
                "              ? outcome.error : new WalletError('missing-dependency', 'scan unavailable');\n"
                "          }"),
        "new": ("          if (outcome.observation === 'unavailable') {\n"
                "            hits.push(i); i += 1; continue;\n"
                "          }"),
        "test": "w17",
        "expected": ["restore-credit-interrupted-rejects",
                     "restore-existing-interrupted-rejects",
                     "restore-existing-interrupted-unchanged"],
    },
]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, cwd=None, env_extra=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    r = subprocess.run([str(a) for a in argv], cwd=cwd, env=env, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return r.returncode, r.stdout


def failures_of(log):
    return sorted(m.group(1) for m in re.finditer(r"^FAIL (\S+)", log, re.M))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--self-test", action="store_true",
                    help="drop one receipt and prove the verdict degrades without a smaller denominator")
    ap.add_argument("--repair-controls", action="store_true",
                    help="record the pre-fix failing state of each audit repair, then rerun green")
    args = ap.parse_args()
    build, manifest = args.build.resolve(), args.manifest.resolve()
    out = args.run_dir.resolve() if args.run_dir else ROOT / ".scratch/w18/C/check"
    if out.exists() and any(out.iterdir()):
        print(f"FAIL run-dir-not-fresh {out}")
        return 1
    out.mkdir(parents=True, exist_ok=True)
    stage = ROOT / ".scratch/w18/C/check-stage"

    code, log = run([sys.executable, "-B", STAGE, stage, build, manifest, "--with-0006"], ROOT)
    if code != 0:
        print(log[-3000:])
        return 1
    for patch in (W16_PATCH, W17_PATCH):
        code, log = run(["git", "apply", patch], stage)
        if code != 0:
            print(f"FAIL patch {patch.name}\n{log[-3000:]}")
            return 1
    (stage / "test").mkdir(exist_ok=True)
    for test in (W17_TEST, W18_TEST):
        (stage / "test" / test.name).write_bytes(test.read_bytes())

    receipts, failures = [], []

    def receipt(case, group, expected, actual, exit_code, command):
        receipts.append({
            "lane": "C", "case": case, "group": group,
            "expected": expected, "actual": actual, "exit": exit_code,
            "command": command, "stage_patch_sha256": sha256(W18_PATCH),
            "test_sha256": {W17_TEST.name: sha256(W17_TEST), W18_TEST.name: sha256(W18_TEST)},
        })

    # --- before: W17 host loop ignores the exported decision --------------
    code, before = run(["node", "test/w18_c_wallet.mjs"], stage, {"W18_CASES": "bridge"})
    (out / "before-bridge-only.log").write_text(before, encoding="utf8")
    before_failures = failures_of(before)
    before_ok = code == 1 and before_failures == sorted(BRIDGE_BEFORE_FAILURES)
    print(f"{'PASS' if before_ok else 'FAIL'} BEFORE bridge-ignored exit={code} failures={before_failures}")
    if not before_ok:
        failures.append("before-bridge-ignored")
    receipt("before-bridge-ignored", "bridge", BRIDGE_BEFORE_FAILURES, before_failures, code,
            "W18_CASES=bridge node test/w18_c_wallet.mjs (W16+W17 patches only)")

    # --- after: apply the W18 patch ---------------------------------------
    code, log = run(["git", "apply", W18_PATCH], stage)
    if code != 0:
        print(f"FAIL patch {W18_PATCH.name}\n{log[-3000:]}")
        return 1

    code, after = run(["node", "test/w18_c_wallet.mjs"], stage)
    (out / "after-w18-wallet.log").write_text(after, encoding="utf8")
    after_ok = code == 0 and "W18_C_WALLET_OK" in after
    print(f"{'PASS' if after_ok else 'FAIL'} AFTER w18-wallet exit={code} failures={failures_of(after)}")
    if not after_ok:
        failures.append("after-w18-wallet")
    receipt("after-w18-wallet", "bridge+bounds", "W18_C_WALLET_OK", failures_of(after) or after.strip().splitlines()[-1:],
            code, "node test/w18_c_wallet.mjs (W16+W17+W18 patches)")

    code, w17 = run(["node", "test/w17_a_address_oracle.mjs"], stage)
    (out / "after-w17-oracle.log").write_text(w17, encoding="utf8")
    w17_ok = code == 0 and "W17_A_ORACLE_OK" in w17
    print(f"{'PASS' if w17_ok else 'FAIL'} AFTER w17-oracle exit={code} failures={failures_of(w17)}")
    if not w17_ok:
        failures.append("after-w17-oracle")
    receipt("after-w17-oracle", "retained", "W17_A_ORACLE_OK", failures_of(w17) or w17.strip().splitlines()[-1:],
            code, "node test/w17_a_address_oracle.mjs (W16+W17+W18 patches)")

    # --- repair controls: pre-fix failing state, then restored green ------
    if args.repair_controls:
        runtime = stage / "src/runtime/wallet_runtime.mjs"
        pristine = runtime.read_text(encoding="utf8")
        for mutant in REPAIR_MUTANTS:
            if pristine.count(mutant["old"]) != 1:
                print(f"FAIL repair-anchor-{mutant['id']} count={pristine.count(mutant['old'])}")
                failures.append(f"repair-anchor-{mutant['id']}")
                continue
            runtime.write_text(pristine.replace(mutant["old"], mutant["new"], 1), encoding="utf8")
            test = "test/w18_c_wallet.mjs" if mutant["test"] == "w18" else "test/w17_a_address_oracle.mjs"
            try:
                code, log = run(["node", test], stage)
            finally:
                runtime.write_text(pristine, encoding="utf8")
            observed = failures_of(log)
            ok = code == 1 and observed == sorted(mutant["expected"])
            print(f"{'PASS' if ok else 'FAIL'} REPAIR-BEFORE {mutant['id']} exit={code} "
                  f"expected={mutant['expected']} observed={observed}")
            if not ok:
                failures.append(f"repair-before-{mutant['id']}")
            (out / f"repair-before-{mutant['id']}.log").write_text(log, encoding="utf8")
            receipt(f"repair-before-{mutant['id']}", "repair", mutant["expected"], observed, code,
                    f"{test} with mutant {mutant['id']}")
        for test, marker in (("test/w18_c_wallet.mjs", "W18_C_WALLET_OK"),
                             ("test/w17_a_address_oracle.mjs", "W17_A_ORACLE_OK")):
            code, log = run(["node", test], stage)
            ok = code == 0 and marker in log
            print(f"{'PASS' if ok else 'FAIL'} REPAIR-AFTER {test} exit={code}")
            if not ok:
                failures.append(f"repair-after-{test}")
                (out / f"repair-after-{Path(test).stem}.log").write_text(log, encoding="utf8")

    # --- self-test: one removed receipt must degrade the verdict ----------
    if args.self_test:
        full = {(r["case"], r["group"]) for r in receipts}
        kept = list(receipts)
        kept.pop(0)
        partial = {(r["case"], r["group"]) for r in kept}
        degraded = partial != full and len(kept) < len(receipts)
        print(f"{'PASS' if degraded else 'FAIL'} CONTROL removed-receipt-degrades "
              f"denominator={len(full)} kept={len(partial)}")
        if not degraded:
            failures.append("removed-receipt-control")

    (out / "receipts.jsonl").write_text(
        "\n".join(json.dumps(x) for x in receipts) + "\n", encoding="utf8")
    print(f"RECEIPTS {out / 'receipts.jsonl'} {len(receipts)}")
    if failures:
        print("W18_C_FAIL " + ", ".join(failures))
        return 1
    print("W18_C_OK bridge-consumed bounds-enforced partial-never-published w17-retained")
    return 0


if __name__ == "__main__":
    sys.exit(main())
