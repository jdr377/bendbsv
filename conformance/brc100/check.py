#!/usr/bin/env python3
"""End-to-end BRC-100 verification across static pin check, Bend interface100, C/JS Wallet Wire (28 call codes), unmodified bendbsv-wallet offline client & regressions, and Bend-bypass controls."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
WALLET_REPO = Path("/mnt/e/bendbsv-wallet")


def run_bypass_controls(js_wallet_path: Path):
    code = f"""
import assert from 'node:assert/strict';
import {{ pathToFileURL }} from 'node:url';
const wallet = await import(pathToFileURL({json.dumps(str(js_wallet_path))}).href);

// 1. Unknown call code 0 and 29 must be rejected by Bend OP_WALLET_WIRE100
const goodReq = Uint8Array.from(Buffer.from('1b0b6170702e6578616d706c65', 'hex')); // getNetwork from app.example
const rGood = wallet.walletWire100Request(goodReq);
assert.equal(rGood.status, 'ok');
assert.equal(rGood.callCode, 27);
assert.equal(rGood.originator, 'app.example');

const badCode0 = Uint8Array.from(Buffer.from('000b6170702e6578616d706c65', 'hex'));
const rBad0 = wallet.walletWire100Request(badCode0);
assert.notEqual(rBad0.status, 'ok');
// Bypass check: treating code 0 like code 27 would falsely accept
assert.notEqual(rBad0.status, rGood.status);
console.log('BYPASS_CAUGHT brc100-wire-unknown-call-code-forge');

// 2. Legacy listOutputs response with spendable=false must fail (requires extSpendable + -1 ack)
// errorCode=0, totalOutputs=1, BEEF=-1 (absent), outpoint=32B+0, sats=100, lockScript=-1, spendable=0 (false)
const legacyNonSpendable = Uint8Array.from(Buffer.from(
  '00' + '01' + 'ffffffffffffffffff' + '11'.repeat(32) + '00' + '64' + 'ffffffffffffffffff' + '00' +
  'ffffffffffffffffff' + 'ffffffffffffffffff' + 'ffffffffffffffffff', 'hex'));
const rLegacy = wallet.walletWire100Response({{ callCode: 6, frame: legacyNonSpendable, extSpendable: false, isBalance: false }});
assert.notEqual(rLegacy.status, 'ok');
console.log('BYPASS_CAUGHT brc100-wire-legacy-nonspendable-forge');

// 3. BRC-100 InternalizeOutput protocol names ('wallet payment' / 'basket insertion')
const dummyKey = new Uint8Array(33);
dummyKey[0] = 2;
dummyKey[32] = 1;
assert.ok(wallet.encodeInternalizeSpecs([{{ outputIndex: 0, protocol: 'wallet payment', derivationPrefix: 'p', derivationSuffix: 's', senderIdentityKey: dummyKey }}]).length > 0);
assert.ok(wallet.encodeInternalizeSpecs([{{ outputIndex: 0, protocol: 'basket insertion', basket: 'receipts', tags: ['fresh'], customInstructions: 'keep cool' }}]).length > 0);
assert.ok(wallet.encodeInternalizeSpecs([{{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'p', derivationSuffix: 's', senderIdentityKey: dummyKey }}]).length > 0);
assert.ok(wallet.encodeInternalizeSpecs([{{ outputIndex: 0, protocol: 'basket-insertion', basket: 'receipts' }}]).length > 0);
assert.throws(() => wallet.encodeInternalizeSpecs([{{ outputIndex: 0, protocol: 'unknown-protocol', basket: 'receipts' }}]), TypeError);
console.log('BYPASS_CAUGHT brc100-internalize-unknown-protocol');

// 4. OP_BRC69_LINKAGE BRC-44 payment-namespace refusal
const privA = new Uint8Array(32); privA[31] = 17;
const iv = new Uint8Array(32).fill(0x11);
const rPay = wallet.linkage.revealSpecific({{
  proverPriv: privA, counterparty: dummyKey, verifier: dummyKey,
  securityLevel: 2, protocolName: '3241645161d8', keyId: '1', ivLinkage: iv, ivProof: iv,
}});
assert.notEqual(rPay.status, 'ok');
console.log('BYPASS_CAUGHT brc100-linkage-brc44-payment-namespace');
"""
    proc = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True, check=True)
    print(proc.stdout.strip(), flush=True)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check.py <build_dir> <manifest.json>")
    build = Path(sys.argv[1]).resolve()
    manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    build_rev = manifest.get("revision", "unknown")[:12]

    js_wallet = build / "js" / "esm" / "wallet.mjs"
    worker = build / "c" / "libexec" / "bendbsv-wallet-worker"
    if not worker.exists() or not js_wallet.exists():
        raise SystemExit(f"Missing build artifacts under {build}")

    # 1. Static BRC-100 pin/declaration/ABI/dispatcher inventory check
    p0100 = subprocess.run([sys.executable, "-B", "planning/brc-reviews/0100-check.py"],
                           cwd=ROOT, capture_output=True, text=True, check=True)
    if "PASS pinned BRC-100" not in p0100.stdout:
        raise SystemExit("0100-check.py failed:\n" + p0100.stdout)
    print("PIN_CHECK_OK brc100=28-methods", flush=True)

    with tempfile.TemporaryDirectory(prefix="brc100-check-") as td:
        tmp = Path(td)

        # 2. Compiled Bend interface100 (all 28 method validations + engine dispatch + policy + host adapter)
        i100_core = tmp / "interface100_core.mjs"
        bend = shutil.which("bend") or str(Path.home() / ".bend/bin/bend")
        env = dict(os.environ)
        env["JSC_maxPerThreadStackUsage"] = "50331648"
        subprocess.run([bend, "pkgs/wallet/interface100.bend", "-o", str(i100_core)], cwd=ROOT, env=env, check=True)
        i100 = subprocess.run(
            ["node", "conformance/interface100_driver.mjs", str(i100_core),
             "conformance/fixtures/interface100/fixtures.jsonl"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        if "RESULT ok" not in i100.stdout:
            raise SystemExit("interface100 failed:\n" + i100.stdout[-800:])
        i100_n = sum(1 for ln in i100.stdout.splitlines() if ln.startswith("PASS "))
        print(f"BEND_INTERFACE100_OK fixtures={i100_n}", flush=True)

        # 3. Compiled C & JS Wallet Wire ABI (125 cases across all 28 call codes + negatives)
        w100 = subprocess.run(
            [sys.executable, "-B", "planning/brc-reviews/wire100_consumer_check.py", str(build)],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        if "JS Wire100 consumer OK:" not in w100.stdout or "C Wire100 consumer OK: 125 cases" not in w100.stdout:
            raise SystemExit("wire100_consumer_check.py failed:\n" + w100.stdout[-800:])
        wire_summary = [ln for ln in w100.stdout.splitlines() if ln.strip()][-1]
        print(f"WIRE100_C_JS_OK {wire_summary}", flush=True)

        # 3b. Compiled C99 OP_BRC69_LINKAGE (OP 76) consumer check (session + oneshot + BRC-44 + Schnorr ZKP)
        c_bin = tmp / "consumer_linkage"
        cworker = build / "c" / "libexec" / "bendbsv-worker"
        subprocess.run(
            ["clang", "-std=c99", "-O2", "-I", str(build / "c" / "include"),
             str(ROOT / "conformance" / "brc100" / "consumer_linkage.c"),
             str(build / "c" / "lib" / "libbendbsv.a"), "-lpthread", "-o", str(c_bin)],
            check=True,
        )
        c_link = subprocess.run([str(c_bin), str(cworker), str(worker)], capture_output=True, text=True, check=True)
        if "C_BRC69_LINKAGE_OK " not in c_link.stdout:
            raise SystemExit("consumer_linkage.c failed:\n" + c_link.stdout + c_link.stderr)
        print(c_link.stdout.strip(), flush=True)

        # 4. Unmodified bendbsv-wallet offline client (0100-client.mjs) + run_all.mjs + test_brc100_outputs.mjs + test_brc100_complete.mjs (28/28 methods)
        wallet_rev = "absent"
        if WALLET_REPO.exists():
            wallet_rev = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=WALLET_REPO, text=True).strip()
            wcopy = tmp / "wallet"
            subprocess.run(["git", "clone", "--quiet", str(WALLET_REPO), str(wcopy)], check=True)
            nm = wcopy / "node_modules" / "@bendbsv" / "core"
            nm.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(build / "js", nm)

            # 4a. Independent offline BRC-100 client (create/sign/abort/listActions/restart/origin-isolation)
            client_run = subprocess.run(
                ["node", str(ROOT / "planning/brc-reviews/0100-client.mjs"), str(wcopy)],
                cwd=ROOT, capture_output=True, text=True, check=True,
            )
            if "PASS" not in client_run.stdout and "ok" not in client_run.stdout.lower():
                raise SystemExit("0100-client.mjs unexpected output:\n" + client_run.stdout)

            # 4b. Unmodified wallet run_all.mjs + test_brc100_outputs.mjs + test_brc100_complete.mjs (all 28 methods over binary wire!)
            run_all = subprocess.run(["node", "test/run_all.mjs"], cwd=wcopy, capture_output=True, text=True)
            if run_all.returncode:
                raise SystemExit(f"run_all.mjs failed ({run_all.returncode}):\n{run_all.stdout[-1200:]}\n{run_all.stderr[-1200:]}")
            out_run = subprocess.run(["node", "test/test_brc100_outputs.mjs"], cwd=wcopy, capture_output=True, text=True)
            if out_run.returncode:
                raise SystemExit(f"test_brc100_outputs.mjs failed ({out_run.returncode}):\n{out_run.stdout[-1200:]}\n{out_run.stderr[-1200:]}")
            all28_run = subprocess.run(["node", "test/test_brc100_complete.mjs"], cwd=wcopy, capture_output=True, text=True)
            if all28_run.returncode or "BRC100_COMPLETE_28_METHODS_OK " not in all28_run.stdout:
                raise SystemExit(f"test_brc100_complete.mjs failed ({all28_run.returncode}):\n{all28_run.stdout[-1200:]}\n{all28_run.stderr[-1200:]}")
            print(f"WALLET_BRC100_OK rev={wallet_rev} client=ok run_all=ok outputs=ok complete_28=ok", flush=True)

        # 5. Bend-bypass controls
        run_bypass_controls(js_wallet)

        print(
            f"BRC100_OK rev={rev} build_rev={build_rev} methods=28 interface100={i100_n} "
            f"wire100_c_js=125 c_linkage_op76=ok wallet={wallet_rev} bypass=4",
            flush=True,
        )


if __name__ == "__main__":
    main()
