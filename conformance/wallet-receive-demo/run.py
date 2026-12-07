#!/usr/bin/env python3
"""Compile the offline wallet demo to C and ESM and compare exact outputs."""

import argparse
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = HERE / "receive.bend"
BOUNDED = ROOT / "scripts/run_bounded.py"
ORACLE = HERE.parent / "fixtures/interface100/generate_engine_fixtures.py"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def execute(label, *args):
    process = subprocess.run([
        sys.executable, BOUNDED, "--label", label, "--env",
        "JSC_maxPerThreadStackUsage=50331648", "--", *args,
    ], cwd=ROOT, stdout=subprocess.PIPE, text=True, check=False)
    report = json.loads(process.stdout)
    print(f"{label}: exit {report['exit_code']}, {report['wall_seconds']:.3f}s, "
          f"group RSS {report['group_rss_hwm_kb']} KiB, swap {report['group_swap_hwm_kb']} KiB")
    if process.returncode:
        print(report["stderr"]["head"] + report["stderr"]["tail"], file=sys.stderr)
        process.check_returncode()
    if report["stdout"]["truncated"]:
        raise ValueError(f"{label} output exceeded its capture limit")
    return (report["stdout"]["head"] + report["stdout"]["tail"]).strip()


def base58(data):
    leading_zeroes = len(data) - len(data.lstrip(b"\0"))
    value = int.from_bytes(data, "big")
    out = []
    while value:
        value, digit = divmod(value, 58)
        out.append(ALPHABET[digit])
    return "1" * leading_zeroes + "".join(reversed(out))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsl-node", type=Path, help="Path to Windows Node for WSL development")
    args = parser.parse_args()
    bend = shutil.which("bend") or Path.home() / ".bend/bin/bend"
    node = args.wsl_node.resolve() if args.wsl_node else "node"
    if execute("bend-version", bend, "version") != "bend 2.0.40":
        raise SystemExit("The demo requires Bend 2.0.40.")
    if not re.fullmatch(r"v22\.\d+\.\d+", execute("node-version", node, "--version")):
        raise SystemExit("The demo requires Node 22.")

    oracle = runpy.run_path(str(ORACLE))
    invoice = b"2-3241645161d8-cHJlZjAx c3VmZjAy"
    wrong_invoice = b"2-3241645161d8-cHJlZjAx d3Jvbmc="
    recipient = oracle["sec"](17)
    sender = oracle["sec"](29)
    payment = oracle["brc42_child_pub"](17, 29, invoice, True)
    wrong = oracle["brc42_child_pub"](17, 29, wrong_invoice, True)
    lock = oracle["p2pkh_lock"](payment)
    if (oracle["brc42_child_pub"](29, 17, invoice, False) != payment or wrong == payment):
        raise AssertionError("oracle key agreement or wrong-suffix control failed")
    expected = [item.hex() for item in (recipient, sender, payment, payment, wrong, lock)]

    with tempfile.TemporaryDirectory(prefix="bendbsv-wallet-receive-") as temp:
        work = Path(temp)
        execute("emit-esm", bend, SOURCE, "-o", work / "receive.mjs")
        execute("emit-c", bend, SOURCE, "-o", work / "receive.c")
        execute("compile-c", "clang", "-std=c99", "-O2", "-w", work / "receive.c", "-o", work / "receive")
        native = execute("run-c", work / "receive")
        caller = work / "demo.mjs"
        caller.write_text("import wallet from './receive.mjs';\nconsole.log(wallet.demo());\n", encoding="utf-8")
        if args.wsl_node:
            caller = subprocess.check_output(["wslpath", "-w", caller], text=True).strip()
        esm = execute("run-esm", node, caller)
    for target, transcript in (("C", native), ("JavaScript", esm)):
        if transcript.splitlines() != expected:
            raise SystemExit(f"{target} returned a different transcript\n{transcript}")

    payload = b"\x6f" + oracle["hash160"](payment)
    address = base58(payload + oracle["dsha"](payload)[:4])
    print("TEST FIXTURE ONLY. DO NOT FUND.")
    print(f"Recipient wallet identity  {recipient.hex()}")
    print(f"Sender wallet identity     {sender.hex()}")
    print(f"BRC-29 payment public key  {payment.hex()}")
    print(f"P2PKH locking script       {lock.hex()}")
    print(f"Testnet display address    {address}")
    print("RESULT ok: C/JS key and script parity, altered remittance derives a different key")


if __name__ == "__main__":
    main()
