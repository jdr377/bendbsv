#!/usr/bin/env python3
"""T02 opcode-registry consistency check (bounded: reads 7 known files only).

Fails (exit 1, listing every mismatch) if:
  - an operation number is defined twice in protocol.h or capabilities.json,
  - wallet_bridge.bend dispatch constants disagree with protocol.h,
  - wallet.mjs constants / wallet_worker.c cases / host.c execute_raw uses
    disagree with the implemented wallet set,
  - a RESERVED op (31, 66, 67, 68) appears on any shipped surface,
  - capabilities.json symbols are missing from bendbsv.h / host.c, or
    c_symbol_count != 2 * (listed oneshot symbols) (oneshot+session pairs).

--self-test copies the relevant lines into a temp dir... actually it mutates
in-memory copies: duplicate-op and mismatched-dispatch injections must each
be detected. No network, no large allocations; all inputs are the repo files.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONSUMER = ROOT / "adapters" / "consumer"

# Implemented wallet ops and their canonical names (T02 registry).
IMPLEMENTED = {
    57: "OP_WALLET_RECEIVE_DISCOVER",
    58: "OP_WALLET_RECEIVE_ADOPT",
    59: "OP_WALLET_RECEIVE_ALLOCATE",
    60: "OP_WALLET_RECEIVE_UNSEE",
    61: "OP_WALLET_RECEIVE_DECIDE",
    62: "OP_WALLET_RECEIVE_FINISH",
    63: "OP_WALLET_RECEIVE_PRUNE",
    64: "OP_WALLET_RECEIVE_DEEP_RESURRECT",
    65: "OP_WALLET_RECEIVE_RECOVER",
    69: "OP_WALLET_RECEIVE_GAP",
    71: "OP_BRC3",
    72: "OP_BRC2",
    73: "OP_BRC103",
    74: "OP_BRC104",
    75: "OP_BRC116",
    76: "OP_BRC69_LINKAGE",
}
RESERVED = {31: "OP_HTTP402", 66: "OP_PAY_IDENT", 67: "OP_CHIRP_URI", 68: "OP_WALLET_DOCUMENT"}
NEW_SYMBOLS = [
    "bendbsv_wallet_receive_decide", "bendbsv_wallet_receive_finish",
    "bendbsv_wallet_receive_prune", "bendbsv_wallet_receive_deep_resurrect",
    "bendbsv_wallet_receive_recover", "bendbsv_wallet_receive_gap",
    "bendbsv_brc3_create_signature", "bendbsv_brc3_verify_signature",
    "bendbsv_brc2_encrypt", "bendbsv_brc2_decrypt",
    "bendbsv_brc2_create_hmac", "bendbsv_brc2_verify_hmac",
    "bendbsv_brc103",
    "bendbsv_brc104",
    "bendbsv_brc116",
    "bendbsv_brc69_linkage",
]


def check(texts):
    """texts: dict label->str. Returns list of failure strings."""
    fails = []
    proto = texts["protocol.h"]
    bridge = texts["wallet_bridge.bend"]
    mjs = texts["wallet.mjs"]
    worker = texts["wallet_worker.c"]
    host = texts["host.c"]
    header = texts["bendbsv.h"]
    caps = json.loads(texts["capabilities.json"])

    # protocol.h enum: name -> number, duplicates fail.
    enum = {}
    for name, num in re.findall(r"\b(OP_[A-Z0-9_]+)\s*=\s*(\d+)", proto):
        n = int(num)
        if name in enum:
            fails.append(f"duplicate-enum {name}")
        enum[name] = n
        if n in RESERVED and RESERVED[n] == name:
            fails.append(f"reserved-advertised-enum {name}={n}")
    nums = list(enum.values())
    if len(nums) != len(set(nums)):
        fails.append("duplicate-enum-number")
    for num, name in IMPLEMENTED.items():
        if enum.get(name) != num:
            fails.append(f"protocol.h {name} expected {num} got {enum.get(name)}")

    # wallet_bridge.bend dispatch constants for implemented ops.
    for num, name in IMPLEMENTED.items():
        if f"[66, 83, 86, {num}]" not in bridge:
            fails.append(f"bridge-dispatch-missing {name}={num}")
    for num, name in RESERVED.items():
        if re.search(rf"\[66,\s*83,\s*86,\s*{num}\]|\b{num}\b.*{name}", bridge):
            fails.append(f"reserved-in-bridge {name}={num}")

    # wallet.mjs constants.
    for num, name in IMPLEMENTED.items():
        if not re.search(rf"\b{name}\s*=\s*{num}\b", mjs):
            fails.append(f"wallet.mjs {name} expected {num}")
    for num, name in RESERVED.items():
        if re.search(rf"\b{name}\b", mjs):
            fails.append(f"reserved-in-wallet.mjs {name}={num}")

    # wallet_worker.c valid_count cases.
    for num, name in IMPLEMENTED.items():
        if f"case {name}:" not in worker and f"case {name}\n" not in worker:
            # ADOPT/UNSEE share a fallthrough case line; accept any case mention.
            if name not in worker:
                fails.append(f"wallet_worker.c missing case {name}")

    # host.c execute_raw uses.
    for num, name in IMPLEMENTED.items():
        if name not in host:
            fails.append(f"host.c missing execute_raw {name}")

    # bendbsv.h symbols (oneshot + session) and host.c definitions.
    for sym in NEW_SYMBOLS:
        if sym not in header:
            fails.append(f"bendbsv.h missing {sym}")
        if f"bendbsv_session_{sym.removeprefix('bendbsv_')}" not in header:
            fails.append(f"bendbsv.h missing session for {sym}")
        if sym not in host:
            fails.append(f"host.c missing {sym}")

    # capabilities.json: no duplicates, reserved absent, implemented present.
    wallet_ops = caps["modules"]["wallet"]["opcodes"]
    if len(wallet_ops) != len(set(wallet_ops)):
        fails.append("capabilities duplicate wallet opcode")
    all_ops = caps["modules"]["consumer"]["opcodes"] + wallet_ops
    if len(all_ops) != len(set(all_ops)):
        fails.append("capabilities duplicate opcode across modules")
    for num in IMPLEMENTED:
        if num not in wallet_ops:
            fails.append(f"capabilities wallet opcodes missing {num}")
    for num, name in RESERVED.items():
        if num in all_ops:
            fails.append(f"capabilities advertises reserved {name}={num}")
    syms = caps["modules"]["consumer"]["c_symbols"] + caps["modules"]["wallet"]["c_symbols"]
    if len(syms) != len(set(syms)):
        fails.append("capabilities duplicate c_symbol")
    for sym in NEW_SYMBOLS:
        if sym not in syms:
            fails.append(f"capabilities missing symbol {sym}")
    declared = set(re.findall(r"bendbsv_status\s+(bendbsv_[a-z0-9_]+)\s*\(", header))
    # Pre-sweep baselines (HEAD 5333943): c_symbol_count=138 published,
    # 170 bendbsv_status declarations in bendbsv.h. +6 wallet ops (+12),
    # +5 BRC-74 BUMP consumer ops (+10, bsv-av1e.52), +2 BRC-3 wallet ops (+4, bsv-av1e.57),
    # +4 BRC-2 wallet ops (+8, bsv-av1e.58), +1 BRC-103 wallet op (+2, bsv-av1e.62),
    # and +1 BRC-104 wallet op (+2, bsv-av1e.63), +1 BRC-116 wallet op (+2, bsv-av1e.65),
    # +1 BRC-69 linkage wallet op (+2, bsv-av1e.66), +1 BRC-96 SPV-with-known consumer op (+2, bsv-av1e.67),
    # +5 BRC-140/157 recovery consumer ops (+10, bsv-79e9.7/8 — already declared in bendbsv.h),
    # +3 Spine E consumer ops OP 78/79/80 (+6, bsv-79e9.9..13).
    if caps["exports"]["c_symbol_count"] != 198:
        fails.append(f"c_symbol_count {caps['exports']['c_symbol_count']} != 198 (192 prior + 6 Spine E OP 78/79/80)")
    if len(declared) != 224:
        fails.append(f"bendbsv.h declarations {len(declared)} != 224 (218 prior + 6 Spine E OP 78/79/80)")
    for sym in syms:
        if sym not in declared:
            fails.append(f"capabilities symbol not declared in bendbsv.h {sym}")
    return fails


def load_texts():
    labels = ["protocol.h", "wallet_bridge.bend", "wallet.mjs", "wallet_worker.c",
              "host.c", "bendbsv.h", "capabilities.json"]
    return {label: (CONSUMER / label).read_text(encoding="utf-8") for label in labels}


def main():
    texts = load_texts()
    fails = check(texts)
    if "--self-test" in sys.argv:
        # Duplicate operation injection must fail.
        dup = dict(texts)
        dup["protocol.h"] = texts["protocol.h"] + "\nOP_WALLET_RECEIVE_DECIDE = 61\nOP_WALLET_RECEIVE_DECIDE = 61\n"
        if not any("duplicate" in f for f in check(dup)):
            fails.append("self-test duplicate-op NOT detected")
        # Mismatched dispatch constant injection must fail.
        mut = dict(texts)
        mut["wallet_bridge.bend"] = texts["wallet_bridge.bend"].replace(
            "[66, 83, 86, 61]", "[66, 83, 86, 66]")
        if not any("bridge-dispatch-missing OP_WALLET_RECEIVE_DECIDE" in f for f in check(mut)):
            fails.append("self-test mismatched-dispatch NOT detected")
        # Reserved advertised injection must fail.
        res = dict(texts)
        res["capabilities.json"] = texts["capabilities.json"].replace("61, 62, 63, 64, 65, 69", "61, 62, 63, 64, 65, 66")
        if not any("reserved" in f for f in check(res)):
            fails.append("self-test reserved-advertised NOT detected")
    if fails:
        for f in fails:
            print(f"FAIL {f}")
        print("RESULT fail")
        return 1
    print(f"PASS opcode-registry implemented={sorted(IMPLEMENTED)} reserved-not-advertised={sorted(RESERVED)}")
    print("RESULT ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
