#!/usr/bin/env python3
"""Generator for the ASM-grammar contract fixture suite
(bsv-plan-cat-asm, BRC-15/BRC-106).

All values are deterministic; no randomness. Provenance per lane cites the
pinned local BRC text or the BRC-14 worked example. The BRC-15 assembler and
BRC-106 codec are exercised through their cited examples and boundaries;
whole-BRC conformance is explicitly not claimed.
"""
import json
import os

ORACLE = "BRC-15 (scripts/0015); BRC-106 (scripts/0106); BRC-14 (scripts/0014)"
REVISION = "pinned local BRC text (ReferenceRepos/BRCs)"

PUSH75_ASM = "07" * 75
PUSH76_ASM = "07" * 76

lanes = [
    # --- BRC-106: encode/decode and the canonical name rules ---
    ("asm-encode-p2pkh", "asm-encode-p2pkh",
     "value", "OP_DUP OP_HASH160 57f50e13db98a88e9e1b8f03f65a809d6e9c9cba OP_EQUALVERIFY OP_CHECKSIG",
     "BRC-14 worked example (scripts/0014.md): the example script encodes to exactly this ASM text, opcodes unprefixed per BRC-106"),
    ("asm-roundtrip-p2pkh", "asm-roundtrip-p2pkh",
     "value", "true",
     "BRC-14 — encode then decode reproduces the example script byte-identically"),
    ("asm-encode-false", "asm-encode-false",
     "value", "OP_FALSE",
     "BRC-106 §Implementation 3 — the human-readable spelling is always emitted: 0x00 becomes OP_FALSE, never OP_0"),
    ("asm-encode-true", "asm-encode-true",
     "value", "OP_TRUE",
     "BRC-106 §Implementation 3 — 0x51 becomes OP_TRUE, never OP_1"),
    ("asm-alias-false", "asm-alias-false",
     "value", "true",
     "BRC-106 §Implementation 2 — OP_0 and OP_FALSE both parse to 0x00"),
    ("asm-alias-true", "asm-alias-true",
     "value", "true",
     "BRC-106 §Implementation 2 — OP_1 and OP_TRUE both parse to 0x51"),
    ("asm-unknown-encode", "asm-unknown-encode",
     "error", "UnknownOpcode",
     "BRC-106 Table — byte 0xbd has no named opcode; encoding refuses rather than inventing a name"),
    ("asm-unknown-decode", "asm-unknown-decode",
     "error", "UnknownOpcode",
     "BRC-106 §Implementation 2 — an unrecognized opcode name is refused"),
    ("asm-bad-hex-decode", "asm-bad-hex-decode",
     "error", "BadHex",
     "BRC-14/BRC-106 — a hex run with non-hex characters is refused"),
    ("asm-odd-hex-decode", "asm-odd-hex-decode",
     "error", "BadHex",
     "BRC-14/BRC-106 — a hex run with odd length is refused"),
    ("asm-push-75-boundary", "asm-push-75-boundary",
     "value", PUSH75_ASM,
     "BRC-106 Table — a direct push of exactly 75 bytes (0x4b) is a single opcode byte; the data encodes as its inline hex"),
    ("asm-push-76-boundary", "asm-push-76-boundary",
     "value", PUSH76_ASM,
     "BRC-106 Table — a push of 76 bytes encodes via OP_PUSHDATA1 (the 0x4c opcode with a length byte); data as inline hex"),
    ("asm-era-2mul-chronicles", "asm-era-2mul-chronicles",
     "value", "Valid",
     "BRC-106 Table — OP_2MUL (0x8d) is ✅ in Chronicles"),
    ("asm-era-2mul-legacy", "asm-era-2mul-legacy",
     "value", "DisabledInLegacy",
     "BRC-106 Table — OP_2MUL (0x8d) is ❌ in Legacy"),
    ("asm-reserved-opcode", "asm-reserved-opcode",
     "value", "Reserved",
     "BRC-106 Table — OP_RESERVED (0x50) is Reserved in both eras"),
    ("asm-pseudo-opcode", "asm-pseudo-opcode",
     "value", "Pseudo",
     "BRC-106 Table — OP_PUBKEYHASH (0xfd) and OP_PUBKEY (0xfe) are Pseudo placeholders"),
    ("asm-invalid-opcode", "asm-invalid-opcode",
     "value", "Invalid",
     "BRC-106 Table — OP_INVALIDOPCODE (0xff) is Invalid in both eras"),
    ("asm-reserved-encode", "asm-reserved-encode",
     "value", "OP_RESERVED",
     "BRC-106 — Reserved opcodes carry a name and encode to their name"),
    ("asm-truncation-encode", "asm-truncation-encode",
     "error", "Truncated",
     "BRC-106/BRC-14 — a script whose declared push length exceeds the remaining bytes is refused"),

    # --- BRC-15: the .basm assembly language ---
    ("basm-assemble-unlock-lock", "basm-assemble-unlock-lock",
     "value", "0301020376a9ac",
     "BRC-15 — the .unlock/.lock boundary example with template <sig> bound to [1,2,3] assembles to 03010203 76 a9 ac"),
    ("basm-string-push", "basm-string-push",
     "value", "03796573",
     "BRC-15 — a single-quoted string pushes its bytes: 'yes' pushes 79 65 73 with the direct-push opcode 0x03"),
    ("basm-template-unbound", "basm-template-unbound",
     "error", "UnboundTemplate",
     "BRC-15 — a template variable with no binding supplied during assembly is refused"),
    ("basm-unknown-name", "basm-unknown-name",
     "error", "UnknownOpcode",
     "BRC-15/BRC-106 — an opcode name outside the table is refused"),
    ("basm-comment-stripped", "basm-comment-stripped",
     "value", "76ac",
     "BRC-15 — comments (# to end of line) are removed during assembly"),
    ("basm-boundaries-stripped", "basm-boundaries-stripped",
     "value", "76ac",
     "BRC-15 — the .unlock/.lock annotations are removed during assembly"),
    ("basm-hex-push", "basm-hex-push",
     "value", "04deadbeef",
     "BRC-15 — a hex value without 0x prefix pushes its bytes: deadbeef pushes de ad be ef"),
    ("basm-digit-opcode-numbers", "basm-digit-opcode-numbers",
     "value", "525393",
     "BRC-15 — numeric values are expressed as their corresponding opcodes: 2 3 ADD assembles to 52 53 93"),
    ("basm-string-utf8-multibyte", "basm-string-utf8-multibyte",
     "value", "03e282ac",
     "BRC-15 — string data push UTF-8 bytes: '€' pushes e2 82 ac"),
    ("basm-odd-hex-rejected", "basm-odd-hex-rejected",
     "error", "BadBasmToken",
     "BRC-15/BRC-14 — a hex run with odd length is refused"),
    ("basm-string-unterminated", "basm-string-unterminated",
     "error", "BadBasmToken",
     "BRC-15 — a single-quoted string without its closing quote is refused"),

    # --- round-trip through both grammars ---
    ("asm-roundtrip-76-boundary-script", "asm-roundtrip-76-boundary-script",
     "value", "true",
     "BRC-14/BRC-106 — encode then decode reproduces the 76-byte PUSHDATA1 script byte-identically"),

    # --- explicit ports ---
    ("se-needed-backend", "se-needed-backend",
     "error", "MissingDependency",
     "BRC-15/BRC-106 — verification of assembled scripts is the interpreter layer's dependency; reported as typed MissingDependency, never a boolean"),
    ("se-port-unavailable", "se-port-unavailable",
     "value", "Unavailable",
     "BRC-15/BRC-106 — program storage/retrieval ports report typed Unavailable"),
]

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": ORACLE, "revision": REVISION, "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")

if __name__ == "__main__":
    main()
