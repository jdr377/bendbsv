#!/usr/bin/env python3
"""Regenerate the coin-stream contract corpus (bsv-plan-coin-stream).

  conformance/fixtures/coin-stream/contract_fixtures.jsonl

Sources: BRC-221 §§4.3-4.4; pinned published test vectors (K, block[0],
block[1], the offset-30 cross-block read, draw from [0,129)). Expected
values come straight from the spec; nothing is borrowed from the module's
own output unless it matches the spec's pinned invariants.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("coin-stream-seed-spec", "coin-stream-seed-spec", "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    "BRC-221 §4.4 / Test Vectors (K for the wallet-secret test vector)",
    "published seed key from the spec vector (bsv-plan-coin-stream)")
add("coin-stream-seed-reversed", "coin-stream-seed-reversed", "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    "BRC-221 §4.4 / Test Vectors §5 (permuted enumeration MUST seed the same stream)",
    "reversed candidate order yields identical seed; canonical serialisation ignores enumeration order")
add("coin-stream-seed-shifted", "coin-stream-seed-shifted", "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    "BRC-221 §4.4 / Test Vectors (permuted enumeration; canonical order is set-invariant)",
    "shifted candidate order yields identical seed")
add("coin-stream-seed-second", "coin-stream-seed-second", "a358122447ea2ee30ad1ebf10bb455cbd6e1c7834f51b299792011b3f168e143",
    "BRC-221 §4.4 (a second synthetic wallet secret yields a different seed key, independent of enumeration)",
    "synthetic second wallet secret, SHA-256(\"deterministic coin selection test vector: second wallet secret\")")
add("coin-stream-seed-empty", "coin-stream-seed-empty", "empty-secret",
    "BRC-221 R4 (the wallet secret must carry at least 256 bits; an empty secret is rejected)",
    "typed EmptySecret{} outcome, never a silent stream")
add("coin-stream-stream-empty", "coin-stream-stream-empty", "empty-secret",
    "BRC-221 R4 / §4.4 (rejected before any HMAC block is generated)",
    "stream_from_seed with empty secret returns typed error")
add("coin-stream-block0", "coin-stream-block0", "492821268e4d64a8bbd5de58352c16d7c9cc7c4624bff598b804db3a6fadbcf4",
    "BRC-221 §4.3 / Test Vectors (block[0] for the published candidate set)",
    "first HMAC-SHA256 block with LE64(0); matches published vector by construction")
add("coin-stream-block1", "coin-stream-block1", "9b1cb5570d1fc47c5a6ea504d9df9a10be72ae0e24d2bc1342fa494cd21dd4e6",
    "BRC-221 §4.3 / Test Vectors (cross-block test exercise)",
    "second HMAC-SHA256 block with LE64(1); confirms boundary at 32 bytes")
add("coin-stream-wrap-read", "coin-stream-wrap-read", "bcf49b1c",
    "BRC-221 §4.3 (reads join seamlessly across block boundaries — a four-byte read at offset 30 spans the block edge)",
    "bytes [bc, f4] end of block[0], then bytes [9b, 1c] start of block[1]; no repeats, no gaps")
add("coin-stream-read0-4", "coin-stream-read0-4", "49282126",
    "BRC-221 §4.3 (first four bytes of block[0], the leading example)",
    "49282126; the exact first four bytes of the published block[0]")
add("coin-stream-pos-after-read4", "coin-stream-pos-after-read4", "0400000000000000",
    "BRC-221 §4.3 (position advances by exactly the bytes consumed)",
    "position == 4 after a 4-byte read (U64 little-endian)")
add("coin-stream-draw-129-o4", "coin-stream-draw-129-o4", "0d000000",
    "BRC-221 §4.3 / Test Vectors (draw from [0,129) at byte offset 4 reads 0x8e=142 and returns 142 mod 129 = 13)",
    "width=1 (256^1 >= 129); d = 142; d mod 129 = 13; advance 1 byte")
add("coin-stream-draw-129-o4-pos", "coin-stream-draw-129-o4-pos", "0500000000000000",
    "BRC-221 §4.3 (a span-129 draw consumes exactly one byte at offset 4)",
    "position == 5 after one read of 4 bytes (position 4) plus one draw consuming one byte (5)")
add("coin-stream-draw-256", "coin-stream-draw-256", "8e000000",
    "BRC-221 §4.3 (draw from [0,256) — width changes from 1 to 2 only above 256)",
    "span=256 needs width=1 (256^1 == 256); d = 0x8e = 142; 142 mod 256 = 142")
add("coin-stream-draw-257", "coin-stream-draw-257", "c0000000",
    "BRC-221 §4.3 (draw from [0,257) — width changes from 1 to 2 at the span-edge)",
    "span=257 needs width=2 (256^2 >= 257); d = 0x8e4d = 36429; 36429 mod 257 = 192")
add("coin-stream-span-one", "coin-stream-span-one", "05000000",
    "BRC-221 §4.3 (#invariant — when span == 1, width is 0; the draw returns a (=0 here with a=5)",
    "span=1 consumes 0 bytes; returns a (the single in-interval value); advance 0 bytes")
add("coin-stream-second-secret-draw", "coin-stream-second-secret-draw", "5c000000",
    "BRC-221 §4.4 / Test Vectors (a second synthetic secret yields an independent, reproducible stream)",
    "second secret, draw from [0,129) at offset 4, reads 0xdd=221, 221 mod 129 = 92")
add("coin-stream-read0", "coin-stream-read0", "",
    "BRC-221 §4.3 (a zero-byte read consumes nothing and leaves position unchanged)",
    "zero-byte read returns the empty byte list; no block is generated")
add("coin-stream-read32", "coin-stream-read32", "492821268e4d64a8bbd5de58352c16d7c9cc7c4624bff598b804db3a6fadbcf4",
    "BRC-221 §4.3 (the pinned read profile tops out at 32 bytes)",
    "the last supported read size returns exactly block[0] (32 bytes), byte-equal to the published block vector")
add("coin-stream-read32-pos", "coin-stream-read32-pos", "2000000000000000",
    "BRC-221 §4.3 (position advances by exactly the bytes consumed)",
    "position == 32 after a 32-byte read (U64 little-endian)")
add("coin-stream-read33", "coin-stream-read33", "read-too-large",
    "BRC-221 §4.3 (the pinned read profile is 0..32 bytes; 33 is the first unsupported size)",
    "typed ReadTooLarge{} outcome, returned before block generation and before any Nat conversion")
add("coin-stream-readmax", "coin-stream-readmax", "read-too-large",
    "BRC-221 §4.3 (a maximal U32 request is out of profile)",
    "typed ReadTooLarge{} outcome for request magnitude 4294967295; never a Nat magnitude is computed")
add("coin-stream-draw-equal", "coin-stream-draw-equal", "bad-interval",
    "BRC-221 §4.3 (span must be at least 1; a == b is an empty interval)",
    "equal draw bounds are rejected with typed BadInterval{}")
add("coin-stream-draw-reversed", "coin-stream-draw-reversed", "bad-interval",
    "BRC-221 §4.3 (span must be at least 1; the low bound must be below the high bound)",
    "reversed draw bounds are rejected with typed BadInterval{}")
add("coin-stream-counter-exhaustion", "coin-stream-counter-exhaustion", "counter-wrapped",
    "BRC-221 §4.3 (the 64-bit little-endian block counter must not wrap)",
    "synthetic state with counter = 2^64 - 1 and an empty block returns typed CounterWrapped{} before block generation")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
