#!/usr/bin/env python3
"""Generate deterministic conformance fixtures for pkgs/merkle/header_chain.bend.

Uses only Python stdlib (hashlib, struct, json) as an independent oracle for:
  - Bitcoin SV mainnet blocks 0..3 (cryptographically self-verifying PoW),
  - Bitcoin consensus GetBlockProof: floor((~target) / (target + 1)) + 1,
  - Deterministic low-difficulty mined competing branches testing cumulative-work
    fork choice (including shorter higher-work chain beating longer lower-work chain),
  - Fail-closed negative controls (bad PoW, broken link, invalid nBits, empty batch,
    truncated header, invalid tip/ancestor).
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent / "fixtures.jsonl"
MASK256 = (1 << 256) - 1


def hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_target(bits: int) -> int | None:
    exp = bits >> 24
    mantissa = bits & 0x7FFFFF
    sign = bits & 0x800000
    if sign != 0 or mantissa == 0 or exp == 0 or exp > 34:
        return None
    if exp == 34 and mantissa >= 256:
        return None
    if exp == 33 and mantissa >= 65536:
        return None
    if exp <= 3:
        target = mantissa >> (8 * (3 - exp))
    else:
        target = mantissa << (8 * (exp - 3))
    return target if target > 0 else None


def block_proof(bits: int) -> int | None:
    target = compact_target(bits)
    if target is None:
        return None
    inv = (~target) & MASK256
    return (inv // (target + 1)) + 1


def u256_be_hex(n: int) -> str:
    return n.to_bytes(32, "big").hex()


def make_header(version: int, prev_internal: bytes, merkle_internal: bytes, ts: int, bits: int, nonce: int) -> bytes:
    assert len(prev_internal) == 32 and len(merkle_internal) == 32
    return struct.pack("<I", version) + prev_internal + merkle_internal + struct.pack("<III", ts, bits, nonce)


def mine_header(prev_internal: bytes, merkle_seed: bytes, ts: int, bits: int) -> tuple[bytes, bytes]:
    target = compact_target(bits)
    assert target is not None
    merkle = hash256(merkle_seed)
    for nonce in range(0, 10_000_000):
        raw = make_header(1, prev_internal, merkle, ts, bits, nonce)
        hid = hash256(raw)
        if int.from_bytes(hid, "little") <= target:
            return raw, hid
    raise RuntimeError("failed to mine test header")


def mainnet_blocks_0_to_3() -> list[tuple[bytes, bytes]]:
    b0 = make_header(
        1,
        bytes(32),
        bytes.fromhex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b")[::-1],
        1231006505,
        0x1D00FFFF,
        2083236893,
    )
    h0 = hash256(b0)
    assert h0[::-1].hex() == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

    b1 = make_header(
        1,
        h0,
        bytes.fromhex("0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098")[::-1],
        1231469665,
        0x1D00FFFF,
        2573394689,
    )
    h1 = hash256(b1)
    assert h1[::-1].hex() == "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"

    b2 = make_header(
        1,
        h1,
        bytes.fromhex("9b0fc92260312ce44e74ef369f5c66bbb85848f2eddd5a7a1cde251e54ccfdd5")[::-1],
        1231469744,
        0x1D00FFFF,
        1639830024,
    )
    h2 = hash256(b2)
    assert h2[::-1].hex() == "000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd"

    b3 = make_header(
        1,
        h2,
        bytes.fromhex("999e1c837c76a1b7fbb7e57baf87b309960f5ffefbf2a9b95dd890602272f644")[::-1],
        1231470173,
        0x1D00FFFF,
        1844305925,
    )
    h3 = hash256(b3)
    assert h3[::-1].hex() == "0000000082b5015589a3fdf2d4baff403e6f0be035a5d9742c1cae6295464449"
    return [(b0, h0), (b1, h1), (b2, h2), (b3, h3)]


def main() -> None:
    fixtures: list[dict] = []
    source_meta = {
        "protocols": "BRC-9 steps 2-3, BRC-67, Bitcoin consensus GetBlockProof & PoW fork choice",
        "oracle": "Independent Python stdlib SHA256d and exact 256-bit integer GetBlockProof",
    }

    # 1. Exact 256-bit block_work vectors (positive & negative)
    for fid, bits, note in [
        ("hc-work-mainnet-genesis", 0x1D00FFFF, "Bitcoin mainnet genesis difficulty (0x1d00ffff -> 0x100010001)."),
        ("hc-work-regtest-max", 0x207FFFFF, "Regtest easy difficulty target (0x207fffff -> work 2)."),
        ("hc-work-mainnet-diff-2016", 0x1805A9A2, "High-difficulty mainnet nBits exercising multi-word 256-bit division."),
        ("hc-work-mainnet-diff-2024", 0x1703A1B9, "Very high-difficulty mainnet nBits exercising upper U256 limbs."),
        ("hc-work-min-target-1", 0x01010000, "Minimal positive target=1 yielding maximum compact work 2^255."),
    ]:
        w = block_proof(bits)
        assert w is not None
        fixtures.append({
            "id": fid,
            "op": "block_work",
            "bits": bits,
            "expected": {"work_be_hex": u256_be_hex(w)},
            "source": {**source_meta, "note": note},
        })

    for fid, bits, note in [
        ("hc-work-reject-zero", 0x00000000, "Zero nBits target must fail closed."),
        ("hc-work-reject-negative", 0x1D80FFFF, "Negative compact target (bit 23 set) must fail closed."),
        ("hc-work-reject-overflow", 0x23000001, "Compact exponent > 34 overflows 256-bit target and must fail closed."),
    ]:
        assert block_proof(bits) is None
        fixtures.append({
            "id": fid,
            "op": "block_work",
            "bits": bits,
            "expected": {"error": "SpvError/InsufficientWork"},
            "source": {**source_meta, "note": note},
        })

    # 2. Real Bitcoin mainnet blocks 0..3 header-chain extension & negative controls
    (b0, h0), (b1, h1), (b2, h2), (b3, h3) = mainnet_blocks_0_to_3()
    gen_work = block_proof(0x1D00FFFF)
    assert gen_work == 0x100010001
    genesis_tip_obj = {
        "height": "0",
        "header_id": h0.hex(),
        "cumulative_work_be": u256_be_hex(gen_work),
    }

    fixtures.append({
        "id": "hc-mainnet-extend-1-to-3",
        "op": "extend_tip_raw",
        "tip": genesis_tip_obj,
        "headers_hex": [b1.hex(), b2.hex(), b3.hex()],
        "expected": {
            "height": "3",
            "header_id": h3.hex(),
            "cumulative_work_be": u256_be_hex(gen_work * 4),
            "added_count": "3",
            "batch_work_be": u256_be_hex(gen_work * 3),
        },
        "source": {**source_meta, "note": "Real Bitcoin SV mainnet blocks 1..3 extending genesis block 0."},
    })

    fixtures.append({
        "id": "hc-mainnet-broken-link",
        "op": "extend_tip_raw",
        "tip": genesis_tip_obj,
        "headers_hex": [b1.hex(), b3.hex()],
        "expected": {"error": "SpvError/BrokenLink"},
        "source": {**source_meta, "note": "Skipping mainnet block 2 breaks prev_block linkage."},
    })

    bad_b1 = b1[:-4] + struct.pack("<I", 2573394690)
    assert int.from_bytes(hash256(bad_b1), "little") > compact_target(0x1D00FFFF)
    fixtures.append({
        "id": "hc-mainnet-bad-pow",
        "op": "extend_tip_raw",
        "tip": genesis_tip_obj,
        "headers_hex": [bad_b1.hex()],
        "expected": {"error": "SpvError/InsufficientWork"},
        "source": {**source_meta, "note": "Altering mainnet block 1 nonce violates its 0x1d00ffff PoW target."},
    })

    fixtures.append({
        "id": "hc-extend-empty-rejected",
        "op": "extend_tip_raw",
        "tip": genesis_tip_obj,
        "headers_hex": [],
        "expected": {"error": "EmptyHeaders"},
        "source": {**source_meta, "note": "Empty extension batch is rejected cleanly."},
    })

    fixtures.append({
        "id": "hc-extend-truncated-header",
        "op": "extend_tip_raw",
        "tip": genesis_tip_obj,
        "headers_hex": [b1[:-1].hex()],
        "expected": {"error": "SpvError/Truncated"},
        "source": {**source_meta, "note": "79-byte header fails wire parser before chain validation."},
    })

    fixtures.append({
        "id": "hc-extend-invalid-tip",
        "op": "extend_tip_raw",
        "tip": {"height": "0", "header_id": h0[:-1].hex(), "cumulative_work_be": u256_be_hex(gen_work)},
        "headers_hex": [b1.hex()],
        "expected": {"error": "InvalidTip"},
        "source": {**source_meta, "note": "31-byte starting tip hash is rejected fail-closed."},
    })

    # 3. Deterministic mined competing forks & reorg evaluation
    easy_bits = 0x207FFFFF   # work = 2
    harder_bits = 0x201FFFFF # work = 8
    w_easy = block_proof(easy_bits)
    w_harder = block_proof(harder_bits)
    assert w_easy == 2 and w_harder == 8

    anc_raw, anc_id = mine_header(bytes(32), b"bendbsv-anc-1000", 1763000000, easy_bits)
    anc_work = 1000
    anc_tip = {
        "height": "1000",
        "header_id": anc_id.hex(),
        "cumulative_work_be": u256_be_hex(anc_work),
    }

    cur1_raw, cur1_id = mine_header(anc_id, b"branch-cur-1", 1763000060, easy_bits)
    cur2_raw, cur2_id = mine_header(cur1_id, b"branch-cur-2", 1763000120, easy_bits)

    cand1_raw, cand1_id = mine_header(anc_id, b"branch-cand-1", 1763000061, easy_bits)
    cand2_raw, cand2_id = mine_header(cand1_id, b"branch-cand-2", 1763000121, easy_bits)

    hard1_raw, hard1_id = mine_header(anc_id, b"branch-hard-1", 1763000062, harder_bits)

    # Higher work (2 blocks vs 1 block at equal difficulty) -> ReorgTo
    fixtures.append({
        "id": "hc-reorg-higher-work-2-vs-1",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex()],
        "candidate_hex": [cand1_raw.hex(), cand2_raw.hex()],
        "expected": {
            "decision": "ReorgTo",
            "common_ancestor_height": "1000",
            "detached_count": "1",
            "new_tip_height": "1002",
            "new_tip_id": cand2_id.hex(),
            "new_tip_work_be": u256_be_hex(anc_work + 2 * w_easy),
        },
        "source": {**source_meta, "note": "Two-block candidate (+4 work) beats one-block current (+2 work)."},
    })

    # Shorter higher-difficulty branch (1 block, +8 work) beats longer lower-difficulty branch (2 blocks, +4 work)!
    fixtures.append({
        "id": "hc-reorg-higher-difficulty-1-vs-2",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex(), cur2_raw.hex()],
        "candidate_hex": [hard1_raw.hex()],
        "expected": {
            "decision": "ReorgTo",
            "common_ancestor_height": "1000",
            "detached_count": "2",
            "new_tip_height": "1001",
            "new_tip_id": hard1_id.hex(),
            "new_tip_work_be": u256_be_hex(anc_work + w_harder),
        },
        "source": {**source_meta, "note": "Shorter chain with strictly greater cumulative PoW (+8 vs +4) wins per Bitcoin consensus."},
    })

    # Equal work -> KeepCurrent (first-seen tie-breaking)
    fixtures.append({
        "id": "hc-fork-equal-work-keeps-current",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex()],
        "candidate_hex": [cand1_raw.hex()],
        "expected": {
            "decision": "KeepCurrent",
            "current_tip_height": "1001",
            "current_tip_id": cur1_id.hex(),
            "current_tip_work_be": u256_be_hex(anc_work + w_easy),
            "candidate_tip_height": "1001",
            "candidate_tip_id": cand1_id.hex(),
            "candidate_tip_work_be": u256_be_hex(anc_work + w_easy),
        },
        "source": {**source_meta, "note": "Equal cumulative work keeps the active canonical branch without reorg."},
    })

    # Lesser work -> KeepCurrent
    fixtures.append({
        "id": "hc-fork-less-work-keeps-current",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex(), cur2_raw.hex()],
        "candidate_hex": [cand1_raw.hex()],
        "expected": {
            "decision": "KeepCurrent",
            "current_tip_height": "1002",
            "current_tip_id": cur2_id.hex(),
            "current_tip_work_be": u256_be_hex(anc_work + 2 * w_easy),
            "candidate_tip_height": "1001",
            "candidate_tip_id": cand1_id.hex(),
            "candidate_tip_work_be": u256_be_hex(anc_work + w_easy),
        },
        "source": {**source_meta, "note": "Lower-work candidate (+2 vs +4) never triggers a reorg."},
    })

    # Empty candidate -> KeepCurrent
    fixtures.append({
        "id": "hc-fork-empty-candidate-keeps-current",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex()],
        "candidate_hex": [],
        "expected": {
            "decision": "KeepCurrent",
            "current_tip_height": "1001",
            "current_tip_id": cur1_id.hex(),
            "current_tip_work_be": u256_be_hex(anc_work + w_easy),
            "candidate_tip_height": "1000",
            "candidate_tip_id": anc_id.hex(),
            "candidate_tip_work_be": u256_be_hex(anc_work),
        },
        "source": {**source_meta, "note": "Empty competing branch can never outwork an active branch."},
    })

    # Negative fork controls: bad PoW, broken link, invalid ancestor
    fake_high_pow = make_header(1, anc_id, hash256(b"fake-high-pow"), 1763000099, 0x1D00FFFF, 1)
    assert int.from_bytes(hash256(fake_high_pow), "little") > compact_target(0x1D00FFFF)
    fixtures.append({
        "id": "hc-fork-bad-pow-candidate-rejected",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex()],
        "candidate_hex": [fake_high_pow.hex()],
        "expected": {"error": "SpvError/InsufficientWork"},
        "source": {**source_meta, "note": "Competing header claiming high nBits without valid PoW fails closed."},
    })

    broken_cand, _ = mine_header(bytes([0xAA] * 32), b"broken-anc", 1763000100, easy_bits)
    fixtures.append({
        "id": "hc-fork-broken-candidate-rejected",
        "op": "compare_fork_raw",
        "ancestor": anc_tip,
        "current_hex": [cur1_raw.hex()],
        "candidate_hex": [broken_cand.hex()],
        "expected": {"error": "SpvError/BrokenLink"},
        "source": {**source_meta, "note": "Competing header that does not link to the common ancestor fails closed."},
    })

    fixtures.append({
        "id": "hc-fork-invalid-ancestor-rejected",
        "op": "compare_fork_raw",
        "ancestor": {"height": "1000", "header_id": anc_id[:-1].hex(), "cumulative_work_be": u256_be_hex(anc_work)},
        "current_hex": [cur1_raw.hex()],
        "candidate_hex": [cand1_raw.hex()],
        "expected": {"error": "InvalidTip"},
        "source": {**source_meta, "note": "Malformed common ancestor tip hash fails closed."},
    })

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as fh:
        for row in fixtures:
            fh.write(json.dumps(row, separators=(",", ":")) + "\n")
    print(f"Wrote {len(fixtures)} fixtures to {OUT}")


if __name__ == "__main__":
    main()
