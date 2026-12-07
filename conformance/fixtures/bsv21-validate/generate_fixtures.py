#!/usr/bin/env python3
"""
Deterministic pure-Python stdlib fixture generator for BSV-21 / 1Color / BRC-176
validity proof conformance (bsv-plan-bsv21-validity).

Constructs real, wire-faithful:
  - BRC-12 raw transactions (with real SHA-256d txids),
  - BRC-160 ord inscription envelopes ("application/bsv-20" JSON),
  - BRC-162 1Color binary prefixes (deploy fixed, deploy authority, value, authority),
  - BRC-74 BUMPs (single-leaf and multi-leaf compound merkle paths),
  - BRC-9/67 PoW-valid 80-byte Bitcoin block headers mined against regtest nBits
    (0x207fffff -> easy target, deterministic nonce search in < 5ms),
  - BRC-62 BEEF V1, BRC-96 BEEF V2, BRC-233 Subject BEEF (0x5709beef),
    BRC-158 Outpoint BEEF (0x16a7beef), and forbidden BRC-95 Atomic BEEF (0x01010101).

Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
OUT_FILE = OUT_DIR / "fixtures.jsonl"

# Regtest difficulty bits (0x207fffff -> target = 0x7fffff * 2^(8*(0x20-3)) = ~2^255)
# Spv.spv_verify_pow verifies each header's hash256 <= target(nBits).
REGTEST_BITS = 0x207FFFFF


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b"\x00"
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    return b"\x4e" + struct.pack("<I", n) + data


def ord_inscription_script(content_type: bytes, content: bytes, lock_suffix: bytes = b"\x51") -> bytes:
    # BRC-160 envelope: OP_FALSE OP_IF "ord" OP_1 <ct> OP_0 <content> OP_ENDIF <lock>
    return (
        b"\x00\x63"
        + push_data(b"ord")
        + b"\x51"
        + push_data(content_type)
        + b"\x00"
        + push_data(content)
        + b"\x68"
        + lock_suffix
    )


def bsv21_json_script(obj_bytes: bytes, lock_suffix: bytes = b"\x51") -> bytes:
    return ord_inscription_script(b"application/bsv-20", obj_bytes, lock_suffix)


def encode_script_num(n: int) -> bytes:
    # Minimal non-negative BRC-162 script number push (OP_0, OP_1..OP_16, or minimal LE push)
    if n == 0:
        return b"\x00"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    bs = bytearray()
    v = n
    while v > 0:
        bs.append(v & 0xFF)
        v >>= 8
    if bs[-1] & 0x80:
        bs.append(0x00)
    return push_data(bytes(bs))


def onecolor_script(coin_id_txid_le: bytes | None, vout: int, amount: int, suffix: bytes = b"\x51") -> bytes:
    # BRC-162 prefix: <id_slot> <amt_slot> OP_2DROP <suffix>
    if coin_id_txid_le is None:
        id_push = b"\x00"
    else:
        assert len(coin_id_txid_le) == 32
        if vout == 0:
            id_push = push_data(coin_id_txid_le)
        else:
            id_push = push_data(coin_id_txid_le + struct.pack("<I", vout))
    amt_push = encode_script_num(amount)
    return id_push + amt_push + b"\x6d" + suffix


def make_tx(inputs: list[tuple[bytes, int, bytes]], outputs: list[tuple[int, bytes]], version: int = 1, locktime: int = 0) -> bytes:
    out = bytearray()
    out += struct.pack("<I", version)
    out += varint(len(inputs))
    for prev_txid_le, prev_vout, script_sig in inputs:
        assert len(prev_txid_le) == 32
        out += prev_txid_le
        out += struct.pack("<I", prev_vout)
        out += varint(len(script_sig))
        out += script_sig
        out += struct.pack("<I", 0xFFFFFFFF)
    out += varint(len(outputs))
    for sats, script_pk in outputs:
        out += struct.pack("<Q", sats)
        out += varint(len(script_pk))
        out += script_pk
    out += struct.pack("<I", locktime)
    return bytes(out)


def make_coinbase_tx(tag: bytes, outputs: list[tuple[int, bytes]]) -> bytes:
    # Valid coinbase scriptSig: 2..100 bytes
    sig = b"\x03" + tag[:20]
    if len(sig) < 4:
        sig = sig.ljust(4, b"\x00")
    return make_tx([(b"\x00" * 32, 0xFFFFFFFF, sig)], outputs)


def disp_id(txid_le: bytes, vout: int) -> str:
    return f"{txid_le[::-1].hex()}_{vout}"


def make_single_leaf_bump(block_height: int, txid_le: bytes) -> bytes:
    # BRC-74 BUMP: blockHeight (varint) | treeHeight=1 (1 byte) | level0: nLeaves=1 | offset=0 | flag=2 (txid) | hash(32)
    return varint(block_height) + bytes([1]) + varint(1) + varint(0) + bytes([2]) + txid_le


def make_two_leaf_bump(block_height: int, txid0_le: bytes, txid1_le: bytes) -> tuple[bytes, bytes]:
    # 2-leaf block (height 2): level0 has both txids marked flag=2; level1 has 0 leaves (root computed by folding)
    # Wait: BRC-74 BUMP tree_height = 1 for 2 leaves! Level 0 has offset 0 and offset 1 -> folds to root at level 1!
    root = sha256d(txid0_le + txid1_le)
    bump = (
        varint(block_height)
        + bytes([1])
        + varint(2)
        + varint(0) + bytes([2]) + txid0_le
        + varint(1) + bytes([2]) + txid1_le
    )
    return bump, root


def bits_to_target(bits: int) -> int:
    exp = bits >> 24
    mant = bits & 0x007FFFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def mine_header(prev_id_le: bytes, merkle_root_le: bytes, timestamp: int, bits: int = REGTEST_BITS) -> tuple[bytes, bytes]:
    target = bits_to_target(bits)
    prefix = struct.pack("<I", 1) + prev_id_le + merkle_root_le + struct.pack("<II", timestamp, bits)
    for nonce in range(100000):
        hdr = prefix + struct.pack("<I", nonce)
        hid_le = sha256d(hdr)
        # PoW check compares header id as little-endian 256-bit integer <= target
        val = int.from_bytes(hid_le, "little")
        if val <= target:
            return hdr, hid_le
    raise RuntimeError("Failed to mine regtest header")


def make_beef_v2(bumps: list[bytes], records: list[tuple[int, bytes, int | None]]) -> bytes:
    # records: (0, raw_tx, None) | (1, raw_tx, bump_idx) | (2, txid_le, None)
    out = bytearray(b"\x02\x00\xbe\xef")
    out += varint(len(bumps))
    for b in bumps:
        out += b
    out += varint(len(records))
    for fmt, data, bidx in records:
        out.append(fmt)
        if fmt == 0:
            out += data
        elif fmt == 1:
            assert bidx is not None
            out += varint(bidx) + data
        elif fmt == 2:
            assert len(data) == 32
            out += data
        else:
            raise ValueError(fmt)
    return bytes(out)


def make_beef_v1(bumps: list[bytes], records: list[tuple[bytes, int | None]]) -> bytes:
    out = bytearray(b"\x01\x00\xbe\xef")
    out += varint(len(bumps))
    for b in bumps:
        out += b
    out += varint(len(records))
    for raw_tx, bidx in records:
        out += raw_tx
        if bidx is None:
            out.append(0)
        else:
            out.append(1)
            out += varint(bidx)
    return bytes(out)


def wrap_subject_beef(txid_le: bytes, beef_body: bytes) -> bytes:
    assert len(txid_le) == 32
    return b"\x57\x09\xbe\xef" + txid_le + beef_body


def wrap_outpoint_beef(txid_le: bytes, vout: int, beef_body: bytes) -> bytes:
    assert len(txid_le) == 32
    return b"\x16\xa7\xbe\xef" + txid_le + struct.pack("<I", vout) + beef_body


def wrap_atomic_beef(txid_le: bytes, beef_body: bytes) -> bytes:
    assert len(txid_le) == 32
    return b"\x01\x01\x01\x01" + txid_le + beef_body


def enc_outpoints(ops: list[tuple[bytes, int]]) -> str:
    out = bytearray()
    for txid_le, vout in ops:
        assert len(txid_le) == 32
        out += txid_le + struct.pack("<I", vout)
    return out.hex()


def enc_chain_view(anchor: tuple[int, bytes] | None, base_height: int, headers: list[bytes]) -> str:
    out = bytearray()
    if anchor is None:
        out.append(0)
    else:
        ah, aid = anchor
        assert len(aid) == 32
        out.append(1)
        out += struct.pack("<Q", ah) + aid
    out += struct.pack("<Q", base_height)
    for h in headers:
        assert len(h) == 80
        out += h
    return out.hex()


def enc_policy(require_trusted_spv: bool, max_steps: int = 1024) -> str:
    return (bytes([1 if require_trusted_spv else 0]) + struct.pack("<I", max_steps)).hex()


def enc_bag(entries: list[tuple[int, bytes, bytes | None]]) -> str:
    # (0, txid_le, raw_tx) | (1, txid_le, None)
    out = bytearray()
    for tag, txid_le, raw_tx in entries:
        assert len(txid_le) == 32
        out.append(tag)
        out += txid_le
        if tag == 0:
            assert raw_tx is not None
            out += struct.pack("<I", len(raw_tx)) + raw_tx
    return out.hex()


def enc_claim(valid_flag: bool, op: tuple[bytes, int], tid: tuple[bytes, int], amount: int) -> str:
    out = bytearray()
    out.append(1 if valid_flag else 0)
    out += op[0] + struct.pack("<I", op[1])
    out += tid[0] + struct.pack("<I", tid[1])
    out += struct.pack("<Q", amount)
    return out.hex()


def enc_basket_meta(sats: int, ci_len: int, tags: list[str]) -> str:
    out = bytearray()
    out += struct.pack("<Q", sats)
    out += struct.pack("<I", ci_len)
    for t in tags:
        tb = t.encode("utf-8")
        out += struct.pack("<H", len(tb)) + tb
    return out.hex()


def u64_parts(v: int) -> str:
    return f"{v & 0xFFFFFFFF}_{(v >> 32) & 0xFFFFFFFF}"


def fmt_subj(tid_txid_le: bytes, tid_vout: int, kind: str, amt: int, enc: str) -> str:
    return f"{tid_txid_le.hex()}_{tid_vout}:{kind}:{u64_parts(amt)}:{enc}"


def build_fixtures() -> list[dict]:
    fixtures: list[dict] = []

    def add(fid: str, cap: str, args: list[str], expected: str, note: str):
        fixtures.append({
            "id": fid,
            "capability": cap,
            "args": args,
            "expected": {"kind": "value", "value": expected},
            "provenance": note,
        })

    # ==========================================================================
    # Shared anchored chain helper: block 100 anchors a single tx (or 2 txs)
    # ==========================================================================
    def single_anchored_view(txid_le: bytes, height: int = 100, ts: int = 1763000000) -> tuple[bytes, str]:
        bump = make_single_leaf_bump(height, txid_le)
        hdr, hid = mine_header(b"\x00" * 32, txid_le, ts)
        view_hex = enc_chain_view((height, hid), height, [hdr])
        return bump, view_hex

    # ==========================================================================
    # 1. Fixed-supply deploy+mint -> split -> diamond merge (memoization!) -> burn
    # ==========================================================================
    # Deploy+mint 10_000 (with unknown JSON keys + deploy display fields, ignored per BRC-161)
    deploy_json = json.dumps({
        "p": "bsv-20",
        "op": "deploy+mint",
        "amt": "10000",
        "sym": "GOLD",
        "dec": "8",
        "extra_nested": {"foo": [1, True, None, "bar"]},
    }).encode("utf-8")
    tx_dep = make_coinbase_tx(b"dep1", [(1, bsv21_json_script(deploy_json)), (5000, b"\x51")])
    id_dep = sha256d(tx_dep)
    tid_str = disp_id(id_dep, 0)

    bump_dep, view_dep = single_anchored_view(id_dep, height=100)

    # Split: 10_000 -> 6_000 (vout 0) + 4_000 (vout 1) + non-token change (vout 2)
    tx_split = make_tx(
        [(id_dep, 0, b"\x51"), (id_dep, 1, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "6000"}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "4000"}).encode())),
            (4000, b"\x51"),
        ],
    )
    id_split = sha256d(tx_split)

    # Diamond branches: A spends split:0 (6000 -> 6000), B spends split:1 (4000 -> 4000)
    tx_a = make_tx(
        [(id_split, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "6000"}).encode()))],
    )
    id_a = sha256d(tx_a)

    tx_b = make_tx(
        [(id_split, 1, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "4000"}).encode()))],
    )
    id_b = sha256d(tx_b)

    # Merge M spends A:0 (6000) + B:0 (4000) -> 7000 transfer + 2000 explicit burn (1000 implicit burn!)
    tx_merge = make_tx(
        [(id_a, 0, b"\x51"), (id_b, 0, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "7000"}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "burn", "id": tid_str, "amt": "2000"}).encode())),
        ],
    )
    id_merge = sha256d(tx_merge)

    # Extra unrelated tx (BRC-176: MUST NOT cause packet to fail!)
    tx_extra = make_coinbase_tx(b"extra", [(1000, b"\x51")])
    id_extra = sha256d(tx_extra)
    bump_extra, root_both = make_two_leaf_bump(100, id_dep, id_extra)
    hdr_both, hid_both = mine_header(b"\x00" * 32, root_both, 1763000001)
    view_both = enc_chain_view((100, hid_both), 100, [hdr_both])

    # Fixture 1: Outpoint BEEF V2 for deploy+mint genesis
    pkt_dep = wrap_outpoint_beef(id_dep, 0, make_beef_v2([bump_dep], [(1, tx_dep, 0)]))
    add(
        "bsv21-deploy-mint-outpoint-v2",
        "bsv21_verify_packet",
        [pkt_dep.hex(), "", view_dep, "", enc_policy(True)],
        f"OK:Outpoint:V2:GraphVerified:1:1:0:{fmt_subj(id_dep, 0, 'DeployMint', 10000, 'Json')}",
        "BRC-161/176 Outpoint BEEF V2 deploy+mint anchored with PoW header",
    )

    # Fixture 2: Subject BEEF V2 for diamond merge (memo_hit == 1 because id_dep:0 is reused across A and B!)
    beef_merge = make_beef_v2(
        [bump_dep],
        [(1, tx_dep, 0), (0, tx_split, None), (0, tx_a, None), (0, tx_b, None), (0, tx_merge, None)],
    )
    pkt_merge_subj = wrap_subject_beef(id_merge, beef_merge)
    add(
        "bsv21-diamond-merge-subject-v2-memo",
        "bsv21_verify_packet",
        [pkt_merge_subj.hex(), "", view_dep, "", enc_policy(True)],
        f"OK:Subject:V2:GraphVerified:5:1:1:{fmt_subj(id_dep, 0, 'Transfer', 7000, 'Json')},{fmt_subj(id_dep, 0, 'Burn', 2000, 'Json')}",
        "BRC-161/176 diamond DAG merge (transfer + explicit burn + implicit burn) with memoization hit",
    )

    # Fixture 3: Bare BEEF V1 with extra unrelated transaction (MUST pass per BRC-176 line 81)
    beef_v1_extra = make_beef_v1(
        [bump_extra],
        [(tx_dep, 0), (tx_extra, 0), (tx_split, None)],
    )
    add(
        "bsv21-bare-beef-v1-with-extra-tx",
        "bsv21_verify_packet",
        [beef_v1_extra.hex(), enc_outpoints([(id_split, 0)]), view_both, "", enc_policy(True)],
        f"OK:Bare:V1:GraphVerified:3:2:0:{fmt_subj(id_dep, 0, 'Transfer', 6000, 'Json')}",
        "BRC-176 Bare BEEF V1 with extra unrelated tx proves transfer output cleanly",
    )

    # Fixture 4: Spending a burn output as input contributes 0 to I -> rejected (ConservationViolation)
    tx_spend_burn = make_tx(
        [(id_merge, 1, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "1"}).encode()))],
    )
    id_spend_burn = sha256d(tx_spend_burn)
    beef_spend_burn = make_beef_v2(
        [bump_dep],
        [(1, tx_dep, 0), (0, tx_split, None), (0, tx_a, None), (0, tx_b, None), (0, tx_merge, None), (0, tx_spend_burn, None)],
    )
    add(
        "bsv21-reject-spend-burn-output",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_spend_burn, 0, beef_spend_burn).hex(), "", view_dep, "", enc_policy(True)],
        "ERR:ConservationViolation",
        "BRC-161/176 spending a burn output contributes 0 to I and rejects",
    )

    # Fixture 5: Over-transfer (I=10000 < O=10001) -> ConservationViolation
    tx_over = make_tx(
        [(id_dep, 0, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "6000"}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "4001"}).encode())),
        ],
    )
    id_over = sha256d(tx_over)
    beef_over = make_beef_v2([bump_dep], [(1, tx_dep, 0), (0, tx_over, None)])
    add(
        "bsv21-reject-over-transfer",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_over, 0, beef_over).hex(), "", view_dep, "", enc_policy(True)],
        "ERR:ConservationViolation",
        "BRC-161/176 sibling outputs sum to O=10001 > I=10000, rejecting vout 0",
    )

    # Fixture 6: Wrong token id -> ConservationViolation (spent token id != output token id)
    wrong_tid = disp_id(b"\xaa" * 32, 0)
    tx_wrong_id = make_tx(
        [(id_dep, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": wrong_tid, "amt": "100"}).encode()))],
    )
    id_wrong_id = sha256d(tx_wrong_id)
    beef_wrong_id = make_beef_v2([bump_dep], [(1, tx_dep, 0), (0, tx_wrong_id, None)])
    add(
        "bsv21-reject-wrong-token-id",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_wrong_id, 0, beef_wrong_id).hex(), "", view_dep, "", enc_policy(True)],
        "ERR:ConservationViolation",
        "BRC-161/176 mismatched token id contributes 0 to I and rejects",
    )

    # ==========================================================================
    # 2. Authority supply: deploy+auth -> mint + auth -> transfer + split auth
    # ==========================================================================
    tx_da = make_coinbase_tx(
        b"dauth1",
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "deploy+auth", "sym": "USDX", "dec": "2"}).encode()))],
    )
    id_da = sha256d(tx_da)
    da_tid_str = disp_id(id_da, 0)
    bump_da, view_da = single_anchored_view(id_da, height=101, ts=1763000010)

    # Mint 500000 + continue auth (vout 1)
    tx_mint = make_tx(
        [(id_da, 0, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "mint", "id": da_tid_str, "amt": "500000"}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "auth", "id": da_tid_str}).encode())),
        ],
    )
    id_mint = sha256d(tx_mint)

    # Transfer of minted value (500000 -> 300000 + 200000)
    tx_m_xfer = make_tx(
        [(id_mint, 0, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": da_tid_str, "amt": "300000"}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": da_tid_str, "amt": "200000"}).encode())),
        ],
    )
    id_m_xfer = sha256d(tx_m_xfer)

    beef_mint = make_beef_v2([bump_da], [(1, tx_da, 0), (0, tx_mint, None), (0, tx_m_xfer, None)])

    # Fixture 7: Mint + Auth continuation accepted
    add(
        "bsv21-auth-mint-and-continue-ok",
        "bsv21_verify_packet",
        [wrap_subject_beef(id_mint, make_beef_v2([bump_da], [(1, tx_da, 0), (0, tx_mint, None)])).hex(), "", view_da, "", enc_policy(True)],
        f"OK:Subject:V2:GraphVerified:2:1:1:{fmt_subj(id_da, 0, 'Mint', 500000, 'Json')},{fmt_subj(id_da, 0, 'Auth', 0, 'Json')}",
        "BRC-161/176 deploy+auth -> mint + auth continuation valid",
    )

    # Fixture 8: Transfer descending from minted value accepted
    add(
        "bsv21-transfer-from-mint-ok",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_m_xfer, 0, beef_mint).hex(), "", view_da, "", enc_policy(True)],
        f"OK:Outpoint:V2:GraphVerified:3:1:0:{fmt_subj(id_da, 0, 'Transfer', 300000, 'Json')}",
        "BRC-161/176 transfer funded by proven mint accepted",
    )

    # Fixture 9: Spending auth input MUST NOT fund a JSON transfer (auth adds 0 to I, never relaxes JSON conservation!)
    tx_auth_unfunded_xfer = make_tx(
        [(id_da, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": da_tid_str, "amt": "10"}).encode()))],
    )
    id_au = sha256d(tx_auth_unfunded_xfer)
    add(
        "bsv21-reject-auth-funding-json-transfer",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_au, 0, make_beef_v2([bump_da], [(1, tx_da, 0), (0, tx_auth_unfunded_xfer, None)])).hex(), "", view_da, "", enc_policy(True)],
        "ERR:ConservationViolation",
        "BRC-161/176 authority input adds 0 to I and never relaxes JSON transfer conservation",
    )

    # Fixture 10: Mint without authority input (spending deploy+mint value instead of authority) -> MissingAuthority
    tx_bad_mint = make_tx(
        [(id_dep, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "mint", "id": tid_str, "amt": "100"}).encode()))],
    )
    id_bad_mint = sha256d(tx_bad_mint)
    add(
        "bsv21-reject-mint-without-authority",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_bad_mint, 0, make_beef_v2([bump_dep], [(1, tx_dep, 0), (0, tx_bad_mint, None)])).hex(), "", view_dep, "", enc_policy(True)],
        "ERR:MissingAuthority",
        "BRC-161/176 mint requires proven authority input, not value input",
    )

    # ==========================================================================
    # 3. Large uint64 & 128-bit exact sums (max u64 = 2^64 - 1, no Nat values!)
    # ==========================================================================
    MAX_U64 = (1 << 64) - 1
    tx_max_a = make_coinbase_tx(
        b"maxu64a",
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "deploy+auth"}).encode())),
        ],
    )
    id_max_a = sha256d(tx_max_a)
    max_tid = disp_id(id_max_a, 0)
    bump_max, view_max = single_anchored_view(id_max_a, height=102, ts=1763000020)

    # Mint TWO outputs of MAX_U64 each!
    tx_max_m = make_tx(
        [(id_max_a, 0, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "mint", "id": max_tid, "amt": str(MAX_U64)}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "mint", "id": max_tid, "amt": str(MAX_U64)}).encode())),
        ],
    )
    id_max_m = sha256d(tx_max_m)

    # Transfer spending BOTH MAX_U64 outputs (I = 2 * (2^64 - 1) > 2^64, fits in Sum128!) into TWO MAX_U64 outputs!
    tx_max_t = make_tx(
        [(id_max_m, 0, b"\x51"), (id_max_m, 1, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": max_tid, "amt": str(MAX_U64)}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": max_tid, "amt": str(MAX_U64)}).encode())),
        ],
    )
    id_max_t = sha256d(tx_max_t)
    beef_max = make_beef_v2([bump_max], [(1, tx_max_a, 0), (0, tx_max_m, None), (0, tx_max_t, None)])

    # Fixture 11: Exact 128-bit sum above 2^64 conserved without overflow!
    # Both tx_max_m:0 and tx_max_m:1 descend from id_max_a:0, so memo_hits >= 1 (:1:)!
    add(
        "bsv21-sum128-above-u64-conserved-ok",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_max_t, 0, beef_max).hex(), "", view_max, "", enc_policy(True)],
        f"OK:Outpoint:V2:GraphVerified:3:1:1:{fmt_subj(id_max_a, 0, 'Transfer', MAX_U64, 'Json')}",
        "BRC-161 exact 128-bit conservation of 2*(2^64-1) without 64-bit wraparound (memo hit on shared auth parent)",
    )

    # Fixture 12: Over-transfer above 2^64 (I = 2*(2^64-1), O = 2*(2^64-1) + 1) -> ConservationViolation!
    tx_max_over = make_tx(
        [(id_max_m, 0, b"\x51"), (id_max_m, 1, b"\x51")],
        [
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": max_tid, "amt": str(MAX_U64)}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": max_tid, "amt": str(MAX_U64)}).encode())),
            (1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": max_tid, "amt": "1"}).encode())),
        ],
    )
    id_max_over = sha256d(tx_max_over)
    beef_max_over = make_beef_v2([bump_max], [(1, tx_max_a, 0), (0, tx_max_m, None), (0, tx_max_over, None)])
    add(
        "bsv21-sum128-above-u64-over-rejected",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_max_over, 0, beef_max_over).hex(), "", view_max, "", enc_policy(True)],
        "ERR:ConservationViolation",
        "BRC-161 exact 128-bit conservation rejects O = 2*(2^64-1)+1 > I = 2*(2^64-1)",
    )

    # Fixture 13: JSON amount overflow (2^64 = 18446744073709551616) -> AmountOverflow
    tx_amt_over = make_coinbase_tx(
        b"amtover",
        [(1, bsv21_json_script(b'{"p":"bsv-20","op":"deploy+mint","amt":"18446744073709551616"}'))],
    )
    id_ao = sha256d(tx_amt_over)
    bump_ao, view_ao = single_anchored_view(id_ao, height=103, ts=1763000030)
    add(
        "bsv21-reject-u64-overflow-amt",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_ao, 0, make_beef_v2([bump_ao], [(1, tx_amt_over, 0)])).hex(), "", view_ao, "", enc_policy(True)],
        "ERR:AmountOverflow",
        "BRC-161 amt == 2^64 rejects with AmountOverflow",
    )

    # Fixture 14: JSON numeric amt (non-string) -> InvalidOperation
    tx_num_amt = make_coinbase_tx(
        b"numamt",
        [(1, bsv21_json_script(b'{"p":"bsv-20","op":"deploy+mint","amt":100}'))],
    )
    id_na = sha256d(tx_num_amt)
    bump_na, view_na = single_anchored_view(id_na, height=104, ts=1763000040)
    add(
        "bsv21-reject-json-numeric-amt",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_na, 0, make_beef_v2([bump_na], [(1, tx_num_amt, 0)])).hex(), "", view_na, "", enc_policy(True)],
        "ERR:InvalidOperation",
        "BRC-161 numeric JSON amt (not string) rejects with InvalidOperation",
    )

    # Fixture 15: deploy+auth with forbidden amt field -> InvalidOperation
    tx_da_amt = make_coinbase_tx(
        b"daamt",
        [(1, bsv21_json_script(b'{"p":"bsv-20","op":"deploy+auth","amt":"0"}'))],
    )
    id_daa = sha256d(tx_da_amt)
    bump_daa, view_daa = single_anchored_view(id_daa, height=105, ts=1763000050)
    add(
        "bsv21-reject-deploy-auth-with-amt",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_daa, 0, make_beef_v2([bump_daa], [(1, tx_da_amt, 0)])).hex(), "", view_daa, "", enc_policy(True)],
        "ERR:InvalidOperation",
        "BRC-161 amt is MUST NOT be present on deploy+auth",
    )

    # ==========================================================================
    # 4. BRC-162 1Color binary & BRC-176 binary-over-JSON precedence
    # ==========================================================================
    tx_bin_dep = make_coinbase_tx(b"bindep", [(1, onecolor_script(None, 0, 5000))])
    id_bin_dep = sha256d(tx_bin_dep)
    bump_bd, view_bd = single_anchored_view(id_bin_dep, height=106, ts=1763000060)

    tx_bin_xfer = make_tx(
        [(id_bin_dep, 0, b"\x51")],
        [
            (1, onecolor_script(id_bin_dep, 0, 3000)),
            (1, onecolor_script(id_bin_dep, 0, 2000)),
        ],
    )
    id_bin_xfer = sha256d(tx_bin_xfer)

    # Fixture 16: Binary 1Color fixed deploy -> transfer accepted
    add(
        "bsv21-onecolor-binary-transfer-ok",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_bin_xfer, 0, make_beef_v2([bump_bd], [(1, tx_bin_dep, 0), (0, tx_bin_xfer, None)])).hex(), "", view_bd, "", enc_policy(True)],
        f"OK:Outpoint:V2:GraphVerified:2:1:0:{fmt_subj(id_bin_dep, 0, 'BinaryValue', 3000, 'Bin')}",
        "BRC-162/176 1Color binary deploy -> transfer conserved and proven",
    )

    # Fixture 17: Dual-encoded output (BOTH 1Color binary prefix AND BRC-160 JSON inscription in lock) -> binary wins!
    dual_script = onecolor_script(None, 0, 777, suffix=bsv21_json_script(b'{"p":"bsv-20","op":"deploy+mint","amt":"999"}'))
    tx_dual = make_coinbase_tx(b"dual1", [(1, dual_script)])
    id_dual = sha256d(tx_dual)
    bump_dual, view_dual = single_anchored_view(id_dual, height=107, ts=1763000070)
    add(
        "bsv21-binary-wins-over-json-precedence",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_dual, 0, make_beef_v2([bump_dual], [(1, tx_dual, 0)])).hex(), "", view_dual, "", enc_policy(True)],
        f"OK:Outpoint:V2:GraphVerified:1:1:0:{fmt_subj(id_dual, 0, 'DeployMint', 777, 'Bin')}",
        "BRC-176 §Decode: output parsing under both binary and JSON resolves to binary (777, Bin)",
    )

    # Fixture 18: Binary 1Color authority mint (binary Value with hasAuth == True mints without value input!)
    tx_bin_da = make_coinbase_tx(b"binda", [(1, onecolor_script(None, 0, 0))])
    id_bin_da = sha256d(tx_bin_da)
    bump_bda, view_bda = single_anchored_view(id_bin_da, height=108, ts=1763000080)
    tx_bin_mint = make_tx(
        [(id_bin_da, 0, b"\x51")],
        [
            (1, onecolor_script(id_bin_da, 0, 42000)),
            (1, onecolor_script(id_bin_da, 0, 0)),
        ],
    )
    id_bin_mint = sha256d(tx_bin_mint)
    add(
        "bsv21-onecolor-binary-auth-mint-ok",
        "bsv21_verify_packet",
        [wrap_subject_beef(id_bin_mint, make_beef_v2([bump_bda], [(1, tx_bin_da, 0), (0, tx_bin_mint, None)])).hex(), "", view_bda, "", enc_policy(True)],
        f"OK:Subject:V2:GraphVerified:2:1:1:{fmt_subj(id_bin_da, 0, 'BinaryValue', 42000, 'Bin')},{fmt_subj(id_bin_da, 0, 'Auth', 0, 'Bin')}",
        "BRC-162/176 binary authority spends to mint BinaryValue + Auth continuation",
    )

    # ==========================================================================
    # 5. Envelope, SPV trust, BUMP forgery, missing ancestry, txid-only,
    #    duplicate inputs, cycles, and fuel exhaustion rejections
    # ==========================================================================

    # Fixture 19: Atomic BEEF (0x01010101) explicitly rejected!
    pkt_atomic = wrap_atomic_beef(id_dep, make_beef_v2([bump_dep], [(1, tx_dep, 0)]))
    add(
        "bsv21-reject-atomic-beef",
        "bsv21_verify_packet",
        [pkt_atomic.hex(), "", view_dep, "", enc_policy(True)],
        "ERR:AtomicBeefForbidden",
        "BRC-176 explicitly rejects BRC-95 Atomic BEEF (0x01010101)",
    )

    # Fixture 20: Unanchored / synthetic DAG (NoAnchor in ChainView) rejected when require_trusted_spv=True!
    hdr_unanchored, _ = mine_header(b"\x00" * 32, id_dep, 1763000000)
    view_no_anchor = enc_chain_view(None, 100, [hdr_unanchored])
    add(
        "bsv21-reject-untrusted-spv-anchor",
        "bsv21_verify_packet",
        [pkt_dep.hex(), "", view_no_anchor, "", enc_policy(True)],
        "ERR:UntrustedSpvAnchor:GraphUntrustedAnchor",
        "BRC-176: self-consistent DAG with NoAnchor fails closed when trusted SPV is required",
    )

    # Fixture 21: Unmined coinbase with no BUMP fails BEEF validation -> BeefGraphInvalid
    pkt_structural = wrap_outpoint_beef(id_dep, 0, make_beef_v2([], [(0, tx_dep, None)]))
    add(
        "bsv21-reject-unmined-coinbase-no-bump",
        "bsv21_verify_packet",
        [pkt_structural.hex(), "", view_dep, "", enc_policy(True)],
        "ERR:BeefGraphInvalid",
        "BRC-62/176: unmined coinbase with no BUMP fails BEEF graph validation",
    )

    # Fixture 21b: Known-assumed (agreement-only, no BUMP) packet fails closed when trusted SPV is required!
    known_funding_txid = b"\x77" * 32
    tx_known_dep = make_tx(
        [(known_funding_txid, 0, b"\x51")],
        [(1, bsv21_json_script(b'{"p":"bsv-20","op":"deploy+mint","amt":"500"}'))],
    )
    id_known_dep = sha256d(tx_known_dep)
    pkt_known_dep = wrap_outpoint_beef(id_known_dep, 0, make_beef_v2([], [(2, known_funding_txid, None), (0, tx_known_dep, None)]))
    add(
        "bsv21-reject-known-assumed-spv-required",
        "bsv21_verify_packet",
        [pkt_known_dep.hex(), "", enc_chain_view(None, 0, []), known_funding_txid.hex(), enc_policy(True)],
        "ERR:UntrustedSpvAnchor:GraphKnownAssumed",
        "BRC-176: agreement-only (GraphKnownAssumed) packet fails closed when trusted SPV is required",
    )

    # Fixture 21c: Structural-only typed graph fails closed when trusted SPV is required!
    bag_dep_only = enc_bag([(0, id_dep, tx_dep)])
    add(
        "bsv21-reject-structural-typed-spv-required",
        "bsv21_verify_typed",
        [bag_dep_only, enc_outpoints([(id_dep, 0)]), (bytes([1, 1]) + struct.pack("<I", 1024)).hex()],
        "ERR:UntrustedSpvAnchor:GraphStructural",
        "BRC-176: synthetic GraphStructural bag fails closed when require_trusted_spv=True",
    )

    # Fixture 22: Forged BUMP / wrong Merkle root in header -> BeefGraphInvalid
    bad_hdr, bad_hid = mine_header(b"\x00" * 32, b"\x55" * 32, 1763000000)
    view_bad_root = enc_chain_view((100, bad_hid), 100, [bad_hdr])
    add(
        "bsv21-reject-forged-bump-root-mismatch",
        "bsv21_verify_packet",
        [pkt_dep.hex(), "", view_bad_root, "", enc_policy(True)],
        "ERR:BeefGraphInvalid",
        "BRC-176: BEEF BUMP whose root disagrees with anchored header fails at BeefValidate",
    )

    # Fixture 23: Missing ancestry via BRC-96 txid-only token parent -> MissingAncestry!
    # Deploy is only supplied as TxidOnlyV2 (even if in known_txids and require_trusted_spv=False!)
    # Per BRC-176 line 68: txid-only entry is NOT a transaction body -> hop cannot be proven!
    beef_txid_only_parent = make_beef_v2([], [(2, id_dep, None), (0, tx_split, None)])
    add(
        "bsv21-reject-txid-only-token-parent",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_split, 0, beef_txid_only_parent).hex(), "", enc_chain_view(None, 0, []), id_dep.hex(), enc_policy(False)],
        "ERR:MissingAncestry",
        "BRC-176 line 68: BRC-96 txid-only entry carries no body and cannot prove token lineage",
    )

    # Fixture 24: Missing parent in BEEF (split without deploy) -> BeefGraphInvalid (missing dependency in BEEF)
    beef_missing_parent = make_beef_v2([], [(0, tx_split, None)])
    add(
        "bsv21-reject-missing-parent-in-beef",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_split, 0, beef_missing_parent).hex(), "", enc_chain_view(None, 0, []), "", enc_policy(False)],
        "ERR:BeefGraphInvalid",
        "BRC-176/62: unmined transfer missing its parent fails BEEF graph validation",
    )

    # Fixture 25: Missing parent in mined tx (transfer mined in block, deploy omitted from bag!) -> MissingAncestry!
    bump_split_only, view_split_only = single_anchored_view(id_split, height=109, ts=1763000090)
    beef_mined_no_dep = make_beef_v2([bump_split_only], [(1, tx_split, 0)])
    add(
        "bsv21-reject-mined-transfer-missing-deploy-ancestry",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_split, 0, beef_mined_no_dep).hex(), "", view_split_only, "", enc_policy(True)],
        "ERR:MissingAncestry",
        "BRC-176: mined transfer whose deploy ancestor body is omitted fails with MissingAncestry",
    )

    # Fixture 26: Duplicate input within a transaction (spending deploy:0 twice!) -> BeefGraphInvalid in BEEF wire
    tx_dup_in = make_tx(
        [(id_dep, 0, b"\x51"), (id_dep, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": tid_str, "amt": "15000"}).encode()))],
    )
    id_dup_in = sha256d(tx_dup_in)
    beef_dup_in = make_beef_v2([bump_dep], [(1, tx_dep, 0), (0, tx_dup_in, None)])
    add(
        "bsv21-reject-duplicate-input-wire",
        "bsv21_verify_packet",
        [wrap_outpoint_beef(id_dup_in, 0, beef_dup_in).hex(), "", view_dep, "", enc_policy(True)],
        "ERR:BeefGraphInvalid",
        "BRC-62/176 duplicate input spending same outpoint twice rejected at BEEF graph check",
    )

    # Fixture 27: Duplicate input directly in verify_typed_graph -> DuplicateInput!
    bag_dup = enc_bag([(0, id_dep, tx_dep), (0, id_dup_in, tx_dup_in)])
    add(
        "bsv21-reject-duplicate-input-typed",
        "bsv21_verify_typed",
        [bag_dup, enc_outpoints([(id_dup_in, 0)]), (bytes([1, 0]) + struct.pack("<I", 1024)).hex()],
        "ERR:DuplicateInput",
        "Pure typed-graph verifier explicitly rejects duplicate inputs with DuplicateInput",
    )

    # Fixture 28: Cyclic proof graph (A spends B:0, B spends A:0) directly in verify_typed_graph -> CycleDetected!
    fake_id_a = b"\x11" * 32
    fake_id_b = b"\x22" * 32
    cyc_tid_str = disp_id(b"\x33" * 32, 0)
    tx_cyc_a = make_tx(
        [(fake_id_b, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": cyc_tid_str, "amt": "100"}).encode()))],
    )
    tx_cyc_b = make_tx(
        [(fake_id_a, 0, b"\x51")],
        [(1, bsv21_json_script(json.dumps({"p": "bsv-20", "op": "transfer", "id": cyc_tid_str, "amt": "100"}).encode()))],
    )
    bag_cyc = enc_bag([(0, fake_id_a, tx_cyc_a), (0, fake_id_b, tx_cyc_b)])
    add(
        "bsv21-reject-cyclic-proof-graph",
        "bsv21_verify_typed",
        [bag_cyc, enc_outpoints([(fake_id_a, 0)]), (bytes([1, 0]) + struct.pack("<I", 1024)).hex()],
        "ERR:CycleDetected",
        "BRC-176: cyclic ancestry graph re-entering active prove stack hard-fails with CycleDetected",
    )

    # Fixture 29: Resource limit (fuel exhausted on diamond merge with max_steps=2) -> ResourceLimit!
    add(
        "bsv21-reject-resource-limit-exhausted",
        "bsv21_verify_packet",
        [pkt_merge_subj.hex(), "", view_dep, "", enc_policy(True, max_steps=2)],
        "ERR:ResourceLimit",
        "BRC-176: tripped step budget fails closed with ResourceLimit",
    )

    # ==========================================================================
    # 6. Anti-indexer-trust boundary (never trust indexer "valid: true" claim!)
    # ==========================================================================

    # Fixture 30: Direct indexer claim saying valid=True without proof -> UnverifiedClaimRejected!
    claim_valid_no_proof = enc_claim(True, (id_dep, 0), (id_dep, 0), 10000)
    add(
        "bsv21-reject-indexer-claim-valid-true-no-proof",
        "bsv21_verify_claim",
        ["00", claim_valid_no_proof, "", "", "", ""],
        "ERR:UnverifiedClaimRejected",
        "Acceptance criterion: indexer claim with valid=true is NEVER accepted as a proof",
    )

    # Fixture 31: Indexer claim verified against real packet with MATCHING id & amount (even if indexer_says_valid=False!) -> OK!
    claim_match = enc_claim(False, (id_dep, 0), (id_dep, 0), 10000)
    add(
        "bsv21-claim-verified-against-packet-ok",
        "bsv21_verify_claim",
        ["01", claim_match, pkt_dep.hex(), view_dep, "", enc_policy(True)],
        f"OK:Outpoint:V2:GraphVerified:1:1:0:{fmt_subj(id_dep, 0, 'DeployMint', 10000, 'Json')}",
        "BRC-176: independent packet proof succeeds and matches script-decoded (id, amt)",
    )

    # Fixture 32: Indexer lies about amount (claims 99999 when verified script says 10000) -> UnverifiedClaimRejected!
    claim_lied_amt = enc_claim(True, (id_dep, 0), (id_dep, 0), 99999)
    add(
        "bsv21-reject-indexer-claim-amount-mismatch",
        "bsv21_verify_claim",
        ["01", claim_lied_amt, pkt_dep.hex(), view_dep, "", enc_policy(True)],
        "ERR:UnverifiedClaimRejected",
        "BRC-176: proven script-decoded amt (10000) rejects lying indexer claim (99999)",
    )

    # ==========================================================================
    # 7. Separate BRC-163 basket metadata layer
    # ==========================================================================

    # Fixture 33: Proven DeployMint with basket="BSV21" (case-folded), 1 sat, valid CI & tags -> BASKET_OK
    add(
        "bsv21-basket-valid-value-op-ok",
        "bsv21_validate_basket",
        [pkt_dep.hex(), "", view_dep, enc_policy(True), b"BSV21".hex(), enc_basket_meta(1, 128, ["id:" + tid_str, "sym:GOLD"])],
        f"BASKET_OK:bsv21:{id_dep.hex()}_0:{u64_parts(10000)}",
        "BRC-163 separate basket layer accepts proven value op with 1 sat and bounded metadata",
    )

    # Fixture 34: Proven DeployMint with 2 satoshis -> BasketIneligible
    add(
        "bsv21-basket-reject-two-sats",
        "bsv21_validate_basket",
        [pkt_dep.hex(), "", view_dep, enc_policy(True), b"bsv21".hex(), enc_basket_meta(2, 64, ["sym:GOLD"])],
        "ERR:BasketIneligible",
        "BRC-163 rejects non-1-sat output for bsv21 basket",
    )

    # Fixture 35: Proven DeployAuth in bsv21 basket -> BasketIneligible
    pkt_da = wrap_outpoint_beef(id_da, 0, make_beef_v2([bump_da], [(1, tx_da, 0)]))
    add(
        "bsv21-basket-reject-deploy-auth",
        "bsv21_validate_basket",
        [pkt_da.hex(), "", view_da, enc_policy(True), b"bsv21".hex(), enc_basket_meta(1, 64, ["sym:USDX"])],
        "ERR:BasketIneligible",
        "BRC-163 rejects authority output from bsv21 value basket",
    )

    # Fixture 36: Oversized customInstructions (1001 bytes > 1000) -> BasketIneligible
    add(
        "bsv21-basket-reject-oversized-ci",
        "bsv21_validate_basket",
        [pkt_dep.hex(), "", view_dep, enc_policy(True), b"bsv21".hex(), enc_basket_meta(1, 1001, ["sym:GOLD"])],
        "ERR:BasketIneligible",
        "BRC-163 rejects customInstructions > 1000 bytes",
    )

    # Fixture 37: Wrong basket name -> BasketIneligible
    add(
        "bsv21-basket-reject-wrong-name",
        "bsv21_validate_basket",
        [pkt_dep.hex(), "", view_dep, enc_policy(True), b"ordinals".hex(), enc_basket_meta(1, 64, ["sym:GOLD"])],
        "ERR:BasketIneligible",
        "BRC-163 rejects basket != bsv21",
    )

    # Fixture 38: Subject BEEF scope binding rejects caller requesting unrelated txid
    add(
        "bsv21-reject-subject-beef-scope-mismatch",
        "bsv21_verify_packet",
        [wrap_subject_beef(id_dep, make_beef_v2([bump_dep], [(1, tx_dep, 0)])).hex(), enc_outpoints([(b"\x99" * 32, 0)]), view_dep, "", enc_policy(True)],
        "ERR:MissingSubjectTx",
        "BRC-176: Subject BEEF rejects caller subject outpoint outside embedded txid scope",
    )

    return fixtures


def main() -> None:
    fixtures = build_fixtures()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with OUT_FILE.open("w", encoding="utf-8", newline="\n") as f:
        for row in fixtures:
            f.write(json.dumps(row, separators=(",", ":")) + "\n")
    print(f"Wrote {len(fixtures)} fixtures to {OUT_FILE}")


if __name__ == "__main__":
    main()
