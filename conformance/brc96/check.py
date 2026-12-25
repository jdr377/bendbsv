#!/usr/bin/env python3
"""End-to-end BRC-96 verification across Bend, CLI, C, JS, and bendbsv-wallet.

Verifies the pinned BRC-96 document hash (ReferenceRepos/BRCs/transactions/0096.md),
exercises offline CLI `cli/verify.mjs` (`op="beef" mode="graph"` on V2 `0200beef`
with & without `known`, forward-ref txid-only, prose-order format-01, multi-root,
bad format byte, and trailing byte), drives one shared independent Python BRC-96
oracle corpus through public C (`libbendbsv`, including OP 77
`bendbsv_verify_spv_with_known` & `bendbsv_session_verify_spv_with_known`) and
public JS (`@bendbsv/core` `verifySpvWithKnown`, `verifySpv`, `mergeBeef`),
exercises unmodified `bendbsv-wallet` building V2 BEEF, verifying agreed-parent
txid-only BEEF via BOTH raw-tx and compact-source-outputs caches, and upgrading
to full-SPV via `mergeBeef`, and proves that bypassing Bend's V2 trailing-byte or
known-assumed trust-tier decisions breaks named consumer checks.
"""
import argparse
import hashlib
import hmac
import json
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package, git, require  # noqa: E402

BRC96_PIN_PATH = ROOT / "ReferenceRepos/BRCs/transactions/0096.md"
BRC96_PIN_SHA256 = "a926b71552b4bb6f8bb95f0dabd7e21a445beaee7c1360edc9508e8d86944e79"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return sha256(sha256(b))


def ripemd160(msg: bytes) -> bytes:
    def rol(x, s):
        return ((x << s) | (x >> (32 - s))) & 0xFFFFFFFF

    def f(j, x, y, z):
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & ~z)
        return x ^ (y | (~z & 0xFFFFFFFF))

    r1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
          7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
          1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    r2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
          6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
          8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    s1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
          7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
          11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    s2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
          9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
          15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    k1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    bit_len = len(msg) * 8
    padded = msg + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += struct.pack("<Q", bit_len)

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for off in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[off:off + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (al + f(j, bl, cl, dl) + x[r1[j]] + k1[j // 16]) & 0xFFFFFFFF
            t = (rol(t, s1[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, t, bl, rol(cl, 10), dl
            t = (ar + f(79 - j, br, cr, dr) + x[r2[j]] + k2[j // 16]) & 0xFFFFFFFF
            t = (rol(t, s2[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, t, br, rol(cr, 10), dr
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h = [
            t,
            (h[2] + dl + er) & 0xFFFFFFFF,
            (h[3] + el + ar) & 0xFFFFFFFF,
            (h[4] + al + br) & 0xFFFFFFFF,
            (h[0] + bl + cr) & 0xFFFFFFFF,
        ]
    return struct.pack("<5I", *h)


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def scalar_mul(k: int, pt):
    k %= SECP_N
    acc, addend = None, pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def sec_compressed(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def rfc6979_k(priv: int, z_bytes: bytes) -> int:
    x = priv.to_bytes(32, "big")
    h1 = (int.from_bytes(z_bytes, "big") % SECP_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < SECP_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def ecdsa_sign_der_low_s(priv: int, digest32: bytes) -> bytes:
    z = int.from_bytes(digest32, "big")
    k = rfc6979_k(priv, digest32)
    r = scalar_mul(k, SECP_G)[0] % SECP_N
    s = (pow(k, SECP_N - 2, SECP_N) * (z + r * priv)) % SECP_N
    if s > SECP_N // 2:
        s = SECP_N - s
    body = der_int(r) + der_int(s)
    return bytes([0x30, len(body)]) + body


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def pushdata(b: bytes) -> bytes:
    assert len(b) < 76
    return bytes([len(b)]) + b


def p2pkh_lock(pub33: bytes) -> bytes:
    return b"\x76\xa9\x14" + hash160(pub33) + b"\x88\xac"


def serialize_tx(version: int, inputs, outputs, locktime: int) -> bytes:
    out = struct.pack("<I", version) + varint(len(inputs))
    for txid, vout, script, seq in inputs:
        out += txid + struct.pack("<I", vout) + varint(len(script)) + script + struct.pack("<I", seq)
    out += varint(len(outputs))
    for sats, script in outputs:
        out += struct.pack("<Q", sats) + varint(len(script)) + script
    return out + struct.pack("<I", locktime)


def bip143_sighash(version, inputs, outputs, locktime, idx, script_code, src_sats, sighash_type=0x41) -> bytes:
    prevouts = b"".join(txid + struct.pack("<I", vout) for txid, vout, _, _ in inputs)
    seqs = b"".join(struct.pack("<I", seq) for _, _, _, seq in inputs)
    outs = b"".join(struct.pack("<Q", sats) + varint(len(sc)) + sc for sats, sc in outputs)
    txid, vout, _, seq = inputs[idx]
    pre = (
        struct.pack("<I", version)
        + hash256(prevouts)
        + hash256(seqs)
        + txid + struct.pack("<I", vout)
        + varint(len(script_code)) + script_code
        + struct.pack("<Q", src_sats)
        + struct.pack("<I", seq)
        + hash256(outs)
        + struct.pack("<I", locktime)
        + struct.pack("<I", sighash_type)
    )
    return hash256(pre)


def sign_p2pkh_tx(privs, inputs_meta, outputs, locktime=0, version=2) -> bytes:
    if isinstance(privs, int):
        privs = [privs] * len(inputs_meta)
    base_inputs = [(txid, vout, b"", seq) for txid, vout, seq, _, _ in inputs_meta]
    signed_inputs = []
    for i, (txid, vout, seq, src_sats, src_lock) in enumerate(inputs_meta):
        priv = privs[i]
        pub = sec_compressed(scalar_mul(priv, SECP_G))
        digest = bip143_sighash(version, base_inputs, outputs, locktime, i, src_lock, src_sats, 0x41)
        sig = ecdsa_sign_der_low_s(priv, digest) + b"\x41"
        signed_inputs.append((txid, vout, pushdata(sig) + pushdata(pub), seq))
    return serialize_tx(version, signed_inputs, outputs, locktime)


def build_bump_1leaf(height: int, txid: bytes) -> bytes:
    return varint(height) + bytes([1, 1, 0, 2]) + txid


def build_bump_2leaf(height: int, txid_left: bytes, sibling_right: bytes) -> bytes:
    return varint(height) + bytes([1, 2, 0, 2]) + txid_left + bytes([1, 0]) + sibling_right


def encode_beef_v2(bumps: list, records: list) -> bytes:
    """BRC-96 V2 table-order encoder: 0200beef | nBUMPs | bumps | nTxs | records.
    Record forms: ('raw', raw_tx), ('bump', bump_idx, raw_tx), ('txid', txid32).
    """
    out = [bytes.fromhex("0200beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for rec in records:
        if rec[0] == "raw":
            out.append(b"\x00" + rec[1])
        elif rec[0] == "bump":
            out.append(b"\x01" + varint(rec[1]) + rec[2])
        elif rec[0] == "txid":
            out.append(b"\x02" + rec[1])
        else:
            raise ValueError(rec[0])
    return b"".join(out)


def encode_beef_v2_prose_fmt01(bumps: list, records: list) -> bytes:
    """Contradictory row-58 prose order (01 || rawTx || bumpIndex) — must reject."""
    out = [bytes.fromhex("0200beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for rec in records:
        if rec[0] == "raw":
            out.append(b"\x00" + rec[1])
        elif rec[0] == "bump":
            out.append(b"\x01" + rec[2] + varint(rec[1]))
        elif rec[0] == "txid":
            out.append(b"\x02" + rec[1])
    return b"".join(out)


def encode_atomic_beef(subject_txid: bytes, inner_beef: bytes) -> bytes:
    return bytes.fromhex("01010101") + subject_txid + inner_beef


def encode_source_outputs_payload(txid: bytes, outputs: list) -> bytes:
    parts = [txid, varint(len(outputs))]
    for sats, sc in outputs:
        parts.append(struct.pack("<Q", sats) + varint(len(sc)) + sc)
    return b"".join(parts)


def compact_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x7FFFFF
    return mant << (8 * (exp - 3)) if exp >= 3 else mant >> (8 * (3 - exp))


def mine_header(prev_hash: bytes, merkle_root: bytes, bits: int = 0x207FFFFF, timestamp: int = 1700000100) -> bytes:
    target = compact_target(bits)
    prefix = struct.pack("<I", 1) + prev_hash + merkle_root + struct.pack("<II", timestamp, bits)
    for nonce in range(1000000):
        hdr = prefix + struct.pack("<I", nonce)
        if int.from_bytes(hash256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("failed to mine synthetic PoW header")


def build_corpus():
    priv_a, priv_b = 0x22, 0x33
    pub_a = sec_compressed(scalar_mul(priv_a, SECP_G))
    pub_b = sec_compressed(scalar_mul(priv_b, SECP_G))
    lock_a, lock_b = p2pkh_lock(pub_a), p2pkh_lock(pub_b)

    parent_a_outs = [(10000, lock_a), (6000, lock_b)]
    parent_a = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x01", 0xFFFFFFFF)],
        parent_a_outs,
        0,
    )
    txid_a = hash256(parent_a)

    parent_b_outs = [(8000, lock_b)]
    parent_b = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x02", 0xFFFFFFFF)],
        parent_b_outs,
        0,
    )
    txid_b = hash256(parent_b)

    # Child C spending (txid_a, 0) [10000] -> 9500 to lock_b (fee 500)
    child_c = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])
    txid_c = hash256(child_c)

    # Mixed child AB spending BOTH mined (txid_a, 0) [10000] AND agreed (txid_b, 0) [8000] -> 17300 (fee 700)
    child_ab = sign_p2pkh_tx(
        [priv_a, priv_b],
        [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a), (txid_b, 0, 0xFFFFFFFF, 8000, lock_b)],
        [(17300, lock_a)],
    )
    txid_ab = hash256(child_ab)

    # Negative children spending agreed txid_a
    bad_sig_c = bytearray(child_c)
    bad_sig_c[55] ^= 0x01
    bad_sig_c = bytes(bad_sig_c)
    over_val_c = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(10001, lock_b)])
    oob_vout_c = sign_p2pkh_tx(priv_a, [(txid_a, 9, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])

    # BUMPs & PoW headers
    sib = hash256(b"brc-96-sibling-leaf")
    bump_a = build_bump_2leaf(1000, txid_a, sib)
    root_1000 = hash256(txid_a + sib)
    bump_b = build_bump_1leaf(1001, txid_b)
    root_1001 = txid_b

    hdr_1000 = mine_header(b"\x00" * 32, root_1000, bits=0x207FFFFF, timestamp=1700000100)
    id_1000 = hash256(hdr_1000)
    hdr_1001 = mine_header(id_1000, root_1001, bits=0x207FFFFF, timestamp=1700000200)
    id_1001 = hash256(hdr_1001)

    # Core BRC-96 V2 packages
    v2_full_2tx = encode_beef_v2([bump_a], [("bump", 0, parent_a), ("raw", child_c)])
    v2_multi_root = encode_beef_v2([bump_a, bump_b], [("bump", 0, parent_a), ("bump", 1, parent_b), ("raw", child_c)])
    v2_prose_fmt01 = encode_beef_v2_prose_fmt01([bump_a], [("bump", 0, parent_a), ("raw", child_c)])
    v2_mined_a_only = encode_beef_v2([bump_a], [("bump", 0, parent_a)])

    v2_txid_only_alone = encode_beef_v2([], [("txid", txid_a)])
    v2_txid_only_child = encode_beef_v2([], [("txid", txid_a), ("raw", child_c)])
    v2_txid_only_forward_ref = encode_beef_v2([], [("raw", child_c), ("txid", txid_a)])
    v2_omitted_parent = encode_beef_v2([], [("raw", child_c)])
    v2_txid_only_bad_sig = encode_beef_v2([], [("txid", txid_a), ("raw", bad_sig_c)])
    v2_txid_only_over_val = encode_beef_v2([], [("txid", txid_a), ("raw", over_val_c)])
    v2_txid_only_oob_vout = encode_beef_v2([], [("txid", txid_a), ("raw", oob_vout_c)])
    v2_mixed_mined_agreed = encode_beef_v2([bump_a], [("bump", 0, parent_a), ("txid", txid_b), ("raw", child_ab)])

    atomic_txid_only_child = encode_atomic_beef(txid_c, v2_txid_only_child)
    atomic_full_2tx = encode_atomic_beef(txid_c, v2_full_2tx)

    # Wire-malformed V2 packages
    v2_bad_version = bytes.fromhex("0300beef") + v2_full_2tx[4:]
    v2_bad_format_03 = encode_beef_v2([], [])[:-1] + b"\x01\x03" + txid_a
    v2_truncated_txid = encode_beef_v2([], [])[:-1] + b"\x01\x02" + txid_a[:31]
    v2_trailing_byte = v2_full_2tx + b"\x00"

    src_a_dict = {
        "txid_hex": txid_a.hex(),
        "outputs": [{"satoshis": s, "script_hex": sc.hex()} for s, sc in parent_a_outs],
    }
    src_b_dict = {
        "txid_hex": txid_b.hex(),
        "outputs": [{"satoshis": s, "script_hex": sc.hex()} for s, sc in parent_b_outs],
    }
    src_a_wire = encode_source_outputs_payload(txid_a, parent_a_outs)
    src_b_wire = encode_source_outputs_payload(txid_b, parent_b_outs)

    def spv_case(cid, mode, beef, hdrs, base_h, has_a, anc_h, anc_id, min_fee, want_txid, want_fee, status):
        return dict(
            id=cid, kind="spv", mode=mode, beef_hex=beef.hex(),
            headers_hex=[h.hex() for h in hdrs], base_h=base_h,
            has_anchor=has_a, anchor_h=anc_h, anchor_id_hex=anc_id.hex() if anc_id else "",
            min_fee=min_fee, want_txid_hex=want_txid.hex() if want_txid else "",
            want_fee=want_fee, status=status,
        )

    def known_case(cid, mode, beef, known_raw, known_srcs, known_c_pairs, hdrs, base_h, has_a, anc_h, anc_id, min_fee, want_tier, want_txid, want_fee, status):
        return dict(
            id=cid, kind="known", mode=mode, beef_hex=beef.hex(),
            known_raw_hex=[r.hex() for r in known_raw],
            known_sources=known_srcs,
            known_c_pairs=known_c_pairs,
            headers_hex=[h.hex() for h in hdrs], base_h=base_h,
            has_anchor=has_a, anchor_h=anc_h, anchor_id_hex=anc_id.hex() if anc_id else "",
            min_fee=min_fee, want_tier=want_tier,
            want_txid_hex=want_txid.hex() if want_txid else "",
            want_fee=want_fee, status=status,
        )

    rows = [
        # Strict OP_SPV checks on BRC-96 V2 (R001, R002, R003, R004, R008, R009)
        spv_case("v2-table-fmt01-valid", 0, v2_full_2tx, [hdr_1000], 1000, 1, 1000, id_1000, 0, txid_c, 500, 0),
        spv_case("v2-prose-fmt01-rejected", 0, v2_prose_fmt01, [hdr_1000], 1000, 1, 1000, id_1000, 0, None, 0, 9),
        spv_case("v2-multi-root-valid", 0, v2_multi_root, [hdr_1000, hdr_1001], 1000, 1, 1000, id_1000, 0, txid_c, 500, 0),
        spv_case("v2-bad-version-rejected", 0, v2_bad_version, [hdr_1000], 1000, 1, 1000, id_1000, 0, None, 0, 9),
        spv_case("v2-bad-format-03-rejected", 0, v2_bad_format_03, [hdr_1000], 1000, 1, 1000, id_1000, 0, None, 0, 9),
        spv_case("v2-truncated-txid-rejected", 0, v2_truncated_txid, [hdr_1000], 1000, 1, 1000, id_1000, 0, None, 0, 9),
        spv_case("v2-trailing-byte-rejected", 0, v2_trailing_byte, [hdr_1000], 1000, 1, 1000, id_1000, 0, None, 0, 9),
        spv_case("v2-strict-txid-only-rejected", 0, v2_txid_only_child, [hdr_1000], 1000, 1, 1000, id_1000, 0, None, 0, 16),

        # OP_SPV_KNOWN (77) agreed-parent SPV checks (R005, R006, R007, R008)
        known_case("known-txid-only-alone-raw", 0, v2_txid_only_alone, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, txid_a, 0, 0),
        known_case("known-child-by-raw-tx", 0, v2_txid_only_child, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, txid_c, 500, 0),
        known_case("known-child-by-compact-sources", 0, v2_txid_only_child, [], [src_a_dict],
                   [("1", src_a_wire.hex())], [], 0, 0, 0, None, 0, 1, txid_c, 500, 0),
        known_case("known-atomic-child-valid", 1, atomic_txid_only_child, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, txid_c, 500, 0),
        known_case("known-full-beef-tier-full", 0, v2_full_2tx, [], [],
                   [], [hdr_1000], 1000, 1, 1000, id_1000, 0, 0, txid_c, 500, 0),
        known_case("known-full-atomic-tier-full", 1, atomic_full_2tx, [], [],
                   [], [hdr_1000], 1000, 1, 1000, id_1000, 0, 0, txid_c, 500, 0),
        known_case("known-mixed-mined-agreed-valid", 0, v2_mixed_mined_agreed, [], [src_b_dict],
                   [("1", src_b_wire.hex())], [hdr_1000], 1000, 1, 1000, id_1000, 0, 1, txid_ab, 700, 0),
        known_case("known-mixed-untrusted-anchor-rejected", 0, v2_mixed_mined_agreed, [], [src_b_dict],
                   [("1", src_b_wire.hex())], [hdr_1000], 1000, 0, 0, None, 0, 1, None, 0, 10),
        known_case("known-unknown-txid-rejected", 0, v2_txid_only_child, [parent_b], [],
                   [("0", parent_b.hex())], [], 0, 0, 0, None, 0, 1, None, 0, 16),
        known_case("known-empty-agreed-rejected", 0, v2_txid_only_child, [], [],
                   [], [], 0, 0, 0, None, 0, 1, None, 0, 16),
        known_case("known-forward-ref-txid-only-rejected", 0, v2_txid_only_forward_ref, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, None, 0, 16),
        known_case("known-omitted-txid-only-rejected", 0, v2_omitted_parent, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, None, 0, 16),
        known_case("known-child-bad-sig-rejected", 0, v2_txid_only_bad_sig, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, None, 0, 15),
        known_case("known-child-over-value-rejected", 0, v2_txid_only_over_val, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, None, 0, 9),
        known_case("known-child-fee-below-policy-rejected", 0, v2_txid_only_child, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 501, 1, None, 0, 18),
        known_case("known-child-oob-vout-rejected", 0, v2_txid_only_oob_vout, [parent_a], [],
                   [("0", parent_a.hex())], [], 0, 0, 0, None, 0, 1, None, 0, 9),
        known_case("known-malformed-raw-rejected", 0, v2_txid_only_child, [b"\x01\x02"], [],
                   [("0", "0102")], [], 0, 0, 0, None, 0, 1, None, 0, 29),

        # Merge upgrade of txid-only V2 BEEF -> full BUMP-anchored V2 BEEF
        dict(
            id="v2-merge-upgrade-txid-only", kind="merge",
            left_hex=v2_txid_only_child.hex(), right_hex=v2_mined_a_only.hex(),
            headers_hex=[hdr_1000.hex()], base_h=1000, anchor_id_hex=id_1000.hex(),
            min_fee=0, want_txid_hex=txid_c.hex(), want_fee=500, status=0,
        ),
    ]

    cli_v = dict(
        v2_full_2tx=v2_full_2tx,
        v2_multi_root=v2_multi_root,
        v2_prose_fmt01=v2_prose_fmt01,
        v2_txid_only_child=v2_txid_only_child,
        v2_txid_only_forward_ref=v2_txid_only_forward_ref,
        v2_bad_format_03=v2_bad_format_03,
        v2_trailing_byte=v2_trailing_byte,
        txid_a=txid_a,
        txid_c=txid_c,
        hdr_1000=hdr_1000,
        id_1000=id_1000,
        hdr_1001=hdr_1001,
        id_1001=id_1001,
    )
    wallet_fixture = dict(
        parent_raw_hex=parent_a.hex(),
        bump_a_hex=bump_a.hex(),
        child_raw_hex=child_c.hex(),
        header_1000_hex=hdr_1000.hex(),
    )
    return rows, cli_v, wallet_fixture


def run_cli_checks(cli_v):
    cli_core = str(ROOT / ".scratch/cli_core_brc96.mjs")
    r_emit = subprocess.run(
        ["bend", "cli/verify_core.bend", "-o", cli_core],
        cwd=ROOT, capture_output=True, text=True,
    )
    require(r_emit.returncode == 0, "emit cli_core_brc96.mjs failed:\n" + r_emit.stderr)

    h1000_le = struct.pack("<Q", 1000).hex()
    view_ok = {
        "anchor": {"height_le_hex": h1000_le, "id_hex": cli_v["id_1000"].hex()},
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000"].hex(), cli_v["hdr_1001"].hex()],
    }
    cli_reqs = [
        ({"id": "cli-v2-table-fmt01-ok", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_full_2tx"].hex(), "view": view_ok},
         ("valid", "beef-graph", "")),
        ({"id": "cli-v2-multi-root-ok", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_multi_root"].hex(), "view": view_ok},
         ("valid", "beef-graph", "")),
        ({"id": "cli-v2-prose-fmt01-reject", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_prose_fmt01"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "beef-parse")),
        ({"id": "cli-v2-txid-only-no-known", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_txid_only_child"].hex(), "view": view_ok},
         ("missing-dependency", "beef-graph", "MissingDependency")),
        ({"id": "cli-v2-txid-only-with-known", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_txid_only_child"].hex(), "view": view_ok,
          "known": {"txids_hex": [cli_v["txid_a"].hex()]}},
         ("missing-context", "beef-graph", "known-assumed")),
        ({"id": "cli-v2-txid-only-forward-ref", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_txid_only_forward_ref"].hex(), "view": view_ok,
          "known": {"txids_hex": [cli_v["txid_a"].hex()]}},
         ("missing-dependency", "beef-graph", "MissingDependency")),
        ({"id": "cli-v2-bad-format-03", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_bad_format_03"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "beef-parse")),
        ({"id": "cli-v2-trailing-byte", "op": "beef", "mode": "graph",
          "beef_hex": cli_v["v2_trailing_byte"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "beef-parse")),
        ({"id": "cli-v2-spv-spend-ok", "op": "spv-spend", "mode": "beef", "profile": "generic-package",
          "beef_hex": cli_v["v2_full_2tx"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("valid", "spv-package", cli_v["txid_c"].hex())),
        ({"id": "cli-v2-spv-spend-txid-only-reject", "op": "spv-spend", "mode": "beef", "profile": "generic-package",
          "beef_hex": cli_v["v2_txid_only_child"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("missing-dependency", "spv-package", "MissingParentOutput")),
    ]
    ndjson = "\n".join(json.dumps(r) for r, _ in cli_reqs) + "\n"
    r_cli = subprocess.run(
        ["node", "cli/verify.mjs", "--core", cli_core, "--stdin"],
        cwd=ROOT, input=ndjson, text=True, capture_output=True,
    )
    require(r_cli.returncode == 0, "cli/verify.mjs failed:\n" + r_cli.stderr + r_cli.stdout[-800:])
    got_lines = [json.loads(l) for l in r_cli.stdout.splitlines() if l.strip()]
    require(len(got_lines) == len(cli_reqs), f"CLI count mismatch {len(got_lines)} != {len(cli_reqs)}")
    for (req, want), got in zip(cli_reqs, got_lines):
        actual = (got["outcome"], got["scope"], got["detail"])
        require(got["id"] == req["id"] and actual == want, f"CLI {req['id']}: got {actual} want {want}")
    print(f"CLI_BRC96_OK count={len(cli_reqs)} ops=beef-graph,spv-spend", flush=True)


def c_line(r):
    k = r["kind"]
    if k == "spv":
        hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "spv", r["mode"], r["beef_hex"], hdrs, r["base_h"], r["has_anchor"],
            r["anchor_h"], r["anchor_id_hex"] or "-", r["min_fee"],
            r["want_txid_hex"] or "-", r["want_fee"], r["status"],
        )) + "\n"
    if k == "known":
        kcsv = ",".join(f"{kind}:{hx}" for kind, hx in r["known_c_pairs"]) if r["known_c_pairs"] else "-"
        hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "known", r["mode"], r["beef_hex"], kcsv, hdrs, r["base_h"], r["has_anchor"],
            r["anchor_h"], r["anchor_id_hex"] or "-", r["min_fee"], r["want_tier"],
            r["want_txid_hex"] or "-", r["want_fee"], r["status"],
        )) + "\n"
    if k == "merge":
        hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "merge", r["left_hex"], r["right_hex"], hdrs, r["base_h"],
            r["anchor_id_hex"] or "-", r["min_fee"], r["want_txid_hex"] or "-",
            r["want_fee"], r["status"],
        )) + "\n"
    raise ValueError(f"unknown kind {k}")


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC96_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC96_PIN_SHA256 in pin_hashes, f"BRC-96 pin mismatch: {pin_hashes}")
    print("PASS pin-0096", BRC96_PIN_SHA256, flush=True)

    rows, cli_v, wallet_fixture = build_corpus()
    run_cli_checks(cli_v)

    wallet_rev = git(wallet_dir, "rev-parse", "HEAD")
    print("Unmodified wallet archive source", wallet_rev, flush=True)

    archive = work / "wallet.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", archive, wallet_rev,
                    "src", "test", "native-c", "extension", "package.json", "index.mjs", "browser.mjs"],
                   cwd=wallet_dir, check=True)
    with tarfile.open(archive) as tf:
        require(all(m.isfile() or m.isdir() for m in tf), "unexpected archive links")
        tf.extractall(work, filter="data")
    copy_package(build, manifest, work / "node_modules/@bendbsv/core")

    native = build / "c"
    exe = work / "caller"
    workers = [native / "libexec" / name for name in ("bendbsv-worker", "bendbsv-wallet-worker")]
    lib = native / "lib/libbendbsv.a"
    for f in [lib, *workers, native / "include/bendbsv.h"]:
        require(hashlib.sha256(f.read_bytes()).hexdigest() == manifest["artifacts"][str(f.relative_to(build))], str(f))
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", native / "include",
                    HERE / "caller.c", lib, "-pthread", "-o", exe], check=True)
    shutil.copyfile(HERE / "client.mjs", work / "client.mjs")

    expected_c_ids = ["PASS " + r["id"] for r in rows]
    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(c_proc.stdout.splitlines()[-1], flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows, walletFixture=wallet_fixture)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC96_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (swap forward-ref for valid txid-only -> fails at known-forward-ref-txid-only-rejected)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "known-forward-ref-txid-only-rejected")
    target["beef_hex"] = cli_v["v2_txid_only_child"].hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL known-forward-ref-txid-only-rejected line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-brc96-forward-ref", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable consumer_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/consumer_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's V2 trailing-byte check -> client.mjs fails on v2-trailing-byte-rejected
        m_trail = re.search(
            r'(function \$______pkgs_transactions_beef_wire_done_beef_v2\([^)]*\)\s*\{\s*if \()(_is_nil_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_trail is not None, "missing done_beef_v2 anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_trail.start(2)] + "true" + orig_core[m_trail.end(2):],
            encoding="utf8",
        )
        js_ctrl_trail = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_trail.returncode == 1 and "v2-trailing-byte-rejected" in js_ctrl_trail.stderr,
                "Bend bypass trailing control failed: " + js_ctrl_trail.stderr[-600:])
        print("PASS control-bend-bypass-v2-trailing", flush=True)

        # 4b. Bypass Bend's KnownAssumedSpv trust-tier distinction -> client.mjs fails on known-txid-only-alone-raw
        m_tier = re.search(
            r'(function \$______pkgs_merkle_spv_package_package_known_result_wrap\([^)]*\)\s*\{\s*if \()(!?_assumed_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_tier is not None, "missing package_known_result_wrap anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_tier.start(2)] + "true" + orig_core[m_tier.end(2):],
            encoding="utf8",
        )
        js_ctrl_tier = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_tier.returncode == 1 and "known-txid-only-alone-raw" in js_ctrl_tier.stderr,
                "Bend bypass trust-tier control failed: " + js_ctrl_tier.stderr[-600:])
        print("PASS control-bend-bypass-known-tier", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC96_OK cases={len(rows)} op77=yes lanes=Bend,CLI,C,JS wallet={wallet_rev[:7]} controls=c-forward-ref,bend-bypass-v2-trailing,bend-bypass-known-tier")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc96-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
