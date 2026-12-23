#!/usr/bin/env python3
"""End-to-end BRC-67 Simplified Payment Verification across compiled Bend, CLI, C, JS and bendbsv-wallet.

Verifies the pinned BRC-67 document hash, runs the compiled Bend `spv-package`
conformance suite, exercises offline CLI `cli/verify.mjs` (`op="spv-spend"`
across `brc67-receipt`, `brc9-payment`, and `generic-package`), drives one
shared independent Python BRC-67 oracle corpus covering all four BRC-67 steps
(Script evaluation incl. non-signature Scripts & 2nd-input bad-sig & work
budget, strict positive subject fee vs ancestor fee & policy floor, BUMP/PoW
Merkle ancestry incl. 4-tx offline chain & strict mined-subject refusal, default
and custom nLocktime/nSequence PaymentTerms + finality cutoff, and the
verifyReceipt vs verifyPayment boundary) through public C (`libbendbsv`) and
public JS (`@bendbsv/core`), exercises unmodified `bendbsv-wallet`, and proves
that bypassing Bend's positive-fee or locktime-terms decisions breaks named
consumer checks.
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

BRC67_PIN_PATH = ROOT / "ReferenceRepos/BRCs/transactions/0067.md"
BRC67_PIN_SHA256 = "2cb62d70c5e63b16ffad2f97b00597e2856a6c4d9355d4d543948be8dd88f232"

# --- Pure-Python independent cryptographic & wire primitives ---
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
    padded = msg + b"\x80" + b"\x00" * ((56 - (len(msg) + 1) % 64) % 64) + struct.pack("<Q", bit_len)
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
    v, k = b"\x01" * 32, b"\x00" * 32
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


def sign_p2pkh_tx_multi(inputs_meta, outputs, locktime=0, version=2) -> bytes:
    base_inputs = [(txid, vout, b"", seq) for _, txid, vout, seq, _, _ in inputs_meta]
    signed_inputs = []
    for i, (priv, txid, vout, seq, src_sats, src_lock) in enumerate(inputs_meta):
        pub = sec_compressed(scalar_mul(priv, SECP_G))
        digest = bip143_sighash(version, base_inputs, outputs, locktime, i, src_lock, src_sats, 0x41)
        sig = ecdsa_sign_der_low_s(priv, digest) + b"\x41"
        signed_inputs.append((txid, vout, pushdata(sig) + pushdata(pub), seq))
    return serialize_tx(version, signed_inputs, outputs, locktime)


def build_bump_2leaf(height: int, txid_left: bytes, sibling_right: bytes) -> bytes:
    return varint(height) + bytes([1, 2, 0, 2]) + txid_left + bytes([1, 0]) + sibling_right


def encode_beef_v1(bumps: list, records: list) -> bytes:
    out = [bytes.fromhex("0100beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for raw_tx, bump_idx in records:
        out.append(raw_tx)
        out.append(b"\x00" if bump_idx is None else b"\x01" + varint(bump_idx))
    return b"".join(out)


def encode_beef_v2(bumps: list, records: list) -> bytes:
    out = [bytes.fromhex("0200beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for fmt, payload, bump_idx in records:
        if fmt == 0:
            out.append(b"\x00" + payload)
        elif fmt == 1:
            out.append(b"\x01" + varint(bump_idx) + payload)
        elif fmt == 2:
            out.append(b"\x02" + payload)
    return b"".join(out)


def wrap_atomic(subject_txid: bytes, inner_beef: bytes) -> bytes:
    return b"\x01\x01\x01\x01" + subject_txid + inner_beef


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
    raise RuntimeError("failed to mine header")


def build_corpus():
    require(ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "ripemd160 self-check")

    priv_a, priv_b, priv_other = 0x22, 0x33, 0x44
    pub_a = sec_compressed(scalar_mul(priv_a, SECP_G))
    pub_b = sec_compressed(scalar_mul(priv_b, SECP_G))
    pub_other = sec_compressed(scalar_mul(priv_other, SECP_G))
    lock_a, lock_b, lock_other = p2pkh_lock(pub_a), p2pkh_lock(pub_b), p2pkh_lock(pub_other)

    # Non-signature puzzle lock: OP_ADD OP_5 OP_EQUAL (unlocked by OP_2 OP_3 -> true; OP_2 OP_2 -> false)
    puzzle_lock = bytes([0x93, 0x55, 0x87])

    # Mined parent A (block 1000):
    #   vout 0: 10000 lock_a
    #   vout 1:  6000 lock_b
    #   vout 2:  1000 puzzle_lock (non-signature Script test for BRC-67 line 28!)
    parent_a = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x01", 0xFFFFFFFF)],
        [(10000, lock_a), (6000, lock_b), (1000, puzzle_lock)],
        0,
    )
    txid_a = hash256(parent_a)

    # Standard 2-tx P2PKH spend (fee 500, default locktime=0, seq=0xFFFFFFFF)
    child_c = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])
    txid_c = hash256(child_c)

    # Non-signature Script spends (BRC-67 Step 1 line 28)
    nonsig_ok = serialize_tx(2, [(txid_a, 2, bytes([0x52, 0x53]), 0xFFFFFFFF)], [(900, lock_b)], 0)
    txid_nonsig_ok = hash256(nonsig_ok)
    nonsig_bad = serialize_tx(2, [(txid_a, 2, bytes([0x52, 0x52]), 0xFFFFFFFF)], [(900, lock_b)], 0)
    txid_nonsig_bad = hash256(nonsig_bad)

    # 2-input P2PKH spend (both valid vs 2nd input bad signature!)
    two_in_ok = sign_p2pkh_tx_multi(
        [(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a), (priv_b, txid_a, 1, 0xFFFFFFFF, 6000, lock_b)],
        [(15400, lock_b)],
    )
    txid_two_in_ok = hash256(two_in_ok)
    two_in_bad2 = bytearray(two_in_ok)
    # Flip a signature byte inside input 1 (near the 2nd input's DER sig)
    two_in_bad2[-65] ^= 0x01
    two_in_bad2 = bytes(two_in_bad2)
    txid_two_in_bad2 = hash256(two_in_bad2)

    # Step 2 fee boundaries: 1-sat fee, 0-sat fee, positive ancestor + 0-sat subject, over-value
    one_sat_tx = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9999, lock_b)])
    txid_one_sat = hash256(one_sat_tx)
    zero_fee_tx = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(10000, lock_b)])
    txid_zero_fee = hash256(zero_fee_tx)
    zero_after_anc = sign_p2pkh_tx_multi([(priv_b, txid_c, 0, 0xFFFFFFFF, 9500, lock_b)], [(9500, lock_a)])
    txid_zero_after_anc = hash256(zero_after_anc)
    over_val_tx = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(10001, lock_b)])
    txid_over_val = hash256(over_val_tx)

    # Step 3 offline 4-tx chain: parent_a (mined) -> child_c -> hop2 -> hop3
    hop2 = sign_p2pkh_tx_multi([(priv_b, txid_c, 0, 0xFFFFFFFF, 9500, lock_b)], [(9200, lock_a)])
    txid_hop2 = hash256(hop2)
    hop3 = sign_p2pkh_tx_multi([(priv_a, txid_hop2, 0, 0xFFFFFFFF, 9200, lock_a)], [(9000, lock_b)])
    txid_hop3 = hash256(hop3)

    # Step 4 nLocktime & nSequence terms + finality
    tx_lt500_final = sign_p2pkh_tx_multi(
        [(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)], locktime=500,
    )
    txid_lt500_final = hash256(tx_lt500_final)
    tx_lt500_nonfinal = sign_p2pkh_tx_multi(
        [(priv_a, txid_a, 0, 0xFFFFFFFE, 10000, lock_a)], [(9500, lock_b)], locktime=500,
    )
    txid_lt500_nonfinal = hash256(tx_lt500_nonfinal)
    tx_2in_nonfinal2 = sign_p2pkh_tx_multi(
        [(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a), (priv_b, txid_a, 1, 0xFFFFFFFE, 6000, lock_b)],
        [(15400, lock_b)],
        locktime=0,
    )
    txid_2in_nonfinal2 = hash256(tx_2in_nonfinal2)

    # Receipt vs Payment boundary: valid tx paying lock_other
    tx_other = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_other)])
    txid_other = hash256(tx_other)

    # BUMP & PoW headers
    sib = hash256(b"brc-67-sibling")
    bump_a = build_bump_2leaf(1000, txid_a, sib)
    root_1000 = hash256(txid_a + sib)
    bump_forged = build_bump_2leaf(1000, txid_a, hash256(b"wrong-sibling"))

    hdr_1000 = mine_header(b"\x00" * 32, root_1000, bits=0x207FFFFF, timestamp=1700000100)
    id_1000 = hash256(hdr_1000)
    hdr_1000_nopow = struct.pack("<I", 1) + b"\x00" * 32 + root_1000 + struct.pack("<III", 1700000100, 0x1D00FFFF, 0)
    id_1000_nopow = hash256(hdr_1000_nopow)
    hdr_1000_wrongroot = mine_header(b"\x00" * 32, hash256(b"wrong-root"), bits=0x207FFFFF, timestamp=1700000100)
    id_1000_wrongroot = hash256(hdr_1000_wrongroot)

    def at2(sub_tx, sub_id):
        return wrap_atomic(sub_id, encode_beef_v2([bump_a], [(1, parent_a, 0), (0, sub_tx, None)]))

    v1_2tx = encode_beef_v1([bump_a], [(parent_a, 0), (child_c, None)])
    at_c = at2(child_c, txid_c)
    at_nonsig_ok = at2(nonsig_ok, txid_nonsig_ok)
    at_nonsig_bad = at2(nonsig_bad, txid_nonsig_bad)
    at_2in_ok = at2(two_in_ok, txid_two_in_ok)
    at_2in_bad2 = at2(two_in_bad2, txid_two_in_bad2)
    at_one_sat = at2(one_sat_tx, txid_one_sat)
    at_zero_fee = at2(zero_fee_tx, txid_zero_fee)
    at_zero_after_anc = wrap_atomic(
        txid_zero_after_anc,
        encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_c, None), (0, zero_after_anc, None)]),
    )
    at_over_val = at2(over_val_tx, txid_over_val)
    at_4tx_chain = wrap_atomic(
        txid_hop3,
        encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_c, None), (0, hop2, None), (0, hop3, None)]),
    )
    at_4tx_missing_hop = wrap_atomic(
        txid_hop3,
        encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_c, None), (0, hop3, None)]),
    )
    at_mined_only = wrap_atomic(txid_a, encode_beef_v2([bump_a], [(1, parent_a, 0)]))
    at_forged_bump = wrap_atomic(txid_c, encode_beef_v2([bump_forged], [(1, parent_a, 0), (0, child_c, None)]))
    at_txid_only = wrap_atomic(txid_c, encode_beef_v2([], [(2, txid_a, None), (0, child_c, None)]))
    at_lt500_final = at2(tx_lt500_final, txid_lt500_final)
    at_lt500_nonfinal = at2(tx_lt500_nonfinal, txid_lt500_nonfinal)
    at_2in_nonfinal2 = at2(tx_2in_nonfinal2, txid_2in_nonfinal2)
    at_other = at2(tx_other, txid_other)

    hdrs_ok = [hdr_1000.hex()]
    rows = []

    def add(cid, kind, mode, pkg, hdrs=hdrs_ok, base_h=1000, has_anchor=1, anchor_h=1000,
            anchor_id=id_1000, script_work=600, min_fee=0, has_fin=0, fin_h=0, fin_mtp=0,
            locktime=0, sequences=None, expected_outputs=None, want_txid=b"", want_fee=0, status=0):
        rows.append(dict(
            id=cid, kind=kind, mode=mode, pkg_hex=pkg.hex(), headers_hex=hdrs,
            base_h=base_h, has_anchor=has_anchor, anchor_h=anchor_h,
            anchor_id_hex=anchor_id.hex() if has_anchor else "",
            script_work=script_work, min_fee=min_fee,
            has_fin=has_fin, fin_h=fin_h, fin_mtp=fin_mtp,
            locktime=locktime, sequences=sequences,
            expected_outputs=expected_outputs or [],
            want_txid_hex=want_txid.hex(), want_fee=want_fee, status=status,
        ))

    # Step 1: Script evaluation (P2PKH, non-signature truthy/false, 2-input 2nd-bad-sig, work budget)
    add("rcpt-atomic-ok", "receipt", "atomic", at_c, want_txid=txid_c, want_fee=500, status=0)
    add("rcpt-beef-v1-ok", "receipt", "beef", v1_2tx, want_txid=txid_c, want_fee=500, status=0)
    add("rcpt-non-sig-script-ok", "receipt", "atomic", at_nonsig_ok, want_txid=txid_nonsig_ok, want_fee=100, status=0)
    add("rcpt-non-sig-script-false-reject", "receipt", "atomic", at_nonsig_bad, status=15)
    add("rcpt-2in-ok", "receipt", "atomic", at_2in_ok, want_txid=txid_two_in_ok, want_fee=600, status=0)
    add("rcpt-2in-second-bad-sig", "receipt", "atomic", at_2in_bad2, status=15)
    add("rcpt-budget-exceeded", "receipt", "atomic", at_c, script_work=2, status=17)

    # Step 2: Strict positive subject fee & policy floor
    add("rcpt-one-sat-fee-ok", "receipt", "atomic", at_one_sat, want_txid=txid_one_sat, want_fee=1, status=0)
    add("rcpt-zero-fee-reject", "receipt", "atomic", at_zero_fee, status=13)
    add("rcpt-pos-ancestor-zero-subject-reject", "receipt", "atomic", at_zero_after_anc, status=13)
    add("rcpt-over-value-reject", "receipt", "atomic", at_over_val, status=9)
    add("rcpt-fee-below-policy-reject", "receipt", "atomic", at_c, min_fee=600, status=18)

    # Step 3: Merkle path, offline chain, mined-subject strict rejection, header/anchor controls
    add("rcpt-offline-4tx-chain-ok", "receipt", "atomic", at_4tx_chain, want_txid=txid_hop3, want_fee=200, status=0)
    add("rcpt-offline-missing-hop-reject", "receipt", "atomic", at_4tx_missing_hop, status=16)
    add("rcpt-mined-subject-strict-reject", "receipt", "atomic", at_mined_only, status=12)
    add("rcpt-untrusted-anchor-reject", "receipt", "atomic", at_c, has_anchor=0, anchor_h=0, anchor_id=b"", status=10)
    add("rcpt-nopow-header-reject", "receipt", "atomic", at_c, hdrs=[hdr_1000_nopow.hex()], anchor_id=id_1000_nopow, status=9)
    add("rcpt-wrong-root-reject", "receipt", "atomic", at_c, hdrs=[hdr_1000_wrongroot.hex()], anchor_id=id_1000_wrongroot, status=9)
    add("rcpt-forged-bump-reject", "receipt", "atomic", at_forged_bump, status=9)
    add("rcpt-txid-only-parent-reject", "receipt", "atomic", at_txid_only, status=16)

    # Step 4: nLocktime & nSequence terms + finality context
    add("rcpt-terms-wrong-locktime-reject", "receipt", "atomic", at_lt500_final, status=14)
    add("rcpt-terms-wrong-later-seq-reject", "receipt", "atomic", at_2in_nonfinal2, status=14)
    add("rcpt-terms-custom-nonfinal-ok", "receipt", "atomic", at_lt500_nonfinal,
        has_fin=1, fin_h=501, fin_mtp=1700000100, locktime=500, sequences=[0xFFFFFFFE],
        want_txid=txid_lt500_nonfinal, want_fee=500, status=0)
    add("rcpt-terms-nonfinal-missing-ctx-reject", "receipt", "atomic", at_lt500_nonfinal,
        locktime=500, sequences=[0xFFFFFFFE], status=11)
    add("rcpt-terms-nonfinal-future-height-reject", "receipt", "atomic", at_lt500_nonfinal,
        has_fin=1, fin_h=500, fin_mtp=1700000100, locktime=500, sequences=[0xFFFFFFFE], status=9)
    add("rcpt-terms-seq-count-mismatch-reject", "receipt", "atomic", at_c,
        locktime=0, sequences=[0xFFFFFFFF, 0xFFFFFFFF], status=14)

    # Receipt vs Payment boundary (R013 / BRC-9 step 12)
    add("rcpt-wrong-recipient-accepted-by-receipt", "receipt", "atomic", at_other,
        want_txid=txid_other, want_fee=500, status=0)
    add("pay-exact-ok", "payment", "atomic", at_c,
        expected_outputs=[dict(satoshis=9500, script_hex=lock_b.hex())],
        want_txid=txid_c, want_fee=500, status=0)
    add("pay-wrong-script-reject", "payment", "atomic", at_other,
        expected_outputs=[dict(satoshis=9500, script_hex=lock_b.hex())], status=40)
    add("pay-short-amount-reject", "payment", "atomic", at_c,
        expected_outputs=[dict(satoshis=9501, script_hex=lock_b.hex())], status=41)
    add("pay-distinct-outputs-reject", "payment", "atomic", at_c,
        expected_outputs=[
            dict(satoshis=9500, script_hex=lock_b.hex()),
            dict(satoshis=9500, script_hex=lock_b.hex()),
        ], status=40)

    require(len(rows) == len({r["id"] for r in rows}), "unique case IDs")
    cli_v = dict(
        at_c=at_c, v1_2tx=v1_2tx, at_nonsig_ok=at_nonsig_ok, at_nonsig_bad=at_nonsig_bad,
        at_2in_bad2=at_2in_bad2, at_one_sat=at_one_sat, at_zero_fee=at_zero_fee,
        at_zero_after_anc=at_zero_after_anc, at_4tx_chain=at_4tx_chain,
        at_mined_only=at_mined_only, at_lt500_final=at_lt500_final,
        at_lt500_nonfinal=at_lt500_nonfinal, at_2in_nonfinal2=at_2in_nonfinal2,
        at_other=at_other,
        txid_c=txid_c, txid_nonsig_ok=txid_nonsig_ok, txid_one_sat=txid_one_sat,
        txid_hop3=txid_hop3, txid_lt500_nonfinal=txid_lt500_nonfinal,
        lock_b=lock_b, hdr_1000=hdr_1000, id_1000=id_1000,
    )
    wallet_fixture = dict(
        parent_raw_hex=parent_a.hex(),
        bump_a_hex=bump_a.hex(),
        child_raw_hex=child_c.hex(),
        txid_c_hex=txid_c.hex(),
        lock_a_hex=lock_a.hex(),
        lock_b_hex=lock_b.hex(),
        header_1000_hex=hdr_1000.hex(),
    )
    return rows, cli_v, wallet_fixture


def run_compiled_bend_and_cli(cli_v, work):
    # 1. Retained compiled Bend spv-package conformance suite (+ altered-expectation control)
    prep_spv = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "conformance/spv_package_runner.bend"],
        cwd=ROOT, text=True,
    )
    spv_art = json.loads(prep_spv)["artifact"]
    spv_fix = ROOT / "conformance/fixtures/spv-package/fixtures.jsonl"
    spv_rows = [json.loads(l) for l in spv_fix.read_text(encoding="utf8").splitlines() if l.strip()]
    spv_ids = [r["id"] for r in spv_rows]
    r_spv = subprocess.run(
        ["node", "conformance/spv_package_driver.mjs", spv_art, str(spv_fix)],
        cwd=ROOT, text=True, capture_output=True,
    )
    require(r_spv.returncode == 0 and re.search(r"(?m)^RESULT ok\r?$", r_spv.stdout),
            "spv-package driver failed:\n" + r_spv.stdout[-1200:] + r_spv.stderr[-600:])
    got_spv_ids = re.findall(r"(?m)^PASS (\S+)\r?$", r_spv.stdout)
    require(got_spv_ids == spv_ids, f"spv-package ID mismatch: {len(got_spv_ids)} != {len(spv_ids)}")

    ctrl_row = json.loads(json.dumps(next(r for r in spv_rows if r["id"] == "spv-single-signed-beef")))
    ctrl_row["expected"]["total_fee"] = "2"
    ctrl_file = work / "spv-altered.jsonl"
    ctrl_file.write_text(json.dumps(ctrl_row) + "\n", encoding="utf8")
    r_ctrl = subprocess.run(
        ["node", "conformance/spv_package_driver.mjs", spv_art, str(ctrl_file)],
        cwd=ROOT, text=True, capture_output=True,
    )
    ctrl_fails = re.findall(r"(?m)^FAIL (\S+) ", r_ctrl.stdout)
    require(r_ctrl.returncode == 1 and re.search(r"(?m)^RESULT fail\r?$", r_ctrl.stdout)
            and ctrl_fails == ["spv-single-signed-beef"],
            "spv-package altered-expectation control failed:\n" + r_ctrl.stdout[-600:])
    print(f"BEND_SPV_PACKAGE_OK cases={len(got_spv_ids)} control=altered-expectation", flush=True)

    # 2. Offline CLI verifier (op="spv-spend" across brc67-receipt, brc9-payment, generic-package)
    prep_cli = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "cli/verify_core.bend"],
        cwd=ROOT, text=True,
    )
    cli_core = json.loads(prep_cli)["artifact"]
    h1000_le = struct.pack("<Q", 1000).hex()
    view_ok = {
        "anchor": {"height_le_hex": h1000_le, "id_hex": cli_v["id_1000"].hex()},
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000"].hex()],
    }
    view_unanchored = {"anchor": None, "base_le_hex": h1000_le, "headers_hex": [cli_v["hdr_1000"].hex()]}
    pol = {"flags": 29, "budget": 600}
    sats9500 = struct.pack("<Q", 9500).hex()
    sats9501 = struct.pack("<Q", 9501).hex()

    cli_reqs = [
        ({"id": "cli-rcpt-atomic-ok", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_c"].hex(), "view": view_ok, "policy": pol},
         ("valid", "spv-spend", cli_v["txid_c"].hex())),
        ({"id": "cli-rcpt-beef-v1-ok", "op": "spv-spend", "mode": "beef", "beef_hex": cli_v["v1_2tx"].hex(), "view": view_ok, "policy": pol},
         ("valid", "spv-spend", cli_v["txid_c"].hex())),
        ({"id": "cli-rcpt-nonsig-ok", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_nonsig_ok"].hex(), "view": view_ok, "policy": pol},
         ("valid", "spv-spend", cli_v["txid_nonsig_ok"].hex())),
        ({"id": "cli-rcpt-nonsig-false", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_nonsig_bad"].hex(), "view": view_ok, "policy": pol},
         ("invalid", "spv-spend", "FalseFinalTop")),
        ({"id": "cli-rcpt-2in-bad2", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_2in_bad2"].hex(), "view": view_ok, "policy": pol},
         ("invalid", "spv-spend", None)),
        ({"id": "cli-rcpt-budget-exceeded", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_c"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 2}},
         ("resource-limit", "spv-spend", "work-budget-exhausted")),
        ({"id": "cli-rcpt-one-sat-ok", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_one_sat"].hex(), "view": view_ok, "policy": pol},
         ("valid", "spv-spend", cli_v["txid_one_sat"].hex())),
        ({"id": "cli-rcpt-zero-fee-reject", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_zero_fee"].hex(), "view": view_ok, "policy": pol},
         ("invalid", "spv-spend", "SubjectFeeNotPositive")),
        ({"id": "cli-rcpt-anc-pos-sub-zero-reject", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_zero_after_anc"].hex(), "view": view_ok, "policy": pol},
         ("invalid", "spv-spend", "SubjectFeeNotPositive")),
        ({"id": "cli-rcpt-4tx-offline-ok", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_4tx_chain"].hex(), "view": view_ok, "policy": pol},
         ("valid", "spv-spend", cli_v["txid_hop3"].hex())),
        ({"id": "cli-rcpt-mined-strict-reject", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_mined_only"].hex(), "view": view_ok, "policy": pol},
         ("missing-context", "spv-spend", "mined-subject-missing-spend-evidence")),
        ({"id": "cli-rcpt-untrusted-anchor", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_c"].hex(), "view": view_unanchored, "policy": pol},
         ("missing-context", "spv-spend", "untrusted-anchor")),
        ({"id": "cli-rcpt-wrong-locktime", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_lt500_final"].hex(), "view": view_ok, "policy": pol},
         ("invalid", "spv-spend", "PaymentTermsLocktimeMismatch")),
        ({"id": "cli-rcpt-wrong-seq", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_2in_nonfinal2"].hex(), "view": view_ok, "policy": pol},
         ("invalid", "spv-spend", "PaymentTermsSequenceMismatch")),
        ({"id": "cli-rcpt-seq-count-mismatch", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_c"].hex(), "view": view_ok, "policy": pol,
          "payment_terms": {"locktime": 0, "sequences": [0xFFFFFFFF, 0xFFFFFFFF]}},
         ("invalid", "spv-spend", "PaymentTermsSequenceCountMismatch")),
        ({"id": "cli-rcpt-custom-nonfinal-ok", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_lt500_nonfinal"].hex(), "view": view_ok,
          "policy": {"flags": 29, "budget": 600, "finality": {"height_le_hex": struct.pack("<Q", 501).hex(), "median_time_past_le_hex": struct.pack("<Q", 1700000100).hex()}},
          "payment_terms": {"locktime": 500, "sequences": [0xFFFFFFFE]}},
         ("valid", "spv-spend", cli_v["txid_lt500_nonfinal"].hex())),
        ({"id": "cli-rcpt-nonfinal-no-ctx", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_lt500_nonfinal"].hex(), "view": view_ok, "policy": pol,
          "payment_terms": {"locktime": 500, "sequences": [0xFFFFFFFE]}},
         ("missing-context", "spv-spend", "missing-finality-context")),
        ({"id": "cli-rcpt-nonfinal-future", "op": "spv-spend", "mode": "atomic", "atomic_hex": cli_v["at_lt500_nonfinal"].hex(), "view": view_ok,
          "policy": {"flags": 29, "budget": 600, "finality": {"height_le_hex": struct.pack("<Q", 500).hex(), "median_time_past_le_hex": struct.pack("<Q", 1700000100).hex()}},
          "payment_terms": {"locktime": 500, "sequences": [0xFFFFFFFE]}},
         ("invalid", "spv-spend", "NonFinal")),
        ({"id": "cli-pay-ok", "op": "spv-spend", "mode": "atomic", "profile": "brc9-payment", "atomic_hex": cli_v["at_c"].hex(), "view": view_ok, "policy": pol,
          "expected_outputs": [{"satoshis_le_hex": sats9500, "script_hex": cli_v["lock_b"].hex()}]},
         ("valid", "spv-payment", cli_v["txid_c"].hex())),
        ({"id": "cli-pay-wrong-script", "op": "spv-spend", "mode": "atomic", "profile": "brc9-payment", "atomic_hex": cli_v["at_other"].hex(), "view": view_ok, "policy": pol,
          "expected_outputs": [{"satoshis_le_hex": sats9500, "script_hex": cli_v["lock_b"].hex()}]},
         ("invalid", "spv-payment", "PaymentScriptMismatch")),
        ({"id": "cli-pay-short-amount", "op": "spv-spend", "mode": "atomic", "profile": "brc9-payment", "atomic_hex": cli_v["at_c"].hex(), "view": view_ok, "policy": pol,
          "expected_outputs": [{"satoshis_le_hex": sats9501, "script_hex": cli_v["lock_b"].hex()}]},
         ("invalid", "spv-payment", "PaymentAmountShort")),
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
        if want[2] is None:
            require(got["id"] == req["id"] and got["outcome"] == want[0] and got["scope"] == want[1] and bool(got["detail"]),
                    f"CLI {req['id']}: got {got}")
        else:
            actual = (got["outcome"], got["scope"], got["detail"])
            require(got["id"] == req["id"] and actual == want, f"CLI {req['id']}: got {actual} want {want}")
    r_bad = subprocess.run(
        ["node", "cli/verify.mjs", "--core", cli_core, "--stdin"],
        cwd=ROOT,
        input=json.dumps({"id": "bad", "op": "spv-spend", "mode": "atomic", "atomic_hex": "01010101", "view": view_ok, "want": "valid"}) + "\n",
        text=True, capture_output=True,
    )
    require(r_bad.returncode == 1, f"CLI forbidden-key control expected exit 1, got {r_bad.returncode}")
    print(f"CLI_BRC67_OK count={len(cli_reqs)} profiles=brc67-receipt,brc9-payment", flush=True)


def c_line(r):
    hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
    seqs = ",".join(str(x) for x in r["sequences"]) if r["sequences"] is not None else "-"
    exps = ",".join(f"{o['satoshis']}:{o['script_hex']}" for o in r["expected_outputs"]) if r["expected_outputs"] else "-"
    return " ".join(str(x) for x in (
        r["id"], r["kind"], r["mode"], r["pkg_hex"], hdrs, r["base_h"], r["has_anchor"],
        r["anchor_h"], r["anchor_id_hex"] or "-", r["script_work"], r["min_fee"],
        r["has_fin"], r["fin_h"], r["fin_mtp"], r["locktime"], seqs, exps,
        r["want_txid_hex"] or "-", r["want_fee"], r["status"],
    )) + "\n"


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC67_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC67_PIN_SHA256 in pin_hashes, f"BRC-67 pin mismatch: {pin_hashes}")
    print("PASS pin-0067", BRC67_PIN_SHA256, flush=True)

    rows, cli_v, wallet_fixture = build_corpus()
    run_compiled_bend_and_cli(cli_v, work)

    wallet_rev = git(wallet_dir, "rev-parse", "HEAD")
    require(not git(wallet_dir, "status", "--porcelain"), "sibling wallet is dirty")
    print("Unmodified wallet source", wallet_rev, flush=True)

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

    expected_c_ids = [
        *("PASS " + r["id"] for r in rows),
        "PASS c-receipt-limit",
        "PASS c-payment-limit",
    ]
    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(f"C_BRC67_OK cases={len(got_c)}", flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows, walletFixture=wallet_fixture)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC67_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (replace zero-fee input with positive-fee tx -> fails at rcpt-zero-fee-reject)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "rcpt-zero-fee-reject")
    target["pkg_hex"] = cli_v["at_c"].hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL rcpt-zero-fee-reject line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-rcpt-zero-fee", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable consumer_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/consumer_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's strict positive subject-fee check -> client.mjs fails on rcpt-zero-fee-reject
        m_pos = re.search(
            r'(function \$______pkgs_merkle_spv_package_check_receipt_subject_pos\([^)]*\)\s*\{\s*if \()(!_pos_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_pos is not None, "missing check_receipt_subject_pos anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_pos.start(2)] + "false" + orig_core[m_pos.end(2):],
            encoding="utf8",
        )
        js_ctrl_pos = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_pos.returncode == 1 and "rcpt-zero-fee-reject" in js_ctrl_pos.stderr,
                "Bend bypass pos-fee control failed: " + js_ctrl_pos.stderr[-600:])
        print("PASS control-bend-bypass-rcpt-pos-fee", flush=True)

        # 4b. Bypass Bend's PaymentTerms locktime check -> client.mjs fails on rcpt-terms-wrong-locktime-reject
        m_lt = re.search(
            r'(function \$______pkgs_merkle_spv_package_terms_check_locktime\([^)]*\)\s*\{\s*if \()(!_eq_lt_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_lt is not None, "missing terms_check_locktime anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_lt.start(2)] + "false" + orig_core[m_lt.end(2):],
            encoding="utf8",
        )
        js_ctrl_lt = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_lt.returncode == 1 and "rcpt-terms-wrong-locktime-reject" in js_ctrl_lt.stderr,
                "Bend bypass locktime control failed: " + js_ctrl_lt.stderr[-600:])
        print("PASS control-bend-bypass-rcpt-locktime", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC67_OK cases={len(rows)} lanes=Bend,CLI,C,JS wallet=buildAtomicBeef,mergeRawTxIntoBeef,verifyReceipt,verifyPayment controls=c-zero-fee,bend-bypass-pos-fee,bend-bypass-locktime")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc67-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
