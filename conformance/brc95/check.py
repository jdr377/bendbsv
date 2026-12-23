#!/usr/bin/env python3
"""End-to-end BRC-95 Atomic BEEF verification across compiled Bend, CLI, C, JS and bendbsv-wallet.

Verifies the pinned BRC-95 document hash, runs the compiled Bend Wave-6 Track F
core & CLI BEEF/Atomic suites (+ altered-expectation controls), exercises
offline CLI `cli/verify.mjs` (`op="beef" mode="atomic"` closure lane AND
`op="spv-spend" mode="atomic"` full SPV+Script lane, pinning the R009 lane
distinction and mixed anchored+agreement non-verification), drives one shared
independent Python BRC-95 oracle corpus (V1/V2 inner Atomic BEEF, 3-tx chain,
diamond ancestry, mined-root cutoff, display-order subject, missing/wrong
subject, unrelated second root, decode/encode syntax-only vs SPV verify)
through public C (`libbendbsv`) and public JS (`@bendbsv/core`), exercises
unmodified `bendbsv-wallet` (`buildMinedAtomicBeef`, `buildAtomicBeef`,
`mergeRawTxIntoBeef`, `verifySpv`, `verifySpvAtHeights`), and proves that
bypassing Bend's prefix or unrelated-record decisions breaks named consumer
checks.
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

BRC95_PIN_PATH = ROOT / "ReferenceRepos/BRCs/transactions/0095.md"
BRC95_PIN_SHA256 = "fd78fbab40717284461b165484767d534c9baf5804716bd41b06f2f7ef83ae18"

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
    """inputs_meta: list of (priv, prev_txid, vout, seq, src_sats, src_lock)."""
    base_inputs = [(txid, vout, b"", seq) for _, txid, vout, seq, _, _ in inputs_meta]
    signed_inputs = []
    for i, (priv, txid, vout, seq, src_sats, src_lock) in enumerate(inputs_meta):
        pub = sec_compressed(scalar_mul(priv, SECP_G))
        digest = bip143_sighash(version, base_inputs, outputs, locktime, i, src_lock, src_sats, 0x41)
        sig = ecdsa_sign_der_low_s(priv, digest) + b"\x41"
        signed_inputs.append((txid, vout, pushdata(sig) + pushdata(pub), seq))
    return serialize_tx(version, signed_inputs, outputs, locktime)


def build_bump_1leaf(height: int, txid: bytes) -> bytes:
    return varint(height) + bytes([1, 1, 0, 2]) + txid


def build_bump_2leaf(height: int, txid_left: bytes, sibling_right: bytes) -> bytes:
    return varint(height) + bytes([1, 2, 0, 2]) + txid_left + bytes([1, 0]) + sibling_right


def encode_beef_v1(bumps: list, records: list) -> bytes:
    out = [bytes.fromhex("0100beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for raw_tx, bump_idx in records:
        out.append(raw_tx)
        out.append(b"\x00" if bump_idx is None else b"\x01" + varint(bump_idx))
    return b"".join(out)


def encode_beef_v2(bumps: list, records: list) -> bytes:
    """BRC-96 V2 table order: (0x00 || rawtx) | (0x01 || bumpIdx || rawtx) | (0x02 || txid32)."""
    out = [bytes.fromhex("0200beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for fmt, payload, bump_idx in records:
        if fmt == 0:
            out.append(b"\x00" + payload)
        elif fmt == 1:
            out.append(b"\x01" + varint(bump_idx) + payload)
        elif fmt == 2:
            assert len(payload) == 32
            out.append(b"\x02" + payload)
        else:
            raise ValueError(fmt)
    return b"".join(out)


def wrap_atomic(subject_txid: bytes, inner_beef: bytes, prefix: bytes = b"\x01\x01\x01\x01") -> bytes:
    assert len(subject_txid) == 32
    return prefix + subject_txid + inner_beef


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
    raise RuntimeError("failed to mine test header")


def build_corpus():
    require(ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "ripemd160 self-check")

    priv_a, priv_b = 0x22, 0x33
    pub_a = sec_compressed(scalar_mul(priv_a, SECP_G))
    pub_b = sec_compressed(scalar_mul(priv_b, SECP_G))
    lock_a, lock_b = p2pkh_lock(pub_a), p2pkh_lock(pub_b)

    # Coinbase mined parent A (block 1000): 10000 -> lock_a, 6000 -> lock_b
    parent_a = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x01", 0xFFFFFFFF)],
        [(10000, lock_a), (6000, lock_b)],
        0,
    )
    txid_a = hash256(parent_a)

    # Grandparent G -> mined non-coinbase parent_noncb (block 1000 leaf 1) -> child_noncb
    # Tests BRC-95 line 55 Merkle-proof cutoff: G sits behind BUMP-verified parent_noncb.
    grandparent_g = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x00", 0xFFFFFFFF)],
        [(20000, lock_a)],
        0,
    )
    txid_g = hash256(grandparent_g)
    parent_noncb = sign_p2pkh_tx_multi(
        [(priv_a, txid_g, 0, 0xFFFFFFFF, 20000, lock_a)],
        [(19500, lock_a)],
    )
    txid_noncb = hash256(parent_noncb)
    child_noncb = sign_p2pkh_tx_multi(
        [(priv_a, txid_noncb, 0, 0xFFFFFFFF, 19500, lock_a)],
        [(19000, lock_b)],
    )
    txid_child_noncb = hash256(child_noncb)

    # Second mined root R (block 1001): 8000 -> lock_b
    root_r = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x02", 0xFFFFFFFF)],
        [(8000, lock_b)],
        0,
    )
    txid_r = hash256(root_r)

    # Child C spending (parent_a, 0) [10000] -> 9500 lock_b (fee 500)
    child_c = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])
    txid_c = hash256(child_c)

    # 3rd-hop child D spending (child_c, 0) [9500] -> 9100 lock_a (fee 400; total 900)
    child_d = sign_p2pkh_tx_multi([(priv_b, txid_c, 0, 0xFFFFFFFF, 9500, lock_b)], [(9100, lock_a)])
    txid_d = hash256(child_d)

    # Diamond ancestry: branch_l spends (parent_a, 0) [10000 -> 9600, fee 400];
    # branch_r spends (parent_a, 1) [6000 -> 5700, fee 300];
    # join_j spends BOTH (branch_l, 0) and (branch_r, 0) [15300 -> 14800, fee 500; total 1200]
    branch_l = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9600, lock_a)])
    txid_l = hash256(branch_l)
    branch_r = sign_p2pkh_tx_multi([(priv_b, txid_a, 1, 0xFFFFFFFF, 6000, lock_b)], [(5700, lock_b)])
    txid_br = hash256(branch_r)
    join_j = sign_p2pkh_tx_multi(
        [
            (priv_a, txid_l, 0, 0xFFFFFFFF, 9600, lock_a),
            (priv_b, txid_br, 0, 0xFFFFFFFF, 5700, lock_b),
        ],
        [(14800, lock_a)],
    )
    txid_j = hash256(join_j)

    # Two-input tx spending both mined parent_a (0) AND root_r (0) -> used for mixed anchored+agreement CLI control
    mixed_tx = sign_p2pkh_tx_multi(
        [
            (priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a),
            (priv_b, txid_r, 0, 0xFFFFFFFF, 8000, lock_b),
        ],
        [(17500, lock_a)],
    )
    txid_mixed = hash256(mixed_tx)

    # Conflicting child C2 spending (parent_a, 0) + join spending both C and C2 (conflict inside closure!)
    child_c2 = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9400, lock_b)])
    txid_c2 = hash256(child_c2)
    conflict_join = sign_p2pkh_tx_multi(
        [
            (priv_b, txid_c, 0, 0xFFFFFFFF, 9500, lock_b),
            (priv_b, txid_c2, 0, 0xFFFFFFFF, 9400, lock_b),
        ],
        [(18000, lock_a)],
    )
    txid_cj = hash256(conflict_join)

    # Bad-signature child C & insufficient-value child
    bad_sig_c = bytearray(child_c)
    bad_sig_c[55] ^= 0x01
    bad_sig_c = bytes(bad_sig_c)
    txid_bad_sig_c = hash256(bad_sig_c)

    over_tx = sign_p2pkh_tx_multi([(priv_a, txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(10001, lock_b)])
    txid_over = hash256(over_tx)

    # BUMPs & PoW headers:
    # Block 1000 holds parent_a (leaf 0) and parent_noncb (leaf 1).
    # Block 1001 holds root_r (leaf 0) and grandparent_g (leaf 1).
    bump_a = build_bump_2leaf(1000, txid_a, txid_noncb)
    bump_noncb = varint(1000) + bytes([1, 2, 0, 0]) + txid_a + bytes([1, 2]) + txid_noncb
    root_1000 = hash256(txid_a + txid_noncb)
    bump_r = build_bump_2leaf(1001, txid_r, txid_g)
    bump_g = varint(1001) + bytes([1, 2, 0, 0]) + txid_r + bytes([1, 2]) + txid_g
    root_1001 = hash256(txid_r + txid_g)
    bump_forged = build_bump_2leaf(1000, hash256(b"forged-leaf"), txid_noncb)

    hdr_1000 = mine_header(b"\x00" * 32, root_1000, bits=0x207FFFFF, timestamp=1700000100)
    id_1000 = hash256(hdr_1000)
    hdr_1001 = mine_header(id_1000, root_1001, bits=0x207FFFFF, timestamp=1700000200)
    id_1001 = hash256(hdr_1001)
    hdr_1000_nopow = struct.pack("<I", 1) + b"\x00" * 32 + root_1000 + struct.pack("<III", 1700000100, 0x1D00FFFF, 0)
    id_1000_nopow = hash256(hdr_1000_nopow)
    hdr_1000_wrongroot = mine_header(b"\x00" * 32, hash256(b"wrong-root"), bits=0x207FFFFF, timestamp=1700000100)
    id_1000_wrongroot = hash256(hdr_1000_wrongroot)

    # Bare BEEF bodies
    v1_2tx = encode_beef_v1([bump_a], [(parent_a, 0), (child_c, None)])
    v2_2tx = encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_c, None)])
    v2_3tx = encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_c, None), (0, child_d, None)])
    v2_diamond = encode_beef_v2(
        [bump_a],
        [(1, parent_a, 0), (0, branch_l, None), (0, branch_r, None), (0, join_j, None)],
    )
    v2_mined_only = encode_beef_v2([bump_a], [(1, parent_a, 0)])

    # Positive Atomic packages
    at_v1_2tx = wrap_atomic(txid_c, v1_2tx)
    at_v2_2tx = wrap_atomic(txid_c, v2_2tx)
    at_v2_3tx = wrap_atomic(txid_d, v2_3tx)
    at_v2_diamond = wrap_atomic(txid_j, v2_diamond)
    at_v2_mined = wrap_atomic(txid_a, v2_mined_only)

    # Negative header / wire / closure / graph / SPV packages
    at_bad_prefix = wrap_atomic(txid_c, v2_2tx, prefix=b"\x01\x01\x01\x02")
    at_truncated_hdr = at_v2_2tx[:20]
    at_trailing = at_v2_2tx + b"\x00"
    at_display_subj = wrap_atomic(txid_c[::-1], v2_2tx)
    at_missing_subj = wrap_atomic(b"\xee" * 32, v2_2tx)
    at_wrong_subj = wrap_atomic(txid_a, v2_2tx)
    at_unrel_root = wrap_atomic(
        txid_c,
        encode_beef_v2([bump_a, bump_r], [(1, parent_a, 0), (1, root_r, 1), (0, child_c, None)]),
    )
    at_behind_cutoff = wrap_atomic(
        txid_child_noncb,
        encode_beef_v2([bump_noncb, bump_g], [(1, grandparent_g, 1), (1, parent_noncb, 0), (0, child_noncb, None)]),
    )
    at_missing_anc = wrap_atomic(txid_c, encode_beef_v2([], [(0, child_c, None)]))
    at_missing_mid = wrap_atomic(txid_d, encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_d, None)]))
    at_forward_ref = wrap_atomic(txid_c, encode_beef_v2([bump_a], [(0, child_c, None), (1, parent_a, 0)]))
    at_txid_only = wrap_atomic(txid_c, encode_beef_v2([], [(2, txid_a, None), (0, child_c, None)]))
    at_dup_txid = wrap_atomic(txid_c, encode_beef_v2([bump_a], [(1, parent_a, 0), (1, parent_a, 0), (0, child_c, None)]))
    at_conflict = wrap_atomic(
        txid_cj,
        encode_beef_v2([bump_a], [(1, parent_a, 0), (0, child_c, None), (0, child_c2, None), (0, conflict_join, None)]),
    )
    at_forged_bump = wrap_atomic(txid_c, encode_beef_v2([bump_forged], [(1, parent_a, 0), (0, child_c, None)]))
    at_bad_sig = wrap_atomic(txid_bad_sig_c, encode_beef_v2([bump_a], [(1, parent_a, 0), (0, bad_sig_c, None)]))
    at_over_val = wrap_atomic(txid_over, encode_beef_v2([bump_a], [(1, parent_a, 0), (0, over_tx, None)]))
    at_mixed_agr = wrap_atomic(
        txid_mixed,
        encode_beef_v2([bump_a], [(1, parent_a, 0), (2, txid_r, None), (0, mixed_tx, None)]),
    )

    hdrs_ok = [hdr_1000.hex(), hdr_1001.hex()]
    rows = []

    def add_spv(cid, atomic, hdrs=hdrs_ok, base_h=1000, has_anchor=1, anchor_h=1000,
                anchor_id=id_1000, min_fee=0, want_txid=b"", want_fee=0, status=0):
        rows.append(dict(
            id=cid, kind="spv", atomic_hex=atomic.hex(), headers_hex=hdrs,
            base_h=base_h, has_anchor=has_anchor, anchor_h=anchor_h,
            anchor_id_hex=anchor_id.hex() if has_anchor else "",
            min_fee=min_fee, want_txid_hex=want_txid.hex(), want_fee=want_fee, status=status,
        ))

    # Positive Atomic SPV (R001-R009)
    add_spv("atomic-v1-2tx-ok", at_v1_2tx, min_fee=1, want_txid=txid_c, want_fee=500, status=0)
    add_spv("atomic-v2-2tx-ok", at_v2_2tx, min_fee=1, want_txid=txid_c, want_fee=500, status=0)
    add_spv("atomic-v2-3tx-chain-ok", at_v2_3tx, min_fee=1, want_txid=txid_d, want_fee=900, status=0)
    add_spv("atomic-v2-diamond-ok", at_v2_diamond, min_fee=1, want_txid=txid_j, want_fee=1200, status=0)
    add_spv("atomic-v2-mined-subject-ok", at_v2_mined, min_fee=0, want_txid=txid_a, want_fee=0, status=0)

    # Header / wire negative controls (R001, R002, R003)
    add_spv("atomic-bad-prefix", at_bad_prefix, status=9)
    add_spv("atomic-truncated-header", at_truncated_hdr, status=9)
    add_spv("atomic-trailing-byte", at_trailing, status=9)
    add_spv("atomic-display-order-subject", at_display_subj, status=9)

    # Atomicity & dependency negative controls (R004, R005, R006, R007)
    add_spv("atomic-missing-subject", at_missing_subj, status=9)
    add_spv("atomic-unrelated-second-root", at_unrel_root, status=9)
    add_spv("atomic-wrong-subject", at_wrong_subj, status=9)
    add_spv("atomic-behind-mined-cutoff", at_behind_cutoff, status=9)
    add_spv("atomic-missing-ancestor", at_missing_anc, status=16)
    add_spv("atomic-missing-middle-link", at_missing_mid, status=16)
    add_spv("atomic-forward-ref", at_forward_ref, status=16)
    add_spv("atomic-txid-only-parent", at_txid_only, status=16)
    add_spv("atomic-dup-txid", at_dup_txid, status=9)
    add_spv("atomic-cross-conflict", at_conflict, status=9)

    # Proof / header / Script / value / policy negative controls (R008, R009)
    add_spv("atomic-untrusted-anchor", at_v2_2tx, has_anchor=0, anchor_h=0, anchor_id=b"", status=10)
    add_spv("atomic-nopow-header", at_v2_2tx, hdrs=[hdr_1000_nopow.hex()], anchor_id=id_1000_nopow, status=9)
    add_spv("atomic-wrong-root", at_v2_2tx, hdrs=[hdr_1000_wrongroot.hex()], anchor_id=id_1000_wrongroot, status=9)
    add_spv("atomic-forged-bump", at_forged_bump, status=9)
    add_spv("atomic-bad-script-sig", at_bad_sig, status=15)
    add_spv("atomic-insufficient-value", at_over_val, status=9)
    add_spv("atomic-fee-below-policy", at_v2_2tx, min_fee=600, status=18)

    # Sparse canonical-height SPV verification
    rows.append(dict(
        id="atomic-sparse-diamond-ok", kind="sparse", atomic_hex=at_v2_diamond.hex(),
        entries=[dict(height=1000, id_hex=id_1000.hex(), header_hex=hdr_1000.hex())],
        min_fee=1, want_txid_hex=txid_j.hex(), want_fee=1200, status=0,
    ))
    rows.append(dict(
        id="atomic-sparse-missing-height", kind="sparse", atomic_hex=at_v2_2tx.hex(),
        entries=[dict(height=1001, id_hex=id_1001.hex(), header_hex=hdr_1001.hex())],
        min_fee=1, want_txid_hex="", want_fee=0, status=9,
    ))

    # Syntax-only decode / encode (V1 normalizes to canonical V2; wrong-subject succeeds syntactically!)
    rows.append(dict(
        id="atomic-decode-v1-norm-v2", kind="decode", atomic_hex=at_v1_2tx.hex(),
        want_subject_hex=txid_c.hex(), want_beef_hex=v2_2tx.hex(), status=0,
    ))
    rows.append(dict(
        id="atomic-decode-v2-ok", kind="decode", atomic_hex=at_v2_2tx.hex(),
        want_subject_hex=txid_c.hex(), want_beef_hex=v2_2tx.hex(), status=0,
    ))
    rows.append(dict(
        id="atomic-decode-syntax-only-wrong-subj", kind="decode", atomic_hex=at_wrong_subj.hex(),
        want_subject_hex=txid_a.hex(), want_beef_hex=v2_2tx.hex(), status=0,
    ))
    rows.append(dict(
        id="atomic-decode-bad-prefix", kind="decode", atomic_hex=at_bad_prefix.hex(),
        want_subject_hex="", want_beef_hex="", status=9,
    ))
    rows.append(dict(
        id="atomic-encode-v2-ok", kind="encode", subject_hex=txid_c.hex(),
        beef_hex=v2_2tx.hex(), want_atomic_hex=at_v2_2tx.hex(), status=0,
    ))
    rows.append(dict(
        id="atomic-encode-v1-norm-v2", kind="encode", subject_hex=txid_c.hex(),
        beef_hex=v1_2tx.hex(), want_atomic_hex=at_v2_2tx.hex(), status=0,
    ))
    rows.append(dict(
        id="atomic-encode-bad-inner", kind="encode", subject_hex=txid_c.hex(),
        beef_hex="0300beef0000", want_atomic_hex="", status=9,
    ))

    # Required header heights on Atomic BEEF (V1 & V2 inner)
    rows.append(dict(id="atomic-heights-v1-ok", kind="heights", atomic_hex=at_v1_2tx.hex(), want_heights=[1000], status=0))
    rows.append(dict(id="atomic-heights-v2-ok", kind="heights", atomic_hex=at_v2_diamond.hex(), want_heights=[1000], status=0))

    require(len(rows) == len({r["id"] for r in rows}), "unique case IDs")
    cli_v = dict(
        at_v1_2tx=at_v1_2tx,
        at_v2_2tx=at_v2_2tx,
        at_v2_diamond=at_v2_diamond,
        at_bad_prefix=at_bad_prefix,
        at_truncated_hdr=at_truncated_hdr,
        at_trailing=at_trailing,
        at_missing_subj=at_missing_subj,
        at_display_subj=at_display_subj,
        at_wrong_subj=at_wrong_subj,
        at_unrel_root=at_unrel_root,
        at_behind_cutoff=at_behind_cutoff,
        at_missing_mid=at_missing_mid,
        at_forward_ref=at_forward_ref,
        at_mixed_agr=at_mixed_agr,
        at_bad_sig=at_bad_sig,
        at_over_val=at_over_val,
        txid_c=txid_c,
        txid_j=txid_j,
        txid_r=txid_r,
        hdr_1000=hdr_1000,
        id_1000=id_1000,
        hdr_1001=hdr_1001,
    )
    wallet_fixture = dict(
        parent_raw_hex=parent_a.hex(),
        txid_a_hex=txid_a.hex(),
        bump_a_hex=bump_a.hex(),
        child_raw_hex=child_c.hex(),
        txid_c_hex=txid_c.hex(),
        lock_a_hex=lock_a.hex(),
        header_1000_hex=hdr_1000.hex(),
        header_1001_hex=hdr_1001.hex(),
    )
    return rows, cli_v, wallet_fixture


def run_compiled_bend_and_cli(cli_v):
    # 1. Compiled Bend Wave-6 Track F core + CLI suites (+ altered-expectation controls)
    for stage in ("core", "cli"):
        r_f = subprocess.run(
            [sys.executable, "-B", "conformance/core-wave-6/F/check_f.py", "--stage", stage],
            cwd=ROOT, text=True, capture_output=True,
        )
        require(r_f.returncode == 0 and "F-RECEIPT " in r_f.stdout,
                f"Wave-6 Track F --stage {stage} failed:\n" + r_f.stdout[-1200:] + r_f.stderr[-600:])
        rec_line = [l for l in r_f.stdout.splitlines() if l.startswith("F-RECEIPT ")][-1]
        rec = json.loads(rec_line[len("F-RECEIPT "):])
        require(rec["pass_ids"] == rec["expected_ids"] and len(rec["pass_ids"]) > 0,
                f"Wave-6 Track F --stage {stage} receipt mismatch")
        print(f"BEND_W6F_{stage.upper()}_OK cases={len(rec['pass_ids'])} control=altered-expectation", flush=True)

    # 2. Offline CLI verifier (op="beef" mode="atomic" AND op="spv-spend" mode="atomic")
    prep_cli = subprocess.check_output(
        [sys.executable, "-B", "scripts/conformance.py", "--prepare-artifact", "cli/verify_core.bend"],
        cwd=ROOT, text=True,
    )
    cli_core = json.loads(prep_cli)["artifact"]
    h1000_le = struct.pack("<Q", 1000).hex()
    view_ok = {
        "anchor": {"height_le_hex": h1000_le, "id_hex": cli_v["id_1000"].hex()},
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000"].hex(), cli_v["hdr_1001"].hex()],
    }
    view_unanchored = {
        "anchor": None,
        "base_le_hex": h1000_le,
        "headers_hex": [cli_v["hdr_1000"].hex()],
    }
    cli_reqs = [
        # Closure-only lane (op="beef" mode="atomic")
        ({"id": "cli-atomic-v1-ok", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_v1_2tx"].hex(), "view": view_ok},
         ("valid", "atomic-beef", "")),
        ({"id": "cli-atomic-v2-ok", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_v2_2tx"].hex(), "view": view_ok},
         ("valid", "atomic-beef", "")),
        ({"id": "cli-atomic-diamond-ok", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_v2_diamond"].hex(), "view": view_ok},
         ("valid", "atomic-beef", "")),
        ({"id": "cli-atomic-bad-prefix", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_bad_prefix"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "BadPrefix")),
        ({"id": "cli-atomic-truncated", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_truncated_hdr"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "Truncated")),
        ({"id": "cli-atomic-trailing", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_trailing"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "Trailing")),
        ({"id": "cli-atomic-missing-subj", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_missing_subj"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "MissingSubject")),
        ({"id": "cli-atomic-display-subj", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_display_subj"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "MissingSubject")),
        ({"id": "cli-atomic-wrong-subj", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_wrong_subj"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "UnrelatedTransaction")),
        ({"id": "cli-atomic-unrel-root", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_unrel_root"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "UnrelatedTransaction")),
        ({"id": "cli-atomic-behind-cutoff", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_behind_cutoff"].hex(), "view": view_ok},
         ("invalid", "atomic-beef", "UnrelatedTransaction")),
        ({"id": "cli-atomic-missing-mid", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_missing_mid"].hex(), "view": view_ok},
         ("missing-dependency", "atomic-beef", "MissingDependency")),
        ({"id": "cli-atomic-forward-ref", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_forward_ref"].hex(), "view": view_ok},
         ("missing-dependency", "atomic-beef", "MissingDependency")),
        ({"id": "cli-atomic-unanchored-no-known", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_v2_2tx"].hex(), "view": view_unanchored},
         ("missing-dependency", "atomic-beef", "MissingDependency")),
        ({"id": "cli-atomic-untrusted-anchor", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_v2_2tx"].hex(),
          "view": view_unanchored, "known": {"txids_hex": ["00" * 32]}},
         ("missing-context", "atomic-beef", "untrusted-anchor")),
        # Soundness check: mixed anchored + known agreement MUST NOT report valid
        ({"id": "cli-atomic-mixed-agr-known", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_mixed_agr"].hex(),
          "view": view_ok, "known": {"txids_hex": [cli_v["txid_r"].hex()]}},
         ("missing-context", "atomic-beef", "structural-only")),
        # R009 lane distinction: closure-only accepts bad-sig subject, whereas spv-spend rejects it!
        ({"id": "cli-atomic-closure-badsig-no-script", "op": "beef", "mode": "atomic", "atomic_hex": cli_v["at_bad_sig"].hex(), "view": view_ok},
         ("valid", "atomic-beef", "")),
        # Full SPV + Script lane (op="spv-spend" mode="atomic" profile="generic-package")
        ({"id": "cli-spv-atomic-v1-ok", "op": "spv-spend", "mode": "atomic", "profile": "generic-package",
          "atomic_hex": cli_v["at_v1_2tx"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("valid", "spv-package", cli_v["txid_c"].hex())),
        ({"id": "cli-spv-atomic-diamond-ok", "op": "spv-spend", "mode": "atomic", "profile": "generic-package",
          "atomic_hex": cli_v["at_v2_diamond"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 600}},
         ("valid", "spv-package", cli_v["txid_j"].hex())),
        ({"id": "cli-spv-atomic-untrusted-anchor", "op": "spv-spend", "mode": "atomic", "profile": "generic-package",
          "atomic_hex": cli_v["at_v2_2tx"].hex(), "view": view_unanchored, "policy": {"flags": 29, "budget": 400}},
         ("missing-context", "spv-package", "untrusted-anchor")),
        ({"id": "cli-spv-atomic-badsig-reject", "op": "spv-spend", "mode": "atomic", "profile": "generic-package",
          "atomic_hex": cli_v["at_bad_sig"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("invalid", "spv-package", None)),
        ({"id": "cli-spv-atomic-over-value", "op": "spv-spend", "mode": "atomic", "profile": "generic-package",
          "atomic_hex": cli_v["at_over_val"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("invalid", "spv-package", "InsufficientInputValue")),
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
        input=json.dumps({"id": "bad", "op": "beef", "mode": "atomic", "atomic_hex": "01010101", "view": view_ok, "want": "valid"}) + "\n",
        text=True, capture_output=True,
    )
    require(r_bad.returncode == 1, f"CLI forbidden-key control expected exit 1, got {r_bad.returncode}")
    print(f"CLI_BRC95_OK count={len(cli_reqs)} ops=beef-atomic,spv-spend", flush=True)


def c_line(r):
    k = r["kind"]
    if k == "spv":
        hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "spv", r["atomic_hex"], hdrs, r["base_h"], r["has_anchor"],
            r["anchor_h"], r["anchor_id_hex"] or "-", r["min_fee"],
            r["want_txid_hex"] or "-", r["want_fee"], r["status"],
        )) + "\n"
    if k == "sparse":
        entries = ",".join(f"{e['height']}:{e['id_hex']}:{e['header_hex']}" for e in r["entries"]) if r["entries"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "sparse", r["atomic_hex"], entries, r["min_fee"],
            r["want_txid_hex"] or "-", r["want_fee"], r["status"],
        )) + "\n"
    if k == "decode":
        return f"{r['id']} decode {r['atomic_hex']} {r['want_subject_hex'] or '-'} {r['want_beef_hex'] or '-'} {r['status']}\n"
    if k == "encode":
        return f"{r['id']} encode {r['subject_hex']} {r['beef_hex']} {r['want_atomic_hex'] or '-'} {r['status']}\n"
    if k == "heights":
        hs = ",".join(str(h) for h in r["want_heights"]) if r["want_heights"] else "-"
        return f"{r['id']} heights {r['atomic_hex']} {hs} {r['status']}\n"
    raise ValueError(f"unknown kind {k}")


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC95_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC95_PIN_SHA256 in pin_hashes, f"BRC-95 pin mismatch: {pin_hashes}")
    print("PASS pin-0095", BRC95_PIN_SHA256, flush=True)

    rows, cli_v, wallet_fixture = build_corpus()
    run_compiled_bend_and_cli(cli_v)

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
        "PASS c-atomic-spv-limit",
        "PASS c-atomic-decode-limit",
        "PASS c-atomic-encode-limit",
        "PASS c-atomic-heights-limit",
    ]
    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(f"C_BRC95_OK cases={len(got_c)}", flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows, walletFixture=wallet_fixture)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC95_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (replace missing-subject input with valid Atomic -> fails at atomic-missing-subject)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "atomic-missing-subject")
    target["atomic_hex"] = cli_v["at_v2_2tx"].hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL atomic-missing-subject line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-atomic-missing-subject", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable consumer_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/consumer_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's 0x01010101 prefix check -> client.mjs fails on atomic-bad-prefix
        m_pref = re.search(
            r'(function \$______pkgs_transactions_atomic_beef_atomic_parse_split_go\([^)]*\)\s*\{\s*if \()(_ok_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_pref is not None, "missing atomic_parse_split_go anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_pref.start(2)] + "true" + orig_core[m_pref.end(2):],
            encoding="utf8",
        )
        js_ctrl_pref = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_pref.returncode == 1 and "atomic-bad-prefix" in js_ctrl_pref.stderr,
                "Bend bypass prefix control failed: " + js_ctrl_pref.stderr[-600:])
        print("PASS control-bend-bypass-atomic-prefix", flush=True)

        # 4b. Bypass Bend's all_visited unrelated-transaction check -> client.mjs fails on atomic-unrelated-second-root
        m_unrel = re.search(
            r'(function \$______pkgs_transactions_atomic_beef_verify_atomic_walk_visited\([^)]*\)\s*\{\s*if \()(_ok_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_unrel is not None, "missing verify_atomic_walk_visited anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_unrel.start(2)] + "true" + orig_core[m_unrel.end(2):],
            encoding="utf8",
        )
        js_ctrl_unrel = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_unrel.returncode == 1 and "atomic-unrelated-second-root" in js_ctrl_unrel.stderr,
                "Bend bypass unrelated control failed: " + js_ctrl_unrel.stderr[-600:])
        print("PASS control-bend-bypass-atomic-unrelated", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC95_OK cases={len(rows)} lanes=Bend,CLI,C,JS wallet=buildMinedAtomicBeef,buildAtomicBeef,decodeAtomicBeef,encodeAtomicBeef,verifySpv controls=c-missing-subject,bend-bypass-prefix,bend-bypass-unrelated")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc95-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
