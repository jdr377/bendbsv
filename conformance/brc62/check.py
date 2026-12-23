#!/usr/bin/env python3
"""End-to-end BRC-62 verification across compiled Bend, CLI, C, JS and bendbsv-wallet.

Verifies the pinned BRC-62 document hash, independently checks the published
block-814435 677-byte BEEF V1 example hex, runs the compiled Bend Wave-6 Track F
core and CLI BEEF suites (+ altered-expectation controls), exercises offline CLI
`cli/verify.mjs` (`op="beef" mode="graph"` and `op="spv-spend" mode="beef"` on
BRC-62 V1 `0100beef`), drives one shared independent Python BRC-62 oracle corpus
through public C (`libbendbsv`) and public JS (`@bendbsv/core`), exercises
unmodified `bendbsv-wallet` building, merging, extracting source outputs, and
verifying a real 3-transaction ECDSA/P2PKH SPV spend chain, and proves that
bypassing Bend's V1 trailing-byte or conflicting-outpoint decisions breaks named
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

BRC62_PIN_PATH = ROOT / "ReferenceRepos/BRCs/transactions/0062.md"
BRC62_PIN_SHA256 = "bfd8343fdd46f5ac4e82837df474ad0bab58480dbf047cecdb8b44cec6d5029c"

# Published BRC-62 block-814435 677-byte example hex (lines 146-164 of pinned 0062.md)
PUB_814435_BEEF_HEX = (
    "0100beef01fe636d0c0007021400fe507c0c7aa754cef1f7889d5fd395cf1f785dd7de98eed895dbedfe4e5bc70d1502"
    "ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e010b00bc4ff395efd11719b277694cfa"
    "ce5aa50d085a0bb81f613f70313acd28cf4557010400574b2d9142b8d28b61d88e3b2c3f44d858411356b49a28a4643b"
    "6d1a6a092a5201030051a05fc84d531b5d250c23f4f886f6812f9fe3f402d61607f977b4ecd2701c19010000fd781529"
    "d58fc2523cf396a7f25440b409857e7e221766c57214b1d38c7b481f01010062f542f45ea3660f86c013ced80534cb5f"
    "d4c19d66c56e7e8c5d4bf2d40acc5e010100b121e91836fd7cd5102b654e9f72f3cf6fdbfd0b161c53a9c54b12c84112"
    "6331020100000001cd4e4cac3c7b56920d1e7655e7e260d31f29d9a388d04910f1bbd72304a79029010000006b483045"
    "022100e75279a205a547c445719420aa3138bf14743e3f42618e5f86a19bde14bb95f7022064777d34776b05d816daf1"
    "699493fcdf2ef5a5ab1ad710d9c97bfb5b8f7cef3641210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea"
    "956ec0e786f93e76ffffffff013e660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac00"
    "00000001000100000001ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e000000006a47"
    "304402203a61a2e931612b4bda08d541cfb980885173b8dcf64a3471238ae7abcd368d6402204cbf24f04b9aa2256d89"
    "01f0ed97866603d2be8324c2bfb7a37bf8fc90edd5b441210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501"
    "ea956ec0e786f93e76ffffffff013c660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac"
    "0000000000"
)
PUB_814435_ROOT_DISPLAY = "bb6f640cc4ee56bf38eb5a1969ac0c16caa2d3d202b22bf3735d10eec0ca6e00"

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
    """Pure-Python RIPEMD-160 (independent of OpenSSL legacy provider)."""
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


def read_varint(buf: bytes, off: int):
    tag = buf[off]
    off += 1
    if tag < 0xFD:
        return tag, off
    if tag == 0xFD:
        return struct.unpack_from("<H", buf, off)[0], off + 2
    if tag == 0xFE:
        return struct.unpack_from("<I", buf, off)[0], off + 4
    return struct.unpack_from("<Q", buf, off)[0], off + 8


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


def sign_p2pkh_tx(priv: int, inputs_meta, outputs, locktime=0, version=2) -> bytes:
    pub = sec_compressed(scalar_mul(priv, SECP_G))
    base_inputs = [(txid, vout, b"", seq) for txid, vout, seq, _, _ in inputs_meta]
    signed_inputs = []
    for i, (txid, vout, seq, src_sats, src_lock) in enumerate(inputs_meta):
        digest = bip143_sighash(version, base_inputs, outputs, locktime, i, src_lock, src_sats, 0x41)
        sig = ecdsa_sign_der_low_s(priv, digest) + b"\x41"
        signed_inputs.append((txid, vout, pushdata(sig) + pushdata(pub), seq))
    return serialize_tx(version, signed_inputs, outputs, locktime)


def build_bump_1leaf(height: int, txid: bytes) -> bytes:
    return varint(height) + bytes([1, 1, 0, 2]) + txid


def build_bump_2leaf(height: int, txid_left: bytes, sibling_right: bytes) -> bytes:
    return varint(height) + bytes([1, 2, 0, 2]) + txid_left + bytes([1, 0]) + sibling_right


def encode_beef_v1(bumps: list, records: list) -> bytes:
    """BRC-62 V1 encoder: 0100beef | nBUMPs | bumps | nTxs | (rawtx, 0x00 | 0x01 || idx)*."""
    out = [bytes.fromhex("0100beef"), varint(len(bumps)), *bumps, varint(len(records))]
    for raw_tx, bump_idx in records:
        out.append(raw_tx)
        if bump_idx is None:
            out.append(b"\x00")
        else:
            out.append(b"\x01" + varint(bump_idx))
    return b"".join(out)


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


def verify_pub_814435_independently(raw: bytes):
    """Independent Python parse & Merkle-root check of the published BRC-62 example."""
    require(len(raw) == 677 and raw[:4] == bytes.fromhex("0100beef"), "pub-814435 header/length")
    n_bumps, off = read_varint(raw, 4)
    require(n_bumps == 1, "pub-814435 nBUMPs")
    bh, off = read_varint(raw, off)
    require(bh == 814435, "pub-814435 blockHeight")
    th = raw[off]
    off += 1
    require(th == 7, "pub-814435 treeHeight")
    levels = []
    for _ in range(th):
        n_leaves, off = read_varint(raw, off)
        lvl = []
        for _ in range(n_leaves):
            leaf_off, off = read_varint(raw, off)
            flag = raw[off]
            off += 1
            h = b"" if flag == 1 else raw[off:off + 32]
            if flag != 1:
                off += 32
            lvl.append((leaf_off, flag, h))
        levels.append(lvl)
    # Compute root from BUMP
    cur = {lo: h for lo, fl, h in levels[0] if fl in (0, 2)}
    marked = [h for _, fl, h in levels[0] if fl == 2]
    for lvl in levels:
        given = {lo: (fl, h) for lo, fl, h in lvl}
        for lo, (fl, h) in given.items():
            if fl in (0, 2):
                cur.setdefault(lo, h)
        nxt = {}
        for p in sorted({lo // 2 for lo in cur}):
            left = cur[2 * p]
            right = left if (2 * p + 1 in given and given[2 * p + 1][0] == 1) else cur[2 * p + 1]
            nxt[p] = hash256(left + right)
        cur = nxt
    require(list(cur.keys()) == [0] and cur[0][::-1].hex() == PUB_814435_ROOT_DISPLAY, "pub-814435 Merkle root mismatch")
    n_txs, off = read_varint(raw, off)
    require(n_txs == 2, "pub-814435 nTransactions")
    # Skip through rawtx 0 & rawtx 1 using varint field lengths to check txid linkage
    txs = []
    for _ in range(n_txs):
        start = off
        off += 4  # version
        n_in, off = read_varint(raw, off)
        for _ in range(n_in):
            off += 36  # prevout
            slen, off = read_varint(raw, off)
            off += slen + 4
        n_out, off = read_varint(raw, off)
        for _ in range(n_out):
            off += 8
            slen, off = read_varint(raw, off)
            off += slen
        off += 4  # locktime
        raw_tx = raw[start:off]
        pres = raw[off]
        off += 1
        idx = None
        if pres == 1:
            idx, off = read_varint(raw, off)
        txs.append((raw_tx, pres, idx))
    require(off == len(raw), "pub-814435 exact end")
    parent_txid = hash256(txs[0][0])
    require(parent_txid in marked and txs[0][1] == 1 and txs[0][2] == 0, "pub-814435 parent BUMP link")
    require(txs[1][1] == 0 and txs[1][0][5:37] == parent_txid, "pub-814435 child spends parent")


def pack_source_outputs_py(outputs: list) -> bytes:
    return b"".join(struct.pack("<QI", sats, len(sc)) + sc for sats, sc in outputs)


def build_corpus():
    pin_text = BRC62_PIN_PATH.read_text(encoding="utf8")
    require(PUB_814435_BEEF_HEX in pin_text, "published 814435 hex not in pinned 0062.md")
    pub_814435 = bytes.fromhex(PUB_814435_BEEF_HEX)
    verify_pub_814435_independently(pub_814435)

    # Synthetic keys & real ECDSA low-S FORKID P2PKH spends
    priv_a, priv_b = 0x22, 0x33
    pub_a = sec_compressed(scalar_mul(priv_a, SECP_G))
    pub_b = sec_compressed(scalar_mul(priv_b, SECP_G))
    lock_a, lock_b = p2pkh_lock(pub_a), p2pkh_lock(pub_b)

    # Mined parent A (block 1000): 10000 sats to lock_a, 6000 sats to lock_b
    parent_a = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x01", 0xFFFFFFFF)],
        [(10000, lock_a), (6000, lock_b)],
        0,
    )
    txid_a = hash256(parent_a)

    # Second mined root R (block 1001): 8000 sats to lock_b
    root_r = serialize_tx(
        2,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x02\x01\x02", 0xFFFFFFFF)],
        [(8000, lock_b)],
        0,
    )
    txid_r = hash256(root_r)

    # Unmined child C spending (txid_a, 0) [10000] -> 9500 to lock_b (fee 500)
    child_c = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9500, lock_b)])
    txid_c = hash256(child_c)

    # 3rd-hop unmined payment D spending (txid_c, 0) [9500] -> 9100 to lock_a (fee 400; total 900)
    child_d = sign_p2pkh_tx(priv_b, [(txid_c, 0, 0xFFFFFFFF, 9500, lock_b)], [(9100, lock_a)])
    txid_d = hash256(child_d)

    # Conflicting child C2 spending same (txid_a, 0) [10000] -> 9400 to lock_b (fee 600)
    child_c2 = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(9400, lock_b)])

    # Same-tx duplicate spend of (txid_a, 0) twice
    dup_same_tx = sign_p2pkh_tx(
        priv_a,
        [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a), (txid_a, 0, 0xFFFFFFFF, 10000, lock_a)],
        [(9000, lock_b)],
    )

    # Insufficient input value: output 10001 > input 10000
    over_tx = sign_p2pkh_tx(priv_a, [(txid_a, 0, 0xFFFFFFFF, 10000, lock_a)], [(10001, lock_b)])

    # Corrupted signature byte in child_c
    bad_sig_c = bytearray(child_c)
    bad_sig_c[55] ^= 0x01
    bad_sig_c = bytes(bad_sig_c)

    # BUMPs & PoW headers
    sib = hash256(b"brc-62-sibling-leaf")
    bump_a = build_bump_2leaf(1000, txid_a, sib)
    root_1000 = hash256(txid_a + sib)
    bump_r = build_bump_1leaf(1001, txid_r)
    root_1001 = txid_r
    bump_forged = build_bump_2leaf(1000, hash256(b"not-parent-a"), sib)

    hdr_1000 = mine_header(b"\x00" * 32, root_1000, bits=0x207FFFFF, timestamp=1700000100)
    id_1000 = hash256(hdr_1000)
    hdr_1001 = mine_header(id_1000, root_1001, bits=0x207FFFFF, timestamp=1700000200)
    id_1001 = hash256(hdr_1001)
    # Forged non-PoW header (mainnet difficulty 0x1d00ffff, nonce 0)
    hdr_1000_nopow = struct.pack("<I", 1) + b"\x00" * 32 + root_1000 + struct.pack("<III", 1700000100, 0x1D00FFFF, 0)
    id_1000_nopow = hash256(hdr_1000_nopow)
    # Valid PoW header with wrong Merkle root at height 1000
    hdr_1000_wrongroot = mine_header(b"\x00" * 32, hash256(b"wrong-merkle-root"), bits=0x207FFFFF, timestamp=1700000100)
    id_1000_wrongroot = hash256(hdr_1000_wrongroot)

    # BRC-62 V1 (0100beef) packages
    v1_2tx = encode_beef_v1([bump_a], [(parent_a, 0), (child_c, None)])
    v1_3tx = encode_beef_v1([bump_a], [(parent_a, 0), (child_c, None), (child_d, None)])
    v1_multi = encode_beef_v1([bump_a, bump_r], [(parent_a, 0), (root_r, 1), (child_c, None)])
    v1_mined_only = encode_beef_v1([bump_a], [(parent_a, 0)])
    v1_child_only = encode_beef_v1([], [(child_c, None)])

    # Malformed & semantic negative V1 packages
    v1_bad_version = bytes.fromhex("0300beef") + v1_2tx[4:]
    v1_bad_presence = v1_2tx[:-1] + b"\x02"
    v1_bad_bump_idx = encode_beef_v1([bump_a], [(parent_a, 1), (child_c, None)])
    v1_truncated = v1_2tx[:-3]
    v1_trailing = v1_2tx + b"\x00"
    v1_forward_ref = encode_beef_v1([bump_a], [(child_c, None), (parent_a, 0)])
    v1_dup_txid = encode_beef_v1([bump_a], [(parent_a, 0), (parent_a, 0), (child_c, None)])
    v1_same_dup = encode_beef_v1([bump_a], [(parent_a, 0), (dup_same_tx, None)])
    v1_cross_conflict = encode_beef_v1([bump_a], [(parent_a, 0), (child_c, None), (child_c2, None)])
    v1_forged_bump = encode_beef_v1([bump_forged], [(parent_a, 0), (child_c, None)])
    v1_bad_sig = encode_beef_v1([bump_a], [(parent_a, 0), (bad_sig_c, None)])
    v1_over_value = encode_beef_v1([bump_a], [(parent_a, 0), (over_tx, None)])

    hdrs_ok = [hdr_1000.hex(), hdr_1001.hex()]
    rows = []

    def add_spv(cid, beef, hdrs=hdrs_ok, base_h=1000, has_anchor=1, anchor_h=1000,
                anchor_id=id_1000, min_fee=0, want_txid=b"", want_fee=0, status=0):
        rows.append(dict(
            id=cid, kind="spv", beef_hex=beef.hex(), headers_hex=hdrs,
            base_h=base_h, has_anchor=has_anchor, anchor_h=anchor_h,
            anchor_id_hex=anchor_id.hex() if has_anchor else "",
            min_fee=min_fee, want_txid_hex=want_txid.hex(), want_fee=want_fee, status=status,
        ))

    # Positive V1 SPV (R001, R003, R004, R008-R016)
    add_spv("beef-v1-2tx-ok", v1_2tx, min_fee=1, want_txid=txid_c, want_fee=500, status=0)
    add_spv("beef-v1-3tx-chain-ok", v1_3tx, min_fee=1, want_txid=txid_d, want_fee=900, status=0)
    add_spv("beef-v1-multi-root-ok", v1_multi, min_fee=1, want_txid=txid_c, want_fee=500, status=0)
    add_spv("beef-v1-mined-only-ok", v1_mined_only, min_fee=0, want_txid=txid_a, want_fee=0, status=0)

    # Negative V1 wire & format (R008, R009, R017)
    add_spv("beef-v1-bad-version", v1_bad_version, status=9)
    add_spv("beef-v1-bad-presence", v1_bad_presence, status=9)
    add_spv("beef-v1-bad-bump-index", v1_bad_bump_idx, status=9)
    add_spv("beef-v1-truncated", v1_truncated, status=9)
    add_spv("beef-v1-trailing-byte", v1_trailing, status=9)

    # Negative V1 graph & ordering (R004, R010, R013, R014)
    add_spv("beef-v1-missing-parent", v1_child_only, status=16)
    add_spv("beef-v1-forward-ref", v1_forward_ref, status=16)
    add_spv("beef-v1-dup-txid", v1_dup_txid, status=9)
    add_spv("beef-v1-same-tx-dup-spend", v1_same_dup, status=9)
    add_spv("beef-v1-cross-tx-conflict", v1_cross_conflict, status=9)
    add_spv("beef-v1-forged-bump-txid", v1_forged_bump, status=9)

    # Negative V1 SPV / anchor / PoW / script / value / policy (R002, R015, R016)
    add_spv("beef-v1-untrusted-anchor", v1_2tx, has_anchor=0, anchor_h=0, anchor_id=b"", status=10)
    add_spv("beef-v1-nopow-header", v1_2tx, hdrs=[hdr_1000_nopow.hex()], anchor_id=id_1000_nopow, status=9)
    add_spv("beef-v1-wrong-root", v1_2tx, hdrs=[hdr_1000_wrongroot.hex()], anchor_id=id_1000_wrongroot, status=9)
    add_spv("beef-v1-bad-script-sig", v1_bad_sig, status=15)
    add_spv("beef-v1-insufficient-value", v1_over_value, status=9)
    add_spv("beef-v1-fee-below-policy", v1_2tx, min_fee=600, status=18)

    # Sparse canonical-height SPV verification (R002, R015)
    rows.append(dict(
        id="beef-v1-sparse-multi-ok", kind="sparse", beef_hex=v1_multi.hex(),
        entries=[
            dict(height=1000, id_hex=id_1000.hex(), header_hex=hdr_1000.hex()),
            dict(height=1001, id_hex=id_1001.hex(), header_hex=hdr_1001.hex()),
        ],
        min_fee=1, want_txid_hex=txid_c.hex(), want_fee=500, status=0,
    ))
    rows.append(dict(
        id="beef-v1-sparse-missing-height", kind="sparse", beef_hex=v1_multi.hex(),
        entries=[dict(height=1000, id_hex=id_1000.hex(), header_hex=hdr_1000.hex())],
        min_fee=1, want_txid_hex="", want_fee=0, status=9,
    ))

    # Required header heights discovery (R002, R007, R011)
    rows.append(dict(id="beef-heights-pub-814435", kind="heights", beef_hex=pub_814435.hex(), want_heights=[814435], status=0))
    rows.append(dict(id="beef-heights-v1-multi", kind="heights", beef_hex=v1_multi.hex(), want_heights=[1000, 1001], status=0))
    rows.append(dict(id="beef-heights-v1-bad-presence", kind="heights", beef_hex=v1_bad_presence.hex(), want_heights=[], status=9))

    # Component merge (V1 parent + V1 child -> verified merged BEEF)
    rows.append(dict(
        id="beef-merge-v1-parent-child", kind="merge",
        left_hex=v1_mined_only.hex(), right_hex=v1_child_only.hex(),
        headers_hex=hdrs_ok, base_h=1000, anchor_id_hex=id_1000.hex(),
        min_fee=1, want_txid_hex=txid_c.hex(), want_fee=500, status=0,
    ))
    rows.append(dict(
        id="beef-merge-invalid-left", kind="merge",
        left_hex=v1_bad_presence.hex(), right_hex=v1_child_only.hex(),
        headers_hex=[], base_h=0, anchor_id_hex="", min_fee=0, want_txid_hex="", want_fee=0, status=9,
    ))

    # Source output resolution on V1 BEEF
    rows.append(dict(
        id="beef-sources-v1-ok", kind="sources", beef_hex=v1_2tx.hex(),
        points=[dict(txid_hex=txid_a.hex(), vout=0), dict(txid_hex=txid_a.hex(), vout=1)],
        want_packed_hex=pack_source_outputs_py([(10000, lock_a), (6000, lock_b)]).hex(),
        status=0,
    ))
    rows.append(dict(
        id="beef-sources-v1-missing-vout", kind="sources", beef_hex=v1_2tx.hex(),
        points=[dict(txid_hex=txid_a.hex(), vout=9)],
        want_packed_hex="",
        status=16,
    ))

    require(len(rows) == len({r["id"] for r in rows}), "unique case IDs")
    cli_v = dict(
        pub_814435=pub_814435,
        v1_2tx=v1_2tx,
        v1_3tx=v1_3tx,
        v1_multi=v1_multi,
        v1_bad_version=v1_bad_version,
        v1_bad_presence=v1_bad_presence,
        v1_trailing=v1_trailing,
        v1_forward_ref=v1_forward_ref,
        v1_dup_txid=v1_dup_txid,
        v1_cross_conflict=v1_cross_conflict,
        v1_bad_sig=v1_bad_sig,
        v1_over_value=v1_over_value,
        txid_c=txid_c,
        hdr_1000=hdr_1000,
        id_1000=id_1000,
        hdr_1001=hdr_1001,
    )
    wallet_fixture = dict(
        parent_raw_hex=parent_a.hex(),
        bump_a_hex=bump_a.hex(),
        child_raw_hex=child_c.hex(),
        txid_c_hex=txid_c.hex(),
        lock_a_hex=lock_a.hex(),
        lock_b_hex=lock_b.hex(),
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

    # 2. Offline CLI verifier (cli/verify.mjs op="beef" mode="graph" & op="spv-spend" mode="beef")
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
        ({"id": "cli-graph-v1-2tx-ok", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_2tx"].hex(), "view": view_ok},
         ("valid", "beef-graph", "")),
        ({"id": "cli-graph-v1-3tx-ok", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_3tx"].hex(), "view": view_ok},
         ("valid", "beef-graph", "")),
        ({"id": "cli-graph-v1-multi-root-ok", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_multi"].hex(), "view": view_ok},
         ("valid", "beef-graph", "")),
        ({"id": "cli-graph-v1-pub814435-unknown-height", "op": "beef", "mode": "graph", "beef_hex": cli_v["pub_814435"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "UnknownHeight")),
        ({"id": "cli-graph-v1-untrusted-anchor", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_2tx"].hex(), "view": view_unanchored},
         ("missing-context", "beef-graph", "untrusted-anchor")),
        ({"id": "cli-graph-v1-bad-version", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_bad_version"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "BadVersion")),
        ({"id": "cli-graph-v1-bad-presence", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_bad_presence"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "beef-parse")),
        ({"id": "cli-graph-v1-trailing", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_trailing"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "beef-parse")),
        ({"id": "cli-graph-v1-forward-ref", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_forward_ref"].hex(), "view": view_ok},
         ("missing-dependency", "beef-graph", "MissingDependency")),
        ({"id": "cli-graph-v1-dup-txid", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_dup_txid"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "DuplicateTxid")),
        ({"id": "cli-graph-v1-cross-conflict", "op": "beef", "mode": "graph", "beef_hex": cli_v["v1_cross_conflict"].hex(), "view": view_ok},
         ("invalid", "beef-graph", "ConflictingOutpoint")),
        ({"id": "cli-spv-v1-2tx-ok", "op": "spv-spend", "mode": "beef", "profile": "generic-package",
          "beef_hex": cli_v["v1_2tx"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("valid", "spv-package", cli_v["txid_c"].hex())),
        ({"id": "cli-spv-v1-over-value", "op": "spv-spend", "mode": "beef", "profile": "generic-package",
          "beef_hex": cli_v["v1_over_value"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("invalid", "spv-package", "InsufficientInputValue")),
        ({"id": "cli-spv-v1-bad-sig", "op": "spv-spend", "mode": "beef", "profile": "generic-package",
          "beef_hex": cli_v["v1_bad_sig"].hex(), "view": view_ok, "policy": {"flags": 29, "budget": 400}},
         ("invalid", "spv-package", None)),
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
        input=json.dumps({"id": "bad", "op": "beef", "mode": "graph", "beef_hex": "0100beef0000", "view": view_ok, "want": "valid"}) + "\n",
        text=True, capture_output=True,
    )
    require(r_bad.returncode == 1, f"CLI forbidden-key control expected exit 1, got {r_bad.returncode}")
    print(f"CLI_BRC62_OK count={len(cli_reqs)} ops=beef-graph,spv-spend", flush=True)


def c_line(r):
    k = r["kind"]
    if k == "spv":
        hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "spv", r["beef_hex"], hdrs, r["base_h"], r["has_anchor"],
            r["anchor_h"], r["anchor_id_hex"] or "-", r["min_fee"],
            r["want_txid_hex"] or "-", r["want_fee"], r["status"],
        )) + "\n"
    if k == "sparse":
        entries = ",".join(f"{e['height']}:{e['id_hex']}:{e['header_hex']}" for e in r["entries"]) if r["entries"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "sparse", r["beef_hex"], entries, r["min_fee"],
            r["want_txid_hex"] or "-", r["want_fee"], r["status"],
        )) + "\n"
    if k == "heights":
        hs = ",".join(str(h) for h in r["want_heights"]) if r["want_heights"] else "-"
        return f"{r['id']} heights {r['beef_hex']} {hs} {r['status']}\n"
    if k == "merge":
        hdrs = ",".join(r["headers_hex"]) if r["headers_hex"] else "-"
        return " ".join(str(x) for x in (
            r["id"], "merge", r["left_hex"], r["right_hex"], hdrs, r["base_h"],
            r["anchor_id_hex"] or "-", r["min_fee"], r["want_txid_hex"] or "-",
            r["want_fee"], r["status"],
        )) + "\n"
    if k == "sources":
        pts = "".join(p["txid_hex"] + struct.pack("<I", p["vout"]).hex() for p in r["points"])
        return f"{r['id']} sources {r['beef_hex']} {pts} {r['want_packed_hex'] or '-'} {r['status']}\n"
    raise ValueError(f"unknown kind {k}")


def replay(build, manifest, wallet_dir, work):
    raw_pin = BRC62_PIN_PATH.read_bytes()
    lf_pin = raw_pin.replace(b"\r\n", b"\n")
    pin_hashes = {hashlib.sha256(b).hexdigest() for b in (raw_pin, lf_pin, lf_pin.replace(b"\n", b"\r\n"))}
    require(BRC62_PIN_SHA256 in pin_hashes, f"BRC-62 pin mismatch: {pin_hashes}")
    print("PASS pin-0062", BRC62_PIN_SHA256, flush=True)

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
        "PASS c-spv-limit",
        "PASS c-heights-limit",
        "PASS c-merge-limit",
        "PASS c-sources-limit",
    ]
    # 1. Clean C pass
    c_proc = subprocess.run([exe, *workers], input="".join(map(c_line, rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_proc.returncode == 0, "C lane failed:\n" + c_proc.stderr + c_proc.stdout[-800:])
    got_c = [l for l in c_proc.stdout.splitlines() if l.startswith("PASS ")]
    require(got_c == expected_c_ids, f"C case mismatch: got {len(got_c)} expected {len(expected_c_ids)}")
    print(f"C_BRC62_OK cases={len(got_c)}", flush=True)

    # 2. Clean JS + unmodified bendbsv-wallet pass
    data_file = work / "cases.json"
    data_file.write_text(json.dumps(dict(cases=rows, walletFixture=wallet_fixture)), encoding="utf8")
    js_proc = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
    require(js_proc.returncode == 0 and js_proc.stdout.splitlines()[-1].startswith("WALLET_BRC62_OK"),
            "JS/wallet lane failed:\n" + js_proc.stderr[-1200:] + js_proc.stdout[-800:])
    print(js_proc.stdout.splitlines()[-1], flush=True)

    # 3. Distinguishing C negative control (replace forward-ref with valid V1 -> fails at beef-v1-forward-ref)
    mut_rows = [dict(r) for r in rows]
    target = next(r for r in mut_rows if r["id"] == "beef-v1-forward-ref")
    target["beef_hex"] = cli_v["v1_2tx"].hex()
    c_ctrl = subprocess.run([exe, *workers], input="".join(map(c_line, mut_rows)),
                            cwd=work, text=True, capture_output=True)
    require(c_ctrl.returncode == 1 and c_ctrl.stderr.startswith("FAIL beef-v1-forward-ref line="),
            "C negative control failed: " + c_ctrl.stderr)
    print("PASS control-c-beef-forward-ref", flush=True)

    # 4. Distinguishing Bend-decision bypass controls on disposable consumer_core.mjs
    core_mjs = work / "node_modules/@bendbsv/core/esm/consumer_core.mjs"
    orig_core = core_mjs.read_text(encoding="utf8")
    try:
        # 4a. Bypass Bend's V1 trailing-byte check -> client.mjs fails on beef-v1-trailing-byte
        m_trail = re.search(
            r'(function \$______pkgs_transactions_beef_wire_done_beef\([^)]*\)\s*\{\s*if \()(_is_nil_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_trail is not None, "missing done_beef anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_trail.start(2)] + "true" + orig_core[m_trail.end(2):],
            encoding="utf8",
        )
        js_ctrl_trail = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_trail.returncode == 1 and "beef-v1-trailing-byte" in js_ctrl_trail.stderr,
                "Bend bypass trailing control failed: " + js_ctrl_trail.stderr[-600:])
        print("PASS control-bend-bypass-beef-trailing", flush=True)

        # 4b. Bypass Bend's conflicting-outpoint spend check -> client.mjs fails on beef-v1-cross-tx-conflict
        m_conf = re.search(
            r'(function \$______pkgs_transactions_beef_validate_inputs_spend_go\([^)]*\)\s*\{\s*if \()(_member_\d+)(\)\s*\{)',
            orig_core,
        )
        require(m_conf is not None, "missing inputs_spend_go anchor in consumer_core.mjs")
        core_mjs.write_text(
            orig_core[:m_conf.start(2)] + "false" + orig_core[m_conf.end(2):],
            encoding="utf8",
        )
        js_ctrl_conf = subprocess.run(["node", "client.mjs", str(data_file)], cwd=work, text=True, capture_output=True)
        require(js_ctrl_conf.returncode == 1 and "beef-v1-cross-tx-conflict" in js_ctrl_conf.stderr,
                "Bend bypass conflict control failed: " + js_ctrl_conf.stderr[-600:])
        print("PASS control-bend-bypass-beef-conflict", flush=True)
    finally:
        core_mjs.write_text(orig_core, encoding="utf8")

    print(f"BRC62_OK cases={len(rows)} lanes=Bend,CLI,C,JS wallet=buildMinedBeef,mergeRawTxIntoBeef,beefSourceOutputs,verifySpv controls=c-forward-ref,bend-bypass-trailing,bend-bypass-conflict")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--wallet", type=Path, default=ROOT.parent / "bendbsv-wallet")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="brc62-") as tmp:
        replay(args.build.resolve(), json.loads(args.manifest.read_bytes()), args.wallet.resolve(), Path(tmp))
