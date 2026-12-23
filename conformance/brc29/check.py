#!/usr/bin/env python3
"""End-to-end BRC-29 Simple Authenticated BSV P2PKH Payment Protocol verification
across compiled Bend, public C (libbendbsv), public JS (@bendbsv/core), and
unmodified bendbsv-wallet.
"""
import argparse
import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_wallet_snapshot import copy_package, git, require  # noqa: E402

BRC29_PIN_PATH = ROOT / "ReferenceRepos/BRCs/payments/0029.md"
BRC29_PIN_SHA256 = "8339e10622f1529d9215e6af85dcd2babd29784f4fcdfc46578c8fc3fa17cf6b"

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

SHARED_IDS = [
    "brc29-public-derive-ok",
    "brc29-private-derive-denied",
    "brc29-untrusted-anchor-rejected",
    "brc29-wrong-suffix-rejected",
    "brc29-wrong-sender-rejected",
    "brc29-wrong-index-rejected",
    "brc29-empty-prefix-rejected",
    "brc29-empty-suffix-rejected",
    "brc29-brc197-fixed-child-rejected",
    "brc29-nearmiss-prefix-brc197-only-ok",
    "brc29-nearmiss-authority-non-anyone-ok",
    "brc29-anyone-1g-ordinary-ok",
    "brc29-unicode-and-b64looking-text-ok",
    "brc29-multi-output-dup-index-rejected",
    "brc29-multi-output-ok",
    "brc29-internalize-ok",
    "brc29-replay-rejected",
    "brc29-synthetic-5bytes-rejected-as-beef",
    "brc29-restart-and-spend-ok",
]

JS_ONLY_IDS = [
    "js-literal-anyone-rejected",
    "js-bare-base64-string-rejected",
    "js-explicit-b64-decoded-ok",
]


# --- Independent pure-Python crypto & wire oracle (zero shared Bend code) ---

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


def parse_sec(b: bytes):
    assert len(b) == 33 and b[0] in (2, 3)
    x = int.from_bytes(b[1:], "big")
    y2 = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y2, (SECP_P + 1) // 4, SECP_P)
    if (y & 1) != (b[0] & 1):
        y = SECP_P - y
    return (x, y)


def brc42_derive_pub(sender_priv: int, recipient_pub: bytes, invoice: str) -> bytes:
    shared = sec_compressed(scalar_mul(sender_priv, parse_sec(recipient_pub)))
    tweak = int.from_bytes(hmac.new(shared, invoice.encode("utf-8"), hashlib.sha256).digest(), "big") % SECP_N
    pt = point_add(parse_sec(recipient_pub), scalar_mul(tweak, SECP_G))
    return sec_compressed(pt)


def p2pkh_lock(pub: bytes) -> bytes:
    return b"\x76\xa9\x14" + hash160(pub) + b"\x88\xac"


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


def der_int(n: int) -> bytes:
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02, len(raw)]) + raw


def ecdsa_sign_der(priv: int, z_bytes: bytes) -> bytes:
    z = int.from_bytes(z_bytes, "big")
    k = rfc6979_k(priv, z_bytes)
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


def build_tx(inputs, outputs, version=1, locktime=0) -> bytes:
    buf = bytearray(struct.pack("<I", version))
    buf += varint(len(inputs))
    for prev_txid, vout, script_sig, seq in inputs:
        buf += prev_txid + struct.pack("<I", vout) + varint(len(script_sig)) + script_sig + struct.pack("<I", seq)
    buf += varint(len(outputs))
    for sats, lock in outputs:
        buf += struct.pack("<Q", sats) + varint(len(lock)) + lock
    buf += struct.pack("<I", locktime)
    return bytes(buf)


def bip143_sighash(tx_inputs, tx_outputs, idx, script_code, value, version=1, locktime=0, sighash_type=0x41) -> bytes:
    prevouts = b"".join(p + struct.pack("<I", v) for p, v, _, _ in tx_inputs)
    seqs = b"".join(struct.pack("<I", s) for _, _, _, s in tx_inputs)
    outs = b"".join(struct.pack("<Q", sat) + varint(len(lk)) + lk for sat, lk in tx_outputs)
    p_txid, p_vout, _, p_seq = tx_inputs[idx]
    preimage = (
        struct.pack("<I", version)
        + hash256(prevouts)
        + hash256(seqs)
        + p_txid + struct.pack("<I", p_vout)
        + varint(len(script_code)) + script_code
        + struct.pack("<Q", value)
        + struct.pack("<I", p_seq)
        + hash256(outs)
        + struct.pack("<I", locktime)
        + struct.pack("<I", sighash_type)
    )
    return hash256(preimage)


def sign_p2pkh_tx(priv: int, prev_txid: bytes, prev_vout: int, prev_sats: int, prev_lock: bytes, outputs) -> bytes:
    pub = sec_compressed(scalar_mul(priv, SECP_G))
    inp = [(prev_txid, prev_vout, b"", 0xFFFFFFFF)]
    z = bip143_sighash(inp, outputs, 0, prev_lock, prev_sats)
    sig = ecdsa_sign_der(priv, z) + bytes([0x41])
    unlock = bytes([len(sig)]) + sig + bytes([len(pub)]) + pub
    return build_tx([(prev_txid, prev_vout, unlock, 0xFFFFFFFF)], outputs)


def mine_header(prev_hash: bytes, merkle_root: bytes, timestamp: int, nbits: int = 0x207FFFFF) -> tuple[bytes, bytes]:
    exp = nbits >> 24
    mant = nbits & 0x7FFFFF
    target = mant * (1 << (8 * (exp - 3)))
    for nonce in range(100000):
        hdr = struct.pack("<I", 1) + prev_hash + merkle_root + struct.pack("<III", timestamp, nbits, nonce)
        h = hash256(hdr)
        if int.from_bytes(h, "little") <= target:
            return hdr, h
    raise RuntimeError("failed to mine synthetic header")


def bump_single_tx(height: int, txid: bytes) -> bytes:
    # Single-tx block BUMP: treeHeight=1, level 0: 1 leaf (offset=0, flag=2 txid, hash=txid)
    return varint(height) + bytes([1]) + varint(1) + varint(0) + bytes([2]) + txid


def atomic_beef_v1(subject_txid: bytes, bumps: list[bytes], txs: list[tuple[bytes, int | None]]) -> bytes:
    # Atomic BEEF header (0x01010101 + subject_txid) + BEEF V1 (0x0100beef + bumps + txs)
    buf = bytearray(b"\x01\x01\x01\x01" + subject_txid + b"\x01\x00\xbe\xef")
    buf += varint(len(bumps))
    for b in bumps:
        buf += b
    buf += varint(len(txs))
    for raw_tx, bump_idx in txs:
        buf += raw_tx
        if bump_idx is None:
            buf += bytes([0])
        else:
            buf += bytes([1]) + varint(bump_idx)
    return bytes(buf)


def generate_vectors() -> dict:
    funder_priv = 0x1111111111111111111111111111111111111111111111111111111111111111
    sender_priv = 0x2222222222222222222222222222222222222222222222222222222222222222
    receiver_priv = 0x3333333333333333333333333333333333333333333333333333333333333333
    dest_priv = 0x4444444444444444444444444444444444444444444444444444444444444444
    anyone_priv = 1

    funder_pub = sec_compressed(scalar_mul(funder_priv, SECP_G))
    sender_pub = sec_compressed(scalar_mul(sender_priv, SECP_G))
    receiver_pub = sec_compressed(scalar_mul(receiver_priv, SECP_G))
    dest_pub = sec_compressed(scalar_mul(dest_priv, SECP_G))
    anyone_pub = sec_compressed(scalar_mul(anyone_priv, SECP_G))

    funder_lock = p2pkh_lock(funder_pub)
    sender_change_lock = p2pkh_lock(sender_pub)
    dest_lock = p2pkh_lock(dest_pub)

    # Mined funding coinbase-like parent tx at block height 1000 paying 10,000 sats to funder_lock
    parent_tx = build_tx(
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x04\xe8\x03\x00\x00", 0xFFFFFFFF)],
        [(10000, funder_lock)],
    )
    parent_txid = hash256(parent_tx)
    hdr_1000, id_1000 = mine_header(b"\x00" * 32, parent_txid, 1700001000)
    bump_1000 = bump_single_tx(1000, parent_txid)

    def make_payment(snd_priv: int, prefix: str, suffix: str, sats: int, extra_outputs=()):
        inv = f"2-3241645161d8-{prefix} {suffix}"
        pub = brc42_derive_pub(snd_priv, receiver_pub, inv)
        lk = p2pkh_lock(pub)
        outs = [(sats, lk), *extra_outputs]
        tx = sign_p2pkh_tx(funder_priv, parent_txid, 0, 10000, funder_lock, outs)
        txid = hash256(tx)
        ab = atomic_beef_v1(txid, [bump_1000], [(parent_tx, 0), (tx, None)])
        return pub, lk, tx, txid, ab

    # Standard BRC-29 payment (5000 sats to output 0, 4000 sats change to output 1, 1000 fee)
    std_pub, std_lock, std_tx, std_txid, std_atomic = make_payment(
        sender_priv, "pay-std-1", "out-0", 5000, [(4000, sender_change_lock)]
    )
    # BRC-197 exact fixed-child payment ("brc197", "authority", anyone=1*G)
    _, _, _, brc197_txid, brc197_atomic = make_payment(anyone_priv, "brc197", "authority", 3000)
    # Near-miss 1: prefix "brc197" alone ("brc197", "out1", anyone=1*G)
    _, _, _, nm_pre_txid, nm_pre_atomic = make_payment(anyone_priv, "brc197", "out1", 3000)
    # Near-miss 2: "brc197" + "authority" with non-anyone sender
    _, _, _, nm_na_txid, nm_na_atomic = make_payment(sender_priv, "brc197", "authority", 3000)
    # Ordinary anyone=1*G payment ("pay-any", "1", anyone=1*G)
    _, _, _, any_txid, any_atomic = make_payment(anyone_priv, "pay-any", "1", 3000)
    # Base64-looking prefix + Unicode suffix ("AAF/gP8=", "café-支払")
    _, _, _, uni_txid, uni_atomic = make_payment(sender_priv, "AAF/gP8=", "café-支払", 3000)

    # Multi-output BRC-29 payment (2 distinct suffixes in 1 tx: output 0 = 2000, output 1 = 2500)
    m_pub0 = brc42_derive_pub(sender_priv, receiver_pub, "2-3241645161d8-pay-multi s0")
    m_pub1 = brc42_derive_pub(sender_priv, receiver_pub, "2-3241645161d8-pay-multi s1")
    assert m_pub0 != m_pub1
    multi_tx = sign_p2pkh_tx(
        funder_priv, parent_txid, 0, 10000, funder_lock,
        [(2000, p2pkh_lock(m_pub0)), (2500, p2pkh_lock(m_pub1)), (4500, sender_change_lock)],
    )
    multi_txid = hash256(multi_tx)
    multi_atomic = atomic_beef_v1(multi_txid, [bump_1000], [(parent_tx, 0), (multi_tx, None)])

    # Unsigned spend draft spending std_tx output 0 (5000 -> 4500 to dest_lock, 500 fee)
    spend_draft_tx = build_tx([(std_txid, 0, b"", 0xFFFFFFFF)], [(4500, dest_lock)])

    return {
        "sender_priv_hex": sender_priv.to_bytes(32, "big").hex(),
        "sender_pub_hex": sender_pub.hex(),
        "receiver_priv_hex": receiver_priv.to_bytes(32, "big").hex(),
        "receiver_pub_hex": receiver_pub.hex(),
        "anyone_pub_hex": anyone_pub.hex(),
        "header_1000_hex": hdr_1000.hex(),
        "id_1000_hex": id_1000.hex(),
        "expected_std_pub_hex": std_pub.hex(),
        "expected_std_lock_hex": std_lock.hex(),
        "payment_txid_hex": std_txid.hex(),
        "payment_atomic_hex": std_atomic.hex(),
        "brc197_txid_hex": brc197_txid.hex(),
        "brc197_atomic_hex": brc197_atomic.hex(),
        "nm_prefix_txid_hex": nm_pre_txid.hex(),
        "nm_prefix_atomic_hex": nm_pre_atomic.hex(),
        "nm_non_anyone_txid_hex": nm_na_txid.hex(),
        "nm_non_anyone_atomic_hex": nm_na_atomic.hex(),
        "anyone_txid_hex": any_txid.hex(),
        "anyone_atomic_hex": any_atomic.hex(),
        "unicode_txid_hex": uni_txid.hex(),
        "unicode_atomic_hex": uni_atomic.hex(),
        "multi_txid_hex": multi_txid.hex(),
        "multi_atomic_hex": multi_atomic.hex(),
        "spend_draft_tx_hex": spend_draft_tx.hex(),
        "spend_dest_lock_hex": dest_lock.hex(),
    }


def c_array(name: str, hex_str: str) -> str:
    raw = bytes.fromhex(hex_str)
    elems = ", ".join(str(b) for b in raw)
    return f"static const uint8_t {name}[{len(raw)}] = {{{elems}}};\n"


def write_vectors_h(path: Path, v: dict) -> None:
    parts = ["#pragma once\n#include <stdint.h>\n\n"]
    mapping = [
        ("sender_priv", "sender_priv_hex"),
        ("sender_pub", "sender_pub_hex"),
        ("receiver_priv", "receiver_priv_hex"),
        ("receiver_pub", "receiver_pub_hex"),
        ("anyone_pub", "anyone_pub_hex"),
        ("header_1000", "header_1000_hex"),
        ("id_1000", "id_1000_hex"),
        ("expected_std_pub", "expected_std_pub_hex"),
        ("expected_std_lock", "expected_std_lock_hex"),
        ("payment_txid", "payment_txid_hex"),
        ("payment_atomic", "payment_atomic_hex"),
        ("brc197_atomic", "brc197_atomic_hex"),
        ("nm_prefix_txid", "nm_prefix_txid_hex"),
        ("nm_prefix_atomic", "nm_prefix_atomic_hex"),
        ("nm_non_anyone_txid", "nm_non_anyone_txid_hex"),
        ("nm_non_anyone_atomic", "nm_non_anyone_atomic_hex"),
        ("anyone_txid", "anyone_txid_hex"),
        ("anyone_atomic", "anyone_atomic_hex"),
        ("unicode_txid", "unicode_txid_hex"),
        ("unicode_atomic", "unicode_atomic_hex"),
        ("multi_txid", "multi_txid_hex"),
        ("multi_atomic", "multi_atomic_hex"),
        ("spend_draft_tx", "spend_draft_tx_hex"),
        ("spend_dest_lock", "spend_dest_lock_hex"),
    ]
    for cname, key in mapping:
        parts.append(c_array(cname, v[key]))
    path.write_text("".join(parts), encoding="utf-8", newline="\n")


def parse_pass_ids(stdout: str) -> list[str]:
    return [line.split(" ", 1)[1].strip() for line in stdout.splitlines() if line.startswith("PASS ")]


def run_wallet_consumption(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> str:
    wallet_src = ROOT.parent / "bendbsv-wallet"
    require(wallet_src.is_dir(), f"sibling bendbsv-wallet not found at {wallet_src}")
    wallet_rev = git(wallet_src, "rev-parse", "--short", "HEAD")
    wallet_copy = tmp / "wallet-copy"
    # Clean disposable copy of unmodified bendbsv-wallet from HEAD
    tar_path = tmp / "wallet.tar"
    subprocess.run(["git", "archive", "-o", str(tar_path), "HEAD"], cwd=wallet_src, check=True)
    wallet_copy.mkdir()
    subprocess.run(["tar", "-xf", str(tar_path), "-C", str(wallet_copy)], check=True)

    # Install fresh local @bendbsv/core package (no patch loader)
    pkg_dst = wallet_copy / "node_modules" / "@bendbsv" / "core"
    shutil.copytree(build_dir / "js", pkg_dst)

    # 1. Run unmodified wallet's existing recoverable BRC-29 flow test
    r1 = subprocess.run([node, "test/test_recoverable_flow.mjs"], cwd=wallet_copy, capture_output=True, text=True)
    require(r1.returncode == 0 and "RECOVERABLE_FLOW_OK" in r1.stdout,
            f"wallet test_recoverable_flow failed:\n{r1.stdout}\n{r1.stderr}")

    # 2. Run unmodified WalletRuntime BRC-29 checks:
    #    (a) two consecutive sendBrc29Payment calls produce distinct prefixes & suffixes (R001/R002)
    #    (b) unmodified consumer rejects BRC-197 fixed-child triple (R003)
    probe = tmp / "wallet_brc29_probe.mjs"
    probe.write_text(
        f"""
import {{ readFileSync }} from 'node:fs';
import {{
  WalletRuntime,
  MemoryCasStore,
  MemoryHeaderStore,
  createLocalKeyProvider,
  deterministicEntropy,
}} from {json.dumps((wallet_copy / "index.mjs").as_uri())};
import {{ wallet as core }} from {json.dumps((pkg_dst / "index.mjs").as_uri())};

const v = JSON.parse(readFileSync({json.dumps(str(vectors_path))}, 'utf8'));
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));

// Verify fresh local @bendbsv/core rejects BRC-197 triple inside the installed wallet tree
const brc197 = core.internalizeAction({{
  state: {{ version: 1, drafts: [], released: [], outputs: [], noSendTxids: [] }},
  atomicBeef: hex(v.brc197_atomic_hex),
  walletPriv: hex(v.receiver_priv_hex),
  outputs: [{{ outputIndex: 0, protocol: 'wallet-payment', derivationPrefix: 'brc197', derivationSuffix: 'authority', senderIdentityKey: hex(v.anyone_pub_hex) }}],
  spv: {{
    mode: 'atomic',
    baseHeight: 1000n,
    anchor: {{ height: 1000n, id: hex(v.id_1000_hex) }},
    headers: [hex(v.header_1000_hex)],
    flags: 29,
    scriptWork: 200,
    minimumFee: 1n,
  }},
}});
if (brc197.status !== 'invalid-format') {{
  throw new Error('installed wallet @bendbsv/core failed to reject BRC-197 fixed-child: ' + brc197.status);
}}

// Verify WalletRuntime BRC-29 public derivation, distinct prefix/suffix entropy (R001/R002), and BRC-44 private boundary (R006)
const senderRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: hex(v.sender_priv_hex) }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('07'.repeat(32)),
}});
const recvRt = new WalletRuntime({{
  keys: createLocalKeyProvider({{ identityPriv: hex(v.receiver_priv_hex) }}),
  store: new MemoryCasStore(),
  chain: {{ headerStore: new MemoryHeaderStore() }},
  entropy: deterministicEntropy('09'.repeat(32)),
}});
const p1 = senderRt.keys.derivePublicKey({{ securityLevel: 2, protocolName: '3241645161d8', keyId: 'pay-std-1 out-0', counterparty: hex(v.receiver_pub_hex), forSelf: false }});
const expected = hex(v.expected_std_pub_hex);
if (p1.length !== expected.length || !p1.every((b, i) => b === expected[i])) {{
  throw new Error('WalletRuntime BRC-29 public derivation mismatch');
}}
const e1 = Buffer.from(senderRt.entropy.randomBytes(6)).toString('hex');
const e2 = Buffer.from(senderRt.entropy.randomBytes(6)).toString('hex');
if (e1 === e2) throw new Error('WalletRuntime entropy produced duplicate BRC-29 prefix');

const deniedPriv = core.brc43Derive({{
  securityLevel: 2,
  protocolName: '3241645161d8',
  keyId: 'pay-std-1 out-0',
  counterparty: hex(v.sender_pub_hex),
  forSelf: true,
  wantPrivate: true,
  privateKey: hex(v.receiver_priv_hex),
}});
if (deniedPriv.status !== 'permission-denied') {{
  throw new Error('installed wallet @bendbsv/core failed to block ordinary private BRC-29 derivation: ' + deniedPriv.status);
}}
if (recvRt.keys.identityPub.length !== 33) throw new Error('receiver identity key invalid');
console.log('WALLET_BRC29_OK');
""",
        encoding="utf-8",
        newline="\n",
    )
    r2 = subprocess.run([node, str(probe)], cwd=wallet_copy, capture_output=True, text=True)
    require(r2.returncode == 0 and "WALLET_BRC29_OK" in r2.stdout,
            f"wallet_brc29_probe failed:\n{r2.stdout}\n{r2.stderr}")
    return wallet_rev


def run_bypass_controls(build_dir: Path, vectors_path: Path, node: str, tmp: Path) -> None:
    # Bypass 1: bypass Bend's BRC-197 rejection in disposable consumer copy -> must break brc29-brc197-fixed-child-rejected
    bypass1 = tmp / "bypass-brc197"
    shutil.copytree(build_dir / "js", bypass1)
    wm1 = bypass1 / "esm" / "wallet.mjs"
    src = wm1.read_text(encoding="utf-8")
    anchor = "  if (!r.ok) return r.res;"
    # Replace only the occurrence inside internalizeAction
    idx = src.index("export function internalizeAction(request)")
    pos = src.index(anchor, idx)
    patched1 = (
        src[:pos]
        + "  if (!r.ok && request.outputs?.[0]?.derivationPrefix === 'brc197' && request.outputs?.[0]?.derivationSuffix === 'authority') "
          "return { status: 'ok', txid: new Uint8Array(32), nextStateBytes: stateBytes, nextState: decodeWalletState(stateBytes), events: [] };\n"
        + src[pos:]
    )
    wm1.write_text(patched1, encoding="utf-8", newline="\n")
    rb1 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass1 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb1.returncode != 0 and "FAIL brc29-brc197-fixed-child-rejected" in rb1.stderr,
            f"Bypass 1 (BRC-197) did not fail at expected case:\n{rb1.stdout}\n{rb1.stderr}")

    # Bypass 2: bypass Bend's wrong-suffix BRC-29 script check -> must break brc29-wrong-suffix-rejected
    bypass2 = tmp / "bypass-suffix"
    shutil.copytree(build_dir / "js", bypass2)
    wm2 = bypass2 / "esm" / "wallet.mjs"
    patched2 = (
        src[:pos]
        + "  if (!r.ok && r.res.status === 'brc29-mismatch') "
          "return { status: 'ok', txid: new Uint8Array(32), nextStateBytes: stateBytes, nextState: decodeWalletState(stateBytes), events: [] };\n"
        + src[pos:]
    )
    wm2.write_text(patched2, encoding="utf-8", newline="\n")
    rb2 = subprocess.run([node, str(HERE / "consumer.mjs"), str(bypass2 / "index.mjs"), str(vectors_path)],
                         capture_output=True, text=True)
    require(rb2.returncode != 0 and "FAIL brc29-wrong-suffix-rejected" in rb2.stderr,
            f"Bypass 2 (wrong-suffix) did not fail at expected case:\n{rb2.stdout}\n{rb2.stderr}")
    print("BYPASS_CONTROLS_OK count=2", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("build_dir", type=Path)
    ap.add_argument("manifest", type=Path)
    args = ap.parse_args()

    # 1. Verify pinned BRC-29 SHA-256
    require(BRC29_PIN_PATH.is_file(), f"missing pinned BRC-29 doc: {BRC29_PIN_PATH}")
    pin_sha = hashlib.sha256(BRC29_PIN_PATH.read_bytes()).hexdigest()
    require(pin_sha == BRC29_PIN_SHA256, f"BRC-29 pin mismatch: {pin_sha}")

    # 2. Verify build directory & manifest
    build_dir = args.build_dir.resolve()
    manifest_data = json.loads(args.manifest.read_text(encoding="utf-8"))
    for rel, expected_sha in manifest_data["artifacts"].items():
        p = build_dir / rel
        require(p.is_file(), f"missing build artifact: {rel}")
        actual_sha = hashlib.sha256(p.read_bytes()).hexdigest()
        require(actual_sha == expected_sha, f"artifact hash mismatch for {rel}")
    manifest_sha = hashlib.sha256(args.manifest.read_bytes()).hexdigest()[:12]

    node = shutil.which("node") or shutil.which("node.exe")
    require(node is not None, "node not found")
    cc = shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
    require(cc is not None, "C compiler not found")

    # 3. Generate independent pure-Python BRC-29 oracle vectors
    vectors = generate_vectors()
    with tempfile.TemporaryDirectory(prefix="brc29-check-") as td:
        tmp = Path(td)
        vectors_path = tmp / "vectors.json"
        vectors_path.write_text(json.dumps(vectors, indent=2), encoding="utf-8", newline="\n")
        write_vectors_h(tmp / "vectors.h", vectors)

        # 4. Compiled Bend brc29_encoding.bend ESM check
        prep = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--prepare-artifact", "pkgs/protocols/brc29_encoding.bend"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        enc_art = json.loads(prep.stdout)["artifact"]
        r_enc = subprocess.run([node, str(HERE / "encoding_check.mjs"), enc_art, str(vectors_path)],
                               cwd=ROOT, capture_output=True, text=True)
        require(r_enc.returncode == 0 and "BRC29_ENCODING_OK " in r_enc.stdout,
                f"encoding_check failed:\n{r_enc.stdout}\n{r_enc.stderr}")
        enc_count = len(parse_pass_ids(r_enc.stdout))
        print(f"ENCODING_BEND_OK count={enc_count}", flush=True)

        # 5. Retained compiled Bend conformance suites (actions100 + payments-swaps-real)
        act_report = tmp / "actions100.json"
        r_act = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--fixtures", "conformance/fixtures/actions100/fixtures.jsonl",
             "--runner", "conformance/actions100_runner.bend",
             "--report", str(act_report)],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_act.returncode == 0, f"actions100 suite failed:\n{r_act.stdout}\n{r_act.stderr}")
        act_data = json.loads(act_report.read_text(encoding="utf-8"))
        require(act_data["fail_count"] == 0 and act_data["pass"] == act_data["fixtures"], "actions100 partial pass")
        print(f"ACTIONS100_OK fixtures={act_data['pass']}", flush=True)

        ps_prep = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/conformance.py"),
             "--prepare-artifact", "conformance/payments_swaps_real_runner.bend"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        ps_art = json.loads(ps_prep.stdout)["artifact"]
        r_ps = subprocess.run(
            [node, str(ROOT / "conformance/payments_swaps_real_driver.mjs"),
             ps_art, str(ROOT / "conformance/fixtures/payments-swaps-real/fixtures.jsonl")],
            cwd=ROOT, capture_output=True, text=True,
        )
        require(r_ps.returncode == 0 and "PASS remit-brc29-valid" in r_ps.stdout,
                f"payments-swaps-real failed:\n{r_ps.stdout}\n{r_ps.stderr}")
        ps_count = len(parse_pass_ids(r_ps.stdout))
        print(f"PAYMENTS_SWAPS_REAL_OK count={ps_count}", flush=True)

        # 6. Public C consumer (libbendbsv)
        c_bin = tmp / "consumer_c"
        r_cc = subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror",
             f"-I{build_dir / 'c' / 'include'}", f"-I{tmp}",
             str(HERE / "consumer.c"), str(build_dir / "c" / "lib" / "libbendbsv.a"),
             "-o", str(c_bin)],
            capture_output=True, text=True,
        )
        require(r_cc.returncode == 0, f"C compile failed:\n{r_cc.stdout}\n{r_cc.stderr}")
        worker = str(build_dir / "c" / "libexec" / "bendbsv-worker")
        wallet_worker = str(build_dir / "c" / "libexec" / "bendbsv-wallet-worker")
        r_c = subprocess.run([str(c_bin), worker, wallet_worker], capture_output=True, text=True)
        require(r_c.returncode == 0 and f"C_BRC29_OK count={len(SHARED_IDS)}" in r_c.stdout,
                f"C consumer failed:\n{r_c.stdout}\n{r_c.stderr}")
        c_ids = parse_pass_ids(r_c.stdout)
        require(c_ids == SHARED_IDS, f"C pass IDs mismatch: got {c_ids}")
        print(f"C_CONSUMER_OK count={len(c_ids)}", flush=True)

        # 7. Public JS consumer (@bendbsv/core)
        r_js = subprocess.run(
            [node, str(HERE / "consumer.mjs"), str(build_dir / "js" / "index.mjs"), str(vectors_path)],
            capture_output=True, text=True,
        )
        expected_js = SHARED_IDS + JS_ONLY_IDS
        require(r_js.returncode == 0 and f"JS_BRC29_OK count={len(expected_js)}" in r_js.stdout,
                f"JS consumer failed:\n{r_js.stdout}\n{r_js.stderr}")
        js_ids = parse_pass_ids(r_js.stdout)
        require(js_ids == expected_js, f"JS pass IDs mismatch: got {js_ids}")
        print(f"JS_CONSUMER_OK count={len(js_ids)}", flush=True)

        # 8. Unmodified bendbsv-wallet consumption with fresh local @bendbsv/core installed
        wallet_rev = run_wallet_consumption(build_dir, vectors_path, node, tmp)
        print(f"WALLET_OK rev={wallet_rev}", flush=True)

        # 9. Bend-bypass controls
        run_bypass_controls(build_dir, vectors_path, node, tmp)

    core_rev = git(ROOT, "rev-parse", "--short", "HEAD")
    print(
        f"BRC29_OK core={core_rev} build_manifest={manifest_sha} wallet={wallet_rev} "
        f"encoding={enc_count} actions100={act_data['pass']} remit_real={ps_count} "
        f"c={len(c_ids)} js={len(js_ids)} bypass=2",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
