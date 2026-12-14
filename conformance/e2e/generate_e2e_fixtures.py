#!/usr/bin/env python3
"""
Generate real-parameter End-to-End (E2E) and Public CLI verification fixtures
for bsv-plan-e2e-fixtures.

Pure Python 3 stdlib only (no external crypto packages; includes exact pure-Python
secp256k1, RFC-6979 low-S DER signing, RIPEMD-160, BIP-143/FORKID sighash,
BRC-12 raw tx, BRC-30 EF, BRC-74 BUMP, PoW regtest headers, BRC-62/96 BEEF V2,
BRC-95 Atomic BEEF, and BRC-42/43/29 key derivation).

Pinned interop bytes:
  - BRC-77 / BRC-78 envelopes and BRC-52/53 certificate bytes are imported
    verbatim from the pinned @bsv/sdk@4.0.1 interop vectors in
    conformance/fixtures/batch-v-worker/{messages,certificates}-interop/.
  - BRC-161/176 BSV-21 proof packets are imported verbatim from
    conformance/fixtures/bsv21-validate/fixtures.jsonl.

Outputs (all under conformance/e2e/):
  - fixtures.jsonl       Unified dual-build (JS/ESM + Native C) E2E suite
  - cli_requests.ndjson  Public offline verification requests for cli/verify.mjs
                         (strictly free of forbidden desired-verdict keys)
  - cli_expected.json    Expected structured verdicts for cli_requests.ndjson
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import runpy
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = Path(__file__).resolve().parent

# ==============================================================================
# 1. Pure-Python Cryptographic Primitives (RIPEMD-160, secp256k1, RFC-6979)
# ==============================================================================

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_G = (SECP_GX, SECP_GY)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def ripemd160(msg: bytes) -> bytes:
    def rol(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x & 0xFFFFFFFF) & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & 0xFFFFFFFF))
        return x ^ (y | (~z & 0xFFFFFFFF))

    K_L = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    K_R = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    R_L = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ]
    R_R = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ]
    S_L = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    ]
    S_R = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    ]
    ml = len(msg) * 8
    padded = msg + b"\x80"
    while len(padded) % 64 != 56:
        padded += b"\x00"
    padded += struct.pack("<Q", ml)
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for i in range(0, len(padded), 64):
        X = struct.unpack("<16I", padded[i : i + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            tl = (al + f(j, bl, cl, dl) + X[R_L[j]] + K_L[j // 16]) & 0xFFFFFFFF
            tl = (rol(tl, S_L[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, tl, bl, rol(cl, 10), dl
            tr = (ar + f(79 - j, br, cr, dr) + X[R_R[j]] + K_R[j // 16]) & 0xFFFFFFFF
            tr = (rol(tr, S_R[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, tr, br, rol(cr, 10), dr
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def hash160(b: bytes) -> bytes:
    return ripemd160(sha256(b))


def pt_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, SECP_P) % SECP_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, SECP_P) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def pt_mul(k: int, p=SECP_G):
    res = None
    addend = p
    k %= SECP_N
    while k:
        if k & 1:
            res = pt_add(res, addend)
        addend = pt_add(addend, addend)
        k >>= 1
    return res


def sec_encode(pt) -> bytes:
    x, y = pt
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def sec_decode(b: bytes):
    assert len(b) == 33 and b[0] in (2, 3)
    x = int.from_bytes(b[1:], "big")
    y2 = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y2, (SECP_P + 1) // 4, SECP_P)
    assert (y * y) % SECP_P == y2
    if (y & 1) != (b[0] & 1):
        y = SECP_P - y
    return (x, y)


def priv_to_pub(priv_bytes: bytes) -> bytes:
    return sec_encode(pt_mul(int.from_bytes(priv_bytes, "big")))


def der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def rfc6979_sign_der(priv_bytes: bytes, digest32: bytes) -> bytes:
    d = int.from_bytes(priv_bytes, "big")
    h1 = digest32
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + priv_bytes + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + priv_bytes + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    z = int.from_bytes(h1, "big")
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < SECP_N:
            pt = pt_mul(cand)
            r = pt[0] % SECP_N
            if r != 0:
                s = (pow(cand, -1, SECP_N) * (z + r * d)) % SECP_N
                if s != 0:
                    if s > SECP_N // 2:
                        s = SECP_N - s
                    body = der_int(r) + der_int(s)
                    return bytes([0x30, len(body)]) + body
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def brc42_derive_pub(priv_bytes: bytes, peer_pub_bytes: bytes, invoice: str, for_self: bool) -> bytes:
    d = int.from_bytes(priv_bytes, "big")
    peer_pt = sec_decode(peer_pub_bytes)
    shared = sec_encode(pt_mul(d, peer_pt))
    h = hmac.new(shared, invoice.encode("utf-8"), hashlib.sha256).digest()
    tweak = int.from_bytes(h, "big") % SECP_N
    base_pt = pt_mul(d) if for_self else peer_pt
    return sec_encode(pt_add(base_pt, pt_mul(tweak)))


def brc42_derive_priv(priv_bytes: bytes, peer_pub_bytes: bytes, invoice: str) -> bytes:
    d = int.from_bytes(priv_bytes, "big")
    peer_pt = sec_decode(peer_pub_bytes)
    shared = sec_encode(pt_mul(d, peer_pt))
    h = hmac.new(shared, invoice.encode("utf-8"), hashlib.sha256).digest()
    tweak = int.from_bytes(h, "big") % SECP_N
    return ((d + tweak) % SECP_N).to_bytes(32, "big")


# ==============================================================================
# 2. Bitcoin Wire Serialization Helpers (BRC-12, BRC-30 EF, BRC-74, BRC-95/96)
# ==============================================================================

def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_data(b: bytes) -> bytes:
    n = len(b)
    if n < 0x4C:
        return bytes([n]) + b
    if n <= 0xFF:
        return bytes([0x4C, n]) + b
    return bytes([0x4D]) + struct.pack("<H", n) + b


def p2pkh_lock(pubkey_bytes: bytes) -> bytes:
    return b"\x76\xa9\x14" + hash160(pubkey_bytes) + b"\x88\xac"


def build_raw_tx(version: int, inputs: list[tuple[bytes, int, bytes, int]], outputs: list[tuple[int, bytes]], locktime: int) -> bytes:
    out = bytearray(struct.pack("<I", version))
    out += compact_size(len(inputs))
    for prev_txid_wire, prev_vout, script_sig, seq in inputs:
        assert len(prev_txid_wire) == 32
        out += prev_txid_wire
        out += struct.pack("<I", prev_vout)
        out += compact_size(len(script_sig))
        out += script_sig
        out += struct.pack("<I", seq)
    out += compact_size(len(outputs))
    for sats, spk in outputs:
        out += struct.pack("<Q", sats)
        out += compact_size(len(spk))
        out += spk
    out += struct.pack("<I", locktime)
    return bytes(out)


def build_ef_tx(
    version: int,
    inputs: list[tuple[bytes, int, bytes, int, int, bytes]],
    outputs: list[tuple[int, bytes]],
    locktime: int,
) -> bytes:
    out = bytearray(struct.pack("<I", version))
    out += b"\x00\x00\x00\x00\x00\xef"
    out += compact_size(len(inputs))
    for prev_txid_wire, prev_vout, script_sig, seq, src_sats, src_spk in inputs:
        out += prev_txid_wire
        out += struct.pack("<I", prev_vout)
        out += compact_size(len(script_sig))
        out += script_sig
        out += struct.pack("<I", seq)
        out += struct.pack("<Q", src_sats)
        out += compact_size(len(src_spk))
        out += src_spk
    out += compact_size(len(outputs))
    for sats, spk in outputs:
        out += struct.pack("<Q", sats)
        out += compact_size(len(spk))
        out += spk
    out += struct.pack("<I", locktime)
    return bytes(out)


def bip143_sighash_all_forkid(
    version: int,
    inputs: list[tuple[bytes, int, int]],  # (prev_txid_wire, prev_vout, seq)
    input_idx: int,
    subscript: bytes,
    src_sats: int,
    outputs: list[tuple[int, bytes]],
    locktime: int,
    sighash_type: int = 0x41,
) -> bytes:
    hash_prevouts = sha256d(b"".join(txid + struct.pack("<I", vout) for txid, vout, _ in inputs))
    hash_sequence = sha256d(b"".join(struct.pack("<I", seq) for _, _, seq in inputs))
    hash_outputs = sha256d(b"".join(struct.pack("<Q", s) + compact_size(len(spk)) + spk for s, spk in outputs))
    prev_txid, prev_vout, seq = inputs[input_idx]
    preimage = (
        struct.pack("<I", version)
        + hash_prevouts
        + hash_sequence
        + prev_txid
        + struct.pack("<I", prev_vout)
        + compact_size(len(subscript))
        + subscript
        + struct.pack("<Q", src_sats)
        + struct.pack("<I", seq)
        + hash_outputs
        + struct.pack("<I", locktime)
        + struct.pack("<I", sighash_type)
    )
    return sha256d(preimage)


def sign_p2pkh_input(
    priv_bytes: bytes,
    version: int,
    inputs_meta: list[tuple[bytes, int, int]],
    input_idx: int,
    src_spk: bytes,
    src_sats: int,
    outputs: list[tuple[int, bytes]],
    locktime: int,
) -> bytes:
    digest = bip143_sighash_all_forkid(version, inputs_meta, input_idx, src_spk, src_sats, outputs, locktime, 0x41)
    sig_der = rfc6979_sign_der(priv_bytes, digest)
    pub = priv_to_pub(priv_bytes)
    return push_data(sig_der + b"\x41") + push_data(pub)


def mine_header(prev_hash_wire: bytes, merkle_root_wire: bytes, timestamp: int, nbits: int = 0x207FFFFF) -> tuple[bytes, bytes]:
    exp = nbits >> 24
    mant = nbits & 0xFFFFFF
    target = mant << (8 * (exp - 3))
    prefix = struct.pack("<I", 1) + prev_hash_wire + merkle_root_wire + struct.pack("<II", timestamp, nbits)
    nonce = 0
    while True:
        hdr = prefix + struct.pack("<I", nonce)
        h = sha256d(hdr)
        if int.from_bytes(h, "little") <= target:
            return hdr, h
        nonce += 1


def build_bump_two_tx(block_height: int, txid_a_wire: bytes, txid_b_wire: bytes) -> tuple[bytes, bytes]:
    # Height 1 Merkle tree: leaf 0 = txid_a_wire (txid flag=2), leaf 1 = txid_b_wire (sibling flag=0)
    root = sha256d(txid_a_wire + txid_b_wire)
    out = bytearray()
    out += compact_size(block_height)
    out += bytes([1])  # treeHeight = 1
    out += compact_size(2)  # 2 leaves at level 0
    out += compact_size(0) + bytes([2]) + txid_a_wire  # offset=0, txid flag=2
    out += compact_size(1) + bytes([0]) + txid_b_wire  # offset=1, data flag=0
    return bytes(out), root


def build_beef_v2(bumps: list[bytes], records: list[tuple[int, bytes, int | None]]) -> bytes:
    # records: (format_byte, payload_bytes, bump_index_or_none)
    # format 0x00 = raw tx without BUMP; 0x01 = raw tx with BUMP index; 0x02 = txid-only
    out = bytearray(b"\x02\x00\xbe\xef")
    out += compact_size(len(bumps))
    for b in bumps:
        out += b
    out += compact_size(len(records))
    for fmt, payload, bidx in records:
        out += bytes([fmt])
        if fmt == 0x01:
            assert bidx is not None
            out += compact_size(bidx)
        out += payload
    return bytes(out)


def build_atomic_beef(subject_txid_wire: bytes, beef_v2: bytes) -> bytes:
    return b"\x01\x01\x01\x01" + subject_txid_wire + beef_v2


def encode_chain_view(anchor: tuple[int, bytes] | None, base_height: int, headers: list[bytes]) -> bytes:
    out = bytearray()
    if anchor is None:
        out += bytes([0])
    else:
        ah, aid = anchor
        out += bytes([1]) + struct.pack("<Q", ah) + aid
    out += struct.pack("<Q", base_height)
    for h in headers:
        assert len(h) == 80
        out += h
    return bytes(out)


def flip_byte(b: bytes, idx: int) -> bytes:
    arr = bytearray(b)
    arr[idx] ^= 0x01
    return bytes(arr)


# ==============================================================================
# 3. Main Generator
# ==============================================================================

def main() -> None:
    fixtures: list[dict] = []
    cli_reqs: list[dict] = []
    cli_exp: dict[str, dict] = {}

    def add_e2e(fid: str, cap: str, args: list[str], expected_val: str, provenance: str) -> None:
        fixtures.append({
            "id": fid,
            "capability": cap,
            "args": args,
            "expected": {"kind": "value", "value": expected_val},
            "provenance": provenance,
        })

    def add_cli(req: dict, outcome: str, scope: str, detail: str) -> None:
        cli_reqs.append(req)
        cli_exp[req["id"]] = {
            "id": req["id"],
            "operation": req["op"],
            "outcome": outcome,
            "scope": scope,
            "detail": detail,
        }

    # --------------------------------------------------------------------------
    # Deterministic real test keys (NOT production secrets)
    # --------------------------------------------------------------------------
    ALICE_PRIV = bytes.fromhex("11" * 32)
    ALICE_PUB = priv_to_pub(ALICE_PRIV)
    BOB_PRIV = bytes.fromhex("22" * 32)
    BOB_PUB = priv_to_pub(BOB_PRIV)
    CHARLIE_PRIV = bytes.fromhex("33" * 32)
    CHARLIE_PUB = priv_to_pub(CHARLIE_PRIV)

    # --------------------------------------------------------------------------
    # Scenario 1: Real Signed P2PKH Spend -> BRC-12 Raw / BRC-30 EF / BRC-95
    # Atomic BEEF & BRC-62/96 BEEF V2 -> BRC-74 BUMP -> PoW Header -> SPV/Script
    # --------------------------------------------------------------------------
    alice_spk = p2pkh_lock(ALICE_PUB)
    bob_spk = p2pkh_lock(BOB_PUB)

    # Funding tx (mined at block height 100) paying 50,000 sats to Alice P2PKH
    fund_tx = build_raw_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x04fund", 0xFFFFFFFF)],
        [(50_000, alice_spk)],
        0,
    )
    fund_txid = sha256d(fund_tx)
    sibling_txid = sha256d(b"e2e-block-100-sibling")
    bump_100, root_100 = build_bump_two_tx(100, fund_txid, sibling_txid)
    hdr_100, hdr_100_hash = mine_header(b"\x00" * 32, root_100, 1_760_000_100)
    view_100_anchored = encode_chain_view((100, hdr_100_hash), 100, [hdr_100])
    view_100_unanchored = encode_chain_view(None, 100, [hdr_100])
    cli_view_100_anchored = {
        "base_le_hex": struct.pack("<Q", 100).hex(),
        "anchor": {"height_le_hex": struct.pack("<Q", 100).hex(), "id_hex": hdr_100_hash.hex()},
        "headers_hex": [hdr_100.hex()],
    }
    cli_view_100_unanchored = {
        "base_le_hex": struct.pack("<Q", 100).hex(),
        "anchor": None,
        "headers_hex": [hdr_100.hex()],
    }

    # Spending tx: spends fund_tx:0 (50,000 sats) -> Bob 49,000 sats (fee = 1,000 sats)
    spend_outs = [(49_000, bob_spk)]
    spend_unlock = sign_p2pkh_input(ALICE_PRIV, 1, [(fund_txid, 0, 0xFFFFFFFF)], 0, alice_spk, 50_000, spend_outs, 0)
    spend_raw = build_raw_tx(1, [(fund_txid, 0, spend_unlock, 0xFFFFFFFF)], spend_outs, 0)
    spend_txid = sha256d(spend_raw)
    spend_ef = build_ef_tx(1, [(fund_txid, 0, spend_unlock, 0xFFFFFFFF, 50_000, alice_spk)], spend_outs, 0)
    beef_v2_valid = build_beef_v2([bump_100], [(0x01, fund_tx, 0), (0x00, spend_raw, None)])
    atomic_valid = build_atomic_beef(spend_txid, beef_v2_valid)

    pol_atomic_ok = bytes([1]) + struct.pack("<IQ", 256, 0)
    pol_beef_ok = bytes([0]) + struct.pack("<IQ", 256, 0)
    pol_low_budget = bytes([1]) + struct.pack("<IQ", 2, 0)
    pol_high_fee = bytes([1]) + struct.pack("<IQ", 256, 50_000)

    # 1.1 Valid Atomic BEEF end-to-end
    add_e2e(
        "s1-tx-ef-atomic-spv-valid",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_valid.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        f"OK:TX_EF_SPV:{spend_txid.hex()}:1000_0",
        "BRC-12 raw + BRC-30 EF + BRC-95 Atomic BEEF + BRC-74 BUMP + BRC-9/67 PoW header + BIP-143/FORKID P2PKH spend",
    )
    # 1.2 Valid BEEF V2 end-to-end
    add_e2e(
        "s1-tx-ef-beef-v2-valid",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), beef_v2_valid.hex(), view_100_anchored.hex(), pol_beef_ok.hex()],
        f"OK:TX_EF_SPV:{spend_txid.hex()}:1000_0",
        "BRC-12 raw + BRC-30 EF + BRC-62/96 BEEF V2 + BRC-74 BUMP + BIP-143/FORKID P2PKH spend",
    )
    # 1.3 Single-field mutation: amount +1 sat (49,001 sats, signature no longer covers mutated output)
    spend_outs_amt = [(49_001, bob_spk)]
    spend_raw_amt = build_raw_tx(1, [(fund_txid, 0, spend_unlock, 0xFFFFFFFF)], spend_outs_amt, 0)
    spend_ef_amt = build_ef_tx(1, [(fund_txid, 0, spend_unlock, 0xFFFFFFFF, 50_000, alice_spk)], spend_outs_amt, 0)
    atomic_amt = build_atomic_beef(sha256d(spend_raw_amt), build_beef_v2([bump_100], [(0x01, fund_tx, 0), (0x00, spend_raw_amt, None)]))
    add_e2e(
        "s1-mutate-amount-breaks-sig",
        "e2e_tx_ef_spv_script",
        [spend_raw_amt.hex(), spend_ef_amt.hex(), atomic_amt.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:ScriptInvalid:Signature",
        "Single-field mutation: output satoshis +1 invalidates BIP-143/FORKID ECDSA signature",
    )
    # 1.4 Single-field mutation: amount exceeds source value (50,001 > 50,000)
    spend_outs_over = [(50_001, bob_spk)]
    spend_raw_over = build_raw_tx(1, [(fund_txid, 0, spend_unlock, 0xFFFFFFFF)], spend_outs_over, 0)
    spend_ef_over = build_ef_tx(1, [(fund_txid, 0, spend_unlock, 0xFFFFFFFF, 50_000, alice_spk)], spend_outs_over, 0)
    atomic_over = build_atomic_beef(sha256d(spend_raw_over), build_beef_v2([bump_100], [(0x01, fund_tx, 0), (0x00, spend_raw_over, None)]))
    add_e2e(
        "s1-mutate-amount-exceeds-source",
        "e2e_tx_ef_spv_script",
        [spend_raw_over.hex(), spend_ef_over.hex(), atomic_over.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:InsufficientInputValue",
        "Single-field mutation: output satoshis exceed parent source value -> conservation rejected",
    )
    # 1.5 Single-field mutation: locking script mutated in parent tx (different pubkey hash)
    fund_tx_badspk = build_raw_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x04fund", 0xFFFFFFFF)],
        [(50_000, bob_spk)],  # Bob's lock script, while spend unlocks with Alice's key
        0,
    )
    fund_badspk_txid = sha256d(fund_tx_badspk)
    bump_badspk, root_badspk = build_bump_two_tx(100, fund_badspk_txid, sibling_txid)
    hdr_badspk, hdr_badspk_hash = mine_header(b"\x00" * 32, root_badspk, 1_760_000_101)
    view_badspk = encode_chain_view((100, hdr_badspk_hash), 100, [hdr_badspk])
    spend_raw_badspk = build_raw_tx(1, [(fund_badspk_txid, 0, spend_unlock, 0xFFFFFFFF)], spend_outs, 0)
    spend_ef_badspk = build_ef_tx(1, [(fund_badspk_txid, 0, spend_unlock, 0xFFFFFFFF, 50_000, bob_spk)], spend_outs, 0)
    atomic_badspk = build_atomic_beef(sha256d(spend_raw_badspk), build_beef_v2([bump_badspk], [(0x01, fund_tx_badspk, 0), (0x00, spend_raw_badspk, None)]))
    add_e2e(
        "s1-mutate-locking-script",
        "e2e_tx_ef_spv_script",
        [spend_raw_badspk.hex(), spend_ef_badspk.hex(), atomic_badspk.hex(), view_badspk.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:ScriptInvalid:Other",
        "Single-field mutation: parent locking script hash160 mismatch triggers OP_EQUALVERIFY failure",
    )
    # 1.6 Single-field mutation: signature byte flipped in scriptSig
    bad_unlock = flip_byte(spend_unlock, 10)
    spend_raw_badsig = build_raw_tx(1, [(fund_txid, 0, bad_unlock, 0xFFFFFFFF)], spend_outs, 0)
    spend_ef_badsig = build_ef_tx(1, [(fund_txid, 0, bad_unlock, 0xFFFFFFFF, 50_000, alice_spk)], spend_outs, 0)
    atomic_badsig = build_atomic_beef(sha256d(spend_raw_badsig), build_beef_v2([bump_100], [(0x01, fund_tx, 0), (0x00, spend_raw_badsig, None)]))
    add_e2e(
        "s1-mutate-signature-byte",
        "e2e_tx_ef_spv_script",
        [spend_raw_badsig.hex(), spend_ef_badsig.hex(), atomic_badsig.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:ScriptInvalid:Signature",
        "Single-field mutation: 1-bit flip in DER signature rejected by real secp256k1 ECDSA verifier",
    )
    # 1.7 Single-field mutation: Atomic BEEF subject txid flipped
    atomic_bad_txid = build_atomic_beef(flip_byte(spend_txid, 0), beef_v2_valid)
    add_e2e(
        "s1-mutate-atomic-subject-txid",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_bad_txid.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:AtomicFailure",
        "Single-field mutation: Atomic BEEF subject txid mismatch rejected",
    )
    # 1.8 Single-field mutation: BUMP sibling hash byte flipped
    bump_bad = flip_byte(bump_100, len(bump_100) - 1)
    atomic_bad_bump = build_atomic_beef(spend_txid, build_beef_v2([bump_bad], [(0x01, fund_tx, 0), (0x00, spend_raw, None)]))
    add_e2e(
        "s1-mutate-bump-proof",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_bad_bump.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:Graph:Spv",
        "Single-field mutation: BRC-74 BUMP sibling byte flip invalidates Merkle root vs trusted header",
    )
    # 1.9 Distinct non-success: Missing trusted anchor
    add_e2e(
        "s1-non-success-missing-anchor",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_valid.hex(), view_100_unanchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:UntrustedAnchor",
        "Distinct non-success: unanchored ChainView rejected with UntrustedAnchor",
    )
    # 1.10 Distinct non-success: Missing parent dependency in BEEF graph
    atomic_missing_dep = build_atomic_beef(spend_txid, build_beef_v2([], [(0x00, spend_raw, None)]))
    add_e2e(
        "s1-non-success-missing-dependency",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_missing_dep.hex(), view_100_anchored.hex(), pol_atomic_ok.hex()],
        "ERR:Spv:MissingParentOutput",
        "Distinct non-success: spending tx without parent tx rejected with MissingParentOutput",
    )
    # 1.11 Distinct non-success: Script budget resource limit
    add_e2e(
        "s1-non-success-resource-limit",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_valid.hex(), view_100_anchored.hex(), pol_low_budget.hex()],
        "ERR:Spv:ScriptBudgetExceeded",
        "Distinct non-success: script step budget (2) triggers ScriptBudgetExceeded",
    )
    # 1.12 Single-field mutation: Policy minimum fee exceeded
    add_e2e(
        "s1-mutate-policy-min-fee",
        "e2e_tx_ef_spv_script",
        [spend_raw.hex(), spend_ef.hex(), atomic_valid.hex(), view_100_anchored.hex(), pol_high_fee.hex()],
        "ERR:Spv:FeeBelowPolicy",
        "Single-field mutation: policy minimum fee (50000) exceeds tx fee (1000) -> FeeBelowPolicy",
    )

    # --------------------------------------------------------------------------
    # Scenario 2: BRC-42 / BRC-43 Key Derivation & ECDH Symmetry
    # --------------------------------------------------------------------------
    inv_l2_pub = brc42_derive_pub(ALICE_PRIV, BOB_PUB, "2-payments-e2e-inv-1", False)
    assert inv_l2_pub == brc42_derive_pub(BOB_PRIV, ALICE_PUB, "2-payments-e2e-inv-1", True)
    add_e2e(
        "s2-brc43-level2-ecdh-symmetry",
        "e2e_brc43_derive",
        ["00", b"2".hex(), b"payments".hex(), b"e2e-inv-1".hex(), ALICE_PRIV.hex(), ALICE_PUB.hex(), BOB_PRIV.hex(), BOB_PUB.hex()],
        f"OK:BRC43_SYM:{inv_l2_pub.hex()}",
        "BRC-42/43 level-2 ECDH symmetry: sender for_self=False == receiver for_self=True",
    )
    inv_l0_pub = brc42_derive_pub(ALICE_PRIV, BOB_PUB, "0-public demo-item 42", False)
    add_e2e(
        "s2-brc43-level0-ecdh-symmetry",
        "e2e_brc43_derive",
        ["00", b"0".hex(), b"public demo".hex(), b"item 42".hex(), ALICE_PRIV.hex(), ALICE_PUB.hex(), BOB_PRIV.hex(), BOB_PUB.hex()],
        f"OK:BRC43_SYM:{inv_l0_pub.hex()}",
        "BRC-42/43 level-0 ECDH symmetry",
    )
    inv_l1_priv = brc42_derive_priv(ALICE_PRIV, BOB_PUB, "1-wallet sync-k1")
    add_e2e(
        "s2-brc43-level1-child-private",
        "e2e_brc43_derive",
        ["01", b"1".hex(), b"wallet sync".hex(), b"k1".hex(), ALICE_PRIV.hex(), ALICE_PUB.hex(), BOB_PRIV.hex(), BOB_PUB.hex()],
        f"OK:BRC43_PRIV:{inv_l1_priv.hex()}",
        "BRC-42/43 level-1 private child key derivation matches independent Python secp256k1 oracle",
    )
    # Single-field mutation: wrong counterparty pubkey breaks ECDH symmetry
    add_e2e(
        "s2-mutate-counterparty-identity",
        "e2e_brc43_derive",
        ["00", b"2".hex(), b"payments".hex(), b"e2e-inv-1".hex(), ALICE_PRIV.hex(), ALICE_PUB.hex(), BOB_PRIV.hex(), CHARLIE_PUB.hex()],
        "ERR:KeyMismatch",
        "Single-field mutation: mismatched counterparty identity key breaks BRC-42/43 symmetry",
    )
    # Single-field mutation: invalid security level
    add_e2e(
        "s2-mutate-invalid-security-level",
        "e2e_brc43_derive",
        ["00", b"3".hex(), b"payments".hex(), b"e2e-inv-1".hex(), ALICE_PRIV.hex(), ALICE_PUB.hex(), BOB_PRIV.hex(), BOB_PUB.hex()],
        "ERR:BadLevel",
        "Single-field mutation: out-of-range BRC-43 security level '3' rejected",
    )
    # Single-field mutation: invalid protocol name (uppercase disallowed by BRC-43)
    add_e2e(
        "s2-mutate-invalid-protocol-name",
        "e2e_brc43_derive",
        ["00", b"2".hex(), b"BAD_UPPER".hex(), b"e2e-inv-1".hex(), ALICE_PRIV.hex(), ALICE_PUB.hex(), BOB_PRIV.hex(), BOB_PUB.hex()],
        "ERR:BadProtocol",
        "Single-field mutation: non-canonical BRC-43 protocol name rejected",
    )

    # --------------------------------------------------------------------------
    # Scenario 3: BRC-100 Action Lifecycle (internalize -> create -> conflict ->
    # abort -> re-create -> sign with real Script/SPV -> BRC-112 balance)
    # --------------------------------------------------------------------------
    # Wallet = Bob, Sender = Alice. BRC-29 invoice = "2-3241645161d8-e2e-pfx e2e-sfx"
    brc29_invoice = "2-3241645161d8-e2e-pfx e2e-sfx"
    brc29_child_pub = brc42_derive_pub(ALICE_PRIV, BOB_PUB, brc29_invoice, False)
    brc29_child_priv = brc42_derive_priv(BOB_PRIV, ALICE_PUB, brc29_invoice)
    assert priv_to_pub(brc29_child_priv) == brc29_child_pub
    brc29_spk = p2pkh_lock(brc29_child_pub)

    # Mined funding tx -> payment tx paying 80,000 sats to Bob's BRC-29 locking script
    w_fund_tx = build_raw_tx(
        1,
        [(b"\x00" * 32, 0xFFFFFFFF, b"\x04wfun", 0xFFFFFFFF)],
        [(90_000, alice_spk)],
        0,
    )
    w_fund_txid = sha256d(w_fund_tx)
    w_sib = sha256d(b"e2e-wallet-block-200-sib")
    w_bump, w_root = build_bump_two_tx(200, w_fund_txid, w_sib)
    w_hdr, w_hdr_hash = mine_header(b"\x00" * 32, w_root, 1_760_000_200)
    w_view_anchored = encode_chain_view((200, w_hdr_hash), 200, [w_hdr])
    w_view_unanchored = encode_chain_view(None, 200, [w_hdr])

    pay_outs = [(80_000, brc29_spk)]
    pay_unlock = sign_p2pkh_input(ALICE_PRIV, 1, [(w_fund_txid, 0, 0xFFFFFFFF)], 0, alice_spk, 90_000, pay_outs, 0)
    pay_tx = build_raw_tx(1, [(w_fund_txid, 0, pay_unlock, 0xFFFFFFFF)], pay_outs, 0)
    pay_txid = sha256d(pay_tx)
    pay_atomic = build_atomic_beef(pay_txid, build_beef_v2([w_bump], [(0x01, w_fund_tx, 0), (0x00, pay_tx, None)]))

    # Draft spend of pay_tx:0 (80,000 sats) -> 75,000 sats output (fee = 5,000 sats), initially unsigned scriptSig
    draft_outs = [(75_000, bob_spk)]
    draft_tx = build_raw_tx(1, [(pay_txid, 0, b"", 0xFFFFFFFF)], draft_outs, 0)
    draft_unlock = sign_p2pkh_input(brc29_child_priv, 1, [(pay_txid, 0, 0xFFFFFFFF)], 0, brc29_spk, 80_000, draft_outs, 0)
    signed_draft_tx = build_raw_tx(1, [(pay_txid, 0, draft_unlock, 0xFFFFFFFF)], draft_outs, 0)
    signed_draft_txid = sha256d(signed_draft_tx)

    # 3.1 Full lifecycle happy path
    add_e2e(
        "s3-wallet-lifecycle-full-happy",
        "e2e_wallet_lifecycle",
        ["00", pay_atomic.hex(), w_view_anchored.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), draft_tx.hex(), draft_unlock.hex()],
        f"OK:WALLET_FULL:{signed_draft_txid.hex()}:5000_0:75000_0",
        "BRC-100 full lifecycle: BRC-29 internalize -> create -> conflict check -> abort -> re-create -> sign (real Script/SPV) -> BRC-112 balance",
    )
    # 3.2 Double-reserve conflict explicitly surfaced
    add_e2e(
        "s3-wallet-double-reserve-conflict",
        "e2e_wallet_lifecycle",
        ["01", pay_atomic.hex(), w_view_anchored.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), draft_tx.hex(), draft_unlock.hex()],
        "ERR:Conflict:OutpointAlreadyReserved",
        "BRC-100 UTXO reservation discipline: second create_action on reserved outpoint rejects with OutpointAlreadyReserved",
    )
    # 3.3 Sign after abort explicitly rejected
    add_e2e(
        "s3-wallet-sign-after-abort",
        "e2e_wallet_lifecycle",
        ["02", pay_atomic.hex(), w_view_anchored.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), draft_tx.hex(), draft_unlock.hex()],
        "ERR:SignAfterAbort:ReleasedReference",
        "BRC-100 state discipline: sign_action on aborted reference rejects with ReleasedReference",
    )
    # 3.4 Single-field mutation: wrong sender identity fails BRC-29 script check
    add_e2e(
        "s3-mutate-brc29-wrong-sender",
        "e2e_wallet_lifecycle",
        ["00", pay_atomic.hex(), w_view_anchored.hex(), BOB_PRIV.hex(), CHARLIE_PUB.hex(), draft_tx.hex(), draft_unlock.hex()],
        "ERR:Internalize:Brc29Mismatch",
        "Single-field mutation: wrong sender identity key fails BRC-29 locking script derivation check",
    )
    # 3.5 Single-field mutation: bad signature in sign_action unlock script
    add_e2e(
        "s3-mutate-sign-bad-signature",
        "e2e_wallet_lifecycle",
        ["00", pay_atomic.hex(), w_view_anchored.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), draft_tx.hex(), flip_byte(draft_unlock, 10).hex()],
        "ERR:Sign:ScriptVerificationFailed:ScriptInvalid:Signature",
        "Single-field mutation: flipped signature byte rejected during BRC-100 sign_action Script verification",
    )
    # 3.6 Distinct non-success: unanchored ChainView rejected during internalize_action
    add_e2e(
        "s3-non-success-unanchored-internalize",
        "e2e_wallet_lifecycle",
        ["00", pay_atomic.hex(), w_view_unanchored.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), draft_tx.hex(), draft_unlock.hex()],
        "ERR:Internalize:InvalidBeef:UntrustedAnchor",
        "Distinct non-success: internalize_action fails closed with UntrustedAnchor when anchor is omitted",
    )

    # --------------------------------------------------------------------------
    # Scenario 4: BRC-221 Order-Independent Grouped Private Coin Selection & TxBuilder
    # --------------------------------------------------------------------------
    # Secret = 32 bytes 0x42, target = 1500 sats, rate = 1000 sat/kB.
    # 2 inputs (total 4500) -> 2 outputs (1500 recipient + 2626 change = 4126),
    # signed size = 10 + 2*148 + 2*34 = 374 bytes -> fee = 374 sats.
    brc221_secret = (b"\x42" * 32).hex()
    add_e2e(
        "s4-coin-select-order-independent",
        "e2e_coin_select",
        ["00", struct.pack("<Q", 1500).hex(), struct.pack("<I", 1000).hex(), brc221_secret],
        "OK:COIN_SELECT:ec0ffcf862a31cb8d3e78df498a5d80321f4a99d4118ecd675f60551087e4df2:4500_0:4126_0:374_0:2626_0",
        "BRC-221 order-independent grouped coin selection (spec_six vs scrambled_six) + TxBuilder EF/raw txid parity & exact 374-byte fee",
    )
    add_e2e(
        "s4-coin-select-insufficient-funds",
        "e2e_coin_select",
        ["00", struct.pack("<Q", 500_000_000).hex(), struct.pack("<I", 1000).hex(), brc221_secret],
        "ERR:Build:SelectionFailed:InsufficientFunds",
        "Single-field mutation: target satoshis exceed BRC-221 candidate pool -> InsufficientFunds",
    )
    add_e2e(
        "s4-coin-select-duplicate-source",
        "e2e_coin_select",
        ["01", struct.pack("<Q", 500).hex(), struct.pack("<I", 1000).hex(), brc221_secret],
        "ERR:Build:SelectionFailed:Other",
        "Single-field mutation: duplicate funding outpoint rejected by CoinRandom/TxBuilder",
    )

    # --------------------------------------------------------------------------
    # Scenario 5: BRC-77/78 Messages & BRC-52/53 Certificates (Pinned @bsv/sdk@4.0.1)
    # --------------------------------------------------------------------------
    SDK_S_PRIV = "10" + "00" * 30 + "01"
    SDK_R_PRIV = "20" + "00" * 30 + "02"
    SDK_DESIGNATED = "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153b2153481b241890eda06c6833cb2aca815c3782e2aa0a110c7eff8ce05f2e1703045022100fa32f39b525a6b966e6e09adfaa500d73dd4128a14e26dc7669db66d6c00d62d02202eaab6f466c16add43f0d594a72805f023aef123720e18f5a81b0f7b48f6333f"
    SDK_ENCRYPTED = "4242103302347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff07215356a303574313ae58d0132a92faaaeab0e3920f9ba077f19b004594a141bcea7308bfb7d1721b08c6abe1617e665eb37c08a1a0d305556daf84f2da8fc393c81e8399842255d0a74b77cd224d0db7cf771f6a9a0b708ef174c07d4504e7495ab9771f56715bfc5c0d093637cafb472335ac59ba8c882fabf60e148faa82200887c197cffdd2b2a22ad8681fa4"
    SDK_SIGNED_MSG = b"Bend-BSV Batch V worker: BRC-77/78 SDK interop vector".hex()
    SDK_SIGNED_MSG_MUT = flip_byte(bytes.fromhex(SDK_SIGNED_MSG), 0).hex()
    SDK_PLAINTEXT = "42656e642d425356204261746368205620776f726b65723a2073656c65637469766520726576656c6174696f6e20696e7465726f7020766563746f72"
    SDK_ENCRYPTED_BAD_TAG = flip_byte(bytes.fromhex(SDK_ENCRYPTED), len(bytes.fromhex(SDK_ENCRYPTED)) - 1).hex()

    # Pinned @bsv/sdk@4.0.1 BRC-52 certificate binary = preimage || signature
    CERT_PREIMAGE = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2065666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283840371102fc86b5c576c72f411e083cc03eb83d1b55065406ba2a483208dbb5074ab02bb58b5feca505c74edc000d8282fc556e51a1024fc8e7d7e56c6f887c5c8d5f20000000000000000000000000000000000000000000000000000000000000001070205616c706861746f6f426c70742b4e6f2b49347a4f322b5657414b46743832693037535050526d705452463275584c43756b79484d6d4c364a72666d637139673863417a6b5a3463385a5268494344534b3347744a444a5a374d315a4648704759767131723174395965554f7243617a4178756352766a6b4c4c7304626574615479653237664472523266304f374b5a4e55445770716a4c516c31346b6e636b642b412f49795a2f3679534b66397a787230636c3531614f576b77334b335978336d5368544f7247376b4547562f676d4665773d3d"
    CERT_SIG = "3045022100ae24efa2d99ca747c3f445ca761675be980da3799dd979ab845a2e3162c6bc8f02204bf93543511f9667850f645dfcb297bf8a144176f702961df2e3cd121209e9be"
    CERT_WIRE = CERT_PREIMAGE + CERT_SIG
    CERT_WIRE_BAD_SIG = flip_byte(bytes.fromhex(CERT_WIRE), len(bytes.fromhex(CERT_WIRE)) - 1).hex()
    CERT_CERTIFIER = "02bb58b5feca505c74edc000d8282fc556e51a1024fc8e7d7e56c6f887c5c8d5f2"
    CERT_SERIAL = "65666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384"
    CERT_TXID = "00" * 31 + "01"
    CERT_VOUT = 7
    CERT_OUTPOINT_UNSPENT = "0007" + CERT_TXID
    CERT_OUTPOINT_SPENT = "0107" + CERT_TXID

    add_e2e(
        "s5-brc77-signed-valid",
        "e2e_messages_certs",
        ["00", SDK_DESIGNATED, SDK_SIGNED_MSG, SDK_R_PRIV, ""],
        "OK:BRC77_SIGNED",
        "Pinned @bsv/sdk@4.0.1 BRC-77 designated signed message verifies cleanly",
    )
    add_e2e(
        "s5-brc77-mutate-message",
        "e2e_messages_certs",
        ["00", SDK_DESIGNATED, SDK_SIGNED_MSG_MUT, SDK_R_PRIV, ""],
        "ERR:Msg:BadSignature",
        "Single-field mutation: 1-bit flip in signed message body fails BRC-77 ECDSA",
    )
    add_e2e(
        "s5-brc77-mutate-wrong-recipient",
        "e2e_messages_certs",
        ["00", SDK_DESIGNATED, SDK_SIGNED_MSG, SDK_S_PRIV, ""],
        "ERR:Msg:WrongRecipient",
        "Single-field mutation: wrong recipient identity key rejected as WrongRecipient",
    )
    add_e2e(
        "s5-brc78-encrypted-valid",
        "e2e_messages_certs",
        ["01", SDK_ENCRYPTED, SDK_R_PRIV, "", ""],
        f"OK:BRC78_DEC:{SDK_PLAINTEXT}",
        "Pinned @bsv/sdk@4.0.1 BRC-78 AES-256-GCM encrypted message decrypts to exact plaintext",
    )
    add_e2e(
        "s5-brc78-mutate-gcm-tag",
        "e2e_messages_certs",
        ["01", SDK_ENCRYPTED_BAD_TAG, SDK_R_PRIV, "", ""],
        "ERR:Msg:BadCiphertext",
        "Single-field mutation: 1-bit flip in AES-256-GCM tag rejected as BadCiphertext",
    )
    add_e2e(
        "s5-brc52-cert-trusted-valid",
        "e2e_messages_certs",
        ["02", CERT_WIRE, "01", CERT_CERTIFIER, CERT_OUTPOINT_UNSPENT],
        "OK:BRC52_TRUSTED",
        "Pinned @bsv/sdk@4.0.1 BRC-52 certificate binary passes ECDSA + explicit trust policy",
    )
    add_e2e(
        "s5-brc52-mutate-cert-sig",
        "e2e_messages_certs",
        ["02", CERT_WIRE_BAD_SIG, "01", CERT_CERTIFIER, CERT_OUTPOINT_UNSPENT],
        "ERR:Cert:SigInvalid",
        "Single-field mutation: flipped byte in BRC-52 certificate signature rejected as SigInvalid",
    )
    add_e2e(
        "s5-brc52-mutate-untrusted-certifier",
        "e2e_messages_certs",
        ["02", CERT_WIRE, "01", ALICE_PUB.hex(), CERT_OUTPOINT_UNSPENT],
        "ERR:Cert:Untrusted",
        "Single-field mutation: certifier absent from trust policy rejected as Untrusted",
    )
    add_e2e(
        "s5-brc52-mutate-spent-outpoint",
        "e2e_messages_certs",
        ["02", CERT_WIRE, "01", CERT_CERTIFIER, CERT_OUTPOINT_SPENT],
        "ERR:Cert:Revoked",
        "Matching authenticated signed outpoint reported spent is rejected as Revoked",
    )
    add_e2e(
        "s5-brc52-non-success-missing-policy",
        "e2e_messages_certs",
        ["02", CERT_WIRE, "00", "", ""],
        "MISSING_CONTEXT:Cert:NoTrustPolicy",
        "Distinct non-success: valid certificate signature without caller trust policy yields MISSING_CONTEXT",
    )

    # --------------------------------------------------------------------------
    # Scenario 6: BRC-103 / BRC-104 Mutual Auth Handshake + HTTP Request
    # --------------------------------------------------------------------------
    body_ok = b'{"amount":1000}'.hex()
    body_mut = b'{"amount":9999}'.hex()
    time_ok = struct.pack("<Q", 1005).hex()
    time_expired = struct.pack("<Q", 2000).hex()

    add_e2e(
        "s6-auth-handshake-http-valid",
        "e2e_auth_session",
        ["00", ALICE_PRIV.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), body_ok, body_ok, time_ok],
        "OK:AUTH_HTTP",
        "BRC-103/104 full mutual handshake + signed & verified HTTP POST /pay",
    )
    add_e2e(
        "s6-auth-mutate-http-body",
        "e2e_auth_session",
        ["00", ALICE_PRIV.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), body_ok, body_mut, time_ok],
        "ERR:Auth:InvalidSignature",
        "Single-field mutation: altered HTTP request body breaks BRC-104 preimage ECDSA signature",
    )
    add_e2e(
        "s6-auth-mutate-wrong-identity",
        "e2e_auth_session",
        ["00", ALICE_PRIV.hex(), BOB_PRIV.hex(), CHARLIE_PUB.hex(), body_ok, body_ok, time_ok],
        "ERR:Auth:IdentityMismatch",
        "Single-field mutation: wrong claimed peer identity key rejected as IdentityMismatch",
    )
    add_e2e(
        "s6-auth-mutate-replayed-nonce",
        "e2e_auth_session",
        ["01", ALICE_PRIV.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), body_ok, body_ok, time_ok],
        "ERR:AuthReplay:ReplayedNonce",
        "Single-field mutation: replaying an already-consumed message nonce rejected as ReplayedNonce",
    )
    add_e2e(
        "s6-auth-mutate-expired-time",
        "e2e_auth_session",
        ["00", ALICE_PRIV.hex(), BOB_PRIV.hex(), ALICE_PUB.hex(), body_ok, body_ok, time_expired],
        "ERR:Auth:SessionExpired",
        "Single-field mutation: verification clock past session TTL (2000 > 1000+600) rejected as SessionExpired",
    )

    # --------------------------------------------------------------------------
    # Scenario 7: BSV-21 / 1Color Supplied Validity Proof & Anti-Indexer Trust
    # --------------------------------------------------------------------------
    bsv21_src = ROOT / "conformance" / "fixtures" / "bsv21-validate" / "fixtures.jsonl"
    bsv21_by_id: dict[str, dict] = {}
    for line in bsv21_src.read_text(encoding="utf-8").splitlines():
        if line.strip():
            obj = json.loads(line)
            bsv21_by_id[obj["id"]] = obj

    dep_row = bsv21_by_id["bsv21-deploy-mint-outpoint-v2"]
    dia_row = bsv21_by_id["bsv21-diamond-merge-subject-v2-memo"]
    over_row = bsv21_by_id["bsv21-reject-over-transfer"]
    dep_pkt, dep_view = dep_row["args"][0], dep_row["args"][2]
    dia_pkt, dia_view = dia_row["args"][0], dia_row["args"][2]
    over_pkt, over_view = over_row["args"][0], over_row["args"][2]
    # Unanchor dep_view: strip flag(1)+anchor_h(8)+anchor_id(32) = 41 bytes, prepend flag(0)
    dep_view_bytes = bytes.fromhex(dep_view)
    dep_view_unanchored = (b"\x00" + dep_view_bytes[41:]).hex()

    add_e2e(
        "s7-bsv21-deploy-mint-valid",
        "e2e_bsv21_proof",
        ["00", dep_pkt, dep_view],
        "OK:BSV21:1:1:38d05d80e45c71a08ccae9799c08a5c1064b824ad5d1af43e374aef39b318077_0:10000_0",
        "BRC-161/176 Outpoint BEEF V2 deploy+mint anchored with PoW header",
    )
    add_e2e(
        "s7-bsv21-diamond-merge-valid",
        "e2e_bsv21_proof",
        ["00", dia_pkt, dia_view],
        "OK:BSV21:5:1:38d05d80e45c71a08ccae9799c08a5c1064b824ad5d1af43e374aef39b318077_0:7000_0",
        "BRC-161/176 Subject BEEF V2 5-tx diamond DAG merge verified with memoization",
    )
    add_e2e(
        "s7-bsv21-mutate-over-transfer",
        "e2e_bsv21_proof",
        ["00", over_pkt, over_view],
        "ERR:Bsv21:ConservationViolation",
        "Single-field mutation: sibling outputs sum O=10001 > I=10000 rejected as ConservationViolation",
    )
    add_e2e(
        "s7-bsv21-non-success-unanchored",
        "e2e_bsv21_proof",
        ["00", dep_pkt, dep_view_unanchored],
        "ERR:Bsv21:UntrustedSpvAnchor",
        "Distinct non-success: unanchored ChainView rejected as UntrustedSpvAnchor",
    )
    add_e2e(
        "s7-bsv21-anti-indexer-trust",
        "e2e_bsv21_proof",
        ["01", "", ""],
        "ERR:Bsv21:UnverifiedClaimRejected",
        "BRC-176 anti-indexer-trust boundary: bare indexer claim rejected without supplied BEEF proof",
    )

    # --------------------------------------------------------------------------
    # Scenario 8: Public library.bend v2 Metadata & Unsupported Diagnostics
    # --------------------------------------------------------------------------
    add_e2e(
        "s8-lib-v2-cap-1001",
        "e2e_library_meta",
        [struct.pack("<I", 1001).hex()],
        "OK:LIB_V2:CAP_1001_BRC12",
        "Public library.bend v2 capability registry exposes capability 1001 (BRC-12)",
    )
    add_e2e(
        "s8-lib-v2-cap-1008",
        "e2e_library_meta",
        [struct.pack("<I", 1008).hex()],
        "OK:LIB_V2:CAP_1008_BRC100",
        "Public library.bend v2 capability registry exposes capability 1008 (BRC-100)",
    )
    add_e2e(
        "s8-lib-v2-unsupported-cap",
        "e2e_library_meta",
        [struct.pack("<I", 999999).hex()],
        "UNSUPPORTED:capability-not-in-v2-surface",
        "Distinct non-success: unknown capability surfaces structured Library.Unsupported diagnostic",
    )

    # --------------------------------------------------------------------------
    # Public CLI (cli/verify.mjs) Offline Verification Requests (ALL 8 ops!)
    # Strictly NO forbidden keys {want, expected, expected_outcome, expectation}
    # --------------------------------------------------------------------------
    # 1. tx: valid & truncated
    add_cli(
        {"id": "cli-tx-valid", "op": "tx", "tx_hex": spend_raw.hex()},
        "parsed", "syntax", "",
    )
    add_cli(
        {"id": "cli-tx-truncated", "op": "tx", "tx_hex": spend_raw[:-5].hex()},
        "invalid", "syntax", "tx-parse",
    )
    # 2. txid: valid
    add_cli(
        {"id": "cli-txid-valid", "op": "txid", "tx_hex": spend_raw.hex()},
        "valid", "txid", spend_txid.hex(),
    )
    # 3. bump: valid anchored, unanchored (missing-context), mutated sibling (invalid)
    add_cli(
        {"id": "cli-bump-valid", "op": "bump", "bump_hex": bump_100.hex(), "view": cli_view_100_anchored},
        "valid", "spv", "",
    )
    add_cli(
        {"id": "cli-bump-missing-anchor", "op": "bump", "bump_hex": bump_100.hex(), "view": cli_view_100_unanchored},
        "missing-context", "spv", "untrusted-anchor",
    )
    add_cli(
        {"id": "cli-bump-mutated-sibling", "op": "bump", "bump_hex": bump_bad.hex(), "view": cli_view_100_anchored},
        "invalid", "spv", "RootMismatch",
    )
    # 4. beef: atomic valid, graph valid, missing-dependency
    add_cli(
        {"id": "cli-beef-atomic-valid", "op": "beef", "mode": "atomic", "atomic_hex": atomic_valid.hex(), "view": cli_view_100_anchored},
        "valid", "atomic-beef", "",
    )
    add_cli(
        {"id": "cli-beef-graph-valid", "op": "beef", "mode": "graph", "beef_hex": beef_v2_valid.hex(), "view": cli_view_100_anchored},
        "valid", "beef-graph", "",
    )
    add_cli(
        {"id": "cli-beef-missing-dependency", "op": "beef", "mode": "atomic", "atomic_hex": atomic_missing_dep.hex(), "view": cli_view_100_anchored},
        "missing-dependency", "atomic-beef", "MissingDependency",
    )
    # 5. script: valid real P2PKH with full tx context, missing-context, unsupported Chronicle OP_VER (98), resource-limit
    p2pkh_ctx = {
        "flags": 29,
        "u_fuel": 200,
        "l_fuel": 200,
        "inputs": [{"txid_hex": fund_txid.hex(), "vout": 0, "sequence": 0xFFFFFFFF}],
        "source_satoshis_le_hex": struct.pack("<Q", 50_000).hex(),
        "version_le_hex": struct.pack("<I", 1).hex(),
        "locktime_le_hex": struct.pack("<I", 0).hex(),
        "input_index": 0,
        "outputs": [{"satoshis_le_hex": struct.pack("<Q", 49_000).hex(), "script_hex": bob_spk.hex()}],
    }
    add_cli(
        {"id": "cli-script-p2pkh-valid", "op": "script", "unlock_hex": spend_unlock.hex(), "lock_hex": alice_spk.hex(), "context": p2pkh_ctx},
        "valid", "script", "",
    )
    add_cli(
        {"id": "cli-script-p2pkh-bad-sig", "op": "script", "unlock_hex": bad_unlock.hex(), "lock_hex": alice_spk.hex(), "context": p2pkh_ctx},
        "invalid", "script", "Signature",
    )
    add_cli(
        {"id": "cli-script-missing-context", "op": "script", "unlock_hex": spend_unlock.hex(), "lock_hex": alice_spk.hex()},
        "missing-context", "script", "missing-sig-context",
    )
    add_cli(
        {
            "id": "cli-script-unsupported-op-ver",
            "op": "script",
            "unlock_hex": "51",
            "lock_hex": "6251",
            "context": {**p2pkh_ctx, "flags": 2},
        },
        "unsupported", "script", "opcode:98",
    )
    add_cli(
        {
            "id": "cli-script-resource-limit",
            "op": "script",
            "unlock_hex": spend_unlock.hex(),
            "lock_hex": alice_spk.hex(),
            "context": {**p2pkh_ctx, "l_fuel": 1},
        },
        "resource-limit", "script", "work-budget-exhausted",
    )
    # 6. spv-spend: atomic valid, beef valid, bad sig, unanchored
    add_cli(
        {"id": "cli-spv-spend-atomic-valid", "op": "spv-spend", "mode": "atomic", "atomic_hex": atomic_valid.hex(), "view": cli_view_100_anchored},
        "valid", "spv-spend", spend_txid.hex(),
    )
    add_cli(
        {"id": "cli-spv-spend-beef-valid", "op": "spv-spend", "mode": "beef", "beef_hex": beef_v2_valid.hex(), "view": cli_view_100_anchored},
        "valid", "spv-spend", spend_txid.hex(),
    )
    add_cli(
        {"id": "cli-spv-spend-bad-sig", "op": "spv-spend", "mode": "atomic", "atomic_hex": atomic_badsig.hex(), "view": cli_view_100_anchored},
        "invalid", "spv-spend", "Signature",
    )
    add_cli(
        {"id": "cli-spv-spend-missing-anchor", "op": "spv-spend", "mode": "atomic", "atomic_hex": atomic_valid.hex(), "view": cli_view_100_unanchored},
        "missing-context", "spv-spend", "untrusted-anchor",
    )
    # 7. message: BRC-77 signed valid + tampered, BRC-78 encrypted valid + missing key
    add_cli(
        {"id": "cli-msg-signed-valid", "op": "message", "mode": "signed", "envelope_hex": SDK_DESIGNATED, "message_hex": SDK_SIGNED_MSG, "recipient_priv_hex": SDK_R_PRIV},
        "valid", "message", "brc77-authenticated",
    )
    add_cli(
        {"id": "cli-msg-signed-tampered", "op": "message", "mode": "signed", "envelope_hex": SDK_DESIGNATED, "message_hex": SDK_SIGNED_MSG_MUT, "recipient_priv_hex": SDK_R_PRIV},
        "invalid", "message", "BadSignature",
    )
    add_cli(
        {"id": "cli-msg-encrypted-valid", "op": "message", "mode": "encrypted", "envelope_hex": SDK_ENCRYPTED, "recipient_priv_hex": SDK_R_PRIV},
        "valid", "message", SDK_PLAINTEXT,
    )
    add_cli(
        {"id": "cli-msg-encrypted-missing-key", "op": "message", "mode": "encrypted", "envelope_hex": SDK_ENCRYPTED},
        "missing-context", "message", "missing-recipient-key",
    )
    # 8. certificate: authenticate the exact signed outpoint and the disabled type policy.
    cert_fixture = runpy.run_path(str(ROOT / "conformance/fixtures/auth-real/generate_fixtures.py"))
    sentinel_wire = b"".join(cert_fixture["certificate_with_outpoint"](bytes(32), 0)).hex()
    cert_type = cert_fixture["CERT_TYPE"].hex()
    on_chain = {"txid_hex": CERT_TXID, "vout": CERT_VOUT, "status": "unspent"}
    trusted = {"trusted_certifiers_hex": [CERT_CERTIFIER]}
    trusted_exact = {**trusted, "revocation_outpoints": [on_chain]}
    add_cli(
        {"id": "cli-cert-wire-trusted", "op": "certificate", "certificate_hex": CERT_WIRE, "policy": trusted_exact},
        "valid", "certificate", "trusted",
    )
    add_cli(
        {"id": "cli-cert-wire-no-policy", "op": "certificate", "certificate_hex": CERT_WIRE},
        "missing-context", "certificate", "sig-valid-no-trust-policy",
    )
    add_cli(
        {"id": "cli-cert-wire-bad-sig", "op": "certificate", "certificate_hex": CERT_WIRE_BAD_SIG, "policy": trusted_exact},
        "invalid", "certificate", "SigInvalid",
    )
    observations = [
        ("spent", {**on_chain, "status": "spent"}, "invalid", "revoked"),
        ("unknown", {**on_chain, "status": "unknown"}, "missing-context", "unknown-revocation-outpoint"),
        ("wrong-txid", {**on_chain, "txid_hex": bytes.fromhex(CERT_TXID)[::-1].hex()}, "missing-context", "unknown-revocation-outpoint"),
        ("wrong-vout", {**on_chain, "vout": CERT_VOUT + 1}, "missing-context", "unknown-revocation-outpoint"),
    ]
    for name, observation, outcome, detail in observations:
        add_cli(
            {"id": "cli-cert-revocation-" + name, "op": "certificate", "certificate_hex": CERT_WIRE,
             "policy": {**trusted, "revocation_outpoints": [observation]}}, outcome, "certificate", detail,
        )
    structured = {
        "type_hex": cert_type, "serial_hex": CERT_SERIAL, "subject_hex": cert_fixture["A_PUB"].hex(),
        "certifier_hex": CERT_CERTIFIER, "revocation_txid_hex": CERT_TXID, "revocation_vout": CERT_VOUT,
        "signature_hex": CERT_SIG,
        "fields": [{"name_hex": name.hex(), "value_hex": cert_fixture[value].hex()}
                   for name, value in [(b"alpha", "ALPHA_FIELD"), (b"beta", "BETA_FIELD")]],
    }
    add_cli(
        {"id": "cli-cert-record-revocation-unspent", "op": "certificate", "certificate": structured,
         "policy": trusted_exact}, "valid", "certificate", "trusted",
    )
    add_cli(
        {"id": "cli-cert-record-revocation-signed-vout-altered", "op": "certificate",
         "certificate": {**structured, "revocation_vout": CERT_VOUT + 1},
         "policy": {**trusted, "revocation_outpoints": [{**on_chain, "vout": CERT_VOUT + 1}]}},
        "invalid", "certificate", "SigInvalid",
    )
    add_cli(
        {"id": "cli-cert-revocation-legacy-serial", "op": "certificate", "certificate_hex": CERT_WIRE,
         "policy": {**trusted, "revoked_serials_hex": [CERT_SERIAL]}}, "missing-context", "certificate", "unknown-revocation-outpoint",
    )
    for name, types, outcome, detail in [
        ("allows-type", [cert_type], "valid", "trusted"),
        ("without-type", [], "missing-context", "missing-disabled-revocation-policy"),
        ("different-type", [bytes.fromhex(cert_type)[::-1].hex()], "missing-context", "missing-disabled-revocation-policy"),
    ]:
        add_cli(
            {"id": "cli-cert-disabled-" + name, "op": "certificate", "certificate_hex": sentinel_wire,
             "policy": {**trusted, "allow_disabled_types_hex": types}}, outcome, "certificate", detail,
        )

    # 9. bsv21-packet: deploy+mint valid, diamond merge valid, over-transfer invalid,
    #    atomic BEEF forbidden, unanchored missing-context
    def decode_view_to_cli(view_hex: str) -> dict:
        vb = bytes.fromhex(view_hex)
        pos = 1
        anchor = None
        if vb[0] == 1:
            ah = vb[pos : pos + 8]
            aid = vb[pos + 8 : pos + 40]
            pos += 40
            anchor = {"height_le_hex": ah.hex(), "id_hex": aid.hex()}
        base_le = vb[pos : pos + 8]
        pos += 8
        hdrs = []
        while pos + 80 <= len(vb):
            hdrs.append(vb[pos : pos + 80].hex())
            pos += 80
        return {"base_le_hex": base_le.hex(), "anchor": anchor, "headers_hex": hdrs}

    cli_bsv21_view = decode_view_to_cli(dep_view)
    cli_bsv21_view_unanchored = decode_view_to_cli(dep_view_unanchored)
    add_cli(
        {"id": "cli-bsv21-deploy-mint-valid", "op": "bsv21-packet", "packet_hex": dep_pkt, "view": cli_bsv21_view},
        "valid", "bsv21", "38d05d80e45c71a08ccae9799c08a5c1064b824ad5d1af43e374aef39b318077_0:10000_0",
    )
    add_cli(
        {"id": "cli-bsv21-diamond-merge-valid", "op": "bsv21-packet", "packet_hex": dia_pkt, "view": cli_bsv21_view},
        "valid", "bsv21", "38d05d80e45c71a08ccae9799c08a5c1064b824ad5d1af43e374aef39b318077_0:7000_0",
    )
    add_cli(
        {"id": "cli-bsv21-over-transfer-invalid", "op": "bsv21-packet", "packet_hex": over_pkt, "view": cli_bsv21_view},
        "invalid", "bsv21", "ConservationViolation",
    )
    add_cli(
        {"id": "cli-bsv21-atomic-forbidden", "op": "bsv21-packet", "packet_hex": atomic_valid.hex(), "view": cli_view_100_anchored},
        "invalid", "bsv21", "AtomicBeefForbidden",
    )
    add_cli(
        {"id": "cli-bsv21-unanchored-missing-context", "op": "bsv21-packet", "packet_hex": dep_pkt, "view": cli_bsv21_view_unanchored},
        "missing-context", "bsv21", "untrusted-anchor",
    )

    # 10. auth-transcript: valid BRC-103/104 signed HTTP POST /pay + altered body,
    #     wrong identity, replayed nonce, expired session, missing time policy, missing local key
    auth_cli_nonce = b"\x01" * 32
    auth_srv_nonce = b"\x02" * 32
    auth_msg_nonce = b"\x03" * 32
    auth_req_id = b"\x04" * 32
    auth_method = b"POST"
    auth_path = b"/pay"
    auth_body_ok = b'{"amount":1000}'
    auth_body_mut = b'{"amount":9999}'
    ABSENT_SENTINEL = b"\xff" + b"\xff" * 8
    auth_http_preimage = (
        auth_req_id
        + compact_size(len(auth_method)) + auth_method
        + compact_size(len(auth_path)) + auth_path
        + ABSENT_SENTINEL  # absent query
        + compact_size(0)  # 0 headers
        + compact_size(len(auth_body_ok)) + auth_body_ok
    )
    auth_invoice = (
        "2-auth message signature-"
        + base64.b64encode(auth_msg_nonce).decode("ascii")
        + " "
        + base64.b64encode(auth_srv_nonce).decode("ascii")
    )
    auth_sign_priv = brc42_derive_priv(ALICE_PRIV, BOB_PUB, auth_invoice)
    auth_http_sig = rfc6979_sign_der(auth_sign_priv, sha256(auth_http_preimage))

    auth_base_session = {
        "session_nonce_hex": auth_srv_nonce.hex(),
        "peer_nonce_hex": auth_cli_nonce.hex(),
        "peer_identity_key_hex": ALICE_PUB.hex(),
        "last_update_le_hex": struct.pack("<Q", 1000).hex(),
        "used_message_nonces_hex": [],
    }
    auth_base_time = {
        "now_le_hex": struct.pack("<Q", 1005).hex(),
        "session_ttl_le_hex": struct.pack("<Q", 600).hex(),
        "max_clock_skew_le_hex": struct.pack("<Q", 30).hex(),
    }
    auth_base_msg = {
        "identity_key_hex": ALICE_PUB.hex(),
        "nonce_hex": auth_msg_nonce.hex(),
        "your_nonce_hex": auth_srv_nonce.hex(),
        "signature_hex": auth_http_sig.hex(),
    }
    auth_base_req = {
        "request_id_hex": auth_req_id.hex(),
        "method_hex": auth_method.hex(),
        "path_hex": auth_path.hex(),
        "query_hex": None,
        "headers": [],
        "body_hex": auth_body_ok.hex(),
    }

    add_cli(
        {
            "id": "cli-auth-http-valid",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": BOB_PRIV.hex(),
            "session": auth_base_session,
            "time": auth_base_time,
            "message": auth_base_msg,
            "request": auth_base_req,
        },
        "valid", "auth", ALICE_PUB.hex(),
    )
    add_cli(
        {
            "id": "cli-auth-http-altered-body",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": BOB_PRIV.hex(),
            "session": auth_base_session,
            "time": auth_base_time,
            "message": auth_base_msg,
            "request": {**auth_base_req, "body_hex": auth_body_mut.hex()},
        },
        "invalid", "auth", "InvalidSignature",
    )
    add_cli(
        {
            "id": "cli-auth-http-wrong-identity",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": BOB_PRIV.hex(),
            "session": auth_base_session,
            "time": auth_base_time,
            "message": {**auth_base_msg, "identity_key_hex": CHARLIE_PUB.hex()},
            "request": auth_base_req,
        },
        "invalid", "auth", "IdentityMismatch",
    )
    add_cli(
        {
            "id": "cli-auth-http-replayed-nonce",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": BOB_PRIV.hex(),
            "session": {**auth_base_session, "used_message_nonces_hex": [auth_msg_nonce.hex()]},
            "time": auth_base_time,
            "message": auth_base_msg,
            "request": auth_base_req,
        },
        "invalid", "auth", "ReplayedNonce",
    )
    add_cli(
        {
            "id": "cli-auth-http-expired-session",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": BOB_PRIV.hex(),
            "session": auth_base_session,
            "time": {**auth_base_time, "now_le_hex": struct.pack("<Q", 2000).hex()},
            "message": auth_base_msg,
            "request": auth_base_req,
        },
        "invalid", "auth", "SessionExpired",
    )
    add_cli(
        {
            "id": "cli-auth-http-missing-time",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": BOB_PRIV.hex(),
            "session": auth_base_session,
            "time": None,
            "message": auth_base_msg,
            "request": auth_base_req,
        },
        "missing-context", "auth", "missing-time-policy",
    )
    add_cli(
        {
            "id": "cli-auth-http-missing-local-key",
            "op": "auth-transcript",
            "version_hex": b"0.1".hex(),
            "local_priv_hex": None,
            "session": auth_base_session,
            "time": auth_base_time,
            "message": auth_base_msg,
            "request": auth_base_req,
        },
        "missing-context", "auth", "missing-local-key",
    )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    fixtures_path = OUT_DIR / "fixtures.jsonl"
    cli_req_path = OUT_DIR / "cli_requests.ndjson"
    cli_exp_path = OUT_DIR / "cli_expected.json"

    fixtures_path.write_text("\n".join(json.dumps(f, separators=(",", ":")) for f in fixtures) + "\n", encoding="utf-8", newline="\r\n")
    cli_req_path.write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in cli_reqs) + "\n", encoding="utf-8", newline="\r\n")
    cli_exp_path.write_text(json.dumps(cli_exp, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(fixtures)} E2E fixtures -> {fixtures_path}")
    print(f"Wrote {len(cli_reqs)} CLI requests -> {cli_req_path}")
    print(f"Wrote {len(cli_exp)} CLI expectations -> {cli_exp_path}")


if __name__ == "__main__":
    main()
