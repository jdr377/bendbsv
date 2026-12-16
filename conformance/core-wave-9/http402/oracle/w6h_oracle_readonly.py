#!/usr/bin/env python3
"""Read-only re-derivation of the Wave-6 Track H oracle (BRC-120/121/166).

Copy of conformance/core-wave-6/H/generate_fixtures.py: same independent
stdlib oracle, but it never writes. It reads the frozen W6-H0*.jsonl files and
compares each row against freshly computed expectations (Sweep 9 N34).

Stdlib only. Implements secp256k1, BRC-42/29 for-self derivation, Atomic BEEF
 PoW-anchored package construction (same wire layout as the reviewed SPV
package format), legacy SIGHASH_ALL P2PKH input signing for BRC-166 rawtxs,
and DER ECDSA for the optional local signed profile. Expectations are computed
from the pinned BRC texts, never copied from Bend output:

- BRC-121 s3/s5: derivation suffix is base64(ascii(time_ms_decimal)) with
  canonical padding; invoice "2-3241645161d8-<nonce> <base64(time)>".
- BRC-121 s5: freshness |now-time| <= 30000 ms; isMerge replay rejects.
- BRC-166 s5.5: base PaymentPayload {lockingScriptHex, rawtx} with outputs to
  the required script summing >= amount; no detached signature.
- BRC-166 s9.1: a signed-receipt style profile is optional only; here it is a
  Bend-local profile over sha256d(rawtx), tested separately.

Run: python -B conformance/core-wave-9/http402/oracle/w6h_oracle_readonly.py
Reads conformance/core-wave-6/H/W6-H01..H06.jsonl; writes nothing.
"""
import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
H_DIR = REPO / "conformance" / "core-wave-6" / "H"

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def pt_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1 % P, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def pt_mul(k, pt=(GX, GY)):
    k %= N
    r = None
    add = pt
    while k:
        if k & 1:
            r = pt_add(r, add)
        add = pt_add(add, add)
        k >>= 1
    return r


def sha256(b):
    return hashlib.sha256(b).digest()


def sha256d(b):
    return sha256(sha256(b))


def hash160(b):
    return hashlib.new("ripemd160", sha256(b)).digest()


def enc_comp(pt):
    x, y = pt
    return bytes([0x02 if y % 2 == 0 else 0x03]) + x.to_bytes(32, "big")


def priv_pub(priv):
    return enc_comp(pt_mul(priv))


def b32(x):
    return x.to_bytes(32, "big")


def buf_big(b):
    return int.from_bytes(b, "big")


def der_int(x):
    b = x.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign_der(digest32, priv, seed=b"w6h1"):
    z = buf_big(digest32) % N
    k = (buf_big(hmac.new(b32(priv), digest32 + seed, hashlib.sha256).digest()) % (N - 1)) + 1
    r = pt_mul(k)[0] % N
    s = (pow(k, -1, N) * (z + r * priv)) % N
    if s > N // 2:
        s = N - s
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def der_parse(der):
    assert der[0] == 0x30 and der[1] == len(der) - 2
    i = 2
    vals = []
    for _ in range(2):
        assert der[i] == 0x02
        ln = der[i + 1]
        vals.append(int.from_bytes(der[i + 2:i + 2 + ln], "big"))
        i += 2 + ln
    assert i == len(der)
    return vals


def ecdsa_verify(digest32, der, pub_sec):
    try:
        r, s = der_parse(der)
    except Exception:
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    w = pow(s, -1, N)
    z = buf_big(digest32) % N
    # decompress
    x = int.from_bytes(pub_sec[1:], "big")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y % 2 == 0) != (pub_sec[0] == 0x02):
        y = P - y
    pt = pt_add(pt_mul((z * w) % N), pt_mul((r * w) % N, (x, y)))
    return pt is not None and pt[0] % N == r


def derive_brc29_for_self(recip_priv, sender_pub_sec, prefix, suffix):
    # ECDH shared point: recip_priv * sender_pub (== sender_priv * recip_pub)
    x = int.from_bytes(sender_pub_sec[1:], "big")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y % 2 == 0) != (sender_pub_sec[0] == 0x02):
        y = P - y
    shared = enc_comp(pt_mul(recip_priv, (x, y)))
    invoice = f"2-3241645161d8-{prefix} {suffix}".encode()
    tweak = buf_big(hmac.new(shared, invoice, hashlib.sha256).digest()) % N
    return enc_comp(pt_add(pt_mul(recip_priv), pt_mul(tweak)))


def p2pkh_script(pub_sec):
    return bytes([0x76, 0xA9, 0x14]) + hash160(pub_sec) + bytes([0x88, 0xAC])


def varint(n):
    if n < 0xFD:
        return bytes([n])
    return b"\xfd" + struct.pack("<H", n)


def u32le(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def u64le(v):
    return struct.pack("<Q", v)


def flip_last(b):
    return b[:-1] + bytes([b[-1] ^ 0x01])


def build_atomic_package(pay_script, pay_sats):
    parent_tx = b"".join([
        u32le(1), bytes([1]),
        bytes(32), u32le(0xFFFFFFFF), bytes([2, 0x51, 0x51]), u32le(0xFFFFFFFF),
        bytes([1]), u64le(5000), bytes([1, 0x51]),
        u32le(0),
    ])
    parent_txid = sha256d(parent_tx)
    child_tx = b"".join([
        u32le(1), bytes([1]),
        parent_txid, u32le(0), bytes([1, 0x51]), u32le(0xFFFFFFFF),
        bytes([1]), u64le(pay_sats), varint(len(pay_script)), pay_script,
        u32le(0),
    ])
    child_txid = sha256d(child_tx)
    bump = b"".join([
        varint(100), bytes([1]), varint(2),
        varint(0), bytes([0x02]), parent_txid,
        varint(1), bytes([0x01]),
    ])
    root = sha256d(parent_txid + parent_txid)
    prev_hash = bytes([0x22] * 32)
    bits = 0x207FFFFF
    hdr = None
    for nonce in range(100000):
        cand = u32le(1) + prev_hash + root + u32le(1700000000) + u32le(bits) + u32le(nonce)
        if sha256d(cand)[31] < 0x7F:
            hdr = cand
            break
    assert hdr is not None
    header_hash = sha256d(hdr)
    beef_v2 = b"".join([
        bytes([0x02, 0x00, 0xBE, 0xEF]),
        varint(1), bump,
        varint(2),
        bytes([0x01]), varint(0), parent_tx,
        bytes([0x00]), child_tx,
    ])
    atomic = bytes([0x01, 0x01, 0x01, 0x01]) + child_txid + beef_v2
    return dict(hdr=hdr, header_hash=header_hash, atomic=atomic, child=child_tx)


def push_data(data):
    assert len(data) < 0x4C
    return bytes([len(data)]) + data


def build_signed_p2pkh_rawtx(fund_priv, target_script, pay_sats):
    """Parent pays 100000 to fund_priv P2PKH; child spends it with a genuine
    legacy SIGHASH_ALL P2PKH unlocking signature paying target/pay_sats."""
    fund_pub = priv_pub(fund_priv)
    fund_script = p2pkh_script(fund_pub)
    parent_tx = b"".join([
        u32le(1), bytes([1]),
        bytes(32), u32le(0xFFFFFFFF), bytes([2, 0x51, 0x51]), u32le(0xFFFFFFFF),
        bytes([1]), u64le(100000), varint(len(fund_script)), fund_script,
        u32le(0),
    ])
    parent_txid = sha256d(parent_tx)
    outputs = [(pay_sats, target_script)]
    # sighash preimage: scriptSig replaced by fund locking script, + 01000000
    def ser(script_sig):
        return b"".join([
            u32le(1), bytes([1]),
            parent_txid, u32le(0), varint(len(script_sig)) + script_sig, u32le(0xFFFFFFFF),
            bytes([len(outputs)]),
            b"".join(u64le(v) + varint(len(s)) + s for v, s in outputs),
            u32le(0),
        ])
    digest = sha256d(ser(fund_script) + u32le(1))
    sig = sign_der(digest, fund_priv, b"w6h166")
    assert ecdsa_verify(digest, sig, fund_pub), "oracle input-sig self-check failed"
    unlocking = push_data(sig + b"\x01") + push_data(fund_pub)
    return ser(unlocking)


# Fixed keys
SENDER_PRIV = 0x1111111111111111111111111111111111111111111111111111111111111111
RECIP_PRIV = 0x2222222222222222222222222222222222222222222222222222222222222222
WRONG_PRIV = 0x3333333333333333333333333333333333333333333333333333333333333333
FUND_PRIV = 0x4444444444444444444444444444444444444444444444444444444444444444
SENDER_PUB = priv_pub(SENDER_PRIV)
RECIP_PUB = priv_pub(RECIP_PRIV)
WRONG_PUB = priv_pub(WRONG_PRIV)
FUND_PUB = priv_pub(FUND_PRIV)
PAYER_PRIV = SENDER_PRIV
PAYER_PUB = SENDER_PUB

PREFIX = base64.b64encode(bytes(range(16))).decode()  # "AAECAwQFBgcICQoLDA0ODw=="
TIME0 = "1719500000000"  # 13 chars -> base64 ends "=="
SUFFIX0 = base64.b64encode(TIME0.encode()).decode()
assert SUFFIX0 != TIME0 and SUFFIX0.endswith("==")


def b64(bts):
    return base64.b64encode(bts).decode()


def simple_pkg(suffix, recip_priv=RECIP_PRIV, sender_priv_pub=SENDER_PUB, pay_sats=1200):
    pub = derive_brc29_for_self(recip_priv, sender_priv_pub, PREFIX, suffix)
    return build_atomic_package(p2pkh_script(pub), pay_sats)


def simple_args(pkg, *, sats="1200", server_hex=None, sender_hex=None,
                nonce=PREFIX, time_s=TIME0, vout="0", now=None, is_merge=0,
                has_anchor=1, server_priv=RECIP_PRIV, sender_pub=SENDER_PUB,
                beef_b64=None):
    if server_hex is None:
        server_hex = RECIP_PUB.hex()
    if sender_hex is None:
        sender_hex = SENDER_PUB.hex()
    if beef_b64 is None:
        beef_b64 = b64(pkg["atomic"])
    if now is None:
        now = int(TIME0)
    return [
        u32le(has_anchor), u32le(100), pkg["header_hash"], pkg["hdr"],
        b32(server_priv), sender_pub, sats.encode(), server_hex.encode(),
        beef_b64.encode(), sender_hex.encode(), nonce.encode(),
        time_s.encode(), vout.encode(),
        u32le(now & 0xFFFFFFFF), u32le((now >> 32) & 0xFFFFFFFF), u32le(is_merge),
    ]


def row(rid, cap, args, expected, note):
    return {
        "id": rid, "capability": cap,
        "args": [a.hex() if isinstance(a, (bytes, bytearray)) else a for a in args],
        "expected": {"kind": "value", "value": expected},
        "source": {
            "oracle": "independent Python secp256k1/BRC-42/BRC-29/AtomicBEEF/legacy-sighash oracle (this generator)",
            "revision": "W6-H frozen from pinned BRC-120/121/166 text (sha256 in planning/brc-coverage.json)",
            "note": note,
        },
    }


MISMATCH = "err:Invalid:BRC-29 output script or satoshi threshold mismatch"
GATE121 = "err:Invalid:invalid BRC-121 simple402 challenge/payment or keys"
SERVER_BIND = "err:Invalid:simple402 server key does not match x-bsv-server"
SENDER_BIND = "err:Invalid:simple402 sender key does not match x-bsv-sender"
STALE = "err:Invalid:simple402 time outside 30s freshness window"
REPLAY = "err:Invalid:simple402 replay: wallet isMerge"
MALFORMED_PKG = "err:Invalid:simple402 malformed Atomic BEEF package"
UNTRUSTED = "err:UntrustedAnchor:simple402 Atomic BEEF chain anchor untrusted"

files = {i: [] for i in range(1, 7)}


def add(h, *a):
    if a and isinstance(a[-1], int):
        a = a[:-1]
    r = row(*a)
    r["source"]["h"] = f"H0{h}"
    files[h].append(r)


# ---------------- H01: suffix reconstruction ----------------
for tval in ["171950000000", "1719500000000", "17195000000000", "1", "12", "123", "1234"]:
    add(1, f"h01-suffix-len{len(tval)}-{tval}", "w6h_suffix", [tval.encode()],
        "ok:" + b64(tval.encode()),
        "BRC-121 s3/s5: suffix = canonical base64(ascii decimal time), padding per length", 1)

pkg_valid = simple_pkg(SUFFIX0)
add(1, "h01-simple-valid-b64time", "w6h_simple", simple_args(pkg_valid),
    "ok:000004b0", "Spec-conforming client: suffix base64(time); pays 1200", 1)
pkg_raw = simple_pkg(TIME0)
add(1, "h01-simple-rawtime-derived-reject", "w6h_simple", simple_args(pkg_raw),
    MISMATCH, "Neighbour: tx derived with RAW time suffix (pre-fix Bend convention) must reject", 1)
pkg_dbl = simple_pkg(b64(SUFFIX0.encode()))
add(1, "h01-simple-doubleb64-derived-reject", "w6h_simple", simple_args(pkg_dbl),
    MISMATCH, "Neighbour: double-encoded suffix must reject", 1)
pkg_unpadded = simple_pkg(SUFFIX0.rstrip("="))
add(1, "h01-simple-unpadded-derived-reject", "w6h_simple", simple_args(pkg_unpadded),
    MISMATCH, "Neighbour: unpadded suffix is a different suffix string, must reject", 1)
add(1, "h01-simple-altered-time-reject", "w6h_simple",
    simple_args(pkg_valid, time_s="1719500000001"),
    MISMATCH, "Altered expectation: header time +1ms (fresh) derives different script than tx", 1)

# ---------------- H02: one-dimension binding mutants ----------------
add(2, "h02-simple-wrong-sender-pubarg", "w6h_simple",
    simple_args(pkg_valid, sender_pub=WRONG_PUB), SENDER_BIND,
    "Mutate sender_pub verification key only; tx valid for original sender", 2)
add(2, "h02-simple-wrong-sender-hex", "w6h_simple",
    simple_args(pkg_valid, sender_hex=WRONG_PUB.hex()), SENDER_BIND,
    "Mutate x-bsv-sender header only (valid other pubkey hex)", 2)
add(2, "h02-simple-wrong-server-privarg", "w6h_simple",
    simple_args(pkg_valid, server_priv=WRONG_PRIV), SERVER_BIND,
    "Mutate server_priv only; its pubkey != x-bsv-server", 2)
add(2, "h02-simple-wrong-server-hex", "w6h_simple",
    simple_args(pkg_valid, server_hex=WRONG_PUB.hex()), SERVER_BIND,
    "Mutate x-bsv-server header only (valid other pubkey hex)", 2)
add(2, "h02-simple-underpaid-sats", "w6h_simple",
    simple_args(pkg_valid, sats="2000"), MISMATCH,
    "Mutate required sats 1200->2000; tx pays 1200", 2)
add(2, "h02-simple-wrong-vout", "w6h_simple",
    simple_args(pkg_valid, vout="1"),
    "err:Invalid:payment output index out of range",
    "Mutate vout 0->1; subject tx has one output", 2)
pkg_wrong_recip = simple_pkg(SUFFIX0, recip_priv=WRONG_PRIV)
add(2, "h02-simple-wrong-recipient-tx", "w6h_simple",
    simple_args(pkg_wrong_recip), MISMATCH,
    "TX pays a valid BRC-29 script for a different recipient; headers/server unchanged", 2)

TARGET_SCRIPT = p2pkh_script(RECIP_PUB)
OTHER_SCRIPT = p2pkh_script(WRONG_PUB)
INVOICE = "6f036062ef5f91f526faf7da"
raw_overpay = build_signed_p2pkh_rawtx(FUND_PRIV, TARGET_SCRIPT, 2500)
raw_exact = build_signed_p2pkh_rawtx(FUND_PRIV, TARGET_SCRIPT, 2000)


def p166_base_args(amount="2000", script_hex=None, invoice=INVOICE, rawtx=None):
    if script_hex is None:
        script_hex = TARGET_SCRIPT.hex()
    if rawtx is None:
        rawtx = raw_overpay
    return [amount.encode(), script_hex.encode(), invoice.encode(), rawtx]


add(2, "h02-p166-amount-mutated-underpay", "w6h_p2pkh_base",
    p166_base_args(amount="3000"),
    "err:Invalid:BRC-166 matching output satoshis below required amount",
    "Mutate required amount 2000->3000; tx pays 2500 to correct script", 2)
add(2, "h02-p166-script-mutated", "w6h_p2pkh_base",
    p166_base_args(script_hex=OTHER_SCRIPT.hex()),
    "err:Invalid:BRC-166 no output pays the required locking script",
    "Mutate expected locking script; tx pays original script, internally valid", 2)
add(2, "h02-p166-invoice-empty", "w6h_p2pkh_base",
    p166_base_args(invoice=""),
    "err:Invalid:invalid BRC-166 requirements or byte domain",
    "Mutate invoiceId to empty; BRC-166 extra.invoiceId REQUIRED", 2)


def req_args(scheme="exact", network="bsv:mainnet", amount="2000", asset="BSV",
             pay_to="1Dy8XGHcuyjsfSs2QpyEiP1w4cVNQaXHYn", chain="bsv", unit="satoshi",
             invoice=INVOICE, script_hex=None, expires="2026-12-31T23:59:59Z", kind="p2pkh-rawtx"):
    if script_hex is None:
        script_hex = TARGET_SCRIPT.hex()
    return [scheme.encode(), network.encode(), amount.encode(), asset.encode(),
            pay_to.encode(), chain.encode(), unit.encode(), invoice.encode(),
            script_hex.encode(), expires.encode(), kind.encode()]


add(2, "h02-p166-req-valid", "w6h_p2pkh_req", req_args(), "accepted",
    "Permitted neighbour: fully valid requirements", 2)
add(2, "h02-p166-req-wrong-scheme", "w6h_p2pkh_req", req_args(scheme="exact2"),
    "rejected:scheme", "Mutate scheme; BRC-166 s5.1 unknown scheme must reject", 2)
add(2, "h02-p166-req-wrong-network", "w6h_p2pkh_req",
    req_args(network="bip122:000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
    "rejected:network", "Mutate network to legacy bip122 form; profile networks are bsv:mainnet|testnet", 2)
add(2, "h02-p166-req-wrong-kind", "w6h_p2pkh_req", req_args(kind="brc29-beef"),
    "rejected:payload-format", "Mutate payloadFormat.kind to sibling mode; must not guess", 2)

# ---------------- H03: 166 base vs optional signed profile ----------------
add(3, "h03-p166-base-overpay-nosig", "w6h_p2pkh_base", p166_base_args(),
    "ok:000009c4", "BASE BRC-166 payload: fully-signed rawtx, pays 2500>=2000, NO detached sig/payer key inputs", 3)
add(3, "h03-p166-base-exact-nosig", "w6h_p2pkh_base",
    p166_base_args(rawtx=raw_exact), "ok:000007d0",
    "Boundary neighbour: pays exactly amount", 3)
sig_valid = sign_der(sha256d(raw_overpay), PAYER_PRIV, b"w6h-opt")
assert ecdsa_verify(sha256d(raw_overpay), sig_valid, PAYER_PUB)
add(3, "h03-p166-signed-valid", "w6h_p2pkh_signed",
    p166_base_args() + [PAYER_PUB, sig_valid], "ok:000009c4",
    "Optional LOCAL signed profile only: DER over sha256d(rawtx) valid", 3)
add(3, "h03-p166-signed-altered", "w6h_p2pkh_signed",
    p166_base_args() + [PAYER_PUB, flip_last(sig_valid)],
    "err:Invalid:BRC-166 payment ECDSA signature invalid",
    "Optional profile: altered signature must refuse", 3)
add(3, "h03-p166-signed-empty-refused", "w6h_p2pkh_signed",
    p166_base_args() + [PAYER_PUB, b""],
    "err:Invalid:invalid DER signature",
    "Same base tx under optional signed profile without sig refuses (profile separation)", 3)
add(3, "h03-p166-shape-script-mismatch", "w6h_p2pkh_shape",
    [b"2000", TARGET_SCRIPT.hex().encode(), OTHER_SCRIPT.hex().encode(),
     raw_overpay.hex().encode(), INVOICE.encode()],
    "rejected:locking-script-mismatch",
    "Preflight shape: payload lockingScriptHex != accepted.extra script (case-insensitive compare)", 3)
add(3, "h03-p166-shape-ok", "w6h_p2pkh_shape",
    [b"2000", TARGET_SCRIPT.hex().encode(), TARGET_SCRIPT.hex().upper().encode(),
     raw_overpay.hex().encode(), INVOICE.encode()],
    "accepted",
    "Preflight neighbour: uppercase payload hex case-insensitively matches (BRC-166 s5.5)", 3)

# ---------------- H04: class distinctions ----------------
truncated_atomic_b64 = b64(bytes([0x01, 0x01, 0x01, 0x01]) + bytes(10))
add(4, "h04-simple-malformed-package", "w6h_simple",
    simple_args(pkg_valid, beef_b64=truncated_atomic_b64), MALFORMED_PKG,
    "Malformed package: valid base64 of truncated Atomic BEEF; SPV wire classification", 4)
bad_b64 = b64(pkg_valid["atomic"])[:-1]
add(4, "h04-simple-malformed-beef-transport", "w6h_simple",
    simple_args(pkg_valid, beef_b64=bad_b64), GATE121,
    "Malformed transport: beef header not canonical base64 (length %4 != 0) fails shape gate", 4)
add(4, "h04-simple-untrusted-anchor", "w6h_simple",
    simple_args(pkg_valid, has_anchor=0), UNTRUSTED,
    "Untrusted chain context: NoAnchor view on otherwise valid package", 4)
t0 = int(TIME0)
add(4, "h04-simple-fresh-boundary", "w6h_simple",
    simple_args(pkg_valid, now=t0 + 30000), "ok:000004b0",
    "Boundary neighbour: exactly 30000 ms skew is not 'more than 30 seconds'", 4)
add(4, "h04-simple-stale", "w6h_simple",
    simple_args(pkg_valid, now=t0 + 30001), STALE,
    "Delayed replay: 30001 ms stale must reject (BRC-121 s5 step 2)", 4)
add(4, "h04-simple-future", "w6h_simple",
    simple_args(pkg_valid, now=t0 - 30001), STALE,
    "Future-dated: |now-time| 30001 ms must reject", 4)
add(4, "h04-simple-replay-ismerge", "w6h_simple",
    simple_args(pkg_valid, is_merge=1), REPLAY,
    "Duplicate handling: host wallet reports isMerge=true for this tx", 4)
add(4, "h04-p166-malformed-truncated", "w6h_p2pkh_base",
    p166_base_args(rawtx=raw_overpay[:-5]),
    "err:Invalid:BRC-166 rawtx decode failed", "Malformed rawtx: truncated wire", 4)
add(4, "h04-p166-malformed-trailing", "w6h_p2pkh_base",
    p166_base_args(rawtx=raw_overpay + b"\x00"),
    "err:Invalid:BRC-166 rawtx decode failed",
    "Malformed rawtx: trailing byte; exact deserialize rejects (preflight prefix parse would tolerate)", 4)
add(4, "h04-p166-wrong-destination", "w6h_p2pkh_base",
    p166_base_args(rawtx=build_signed_p2pkh_rawtx(FUND_PRIV, OTHER_SCRIPT, 2500)),
    "err:Invalid:BRC-166 no output pays the required locking script",
    "Wrong intended payment: internally valid signed tx pays another recipient", 4)

# ---------------- H05: BRC-120 shape-only classification ----------------
def x402_args(challenge=b"challenge-doc-1", proof=b"proof-doc-1", verified=1, profile=1):
    return [challenge, proof, u32le(verified), u32le(profile)]


SHAPE = ":local-shape-only-not-acceptance"
add(5, "h05-x402-shape-unverified", "w6h_x402", x402_args(verified=0),
    "unsettled" + SHAPE, "BRC-120 boundary: supplied unverified evidence never settles; string is shape-only", 5)
add(5, "h05-x402-shape-verified-echo", "w6h_x402", x402_args(verified=1, profile=1),
    "granted" + SHAPE, "Caller-supplied Verified tag echoes through shape gate; NOT frozen x402 verification/payment acceptance", 5)
add(5, "h05-x402-wrong-profile", "w6h_x402", x402_args(verified=1, profile=2),
    "rejected:profile" + SHAPE, "Simple402 evidence tag cannot settle x402 shape gate", 5)
add(5, "h05-x402-empty-challenge", "w6h_x402", x402_args(challenge=b""),
    "rejected:challenge" + SHAPE, "Missing challenge shape", 5)
add(5, "h05-x402-empty-proof", "w6h_x402", x402_args(proof=b""),
    "rejected:proof" + SHAPE, "Missing proof shape", 5)

# ---------------- H06: offline transcripts ----------------
SERVER2_PRIV = 0x5555555555555555555555555555555555555555555555555555555555555555
SENDER2_PRIV = 0x6666666666666666666666666666666666666666666666666666666666666666
OTHERRECIP_PRIV = 0x7777777777777777777777777777777777777777777777777777777777777777
SERVER2_PUB = priv_pub(SERVER2_PRIV)
SENDER2_PUB = priv_pub(SENDER2_PRIV)
PREFIX2 = b64(bytes(range(16, 48)))
TIME2 = "1720000000000"
SUFFIX2 = b64(TIME2.encode())


def simple_pkg2(suffix, recip_priv, sender_pub, pay_sats):
    pub = derive_brc29_for_self(recip_priv, sender_pub, PREFIX2, suffix)
    return build_atomic_package(p2pkh_script(pub), pay_sats)


def simple_args2(pkg, **kw):
    base = dict(sats="777", server_hex=SERVER2_PUB.hex(), sender_hex=SENDER2_PUB.hex(),
                nonce=PREFIX2, time_s=TIME2, vout="0", now=int(TIME2), is_merge=0,
                has_anchor=1, server_priv=SERVER2_PRIV, sender_pub=SENDER2_PUB)
    base.update(kw)
    return simple_args(pkg, **base)


add(6, "h06-simple-challenge-shape", "w6h_simple_challenge",
    [b"777", SERVER2_PUB.hex().encode()], "accepted",
    "Transcript step 1 (BRC-121): 402 challenge x-bsv-sats=777, x-bsv-server=<compressed hex>", 6)
pkg_t = simple_pkg2(SUFFIX2, SERVER2_PRIV, SENDER2_PUB, 777)
add(6, "h06-simple-transcript-valid", "w6h_simple", simple_args2(pkg_t),
    "ok:00000309", "Transcript: paid request verifies (fresh, bound keys, SPV anchored, pays 777 at vout0)", 6)
pkg_t_wrong = simple_pkg2(SUFFIX2, OTHERRECIP_PRIV, SENDER2_PUB, 777)
add(6, "h06-simple-wrong-recipient", "w6h_simple", simple_args2(pkg_t_wrong),
    MISMATCH, "Transcript negative control: internally valid tx pays wrong recipient", 6)

SCRIPT166_T = p2pkh_script(priv_pub(0x8888888888888888888888888888888888888888888888888888888888888888))
SCRIPT166_OTHER = p2pkh_script(priv_pub(OTHERRECIP_PRIV))
raw166_t = build_signed_p2pkh_rawtx(FUND_PRIV, SCRIPT166_T, 4242)
add(6, "h06-p166-transcript-valid", "w6h_p2pkh_base",
    [b"4242", SCRIPT166_T.hex().encode(), b"h06invoice001", raw166_t],
    "ok:00001092", "Transcript: PAYMENT-SIGNATURE base payload (no detached sig) pays exact 4242", 6)
raw166_wrong = build_signed_p2pkh_rawtx(FUND_PRIV, SCRIPT166_OTHER, 4242)
add(6, "h06-p166-wrong-recipient", "w6h_p2pkh_base",
    [b"4242", SCRIPT166_T.hex().encode(), b"h06invoice001", raw166_wrong],
    "err:Invalid:BRC-166 no output pays the required locking script",
    "Transcript negative control (BRC-166): signed tx pays wrong recipient script", 6)

def check_file(h):
    path = H_DIR / f"W6-H{h:02d}.jsonl"
    frozen = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    fresh = files[h]
    if len(frozen) != len(fresh):
        print(f"FAIL {path.name} count frozen={len(frozen)} fresh={len(fresh)}")
        return 1
    for i, (a, b) in enumerate(zip(frozen, fresh)):
        for k in ("id", "capability", "args", "expected"):
            if a.get(k) != b.get(k):
                print(f"FAIL {path.name}:{i + 1} {a.get('id')} field {k}: frozen={a.get(k)!r} fresh={b.get(k)!r}")
                return 1
    print(f"PASS {path.name} {len(fresh)} rows")
    return 0


failures = sum(check_file(h) for h in sorted(files))
print("RESULT", "ok" if failures == 0 else f"fail ({failures})")
raise SystemExit(0 if failures == 0 else 1)
