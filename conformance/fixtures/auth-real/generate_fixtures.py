#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/auth-real/fixtures.jsonl for pkgs/protocols/auth_real.bend.

Independent oracle provenance:
  - BRC-42/43 secp256k1 key derivation and RFC-6979 low-S DER signing are
    independently computed with pure Python standard-library arithmetic
    (hashlib/hmac/int mod P, N) with built-in ECDSA verification self-check.
  - BRC-104 HTTP request/response preimage wire bytes are independently encoded
    per ReferenceRepos/BRCs/peer-to-peer/0104.md (§§6.3, 6.7, 6.8, 6.9) and
    ReferenceRepos/ts-stack/packages/sdk/src/auth/clients/AuthFetch.ts.
  - BRC-52/53 certificate exchange fixtures use the pinned @bsv/sdk@4.0.1
    reference certificate and verifier keyring (subject = 0x4d*32,
    certifier = 0x2b*32, verifier = 0x6f*32).
"""
import base64
import hashlib
import hmac
import json
import os

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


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
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def pt_mul(k: int, pt):
    k %= N
    acc = None
    addend = pt
    while k > 0:
        if k & 1:
            acc = pt_add(acc, addend)
        addend = pt_add(addend, addend)
        k >>= 1
    return acc


def encode_sec(pt) -> bytes:
    x, y = pt
    return (b"\x02" if (y % 2 == 0) else b"\x03") + x.to_bytes(32, "big")


def pub_sec(priv_bytes: bytes) -> bytes:
    return encode_sec(pt_mul(int.from_bytes(priv_bytes, "big"), G))


def decode_sec(sec: bytes):
    assert len(sec) == 33 and sec[0] in (2, 3)
    x = int.from_bytes(sec[1:], "big")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    assert (y * y) % P == y2
    if (y % 2) != (sec[0] - 2):
        y = P - y
    return (x, y)


def brc42_tweak(priv_bytes: bytes, peer_sec: bytes, invoice: bytes) -> int:
    d = int.from_bytes(priv_bytes, "big")
    S = pt_mul(d, decode_sec(peer_sec))
    shared_sec = encode_sec(S)
    mac = hmac.new(shared_sec, invoice, hashlib.sha256).digest()
    return int.from_bytes(mac, "big") % N


def brc42_child_priv(priv_bytes: bytes, peer_sec: bytes, invoice: bytes) -> bytes:
    d = int.from_bytes(priv_bytes, "big")
    t = brc42_tweak(priv_bytes, peer_sec, invoice)
    return ((d + t) % N).to_bytes(32, "big")


def brc42_child_pub(priv_bytes: bytes, peer_sec: bytes, invoice: bytes, for_self: bool = False) -> bytes:
    if for_self:
        return pub_sec(brc42_child_priv(priv_bytes, peer_sec, invoice))
    t = brc42_tweak(priv_bytes, peer_sec, invoice)
    return encode_sec(pt_add(decode_sec(peer_sec), pt_mul(t, G)))


def rfc6979_k(priv_int: int, h1: bytes) -> int:
    x = priv_int.to_bytes(32, "big")
    z = (int.from_bytes(h1, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + z, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + z, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def der_int(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def auth_invoice(nonce_a: bytes, nonce_b: bytes) -> bytes:
    key_id = base64.b64encode(nonce_a).decode("ascii") + " " + base64.b64encode(nonce_b).decode("ascii")
    return ("2-auth message signature-" + key_id).encode("utf-8")


def sign_auth_der(signer_priv: bytes, peer_pub: bytes, nonce_a: bytes, nonce_b: bytes, data: bytes) -> bytes:
    child_priv = brc42_child_priv(signer_priv, peer_pub, auth_invoice(nonce_a, nonce_b))
    return sign_der(child_priv, data)


def sign_der(priv: bytes, data: bytes) -> bytes:
    d = int.from_bytes(priv, "big")
    h = hashlib.sha256(data).digest()
    z = int.from_bytes(h, "big") % N
    k = rfc6979_k(d, h)
    R = pt_mul(k, G)
    r = R[0] % N
    s = (pow(k, N - 2, N) * (z + r * d)) % N
    if s > N // 2:
        s = N - s
    # Independent verification self-check
    Q = pt_mul(d, G)
    w = pow(s, N - 2, N)
    V = pt_add(pt_mul((z * w) % N, G), pt_mul((r * w) % N, Q))
    assert V is not None and (V[0] % N) == r
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def varint(n: int) -> bytes:
    if n < 0:
        return b"\xff" * 9
    if n < 253:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + n.to_bytes(2, "little")
    if n < 0x100000000:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def lp(bs: bytes) -> bytes:
    return varint(len(bs)) + bs


def opt_lp(bs):
    if bs is None or len(bs) == 0:
        return varint(-1)
    return lp(bs)


def filter_sort_headers(headers, serving: bool):
    inc = []
    for k, v in headers:
        lk = k.lower()
        if lk == b"authorization" or (lk == b"content-type" and not serving) or (lk.startswith(b"x-bsv-") and not lk.startswith(b"x-bsv-auth-")):
            inc.append((lk, v))
    inc.sort(key=lambda kv: kv[0])
    return inc


def encode_http_req(req_id: bytes, method: bytes, path: bytes, query, headers, body) -> bytes:
    sp = b"/" if len(path) == 0 else path
    inc = filter_sort_headers(headers, serving=False)
    out = req_id + lp(method) + lp(sp) + opt_lp(query) + varint(len(inc))
    for k, v in inc:
        out += lp(k) + lp(v)
    out += opt_lp(body)
    return out


def encode_http_resp(req_id: bytes, status: int, headers, body) -> bytes:
    inc = filter_sort_headers(headers, serving=True)
    out = req_id + varint(status) + varint(len(inc))
    for k, v in inc:
        out += lp(k) + lp(v)
    out += opt_lp(body)
    return out


# Fixed non-secret test keys (aligned with pinned @bsv/sdk@4.0.1 certificate suite)
A_PRIV = bytes([0x4D] * 32)  # Subject / Client A
B_PRIV = bytes([0x6F] * 32)  # Verifier / Server B
C_PRIV = bytes([0x33] * 32)  # Attacker C
A_PUB = pub_sec(A_PRIV)
B_PUB = pub_sec(B_PRIV)
C_PUB = pub_sec(C_PRIV)

NONCE_A = bytes(range(0x01, 0x21))
NONCE_B = bytes(range(0x21, 0x41))
NONCE_REQ = bytes(range(0x41, 0x61))
NONCE_RESP = bytes(range(0x61, 0x81))
NONCE_CREQ = bytes(range(0x81, 0xA1))
NONCE_CRESP = bytes(range(0xA1, 0xC1))
NONCE_HTTP = bytes(range(0xC1, 0xE1))
REQ_ID = bytes([0xAA] * 31 + [0x01])

# Pinned @bsv/sdk@4.0.1 BRC-52 certificate & verifier keyring
CERT_TYPE = bytes(range(1, 33))
CERT_SERIAL = bytes(range(0x65, 0x85))
CERTIFIER_PUB = bytes([2, 187, 88, 181, 254, 202, 80, 92, 116, 237, 192, 0, 216, 40, 47, 197, 86, 229, 26, 16, 36, 252, 142, 125, 126, 86, 198, 248, 135, 197, 200, 213, 242])
CERT_TXID = bytes([0] * 31 + [1])
CERT_VOUT = 7
ALPHA_FIELD = b"ooBlpt+No+I4zO2+VWAKFt82i07SPPRmpTRF2uXLCukyHMmL6Jrfmcq9g8cAzkZ4c8ZRhICDSK3GtJDJZ7M1ZFHpGYvq1r1t9YeUOrCazAxucRvjkLLs"
BETA_FIELD = b"ye27fDrR2f0O7KZNUDWpqjLQl14knckd+A/IyZ/6ySKf9zxr0cl51aOWkw3K3Yx3mShTOrG7kEGV/gmFew=="
VERIFIER_ALPHA = b"AuEKwl+eZqI5p3q/yNCJEznPwUe6YL6lUdCGacRegEwwzB+gtux4Q68xtJn83jQ9WT+5JzV3vA123ME/Ux3ZAjNDss4Rcz36HZCHCs7OTPg="
VERIFIER_BETA = b"6qXFFnv9eb0/dDc9oH4eY4db1Hk6287Z1Nk63M2eRe+ROe4rniIENfulgY1HDe3CEBdoBJQVMWn0x80HhQ3A1JXc7UipX0o2XWPGhcFYvzE="
CERT_SIG = bytes.fromhex("3045022100ae24efa2d99ca747c3f445ca761675be980da3799dd979ab845a2e3162c6bc8f02204bf93543511f9667850f645dfcb297bf8a144176f702961df2e3cd121209e9be")
ALPHA_PT_HEX = b"Bend-BSV Batch V: certified alpha field".hex()


def certificate_with_outpoint(txid: bytes, vout: int) -> tuple[bytes, bytes]:
    invoice = b"2-certificate signature-" + base64.b64encode(CERT_TYPE) + b" " + base64.b64encode(CERT_SERIAL)
    child_priv = brc42_child_priv(bytes([0x2B] * 32), encode_sec(G), invoice)
    prefix = (CERT_TYPE + CERT_SERIAL + A_PUB + CERTIFIER_PUB + txid + varint(vout)
              + b"\x02" + lp(b"alpha") + lp(ALPHA_FIELD) + lp(b"beta") + lp(BETA_FIELD))
    return prefix, sign_der(child_priv, prefix)

CERT_SIG_TAMPERED = bytearray(CERT_SIG)
CERT_SIG_TAMPERED[11] ^= 0x01
CERT_SIG_TAMPERED = bytes(CERT_SIG_TAMPERED)

VERIFIER_ALPHA_TAMPERED = bytearray(VERIFIER_ALPHA)
VERIFIER_ALPHA_TAMPERED[20] ^= 0x01
VERIFIER_ALPHA_TAMPERED = bytes(VERIFIER_ALPHA_TAMPERED)


def lanes():
    L = []

    def add(fid, cap, args, expected, oracle, note):
        L.append({
            "id": fid,
            "capability": cap,
            "args": [a.hex() if isinstance(a, (bytes, bytearray)) else a for a in args],
            "expected": {"kind": "value", "value": expected},
            "source": {
                "oracle": oracle,
                "revision": "ReferenceRepos/BRCs/peer-to-peer/0103.md & 0104.md @ 99ee33ea5980313a5c2b01a02a1e42569d981fd6; ts-stack @ 52d36a5ab1ae7cb9e3243ff4147558bcccde3c07",
                "note": note,
            },
        })

    # --- Group A: BRC-43 for_self & BRC-104 HTTP preimage exact oracle checks ---
    child_pub = brc42_child_pub(A_PRIV, B_PUB, auth_invoice(NONCE_A, NONCE_B), for_self=True)
    assert child_pub == brc42_child_pub(B_PRIV, A_PUB, auth_invoice(NONCE_A, NONCE_B), for_self=False)
    add("auth-brc43-for-self-agreement", "brc43-for-self",
        [A_PRIV, B_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B],
        "MATCH:" + child_pub.hex(),
        "independent pure-Python stdlib secp256k1 BRC-42/43 oracle",
        "for_self=True on A matches for_self=False on B and independent Python oracle")

    get_hdrs = [(b"Authorization", b"Bearer tok"), (b"Accept", b"*/*"), (b"X-BSV-Auth-Fake", b"no"), (b"X-BSV-Custom", b"v1")]
    get_pre = encode_http_req(REQ_ID, b"GET", b"", None, get_hdrs, None)
    add("auth-http-req-preimage-get-empty-path", "http-req-preimage",
        [REQ_ID, b"GET", b"", b"\x00", b"", b"\x00", b"",
         b"Authorization", b"Bearer tok", b"Accept", b"*/*", b"X-BSV-Auth-Fake", b"no", b"X-BSV-Custom", b"v1"],
        get_pre.hex(),
        "independent BRC-104 §6.3/§6.7/§6.8 wire oracle",
        "GET empty path defaults to '/', None query/body encode as VarInt -1, non-whitelisted/x-bsv-auth-* excluded")

    post_hdrs = [(b"X-BSV-Payment", b"pay1"), (b"Content-Type", b"application/json"), (b"Accept", b"text/plain"), (b"X-BSV-Auth-Nonce", b"skip")]
    post_pre = encode_http_req(REQ_ID, b"POST", b"/api/v1/orders", b"?limit=10", post_hdrs, b'{"ok":true}')
    add("auth-http-req-preimage-post-query-body", "http-req-preimage",
        [REQ_ID, b"POST", b"/api/v1/orders", b"\x01", b"?limit=10", b"\x01", b'{"ok":true}',
         b"X-BSV-Payment", b"pay1", b"Content-Type", b"application/json", b"Accept", b"text/plain", b"X-BSV-Auth-Nonce", b"skip"],
        post_pre.hex(),
        "independent BRC-104 §6.3/§6.8 wire oracle",
        "POST includes content-type and x-bsv-payment sorted lexicographically, excludes accept and x-bsv-auth-*")

    resp_hdrs = [(b"Content-Type", b"application/json; charset=utf-8"), (b"X-BSV-Auth-Sig", b"drop"), (b"X-BSV-Receipt", b"ok")]
    resp_pre = encode_http_resp(REQ_ID, 200, resp_hdrs, b'{"done":1}')
    add("auth-http-resp-preimage-excludes-ct", "http-resp-preimage",
        [REQ_ID, (200).to_bytes(2, "big"), b"\x01", b'{"done":1}',
         b"Content-Type", b"application/json; charset=utf-8", b"X-BSV-Auth-Sig", b"drop", b"X-BSV-Receipt", b"ok"],
        resp_pre.hex(),
        "independent BRC-104 §6.3/§6.9 wire oracle",
        "Server HTTP response excludes content-type and x-bsv-auth-* and signs x-bsv-receipt + status + body")

    post_rt_pre = encode_http_req(REQ_ID, b"POST", b"/api/v1/orders", b"?limit=10",
                                  [(b"Content-Type", b"application/json"), (b"X-BSV-Payment", b"pay1")], b'{"ok":true}')
    add("auth-http-req-parse-roundtrip", "http-req-roundtrip",
        [REQ_ID, b"POST", b"/api/v1/orders", b"\x01", b"?limit=10", b"\x01", b'{"ok":true}',
         b"Content-Type", b"application/json", b"X-BSV-Payment", b"pay1"],
        "RT:" + post_rt_pre.hex(),
        "independent BRC-104 §6.8 wire oracle",
        "Unauthenticated parse_http_request_preimage roundtrips exact bytes")

    resp_rt_pre = encode_http_resp(REQ_ID, 200, [(b"X-BSV-Receipt", b"ok")], b'{"done":1}')
    add("auth-http-resp-parse-roundtrip", "http-resp-roundtrip",
        [REQ_ID, (200).to_bytes(2, "big"), b"\x01", b'{"done":1}', b"X-BSV-Receipt", b"ok"],
        "RT:" + resp_rt_pre.hex(),
        "independent BRC-104 §6.9 wire oracle",
        "Unauthenticated parse_http_response_preimage roundtrips exact bytes")

    # --- Group B & D & E (Handshake) ---
    hs_sig = sign_auth_der(B_PRIV, A_PUB, NONCE_A, NONCE_B, NONCE_A + NONCE_B)
    add("auth-handshake-accepted", "handshake",
        [A_PRIV, B_PRIV, C_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B, b"\x01", b"\x00"],
        "OK:" + hs_sig.hex() + ":1",
        "independent pure-Python stdlib RFC-6979 low-S DER oracle",
        "Full A<->B BRC-103 handshake matches independent RFC-6979 DER signature and for_self=True self-check")

    add("auth-reject-wrong-identity-initial-response", "handshake",
        [A_PRIV, B_PRIV, C_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B, b"\x02", b"\x00"],
        "IdentityMismatch",
        "BRC-103 §6.1 / AuthFetch expectedIdentityKey pin",
        "Pinned expected server identity B rejects initialResponse from attacker C")

    add("auth-reject-replayed-initial-request", "handshake",
        [A_PRIV, B_PRIV, C_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B, b"\x00", b"\x01"],
        "ReplayedNonce",
        "BRC-103 §7.1 atomic initialRequest replay state",
        "Replaying accepted initialRequest into returned AuthState fails with ReplayedNonce")

    add("auth-reject-replayed-initial-response", "handshake",
        [A_PRIV, B_PRIV, C_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B, b"\x00", b"\x02"],
        "ReplayedNonce",
        "BRC-103 §7.1 atomic initialResponse replay state",
        "Replaying accepted initialResponse into returned AuthState fails with ReplayedNonce")

    add("auth-reject-reused-challenge-fresh-response", "handshake",
        [A_PRIV, B_PRIV, C_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B, b"\x01", b"\x04"],
        "1:ReplayedNonce",
        "BRC-103 §§6.1–6.2, 7.1, one successful response per challenge",
        "A second response carries a valid signature from the pinned key and a new responder nonce but echoes the previously consumed initiator challenge")

    add("auth-reject-bad-echo-initial-response", "handshake",
        [A_PRIV, B_PRIV, C_PRIV, A_PUB, B_PUB, NONCE_A, NONCE_B, b"\x00", b"\x03"],
        "SessionNotFound",
        "BRC-103 §6.1 nonce echo binding",
        "Altered yourNonce fails session lookup")

    # --- Group B, C, D, E (Authenticated HTTP request/response flows) ---
    def http_args(method, path, qf, qry, bf, bdy, h1n, h1v, h2n, h2v, tamper):
        return [A_PRIV, B_PRIV, C_PRIV, C_PUB, B_PUB, NONCE_A, NONCE_B, NONCE_REQ, NONCE_RESP,
                REQ_ID, method, path, qf, qry, bf, bdy, h1n, h1v, h2n, h2v, bytes([tamper])]

    add("auth-http-get-accepted", "http-flow",
        http_args(b"GET", b"", b"\x00", b"", b"\x00", b"", b"Authorization", b"Bearer tok", b"X-BSV-Custom", b"v1", 0),
        "OK:" + A_PUB.hex(),
        "BRC-103/104 end-to-end authenticated GET",
        "Signed GET with empty path and absent query/body verifies under BRC-104")

    post_args = lambda t: http_args(
        b"POST", b"/api/v1/orders", b"\x01", b"?limit=10", b"\x01", b'{"ok":true}',
        b"Content-Type", b"application/json", b"X-BSV-Payment", b"pay1", t)

    add("auth-http-post-and-response-accepted", "http-flow", post_args(1), "OK:" + B_PUB.hex(),
        "BRC-103/104 end-to-end authenticated POST + 200 response",
        "POST verified by B, 200 response verified by A even after middleware adds Content-Type and Accept")
    add("auth-http-nonwhitelisted-headers-ignored", "http-flow", post_args(2), "OK:" + A_PUB.hex(),
        "BRC-104 §6.3 header exclusion",
        "Injecting Accept and X-BSV-Auth-Extra in transit does not invalidate client signature")
    add("auth-reject-altered-body", "http-flow", post_args(3), "InvalidSignature",
        "BRC-104 §6.8 request integrity", "1-byte altered HTTP body fails signature verification")
    add("auth-reject-altered-path", "http-flow", post_args(4), "InvalidSignature",
        "BRC-104 §6.8 request integrity", "Altered HTTP path fails signature verification")
    add("auth-reject-altered-method", "http-flow", post_args(5), "InvalidSignature",
        "BRC-104 §6.8 request integrity", "Altered HTTP method POST->PUT fails signature verification")
    add("auth-reject-altered-query", "http-flow", post_args(6), "InvalidSignature",
        "BRC-104 §6.8 request integrity", "Altered HTTP query ?limit=10->?limit=11 fails signature verification")
    add("auth-reject-altered-header", "http-flow", post_args(7), "InvalidSignature",
        "BRC-104 §6.3/§6.8 signed header integrity", "Altered whitelisted x-bsv-payment header fails signature verification")
    add("auth-reject-altered-response-status", "http-flow", post_args(8), "InvalidSignature",
        "BRC-104 §6.9 response integrity", "Altered HTTP response status 200->201 fails signature verification")
    add("auth-reject-mismatched-response-reqid", "http-flow", post_args(9), "InvalidTranscript",
        "BRC-104 §6.9 request-id correlation", "Response with mismatched request-id fails with InvalidTranscript")
    add("auth-reject-wrong-identity-http-request", "http-flow", post_args(10), "IdentityMismatch",
        "BRC-103 §6.5/§7.2 identity binding", "General HTTP request claiming attacker C identity fails IdentityMismatch")
    add("auth-reject-forged-signer-http-request", "http-flow", post_args(11), "InvalidSignature",
        "BRC-103 §6.3 cryptographic authenticity", "Request claiming A identity signed by attacker C fails InvalidSignature")
    add("auth-reject-replayed-http-request", "http-flow", post_args(12), "ReplayedNonce",
        "BRC-103 §7.1 / BRC-104 §8 atomic nonce replay", "Replaying accepted HTTP request into returned state fails ReplayedNonce")
    add("auth-reject-expired-session", "http-flow", post_args(13), "SessionExpired",
        "Explicit TimePolicy TTL enforcement", "Session aged past session_ttl fails SessionExpired")
    add("auth-reject-clock-violation", "http-flow", post_args(14), "ClockViolation",
        "Explicit TimePolicy skew enforcement", "Session last_update ahead of now + max_clock_skew fails ClockViolation")

    # --- Group F: BRC-52/53 certificate exchange accepted & failed paths ---
    assert certificate_with_outpoint(CERT_TXID, CERT_VOUT)[1] == CERT_SIG
    zero_txid = bytes(32)
    other_txid = bytes(reversed(CERT_TXID))
    sentinel_sig = certificate_with_outpoint(zero_txid, 0)[1]
    zero_txid_sig = certificate_with_outpoint(zero_txid, 1)[1]
    zero_vout_sig = certificate_with_outpoint(CERT_TXID, 0)[1]

    def cert_args(mode, *, a_priv=A_PRIV, csig=CERT_SIG, kname=b"alpha", kwrap=VERIFIER_ALPHA,
                  pol_certifier=CERTIFIER_PUB, pol_rev=0, pol_field=b"alpha", cert_txid=CERT_TXID,
                  cert_vout=CERT_VOUT, observed_txid=CERT_TXID, observed_vout=CERT_VOUT, disabled_type=b""):
        return [
            a_priv, B_PRIV, NONCE_A, NONCE_B, NONCE_CREQ, NONCE_CRESP, NONCE_HTTP, REQ_ID,
            CERT_TYPE, CERT_SERIAL, A_PUB, CERTIFIER_PUB, cert_txid, bytes([cert_vout]),
            b"alpha", ALPHA_FIELD, b"beta", BETA_FIELD, csig, kname, kwrap,
            pol_certifier, bytes([pol_rev]), pol_field, bytes([mode]), observed_txid, bytes([observed_vout]), disabled_type
        ]

    add("auth-cert-exchange-response-accepted", "cert-flow", cert_args(0), "OK:" + ALPHA_PT_HEX,
        "Pinned @bsv/sdk@4.0.1 BRC-52/53 certificate + verifier keyring",
        "Signed certificateResponse verifies BRC-52 sig, trust, policy, decrypts alpha, and unlocks HTTP POST")
    add("auth-cert-exchange-in-initial-response-accepted", "cert-flow", cert_args(1), "OK:" + ALPHA_PT_HEX,
        "Pinned @bsv/sdk@4.0.1 BRC-52/53 certificate in initialResponse",
        "Server attaches verifiable certificate in initialResponse; client verifies & decrypts alpha in one step")
    add("auth-cert-request-then-response-accepted", "cert-flow", cert_args(2), "OK:" + ALPHA_PT_HEX,
        "BRC-103 §6.4 dynamic certificateRequest -> certificateResponse",
        "Dynamic signed certificateRequest followed by signed certificateResponse decrypts alpha and unlocks HTTP POST")
    add("auth-reject-general-before-cert-validated", "cert-flow", cert_args(3), "CertificateRequired",
        "BRC-103 §7.5 privilege escalation guard",
        "Valid signed HTTP POST sent while required certificate exchange is incomplete fails CertificateRequired")
    add("auth-reject-cert-bad-signature", "cert-flow", cert_args(4, csig=CERT_SIG_TAMPERED), "InvalidCertificate",
        "BRC-103 §4.5 / BRC-52 core signature check",
        "Tampered BRC-52 certificate signature fails InvalidCertificate")
    add("auth-reject-cert-untrusted-certifier", "cert-flow", cert_args(5, pol_certifier=A_PUB), "UntrustedCertificate",
        "BRC-103 §6.4 explicit certifier allowlist",
        "Certificate from certifier not in policy.certifiers fails UntrustedCertificate")
    add("auth-reject-cert-spent-outpoint", "cert-flow", cert_args(6, pol_rev=1), "RevokedCertificate",
        "BRC-103 §4.5 / §7.3 exact signed revocation outpoint",
        "The genuine certificate's signed txid and vout have a matching spent observation")
    add("auth-reject-cert-wrong-subject", "cert-flow", cert_args(7, a_priv=C_PRIV), "IdentityMismatch",
        "BRC-103 §4.5 / validateCertificates subject binding",
        "Attacker C presenting A's valid signed certificate fails subject binding with IdentityMismatch")
    add("auth-reject-cert-unrequested-field", "cert-flow", cert_args(8, kname=b"beta", kwrap=VERIFIER_BETA, pol_field=b"alpha"), "CertificatePolicyMismatch",
        "BRC-103 §6.4 / validateCertificates field allowlist",
        "Disclosing unrequested field beta when policy requested only alpha fails CertificatePolicyMismatch")
    add("auth-reject-cert-tampered-keyring", "cert-flow", cert_args(9, kwrap=VERIFIER_ALPHA_TAMPERED), "InvalidCertificate",
        "BRC-52/53 AES-256-GCM keyring decryption fail-closed",
        "1-byte tampered verifier keyring fails decryption closed with InvalidCertificate")
    add("auth-reject-cert-empty", "cert-flow", cert_args(10), "InvalidCertificate",
        "BRC-103 §6.4 non-empty certificate response",
        "Empty certificateResponse fails closed with InvalidCertificate")
    add("auth-reject-replayed-cert-response", "cert-flow", cert_args(11), "ReplayedNonce",
        "BRC-103 §7.1 atomic certificateResponse replay",
        "Replaying accepted certificateResponse into returned state fails ReplayedNonce")

    outpoint_cases = [
        ("unknown", cert_args(6, pol_rev=2), "UnknownCertificateRevocation", "the exact observation is unknown"),
        ("missing", cert_args(6, pol_rev=3), "UnknownCertificateRevocation", "there are no observations"),
        ("legacy-serial", cert_args(6, pol_rev=4), "UnknownCertificateRevocation", "a serial match carries no signed-outpoint context"),
        ("wrong-txid", cert_args(6, observed_txid=other_txid), "UnknownCertificateRevocation", "reverse the observation txid and keep the exact vout"),
        ("wrong-vout", cert_args(6, observed_vout=8), "UnknownCertificateRevocation", "keep the exact observation txid and change vout"),
        ("conflicting-spent", cert_args(6, pol_rev=5), "RevokedCertificate", "exact spent wins over a contradictory unspent observation"),
        ("sentinel-allowed", cert_args(1, csig=sentinel_sig, cert_txid=zero_txid, cert_vout=0, pol_rev=3,
                                      disabled_type=CERT_TYPE), "OK:" + ALPHA_PT_HEX, "the signed sentinel uses the exact certificate type allowance"),
        ("sentinel-missing-policy", cert_args(1, csig=sentinel_sig, cert_txid=zero_txid, cert_vout=0),
         "DisabledRevocationPolicyRequired", "a signed disabled sentinel without type policy fails closed"),
        ("sentinel-wrong-type", cert_args(6, csig=sentinel_sig, cert_txid=zero_txid, cert_vout=0,
                                         disabled_type=bytes(reversed(CERT_TYPE))), "DisabledRevocationPolicyRequired", "a different type allowance cannot authorize the signed sentinel"),
        ("zero-txid-only", cert_args(6, csig=zero_txid_sig, cert_txid=zero_txid, cert_vout=1,
                                     disabled_type=CERT_TYPE), "UnknownCertificateRevocation", "zero txid with nonzero vout still needs an exact observation"),
        ("zero-vout-only", cert_args(6, csig=zero_vout_sig, cert_vout=0,
                                     disabled_type=CERT_TYPE), "UnknownCertificateRevocation", "nonzero txid with zero vout still needs an exact observation"),
        ("signed-vout-altered", cert_args(6, cert_vout=8, observed_vout=8),
         "InvalidCertificate", "a matching observation for a changed vout cannot authorize the original issuer signature"),
        ("refresh-blocks-use", cert_args(12), "CertificateRequired",
         "after a valid exchange the verifier installs a fresh view and must revalidate before accepting signed application traffic"),
    ]
    for name, args, expected, note in outpoint_cases:
        add("auth-cert-revocation-" + name, "cert-flow", args, expected,
            "Pinned BRC-52 outpoint rule with independent Python RFC 6979 signatures for altered certificate outpoints", note)

    return L


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    lane_list = lanes()
    ids = [l["id"] for l in lane_list]
    assert len(ids) == len(set(ids)), "duplicate ids"
    out_path = os.path.join(here, "fixtures.jsonl")
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        for l in lane_list:
            f.write(json.dumps(l, separators=(",", ":")) + "\n")
    print(f"wrote {len(lane_list)} lanes to {out_path}")


if __name__ == "__main__":
    main()
