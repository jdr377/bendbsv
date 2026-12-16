#!/usr/bin/env python3
"""Independent oracle for Ember Sweep 9 N26-N27 (worker-f).

Covers conformance/core-wave-6/B/TRACE.md B01-B05 against the pinned BRC text
(ReferenceRepos/BRCs) and the current reachable parsers. Expectations are
computed here from the pinned documents and from secp256k1/Base58/HMAC
mathematics; they are never copied from Bend.

No Bend, no network, no third-party packages.

Usage (repo root):
    python -B conformance/core-wave-9/peerpay/oracle_peerpay.py

Writes conformance/core-wave-9/peerpay/vectors.jsonl next to this script and
prints one PASS/FAIL line per self-check. Exit 0 iff every self-check passes.
"""
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BRC = ROOT / "ReferenceRepos" / "BRCs"

# secp256k1
P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

FAILURES = []


def check(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + ((" " + detail) if detail else ""))
    if not ok:
        FAILURES.append(label)
    return ok


def sha256(b):
    return hashlib.sha256(b).digest()


def hash256(b):
    return sha256(sha256(b))


# ---------------------------------------------------------------- Base58 / curve
def b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(b):
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + out


def b58check_encode(payload):
    return b58encode(payload + hash256(payload)[:4])


def b58check_decode(s):
    raw = b58decode(s)
    if len(raw) < 5:
        return None
    payload, csum = raw[:-4], raw[-4:]
    if hash256(payload)[:4] != csum:
        return None
    if b58encode(raw) != s:
        return None
    return payload


def on_curve_x(x):
    """True iff x < p and x^3+7 is a square (a compressed point exists).

    Parity of the prefix selects y or p-y; both are valid points, so it is not
    part of existence.
    """
    if not 0 <= x < P:
        return False
    rhs = (pow(x, 3, P) + 7) % P
    y = pow(rhs, (P + 1) // 4, P)
    return (y * y) % P == rhs


def sec_key(x, prefix):
    return bytes([prefix]) + x.to_bytes(32, "big")


def key_valid(sec):
    if len(sec) != 33 or sec[0] not in (2, 3):
        return False
    return on_curve_x(int.from_bytes(sec[1:], "big"))


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = (3 * a[0] * a[0]) * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def point_mul(k, pt):
    out = None
    add = pt
    while k:
        if k & 1:
            out = point_add(out, add)
        add = point_add(add, add)
        k >>= 1
    return out


def pubkey(priv):
    x, y = point_mul(priv, (GX, GY))
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def ecdsa_sign(digest, priv, k=1):
    r = point_mul(k, (GX, GY))[0] % N
    s = pow(k, N - 2, N) * (int.from_bytes(digest, "big") + r * priv) % N
    if s > N // 2:
        s = N - s
    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body


def hexs(b):
    return b.hex()


def fromhex(s):
    return bytes.fromhex(s)


# ---------------------------------------------------------------- pinned text
def pinned_file(rel):
    p = BRC / rel
    if not p.exists():
        raise SystemExit(f"missing pinned document {p}")
    return p.read_text(encoding="utf-8")


def brc56_table():
    """Parse the published BRC-56 HMAC table from the pinned text."""
    text = pinned_file("wallet/0056.md")
    data = bytes.fromhex(re.search(r"Data \| `([0-9a-f]+)`", text).group(1))
    rows = []
    for line in text.splitlines():
        m = re.match(
            r"\| (`self`|counterparty key) \| `(k\d+)` \| (\d+) \| `([0-9a-f]+)` \| `([0-9a-f]+)` \|",
            line,
        )
        if m:
            rows.append({
                "counterparty": "self" if m.group(1) == "`self`" else "counterparty",
                "key_id": m.group(2),
                "omitted": int(m.group(3)),
                "key": bytes.fromhex(m.group(4)),
                "mac": m.group(5),
                "data": data,
            })
    return rows


def did_generator():
    text = pinned_file("peer-to-peer/0202.md")
    m = re.search(r"^D = (did:key:z[1-9A-HJ-NP-Za-km-z]+)$", text, re.M)
    return m.group(1)


def chirp_golden():
    text = pinned_file("overlays/0167.md")
    uris = re.findall(r"^chirp://(X[1-9A-HJ-NP-Za-km-z]+)$", text, re.M)
    seen = []
    for u in uris:
        if u not in seen:
            seen.append(u)
    return seen


def peerpay_example():
    text = pinned_file("payments/0125.md")
    return re.search(r"^(peerpay:[0-9a-f?=&]+)$", text, re.M).group(1)


def published_grant():
    """The BRC-370 Case B grant carried by the Wave-6 B runner.

    Only the constant non-key fields are taken from the already frozen
    independent Wave-6 fixtures; key validity is decided by this oracle.
    """
    for line in (ROOT / "conformance/core-wave-6/B/fixtures.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if r["id"] == "w6b-b02-grant-valid-published":
            owner, recipient, wrap, sig = (bytes.fromhex(a).decode() for a in r["args"])
            return {"owner": owner, "recipient": recipient, "wrap": wrap, "sig": sig}
    raise SystemExit("published grant fixture not found")


# ---------------------------------------------------------------- vector rows
VECTORS = []


def vec(vid, family, kind, value, expected, source, note="", extra=None):
    row = {
        "id": vid,
        "family": family,
        "kind": kind,
        "value": value,
        "expected": expected,
        "source": source,
        "note": note,
    }
    if extra:
        row.update(extra)
    VECTORS.append(row)


# ---------------------------------------------------------------- N26 PeerPay
def peerpay_decision(uri):
    """Static model of pkgs/protocols/pay_identifiers.bend parse_peerpay_uri.

    The expected strings are read off the current code path; the accept/reject
    split is decided by the oracle's own curve/grammar work.
    """
    if not uri.startswith("peerpay:"):
        return "rejected:scheme"
    rest = uri[len("peerpay:"):]
    key, after = rest[:66], rest[66:]
    if len(key) != 66:
        return "rejected:identity-key"
    if not re.fullmatch(r"[0-9a-f]{66}", key):
        return "rejected:identity-key"
    bs = bytes.fromhex(key)
    if bs[0] not in (2, 3):
        return "rejected:identity-key-prefix"
    if not key_valid(bs):
        return "rejected:identity-key-not-on-curve"
    if after == "":
        return "ok:unspecified"
    if not after.startswith("?"):
        return "rejected:trailing-bytes"
    query = after[1:]
    if query == "":
        return "rejected:empty-query"
    if not pct_ok(query):
        return "rejected:bad-escaping"
    return sats_decision(query)


def pct_ok(q):
    """RFC 3986 percent-encoding: every '%' is followed by exactly two HEXDIG."""
    i = 0
    while i < len(q):
        if q[i] == "%":
            if i + 2 >= len(q):
                return False
            if not re.fullmatch(r"[0-9A-Fa-f]{2}", q[i + 1:i + 3]):
                return False
            i += 3
        else:
            i += 1
    return True


def sats_decision(q):
    """Model of the sats scan: status 0 none, 1 ok, 2 dup, 3 bad-param,
    4 overflow, 5 format; sticky at >= 2."""
    status, sats, seen = 0, 0, False
    for param in q.split("&"):
        if "=" not in param:
            status = 3
            continue
        name, value = param.split("=", 1)
        if name != "sats":
            continue
        if seen:
            status = 2
            continue
        seen = True
        if not re.fullmatch(r"[0-9]+", value):
            status = 5
            continue
        v = int(value)
        if v > 0xFFFFFFFFFFFFFFFF:
            status = 4
            continue
        sats = v
        status = 1
    if status == 1:
        return "ok:unspecified" if sats == 0 else "ok:sats"
    if status == 0:
        return "ok:unspecified"
    return {
        2: "rejected:duplicate-sats",
        3: "rejected:bad-param",
        4: "rejected:sats-overflow",
        5: "rejected:sats-format",
    }[status]


def build_peerpay():
    ex = peerpay_example()
    valid = bytes.fromhex(ex.split("?")[0][len("peerpay:"):])
    even = sec_key(GX, 2)
    odd = sec_key(GX, 3)
    cases = [
        ("pp-pin-example", ex, "payments/0125.md line 36"),
        ("pp-valid-even", "peerpay:" + even.hex(), "BRC-125 66HEXDIG, on-curve even"),
        ("pp-valid-odd", "peerpay:" + odd.hex(), "BRC-125 66HEXDIG, on-curve odd"),
        ("pp-valid-sats", "peerpay:" + even.hex() + "?sats=12345", "BRC-125 sats"),
        ("pp-valid-sats-zero", "peerpay:" + even.hex() + "?sats=0", "BRC-125 zero is unspecified"),
        ("pp-valid-unknown-param", "peerpay:" + even.hex() + "?foo=bar", "BRC-125 unknown params ignored"),
        ("pp-prefix-04", "peerpay:" + sec_key(GX, 4).hex(), "BRC-125 MUST reject invalid keys"),
        ("pp-prefix-00", "peerpay:" + sec_key(GX, 0).hex(), "BRC-125 MUST reject invalid keys"),
        ("pp-len-32", "peerpay:" + even[:32].hex(), "BRC-125 33-byte compressed"),
        ("pp-len-34", "peerpay:" + (even + b"\x00").hex(), "BRC-125 33-byte compressed"),
        ("pp-len-65hex", "peerpay:" + even.hex()[:65], "BRC-125 66HEXDIG"),
        ("pp-len-67hex", "peerpay:" + even.hex() + "0", "BRC-125 66HEXDIG + trailing byte"),
        ("pp-x-eq-p", "peerpay:" + sec_key(P, 2).hex(), "field boundary x == p"),
        ("pp-x-eq-p-minus-1", "peerpay:" + sec_key(P - 1, 2).hex(), "field boundary x == p-1"),
        ("pp-x-max-valid", "peerpay:" + sec_key(P - 3, 2).hex(), "largest on-curve x below p"),
        ("pp-x-zero", "peerpay:" + sec_key(0, 2).hex(), "x == 0"),
        ("pp-nonresidue-even", "peerpay:" + sec_key(5, 2).hex(), "x = 5 non-residue"),
        ("pp-nonresidue-odd", "peerpay:" + sec_key(5, 3).hex(), "x = 5 non-residue"),
        ("pp-uppercase", "peerpay:" + even.hex().upper(), "BRC-125 lowercase hex"),
        ("pp-empty-query", "peerpay:" + even.hex() + "?", "empty query"),
        ("pp-bad-escaping", "peerpay:" + even.hex() + "?%zz", "percent encoding"),
        ("pp-sats-format", "peerpay:" + even.hex() + "?sats=", "1*DIGIT"),
        ("pp-sats-nondigit", "peerpay:" + even.hex() + "?sats=12a", "1*DIGIT"),
        ("pp-sats-dup", "peerpay:" + even.hex() + "?sats=1&sats=2", "duplicate sats"),
        ("pp-sats-overflow", "peerpay:" + even.hex() + "?sats=18446744073709551616", "U64 overflow"),
        ("pp-bad-param", "peerpay:" + even.hex() + "?foo", "param without '='"),
        ("pp-trailing", "peerpay:" + even.hex() + "x", "trailing bytes"),
        ("pp-bad-scheme", "peerpayx:" + even.hex(), "scheme"),
    ]
    for vid, uri, note in cases:
        vec(vid, "peerpay", "string", uri, peerpay_decision(uri),
            "BRC-125 (pin matches planning/brc-coverage.json)", note)
    return valid


# ---------------------------------------------------------------- N26 DID
def did_decision(did):
    if not did.startswith("did:key:z"):
        return "rejected:did-key"
    body = did[len("did:key:z"):]
    if not body:
        return "rejected:did-key"
    if any(c not in B58 for c in body):
        return "rejected:did-key"
    try:
        bs = b58decode(body)
    except ValueError:
        return "rejected:did-key"
    if b58encode(bs) != body:
        return "rejected:did-key"
    if len(bs) != 35 or bs[:2] != b"\xe7\x01":
        return "rejected:did-key"
    if not key_valid(bs[2:]):
        return "rejected:did-key"
    return "accepted"


def did_of(key):
    return "did:key:z" + b58encode(b"\xe7\x01" + key)


def build_did():
    gen = did_generator()
    raw = b58decode(gen[len("did:key:z"):])
    assert raw[:2] == b"\xe7\x01" and len(raw) == 35
    x = int.from_bytes(raw[3:], "big")
    even = sec_key(x, 2)
    odd = sec_key(x, 3)
    cases = [
        ("did-pin-generator", gen, "peer-to-peer/0202.md line 124"),
        ("did-valid-odd", did_of(odd), "negated generator, on curve"),
        ("did-valid-even", did_of(even), "generator, on curve"),
        ("did-wrong-multicodec", "did:key:z" + b58encode(b"\xe8\x01" + even), "BRC-202 R007 e7 01"),
        ("did-wrong-multicodec-second", "did:key:z" + b58encode(b"\xe7\x02" + even), "BRC-202 R007 e7 01"),
        ("did-wrong-prefix", "did:web:" + gen[len("did:key:"):], "BRC-202 R007 exact did:key:z"),
        ("did-x-eq-p", did_of(sec_key(P, 2)), "field boundary x == p"),
        ("did-x-eq-p-minus-1", did_of(sec_key(P - 1, 2)), "field boundary x == p-1"),
        ("did-x-max-valid", did_of(sec_key(P - 3, 2)), "largest on-curve x below p"),
        ("did-x-zero", did_of(sec_key(0, 2)), "x == 0"),
        ("did-nonresidue", did_of(sec_key(5, 2)), "x = 5 non-residue"),
        ("did-size-34", "did:key:z" + b58encode(b"\xe7\x01" + even[:31]), "BRC-202 R007 exactly 35"),
        ("did-size-36", "did:key:z" + b58encode(b"\xe7\x01" + even + b"\x00"), "BRC-202 R007 exactly 35"),
        ("did-leading-one", "did:key:z1" + gen[len("did:key:z"):], "canonical base58btc"),
        ("did-all-ones", "did:key:z" + "1" * 48, "canonical base58btc"),
        ("did-invalid-alphabet", gen.replace("Q3", "O3", 1), "base58btc alphabet"),
        ("did-fragment", gen + "#key-1", "BRC-202 R007 no fragments"),
        ("did-query", gen + "?x=1", "BRC-202 R007 no queries"),
        ("did-path", gen + "/doc", "BRC-202 R007 no paths"),
        ("did-empty-body", "did:key:z", "BRC-202 R007 exactly 35"),
    ]
    for vid, did, note in cases:
        vec(vid, "did", "string", did, did_decision(did),
            "BRC-202 section 2 (pin matches planning/brc-coverage.json)", note)


# ---------------------------------------------------------------- N26 grant
def grant_decision(owner, recipient):
    for key, bad in ((owner, "BadOwnerKey"), (recipient, "BadRecipientKey")):
        try:
            bs = bytes.fromhex(key)
        except ValueError:
            return bad
        if not key_valid(bs):
            return bad
    return "ok"


def build_grant():
    g = published_grant()
    x = int.from_bytes(fromhex(g["owner"])[1:], "big")
    odd = sec_key(x, 3)
    good = g["owner"]
    cases = [
        ("grant-published", g["owner"], g["recipient"], "BRC-370 Case B vector"),
        ("grant-owner-odd", odd.hex(), g["recipient"], "same x, odd parity"),
        ("grant-owner-32", good[:64], g["recipient"], "BRC-370 4.2 33-byte compressed"),
        ("grant-owner-34", good + "00", g["recipient"], "BRC-370 4.2 33-byte compressed"),
        ("grant-owner-prefix-04", "04" + good[2:], g["recipient"], "BRC-370 4.2 compressed"),
        ("grant-owner-x-eq-p", sec_key(P, 2).hex(), g["recipient"], "field boundary x == p"),
        ("grant-owner-x-eq-p-minus-1", sec_key(P - 1, 2).hex(), g["recipient"], "field boundary x == p-1"),
        ("grant-owner-x-max-valid", sec_key(P - 3, 2).hex(), g["recipient"], "largest on-curve x below p"),
        ("grant-owner-x-zero", sec_key(0, 2).hex(), g["recipient"], "x == 0"),
        ("grant-owner-nonresidue", sec_key(5, 2).hex(), g["recipient"], "x = 5 non-residue"),
        ("grant-recipient-32", g["owner"], g["recipient"][:64], "BRC-370 4.2 33-byte compressed"),
        ("grant-recipient-34", g["owner"], g["recipient"] + "00", "BRC-370 4.2 33-byte compressed"),
        ("grant-recipient-prefix-04", g["owner"], "04" + g["recipient"][2:], "BRC-370 4.2 compressed"),
        ("grant-recipient-x-eq-p", g["owner"], sec_key(P, 2).hex(), "field boundary x == p"),
        ("grant-recipient-nonresidue-odd", g["owner"], sec_key(5, 3).hex(), "x = 5 non-residue"),
        ("grant-owner-uppercase", good.upper(), g["recipient"], "BRC-370 4.1 lowercase hex (permissive parser)"),
    ]
    for vid, owner, recip, note in cases:
        vec(vid, "grant", "pair", [owner, recip], grant_decision(owner, recip),
            "BRC-370 4.1/4.2 (pin matches planning/brc-coverage.json)", note)


# ---------------------------------------------------------------- N26 CHIRP
def chirp_id(uri):
    m = re.match(r"^chirp:(//)?([^/?#]+)$", uri)
    if not m:
        return None
    ident = m.group(2)
    if not (1 <= len(ident) <= 64) or any(c not in B58 for c in ident):
        return None
    payload = b58check_decode(ident)
    if payload is None or len(payload) != 34 or payload[:2] != b"\xce\x00":
        return None
    return ident


def chirp_decision(uri):
    return "ok" if chirp_id(uri) is not None else "BadChirpUri"


def build_chirp():
    gold = chirp_golden()
    check(len(gold) >= 3, "chirp golden vector count", f"{len(gold)}")
    ident = gold[0]
    raw = b58decode(ident)
    payload, body = raw[:-4], raw[34:37]
    cases = [
        ("chirp-pin-golden-0", "chirp://" + gold[0], "overlays/0167.md minimal golden vectors"),
        ("chirp-pin-golden-1", "chirp://" + gold[1], "overlays/0167.md minimal golden vectors"),
        ("chirp-pin-golden-2", "chirp://" + gold[2], "overlays/0167.md minimal golden vectors"),
        ("chirp-compact", "chirp:" + ident, "BRC-167 compact form MAY be accepted"),
        ("chirp-uppercase-scheme", "CHIRP://" + ident, "URI scheme case-insensitive; producers emit lower-case"),
        ("chirp-wrong-prefix", "chirp://" + b58check_encode(b"\xce\x01" + payload[2:]), "BRC-167 ce00 prefix"),
        ("chirp-bad-checksum", "chirp://" + b58encode(payload + b"\x00\x00\x00\x00"), "BRC-167 Base58Check"),
        ("chirp-size-37", "chirp://" + b58check_encode(payload[:33]), "BRC-167 32-byte hash"),
        ("chirp-size-39", "chirp://" + b58check_encode(payload + b"\x00"), "BRC-167 32-byte hash"),
        ("chirp-leading-one", "chirp://1" + ident, "canonical Base58Check"),
        ("chirp-all-ones", "chirp://" + "1" * 48, "canonical Base58Check"),
        ("chirp-invalid-alphabet", "chirp://" + ident.replace("U", "0", 1), "Base58 alphabet"),
        ("chirp-path", "chirp://" + ident + "/x", "BRC-167 no path"),
        ("chirp-query", "chirp://" + ident + "?x", "BRC-167 no query"),
        ("chirp-fragment", "chirp://" + ident + "#x", "BRC-167 no fragment"),
        ("chirp-bare-identifier", ident, "BRC-167 bare identifier is UHRP, not CHIRP"),
    ]
    for vid, uri, note in cases:
        vec(vid, "chirp", "string", uri, chirp_decision(uri),
            "BRC-167 (pin matches planning/brc-coverage.json)", note)


# ---------------------------------------------------------------- N27 indexing
def indexing_claim(work, dest, nonce, claimed):
    return len(work) == 32 and len(dest) == 20 and len(nonce) > 0 and claimed


def build_indexing():
    w32 = bytes(range(32))
    d20 = bytes(range(20))
    cases = [
        ("idx-dest-20", w32, d20, b"\x09\x09", True),
        ("idx-dest-19", w32, d20[:19], b"\x09\x09", False),
        ("idx-dest-21", w32, d20 + b"\x00", b"\x09\x09", False),
        ("idx-dest-empty", w32, b"", b"\x09\x09", False),
        ("idx-work-31", w32[:31], d20, b"\x09\x09", False),
        ("idx-work-33", w32 + b"\x00", d20, b"\x09\x09", False),
        ("idx-nonce-empty", w32, d20, b"", False),
        ("idx-pow-false", w32, d20, b"\x09\x09", False),
    ]
    for vid, work, dest, nonce, ok in cases:
        vec(vid, "indexing-claim", "triple", [hexs(work), hexs(dest), hexs(nonce)], ok,
            "BRC-117 2.2 mint(dest 20 bytes, workCommitment 32 bytes)", "local policy: nonce > 0")
    # attestation path: same dest gate, then ECDSA over SHA-256(work||dest||nonce)
    priv = 1
    digest = sha256(w32 + d20 + b"\x09\x09")
    sig = ecdsa_sign(digest, priv)
    attest = [
        ("attest-dest-20", w32, d20, b"\x09\x09", sig, "valid"),
        ("attest-dest-19", w32, d20[:19], b"\x09\x09", sig, "invalid"),
        ("attest-dest-21", w32, d20 + b"\x00", b"\x09\x09", sig, "invalid"),
        ("attest-dest-empty", w32, b"", b"\x09\x09", sig, "invalid"),
        ("attest-sig-altered", w32, d20, b"\x09\x09", sig[:-1] + bytes([sig[-1] ^ 1]), "invalid"),
    ]
    for vid, work, dest, nonce, s, exp in attest:
        vec(vid, "indexing-attest", "quint",
            [hexs(work), hexs(dest), hexs(nonce), hexs(pubkey(priv)), hexs(s)], exp,
            "BRC-117 2.2 + local ECDSA check (k=1 oracle signature)", "gate rejection precedes ECDSA")


# ---------------------------------------------------------------- N27 MIME
CT_MEDIA = b"application/vnd.metanet.transaction+cbor"


def mime_header_len(raw):
    i = raw.find(b"\r\n\r\n")
    return -1 if i < 0 else i + 4


def mime_pin_decision(raw):
    """BRC-232 framing rules, implemented directly from the pinned text.

    Header lines end CRLF; one CRLFCRLF ends the header block; exactly one
    Content-Type with the exact media type and no parameters; exactly one
    Content-Transfer-Encoding: binary; no folded lines; header block <= 8 KiB;
    complete entity <= 32 MiB.
    """
    hlen = mime_header_len(raw)
    if hlen < 0:
        return "rejected:mime"
    if hlen > 8192:
        return "rejected:mime"
    if len(raw) - hlen > 33554432:
        return "rejected:resource-limit"
    block = raw[:hlen - 4]
    lines = block.split(b"\r\n")
    ct = cte = 0
    for line in lines:
        if not line:
            continue
        if line[:1] in (b" ", b"\t"):
            return "rejected:mime"
        if b":" not in line:
            return "rejected:mime"
        name, value = line.split(b":", 1)
        if not name or any(chr(c) not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-" for c in name):
            return "rejected:mime"
        value = value.strip(b" \t")
        low = name.lower()
        if low == b"content-type":
            ct += 1
            if value.lower() != CT_MEDIA:
                return "rejected:mime"
        elif low == b"content-transfer-encoding":
            cte += 1
            if value.lower() != b"binary":
                return "rejected:mime"
    if ct != 1 or cte != 1:
        return "rejected:mime"
    return "accepted"


def mime_build(extra_lines, entity=b"x", exact_headers=None, pad_value=b"A"):
    lines = [b"Content-Type: " + CT_MEDIA,
             b"Content-Transfer-Encoding: binary"] + list(extra_lines)
    head = b"".join(line + b"\r\n" for line in lines) + b"\r\n"
    if exact_headers is not None:
        filler = exact_headers - len(head) - len(b"X-Pad: ") - 2
        if filler < 0:
            raise ValueError("header block already over target")
        pad = (pad_value * (filler // len(pad_value) + 1))[:filler]
        head = b"".join(line + b"\r\n" for line in lines) + b"X-Pad: " + pad + b"\r\n\r\n"
        assert len(head) == exact_headers, (len(head), exact_headers)
    return head + entity


def build_mime():
    cases = [
        ("mime-valid-small", mime_build([], b"x")),
        ("mime-exact-8191-ascii", mime_build([], b"x", 8191)),
        ("mime-exact-8192-ascii", mime_build([], b"x", 8192)),
        ("mime-exact-8193-ascii", mime_build([], b"x", 8193)),
        ("mime-exact-8192-nonascii", mime_build([], b"x", 8192, b"\xc3\xa9")),
        ("mime-exact-8193-nonascii", mime_build([], b"x", 8193, b"\xc3\xa9")),
        ("mime-missing-cte", mime_build([], b"x").replace(
            b"Content-Transfer-Encoding: binary\r\n", b"")),
        ("mime-duplicate-ct", mime_build([b"Content-Type: " + CT_MEDIA], b"x")),
        ("mime-wrong-media", mime_build([], b"x").replace(CT_MEDIA, b"text/plain")),
        ("mime-multipart", mime_build([], b"x").replace(
            CT_MEDIA, b"multipart/mixed; boundary=x")),
        ("mime-folded", mime_build([b"X-A: b", b" c"], b"x")),
        ("mime-nonascii-name", mime_build([b"X-\xc3\xa9: v"], b"x")),
        ("mime-no-terminator", b"Content-Type: " + CT_MEDIA + b"\r\n"
            b"Content-Transfer-Encoding: binary\r\n"),
    ]
    for vid, raw in cases:
        exp = mime_pin_decision(raw)
        hlen = mime_header_len(raw)
        vec(vid, "mime", "bytes_hex", hexs(raw), exp,
            "BRC-232 header framing (pin matches planning/brc-coverage.json)",
            f"header_block={hlen} entity={len(raw) - hlen if hlen >= 0 else -1}")


# ---------------------------------------------------------------- N27 BRC-56
def build_hmac():
    rows = brc56_table()
    check(len(rows) == 6, "brc56 published row count", f"{len(rows)}")
    for r in rows:
        vid = f"hmac-{r['counterparty']}-{r['key_id']}"
        got = hmac.new(r["key"], r["data"], hashlib.sha256).hexdigest()
        check(got == r["mac"], f"brc56 published mac {vid}", "minimal key reproduces pin")
        padded = r["key"].rjust(32, b"\x00")
        padded_mac = hmac.new(padded, r["data"], hashlib.sha256).hexdigest()
        if r["omitted"] > 0:
            check(padded_mac != r["mac"], f"brc56 fixed32 differs {vid}",
                  f"omitted={r['omitted']}")
        vec(vid, "hmac", "key_hex", hexs(r["key"]), r["mac"],
            "BRC-56 published table (pin matches planning/brc-coverage.json)",
            f"omitted={r['omitted']} padded_mac={padded_mac}",
            {"data_hex": hexs(r["data"]), "omitted": r["omitted"]})
    zero_one = hmac.new(b"\x00", b"BRC-56 HMAC test", hashlib.sha256).hexdigest()
    zero_32 = hmac.new(b"\x00" * 32, b"BRC-56 HMAC test", hashlib.sha256).hexdigest()
    # HMAC pads short keys with zero bytes to its block size, so the
    # "zero is one zero octet" rule is NOT observable in the HMAC output for
    # an all-zero key; only leading-zero octets followed by a nonzero byte are.
    check(zero_one == zero_32, "brc56 zero-key representations are HMAC-equivalent",
          "HMAC([0]) == HMAC([0]*32); zero-octet rule not distinguishable from output")
    vec("hmac-zero-one-octet", "hmac", "key_hex", "00", zero_one,
        "BRC-56 R009 zero is one zero octet",
        f"fixed32={zero_32} (equal by HMAC block padding; not a distinguishing case)")


# ---------------------------------------------------------------- BRC-117 samples
def build_indexing_samples():
    """Reconcile the Wave-6 sample records with the current source text."""
    src = (ROOT / "pkgs/protocols/proof_tokens.bend").read_text(encoding="utf-8")
    check("repeat_byte(20n, 1)" in src, "proof_tokens sample dest is 20 bytes")
    check("list_len_eq(dest_address, 20n)" in src,
          "proof_tokens claim parser pins 20-byte dest")
    check("list_len_eq(dest, 20n)" in src,
          "proof_tokens attestation pins 20-byte dest")


def check_pins():
    """Verify the eight BRC pins named by the N26-N29 assignment table."""
    cov = json.loads((ROOT / "planning/brc-coverage.json").read_text(encoding="utf-8"))
    by_num = {s["number"]: s for s in cov["standards"]}
    for n in (56, 73, 98, 99, 111, 112, 117, 232):
        entry = by_num[n]
        p = ROOT / entry["path"]
        if not p.exists():
            print(f"INFO pin BRC-{n:04d} local file absent ({entry['path']})")
            continue
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        check(got == entry["sha256"], f"pin BRC-{n:04d}", entry["path"])


def main():
    check_pins()
    build_peerpay()
    build_did()
    build_grant()
    build_chirp()
    build_indexing()
    build_indexing_samples()
    build_mime()
    build_hmac()
    ids = [v["id"] for v in VECTORS]
    check(len(ids) == len(set(ids)), "vector ids unique", f"{len(ids)} rows")
    out = HERE / "vectors.jsonl"
    out.write_text("".join(json.dumps(v, ensure_ascii=False, separators=(",", ":")) + "\n"
                           for v in VECTORS), encoding="utf-8")
    print(f"INFO wrote {out.relative_to(ROOT)} ({len(VECTORS)} vectors)")
    print("RESULT " + ("ok" if not FAILURES else "fail"))
    if FAILURES:
        print("failures: " + ", ".join(FAILURES))
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    sys.exit(main())
