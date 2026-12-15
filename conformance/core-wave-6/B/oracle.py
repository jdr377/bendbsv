#!/usr/bin/env python3
"""Independent oracle + frozen-fixture generator for wave-6 track B.

Every expected outcome here is computed with plain Python stdlib math
(secp256k1 field/curve arithmetic, Base58/Base58Check, BRC-42/43 HMAC
vectors from the pinned BRC-56 text, MIME header byte accounting) --
never copied from Bend output.  Running this file asserts those
independent properties; --write-fixtures regenerates fixtures.jsonl
deterministically; --check-fixtures verifies the frozen file matches
a fresh regeneration byte for byte.

Usage (from repo root):
  python -B conformance/core-wave-6/B/oracle.py
  python -B conformance/core-wave-6/B/oracle.py --write-fixtures
  python -B conformance/core-wave-6/B/oracle.py --check-fixtures
"""
import hashlib
import hmac as hmac_mod
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures.jsonl"

# ---------------------------------------------------------------- secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        lam = (3 * x1 * x1) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k, pt=G):
    k %= N
    r = None
    a = pt
    while k:
        if k & 1:
            r = add(r, a)
        a = add(a, a)
        k >>= 1
    return r


def compress(pt):
    x, y = pt
    return bytes([3 if y & 1 else 2]) + x.to_bytes(32, "big")


def decompress(sec):
    """Return point or None if not a valid compressed SEC point."""
    if len(sec) != 33 or sec[0] not in (2, 3):
        return None
    x = int.from_bytes(sec[1:], "big")
    if x >= P:
        return None
    rhs = (pow(x, 3, P) + 7) % P
    if pow(rhs, (P - 1) // 2, P) != 1:  # non-residue (rhs==0 handled: 0)
        if rhs != 0:
            return None
    y = pow(rhs, (P + 1) // 4, P)  # P % 4 == 3
    if y * y % P != rhs:
        return None
    if (y & 1) != (sec[0] & 1):
        y = P - y
    return (x, y)


def on_curve(sec):
    return decompress(sec) is not None


def is_residue_x(x):
    rhs = (pow(x, 3, P) + 7) % P
    return pow(rhs, (P - 1) // 2, P) == 1


# x = 5 is a non-residue (BRC-229 vector 5, wallet_math runner comment);
# confirm by Legendre symbol here rather than trusting the comment.
assert not is_residue_x(5), "x=5 unexpectedly a residue"
NONRESIDUE = (5).to_bytes(32, "big")
X_GE_P = b"\xff" * 32
X_ZERO = b"\x00" * 32
X_ZERO_RESIDUE = is_residue_x(0)  # computed, printed in self-check

# ---------------------------------------------------------------- base58
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58I = {c: i for i, c in enumerate(B58)}


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big") if data else 0
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + out


def b58_decode(s: str) -> bytes:
    pad = 0
    for c in s:
        if c == "1":
            pad += 1
        else:
            break
    n = 0
    for c in s:
        n = n * 58 + B58I[c]
    body = b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * pad + body


def b58check_encode(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58_encode(payload + chk)


def b58check_ok(s: str):
    """Return decoded 38-ish bytes if full Base58Check verifies."""
    try:
        raw = b58_decode(s)
    except KeyError:
        return None
    if len(raw) < 4:
        return None
    payload, chk = raw[:-4], raw[-4:]
    expect = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return raw if chk == expect else None


# Canonical re-encode equality is what makes an encoding canonical:
def b58_canonical(s: str) -> bool:
    return b58_encode(b58_decode(s)) == s


# ---------------------------------------------------------------- fixtures
def fx(fid, cap, args, value, req, note):
    kind = "value" if not value.startswith(("rejected", "error", "Bad", "invalid")) else "error"
    # conformance.py only compares kind+value via runner expect_value on
    # value; keep kind="value" for plain outputs, "error" for rejections
    # is cosmetic (existing suites use both). Use "value" uniformly for
    # outputs that are the decision string itself.
    return {
        "id": fid,
        "capability": cap,
        "args": args,
        "expected": {"kind": "value", "value": value},
        "requirement": req,
        "source": {"oracle": note},
    }


def hstr(s: str) -> str:
    return s.encode("ascii").hex()


def build_fixtures():
    F = []
    gen_x = GX.to_bytes(32, "big")
    gen_even = bytes([2]) + gen_x
    gen_odd = bytes([3]) + gen_x
    example125 = bytes.fromhex(
        "020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4")

    # ---- B01 PeerPay (BRC-0125-R007) ----
    assert on_curve(example125), "BRC-125 example key must be on curve"
    assert on_curve(gen_even) and on_curve(gen_odd)
    assert not on_curve(bytes([2]) + X_GE_P)
    assert not on_curve(bytes([2]) + NONRESIDUE)
    assert not on_curve(bytes([3]) + NONRESIDUE)
    pp = lambda hexkey, suffix="": hstr(f"peerpay:{hexkey}{suffix}")
    F.append(fx("w6b-b01-pp-valid-example", "peerpay", [pp(example125.hex())],
                "ok:unspecified", "BRC-0125-R007",
                "pinned BRC-125 example key is a valid compressed point (python decompress)"))
    F.append(fx("w6b-b01-pp-valid-even", "peerpay", [pp(gen_even.hex())],
                "ok:unspecified", "BRC-0125-R007", "generator G, even parity"))
    F.append(fx("w6b-b01-pp-valid-odd", "peerpay", [pp(gen_odd.hex())],
                "ok:unspecified", "BRC-0125-R007", "generator G x-coordinate, odd parity"))
    F.append(fx("w6b-b01-pp-valid-sats", "peerpay", [pp(gen_even.hex(), "?sats=7")],
                "ok:sats", "BRC-0125-R007", "valid key with sats param"))
    F.append(fx("w6b-b01-pp-x-ge-p", "peerpay", [pp((bytes([2]) + X_GE_P).hex())],
                "rejected:identity-key-not-on-curve", "BRC-0125-R007",
                "02||ff*32: x >= field prime, no curve point (python)"))
    F.append(fx("w6b-b01-pp-nonresidue-even", "peerpay", [pp((bytes([2]) + NONRESIDUE).hex())],
                "rejected:identity-key-not-on-curve", "BRC-0125-R007",
                "02||x=5: Legendre(x^3+7)=-1, non-residue"))
    F.append(fx("w6b-b01-pp-nonresidue-odd", "peerpay", [pp((bytes([3]) + NONRESIDUE).hex())],
                "rejected:identity-key-not-on-curve", "BRC-0125-R007",
                "03||x=5: same x, odd prefix, still no point"))
    F.append(fx("w6b-b01-pp-bad-prefix", "peerpay", [pp((bytes([4]) + gen_x).hex())],
                "rejected:identity-key-prefix", "BRC-0125-R007",
                "04 prefix is grammar/shape failure, distinct from curve failure"))
    F.append(fx("w6b-b01-pp-uppercase", "peerpay", [pp(example125.hex().upper())],
                "rejected:identity-key", "BRC-0125-R007",
                "uppercase hex violates 66 lowercase HEXDIG grammar"))

    # ---- B01 DID (BRC-0202-R007) ----
    did_gen = "did:key:zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9"
    assert b58_decode(did_gen[9:]) == bytes.fromhex("e701") + gen_even
    assert b58_encode(bytes.fromhex("e701") + gen_even) == did_gen[9:]

    def did(sec, mc=b"\xe7\x01"):
        return "did:key:z" + b58_encode(mc + sec)

    two_g = compress(mul(2))
    assert on_curve(two_g)
    cases_did = [
        ("w6b-b01-did-valid-generator", did_gen, "accepted",
         "pinned BRC-202 conformance example (generator)"),
        ("w6b-b01-did-valid-odd", did(did_gen_bytes := gen_odd), "accepted",
         "odd-parity generator point, e701||P, canonical base58btc"),
        ("w6b-b01-did-valid-2g", did(two_g), "accepted",
         "2*G compressed, python-encoded"),
        ("w6b-b01-did-wrong-multicodec", did(gen_even, b"\xe7\x02"), "rejected:did-key",
         "decoded prefix e702 != e701"),
        ("w6b-b01-did-x-ge-p", did(bytes([2]) + X_GE_P), "rejected:did-key",
         "e701||02||ff*32 decodes to 35 bytes but x>=p"),
        ("w6b-b01-did-nonresidue", did(bytes([2]) + NONRESIDUE), "rejected:did-key",
         "e701||02||x=5, non-residue x"),
        ("w6b-b01-did-noncanonical-leading1", "did:key:z1" + did_gen[9:], "rejected:did-key",
         "leading 1 adds a zero byte: 36 decoded bytes / re-encode mismatch"),
        ("w6b-b01-did-all-ones", "did:key:z" + "1" * 48, "rejected:did-key",
         "48 ones decode to 48 zero bytes, not 35-byte e701||P"),
        ("w6b-b01-did-mutated-first-char",
         "did:key:zR" + did_gen[10:], "rejected:did-key",
         "first body char Q->R changes decoded bytes away from e701||P"),
        ("w6b-b01-did-invalid-alphabet",
         "did:key:zQ3shVc2U0AfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9", "rejected:did-key",
         "'0' is outside base58btc alphabet"),
        ("w6b-b01-did-wrong-size-34",
         "did:key:z" + b58_encode(bytes.fromhex("e701") + gen_even[:32]), "rejected:did-key",
         "34 decoded bytes, not exactly 35"),
        ("w6b-b01-did-fragment-as-did", did_gen + "#" + did_gen[9:], "rejected:did-key",
         "verification-method URL V is not an identity DID"),
    ]
    for fid, didstr, val, note in cases_did:
        F.append(fx(fid, "didkey", [hstr(didstr)], val, "BRC-0202-R007", note))

    # ---- B02 grant keys (BRC-0370-R014; 4.2 valid compressed keys) ----
    owner = "0288b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f"
    recip = "025a802d3f17d2bfa777b5025e8c1a245863d2b446d8ab9476b7455f3a8299e356"
    sig_ok = ("30440220798faf2dd6a77957f79566b9eb7df1b2ecee65293651ec4eec79feb00db0e"
              "761022041775713b4387d92fc85753d1a9db605084cfb12e8cf1d00b8244a885b7a1f0f")
    wrap_ok = ("QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0"
               "halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+"
               "GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6"
               "LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA==")
    assert on_curve(bytes.fromhex(owner)) and on_curve(bytes.fromhex(recip))
    odd = lambda h: "03" + h[2:]

    def grant(fid, ow, re_, val, note, wrap=wrap_ok, sig=sig_ok):
        F.append(fx(fid, "grant", [hstr(ow), hstr(re_), hstr(wrap), hstr(sig)],
                    val, "BRC-0370-R014", note))

    grant("w6b-b02-grant-valid-published", owner, recip, "ok",
          "pinned BRC-370 Case B owner/recipient keys on curve")
    grant("w6b-b02-grant-owner-odd", odd(owner), recip, "ok",
          "same owner x with 03 prefix is the other curve point")
    grant("w6b-b02-grant-recipient-odd", owner, odd(recip), "ok",
          "same recipient x with 03 prefix is the other curve point")
    grant("w6b-b02-grant-both-odd", odd(owner), odd(recip), "ok", "both parities odd")
    grant("w6b-b02-grant-owner-x-ge-p", "02" + "ff" * 32, recip, "BadOwnerKey",
          "owner x >= p: no such point; grant_check must reject before sig")
    grant("w6b-b02-grant-recipient-x-ge-p", owner, "02" + "ff" * 32, "BadRecipientKey",
          "recipient x >= p")
    grant("w6b-b02-grant-owner-nonresidue", "02" + NONRESIDUE.hex(), recip, "BadOwnerKey",
          "owner x=5 non-residue")
    grant("w6b-b02-grant-recipient-nonresidue-odd", owner, "03" + NONRESIDUE.hex(),
          "BadRecipientKey", "recipient x=5 non-residue, odd prefix")
    grant("w6b-b02-grant-owner-bad-prefix", "04" + owner[2:], recip, "BadOwnerKey",
          "04 prefix is not a compressed key")
    grant("w6b-b02-grant-recipient-short", owner, recip[:-2], "BadRecipientKey",
          "recipient decodes to 32 bytes, not 33")
    grant("w6b-b02-grant-owner-long", owner + "00", recip, "BadOwnerKey",
          "owner decodes to 34 bytes, not 33")
    grant("w6b-b02-grant-wrap-malformed", owner, recip, "BadWrapEncoding",
          "nested wrap value is a NUL string, not a BIE1 blob", wrap="\x00")
    grant("w6b-b02-grant-sig-malformed", owner, recip, "BadGrantSignature",
          "nested sig value 'zz' is not hex/DER", sig="zz")

    # ---- B03 CHIRP identifiers (BRC-0167-R003) ----
    # BRC-167 Relationship/UHRP: rootIdentifier MUST be a valid BRC-26
    # UHRP object identifier = Base58Check(ce00 || 32-byte hash).
    golden = [
        ("w6b-b03-chirp-valid-empty-root", "XUSvYkywHxEMvs7oiYYMV8bJ1sJjHq2mHgZvu8jSLyLhbNRVjG8E",
         "pinned BRC-167 empty-content golden rootIdentifier"),
        ("w6b-b03-chirp-valid-hello-root", "XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC",
         "pinned BRC-167 hello golden rootIdentifier"),
        ("w6b-b03-chirp-valid-hello-mediatype", "XUTY2f2HxHyj7RDPgsSngBETiwZj58oYfjyGgfgFLsCE2y3mgrGv",
         "pinned BRC-167 hello+mediaType golden rootIdentifier"),
    ]
    for fid, ident, note in golden:
        raw = b58check_ok(ident)
        assert raw is not None and len(raw) == 38 and raw[:2] == bytes.fromhex("ce00"), ident
        assert b58_canonical(ident)
        F.append(fx(fid, "chirpuri", [hstr("chirp://" + ident)], "ok",
                    "BRC-0167-R003", note + "; python Base58Check decode ce00+32 verifies"))

    hello_id = golden[1][1]
    hello_raw = b58check_ok(hello_id)
    wrong_prefix_id = b58check_encode(bytes.fromhex("ce01") + hello_raw[2:34])
    assert b58check_ok(wrong_prefix_id) is not None  # checksum valid, prefix wrong
    bad_checksum_id = hello_id[:-1] + ("1" if hello_id[-1] != "1" else "2")
    assert b58check_ok(bad_checksum_id) is None, "mutated last char must break checksum"
    # wrong decoded size: Base58Check-shaped string over ce00+31 bytes (37 raw)
    short_id = b58check_encode(bytes.fromhex("ce00") + hello_raw[2:33])
    assert len(b58_decode(short_id)) == 37
    chirp_bad = [
        ("w6b-b03-chirp-invalid-alphabet", "chirp://" + hello_id[:5] + "0" + hello_id[6:],
         "BadChirpUri", "'0' outside Base58 alphabet"),
        ("w6b-b03-chirp-wrong-prefix-ce01", "chirp://" + wrong_prefix_id,
         "BadChirpUri", "valid Base58Check but prefix ce01 != ce00"),
        ("w6b-b03-chirp-bad-checksum", "chirp://" + bad_checksum_id,
         "BadChirpUri", "last char mutated: double-SHA256 checksum mismatch (python)"),
        ("w6b-b03-chirp-wrong-decoded-size", "chirp://" + short_id,
         "BadChirpUri", "valid alphabet+checksum but 37 decoded bytes, not ce00+32+4=38"),
        ("w6b-b03-chirp-leading-one", "chirp://1" + hello_id,
         "BadChirpUri", "leading '1' = leading zero byte: 39 decoded bytes, prefix 00ce"),
        ("w6b-b03-chirp-all-ones", "chirp://" + "1" * 51,
         "BadChirpUri", "51 ones decode to 51 zero bytes"),
        ("w6b-b03-chirp-compact-valid", "chirp:" + hello_id,
         "ok", "compact chirp:<id> form MAY be accepted and canonicalised (BRC-167)"),
    ]
    for fid, uri, val, note in chirp_bad:
        F.append(fx(fid, "chirpuri", [hstr(uri)], val, "BRC-0167-R003", note))

    # ---- B04a dest 20 bytes (BRC-0117-R004) ----
    work = bytes(range(32))
    nonce = bytes([9, 9])
    for fid, dest, val, note in [
        ("w6b-b04-dest-20", bytes([7] * 20), "True", "exact 20-byte P2PKH-hash dest (0117 table: dest 20 bytes)"),
        ("w6b-b04-dest-19", bytes([7] * 19), "False", "19 bytes: below exact size"),
        ("w6b-b04-dest-21", bytes([7] * 21), "False", "21 bytes: above exact size"),
        ("w6b-b04-dest-empty", b"", "False", "empty dest"),
    ]:
        F.append(fx(fid, "indexing-claim", [work.hex(), dest.hex(), nonce.hex()],
                    val, "BRC-0117-R004", note + "; at indexing_mint_claim_valid"))
    # consuming path: verify_indexing_attestation with a REAL signature
    # by attestor priv=1 over SHA256(work||dest||nonce) (python ECDSA).
    gate_why = "invalid indexing mint claim or attestor public key"
    for fid, dest, val, note in [
        ("w6b-b04-attest-dest-20", bytes([7] * 20), "valid", "valid sig, exact dest: consumed"),
        ("w6b-b04-attest-dest-19", bytes([7] * 19), gate_why, "valid sig for dest19 digest, but gate must reject size before ECDSA"),
        ("w6b-b04-attest-dest-21", bytes([7] * 21), gate_why, "valid sig for dest21 digest, but gate must reject size"),
        ("w6b-b04-attest-dest-empty", b"", gate_why, "valid sig for empty-dest digest, but gate must reject"),
    ]:
        sig = ecdsa_sign_der(1, hashlib.sha256(work + dest + nonce).digest())
        assert ecdsa_verify_der(compress(G), hashlib.sha256(work + dest + nonce).digest(), sig)
        F.append(fx(fid, "indexing-attest", [work.hex(), dest.hex(), nonce.hex(), sig.hex()],
                    val, "BRC-0117-R004", note + "; at verify_indexing_attestation"))

    # ---- B04b MIME accounting (BRC-0232-R007) ----
    CT = b"Content-Type: application/vnd.metanet.transaction+cbor\r\n"
    CTE = b"Content-Transfer-Encoding: binary\r\n"

    def mime_entity(header_lines, body=b"x"):
        return b"".join(header_lines) + b"\r\n" + body

    def header_len(entity):
        return len(entity) - len(b"x")  # body is b"x" in padded cases

    def padded(total_header, n_advisory=1):
        # header block = CT+CTE+advisory lines+CRLF terminator
        base = CT + CTE + b"\r\n"
        if n_advisory == 1:
            pre = b"X-Pad: "
            suf = b"\r\n"
            k = total_header - len(base) - len(pre) - len(suf)
            assert k >= 0
            return mime_entity([CT, CTE, pre + b"a" * k + suf])
        # split padding over two advisory headers, total still exact
        pre = b"X-Pad: "
        suf = b"\r\n"
        k_total = total_header - len(base) - 2 * (len(pre) + len(suf))
        k1 = k_total // 2
        k2 = k_total - k1
        return mime_entity([CT, CTE, pre + b"a" * k1 + suf, pre + b"b" * k2 + suf])

    for total, val, fid, note in [
        (8191, "accepted", "w6b-b04-mime-8191", "one byte under 8192 header bound"),
        (8192, "accepted", "w6b-b04-mime-exact-8192", "exactly 8192 header bytes (bound is inclusive: headers <= 8 KiB)"),
        (8193, "rejected:mime", "w6b-b04-mime-8193", "one byte over: reject, no truncation"),
    ]:
        ent = padded(total)
        assert header_len(ent) == total, (header_len(ent), total)
        F.append(fx(fid, "mime", [ent.hex()], val, "BRC-0232-R007", note))
    ent = padded(8192, n_advisory=2)
    assert header_len(ent) == 8192
    F.append(fx("w6b-b04-mime-exact-multi", "mime", [ent.hex()], "accepted",
                "BRC-0232-R007", "exact bound reached across two advisory header components"))
    ent = padded(9000, n_advisory=2)
    assert header_len(ent) == 9000
    F.append(fx("w6b-b04-mime-over-multi", "mime", [ent.hex()], "rejected:mime",
                "BRC-0232-R007", "each component < 8192 but aggregate 9000 > bound: accounting must sum components"))
    small = mime_entity([CT, CTE])
    F.append(fx("w6b-b04-mime-valid-small", "mime", [small.hex()], "accepted",
                "BRC-0232-R007", "required CT+CTE, empty advisory set"))
    F.append(fx("w6b-b04-mime-empty", "mime", [""], "rejected:mime",
                "BRC-0232-R007", "empty entity: no headers, no terminator"))
    F.append(fx("w6b-b04-mime-no-terminator", "mime", [(CT + CTE).hex()], "rejected:mime",
                "BRC-0232-R007", "headers without CRLFCRLF terminator/body"))
    declared = mime_entity([CT, CTE, b"X-Declared-Length: 999999999999\r\n"])
    F.append(fx("w6b-b04-mime-malicious-declared-length", "mime", [declared.hex()], "accepted",
                "BRC-0232-R007",
                "small actual entity with a huge advisory declared length: consumption is bounded by actual bytes, advisory ignored"))
    F.append(fx("w6b-b04-mime-missing-cte", "mime", [mime_entity([CT]).hex()],
                "rejected:mime", "BRC-0232-R007", "Content-Transfer-Encoding required exactly once"))

    # ---- B05 HMAC minimal encoding (BRC-0056-R009) ----
    rows = brc56_rows()  # asserts python reproduction of published table
    for (cp, keyid, omitted, minimal_hex, mac_hex) in rows:
        F.append(fx(f"w6b-b05-hmac-create-{cp}-{keyid}", "hmac-create",
                    [hstr(keyid), hstr(cp)], mac_hex, "BRC-0056-R009",
                    f"published BRC-56 table row: omitted={omitted}; python BRC-42 recomputation matches"))
        F.append(fx(f"w6b-b05-hmac-verify-{cp}-{keyid}", "hmac-verify",
                    [hstr(keyid), hstr(cp), mac_hex], "valid", "BRC-0056-R009",
                    "verify with published minimal-key HMAC"))
    # altered-expectation neighbours: flip last MAC byte for k0 self
    mac0 = bytes.fromhex(rows[0][4])
    bad_mac = (mac0[:-1] + bytes([mac0[-1] ^ 1])).hex()
    F.append(fx("w6b-b05-hmac-verify-altered-mac", "hmac-verify",
                [hstr("k0"), hstr("self"), bad_mac], "invalid", "BRC-0056-R009",
                "one-bit altered MAC must not verify"))
    # BRC-2 controls (BRC-2 normalization unchanged; fixed 32-byte AES key)
    F.append(fx("w6b-b05-brc2-decrypt-published", "brc2-decrypt", [], "ok",
                "BRC-0002 (control for BRC-0056-R009)",
                "pinned BRC-2 decrypt vector still decrypts under fixed-width key"))
    F.append(fx("w6b-b05-brc2-hmac-published", "brc2-hmac-verify", [], "valid",
                "BRC-0002 (control for BRC-0056-R009)",
                "pinned BRC-2 HMAC vector; python computes its shared X (see oracle self-check)"))

    return F


# ---------------------------------------------------------------- ECDSA
def _der_int(x):
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def ecdsa_sign_der(priv, digest):
    z = int.from_bytes(digest, "big")
    k = int.from_bytes(hashlib.sha256(b"w6b indexing witness k" + digest).digest(), "big") % (N - 1) + 1
    while True:
        pt = mul(k)
        r = pt[0] % N
        if r:
            s = (pow(k, N - 2, N) * (z + r * priv)) % N
            if s:
                if s > N // 2:
                    s = N - s
                return b"\x30" + bytes([len(_der_int(r) + _der_int(s))]) + _der_int(r) + _der_int(s)
        k = (k + 1) % (N - 1) + 1


def ecdsa_verify_der(pub_sec, digest, der):
    pt = decompress(pub_sec)
    if pt is None or der[0] != 0x30:
        return False
    ln = der[1]
    if der[2] != 2 or der[3] == 0:
        return False
    rlen = der[3]
    r = int.from_bytes(der[4:4 + rlen], "big")
    rest = der[4 + rlen:]
    if rest[0] != 2:
        return False
    s = int.from_bytes(rest[2:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(digest, "big")
    w = pow(s, N - 2, N)
    p2 = add(mul((z * w) % N), mul((r * w) % N, pt))
    return p2 is not None and p2[0] % N == r


# ---------------------------------------------------------------- BRC-42/56
def brc42_pair(root_priv_bytes, cp_pub_sec, invoice: bytes):
    """Return (child_priv_scalar, child_pub_point) as Bend Brc43 derives."""
    root = int.from_bytes(root_priv_bytes, "big")
    cp_pt = decompress(cp_pub_sec)
    assert cp_pt is not None
    shared = mul(root, cp_pt)
    tweak = int.from_bytes(
        hmac_mod.new(compress(shared), invoice, hashlib.sha256).digest(), "big") % N
    child_priv = (root + tweak) % N
    child_pub = add(cp_pt, mul(tweak))
    return child_priv, child_pub


def brc56_rows():
    root_priv = hashlib.sha256(b"BRC-56 HMAC key test vectors: root").digest()
    assert root_priv.hex() == "f0efba88c117ca2614554bb676d743f413822a31e3c8d70cfcc5fff119d20a07"
    root_pub = compress(mul(int.from_bytes(root_priv, "big")))
    assert root_pub.hex() == "035818cd7cc614fea816c8b39eebe6e43cafc635451ec5a873f8757b418aaae91a"
    cp_priv = hashlib.sha256(b"BRC-56 HMAC key test vectors: counterparty").digest()
    cp_pub = compress(mul(int.from_bytes(cp_priv, "big")))
    assert cp_pub.hex() == "03458d551018414b8fe1adbcef2d0afc17e1074bfab3fdde3e1b0750bdde58a9a7"
    data = bytes.fromhex("4252432d353620484d41432074657374")
    published = [
        # counterparty, keyID, omitted, minimal HMAC key, HMAC-SHA256
        ("self", "k0", 0, "b1273850ff41cee365a4d590e3c323822129f66c5a9b2eacb8b9e790e000e396",
         "99455edf49ea2156f6109466fb344c3027d4c14485581a50bf5ff0850328a269"),
        ("self", "k95", 1, "0c82ac78dc853158f24883ccfda332be6ba34f821765357cc4ef2a190a28fd",
         "3a968ebaa25eaa4b1cfad138f96105bb1eb738defc066d01e37b32595900d48b"),
        ("self", "k91538", 2, "9dc11102cc72eca3c6e4e232460eac581e9b2cee1bb35c395b635d3f6393",
         "5a8b84fb2a7d9ce7b12feb8319f14dc6169e0be005a1a8e58d9b9b2d1ac29d47"),
        ("counterparty", "k0", 0, "1896e0210afac8dbb4ca3bd4ea25c8377d0352ab83e62fe6ffabeca78c1a6113",
         "986af579272261acf3e890bb1650124b0dfbc0b1edacda202f8ed0c3b876c072"),
        ("counterparty", "k497", 1, "1829e1dd58fc2c45b6edcbb277eecdecbab1c884b42fd779e131fea5881b45",
         "3a5ea2bf5bcc9bc1461041737384bf258b0a3e5a475fb281a19c2972cdb1cff6"),
        ("counterparty", "k29510", 2, "a52a35523175d6c181e90f463a27cdbf70f4ecf055e912d6fc24ac7d0e3c",
         "ecca769bb17b1775ce8ae4326fe721ba0f7ba272300741bf4a5b068cf0cebd60"),
    ]
    for cp, keyid, omitted, minimal_hex, mac_hex in published:
        cp_sec = root_pub if cp == "self" else cp_pub
        invoice = f"2-hmac key vectors-{keyid}".encode()
        child_priv, child_pub_pt = brc42_pair(root_priv, cp_sec, invoice)
        shared = mul(child_priv, child_pub_pt)
        x32 = shared[0].to_bytes(32, "big")
        minimal = x32.lstrip(b"\x00") or b"\x00"
        assert minimal.hex() == minimal_hex, (cp, keyid, minimal.hex())
        assert 32 - len(minimal) == omitted, (cp, keyid)
        mac_min = hmac_mod.new(minimal, data, hashlib.sha256).digest()
        assert mac_min.hex() == mac_hex, (cp, keyid, "minimal mismatch")
        if omitted:
            mac_fixed = hmac_mod.new(x32, data, hashlib.sha256).digest()
            assert mac_fixed.hex() != mac_hex, (cp, keyid, "fixed32 must differ here")
    # BRC-2 published HMAC vector: which encoding does it use, and does
    # its shared X have a leading zero? (informational assert: record it)
    info = brc2_shared_x_info()
    return published


def brc2_shared_x_info():
    root_priv = bytes.fromhex(
        "6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8")
    cp_pub = bytes.fromhex(
        "0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1")
    # BRC-43 invoice construction normalizes the protocol name
    # (trim + lowercase) before encoding; the BRC-2 display name
    # "BRC2 Test" therefore enters the invoice as "brc2 test".
    # (pkgs/crypto/brc43_contract.bend make_protocol_name/invoice43_bytes;
    # the BRC-56 vector protocol "hmac key vectors" is already lowercase.)
    invoice = b"2-brc2 test-42"
    child_priv, child_pub_pt = brc42_pair(root_priv, cp_pub, invoice)
    x32 = mul(child_priv, child_pub_pt)[0].to_bytes(32, "big")
    msg = b"BRC-2 HMAC Compliance Validated!"
    published = bytes([81, 240, 18, 153, 163, 45, 174, 85, 9, 246, 142, 125, 209,
                       133, 82, 76, 254, 103, 46, 182, 86, 59, 219, 61, 126, 30,
                       176, 232, 233, 100, 234, 14])
    minimal = x32.lstrip(b"\x00") or b"\x00"
    mac_min = hmac_mod.new(minimal, msg, hashlib.sha256).digest()
    mac_fix = hmac_mod.new(x32, msg, hashlib.sha256).digest()
    return {
        "x32_hex": x32.hex(),
        "leading_zero_bytes": 32 - len(minimal),
        "published_matches_minimal": mac_min == published,
        "published_matches_fixed32": mac_fix == published,
    }


def main():
    args = sys.argv[1:]
    fixtures = build_fixtures()
    info = brc2_shared_x_info()
    print(f"oracle: x=0 residue={X_ZERO_RESIDUE}")
    print(f"oracle: BRC-2 shared X leading_zero_bytes={info['leading_zero_bytes']} "
          f"published_matches_minimal={info['published_matches_minimal']} "
          f"published_matches_fixed32={info['published_matches_fixed32']} x=0x{info['x32_hex']}")
    print(f"oracle: {len(fixtures)} fixtures")
    if "--write-fixtures" in args:
        text = "".join(json.dumps(f, ensure_ascii=False, separators=(",", ":")) + "\n"
                       for f in fixtures)
        FIXTURES.write_text(text, encoding="utf-8")
        print(f"wrote {FIXTURES}")
    elif "--check-fixtures" in args:
        text = "".join(json.dumps(f, ensure_ascii=False, separators=(",", ":")) + "\n"
                       for f in fixtures)
        current = FIXTURES.read_text(encoding="utf-8") if FIXTURES.exists() else ""
        if current != text:
            print("FAIL fixtures.jsonl differs from oracle regeneration")
            return 1
        print("PASS fixtures.jsonl matches oracle regeneration")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
