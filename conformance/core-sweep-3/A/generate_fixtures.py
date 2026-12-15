#!/usr/bin/env python3
"""Wave-3 track A fixture generator (W3-A01..A12).

Expectations are frozen BEFORE any Bend run, from independent arithmetic only:
- planning/brc-reviews/payment-receipt-spend/check.py (secp256k1 point
  multiplication/addition, SEC compression, HMAC-SHA256 tweak mod n), first
  validated against all 10 published BRC-42 vectors parsed from the pinned
  text (asserted again here at generation time), plus
- exact integer arithmetic mod n for scalar boundary cases, and
- hand-verified SEC validity (x < p and quadratic-residue check) for A10.
No Bend output is consulted. Secret scalars from the published vectors /
synthetic seeds are inputs only; this script prints counts and statuses only,
never secret material, when run verbosely by the coordinator.

A11 leading-zero witnesses are found by deterministic enumeration of invoice
suffixes against the FIXED shared secret (HMAC only, no EC per iteration):
  W3A11-lz1-<i>  tweak_raw[0] == 0            (i in [0, 100000))
  W3A11-lz2-<i>  tweak_raw[0:2] == 0,0        (i in [0, 500000))
  W3A11-lz3-<i>  child_private[0] == 0        (i in [0, 100000))
First hit is frozen into the fixture. Expected values are 32-byte big-endian.
A12 never searches for a zero-sum HMAC preimage; its rows are ordinary
wrap / no-wrap private derivations (zero-result helper branch is not
representable through the prescribed entry/driver; see registers/A.json).
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "refcheck", ROOT / "planning/brc-reviews/payment-receipt-spend/check.py")
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)

P, N = ref.P, ref.N
P42 = "ReferenceRepos/BRCs/key-derivation/0042.md"
P43 = "ReferenceRepos/BRCs/key-derivation/0043.md"

# --------------------------------------------------------------------------
# independent arithmetic helpers (on top of check.py primitives)
# --------------------------------------------------------------------------

def pub_of(priv_int):
    return ref.compress(ref.point_mul(priv_int))


def child_pub_hex(priv_int, cp_sec, inv):
    return ref.brc42_derive_public(priv_int, cp_sec, inv).hex()


def child_priv_hex(priv_int, cp_sec, inv):
    v = ref.brc42_derive_private(priv_int, cp_sec, inv)
    assert v != 0
    return v.to_bytes(32, "big").hex()


def tweak_of(priv_int, cp_sec, inv):
    return ref.brc42_scalar(priv_int, cp_sec, inv)


def decompress_valid(sec):
    """Point or None: 33B compressed, prefix 2/3, x < p, x^3+7 quadratic residue."""
    if len(sec) != 33 or sec[0] not in (2, 3):
        return None
    x = int.from_bytes(sec[1:], "big")
    if x >= P:
        return None
    ysq = (pow(x, 3, P) + 7) % P
    if pow(ysq, (P - 1) // 2, P) != 1:
        return None
    y = pow(ysq, (P + 1) // 4, P)
    if (y & 1) != (sec[0] & 1):
        y = P - y
    return (x, y)


def parse_published():
    text = (ROOT / P42).read_text()
    priv_block = text.split("For Testing Private Key Derivation")[1].split(
        "For Testing Public Key Derivation")[0]
    pub_block = text.split("For Testing Public Key Derivation")[1].split(
        "## Acknowledgments")[0]
    pat = r"'([0-9a-f]+)',\s*\n\s*\w+: '([0-9a-f]+)',\s*\n\s*\w+: '([^']+)',\s*\n\s*\w+: '([0-9a-f]+)'"
    priv_v = re.findall(pat, priv_block)
    pub_v = re.findall(pat, pub_block)
    assert len(priv_v) == 5 and len(pub_v) == 5, (len(priv_v), len(pub_v))
    # validate the independent arithmetic against all 10 published vectors
    for sender_pub, recip_priv, inv, exp_priv in priv_v:
        got = ref.brc42_derive_private(
            int(recip_priv, 16), bytes.fromhex(sender_pub), inv.encode())
        assert got.to_bytes(32, "big").hex() == exp_priv
    for sender_priv, recip_pub, inv, exp_pub in pub_v:
        got = ref.brc42_derive_public(
            int(sender_priv, 16), bytes.fromhex(recip_pub), inv.encode())
        assert got.hex() == exp_pub
    print("published BRC-42 validation: private 5/5 public 5/5 MATCH")
    return priv_v, pub_v


PRIV_V, PUB_V = parse_published()

# fixed synthetic keys already present in published / retained fixtures only
K_S11 = int("11" * 32, 16)
K_R22 = int("22" * 32, 16)
K_N33 = int("33" * 32, 16)
K_SEED_S = int.from_bytes(hashlib.sha256(b"brc43-derive-sender-seed").digest(), "big")
K_SEED_R = int.from_bytes(hashlib.sha256(b"brc43-derive-recipient-seed").digest(), "big")
G_SEC = pub_of(1)
NEG_G_SEC = bytes([3]) + G_SEC[1:]
PUB = {name: pub_of(k) for name, k in
       [("S11", K_S11), ("R22", K_R22), ("N33", K_N33),
        ("SEED_S", K_SEED_S), ("SEED_R", K_SEED_R)]}


def bl(b):
    return list(b)


def cp_explicit(sec):
    return {"$": "Explicit", "sec": bl(sec)}


CP_SELF = {"$": "Self"}
CP_ANYONE = {"$": "Anyone"}
OP_PUB = {"$": "Public"}
OP_PRIV = {"$": "Private"}


def row(card, scen, source, capability, inp, exp):
    return {"id": scen, "card": card, "scenario": scen, "source": source,
            "group": "brc43-derive", "capability": capability,
            "input": inp, "expected": exp}


def raw_row(card, scen, source, priv_bytes, inv, cp, op, exp):
    return row(card, scen, source, "derive_child",
               {"rawInvoice": bl(inv), "priv": bl(priv_bytes),
                "counterparty": cp, "operation": op}, exp)


def struct_row(card, scen, source, priv_bytes, level, name, key, cp, op, exp):
    return row(card, scen, source, "derive_child",
               {"priv": bl(priv_bytes), "counterparty": cp, "level": level,
                "protocolName": name, "keyId": key, "operation": op}, exp)


def struct_inv(level, name, key):
    return f"{level}-{name}-{key}".encode()


def pub_exp(sec_hex):
    return {"value": "ok", "sec": sec_hex}


def priv_exp(hex_):
    return {"value": "ok", "priv": hex_}


def agree_row(card, scen, source, s_priv, r_priv, level, name, key):
    return row(card, scen, source, "agree",
               {"senderPriv": s_priv.to_bytes(32, "big").hex(),
                "recipientPriv": r_priv.to_bytes(32, "big").hex(),
                "level": level, "protocolName": name, "keyId": key},
               {"value": "agree"})


def agree_self_row(card, scen, source, priv, level, name, key):
    return row(card, scen, source, "agree_self",
               {"priv": priv.to_bytes(32, "big").hex(),
                "level": level, "protocolName": name, "keyId": key},
               {"value": "agree"})


# --------------------------------------------------------------------------
# A01 sender child public SEC (published 5 + independent 7)
# --------------------------------------------------------------------------
def card_a01():
    card = "W3-A01"
    src_pub = f"BRC-0042-R020 lines 116-151; BRC-0042-R003,R004,R005,R006,R007 lines 27-32; {P42}"
    src_new = f"BRC-0042-R003,R004,R005,R006,R007 lines 27-32; {P42}"
    rows = []
    for i, (spriv, rpub, inv, exp) in enumerate(PUB_V):
        rows.append(raw_row(card, f"W3-A01-{i+1:02d}", src_pub,
                            bytes.fromhex(spriv), inv.encode(),
                            cp_explicit(bytes.fromhex(rpub)), OP_PUB, pub_exp(exp)))
    new = [
        (K_S11, PUB["R22"], b"W3A01-alpha-1"),
        (K_R22, PUB["S11"], b"W3A01-beta-2"),
        (K_SEED_S, PUB["SEED_R"], b"W3A01-gamma-3"),
        (K_N33, G_SEC, b"W3A01-delta-4"),
        (K_SEED_S, PUB["S11"], b"W3A01-epsilon-5"),
    ]
    for j, (priv, cpsec, inv) in enumerate(new):
        rows.append(raw_row(card, f"W3-A01-{6+j:02d}", src_new,
                            priv.to_bytes(32, "big"), inv, cp_explicit(cpsec),
                            OP_PUB, pub_exp(child_pub_hex(priv, cpsec, inv))))
    srows = [
        (K_S11, PUB["R22"], 1, "document signing", "a01-1"),
        (K_SEED_S, PUB["SEED_R"], 2, "audit logging", "a01-2"),
    ]
    for j, (priv, cpsec, level, name, key) in enumerate(srows):
        rows.append(struct_row(card, f"W3-A01-{11+j:02d}", src_new,
                               priv.to_bytes(32, "big"), level, name, key,
                               cp_explicit(cpsec), OP_PUB,
                               pub_exp(child_pub_hex(priv, cpsec, struct_inv(level, name, key)))))
    return rows


# --------------------------------------------------------------------------
# A02 recipient child private scalar (published 5 + independent 7)
# --------------------------------------------------------------------------
def card_a02():
    card = "W3-A02"
    src_pub = f"BRC-0042-R019 lines 81-114; BRC-0042-R008,R009,R010 lines 33-35; {P42}"
    src_new = f"BRC-0042-R008,R009,R005,R010 lines 29,33-35; {P42}"
    rows = []
    for i, (spub, rpriv, inv, exp) in enumerate(PRIV_V):
        rows.append(raw_row(card, f"W3-A02-{i+1:02d}", src_pub,
                            bytes.fromhex(rpriv), inv.encode(),
                            cp_explicit(bytes.fromhex(spub)), OP_PRIV, priv_exp(exp)))
    new = [
        (K_R22, PUB["S11"], b"W3A02-alpha-1"),
        (K_S11, PUB["R22"], b"W3A02-beta-2"),
        (K_SEED_R, PUB["SEED_S"], b"W3A02-gamma-3"),
        (K_N33, G_SEC, b"W3A02-delta-4"),
        (1, PUB["R22"], b"W3A02-epsilon-5"),
    ]
    for j, (priv, cpsec, inv) in enumerate(new):
        rows.append(raw_row(card, f"W3-A02-{6+j:02d}", src_new,
                            priv.to_bytes(32, "big"), inv, cp_explicit(cpsec),
                            OP_PRIV, priv_exp(child_priv_hex(priv, cpsec, inv))))
    srows = [
        (K_R22, PUB["S11"], 1, "document signing", "a02-1"),
        (K_SEED_R, PUB["SEED_S"], 0, "audit logging", "a02-2"),
    ]
    for j, (priv, cpsec, level, name, key) in enumerate(srows):
        rows.append(struct_row(card, f"W3-A02-{11+j:02d}", src_new,
                               priv.to_bytes(32, "big"), level, name, key,
                               cp_explicit(cpsec), OP_PRIV,
                               priv_exp(child_priv_hex(priv, cpsec, struct_inv(level, name, key)))))
    return rows


# --------------------------------------------------------------------------
# A03 bilateral equality, each side anchored (4 triplets)
# --------------------------------------------------------------------------
def card_a03():
    card = "W3-A03"
    src = f"BRC-0042-R001 line 7; BRC-0042-R012 lines 27-35; BRC-0042-R019 lines 81-114; BRC-0042-R020 lines 116-151; {P42}"
    pairs = [
        (K_S11, K_R22, 1, "document signing", "w3a03-p0"),
        (K_SEED_S, K_SEED_R, 2, "audit logging", "w3a03-p1"),
        (K_N33, K_S11, 0, "invoice lookup", "w3a03-p2"),
        (K_R22, K_SEED_R, 1, "message signing", "w3a03-p3"),
    ]
    rows = []
    n = 0
    for s_priv, r_priv, level, name, key in pairs:
        inv = struct_inv(level, name, key)
        s_pub, r_pub = pub_of(s_priv), pub_of(r_priv)
        n += 1
        rows.append(agree_row(card, f"W3-A03-{n:02d}", src, s_priv, r_priv, level, name, key))
        n += 1
        rows.append(struct_row(card, f"W3-A03-{n:02d}", src, s_priv.to_bytes(32, "big"),
                               level, name, key, cp_explicit(r_pub), OP_PUB,
                               pub_exp(child_pub_hex(s_priv, r_pub, inv))))
        n += 1
        rows.append(struct_row(card, f"W3-A03-{n:02d}", src, r_priv.to_bytes(32, "big"),
                               level, name, key, cp_explicit(s_pub), OP_PRIV,
                               priv_exp(child_priv_hex(r_priv, s_pub, inv))))
    return rows


# --------------------------------------------------------------------------
# A04 swapped roles, asymmetric pairs (3 sets of 4)
# --------------------------------------------------------------------------
def card_a04():
    card = "W3-A04"
    src = f"BRC-0042-R012 lines 27-35; BRC-0042-R003 line 27; BRC-0042-R008 line 33; {P42}"
    pairs = [
        (K_S11, K_SEED_R, 1, "document signing", "w3a04-p0"),
        (K_SEED_S, K_R22, 2, "audit logging", "w3a04-p1"),
        (K_N33, K_SEED_R, 0, "invoice lookup", "w3a04-p2"),
    ]
    rows = []
    n = 0
    for a_priv, b_priv, level, name, key in pairs:
        assert a_priv != b_priv
        inv = struct_inv(level, name, key)
        a_pub, b_pub = pub_of(a_priv), pub_of(b_priv)
        sec_orig = child_pub_hex(a_priv, b_pub, inv)
        sec_swap = child_pub_hex(b_priv, a_pub, inv)
        assert sec_orig != sec_swap  # asymmetric targets, same shared tweak
        n += 1
        rows.append(struct_row(card, f"W3-A04-{n:02d}", src, b_priv.to_bytes(32, "big"),
                               level, name, key, cp_explicit(a_pub), OP_PUB, pub_exp(sec_swap)))
        n += 1
        rows.append(struct_row(card, f"W3-A04-{n:02d}", src, a_priv.to_bytes(32, "big"),
                               level, name, key, cp_explicit(b_pub), OP_PRIV,
                               priv_exp(child_priv_hex(a_priv, b_pub, inv))))
        n += 1
        rows.append(agree_row(card, f"W3-A04-{n:02d}", src, b_priv, a_priv, level, name, key))
        n += 1
        rows.append(struct_row(card, f"W3-A04-{n:02d}", src, a_priv.to_bytes(32, "big"),
                               level, name, key, cp_explicit(b_pub), OP_PUB, pub_exp(sec_orig)))
    return rows


# --------------------------------------------------------------------------
# A05 self derivation + target selection vs explicit self peer (3 keys x 4)
# --------------------------------------------------------------------------
def card_a05():
    card = "W3-A05"
    src = (f"BRC-0043-R007 line 35; BRC-0043-R022 lines 65-75; {P43}; "
           f"BRC-0042-R012 lines 27-35; {P42}")
    keys = [
        (K_S11, 1, "document signing", "w3a05-a"),
        (K_SEED_S, 2, "audit logging", "w3a05-b"),
        (K_R22, 0, "invoice lookup", "w3a05-c"),
    ]
    rows = []
    n = 0
    for priv, level, name, key in keys:
        inv = struct_inv(level, name, key)
        own_pub = pub_of(priv)
        sec_self = child_pub_hex(priv, own_pub, inv)
        n += 1
        rows.append(agree_self_row(card, f"W3-A05-{n:02d}", src, priv, level, name, key))
        n += 1
        rows.append(struct_row(card, f"W3-A05-{n:02d}", src, priv.to_bytes(32, "big"),
                               level, name, key, CP_SELF, OP_PUB, pub_exp(sec_self)))
        n += 1
        rows.append(struct_row(card, f"W3-A05-{n:02d}", src, priv.to_bytes(32, "big"),
                               level, name, key, cp_explicit(own_pub), OP_PUB, pub_exp(sec_self)))
        n += 1
        rows.append(struct_row(card, f"W3-A05-{n:02d}", src, priv.to_bytes(32, "big"),
                               level, name, key, CP_SELF, OP_PRIV,
                               priv_exp(child_priv_hex(priv, own_pub, inv))))
    return rows


# --------------------------------------------------------------------------
# A06 anyone convention (scalar 1 / G) + public-vs-private target selection
# --------------------------------------------------------------------------
def card_a06():
    card = "W3-A06"
    src = (f"BRC-0043-R008 line 35; BRC-0043-R022 lines 77-84; {P43}; "
           f"BRC-0042-R003,R007,R010 lines 27,31-35; {P42}")
    rows = []
    # pair 1: Anyone vs Explicit{G}, same sender/invoice, public target
    inv1 = b"W3A06-any-1"
    sec_any1 = child_pub_hex(K_S11, G_SEC, inv1)
    rows.append(raw_row(card, "W3-A06-01", src, K_S11.to_bytes(32, "big"), inv1,
                        CP_ANYONE, OP_PUB, pub_exp(sec_any1)))
    rows.append(raw_row(card, "W3-A06-02", src, K_S11.to_bytes(32, "big"), inv1,
                        cp_explicit(G_SEC), OP_PUB, pub_exp(sec_any1)))
    # pair 2: Anyone vs Explicit{G}, private (local) target
    inv2 = b"W3A06-any-2"
    priv_any2 = child_priv_hex(K_R22, G_SEC, inv2)
    rows.append(raw_row(card, "W3-A06-03", src, K_R22.to_bytes(32, "big"), inv2,
                        CP_ANYONE, OP_PRIV, priv_exp(priv_any2)))
    rows.append(raw_row(card, "W3-A06-04", src, K_R22.to_bytes(32, "big"), inv2,
                        cp_explicit(G_SEC), OP_PRIV, priv_exp(priv_any2)))
    # pair 3: priv = 1 (the anyone scalar itself) as the operating key
    inv3 = b"W3A06-any-3"
    rows.append(raw_row(card, "W3-A06-05", src, (1).to_bytes(32, "big"), inv3,
                        CP_ANYONE, OP_PUB, pub_exp(child_pub_hex(1, G_SEC, inv3))))
    rows.append(raw_row(card, "W3-A06-06", src, (1).to_bytes(32, "big"), inv3,
                        CP_ANYONE, OP_PRIV, priv_exp(child_priv_hex(1, G_SEC, inv3))))
    # bilateral anyone agreement via senderPriv=1 in the agree lane (BRC-43 ex. 2)
    rows.append(agree_row(card, "W3-A06-07", src, 1, K_R22, 1, "document signing", "w3a06-agree"))
    rows.append(agree_row(card, "W3-A06-08", src, 1, K_SEED_R, 2, "audit logging", "w3a06-agree2"))
    # structured Anyone public + its Explicit{G} twin
    sinv = struct_inv(1, "document signing", "w3a06-s1")
    sec_s = child_pub_hex(K_SEED_S, G_SEC, sinv)
    rows.append(struct_row(card, "W3-A06-09", src, K_SEED_S.to_bytes(32, "big"),
                           1, "document signing", "w3a06-s1", CP_ANYONE, OP_PUB, pub_exp(sec_s)))
    rows.append(struct_row(card, "W3-A06-10", src, K_SEED_S.to_bytes(32, "big"),
                           1, "document signing", "w3a06-s1", cp_explicit(G_SEC), OP_PUB, pub_exp(sec_s)))
    # structured Anyone private + one more raw Anyone public
    sinv2 = struct_inv(2, "audit logging", "w3a06-s2")
    rows.append(struct_row(card, "W3-A06-11", src, K_SEED_R.to_bytes(32, "big"),
                           2, "audit logging", "w3a06-s2", CP_ANYONE, OP_PRIV,
                           priv_exp(child_priv_hex(K_SEED_R, G_SEC, sinv2))))
    inv5 = b"W3A06-any-5"
    rows.append(raw_row(card, "W3-A06-12", src, K_N33.to_bytes(32, "big"), inv5,
                        CP_ANYONE, OP_PUB, pub_exp(child_pub_hex(K_N33, G_SEC, inv5))))
    return rows


# --------------------------------------------------------------------------
# A07 literal invoice UTF-8 vs Base64-decoded bytes
# --------------------------------------------------------------------------
def card_a07():
    card = "W3-A07"
    src = f"BRC-0042-R011 line 39; BRC-0043-R019 line 59; {P42}; {P43}"
    rows = []
    # row 1: one exact published anchor, invoice string taken literally
    spriv, rpub, inv_s, exp = PUB_V[0]
    rows.append(raw_row(card, "W3-A07-01", src, bytes.fromhex(spriv), inv_s.encode(),
                        cp_explicit(bytes.fromhex(rpub)), OP_PUB, pub_exp(exp)))
    # row 2: same key/cp, invoice = Base64-decoded bytes of that string
    dec0 = base64.b64decode(inv_s, validate=True)
    rows.append(raw_row(card, "W3-A07-02", src, bytes.fromhex(spriv), dec0,
                        cp_explicit(bytes.fromhex(rpub)), OP_PUB,
                        pub_exp(child_pub_hex(int(spriv, 16), bytes.fromhex(rpub), dec0))))
    # rows 3/4: synthetic pair, Base64-looking literal vs decoded
    lit = b"aGVsbG8td3Q="
    dec = base64.b64decode(lit, validate=True)
    rows.append(raw_row(card, "W3-A07-03", src, K_S11.to_bytes(32, "big"), lit,
                        cp_explicit(PUB["R22"]), OP_PUB,
                        pub_exp(child_pub_hex(K_S11, PUB["R22"], lit))))
    rows.append(raw_row(card, "W3-A07-04", src, K_S11.to_bytes(32, "big"), dec,
                        cp_explicit(PUB["R22"]), OP_PUB,
                        pub_exp(child_pub_hex(K_S11, PUB["R22"], dec))))
    # rows 5/6: published private-section invoice string with '+' characters
    lit2 = PRIV_V[1][2].encode()
    dec2 = base64.b64decode(lit2, validate=True)
    rows.append(raw_row(card, "W3-A07-05", src, K_SEED_S.to_bytes(32, "big"), lit2,
                        cp_explicit(PUB["SEED_R"]), OP_PUB,
                        pub_exp(child_pub_hex(K_SEED_S, PUB["SEED_R"], lit2))))
    rows.append(raw_row(card, "W3-A07-06", src, K_SEED_S.to_bytes(32, "big"), dec2,
                        cp_explicit(PUB["SEED_R"]), OP_PUB,
                        pub_exp(child_pub_hex(K_SEED_S, PUB["SEED_R"], dec2))))
    # rows 7/8: literal UTF-8, composed vs combining byte sequences stay distinct
    u1 = "café-☕-w3a07".encode("utf-8")
    u2 = "café-☕-w3a07".encode("utf-8")
    assert u1 != u2
    rows.append(raw_row(card, "W3-A07-07", src, K_SEED_S.to_bytes(32, "big"), u1,
                        cp_explicit(PUB["SEED_R"]), OP_PUB,
                        pub_exp(child_pub_hex(K_SEED_S, PUB["SEED_R"], u1))))
    rows.append(raw_row(card, "W3-A07-08", src, K_SEED_S.to_bytes(32, "big"), u2,
                        cp_explicit(PUB["SEED_R"]), OP_PUB,
                        pub_exp(child_pub_hex(K_SEED_S, PUB["SEED_R"], u2))))
    # row 9: empty invoice (UTF-8 encoding of the empty string)
    rows.append(raw_row(card, "W3-A07-09", src, K_S11.to_bytes(32, "big"), b"",
                        cp_explicit(G_SEC), OP_PUB,
                        pub_exp(child_pub_hex(K_S11, G_SEC, b""))))
    # rows 10/11: Base64 of sixteen zero bytes, literal string vs decoded NULs
    lit3 = b"AAAAAAAAAAAAAAAAAAAAAA=="
    dec3 = base64.b64decode(lit3, validate=True)
    assert dec3 == b"\x00" * 16
    rows.append(raw_row(card, "W3-A07-10", src, K_R22.to_bytes(32, "big"), lit3,
                        cp_explicit(PUB["S11"]), OP_PUB,
                        pub_exp(child_pub_hex(K_R22, PUB["S11"], lit3))))
    rows.append(raw_row(card, "W3-A07-11", src, K_R22.to_bytes(32, "big"), dec3,
                        cp_explicit(PUB["S11"]), OP_PUB,
                        pub_exp(child_pub_hex(K_R22, PUB["S11"], dec3))))
    # row 12: private derivation over a literal UTF-8 invoice with a check mark
    inv4 = "W3A07-priv-✓".encode("utf-8")
    rows.append(raw_row(card, "W3-A07-12", src, K_R22.to_bytes(32, "big"), inv4,
                        cp_explicit(PUB["S11"]), OP_PRIV,
                        priv_exp(child_priv_hex(K_R22, PUB["S11"], inv4))))
    return rows


# --------------------------------------------------------------------------
# A08 leading / embedded / trailing invoice byte changes, exact bytes
# --------------------------------------------------------------------------
def card_a08():
    card = "W3-A08"
    src = f"BRC-0042-R004 line 28; BRC-0042-R011 line 39; {P42}"
    base = b"W3A08-base-0001"
    muts = {}
    muts["base"] = base
    b = bytearray(base); b[0] = ord("X"); muts["first-changed"] = bytes(b)
    b = bytearray(base); b[0] = ord("w"); muts["first-lower"] = bytes(b)
    muts["prepend-zero"] = b"\x00" + base
    muts["prepend-X"] = b"X" + base
    b = bytearray(base); b[7] = ord("b"); muts["embedded-changed"] = bytes(b)
    b = bytearray(base); b[7] = 0; muts["embedded-zero"] = bytes(b)
    muts["last-changed"] = base[:-1] + b"2"
    muts["append-zero"] = base + b"\x00"
    muts["append-digit"] = base + b"2"
    muts["drop-first"] = base[1:]
    muts["drop-last"] = base[:-1]
    rows = []
    secs = []
    for i, (name, inv) in enumerate(muts.items()):
        sec = child_pub_hex(K_S11, PUB["R22"], inv)
        secs.append(sec)
        rows.append(raw_row(card, f"W3-A08-{i+1:02d}", src, K_S11.to_bytes(32, "big"),
                            inv, cp_explicit(PUB["R22"]), OP_PUB, pub_exp(sec)))
    assert len(set(secs)) == len(secs), "invoice mutations must yield distinct children"
    inv = base + b"2"
    rows.append(raw_row(card, "W3-A08-13", src, K_R22.to_bytes(32, "big"), inv,
                        cp_explicit(PUB["S11"]), OP_PRIV,
                        priv_exp(child_priv_hex(K_R22, PUB["S11"], inv))))
    return rows


# --------------------------------------------------------------------------
# A09 scalar length / zero / one / n-1 / n / >n
# --------------------------------------------------------------------------
def card_a09():
    card = "W3-A09"
    src = (f"BRC-0042-R002 line 23; BRC-0042-R013 lines 23-35 (validity domain is "
           f"implicit in the pinned text; rejection form is local fail-closed policy); {P42}")
    inv = b"W3A09-scalar"
    fail = {"value": "fail:Invalid"}
    specs = [
        ("len31-one", (1).to_bytes(31, "big"), OP_PUB, fail),
        ("len33-one", (1).to_bytes(33, "big"), OP_PUB, fail),
        ("len0", b"", OP_PUB, fail),
        ("zero32", bytes(32), OP_PUB, fail),
        ("one-pub", (1).to_bytes(32, "big"), OP_PUB,
         pub_exp(child_pub_hex(1, G_SEC, inv))),
        ("one-priv", (1).to_bytes(32, "big"), OP_PRIV,
         priv_exp(child_priv_hex(1, G_SEC, inv))),
        ("nm1-pub", (N - 1).to_bytes(32, "big"), OP_PUB,
         pub_exp(child_pub_hex(N - 1, G_SEC, inv))),
        ("nm1-priv", (N - 1).to_bytes(32, "big"), OP_PRIV,
         priv_exp(child_priv_hex(N - 1, G_SEC, inv))),
        ("order", N.to_bytes(32, "big"), OP_PUB, fail),
        ("order-plus1", (N + 1).to_bytes(32, "big"), OP_PUB, fail),
        ("max256", ((1 << 256) - 1).to_bytes(32, "big"), OP_PUB, fail),
        ("byte256", [256] + [0] * 30 + [1], OP_PUB, fail),
        ("two-priv", (2).to_bytes(32, "big"), OP_PRIV,
         priv_exp(child_priv_hex(2, G_SEC, inv))),
        ("zero32-priv", bytes(32), OP_PRIV, fail),
    ]
    rows = []
    for i, (name, priv_b, op, exp) in enumerate(specs):
        rows.append(raw_row(card, f"W3-A09-{i+1:02d}", src, priv_b, inv,
                            cp_explicit(G_SEC), op, exp))
    return rows


# --------------------------------------------------------------------------
# A10 compressed point length / prefix / invalid-x / non-curve rejection
# --------------------------------------------------------------------------
def card_a10():
    card = "W3-A10"
    src = (f"BRC-0042-R013 lines 23-35 (SEC validity domain implicit; rejection "
           f"form is local fail-closed policy); BRC-0042-R002 line 23; {P42}")
    inv = b"W3A10-point"
    priv = K_S11
    gx = ref.GX
    gy = ref.GY
    gx_b = gx.to_bytes(32, "big")
    gy_b = gy.to_bytes(32, "big")
    uncomp_g = b"\x04" + gx_b + gy_b
    # first small x >= 0 whose x^3+7 is a quadratic non-residue mod p
    noncurve_x = next(
        x for x in range(0, 200)
        if pow((pow(x, 3, P) + 7) % P, (P - 1) // 2, P) == P - 1)
    valid_odd_pub = bytes.fromhex(PUB_V[1][1])  # published recipient pub, prefix 03
    assert decompress_valid(valid_odd_pub) is not None
    assert decompress_valid(G_SEC) is not None
    assert decompress_valid(NEG_G_SEC) is not None
    assert decompress_valid(bytes([2]) + noncurve_x.to_bytes(32, "big")) is None
    fail = {"value": "fail:Invalid"}
    sec_g = child_pub_hex(priv, G_SEC, inv)
    specs = [
        ("valid-compressed-even", G_SEC, pub_exp(sec_g)),
        ("valid-compressed-odd-negG", NEG_G_SEC,
         pub_exp(child_pub_hex(priv, NEG_G_SEC, inv))),
        ("valid-uncompressed-G", uncomp_g, pub_exp(sec_g)),
        ("len32-truncated", G_SEC[:-1], fail),
        ("len34-trailing", G_SEC + b"\x00", fail),
        ("len0-empty", b"", fail),
        ("prefix04-len33", b"\x04" + gx_b, fail),
        ("prefix06-hybrid", b"\x06" + gx_b, fail),
        ("prefix00-infinity", b"\x00" + gx_b, fail),
        ("prefix05-bad", b"\x05" + gx_b, fail),
        ("x-ge-p", b"\x02" + b"\xff" * 32, fail),
        ("x-eq-p", b"\x02" + P.to_bytes(32, "big"), fail),
        ("noncurve-x", bytes([2]) + noncurve_x.to_bytes(32, "big"), fail),
        ("uncompressed-wrong-y", b"\x04" + gx_b + (gy + 1).to_bytes(32, "big"), fail),
        ("uncompressed-x-ge-p", b"\x04" + b"\xff" * 32 + gy_b, fail),
        ("valid-compressed-odd-published", valid_odd_pub,
         pub_exp(child_pub_hex(priv, valid_odd_pub, inv))),
    ]
    rows = []
    for i, (name, sec, exp) in enumerate(specs):
        rows.append(raw_row(card, f"W3-A10-{i+1:02d}", src, priv.to_bytes(32, "big"),
                            inv, cp_explicit(sec), OP_PUB, exp))
    return rows


# --------------------------------------------------------------------------
# A11 big-endian tweak + leading-zero preservation, deterministic witnesses
# --------------------------------------------------------------------------
def find_invoice(prefix, shared_sec, cond, cap):
    for i in range(cap):
        inv = f"{prefix}-{i}".encode()
        raw = hmac.new(shared_sec, inv, hashlib.sha256).digest()
        if cond(raw):
            return inv
    raise AssertionError(f"witness search exhausted for {prefix} in {cap}")


def card_a11():
    card = "W3-A11"
    src = f"BRC-0042-R005 line 29; BRC-0042-R010 line 35; {P42}"
    fail = {"value": "fail:Invalid"}
    rows = []
    # small fixed scalar inputs with leading zero bytes (big-endian inputs)
    small = [
        (1, G_SEC, b"W3A11-be-1"),
        (2, G_SEC, b"W3A11-be-1"),
        (256, G_SEC, b"W3A11-be-1"),
    ]
    n = 0
    for priv, cpsec, inv in small:
        n += 1
        rows.append(raw_row(card, f"W3-A11-{n:02d}", src, priv.to_bytes(32, "big"),
                            inv, cp_explicit(cpsec), OP_PUB,
                            pub_exp(child_pub_hex(priv, cpsec, inv))))
    # scalar input whose first byte is 0x00 and second is 0xFF
    priv_lz = int.from_bytes(bytes([0, 255]) + bytes(30), "big")
    inv = b"W3A11-lz-input-4"
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, priv_lz.to_bytes(32, "big"),
                        inv, cp_explicit(PUB["R22"]), OP_PUB,
                        pub_exp(child_pub_hex(priv_lz, PUB["R22"], inv))))
    # deterministic leading-zero tweak witnesses (shared secret fixed per search)
    shared_g = G_SEC  # priv=1, cp=G -> shared point is G itself
    inv_lz1 = find_invoice("W3A11-lz1", shared_g, lambda r: r[0] == 0, 100000)
    inv_lz2 = find_invoice("W3A11-lz2", shared_g, lambda r: r[0] == 0 and r[1] == 0, 500000)
    shared_sr = ref.compress(ref.point_mul(K_S11, ref.decompress(PUB["R22"])))
    inv_lz3 = find_invoice(
        "W3A11-lz3", shared_sr,
        lambda r: ((K_S11 + int.from_bytes(r, "big") % N) % N).to_bytes(32, "big")[0] == 0,
        100000)
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, (1).to_bytes(32, "big"),
                        inv_lz1, cp_explicit(G_SEC), OP_PUB,
                        pub_exp(child_pub_hex(1, G_SEC, inv_lz1))))
    exp_priv_lz1 = child_priv_hex(1, G_SEC, inv_lz1)
    assert exp_priv_lz1.startswith("00")
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, (1).to_bytes(32, "big"),
                        inv_lz1, cp_explicit(G_SEC), OP_PRIV, priv_exp(exp_priv_lz1)))
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, (1).to_bytes(32, "big"),
                        inv_lz2, cp_explicit(G_SEC), OP_PUB,
                        pub_exp(child_pub_hex(1, G_SEC, inv_lz2))))
    exp_priv_lz3 = child_priv_hex(K_S11, PUB["R22"], inv_lz3)
    assert exp_priv_lz3.startswith("00")
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, K_S11.to_bytes(32, "big"),
                        inv_lz3, cp_explicit(PUB["R22"]), OP_PRIV, priv_exp(exp_priv_lz3)))
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, K_S11.to_bytes(32, "big"),
                        inv_lz3, cp_explicit(PUB["R22"]), OP_PUB,
                        pub_exp(child_pub_hex(K_S11, PUB["R22"], inv_lz3))))
    # negative shared point (parity byte 0x03 feeds HMAC) and BE neighbours
    inv_neg = b"W3A11-be-neg"
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, (1).to_bytes(32, "big"),
                        inv_neg, cp_explicit(NEG_G_SEC), OP_PUB,
                        pub_exp(child_pub_hex(1, NEG_G_SEC, inv_neg))))
    inv_wrap = b"W3A11-be-wrap"
    n += 1
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, (N - 1).to_bytes(32, "big"),
                        inv_wrap, cp_explicit(G_SEC), OP_PRIV,
                        priv_exp(child_priv_hex(N - 1, G_SEC, inv_wrap))))
    inv_high = b"W3A11-be-high"
    priv_high = 1 << 248
    n += 1
    exp_high = child_priv_hex(priv_high, G_SEC, inv_high)
    rows.append(raw_row(card, f"W3-A11-{n:02d}", src, priv_high.to_bytes(32, "big"),
                        inv_high, cp_explicit(G_SEC), OP_PRIV, priv_exp(exp_high)))
    assert n == 12, n
    return rows


# --------------------------------------------------------------------------
# A12 additive wrap at the private-derivation helper (via derive_child).
# Zero-result branch: not representable through this entry/driver (the tweak
# is not an input field); see registers/A.json. No HMAC preimage search.
# --------------------------------------------------------------------------
def card_a12():
    card = "W3-A12"
    src = (f"BRC-0042-R010 line 35; BRC-0042-R015 line 63; BRC-0042-R013 lines 23-35; {P42}")
    cases = [
        # (priv, cp_sec, invoice, op, wraps?)
        (N - 1, G_SEC, b"W3A12-wrap-1", OP_PRIV, True),
        (N - 1, G_SEC, b"W3A12-wrap-2", OP_PRIV, True),
        (N - 2, G_SEC, b"W3A12-wrap-3", OP_PRIV, True),
        (N - 1, PUB["R22"], b"W3A12-wrap-4", OP_PRIV, True),
        (N - 100, G_SEC, b"W3A12-wrap-5", OP_PRIV, True),
        (1, G_SEC, b"W3A12-nowwrap-1", OP_PRIV, False),
        (2, G_SEC, b"W3A12-nowwrap-2", OP_PRIV, False),
        (N - 1, G_SEC, b"W3A12-wrap-1", OP_PUB, True),
        (1, PUB["R22"], b"W3A12-nowwrap-3", OP_PRIV, False),
        (N - 1, PUB["S11"], b"W3A12-wrap-6", OP_PRIV, True),
    ]
    rows = []
    for i, (priv, cpsec, inv, op, wraps) in enumerate(cases):
        t = tweak_of(priv, cpsec, inv)
        assert ((priv + t) >= N) == wraps, (i, "wrap flag mismatch in oracle")
        derived = (priv + t) % N
        assert derived != 0, (i, "zero-sum invoice selected; pick another label")
        if op is OP_PRIV:
            exp = priv_exp(derived.to_bytes(32, "big").hex())
        else:
            exp = pub_exp(child_pub_hex(priv, cpsec, inv))
        rows.append(raw_row(card, f"W3-A12-{i+1:02d}", src,
                            priv.to_bytes(32, "big"), inv, cp_explicit(cpsec), op, exp))
    return rows


CARDS = {
    "W3-A01": card_a01, "W3-A02": card_a02, "W3-A03": card_a03,
    "W3-A04": card_a04, "W3-A05": card_a05, "W3-A06": card_a06,
    "W3-A07": card_a07, "W3-A08": card_a08, "W3-A09": card_a09,
    "W3-A10": card_a10, "W3-A11": card_a11, "W3-A12": card_a12,
}


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def main():
    all_rows = {}
    global_seen = {}
    dups = 0
    for card, fn in CARDS.items():
        rows = fn()
        assert 8 <= len(rows) <= 16, (card, len(rows))
        ids = [r["id"] for r in rows]
        assert len(set(ids)) == len(ids), card
        whole = {(r["capability"], canon(r["input"])) for r in rows}
        assert len(whole) == len(rows), (card, "duplicate whole-case input in card")
        for r in rows:
            key = (r["capability"], canon(r["input"]), canon(r["expected"]))
            if key in global_seen:
                dups += 1
            global_seen[key] = card
        all_rows[card] = rows
        print(f"{card}: {len(rows)} rows, distinct whole-case inputs {len(whole)}")
    print(f"global exact (capability,input,expected) repeats across cards: {dups}")
    for card, rows in all_rows.items():
        path = HERE / f"{card}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write(json.dumps(r, separators=(",", ":")) + "\n")
    total = sum(len(v) for v in all_rows.values())
    print(f"wrote {total} rows across {len(all_rows)} cards")


if __name__ == "__main__":
    main()
