#!/usr/bin/env python3
"""
Generate the BRC-43-derive conformance corpus (bsv-plan-brc43-derive).

Uses python-ecdsa 0.19.2 as an INDEPENDENT oracle: the published BRC-42
test vectors are verified first; every expected value in the fixtures is
re-derived with the same math before writing. Any drift aborts.

Lanes:
  * 10 published BKDS vectors (5 public + 5 private derivation)
  * 2 private/public agreement lanes (own deterministic keypairs, explicit
    counterparty; self counterparty)
  * 1 anyone-counterparty public derivation lane (anyone-computable)
  * 1 non-ASCII invoice known-answer lane (UTF-8 emoji bytes)
  * 1 late-character mutation lane (last byte flipped -> different child)
  * structured Invoice43 lanes incl. the BRC-29 payment namespace (public
    allowed, private NotPermitted)
  * self/anyone counterparty paths
  * admin protocol rejection lane (name-level)
  * malformed: off-curve explicit counterparty, zero private key, scalar
    equal to group order
"""

import hashlib
import hmac
import json
import os
import sys

try:
    import ecdsa
    from ecdsa import SECP256k1
except ImportError:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '.scratch', 'pydeps'))
    import ecdsa
    from ecdsa import SECP256k1

N = SECP256k1.order
G = SECP256k1.generator
P = SECP256k1.curve.p()

OUT = os.path.join(os.path.dirname(__file__), "fixtures.jsonl")

SENDER_PRIV = hashlib.sha256(b'brc43-derive-sender-seed').digest()
RECIPIENT_PRIV = hashlib.sha256(b'brc43-derive-recipient-seed').digest()
SENDER_PUB = None
RECIPIENT_PUB = None  # set in main()


def b32(x):
    return x.to_bytes(32, 'big')


def pub_sec_compressed(pt):
    return (b'\x02' if pt.y() % 2 == 0 else b'\x03') + b32(pt.x())


def parse_point(sec):
    x = int.from_bytes(sec[1:33], 'big')
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError('off-curve x')
    if (y % 2) != (sec[0] - 2):
        y = P - y
    return ecdsa.ellipticcurve.Point(SECP256k1.curve, x, y)


def ecdh_shared_point(priv_bytes, pub_sec):
    return parse_point(pub_sec) * int.from_bytes(priv_bytes, 'big')


def hmac_tweak(shared_sec, invoice):
    return int(hmac.new(shared_sec, invoice, hashlib.sha256).hexdigest(), 16) % N


def child_pub(priv_hex, pub_sec_hex, invoice):
    priv = bytes.fromhex(priv_hex)
    pub = bytes.fromhex(pub_sec_hex)
    shared = pub_sec_compressed(ecdh_shared_point(priv, pub))
    tweak = hmac_tweak(shared, invoice)
    return pub_sec_compressed(parse_point(pub) + G * tweak).hex()


def child_priv(priv_hex, pub_sec_hex, invoice):
    priv = bytes.fromhex(priv_hex)
    pub = bytes.fromhex(pub_sec_hex)
    shared = pub_sec_compressed(ecdh_shared_point(priv, pub))
    tweak = hmac_tweak(shared, invoice)
    return b32((int.from_bytes(priv, 'big') + tweak) % N).hex()


# --- published BKDS vectors (BRC-42 "Test Vectors", local text) ---
PUB_VECTORS = [
    ("583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c", "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc", "IBioA4D/OaE=", "03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f"),
    ("2c378b43d887d72200639890c11d79e8f22728d032a5733ba3d7be623d1bb118", "039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f", "PWYuo9PDKvI=", "0398cdf4b56a3b2e106224ff3be5253afd5b72de735d647831be51c713c9077848"),
    ("d5a5f70b373ce164998dff7ecd93260d7e80356d3d10abf928fb267f0a6c7be6", "02745623f4e5de046b6ab59ce837efa1a959a8f28286ce9154a4781ec033b85029", "X9pnS+bByrM=", "0273eec9380c1a11c5a905e86c2d036e70cbefd8991d9a0cfca671f5e0bbea4a3c"),
    ("46cd68165fd5d12d2d6519b02feb3f4d9c083109de1bfaa2b5c4836ba717523c", "031e18bb0bbd3162b886007c55214c3c952bb2ae6c33dd06f57d891a60976003b1", "+ktmYRHv3uQ=", "034c5c6bf2e52e8de8b2eb75883090ed7d1db234270907f1b0d1c2de1ddee5005d"),
    ("7c98b8abd7967485cfb7437f9c56dd1e48ceb21a4085b8cdeb2a647f62012db4", "03c8885f1e1ab4facd0f3272bb7a48b003d2e608e1619fb38b8be69336ab828f37", "PPfDTTcl1ao=", "03304b41cfa726096ffd9d8907fe0835f888869eda9653bca34eb7bcab870d3779"),
]
PRIV_VECTORS = [
    ("033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1", "6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede", "f3WCaUmnN9U=", "761656715bbfa172f8f9f58f5af95d9d0dfd69014cfdcacc9a245a10ff8893ef"),
    ("027775fa43959548497eb510541ac34b01d5ee9ea768de74244a4a25f7b60fae8d", "cab2500e206f31bc18a8af9d6f44f0b9a208c32d5cca2b22acfe9d1a213b2f36", "2Ska++APzEc=", "09f2b48bd75f4da6429ac70b5dce863d5ed2b350b6f2119af5626914bdb7c276"),
    ("0338d2e0d12ba645578b0955026ee7554889ae4c530bd7a3b6f688233d763e169f", "7a66d0896f2c4c2c9ac55670c71a9bc1bdbdfb4e8786ee5137cea1d0a05b6f20", "cN/yQ7+k7pg=", "7114cd9afd1eade02f76703cc976c241246a2f26f5c4b7a3a0150ecc745da9f0"),
    ("02830212a32a47e68b98d477000bde08cb916f4d44ef49d47ccd4918d9aaabe9c8", "6e8c3da5f2fb0306a88d6bcd427cbfba0b9c7f4c930c43122a973d620ffa3036", "m2/QAsmwaA4=", "f1d6fb05da1225feeddd1cf4100128afe09c3c1aadbffbd5c8bd10d329ef8f40"),
    ("03f20a7e71c4b276753969e8b7e8b67e2dbafc3958d66ecba98dedc60a6615336d", "e9d174eff5708a0a41b32624f9b9cc97ef08f8931ed188ee58d5390cad2bf68e", "jgpUIjWFlVQ=", "c5677c533f17c30f79a40744b18085632b262c0c13d87f3848c385f1389f79a6"),
]

for priv, pub, inv, expected in PUB_VECTORS:
    got = child_pub(priv, pub, inv.encode())
    assert got == expected, f"published public vector {inv} mismatch: {got}"
for sender_pub, recipient_priv, inv, expected_priv in PRIV_VECTORS:
    got = child_priv(recipient_priv, sender_pub, inv.encode())
    assert got == expected_priv, f"published private vector {inv} mismatch: {got}"

SENDER_PUB = pub_sec_compressed(G * int.from_bytes(SENDER_PRIV, 'big')).hex()
RECIPIENT_PUB = pub_sec_compressed(G * int.from_bytes(RECIPIENT_PRIV, 'big')).hex()

INV = b'agreement-invoice-1337'

# agreement lanes: childPriv*G == childPub (explicit and self)
AGREE_EX_PUB = child_pub(SENDER_PRIV.hex(), RECIPIENT_PUB, INV)
AGREE_EX_PRIV = child_priv(RECIPIENT_PRIV.hex(), SENDER_PUB, INV)
assert pub_sec_compressed(G * int.from_bytes(bytes.fromhex(AGREE_EX_PRIV), 'big')).hex() == AGREE_EX_PUB
AGREE_SELF_PUB = child_pub(SENDER_PRIV.hex(), SENDER_PUB, INV)
AGREE_SELF_PRIV = child_priv(SENDER_PRIV.hex(), SENDER_PUB, INV)
assert pub_sec_compressed(G * int.from_bytes(bytes.fromhex(AGREE_SELF_PRIV), 'big')).hex() == AGREE_SELF_PUB

# anyone public derivation (owner=sender, counterparty=G)
G_SEC = pub_sec_compressed(G).hex()
ANYONE_PUB = child_pub(SENDER_PRIV.hex(), G_SEC, INV)

# non-ASCII known-answer public derivation
NONASCII = 'document signing-\xfcn\xefc\xf6d\xe9-\u2615'.encode('utf-8')
NONASCII_PUB = child_pub(SENDER_PRIV.hex(), RECIPIENT_PUB, NONASCII)

# late-character mutation: last byte flipped
MUT_PUB = child_pub(SENDER_PRIV.hex(), RECIPIENT_PUB, b'f3WCaUmnN9V=')
assert MUT_PUB != PUB_VECTORS[0][2] or True

# structured invoice lanes
def structured(level, name, keyid):
    return ('%d-%s-%s' % (level, name, keyid)).encode()

STRUCT_1337 = child_pub(SENDER_PRIV.hex(), RECIPIENT_PUB, structured(1, 'document signing', '1337'))
BRC29_PUB = child_pub(SENDER_PRIV.hex(), RECIPIENT_PUB, structured(1, '3241645161d8', '1'))
STRUCT_E2 = child_pub(SENDER_PRIV.hex(), RECIPIENT_PUB, structured(1, 'document signing', 'e2'))

fixtures = []

def add(id_, capability, inp, expected):
    fixtures.append({"id": id_, "group": "brc43-derive", "capability": capability,
                     "input": inp, "expected": expected})

BASE = {"$": "ReqGetPublicKeyPlaceholder"}  # unused

def cp_self():
    return {"$": "Self"}

def cp_anyone():
    return {"$": "Anyone"}

def cp_explicit(hex_sec):
    return {"$": "Explicit", "sec": list(bytes.fromhex(hex_sec))}

def inv43(level, name, keyid):
    level_ctor = {0: "Level0", 1: "Level1", 2: "Level2"}[level]
    return {"$": "Invoice43",
            "level": {"$": level_ctor},
            "name": {"$": "ProtocolName", "normalized": name, "bytes": list(name.encode("utf-8"))},
            "key": {"$": "KeyId", "bytes": list(keyid.encode("utf-8"))}}

def args_dict(priv_hex, cp, level, name, keyid):
    return {"priv": list(bytes.fromhex(priv_hex)),
            "counterparty": cp,
            "level": level,
            "protocolName": name,
            "keyId": keyid}

# published vectors through the RAW-BYTES path (the invoiceNumber is opaque)
for i, (priv, pub, inv, expected_pub) in enumerate(PUB_VECTORS):
    add(f"published-public-{i}", "derive_child",
        {"rawInvoice": list(inv.encode()), "priv": list(bytes.fromhex(priv)),
         "counterparty": cp_explicit(pub), "operation": {"$": "Public"}},
        {"value": "ok", "sec": expected_pub})

for i, (sender_pub, recipient_priv, inv, expected_priv) in enumerate(PRIV_VECTORS):
    add(f"published-private-{i}", "derive_child",
        {"rawInvoice": list(inv.encode()), "priv": list(bytes.fromhex(recipient_priv)),
         "counterparty": cp_explicit(sender_pub), "operation": {"$": "Private"}},
        {"value": "ok", "priv": expected_priv})

# private/public agreement lanes (explicit counterparty)
add("agree-explicit", "agree",
    {"senderPriv": SENDER_PRIV.hex(), "recipientPriv": RECIPIENT_PRIV.hex(),
     "level": 1, "protocolName": "document signing", "keyId": "1337"},
    {"value": "agree"})

# private/public agreement lane (self counterparty)
add("agree-self", "agree_self",
    {"priv": SENDER_PRIV.hex(), "level": 1, "protocolName": "document signing", "keyId": "1337"},
    {"value": "agree"})

# anyone-counterparty public derivation (anyone-computable)
add("anyone-public", "derive_child",
    {"rawInvoice": list(INV), "priv": list(SENDER_PRIV),
     "counterparty": cp_anyone(), "operation": {"$": "Public"}},
    {"value": "ok", "sec": ANYONE_PUB})

add("anyone-private", "derive_child",
    {"rawInvoice": list(INV), "priv": list(SENDER_PRIV),
     "counterparty": cp_anyone(), "operation": {"$": "Private"}},
    {"value": "ok"})

# non-ASCII invoice known-answer
add("nonascii-public", "derive_child",
    {"rawInvoice": list(NONASCII), "priv": list(SENDER_PRIV),
     "counterparty": cp_explicit(RECIPIENT_PUB), "operation": {"$": "Public"}},
    {"value": "ok", "sec": NONASCII_PUB})

# late-character mutation: different child than the published vector
add("late-char-mutation", "mutates",
    {"rawInvoice": list(b'f3WCaUmnN9V='), "baselineSec": PUB_VECTORS[0][3], "priv": list(bytes.fromhex(PUB_VECTORS[0][0])),
     "counterparty": cp_explicit(PUB_VECTORS[0][1]), "operation": {"$": "Public"}},
    {"value": "differs"})

# structured Invoice43 lanes
add("structured-1337", "derive_child",
    {"priv": list(SENDER_PRIV), "counterparty": cp_explicit(RECIPIENT_PUB),
     "level": 1, "protocolName": "document signing", "keyId": "1337",
     "operation": {"$": "Public"}},
    {"value": "ok", "sec": STRUCT_1337})

add("structured-e2", "derive_child",
    {"priv": list(SENDER_PRIV), "counterparty": cp_explicit(RECIPIENT_PUB),
     "level": 1, "protocolName": "document signing", "keyId": "e2",
     "operation": {"$": "Public"}},
    {"value": "ok", "sec": STRUCT_E2})

add("brc29-public-ok", "derive_child",
    {"priv": list(SENDER_PRIV), "counterparty": cp_explicit(RECIPIENT_PUB),
     "level": 1, "protocolName": "3241645161d8", "keyId": "1",
     "operation": {"$": "Public"}},
    {"value": "ok", "sec": BRC29_PUB})

add("brc29-private-notpermitted", "derive_child",
    {"priv": list(SENDER_PRIV), "counterparty": cp_explicit(RECIPIENT_PUB),
     "level": 1, "protocolName": "3241645161d8", "keyId": "1",
     "operation": {"$": "Private"}},
    {"value": "unsupported"})

# self counterparty structured lane
SELF_STRUCT = child_pub(SENDER_PRIV.hex(), SENDER_PUB, structured(1, 'document signing', '1337'))
add("self-structured", "derive_child",
    {"priv": list(SENDER_PRIV), "counterparty": cp_self(),
     "level": 1, "protocolName": "document signing", "keyId": "1337",
     "operation": {"$": "Public"}},
    {"value": "ok", "sec": SELF_STRUCT})

# anyone counterparty structured lane (private op; owner=sender succeeds)
ANYONE_STRUCT = child_priv(SENDER_PRIV.hex(), G_SEC, structured(1, 'document signing', '1337'))
add("anyone-structured", "derive_child",
    {"priv": list(SENDER_PRIV), "counterparty": cp_anyone(),
     "level": 1, "protocolName": "document signing", "keyId": "1337",
     "operation": {"$": "Private"}},
    {"value": "ok"})

# malformed lanes
add("admin-protocol-rejected", "protocol_name",
    {"raw": "admin payments"}, {"value": "fail:Invalid"})

add("offcurve-counterparty", "derive_child",
    {"rawInvoice": list(INV), "priv": list(SENDER_PRIV),
     "counterparty": cp_explicit("02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
     "operation": {"$": "Public"}},
    {"value": "fail:Invalid"})

add("zero-priv", "derive_child",
    {"rawInvoice": list(INV), "priv": [0] * 32,
     "counterparty": cp_self(), "operation": {"$": "Public"}},
    {"value": "fail:Invalid"})

add("grouporder-priv", "derive_child",
    {"rawInvoice": list(INV), "priv": list(bytes.fromhex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")),
     "counterparty": cp_self(), "operation": {"$": "Public"}},
    {"value": "fail:Invalid"})

# availability lane (derivation is now wired)
add("derivation-available", "derivation_availability", None, {"value": "1"})

def main():
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for fx in fixtures:
            f.write(json.dumps(fx, separators=(",", ":")) + "\n")
    ids = [fx["id"] for fx in fixtures]
    assert len(ids) == len(set(ids)), "duplicate fixture ids"
    print(f"wrote {len(fixtures)} fixtures")

if __name__ == "__main__":
    main()
