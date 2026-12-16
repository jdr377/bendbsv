#!/usr/bin/env python3
"""Independent BRC-29 / BRC-42 derivation oracle for N21.

Derived from the pinned prose only:
  * ReferenceRepos/BRCs/payments/0029.md (sha256 8339e106..., lines 34-45,
    49-54, 64-74, 119-121, 145-147)
  * ReferenceRepos/BRCs/key-derivation/0042.md (lines 19-55: ECDH shared
    point -> HMAC-SHA256 keyed by the compressed shared point over the
    UTF-8 invoice -> big-endian scalar -> add tweak*G / add tweak mod N)

Pure Python on purpose: no Bend artifact, no wallet code, no crypto library
is imported, so agreement with the implementation is not circular. The
secp256k1 arithmetic below is textbook affine arithmetic.

Self-checks (exit 1 on any failure):
  1. All ten published BRC-42 test vectors (5 private + 5 public).
  2. The Wave-6 G06 executed expectations for prefix "w6-g-r\u00e9\u00e7u-\u2603"
     (conformance/core-wave-6/G/consumer_vectors.json: child0_priv,
     child0_pub, child1_pub, lock0, lock1). That file is an executed
     implementation record, so a match is an independent cross-check of
     the exact "<prefix> <suffix>" UTF-8 invoice.

Usage: python brc29_utf8_oracle.py [--write vectors.json]
"""

import hashlib
import hmac
import json
import sys

# ---------------------------------------------------------------- secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


def inv(a):
    return pow(a, P - 2, P)


def pt_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = 3 * x1 * x1 * inv(2 * y1) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def pt_mul(k, p):
    k %= N
    r = None
    while k:
        if k & 1:
            r = pt_add(r, p)
        p = pt_add(p, p)
        k >>= 1
    return r


def sec_encode(p):
    x, y = p
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def sec_decode(b):
    if len(b) != 33 or b[0] not in (2, 3):
        raise ValueError("not a compressed SEC point")
    x = int.from_bytes(b[1:], "big")
    if x >= P:
        raise ValueError("x outside field")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("not on curve")
    if (y & 1) != (b[0] & 1):
        y = P - y
    return (x, y)


# ---------------------------------------------------------------- BRC-42
def brc42_tweak(priv, counterparty_pub, invoice):
    """shared = priv * counterparty; tweak = HMAC-SHA256(compressed(shared),
    invoice_utf8) as a big-endian scalar mod N (BRC-42 lines 27-29, 43-45)."""
    shared = pt_mul(priv, counterparty_pub)
    if shared is None:
        raise ValueError("shared point at infinity")
    digest = hmac.new(sec_encode(shared), invoice, hashlib.sha256).digest()
    return int.from_bytes(digest, "big") % N


def brc42_child_private(priv, counterparty_pub, invoice):
    return (priv + brc42_tweak(priv, counterparty_pub, invoice)) % N


def brc42_child_public(priv, counterparty_pub, invoice):
    tweak = brc42_tweak(priv, counterparty_pub, invoice)
    return pt_add(counterparty_pub, pt_mul(tweak, G))


# ---------------------------------------------------------------- BRC-29
def brc29_invoice(prefix, suffix):
    """BRC-29 lines 34-45: "2-3241645161d8-<prefix> <suffix>" as UTF-8."""
    return ("2-3241645161d8-" + prefix + " " + suffix).encode("utf-8")


def brc29_key_id(prefix, suffix):
    """BRC-29 lines 49-54/121: the key ID is exactly "<prefix> <suffix>"."""
    return (prefix + " " + suffix).encode("utf-8")


def hash160(b):
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def p2pkh_script(pub_sec):
    return bytes([0x76, 0xA9, 0x14]) + hash160(pub_sec) + bytes([0x88, 0xAC])


def brc29_recipient_view(receiver_priv, sender_pub_sec, prefix, suffix):
    """The receiving wallet: child = (receiver_priv + tweak) mod N (BRC-42
    lines 50-55; BRC-29 line 147 checks the derived P2PKH script)."""
    inv_bytes = brc29_invoice(prefix, suffix)
    child_priv = brc42_child_private(receiver_priv, sec_decode(sender_pub_sec), inv_bytes)
    child_pub = sec_encode(pt_mul(child_priv, G))
    return {
        "key_id_utf8_hex": brc29_key_id(prefix, suffix).hex(),
        "invoice_utf8_hex": inv_bytes.hex(),
        "child_priv_hex": child_priv.to_bytes(32, "big").hex(),
        "child_pub_hex": child_pub.hex(),
        "p2pkh_script_hex": p2pkh_script(child_pub).hex(),
    }


# ---------------------------------------------------------------- self-checks
BRC42_PRIVATE_VECTORS = [
    ("033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1",
     "6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede",
     "f3WCaUmnN9U=",
     "761656715bbfa172f8f9f58f5af95d9d0dfd69014cfdcacc9a245a10ff8893ef"),
    ("027775fa43959548497eb510541ac34b01d5ee9ea768de74244a4a25f7b60fae8d",
     "cab2500e206f31bc18a8af9d6f44f0b9a208c32d5cca2b22acfe9d1a213b2f36",
     "2Ska++APzEc=",
     "09f2b48bd75f4da6429ac70b5dce863d5ed2b350b6f2119af5626914bdb7c276"),
    ("0338d2e0d12ba645578b0955026ee7554889ae4c530bd7a3b6f688233d763e169f",
     "7a66d0896f2c4c2c9ac55670c71a9bc1bdbdfb4e8786ee5137cea1d0a05b6f20",
     "cN/yQ7+k7pg=",
     "7114cd9afd1eade02f76703cc976c241246a2f26f5c4b7a3a0150ecc745da9f0"),
    ("02830212a32a47e68b98d477000bde08cb916f4d44ef49d47ccd4918d9aaabe9c8",
     "6e8c3da5f2fb0306a88d6bcd427cbfba0b9c7f4c930c43122a973d620ffa3036",
     "m2/QAsmwaA4=",
     "f1d6fb05da1225feeddd1cf4100128afe09c3c1aadbffbd5c8bd10d329ef8f40"),
    ("03f20a7e71c4b276753969e8b7e8b67e2dbafc3958d66ecba98dedc60a6615336d",
     "e9d174eff5708a0a41b32624f9b9cc97ef08f8931ed188ee58d5390cad2bf68e",
     "jgpUIjWFlVQ=",
     "c5677c533f17c30f79a40744b18085632b262c0c13d87f3848c385f1389f79a6"),
]

BRC42_PUBLIC_VECTORS = [
    ("583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c",
     "02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc",
     "IBioA4D/OaE=",
     "03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f"),
    ("2c378b43d887d72200639890c11d79e8f22728d032a5733ba3d7be623d1bb118",
     "039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f",
     "PWYuo9PDKvI=",
     "0398cdf4b56a3b2e106224ff3be5253afd5b72de735d647831be51c713c9077848"),
    ("d5a5f70b373ce164998dff7ecd93260d7e80356d3d10abf928fb267f0a6c7be6",
     "02745623f4e5de046b6ab59ce837efa1a959a8f28286ce9154a4781ec033b85029",
     "X9pnS+bByrM=",
     "0273eec9380c1a11c5a905e86c2d036e70cbefd8991d9a0cfca671f5e0bbea4a3c"),
    ("46cd68165fd5d12d2d6519b02feb3f4d9c083109de1bfaa2b5c4836ba717523c",
     "031e18bb0bbd3162b886007c55214c3c952bb2ae6c33dd06f57d891a60976003b1",
     "+ktmYRHv3uQ=",
     "034c5c6bf2e52e8de8b2eb75883090ed7d1db234270907f1b0d1c2de1ddee5005d"),
    ("7c98b8abd7967485cfb7437f9c56dd1e48ceb21a4085b8cdeb2a647f62012db4",
     "03c8885f1e1ab4facd0f3272bb7a48b003d2e608e1619fb38b8be69336ab828f37",
     "PPfDTTcl1ao=",
     "03304b41cfa726096ffd9d8907fe0835f888869eda9653bca34eb7bcab870d3779"),
]


def check_brc42():
    failures = []
    for i, (sender_pub, recipient_priv, invoice, want) in enumerate(BRC42_PRIVATE_VECTORS):
        got = brc42_child_private(int(recipient_priv, 16), sec_decode(bytes.fromhex(sender_pub)),
                                  invoice.encode("utf-8"))
        if got.to_bytes(32, "big").hex() != want:
            failures.append(f"BRC-42 private vector {i + 1}")
    for i, (sender_priv, recipient_pub, invoice, want) in enumerate(BRC42_PUBLIC_VECTORS):
        got = sec_encode(brc42_child_public(int(sender_priv, 16), sec_decode(bytes.fromhex(recipient_pub)),
                                            invoice.encode("utf-8"))).hex()
        if got != want:
            failures.append(f"BRC-42 public vector {i + 1}")
    return failures


def check_g06():
    """Executed Wave-6 G06 values must match this independent computation."""
    here = __import__("pathlib").Path(__file__).resolve()
    g06 = here.parents[2] / "core-wave-6" / "G" / "consumer_vectors.json"
    v = json.loads(g06.read_text(encoding="utf-8"))
    failures = []
    for suffix, key in ((v["suffix0"], "child0"), (v["suffix1"], "child1")):
        got = brc29_recipient_view(int(v["receiver_priv"], 16), bytes.fromhex(v["sender_pub"]),
                                  v["prefix"], suffix)
        if key + "_priv" in v and got["child_priv_hex"] != v[key + "_priv"]:
            failures.append(f"G06 {key}_priv")
        if got["child_pub_hex"] != v[key + "_pub"]:
            failures.append(f"G06 {key}_pub")
        if got["p2pkh_script_hex"] != v["lock" + suffix[-1]]:
            failures.append(f"G06 lock{suffix[-1]}")
    return failures


# ---------------------------------------------------------------- N21 vectors
SENDER_PUB_G06 = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
RECEIVER_PRIV_G06 = "22" * 32
SENDER_PRIV_N21 = hashlib.sha256(b"bendbsv-n21-sender").digest()
RECEIVER_PRIV_N21 = hashlib.sha256(b"bendbsv-n21-receiver").digest()


def sender_pub_of(priv):
    return sec_encode(pt_mul(int.from_bytes(priv, "big"), G))


CASES = [
    ("n21-g06-unicode-suffix0", "w6-g-r\u00e9\u00e7u-\u2603", "out-0", SENDER_PUB_G06, RECEIVER_PRIV_G06,
     "executed G06 vector (consumer_vectors.json); non-Base64, non-ASCII, BMP"),
    ("n21-g06-unicode-suffix1", "w6-g-r\u00e9\u00e7u-\u2603", "out-1", SENDER_PUB_G06, RECEIVER_PRIV_G06,
     "same payment prefix, distinct suffix -> distinct key (BRC-29:30)"),
    ("n21-ascii-nonb64", "inv-brc29-restart", "out-0", None, RECEIVER_PRIV_N21,
     "hyphen/digit text, not Base64"),
    ("n21-b64-looking-literal", "dGVzdA==", "QQ==", None, RECEIVER_PRIV_N21,
     "Base64-looking text used literally (BRC-29:121)"),
    ("n21-b64-decoded-different-key", "test", "A", None, RECEIVER_PRIV_N21,
     "the decoded bytes of the previous case; must NOT match n21-b64-looking-literal"),
    ("n21-cjk", "\u652f\u4ed8-\u524d\u7f00", "\u8f93\u51fa-0", None, RECEIVER_PRIV_N21,
     "3-byte UTF-8 sequences"),
    ("n21-astral", "pay-\U0001F680-1", "out-\U0001F680", None, RECEIVER_PRIV_N21,
     "non-BMP code point (4-byte UTF-8)"),
    ("n21-nfc", "caf\u00e9-one", "s\u00f8rt-0", None, RECEIVER_PRIV_N21,
     "NFC composed text"),
    ("n21-nfd", "cafe\u0301-one", "s\u00f8rt-0", None, RECEIVER_PRIV_N21,
     "NFD decomposed text: same user-visible word, distinct bytes and key"),
    ("n21-tab", "a\tb-pay", "out-0", None, RECEIVER_PRIV_N21,
     "TAB is legal in the derivation text (G02-06 accepted)"),
    ("n21-space-split-collision-1", "a b", "c", None, RECEIVER_PRIV_N21,
     "key ID 'a b c'"),
    ("n21-space-split-collision-2", "a", "b c", None, RECEIVER_PRIV_N21,
     "same key ID 'a b c' as collision-1: the prefix/suffix split is not injective"),
    ("n21-boundary-800", "p" * 700, "s" * 99, None, RECEIVER_PRIV_N21,
     "combined key ID exactly 800 UTF-8 bytes: interface boundary accepts"),
    ("n21-boundary-801", "p" * 700, "s" * 100, None, RECEIVER_PRIV_N21,
     "combined 801 bytes: interface boundary must reject (ERR_INVALID_ARGS)"),
    ("n21-empty-prefix", "", "out-0", None, RECEIVER_PRIV_N21,
     "empty prefix: interface boundary must reject (ERR_INVALID_ARGS)"),
]

VALIDATION = {
    "n21-g06-unicode-suffix0": "ok", "n21-g06-unicode-suffix1": "ok",
    "n21-ascii-nonb64": "ok", "n21-b64-looking-literal": "ok",
    "n21-b64-decoded-different-key": "ok", "n21-cjk": "ok", "n21-astral": "ok",
    "n21-nfc": "ok", "n21-nfd": "ok", "n21-tab": "ok",
    "n21-space-split-collision-1": "ok", "n21-space-split-collision-2": "ok",
    "n21-boundary-800": "ok", "n21-boundary-801": "fail:Invalid",
    "n21-empty-prefix": "fail:Invalid",
}


def priv_bytes(v):
    return bytes.fromhex(v) if isinstance(v, str) else v


def build_vectors():
    out = []
    for cid, prefix, suffix, sender_pub, receiver_priv, note in CASES:
        receiver_priv = priv_bytes(receiver_priv)
        spub = sender_pub_of(SENDER_PRIV_N21) if sender_pub is None else bytes.fromhex(sender_pub)
        view = brc29_recipient_view(int.from_bytes(receiver_priv, "big"),
                                   spub, prefix, suffix)
        out.append({
            "id": cid,
            "prefix": prefix,
            "suffix": suffix,
            "prefix_utf8_len": len(prefix.encode("utf-8")),
            "suffix_utf8_len": len(suffix.encode("utf-8")),
            "key_id_utf8_len": len(brc29_key_id(prefix, suffix)),
            "sender_pub_hex": spub.hex(),
            "receiver_priv_hex": receiver_priv.hex(),
            "expected_interface_validation": VALIDATION[cid],
            **view,
            "note": note,
        })
    return out


def main(argv):
    failures = check_brc42() + check_g06()
    if failures:
        print("FAIL " + ", ".join(failures))
        return 1
    print("PASS brc42-published-vectors (10)")
    print("PASS g06-executed-unicode-vector")
    vectors = build_vectors()
    dup = [v["id"] for v in vectors if [w["id"] for w in vectors].count(v["id"]) > 1]
    if dup:
        print(f"FAIL duplicate ids {dup}")
        return 1
    # Distinct byte sequences must derive distinct child keys, except the
    # documented space-split collision pair.
    by_id = {v["id"]: v for v in vectors}
    if by_id["n21-b64-looking-literal"]["child_pub_hex"] == by_id["n21-b64-decoded-different-key"]["child_pub_hex"]:
        print("FAIL base64 literal and decoded text derive the same key")
        return 1
    if by_id["n21-nfc"]["child_pub_hex"] == by_id["n21-nfd"]["child_pub_hex"]:
        print("FAIL NFC and NFD derive the same key")
        return 1
    if by_id["n21-space-split-collision-1"]["child_pub_hex"] != by_id["n21-space-split-collision-2"]["child_pub_hex"]:
        print("FAIL space-split collision pair does not collide")
        return 1
    print(f"PASS {len(vectors)} brc29 vectors (independent derivation bytes)")
    if "--write" in argv:
        path = argv[argv.index("--write") + 1]
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"oracle": "brc29_utf8_oracle.py", "source_pins": {
                "BRC-29": "8339e10622f1529d9215e6af85dcd2babd29784f4fcdfc46578c8fc3fa17cf6b",
                "BRC-42": "derivation prose only (invoice = exact UTF-8)",
            }, "vectors": vectors}, f, indent=1, ensure_ascii=True)
            f.write("\n")
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
