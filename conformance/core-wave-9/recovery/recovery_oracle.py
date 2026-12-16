#!/usr/bin/env python3
"""Independent BRC-140 / BRC-157 oracle for Ember Sweep 9 N24/N25.

Pure Python: BigInt prime-field arithmetic, hmac/hashlib, BIP-39 and BIP-32.
It does not import, translate or shell out to any Bend module.  The English
wordlist is pinned *data* (bip39_english.txt) - the standard BIP-39 list as
embedded in the repository - and is validated by anchors in --selftest.

Pins (raw SHA-256 verified against planning/brc-coverage.json):
  BRC-140 ReferenceRepos/BRCs/key-derivation/0140.md
          bc0140ee806eeeab5052f29c6b7ceaa9e26279d255dbdb685dde140d1831b9f8
  BRC-157 ReferenceRepos/BRCs/key-derivation/0157.md
          72a519f7df9428f5ebc68a689478d28435659a90474c5c6be967ce1e13f6715c

Usage:
  python recovery_oracle.py --selftest
  python recovery_oracle.py --emit     # rewrite n24_vectors.jsonl / n25_vectors.jsonl
  python recovery_oracle.py --check    # recompute and compare the tracked JSONL

Everything here is deterministic public test material.  The tapes are
sha256-derived and MUST NOT be used for real backups.
"""

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORDLIST_PATH = HERE / "bip39_english.txt"
N24_PATH = HERE / "n24_vectors.jsonl"
N25_PATH = HERE / "n25_vectors.jsonl"

# secp256k1 field prime and group order (BRC-140 Field note: p is the
# coordinate-field prime, not the group order).
P = (1 << 256) - (1 << 32) - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------

def b58encode(n):
    if n == 0:
        return "1"
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return out


def b58decode(s):
    if not s:
        raise ValueError("empty")
    n = 0
    for ch in s:
        if ch not in B58:
            raise ValueError("charset")
        n = n * 58 + B58.index(ch)
    if b58encode(n) != s:          # canonical: no leading-1 padding
        raise ValueError("noncanonical")
    return n


def be(n, width=32):
    return n.to_bytes(width, "big")


def h160(data):
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def b58check(payload):
    return b58encode(int.from_bytes(payload + hash256(payload)[:4], "big"))


# ---------------------------------------------------------------------------
# secp256k1 public key (needed for the integrity tag and BIP-32 fingerprints)
# ---------------------------------------------------------------------------

def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        lam = 3 * x1 * x1 % P * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _point_mul(k):
    result, addend = None, (GX, GY)
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def pubkey_compressed(k):
    if not 1 <= k < N:
        raise ValueError("scalar out of range")
    x, y = _point_mul(k)
    return bytes([2 + (y & 1)]) + be(x)


def integrity_tag(key_bytes):
    """BRC-140 Integrity tag: hex(HASH160(compressed pubkey))[0:8]."""
    scalar = int.from_bytes(key_bytes, "big")
    return h160(pubkey_compressed(scalar))[:4].hex()


# ---------------------------------------------------------------------------
# BRC-140: Shamir over F_p with HMAC-SHA512 coordinates
# ---------------------------------------------------------------------------

def fe(bs):
    """32-byte big-endian word reduced once mod p (bytes < 2^256 < 2p)."""
    v = int.from_bytes(bs, "big")
    return v - P if v >= P else v


def hmac_x(seed, index, attempt, block):
    """x = HMAC-SHA-512(seed, [i, attempt, r0..r31]) mod p (0140.md:57-59).

    [i, attempt] are one byte each in the pinned counter; the local profile
    bounds m <= 256 so i stays in 0..255.
    """
    msg = bytes([index, attempt]) + bytes(block)
    return int.from_bytes(hmac.new(bytes(seed), msg, hashlib.sha512).digest(), "big") % P


def lagrange(points, at):
    """Evaluate the unique polynomial through `points` at `at` over F_p."""
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = num * (at - xj) % P
            den = den * (xi - xj) % P
        total = (total + yi * num * pow(den, P - 2, P)) % P
    return total


class Brc140Error(Exception):
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


def split140(key, n, m, seed, blocks, cap=256):
    """BRC-140 dealer. Returns (shares, blocks_consumed).

    Consumes n-1 defining pairs first, then one block per x attempt
    (up to 5 per share), matching the documented tape contract.
    """
    k = int.from_bytes(key, "big")
    if not (2 <= n and 2 <= m and n <= m):
        raise Brc140Error("InvalidThreshold")
    if m > cap:
        raise Brc140Error("ShareResourceLimit")
    if len(key) != 32 or not 1 <= k < N:
        raise Brc140Error("InvalidSecret")
    if len(seed) != 64:
        raise Brc140Error("InvalidRandomness")
    tag = integrity_tag(key)
    pos = 0

    def take():
        nonlocal pos
        if pos >= len(blocks):
            raise Brc140Error("InvalidRandomness")
        b = blocks[pos]
        pos += 1
        if len(b) != 32:
            raise Brc140Error("InvalidRandomness")
        return b

    points = [(0, k)]
    for _ in range(n - 1):
        x = fe(take())
        y = fe(take())
        if x == 0 or any(x == px for px, _ in points):
            raise Brc140Error("InvalidRandomness")
        points.append((x, y))

    shares = []
    for i in range(m):
        for attempt in range(5):
            x = hmac_x(seed, i, attempt, take())
            if x != 0 and all(x != px for px, _ in points):
                break
        else:
            raise Brc140Error("AttemptsExhausted")
        y = lagrange(points, x)
        points.append((x, y))
        shares.append(f"{b58encode(x)}.{b58encode(y)}.{n}.{tag}")
    return shares, pos


def parse_share(text, full=True):
    """Parse one backup share.

    full=False stops at the four-field/threshold/tag envelope check (the
    parser obligations of 0140.md:99); full=True also enforces canonical
    Base58 and x,y < p (the local strict decoder).
    """
    fields = text.split(".")
    if len(fields) != 4:
        raise Brc140Error("InvalidShare")
    xs, ys, nth, tag = fields
    if not xs or not ys or not nth or not tag:
        raise Brc140Error("InvalidShare")
    if not (len(tag) == 8 and all(c in "0123456789abcdef" for c in tag)):
        raise Brc140Error("InvalidShare")
    if not nth.isdigit() or nth[0] == "0" or int(nth) < 2:
        raise Brc140Error("InvalidShare")
    if not full:
        return None, None, int(nth), tag
    x = b58decode(xs)
    y = b58decode(ys)
    if x >= P or y >= P:
        raise Brc140Error("InvalidShare")
    return x, y, int(nth), tag


def reconstruct140(shares, profile="bend"):
    """Reconstruct a key.

    profile="bend" mirrors the all-supplied checks of the current code
    (every share decoded, common threshold/tag, all x distinct).
    profile="pin" applies 0140.md:101-114 literally: the set-level
    threshold/integrity equality (line 99) plus the first-n used shares for
    duplicate and interpolation checks; surplus shares are not decoded.
    """
    if not shares:
        raise Brc140Error("TooFewShares")
    parsed = []
    if profile == "pin":
        # Line 99 parser check over the whole supplied set.
        env = [parse_share(s, full=False) for s in shares]
        nth, tag = env[0][2], env[0][3]
        for _, _, t, g in env[1:]:
            if t != nth or g != tag:
                raise Brc140Error("MixedShares")
        n = nth
        if len(shares) < n:
            raise Brc140Error("TooFewShares")
        used = [parse_share(s) for s in shares[:n]]
        points = [(x, y) for x, y, _, _ in used]
        if len({x for x, _ in points}) != len(points) or 0 in {x for x, _ in points}:
            raise Brc140Error("RepeatedCoordinate")
    else:
        n, tag, points = None, None, []
        # Room: first share + at most 255 more (recovery.bend:1055-1060,
        # 1044-1053). The 257th supplied share is never decoded.
        for s in shares[:256]:
            x, y, t, g = parse_share(s)
            if n is None:
                n, tag = t, g
            elif t != n or g != tag:
                raise Brc140Error("MixedShares")
            if x == 0 or any(x == px for px, _ in points):
                raise Brc140Error("RepeatedCoordinate")
            points.append((x, y))
        if len(shares) > 256:
            raise Brc140Error("ShareResourceLimit")
        if len(points) < n:
            raise Brc140Error("TooFewShares")
        points = points[:n]
    k = lagrange(points, 0)
    key = be(k)
    if integrity_tag(key) != tag:
        raise Brc140Error("WrongIntegrity")
    return key


# ---------------------------------------------------------------------------
# BIP-39
# ---------------------------------------------------------------------------

def load_wordlist():
    return WORDLIST_PATH.read_text(encoding="ascii").split()


def entropy_to_words(entropy, wordlist):
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy length")
    cs = len(entropy) * 8 // 32
    bits = int.from_bytes(entropy, "big") << cs
    bits |= hashlib.sha256(entropy).digest()[0] >> (8 - cs)
    total = len(entropy) * 8 + cs
    return [wordlist[(bits >> (total - 11 * (i + 1))) & 2047] for i in range(total // 11)]


def words_to_entropy(words, wordlist):
    """BIP-39 decode; reason names match the Bend HdError constructors."""
    if len(words) not in (12, 15, 18, 21, 24):
        raise Brc140Error("WrongWordCount")
    if any(w not in wordlist for w in words):
        raise Brc140Error("UnknownWord")
    bits = 0
    for w in words:
        bits = (bits << 11) | wordlist.index(w)
    total = len(words) * 11
    ent_bits = total * 32 // 33
    cs = total - ent_bits
    entropy = (bits >> cs).to_bytes(ent_bits // 8, "big")
    want = hashlib.sha256(entropy).digest()[0] >> (8 - cs)
    if bits & ((1 << cs) - 1) != want:
        raise Brc140Error("BadChecksum")
    return entropy


# ---------------------------------------------------------------------------
# BRC-157 entropy decisions and recovery
# ---------------------------------------------------------------------------

def entropy_decision(bs):
    """BRC-157:55-57 order: length, octets, non-zero, scalar range.

    Shorter entropies are left-padded to 32 bytes; any value below 2^224 is
    automatically < n, so only the 32-byte case can exceed the group order.
    """
    if len(bs) not in (16, 20, 24, 28, 32):
        return "EntropyLength"
    if any(b > 255 for b in bs):
        return "EntropyByte"
    if not any(bs):
        return "EntropyZero"
    if len(bs) == 32 and int.from_bytes(bs, "big") >= N:
        return "EntropyScalarRange"
    return "EntropyOk"


def padded(key_trimmed):
    return b"\x00" * (32 - len(key_trimmed)) + key_trimmed


def import_mnemonic(words, wordlist):
    entropy = words_to_entropy(words, wordlist)
    verdict = entropy_decision(entropy)
    if verdict != "EntropyOk":
        raise Brc140Error(verdict)
    return {"entropy": entropy.hex(), "key": padded(entropy).hex()}


def fallback_width(key32):
    zeros = len(key32) - len(key32.lstrip(b"\x00"))
    if zeros >= 16:
        return 16
    if zeros >= 12:
        return 20
    if zeros >= 8:
        return 24
    if zeros >= 4:
        return 28
    return 32


def recover_entropy(tag, key, width):
    """Returns (trimmed entropy bytes, 32-byte key).  Raises Brc140Error."""
    if len(key) != 32:
        raise Brc140Error("EntropyLength")
    verdict = entropy_decision(key)
    if verdict != "EntropyOk":
        raise Brc140Error(verdict)
    if not (len(tag) == 8 and all(c in "0123456789abcdef" for c in tag)):
        raise Brc140Error("InvalidIntegrityTag")
    if integrity_tag(key) != tag:
        raise Brc140Error("IntegrityMismatch")
    w = fallback_width(key) if width is None else width
    if w not in (16, 20, 24, 28, 32):
        raise Brc140Error("InvalidEntropyWidth")
    drop = 32 - w
    if key[:drop] != b"\x00" * drop:
        raise Brc140Error("InvalidEntropyWidth")
    return key[drop:], key


def recover_mnemonic(tag, key, width, wordlist):
    entropy, _ = recover_entropy(tag, key, width)
    return entropy_to_words(entropy, wordlist)


# ---------------------------------------------------------------------------
# BIP-32 / BRC-157 root key
# ---------------------------------------------------------------------------

def bip32_master(seed):
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(i[:32], "big"), i[32:]
    if not 1 <= k < N:
        raise ValueError("invalid master")
    return k, c


def bip32_child(k, c, index):
    data = (b"\x00" + be(k) if index >= 1 << 31 else pubkey_compressed(k)) + index.to_bytes(4, "big")
    i = hmac.new(c, data, hashlib.sha512).digest()
    child = (int.from_bytes(i[:32], "big") + k) % N
    if child == 0:
        raise ValueError("invalid child")
    return child, i[32:]


def bip32_xprv(k, c, depth, parent_fp, child_number):
    payload = (bytes.fromhex("0488ade4") + bytes([depth]) + parent_fp
               + child_number.to_bytes(4, "big") + c + b"\x00" + be(k))
    return b58check(payload)


def derive_path(seed, indices):
    """BIP-32 private derivation along `indices`; returns (key, chain, depth, fp, child)."""
    k, c = bip32_master(seed)
    depth, fp, child = 0, b"\x00\x00\x00\x00", 0
    for index in indices:
        fp, child = h160(pubkey_compressed(k))[:4], index
        k, c = bip32_child(k, c, index)
        depth += 1
    return k, c, depth, fp, child


def derive_root(seed):
    """BRC-157 Root key derivation: BIP-32 m/0'/0' (0157.md:86-99)."""
    k, c, depth, fp, child = derive_path(seed, (0x80000000, 0x80000000))
    p1, _, _, _, _ = derive_path(seed, (0x80000000, 0x80000001))
    return {
        "root_key": be(k).hex(),
        "xprv": bip32_xprv(k, c, depth, fp, child),
        "profile1_key": be(p1).hex(),
    }


def seed_from_words(words, passphrase=b""):
    sentence = " ".join(words).encode("ascii")
    return hashlib.pbkdf2_hmac("sha512", sentence, b"mnemonic" + passphrase, 2048, 64)


# ---------------------------------------------------------------------------
# Deterministic public test material
# ---------------------------------------------------------------------------

def tape(label, count):
    return [hashlib.sha256(f"{label}:{i}".encode()).digest() for i in range(count)]


SEED = bytes(range(64))
PUB_KEY = bytes.fromhex("2589e5f70b70926c94ecc17ba71665e56a2c7c0255bc417867d9da384dca2977")
PUB_SHARES = [
    "45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43",
    "7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3.CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9.3.2f804d43",
    "9GaS2Tw5sXqqbuigdjwGPwPsQuEFqzqUXo5MAQhdK3es.8MLh2wyE3huyq6hiBXjSkJRucgyKh4jVY6ESq5jNtXRE.3.2f804d43",
]
MNEMONIC_12 = ("legal winner thank year wave sausage worth useful legal "
               "winner thank yellow").split()
ROOT_KEY_PIN = "27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55"


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def selftest():
    fails = []

    def check(cid, cond, detail=""):
        print(("PASS " if cond else "FAIL ") + cid + ((" " + detail) if detail and not cond else ""))
        if not cond:
            fails.append(cid)

    wl = load_wordlist()
    check("wordlist-2048", len(wl) == 2048 and len(set(wl)) == 2048)
    check("wordlist-sorted", wl == sorted(wl))
    check("wordlist-anchors", wl[0] == "abandon" and wl[3] == "about" and wl[2047] == "zoo")

    # BIP-39 pinned worked example (0157.md:134-144).
    check("bip39-decode-12", words_to_entropy(MNEMONIC_12, wl) == b"\x7f" * 16)
    check("bip39-encode-12", entropy_to_words(b"\x7f" * 16, wl) == MNEMONIC_12)
    zero_sentence = ["abandon"] * 11 + ["about"]
    check("bip39-zero", words_to_entropy(zero_sentence, wl) == bytes(16))
    for ent in (bytes(16), b"\x7f" * 20, bytes(range(24)), b"\x69" * 28, bytes(range(32))):
        check(f"bip39-roundtrip-{len(ent)}",
              words_to_entropy(entropy_to_words(ent, wl), wl) == ent)

    # BRC-140 published (3,5) example (0140.md:91-97).
    check("brc140-published-reconstruct", reconstruct140(PUB_SHARES) == PUB_KEY)

    # Independent cross-check of the dealer against the Node/OpenSSL oracle
    # output already pinned in conformance/fixtures/brc-fortification.jsonl.
    fort = Path(__file__).resolve().parents[3] / "conformance" / "fixtures" / "brc-fortification.jsonl"
    pinned = {r["id"]: r["expected"] for r in map(json.loads, fort.read_text().splitlines()) if r}
    dealer_tape = [hashlib.sha256(f"brc140-{i}".encode()).digest() for i in range(9)]
    dealer_tape[1] = b"\xff" * 32
    shares, used = split140(PUB_KEY, 3, 5, SEED, dealer_tape)
    check("brc140-dealer-vs-node-oracle", shares == pinned["threshold-dealer"], f"used={used}")
    check("brc140-dealer-tape-length", used == 9)

    # BRC-157 root key pinned vector (0157.md:177).
    seed12 = seed_from_words(MNEMONIC_12)
    root = derive_root(seed12)
    check("brc157-root-key-pin", root["root_key"] == ROOT_KEY_PIN, root["root_key"])
    check("brc157-profile1-distinct", root["profile1_key"] != root["root_key"])

    # Cross-split integrity: mixed polynomial with common tag/threshold must
    # fail at the tag, not at the set check.
    a, _ = split140(PUB_KEY, 3, 5, SEED, tape("cross-a", 9))
    b, _ = split140(PUB_KEY, 3, 5, SEED, tape("cross-b", 9))
    mixed = [a[0], a[1], b[0]]
    try:
        reconstruct140(mixed)
        check("cross-split-wrong-integrity", False, "unexpected success")
    except Brc140Error as e:
        check("cross-split-wrong-integrity", e.kind == "WrongIntegrity", e.kind)

    print(f"RESULT {'ok' if not fails else 'fail'} ({len(fails)} failures)")
    return 0 if not fails else 1


# ---------------------------------------------------------------------------
# Vector emission
# ---------------------------------------------------------------------------

def row(rid, kind, pin, args, expect, note=""):
    r = {"id": rid, "kind": kind, "pin": pin, "args": args, "expect": expect}
    if note:
        r["note"] = note
    return r


def n24_vectors():
    rows = []

    # B4 - minimum 2-of-2 dealer with the exact minimal tape (2 defining + 2 x).
    t4 = tape("b4", 4)
    s4, used4 = split140(PUB_KEY, 2, 2, SEED, t4)
    rows.append(row("n24-b4-min-2of2-split", "brc140_split",
                    "0140.md:116-121 (n>=2, m>=2, n<=m); 0140.md:39-63",
                    {"key": PUB_KEY.hex(), "n": 2, "m": 2, "seed": SEED.hex(),
                     "tape": [b.hex() for b in t4]},
                    {"shares": s4, "blocks_consumed": used4},
                    "minimal dealer: exactly 4 tape blocks, one x attempt per share"))
    rows.append(row("n24-b4-min-2of2-reconstruct", "brc140_reconstruct",
                    "0140.md:101-114", {"shares": list(reversed(s4))},
                    {"key": PUB_KEY.hex()}))

    # B5 - m=256 (local cap) at the boundary; 257 rejected locally.
    t256 = tape("b5", 258)
    s256, used256 = split140(PUB_KEY, 2, 256, SEED, t256)
    joined = "\n".join(s256).encode()
    rows.append(row("n24-b5-max-256-split", "brc140_split",
                    "0140.md:116-121 (pin has no maximum); local cap recovery.bend:933-935",
                    {"key": PUB_KEY.hex(), "n": 2, "m": 256, "seed": SEED.hex(),
                     "tape": [b.hex() for b in t256]},
                    {"share_count": len(s256), "first": s256[0], "last": s256[-1],
                     "blocks_consumed": used256,
                     "joined_sha256": hashlib.sha256(joined).hexdigest()},
                    "256 is the one-byte share-index maximum; 257 -> ShareResourceLimit"))
    rows.append(row("n24-b5-max-256-reconstruct", "brc140_reconstruct",
                    "0140.md:101-114", {"shares": [s256[255], s256[0], s256[128]]},
                    {"key": PUB_KEY.hex()}))
    rows.append(row("n24-b5-over-256-split", "brc140_split_error",
                    "local cap (pin has no maximum)", {"n": 2, "m": 257},
                    {"error": "ShareResourceLimit"}))

    # B7 - decode-side threshold text.
    base = PUB_SHARES[0]
    parts = base.split(".")

    def with_threshold(t):
        return ".".join([parts[0], parts[1], t, parts[3]])

    rows.append(row("n24-b7-threshold-text-256", "brc140_reconstruct_error",
                    "0140.md:88,99 vs recovery.bend:956-969",
                    {"shares": [with_threshold("256")]}, {"error": "TooFewShares"}))
    for t in ("257", "999", "1000"):
        rows.append(row(f"n24-b7-threshold-text-{t.strip()}", "brc140_reconstruct_error",
                        "0140.md:88,99 vs recovery.bend:956-969",
                        {"shares": [with_threshold(t)]}, {"error": "ShareResourceLimit"}))
    for t in ("3 ", "+3"):
        rows.append(row(f"n24-b7-threshold-text-{t.strip() or 'space'}", "brc140_reconstruct_error",
                        "0140.md:88,99", {"shares": [with_threshold(t)]},
                        {"error": "InvalidShare"}))

    # B11 - surplus strictness: pin (first n used) vs current Bend (all checked).
    t9 = tape("b11", 9)
    shares, _ = split140(PUB_KEY, 3, 5, SEED, t9)
    sp = shares[0].split(".")
    dup = shares + [shares[0]]
    mixed = shares + [".".join(sp[:3] + ["12345678"])]
    bady = shares + [sp[0] + ".1" + sp[1] + "." + sp[2] + "." + sp[3]]
    rows.append(row("n24-b11-surplus-duplicate-x", "brc140_reconstruct_compare",
                    "0140.md:105-106 (duplicates among shares used) vs recovery.bend:1006-1012",
                    {"shares": dup}, {"pin": "key", "bend": "RepeatedCoordinate"},
                    "LOCAL STRICT: Bend rejects a duplicate x in surplus; pin only constrains used shares"))
    rows.append(row("n24-b11-surplus-mixed-tag", "brc140_reconstruct_compare",
                    "0140.md:99 (set-wide MUST) vs recovery.bend:1006-1012",
                    {"shares": mixed}, {"pin": "MixedShares", "bend": "MixedShares"},
                    "PINNED: parser must reject unequal integrity across the supplied set"))
    rows.append(row("n24-b11-surplus-malformed-y", "brc140_reconstruct_compare",
                    "0140.md:99 vs recovery.bend:937-938,1006-1012",
                    {"shares": bady}, {"pin": "key", "bend": "InvalidShare"},
                    "LOCAL STRICT: canonical decode of a surplus share"))

    # B12 - error precedence.
    x, y, z = PUB_SHARES
    rows.append(row("n24-b12-duplicate-below-threshold", "brc140_reconstruct_error",
                    "0140.md:99,105-107", {"shares": [x, x]},
                    {"error": "RepeatedCoordinate"}))
    rows.append(row("n24-b12-mixed-before-short", "brc140_reconstruct_error",
                    "0140.md:99", {"shares": [x, z[:-8] + "12345678"]},
                    {"error": "MixedShares"}))
    rows.append(row("n24-b12-257-identical-copies", "brc140_reconstruct_error",
                    "0140.md:99,105-107 (precedence is local)", {"share": x, "repeat": 257},
                    {"error": "RepeatedCoordinate"},
                    "a duplicate x fails at the second share; the room limit is never reached"))
    # Room limit needs 257 *distinct* x with one common tag/threshold: the
    # 2-of-256 split plus the first share of an independent 2-of-256 split.
    s256_alt, _ = split140(PUB_KEY, 2, 256, SEED, tape("b5-alt", 258))
    assert len({s.split('.')[0] for s in s256 + s256_alt[:1]}) == 257
    try:
        reconstruct140(s256 + s256_alt[:1])
        room_error = "none"
    except Brc140Error as e:
        room_error = e.kind
    rows.append(row("n24-b12-257-distinct-room-limit", "brc140_reconstruct_error",
                    "local cap (0140.md has no maximum)", {
                        "derive": "all shares of n24-b5-max-256-split + first share of "
                                  "split(key=<published>, n=2, m=256, seed=<SEED>, "
                                  "tape=sha256('b5-alt:<i>'))"},
                    {"error": room_error},
                    "the 257th share is not decoded; room 255+1 is the local bound"))

    # B13 - helper-level retry pins (contract runner), no preimage search.
    rows.append(row("n24-b13-fresh-x-zero-nil", "brc140_helper",
                    "0140.md:56-62", {"call": "fresh_x(0, [])"}, {"expect": False},
                    "x = 0 is never a valid coordinate"))
    rows.append(row("n24-b13-choose-x-fuel-0", "brc140_helper",
                    "0140.md:56-62", {"call": "choose_x(0, seed, 0, 0, [], Retry{blocks})"},
                    {"expect": "AttemptsExhausted"},
                    "5-attempt abort is pinned at the helper; forcing a real HMAC collision is a preimage search and is out of scope"))

    # B14 - field edges.
    rows.append(row("n24-b14-y-leading-one", "brc140_reconstruct_error",
                    "0140.md:84-99", {"shares": [x.replace(".", ".1", 1), y, z]},
                    {"error": "InvalidShare"}))
    rows.append(row("n24-b14-empty-x", "brc140_reconstruct_error",
                    "0140.md:76-99", {"shares": ["." + y + ".3." + parts[3], y, z]},
                    {"error": "InvalidShare"}))
    rows.append(row("n24-b14-empty-y", "brc140_reconstruct_error",
                    "0140.md:76-99", {"shares": [parts[0] + "..3." + parts[3], y, z]},
                    {"error": "InvalidShare"}))
    rows.append(row("n24-b14-uppercase-tag", "brc140_reconstruct_error",
                    "0140.md:66-99", {"shares": [x[:-8] + parts[3].upper(), y, z]},
                    {"error": "InvalidShare"}))
    rows.append(row("n24-b14-y-p-minus-1-single", "brc140_reconstruct_error",
                    "0140.md:84-99", {"shares": [parts[0] + "." + b58encode(P - 1) + ".3." + parts[3]]},
                    {"error": "TooFewShares"}))

    # B19 - cross-split quorum: common key/tag/threshold, distinct x, different poly.
    ta, tb = tape("cross-a", 9), tape("cross-b", 9)
    a, _ = split140(PUB_KEY, 3, 5, SEED, ta)
    b, _ = split140(PUB_KEY, 3, 5, SEED, tb)
    mixed_quorum = [a[0], a[1], b[0]]
    rows.append(row("n24-b19-cross-split-quorum", "brc140_reconstruct_error",
                    "0140.md:99,113", {"shares": mixed_quorum},
                    {"error": "WrongIntegrity"},
                    "tag and threshold agree across both splits, x is distinct: only interpolation integrity can reject"))
    rows.append(row("n24-b19-cross-split-quorum-a-reconstruct", "brc140_reconstruct",
                    "0140.md:101-114", {"shares": [a[0], a[1], a[2]]},
                    {"key": PUB_KEY.hex()}))

    # B20 - split negatives.
    t20 = tape("b20", 9)
    t20_short = list(t20)
    t20_short[5] = t20_short[5][:31]
    rows.append(row("n24-b20-seed-63", "brc140_split_error", "0140.md:54-61",
                    {"key": PUB_KEY.hex(), "n": 3, "m": 5, "seed": (SEED * 2)[:63].hex()},
                    {"error": "InvalidRandomness"}))
    rows.append(row("n24-b20-seed-65", "brc140_split_error", "0140.md:54-61",
                    {"key": PUB_KEY.hex(), "n": 3, "m": 5, "seed": (SEED * 2)[:65].hex()},
                    {"error": "InvalidRandomness"}))
    rows.append(row("n24-b20-tape-31", "brc140_split_error", "0140.md:54-61",
                    {"key": PUB_KEY.hex(), "n": 3, "m": 5, "seed": SEED.hex(),
                     "tape": [b.hex() for b in t20_short]},
                    {"error": "InvalidRandomness"}))
    rows.append(row("n24-b20-key-31", "brc140_split_error", "0140.md:27",
                    {"key": "01" * 31, "n": 3, "m": 5}, {"error": "InvalidSecret"}))
    rows.append(row("n24-b20-key-order", "brc140_split_error", "0140.md:27",
                    {"key": be(N).hex(), "n": 3, "m": 5}, {"error": "InvalidSecret"}))
    rows.append(row("n24-b20-key-p-minus-1", "brc140_split_error", "0140.md:27",
                    {"key": be(P - 1).hex(), "n": 3, "m": 5}, {"error": "InvalidSecret"}))
    rows.append(row("n24-b20-key-zero", "brc140_split_error", "0140.md:27",
                    {"key": "00" * 32, "n": 3, "m": 5}, {"error": "InvalidSecret"}))
    return rows


def n25_vectors():
    wl = load_wordlist()
    rows = []

    # B27 - independent 15/18/21-word cases: import -> split 2-of-3 -> quorum
    # -> exact sentence -> independently expected identity.
    for width, label in ((20, "15word"), (24, "18word"), (28, "21word")):
        entropy = b"\x7f" * width
        words = entropy_to_words(entropy, wl)
        imp = import_mnemonic(words, wl)
        key = bytes.fromhex(imp["key"])
        tag = integrity_tag(key)
        shares, _ = split140(key, 2, 3, SEED, tape(f"n25-{label}", 5))
        rec = reconstruct140([shares[2], shares[0]])
        assert rec == key
        sentence = recover_mnemonic(tag, rec, width, wl)
        fallback = recover_mnemonic(tag, rec, None, wl)
        assert sentence == words, (label, sentence, words)
        assert fallback == words, (label, fallback, words)
        seed = seed_from_words(sentence)
        root = derive_root(seed)
        rows.append(row(f"n25-b27-{label}-import", "brc157_import",
                        "0157.md:45-57,120-122",
                        {"words": words},
                        {"entropy": entropy.hex(), "key": key.hex(), "tag": tag}))
        rows.append(row(f"n25-b27-{label}-split", "brc140_split",
                        "0157.md:68-82 via 0140.md:52-64",
                        {"key": key.hex(), "n": 2, "m": 3, "seed": SEED.hex(),
                         "tape": [b.hex() for b in tape(f"n25-{label}", 5)]},
                        {"shares": shares}))
        rows.append(row(f"n25-b27-{label}-recover", "brc157_recover",
                        "0157.md:120-128",
                        {"tag": tag, "key": rec.hex(), "width": width},
                        {"entropy": entropy.hex(), "mnemonic": " ".join(sentence),
                         "seed": seed.hex(), "root_key": root["root_key"],
                         "xprv": root["xprv"]}))
        rows.append(row(f"n25-b27-{label}-fallback", "brc157_recover",
                        "0157.md:128",
                        {"tag": tag, "key": rec.hex(), "width": None},
                        {"entropy": entropy.hex(), "mnemonic": " ".join(fallback)},
                        "fallback agrees: leading zero count 12/8/4 maps to 20/24/28"))

    # B25/B26 - genuine leading zeros: recorded width wins, fallback mis-trims.
    cases = [
        ("20B-4-leading-zeros", b"\x00\x00\x00\x00" + bytes(range(1, 17)), 20, 16),
        ("24B-8-leading-zeros", b"\x00" * 8 + bytes(range(1, 17)), 24, 16),
        ("28B-12-leading-zeros", b"\x00" * 12 + bytes(range(1, 17)), 28, 16),
        ("32B-4-leading-zeros", b"\x00\x00\x00\x00" + bytes(range(1, 29)), 32, 28),
    ]
    for label, entropy, recorded, fb in cases:
        words = entropy_to_words(entropy, wl)
        key = padded(entropy)
        tag = integrity_tag(key)
        rec_entropy, _ = recover_entropy(tag, key, recorded)
        fb_entropy, _ = recover_entropy(tag, key, None)
        assert rec_entropy == entropy, (label, rec_entropy.hex(), entropy.hex())
        assert fb_entropy != entropy, label
        rows.append(row(f"n25-b25-b26-{label}-recorded", "brc157_recover",
                        "0157.md:124-128 (rule 1: record the length)",
                        {"tag": tag, "key": key.hex(), "width": recorded},
                        {"entropy": rec_entropy.hex(), "mnemonic": " ".join(entropy_to_words(rec_entropy, wl))}))
        rows.append(row(f"n25-b25-b26-{label}-fallback", "brc157_recover",
                        "0157.md:128 (rule 3: fallback heuristic)",
                        {"tag": tag, "key": key.hex(), "width": None},
                        {"entropy": fb_entropy.hex(), "width": fb,
                         "mnemonic": " ".join(entropy_to_words(fb_entropy, wl))},
                        "fallback mis-trims by design when genuine entropy starts with >=4 zeros"))

    # B25 - widths 0/33 with a tag-valid key, scalar range before tag, Some{32}.
    key12 = bytes.fromhex(import_mnemonic(MNEMONIC_12, wl)["key"])
    tag12 = integrity_tag(key12)
    for w in (0, 33):
        rows.append(row(f"n25-b25-width-{w}", "brc157_recover_error",
                        "0157.md:126-127", {"tag": tag12, "key": key12.hex(), "width": w},
                        {"bend": "InvalidEntropyWidth", "js": "bad-argument",
                         "c": "BENDBSV_BAD_ARGUMENT"}))
    rows.append(row("n25-b25-key-order-before-tag", "brc157_recover_error",
                    "0157.md:55-57", {"tag": "00000000", "key": be(N).hex(), "width": 32},
                    {"bend": "EntropyScalarRange"}))
    key32z = b"\x00\x00\x00\x00" + bytes(range(1, 29))
    tag32z = integrity_tag(key32z)
    rows.append(row("n25-b25-some32-leading-zeros", "brc157_recover",
                    "0157.md:126-127", {"tag": tag32z, "key": key32z.hex(), "width": 32},
                    {"entropy": key32z.hex()}))

    # B30 / B29 - recover_mnemonic negatives and tag-shape layer differences.
    rows.append(row("n25-b30-mnemonic-wrong-tag", "brc157_recover_mnemonic_error",
                    "0157.md:82,111-118", {"tag": "00000000", "key": key12.hex(), "width": 16},
                    {"bend": "IntegrityMismatch"}))
    rows.append(row("n25-b30-mnemonic-malformed-tag", "brc157_recover_mnemonic_error",
                    "0157.md:82", {"tag": "2f904d4z", "key": key12.hex(), "width": 16},
                    {"bend": "InvalidIntegrityTag"}))
    rows.append(row("n25-b29-tag-7chars", "brc157_recover_error",
                    "0157.md:82", {"tag": "b5613e9", "key": key12.hex(), "width": 16},
                    {"bend": "InvalidIntegrityTag", "js": "bad-argument",
                     "c": "BENDBSV_BAD_ARGUMENT"}))
    rows.append(row("n25-b29-tag-uppercase", "brc157_recover_error",
                    "0157.md:82", {"tag": tag12.upper(), "key": key12.hex(), "width": 16},
                    {"bend": "InvalidIntegrityTag", "js": "invalid-format",
                     "c": "BENDBSV_INVALID_FORMAT"}))
    rows.append(row("n25-b29-key-short", "brc157_recover_error",
                    "0157.md:55-57", {"tag": tag12, "key": key12[1:].hex(), "width": 16},
                    {"bend": "EntropyLength", "js": "bad-argument",
                     "c": "BENDBSV_BAD_ARGUMENT"}))
    rows.append(row("n25-b24-trimming-nonzero", "brc157_recover_error",
                    "0157.md:127", {"tag": integrity_tag(PUB_KEY), "key": PUB_KEY.hex(), "width": 16},
                    {"bend": "InvalidEntropyWidth"}))

    # Malformed mnemonic inputs (wordlist / count / checksum / zero).
    bad = [
        ("11-words", ["legal"] * 11, "WrongWordCount"),
        ("13-words", ["legal"] * 13, "WrongWordCount"),
        ("uppercase-word", [MNEMONIC_12[0].upper()] + MNEMONIC_12[1:], "UnknownWord"),
        ("bad-checksum", ["abandon"] * 12, "BadChecksum"),
        ("zero-entropy", ["abandon"] * 11 + ["about"], "EntropyZero"),
    ]
    for label, words, err in bad:
        rows.append(row(f"n25-mnemonic-{label}", "brc157_import_error",
                        "0157.md:49-57", {"words": words},
                        {"bend": err, "js": "invalid-format", "c": "BENDBSV_INVALID_FORMAT"},
                        "zero-entropy passes checksum then hits the scalar gate"))
    return rows


def write_jsonl(path, rows):
    text = "".join(json.dumps(r, sort_keys=False) + "\n" for r in rows)
    path.write_text(text, encoding="utf-8", newline="\n")
    return text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--emit", action="store_true")
    ap.add_argument("--check", action="store_true")
    opts = ap.parse_args()
    if opts.selftest:
        return selftest()
    if opts.emit or opts.check:
        n24 = write_jsonl(N24_PATH, n24_vectors()) if opts.emit else None
        n25 = write_jsonl(N25_PATH, n25_vectors()) if opts.emit else None
        if opts.check:
            ok = True
            for path, rows in ((N24_PATH, n24_vectors()), (N25_PATH, n25_vectors())):
                want = "".join(json.dumps(r, sort_keys=False) + "\n" for r in rows)
                got = path.read_text(encoding="utf-8")
                same = got == want
                print(("PASS " if same else "FAIL ") + f"vectors-match-{path.name}")
                ok = ok and same
            return 0 if ok else 1
        print("wrote", N24_PATH.name, "and", N25_PATH.name)
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
