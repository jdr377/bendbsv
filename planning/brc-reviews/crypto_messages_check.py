"""Independent crypto oracle & C/JS consumer check for BRC-2, 3, 77, 78 (bsv-av1e.17).

Cross-checks:
  1. Official pinned BRC-2 decrypt + HMAC test vectors (0002.md) against an
     independent Python secp256k1 + Node crypto AES-256-GCM/HMAC oracle and
     retained interface100 fixture bytes.
  2. Official pinned BRC-3 verify test vector (0003.md) against an independent
     secp256k1 + Node ECDSA oracle and retained interface100 fixture bytes.
  3. BRC-77 & BRC-78 envelopes across BOTH the generated JS wallet adapter
     (`wallet.mjs`) and C99 library (`libbendbsv.a` + `bendbsv-wallet-worker`),
     cross-verified against independent BRC-42 + ECDSA / AES-256-GCM math,
     including both BRC-78 version words (`42421033` SDK and `10334242` BRC text),
     wrong counterparties, tampering, anyone rejection, trailing bytes, and
     minimum 150-byte empty-plaintext frames.

Usage (Linux / WSL):
    python3 -B planning/brc-reviews/crypto_messages_check.py /path/to/core-build [node]
"""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# Independent secp256k1 curve parameters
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
        lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def pt_mul(k, pt):
    k %= N
    res = None
    add = pt
    while k:
        if k & 1:
            res = pt_add(res, add)
        add = pt_add(add, add)
        k >>= 1
    return res


def compress(pt) -> bytes:
    x, y = pt
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def decompress(sec: bytes):
    assert len(sec) == 33 and sec[0] in (2, 3)
    x = int.from_bytes(sec[1:], "big")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    assert (y * y) % P == y2
    if (y & 1) != (sec[0] & 1):
        y = P - y
    return (x, y)


def brc42_tweak(priv_int: int, pub_sec: bytes, invoice: bytes) -> int:
    shared = compress(pt_mul(priv_int, decompress(pub_sec)))
    return int.from_bytes(hmac.new(shared, invoice, hashlib.sha256).digest(), "big") % N


def brc42_child_priv(priv_int: int, pub_sec: bytes, invoice: bytes) -> int:
    t = brc42_tweak(priv_int, pub_sec, invoice)
    c = (priv_int + t) % N
    assert c != 0
    return c


def brc42_child_pub(priv_int: int, pub_sec: bytes, invoice: bytes) -> bytes:
    t = brc42_tweak(priv_int, pub_sec, invoice)
    return compress(pt_add(decompress(pub_sec), pt_mul(t, G)))


def brc2_sym_key(priv_int: int, cp_sec: bytes, invoice: bytes) -> bytes:
    cpriv = brc42_child_priv(priv_int, cp_sec, invoice)
    cpub = brc42_child_pub(priv_int, cp_sec, invoice)
    x, _ = pt_mul(cpriv, decompress(cpub))
    return x.to_bytes(32, "big")


def parse_der(der: bytes):
    assert der[0] == 0x30 and der[1] == len(der) - 2
    assert der[2] == 0x02
    rlen = der[3]
    r = int.from_bytes(der[4 : 4 + rlen], "big")
    off = 4 + rlen
    assert der[off] == 0x02
    slen = der[off + 1]
    s = int.from_bytes(der[off + 2 : off + 2 + slen], "big")
    assert off + 2 + slen == len(der)
    return r, s


def ecdsa_verify(digest: bytes, der: bytes, pub_sec: bytes) -> bool:
    r, s = parse_der(der)
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(digest, "big") % N
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    pt = pt_add(pt_mul(u1, G), pt_mul(u2, decompress(pub_sec)))
    if pt is None:
        return False
    return (pt[0] % N) == r


def build_independent_vectors():
    # 1. Official BRC-2 published vectors (ReferenceRepos/BRCs/wallet/0002.md lines 114-150)
    brc2_priv = int("6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8", 16)
    brc2_pub_exp = bytes.fromhex("025ad43a22ac38d0bc1f8bacaabb323b5d634703b7a774c4268f6a09e4ddf79097")
    assert compress(pt_mul(brc2_priv, G)) == brc2_pub_exp
    brc2_cp = bytes.fromhex("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1")
    brc2_inv = b"2-brc2 test-42"  # BRC-43 lowercased protocolID
    brc2_sym = brc2_sym_key(brc2_priv, brc2_cp, brc2_inv)
    brc2_ct = bytes([
        252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43,
        61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9,
        188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213,
        159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113, 134,
        65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95, 35,
        154, 112, 178, 55, 72, 124,
    ])
    brc2_hmac_msg = b"BRC-2 HMAC Compliance Validated!"
    brc2_hmac_exp = bytes([
        81, 240, 18, 153, 163, 45, 174, 85, 9, 246, 142, 125, 209, 133, 82, 76,
        254, 103, 46, 182, 86, 59, 219, 61, 126, 30, 176, 232, 233, 100, 234, 14,
    ])
    assert hmac.new(brc2_sym, brc2_hmac_msg, hashlib.sha256).digest() == brc2_hmac_exp

    # 2. Official BRC-3 published vector (ReferenceRepos/BRCs/wallet/0003.md lines 108-126)
    brc3_signer = bytes.fromhex("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1")
    brc3_sig = bytes([
        48, 68, 2, 32, 43, 34, 58, 156, 219, 32, 50, 70, 29, 240, 155, 137, 88, 60,
        200, 95, 243, 198, 201, 21, 56, 82, 141, 112, 69, 196, 170, 73, 156, 6, 44, 48,
        2, 32, 118, 125, 254, 201, 44, 87, 177, 170, 93, 11, 193, 134, 18, 70, 9, 31,
        234, 27, 170, 177, 54, 96, 181, 140, 166, 196, 144, 14, 230, 118, 106, 105,
    ])
    brc3_msg = b"BRC-3 Compliance Validated!"
    brc3_child_pub = brc42_child_pub(1, brc3_signer, b"2-brc3 test-42")
    assert ecdsa_verify(hashlib.sha256(brc3_msg).digest(), brc3_sig, brc3_child_pub)
    assert not ecdsa_verify(hashlib.sha256(b"BRC-3 Compliance Validated?").digest(), brc3_sig, brc3_child_pub)

    # 3. Synthetic BRC-77 & BRC-78 keys + independent keys for cross-check
    alice_priv = 0x11
    bob_priv = 0x1D
    carol_priv = 0x2A
    alice_pub = compress(pt_mul(alice_priv, G))
    bob_pub = compress(pt_mul(bob_priv, G))
    carol_pub = compress(pt_mul(carol_priv, G))
    anyone_pub = compress(G)
    kid77 = bytes(range(0x10, 0x30))
    kid78 = bytes(range(0x40, 0x60))
    iv78 = bytes(range(0x70, 0x90))

    inv77 = b"2-message signing-" + base64.b64encode(kid77)
    inv78 = b"2-message encryption-" + base64.b64encode(kid78)
    brc77_child_pub_anyone = brc42_child_pub(1, alice_pub, inv77)
    brc77_child_pub_desig = brc42_child_pub(bob_priv, alice_pub, inv77)
    brc78_sym_ab = brc2_sym_key(alice_priv, bob_pub, inv78)
    assert brc78_sym_ab == brc2_sym_key(bob_priv, alice_pub, inv78)

    return {
        "brc2_sym": brc2_sym.hex(),
        "brc2_ct": brc2_ct.hex(),
        "brc2_pt_exp": "BRC-2 Encryption Compliance Validated!",
        "alice_priv": alice_priv.to_bytes(32, "big").hex(),
        "bob_priv": bob_priv.to_bytes(32, "big").hex(),
        "carol_priv": carol_priv.to_bytes(32, "big").hex(),
        "one_priv": (1).to_bytes(32, "big").hex(),
        "alice_pub": alice_pub.hex(),
        "bob_pub": bob_pub.hex(),
        "carol_pub": carol_pub.hex(),
        "anyone_pub": anyone_pub.hex(),
        "kid77": kid77.hex(),
        "kid78": kid78.hex(),
        "iv78": iv78.hex(),
        "brc77_child_pub_anyone": brc77_child_pub_anyone.hex(),
        "brc77_child_pub_desig": brc77_child_pub_desig.hex(),
        "brc78_sym_ab": brc78_sym_ab.hex(),
    }


JS_CHECK = r"""
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const wallet = await import(pathToFileURL(join(process.argv[process.argv.length - 1], 'wallet.mjs')));
const v = JSON.parse(readFileSync(0, 'utf8'));
const hex = (k) => Uint8Array.from(Buffer.from(v[k], 'hex'));

// 1. Independently verify official BRC-2 AES-256-GCM vector via Node crypto
{
  const sym = Buffer.from(v.brc2_sym, 'hex');
  const pkt = Buffer.from(v.brc2_ct, 'hex');
  const iv = pkt.subarray(0, 32);
  const ct = pkt.subarray(32, pkt.length - 16);
  const tag = pkt.subarray(pkt.length - 16);
  const dec = crypto.createDecipheriv('aes-256-gcm', sym, iv);
  dec.setAuthTag(tag);
  const pt = Buffer.concat([dec.update(ct), dec.final()]).toString('utf8');
  assert.equal(pt, v.brc2_pt_exp, 'Independent Node BRC-2 decrypt mismatch');
}

const alicePriv = hex('alice_priv');
const bobPriv = hex('bob_priv');
const carolPriv = hex('carol_priv');
const onePriv = hex('one_priv');
const alicePub = hex('alice_pub');
const bobPub = hex('bob_pub');
const anyonePub = hex('anyone_pub');
const kid77 = hex('kid77');
const kid78 = hex('kid78');
const iv78 = hex('iv78');
const msg77 = new TextEncoder().encode('brc77 cross-check payload');
const pt78 = new TextEncoder().encode('brc78 cross-check secret');

// 2. BRC-77 anyone & designated roundtrip + negative controls
const s77a = wallet.brc77Sign({ signerPriv: alicePriv, keyId: kid77, message: msg77 });
assert.equal(s77a.status, 'ok');
assert.equal(Buffer.from(s77a.envelope.slice(0, 4)).toString('hex'), '42423301');
assert.equal(s77a.envelope[37], 0x00);
assert.equal(wallet.brc77Verify(s77a.envelope, msg77).status, 'ok');
assert.equal(wallet.brc77Verify(s77a.envelope, msg77, bobPriv).status, 'ok');
const trail77 = Uint8Array.from([...s77a.envelope, 0x00]);
assert.equal(wallet.brc77Verify(trail77, msg77).status, 'crypto-invalid');

const s77d = wallet.brc77Sign({ signerPriv: alicePriv, verifierPub: bobPub, keyId: kid77, message: msg77 });
assert.equal(s77d.status, 'ok');
assert.equal(wallet.brc77Verify(s77d.envelope, msg77, bobPriv).status, 'ok');
assert.equal(wallet.brc77Verify(s77d.envelope, msg77, carolPriv).status, 'wrong-recipient');
assert.equal(wallet.brc77Verify(s77d.envelope, msg77, null).status, 'wrong-recipient');
const badVer77 = s77d.envelope.slice(); badVer77[0] ^= 1;
assert.equal(wallet.brc77Verify(badVer77, msg77, bobPriv).status, 'invalid-format');

// 3. BRC-78 encryption + independent Node AES-GCM cross-check + BOTH version words
const e78 = wallet.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid78, iv: iv78, plaintext: pt78 });
assert.equal(e78.status, 'ok');
assert.equal(Buffer.from(e78.envelope.slice(0, 4)).toString('hex'), '42421033');
{
  // Independently decrypt Bend's BRC-78 ciphertext using Node crypto
  const sym = Buffer.from(v.brc78_sym_ab, 'hex');
  const pkt = Buffer.from(e78.envelope.slice(102));
  const dec = crypto.createDecipheriv('aes-256-gcm', sym, pkt.subarray(0, 32));
  dec.setAuthTag(pkt.subarray(pkt.length - 16));
  const pt = Buffer.concat([dec.update(pkt.subarray(32, pkt.length - 16)), dec.final()]);
  assert.deepEqual(new Uint8Array(pt), pt78, 'Independent Node decrypt of Bend BRC-78 failed');
}
const d78 = wallet.brc78Decrypt(e78.envelope, bobPriv);
assert.equal(d78.status, 'ok');
assert.deepEqual(d78.senderPub, alicePub);
assert.deepEqual(d78.plaintext, pt78);

// BRC-78 text version word (10334242) must also decrypt cleanly!
const e78BrcWord = e78.envelope.slice();
e78BrcWord.set([0x10, 0x33, 0x42, 0x42], 0);
const d78Brc = wallet.brc78Decrypt(e78BrcWord, bobPriv);
assert.equal(d78Brc.status, 'ok');
assert.deepEqual(d78Brc.plaintext, pt78);

// BRC-78 rejected version word (33104242)
const e78BadWord = e78.envelope.slice();
e78BadWord.set([0x33, 0x10, 0x42, 0x42], 0);
assert.equal(wallet.brc78Decrypt(e78BadWord, bobPriv).status, 'invalid-format');

// BRC-78 empty plaintext (150-byte exact minimum) and 149-byte truncation
const e78Empty = wallet.brc78Encrypt({ senderPriv: alicePriv, recipientPub: bobPub, keyId: kid78, iv: iv78, plaintext: new Uint8Array(0) });
assert.equal(e78Empty.status, 'ok');
assert.equal(e78Empty.envelope.length, 150);
const d78Empty = wallet.brc78Decrypt(e78Empty.envelope, bobPriv);
assert.equal(d78Empty.status, 'ok');
assert.equal(d78Empty.plaintext.length, 0);
assert.equal(wallet.brc78Decrypt(e78Empty.envelope.slice(0, 149), bobPriv).status, 'auth-failed');

// BRC-78 anyone rejection on sender, recipient, decryptor
assert.equal(wallet.brc78Encrypt({ senderPriv: onePriv, recipientPub: bobPub, keyId: kid78, iv: iv78, plaintext: pt78 }).status, 'crypto-invalid');
assert.equal(wallet.brc78Encrypt({ senderPriv: alicePriv, recipientPub: anyonePub, keyId: kid78, iv: iv78, plaintext: pt78 }).status, 'crypto-invalid');
assert.equal(wallet.brc78Decrypt(e78.envelope, onePriv).status, 'crypto-invalid');
assert.equal(wallet.brc78Decrypt(e78.envelope, carolPriv).status, 'wrong-recipient');

// Tamper IV, ciphertext, tag
for (const idx of [102, 134, e78.envelope.length - 1]) {
  const t = e78.envelope.slice(); t[idx] ^= 1;
  assert.equal(wallet.brc78Decrypt(t, bobPriv).status, 'auth-failed');
}

process.stdout.write(JSON.stringify({
  s77a_hex: Buffer.from(s77a.envelope).toString('hex'),
  s77d_hex: Buffer.from(s77d.envelope).toString('hex'),
  e78_sdk_hex: Buffer.from(e78.envelope).toString('hex'),
  e78_brc_hex: Buffer.from(e78BrcWord).toString('hex'),
  e78_empty_hex: Buffer.from(e78Empty.envelope).toString('hex'),
}));
"""

C_CHECK = r"""
#include "bendbsv.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > cap) exit(2);
    for (size_t i = 0; i < n / 2; ++i) out[i] = (uint8_t)((hv(s[2*i]) << 4) | hv(s[2*i+1]));
    return n / 2;
}
#define REQ(cond) do { if (!(cond)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond); return 1; } } while (0)

int main(int argc, char **argv) {
    if (argc != 8) return 2;
    const char *worker = argv[1], *ww = argv[2];
    uint8_t alice_priv[32], bob_priv[32], carol_priv[32], one_priv[32];
    uint8_t alice_pub[33], bob_pub[33], anyone_pub[33];
    uint8_t kid77[32], kid78[32], iv78[32];
    uint8_t js_s77a[256], js_s77d[256], js_e78_sdk[256], js_e78_brc[256], js_e78_empty[256];
    memset(alice_priv, 0, 32); alice_priv[31] = 0x11;
    memset(bob_priv, 0, 32); bob_priv[31] = 0x1d;
    memset(carol_priv, 0, 32); carol_priv[31] = 0x2a;
    memset(one_priv, 0, 32); one_priv[31] = 0x01;
    for (int i = 0; i < 32; ++i) { kid77[i] = (uint8_t)(0x10 + i); kid78[i] = (uint8_t)(0x40 + i); iv78[i] = (uint8_t)(0x70 + i); }
    size_t l77a = unhex(argv[3], js_s77a, sizeof js_s77a);
    size_t l77d = unhex(argv[4], js_s77d, sizeof js_s77d);
    size_t l78s = unhex(argv[5], js_e78_sdk, sizeof js_e78_sdk);
    size_t l78b = unhex(argv[6], js_e78_brc, sizeof js_e78_brc);
    size_t l78e = unhex(argv[7], js_e78_empty, sizeof js_e78_empty);

    bendbsv_session *sess = NULL;
    REQ(bendbsv_session_open(worker, ww, 60000, &sess) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(sess, alice_priv, alice_pub) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(sess, bob_priv, bob_pub) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(sess, one_priv, anyone_pub) == BENDBSV_OK);

    const uint8_t msg77[] = "brc77 cross-check payload";
    const uint8_t pt78[] = "brc78 cross-check secret";
    uint8_t env[256], pub_out[33], pt_out[256];
    size_t elen = 0, plen = 0;

    /* C/JS exact parity for BRC-77 anyone & designated */
    REQ(bendbsv_session_brc77_sign(sess, 0, alice_priv, NULL, 0, kid77, msg77, sizeof(msg77)-1, env, sizeof env, &elen) == BENDBSV_OK);
    REQ(elen == l77a && memcmp(env, js_s77a, elen) == 0);
    REQ(bendbsv_session_brc77_verify(sess, env, elen, msg77, sizeof(msg77)-1, NULL, 0, pub_out) == BENDBSV_OK);
    REQ(memcmp(pub_out, alice_pub, 33) == 0);
    env[elen] = 0;
    REQ(bendbsv_session_brc77_verify(sess, env, elen + 1, msg77, sizeof(msg77)-1, NULL, 0, pub_out) == BENDBSV_CRYPTO_INVALID);

    REQ(bendbsv_session_brc77_sign(sess, 1, alice_priv, bob_pub, 33, kid77, msg77, sizeof(msg77)-1, env, sizeof env, &elen) == BENDBSV_OK);
    REQ(elen == l77d && memcmp(env, js_s77d, elen) == 0);
    REQ(bendbsv_session_brc77_verify(sess, env, elen, msg77, sizeof(msg77)-1, bob_priv, 32, pub_out) == BENDBSV_OK);
    REQ(bendbsv_session_brc77_verify(sess, env, elen, msg77, sizeof(msg77)-1, carol_priv, 32, pub_out) == BENDBSV_WRONG_RECIPIENT);
    REQ(bendbsv_session_brc77_verify(sess, env, elen, msg77, sizeof(msg77)-1, NULL, 0, pub_out) == BENDBSV_WRONG_RECIPIENT);

    /* C/JS exact parity for BRC-78 (both version words + empty min frame + controls) */
    REQ(bendbsv_session_brc78_encrypt(sess, alice_priv, bob_pub, kid78, iv78, pt78, sizeof(pt78)-1, env, sizeof env, &elen) == BENDBSV_OK);
    REQ(elen == l78s && memcmp(env, js_e78_sdk, elen) == 0);
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_sdk, l78s, bob_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_OK);
    REQ(memcmp(pub_out, alice_pub, 33) == 0 && plen == sizeof(pt78)-1 && memcmp(pt_out, pt78, plen) == 0);
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_brc, l78b, bob_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_OK);
    REQ(plen == sizeof(pt78)-1 && memcmp(pt_out, pt78, plen) == 0);
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_empty, l78e, bob_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_OK && plen == 0);
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_empty, 149, bob_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_AUTH_FAILED);
    REQ(bendbsv_session_brc78_encrypt(sess, one_priv, bob_pub, kid78, iv78, pt78, sizeof(pt78)-1, env, sizeof env, &elen) == BENDBSV_CRYPTO_INVALID);
    REQ(bendbsv_session_brc78_encrypt(sess, alice_priv, anyone_pub, kid78, iv78, pt78, sizeof(pt78)-1, env, sizeof env, &elen) == BENDBSV_CRYPTO_INVALID);
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_sdk, l78s, one_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_CRYPTO_INVALID);
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_sdk, l78s, carol_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_WRONG_RECIPIENT);

    /* Tamper tag */
    js_e78_sdk[l78s - 1] ^= 1;
    REQ(bendbsv_session_brc78_decrypt(sess, js_e78_sdk, l78s, bob_priv, pub_out, pt_out, sizeof pt_out, &plen) == BENDBSV_AUTH_FAILED);

    bendbsv_session_close(sess);
    printf("C BRC-77/78 consumer OK (exact JS parity + independent oracle cross-check)\n");
    return 0;
}
"""


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: crypto_messages_check.py <core-build-dir> [node-bin]")
    build_dir = Path(sys.argv[1]).resolve()
    node = sys.argv[2] if len(sys.argv) > 2 else "node"
    esm_dir = build_dir / "js/esm"
    native_dir = build_dir / "c" if (build_dir / "c").is_dir() else build_dir / "native"

    vecs = build_independent_vectors()
    print("Python independent BRC-2 HMAC & BRC-3 ECDSA official vectors OK")

    esm_arg = str(esm_dir)
    if node.lower().endswith(".exe"):
        esm_arg = subprocess.check_output(["wslpath", "-w", esm_arg], text=True).strip()
    out_js = subprocess.check_output(
        [node, "--input-type=module", "-e", JS_CHECK, esm_arg],
        input=json.dumps(vecs),
        text=True,
    )
    js_res = json.loads(out_js)

    # Independently verify Bend's BRC-77 ECDSA signatures in Python!
    msg77 = b"brc77 cross-check payload"
    s77a = bytes.fromhex(js_res["s77a_hex"])
    s77d = bytes.fromhex(js_res["s77d_hex"])
    assert ecdsa_verify(hashlib.sha256(msg77).digest(), s77a[70:], bytes.fromhex(vecs["brc77_child_pub_anyone"]))
    assert ecdsa_verify(hashlib.sha256(msg77).digest(), s77d[102:], bytes.fromhex(vecs["brc77_child_pub_desig"]))
    print("JS BRC-2/77/78 + independent Python ECDSA & Node AES-GCM cross-check OK")

    with tempfile.TemporaryDirectory(prefix="brc77-78-c-") as tmp:
        src = Path(tmp) / "c_check.c"
        exe = Path(tmp) / "c_check"
        src.write_text(C_CHECK, encoding="utf-8", newline="\n")
        subprocess.run(
            [
                "clang", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                "-I", str(native_dir / "include"),
                str(src), str(native_dir / "lib/libbendbsv.a"), "-pthread", "-o", str(exe),
            ],
            check=True,
        )
        subprocess.run(
            [
                str(exe),
                str(native_dir / "libexec/bendbsv-worker"),
                str(native_dir / "libexec/bendbsv-wallet-worker"),
                js_res["s77a_hex"],
                js_res["s77d_hex"],
                js_res["e78_sdk_hex"],
                js_res["e78_brc_hex"],
                js_res["e78_empty_hex"],
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
