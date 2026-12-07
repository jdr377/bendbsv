#!/usr/bin/env python3
"""
Regenerate the retained crypto regression fixtures.

  conformance/fixtures/crypto/fixtures.jsonl   hex-arg lanes, executed by the
                                               retained Bend runner
                                               (conformance/crypto_runner.bend)
  conformance/fixtures/crypto/checksig.jsonl   SigContext lanes, executed by
                                               conformance/crypto_driver.mjs

Expected data NEVER comes from the implementation under test. It is derived
from: python-ecdsa 0.19.2 (RFC 6979 / SECP256k1), python hashlib (SHA-256 /
double-SHA256 for the pinned BIP-143 digest), exact integer arithmetic mod the
secp256k1 group order n, the published BRC-42 test vectors (pinned below with
their spec location, ReferenceRepos/BRCs/key-derivation/0042.md) and the
published CHECKSIG fixture (BIP-143 digest f0641c25... recomputed here from
the pinned transaction and asserted byte-for-byte). Self-checks abort
regeneration on any mismatch.

Requirements: python >= 3.8 and python-ecdsa 0.19.2.
  python -m pip install --target .scratch/pydeps ecdsa==0.19.2
  PYTHONPATH=.scratch/pydeps python conformance/fixtures/crypto/generate_fixtures.py
(.scratch/pydeps is searched automatically if present.)
"""
import hashlib
import hmac
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
sys.path.insert(0, os.path.join(ROOT, '.scratch', 'pydeps'))
try:
    import ecdsa
    from ecdsa import SECP256k1
    from ecdsa.util import sigencode_string
except ImportError as exc:
    sys.stderr.write('error: python-ecdsa is required (pip install --target .scratch/pydeps ecdsa==0.19.2)\n')
    raise SystemExit(2) from exc

ORDER_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = (ORDER_N - 1) // 2
P = int('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', 16)
GEN = SECP256k1.generator


def be32(n):
    return n.to_bytes(32, 'big').hex()


def sk(priv_bytes):
    return ecdsa.SigningKey.from_string(priv_bytes, curve=SECP256k1)


def pub_compressed(priv_bytes):
    return sk(priv_bytes).get_verifying_key().to_string('compressed').hex()


def pub_uncompressed(priv_bytes):
    return sk(priv_bytes).get_verifying_key().to_string('uncompressed').hex()


K1 = bytes.fromhex('00' * 31 + '01')
K2 = bytes.fromhex('c9afa9d845ba75166b5c2157677963a03caee32f5a6534a8821cf2a79ef79cab')
K3 = bytes.fromhex('1f' + '1e' * 31)
DIGESTS = {
    'zero': bytes(32),
    'mid': hashlib.sha256(b'bsv-plan-ecdsa-sign mid digest vector').digest(),
    'ff': b'\xff' * 32,
    'late': bytes(31) + b'\x01',
}

SOURCES = {
    'sign': {'name': 'python-ecdsa 0.19.2 sign_digest_deterministic (RFC 6979, SHA-256, raw s), SECP256k1',
             'revision': 'python-ecdsa 0.19.2', 'oracle': 'python-ecdsa; pins cross-checked against Batch H evidence pins'},
    'brc42': {'name': 'BRC-42 published test vectors',
              'revision': 'ReferenceRepos/BRCs/key-derivation/0042.md lines 81-130', 'oracle': 'published vectors; cross-checked with python-ecdsa ECDH+HMAC recomputation'},
    'checksig': {'name': 'P2PKH CHECKSIG fixture (1in2out tx, BIP-143 digest pinned)',
                 'revision': 'pinned 2026-11-15; digest recomputed below and asserted', 'oracle': 'python hashlib (BIP-143 preimage) + python-ecdsa (RFC 6979)'},
    'arith': {'name': 'exact integer arithmetic mod n (secp256k1 group order)',
              'revision': 'pure python ints', 'oracle': 'python bigint arithmetic'},
    'der': {'name': 'hand-rolled DER encoder (X.690 minimal INTEGER, sign-bit pad)',
            'revision': 'pinned in generator', 'oracle': 'python int arithmetic; acceptance rules pinned to pkgs/crypto/der.bend variants'},
}


def fixture(fid, cap, args, ekind, evalue, source):
    return {'id': fid, 'capability': cap, 'args': list(args),
            'expected': {'kind': ekind, 'value': evalue}, 'source': source}


lanes = []

# ---------- scalar boundary arithmetic ----------
N_BE = be32(ORDER_N)
lanes.append(fixture('scalar-digest-zero', 'scalar-digest-to-scalar', ['00' * 32], 'hex', '00' * 32,
                     dict(SOURCES['arith'], note='0 mod n')))
lanes.append(fixture('scalar-digest-one-late-byte', 'scalar-digest-to-scalar', ['00' * 31 + '01'], 'hex', '00' * 31 + '01',
                     dict(SOURCES['arith'], note='late-byte scalar reads as 1')))
lanes.append(fixture('scalar-digest-n', 'scalar-digest-to-scalar', [N_BE], 'hex', '00' * 32,
                     dict(SOURCES['arith'], note='n mod n')))
lanes.append(fixture('scalar-digest-n-plus-1', 'scalar-digest-to-scalar', [be32(ORDER_N + 1)], 'hex', '00' * 31 + '01',
                     dict(SOURCES['arith'], note='(n+1) mod n')))
lanes.append(fixture('scalar-digest-ff-all', 'scalar-digest-to-scalar', ['ff' * 32], 'hex', be32((2 ** 256 - 1) % ORDER_N),
                     dict(SOURCES['arith'], note='(2^256-1) mod n')))
lanes.append(fixture('scalar-digest-mid', 'scalar-digest-to-scalar', ['0f' * 32], 'hex', be32(int('0f' * 32, 16) % ORDER_N),
                     dict(SOURCES['arith'])))
lanes.append(fixture('scalar-add-nm1-plus-1', 'scalar-add256s', [be32(ORDER_N - 1), be32(1)], 'hex', '00' * 32,
                     dict(SOURCES['arith'], note='(n-1)+1 mod n')))
lanes.append(fixture('scalar-add-nm1-plus-nm1', 'scalar-add256s', [be32(ORDER_N - 1), be32(ORDER_N - 1)], 'hex', be32(ORDER_N - 2),
                     dict(SOURCES['arith'], note='(n-1)+(n-1) mod n')))
lanes.append(fixture('scalar-sub-nm1-minus-1', 'scalar-sub256s', [be32(ORDER_N - 1), be32(1)], 'hex', be32(ORDER_N - 2),
                     dict(SOURCES['arith'], note='(n-1)-1 mod n')))
lanes.append(fixture('scalar-sub-one-minus-one', 'scalar-sub256s', [be32(1), be32(1)], 'hex', '00' * 32,
                     dict(SOURCES['arith'], note='1-1 mod n')))
lanes.append(fixture('inverse-one', 'inverse-mod-n', [be32(1)], 'hex', be32(1),
                     dict(SOURCES['arith'], note='1^-1 mod n')))
lanes.append(fixture('inverse-n-minus-1', 'inverse-mod-n', [be32(ORDER_N - 1)], 'hex', be32(ORDER_N - 1),
                     dict(SOURCES['arith'], note='(-1)^-1 == -1')))
K2_INT = int.from_bytes(K2, 'big')
lanes.append(fixture('inverse-k2', 'inverse-mod-n', [be32(K2_INT)], 'hex', be32(pow(K2_INT, -1, ORDER_N)),
                     dict(SOURCES['arith'], note='python pow(a,-1,n)')))

# ---------- ECDSA sign (RFC 6979) ----------
SIGN_KEYS = {'k1': K1, 'k2': K2, 'k3': K3}
K1_D_ZERO_R_PIN = 'a0b37f8fba683cc68f6574cd43b39f0343a50008bf6ccea9d13231d9e7e2e1e4'
sign_results = {}
for kname, kpriv in SIGN_KEYS.items():
    for dname, digest in DIGESTS.items():
        s = sk(kpriv)
        rs_raw = s.sign_digest_deterministic(digest, hashfunc=hashlib.sha256, sigencode=sigencode_string)
        r, svar = int.from_bytes(rs_raw[:32], 'big'), int.from_bytes(rs_raw[32:], 'big')
        s_low = svar if svar <= HALF_N else ORDER_N - svar
        key = f'{kname}_{dname}'
        sign_results[key] = (r, svar, s_low, digest, kpriv)
        if key == 'k1_zero':
            assert be32(r) == K1_D_ZERO_R_PIN, f'RFC6979 oracle drift: {be32(r)} != pinned {K1_D_ZERO_R_PIN}'

PUBS = {k: (pub_compressed(v), pub_uncompressed(v)) for k, v in SIGN_KEYS.items()}
G_UNCOMP_X = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
assert PUBS['k1'][1] == '04' + G_UNCOMP_X + '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8', 'generator point pin drift'

for key, (r, s_raw, s_low, digest, kpriv) in sign_results.items():
    p_c, p_u = PUBS[key.split('_')[0]]
    lanes.append(fixture(f'ecdsa-sign-{key}-raw', 'ecdsa-sign',
                         [kpriv.hex(), digest.hex(), '00'], 'hex', be32(r) + be32(s_raw),
                         dict(SOURCES['sign'], note='raw s as produced')))
    lanes.append(fixture(f'ecdsa-sign-{key}-low-s', 'ecdsa-sign',
                         [kpriv.hex(), digest.hex(), '01'], 'hex', be32(r) + be32(s_low),
                         dict(SOURCES['sign'], note='s > halfN flipped to n-s when applicable')))

# sign rejections
lanes.append(fixture('ecdsa-sign-digest-31-bytes', 'ecdsa-sign', [K1.hex(), 'aa' * 31, '00'], 'error', 'SignMalformedDigest',
                     dict(SOURCES['sign'], note='digest length != 32')))
lanes.append(fixture('ecdsa-sign-zero-priv', 'ecdsa-sign', ['00' * 32, '00' * 32, '00'], 'error', 'PrivateKeyInvalid',
                     dict(SOURCES['sign'], note='zero private key rejected')))
lanes.append(fixture('ecdsa-sign-priv-eq-n', 'ecdsa-sign', [N_BE, '00' * 32, '00'], 'error', 'PrivateKeyInvalid',
                     dict(SOURCES['sign'], note='d == n rejected')))

# ---------- ECDSA verify ----------
for key, (r, s_raw, s_low, digest, kpriv) in sign_results.items():
    kname = key.split('_')[0]
    p_c, _ = PUBS[kname]
    lanes.append(fixture(f'ecdsa-verify-{key}-raw', 'ecdsa-verify',
                         [digest.hex(), be32(r), be32(s_raw), p_c, '00'], 'bool', 'true',
                         dict(SOURCES['sign'], note='raw signature verifies')))
    lanes.append(fixture(f'ecdsa-verify-{key}-low-s', 'ecdsa-verify',
                         [digest.hex(), be32(r), be32(s_low), p_c, '01'], 'bool', 'true',
                         dict(SOURCES['sign'], note='low-s signature verifies under low-S policy')))

# policy rejections: raw s > halfN under low_s=true
policy_lanes = 0
for key, (r, s_raw, s_low, digest, kpriv) in sign_results.items():
    if s_raw > HALF_N:
        policy_lanes += 1
        lanes.append(fixture(f'ecdsa-verify-{key}-high-s-policy', 'ecdsa-verify',
                             [digest.hex(), be32(r), be32(s_raw), PUBS[key.split('_')[0]][0], '01'],
                             'error', 'LowSPolicy',
                             dict(SOURCES['sign'], note='raw high-s rejected by low-S policy')))
print(f'policy-reject lanes: {policy_lanes}')

# wrong digest / wrong key (vectors 2, 5, 7 of the 12, i.e. k1_mid, k2_ff, k3_zero)
for key in ('k1_mid', 'k2_ff', 'k3_zero'):
    r, s_raw, s_low, digest, kpriv = sign_results[key]
    bad = bytearray(digest)
    bad[0] ^= 0x01
    lanes.append(fixture(f'ecdsa-verify-{key}-wrong-digest', 'ecdsa-verify',
                         [bytes(bad).hex(), be32(r), be32(s_raw), PUBS[key.split('_')[0]][0], '00'], 'bool', 'false',
                         dict(SOURCES['sign'], note='single-bit digest flip rejects')))
for key in ('k1_zero', 'k2_late'):
    r, s_raw, s_low, digest, kpriv = sign_results[key]
    other = 'k2' if key.startswith('k1') else 'k1'
    lanes.append(fixture(f'ecdsa-verify-{key}-wrong-key', 'ecdsa-verify',
                         [digest.hex(), be32(r), be32(s_raw), PUBS[other][0], '00'], 'bool', 'false',
                         dict(SOURCES['sign'], note='signature of one key rejects under another key')))

# zero/order scalar rejections in verify
r0, s_raw, _, digest, kpriv = sign_results['k1_zero']
p1 = PUBS['k1'][0]
lanes.append(fixture('ecdsa-verify-r-zero', 'ecdsa-verify', [digest.hex(), '00' * 32, be32(s_raw), p1, '00'],
                     'error', 'ZeroScalarR', dict(SOURCES['sign'], note='r == 0 rejected')))
lanes.append(fixture('ecdsa-verify-s-zero', 'ecdsa-verify', [digest.hex(), be32(r0), '00' * 32, p1, '00'],
                     'error', 'ZeroScalarS', dict(SOURCES['sign'], note='s == 0 rejected')))
lanes.append(fixture('ecdsa-verify-r-eq-n', 'ecdsa-verify', [digest.hex(), N_BE, be32(s_raw), p1, '00'],
                     'error', 'ScalarNotInRange', dict(SOURCES['sign'], note='r == n rejected')))
lanes.append(fixture('ecdsa-verify-r-eq-n-minus-1-ok', 'ecdsa-verify', [digest.hex(), be32(ORDER_N - 1), be32(s_raw), p1, '00'],
                     'bool', 'false', dict(SOURCES['sign'], note='r == n-1 accepted, wrong point fails verify')))

# public key encoding rejections
lanes.append(fixture('ecdsa-verify-pub-prefix-00', 'ecdsa-verify', [digest.hex(), be32(r0), be32(s_raw), '00' + '11' * 32, '00'],
                     'error', 'PublicKeyInvalid', dict(SOURCES['sign'], note='prefix 0x00 rejected')))
lanes.append(fixture('ecdsa-verify-pub-prefix-05', 'ecdsa-verify', [digest.hex(), be32(r0), be32(s_raw), '05' + p1[2:], '00'],
                     'error', 'PublicKeyInvalid', dict(SOURCES['sign'], note='prefix 0x05 rejected')))
offcurve_x = int(G_UNCOMP_X, 16)
offcurve_y = offcurve_x  # y^2 != x^3+7 (checked below)
assert pow(offcurve_y, 2, P) != (pow(offcurve_x, 3, P) + 7) % P, 'off-curve fixture accidentally on-curve'
lanes.append(fixture('ecdsa-verify-pub-off-curve', 'ecdsa-verify',
                     [digest.hex(), be32(r0), be32(s_raw),
                      '04' + offcurve_x.to_bytes(32, 'big').hex() + offcurve_y.to_bytes(32, 'big').hex(), '00'],
                     'error', 'PublicKeyInvalid', dict(SOURCES['sign'], note='y^2 != x^3+7 rejected')))

# ---------- DER lanes ----------
def der_int(name, value_bytes):
    v = value_bytes.lstrip(b'\x00') or b'\x00'
    pad = b'\x00' if v[0] & 0x80 else b''
    return b'\x02' + bytes([len(pad) + len(v)]) + pad + v


def der_seq(r_bytes, s_bytes):
    body = der_int('r', r_bytes) + der_int('s', s_bytes)
    return b'\x30' + bytes([len(body)]) + body


r_bytes = r0.to_bytes(32, 'big')
s_bytes = s_raw.to_bytes(32, 'big')
DER_OK = der_seq(r_bytes, s_bytes).hex()
lanes.append(fixture('der-parse-valid', 'der-parse', [DER_OK], 'hex', be32(r0) + be32(s_raw),
                     dict(SOURCES['der'], note='valid minimal DER parses to r||s')))
lanes.append(fixture('der-parse-bad-seq-tag', 'der-parse', ['31' + DER_OK[2:]], 'error', 'BadSequence',
                     dict(SOURCES['der'], note='SEQUENCE tag must be 0x30')))
lanes.append(fixture('der-parse-trailing', 'der-parse', [DER_OK + '00'], 'error', 'Trailing',
                     dict(SOURCES['der'], note='bytes after SEQUENCE rejected')))
r_zero = b'\x02\x01\x00'
s_part = der_int('s', s_bytes)
body = r_zero + s_part
lanes.append(fixture('der-parse-r-zero', 'der-parse', ['30' + bytes([len(body)]).hex() + body.hex()], 'error', 'ZeroValue',
                     dict(SOURCES['der'], note='r == 0 rejected')))
s_n = b'\x00' + ORDER_N.to_bytes(32, 'big')  # sign-bit pad required, INTEGER length 33
r_part = der_int('r', r_bytes)
body = r_part + b'\x02' + bytes([len(s_n)]) + s_n
lanes.append(fixture('der-parse-s-ge-n', 'der-parse', ['30' + bytes([len(body)]).hex() + body.hex()], 'error', 'OutOfRange',
                     dict(SOURCES['der'], note='s == n rejected')))
r_neg = b'\x80' + r_bytes[1:]  # high bit set, no sign pad
r_int_neg = b'\x02' + bytes([len(r_neg)]) + r_neg
body = r_int_neg + s_part
lanes.append(fixture('der-parse-negative-r', 'der-parse', ['30' + bytes([len(body)]).hex() + body.hex()], 'error', 'NegativeInteger',
                     dict(SOURCES['der'], note='high bit without sign pad rejected')))
r_red = b'\x00' + b'\x7f' + r_bytes[2:]  # redundant 0x00 not required by sign bit
r_int_red = b'\x02' + bytes([len(r_red)]) + r_red
body = r_int_red + s_part
lanes.append(fixture('der-parse-redundant-zero', 'der-parse', ['30' + bytes([len(body)]).hex() + body.hex()], 'error', 'RedundantZero',
                     dict(SOURCES['der'], note='unnecessary leading zero rejected')))

# ---------- BRC-42 (published vectors) ----------
PRIV_VECTORS = [
    ('033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1',
     '6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede',
     'f3WCaUmnN9U=',
     '761656715bbfa172f8f9f58f5af95d9d0dfd69014cfdcacc9a245a10ff8893ef'),
    ('027775fa43959548497eb510541ac34b01d5ee9ea768de74244a4a25f7b60fae8d',
     'cab2500e206f31bc18a8af9d6f44f0b9a208c32d5cca2b22acfe9d1a213b2f36',
     '2Ska++APzEc=',
     '09f2b48bd75f4da6429ac70b5dce863d5ed2b350b6f2119af5626914bdb7c276'),
    ('0338d2e0d12ba645578b0955026ee7554889ae4c530bd7a3b6f688233d763e169f',
     '7a66d0896f2c4c2c9ac55670c71a9bc1bdbdfb4e8786ee5137cea1d0a05b6f20',
     'cN/yQ7+k7pg=',
     '7114cd9afd1eade02f76703cc976c241246a2f26f5c4b7a3a0150ecc745da9f0'),
    ('02830212a32a47e68b98d477000bde08cb916f4d44ef49d47ccd4918d9aaabe9c8',
     '6e8c3da5f2fb0306a88d6bcd427cbfba0b9c7f4c930c43122a973d620ffa3036',
     'm2/QAsmwaA4=',
     'f1d6fb05da1225feeddd1cf4100128afe09c3c1aadbffbd5c8bd10d329ef8f40'),
    ('03f20a7e71c4b276753969e8b7e8b67e2dbafc3958d66ecba98dedc60a6615336d',
     'e9d174eff5708a0a41b32624f9b9cc97ef08f8931ed188ee58d5390cad2bf68e',
     'jgpUIjWFlVQ=',
     'c5677c533f17c30f79a40744b18085632b262c0c13d87f3848c385f1389f79a6'),
]
PUB_VECTORS = [
    ('583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c',
     '02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc',
     'IBioA4D/OaE=',
     '03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f'),
    ('2c378b43d887d72200639890c11d79e8f22728d032a5733ba3d7be623d1bb118',
     '039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f',
     'PWYuo9PDKvI=',
     '0398cdf4b56a3b2e106224ff3be5253afd5b72de735d647831be51c713c9077848'),
    ('d5a5f70b373ce164998dff7ecd93260d7e80356d3d10abf928fb267f0a6c7be6',
     '02745623f4e5de046b6ab59ce837efa1a959a8f28286ce9154a4781ec033b85029',
     'X9pnS+bByrM=',
     '0273eec9380c1a11c5a905e86c2d036e70cbefd8991d9a0cfca671f5e0bbea4a3c'),
    ('46cd68165fd5d12d2d6519b02feb3f4d9c083109de1bfaa2b5c4836ba717523c',
     '031e18bb0bbd3162b886007c55214c3c952bb2ae6c33dd06f57d891a60976003b1',
     '+ktmYRHv3uQ=',
     '034c5c6bf2e52e8de8b2eb75883090ed7d1db234270907f1b0d1c2de1ddee5005d'),
    ('7c98b8abd7967485cfb7437f9c56dd1e48ceb21a4085b8cdeb2a647f62012db4',
     '03c8885f1e1ab4facd0f3272bb7a48b003d2e608e1619fb38b8be69336ab828f37',
     'PPfDTTcl1ao=',
     '03304b41cfa726096ffd9d8907fe0835f888869eda9653bca34eb7bcab870d3779'),
]


def _point_of(sec_hex):
    vk = ecdsa.VerifyingKey.from_string(bytes.fromhex(sec_hex), curve=SECP256k1)
    return vk.pubkey.point


def _sec_compressed(point):
    order = SECP256k1.order
    x, y = point.x(), point.y()
    prefix = b'\x02' if y % 2 == 0 else b'\x03'
    return (prefix + x.to_bytes(32, 'big')).hex()


def brc42_oracle_private(priv_hex, spub_hex, invoice_bytes):
    """Recompute the BRC-42 private derivation with python-ecdsa point math."""
    order = SECP256k1.order
    priv = int(priv_hex, 16)
    point = _point_of(spub_hex)
    shared = point * priv
    shared_sec = _sec_compressed(shared)
    shared_bytes = bytes.fromhex(shared_sec)
    tweak = int.from_bytes(hmac.new(shared_bytes, invoice_bytes, hashlib.sha256).digest(), 'big') % order
    return be32((priv + tweak) % order)


def brc42_oracle_public(priv_hex, rpub_hex, invoice_bytes):
    order = SECP256k1.order
    priv = int(priv_hex, 16)
    point = _point_of(rpub_hex)
    shared = point * priv
    shared_bytes = bytes.fromhex(_sec_compressed(shared))
    tweak = int.from_bytes(hmac.new(shared_bytes, invoice_bytes, hashlib.sha256).digest(), 'big') % order
    child = point + tweak * SECP256k1.generator
    return _sec_compressed(child)


for i, (spub, rpriv, invoice, expected) in enumerate(PRIV_VECTORS, 1):
    inv = invoice.encode('utf-8')
    assert brc42_oracle_private(rpriv, spub, inv) == expected, f'BRC-42 oracle mismatch (private vector {i})'
    lanes.append(fixture(f'brc42-private-{i}', 'brc42-child-private',
                         [rpriv, spub, inv.hex()], 'hex', expected,
                         dict(SOURCES['brc42'], note='published private-derivation vector', spec='0042.md:82-112')))
for i, (rpriv, spub, invoice, expected) in enumerate(PUB_VECTORS, 1):
    inv = invoice.encode('utf-8')
    assert brc42_oracle_public(rpriv, spub, inv) == expected, f'BRC-42 oracle mismatch (public vector {i})'
    lanes.append(fixture(f'brc42-public-{i}', 'brc42-child-public',
                         [rpriv, spub, inv.hex()], 'hex', expected,
                         dict(SOURCES['brc42'], note='published public-derivation vector', spec='0042.md:114-130')))

# late-byte sensitivity: mutate first and last invoice bytes of vector 1 (private)
spub, rpriv, invoice, _ = PRIV_VECTORS[0]
inv = invoice.encode('utf-8')
mut_first = bytes([inv[0] ^ 0x01]) + inv[1:]
mut_last = inv[:-1] + bytes([inv[-1] ^ 0x01])
lanes.append(fixture('brc42-private-mutated-first-byte', 'brc42-child-private',
                     [rpriv, spub, mut_first.hex()], 'hex', brc42_oracle_private(rpriv, spub, mut_first),
                     dict(SOURCES['brc42'], note='first invoice byte flips the child key')))
lanes.append(fixture('brc42-private-mutated-last-byte', 'brc42-child-private',
                     [rpriv, spub, mut_last.hex()], 'hex', brc42_oracle_private(rpriv, spub, mut_last),
                     dict(SOURCES['brc42'], note='last invoice byte flips the child key')))
lanes.append(fixture('brc42-private-zero-priv', 'brc42-child-private', ['00' * 32, spub, inv.hex()], 'error',
                     'PrivateKeyInvalid', dict(SOURCES['brc42'], note='zero private key rejected')))
lanes.append(fixture('brc42-public-bad-prefix', 'brc42-child-public', [rpriv, '05' + spub[2:], inv.hex()], 'error',
                     'PublicKeyInvalid', dict(SOURCES['brc42'], note='prefix 0x05 rejected')))

# ---------- Historical closure: combined ECDSA sign+verify & real-curve secp256k1 (bsv-plan-crypto-historical-closure) ----------
CLOSURE_ECDSA_SRC = {
    'name': 'python-ecdsa 0.19.2 SECP256k1 RFC 6979 low-S sign+verify (bsv-crypto.1)',
    'revision': 'python-ecdsa 0.19.2',
    'oracle': 'python-ecdsa sign_digest_deterministic + VerifyingKey.verify_digest',
}
CLOSURE_CURVE_SRC = {
    'name': 'python-ecdsa 0.19.2 SECP256k1 exact elliptic curve point arithmetic (bsv-crypto.2)',
    'revision': 'python-ecdsa 0.19.2',
    'oracle': 'python-ecdsa SECP256k1.generator scalar/point addition and doubling mod p',
}

for key in ('k2_mid', 'k3_ff'):
    r_v, _s_raw, s_low, digest, kpriv = sign_results[key]
    kname = key.split('_')[0]
    p_c, _ = PUBS[kname]
    vk = sk(kpriv).get_verifying_key()
    assert vk.verify_digest(bytes.fromhex(be32(r_v) + be32(s_low)), digest, sigdecode=ecdsa.util.sigdecode_string)
    lanes.append(fixture(f'ecdsa-sign-and-verify-{key.replace("_", "-")}', 'ecdsa-sign-and-verify-hex',
                         [kpriv.hex(), digest.hex(), p_c], 'hex', be32(r_v) + be32(s_low),
                         dict(CLOSURE_ECDSA_SRC, note='sign(m,k) matches independent low-S oracle AND verify(sign(m,k),m,K)==true')))

_r2, _s2raw, _s2low, _d_mid, _k2p = sign_results['k2_mid']
lanes.append(fixture('ecdsa-sign-verify-k2-mid-wrong-key', 'ecdsa-sign-verify',
                     [_k2p.hex(), _d_mid.hex(), PUBS['k3'][0]], 'bool', 'false',
                     dict(CLOSURE_ECDSA_SRC, note='verify(sign(m,k2),m,K3)==false (wrong key rejection control)')))
_d_mid_bad = bytearray(_d_mid)
_d_mid_bad[0] ^= 0x01
lanes.append(fixture('ecdsa-sign-verify-k2-mid-wrong-digest', 'ecdsa-sign-verify-digest',
                     [_k2p.hex(), _d_mid.hex(), bytes(_d_mid_bad).hex(), PUBS['k2'][0]], 'bool', 'false',
                     dict(CLOSURE_ECDSA_SRC, note='verify(sign(m,k2),m^1,K2)==false (wrong message rejection control)')))

PT_G = GEN
PT_2G = GEN + GEN
PT_K1 = int.from_bytes(K1, 'big') * GEN
PT_K2 = int.from_bytes(K2, 'big') * GEN
PT_K3 = int.from_bytes(K3, 'big') * GEN
PT_NEG_K2 = (ORDER_N - int.from_bytes(K2, 'big')) * GEN
assert PT_K2 + PT_NEG_K2 == ecdsa.ellipticcurve.INFINITY
PT_2K2 = PT_K2 + PT_K2
PT_ASSOC_1_LHS = (PT_G + PT_2G) + PT_K2
PT_ASSOC_1_RHS = PT_G + (PT_2G + PT_K2)
assert PT_ASSOC_1_LHS == PT_ASSOC_1_RHS
PT_ASSOC_2_LHS = (PT_K1 + PT_K2) + PT_K3
PT_ASSOC_2_RHS = PT_K1 + (PT_K2 + PT_K3)
assert PT_ASSOC_2_LHS == PT_ASSOC_2_RHS

lanes.append(fixture('secp256k1-identity-left-k2g', 'secp256k1-add', ['00', _sec_compressed(PT_K2)], 'hex',
                     _sec_compressed(PT_K2), dict(CLOSURE_CURVE_SRC, note='O + (K2*G) == K2*G')))
lanes.append(fixture('secp256k1-identity-right-k2g', 'secp256k1-add', [_sec_compressed(PT_K2), '00'], 'hex',
                     _sec_compressed(PT_K2), dict(CLOSURE_CURVE_SRC, note='(K2*G) + O == K2*G')))
lanes.append(fixture('secp256k1-inverse-k2g', 'secp256k1-add', [_sec_compressed(PT_K2), _sec_compressed(PT_NEG_K2)], 'hex',
                     '00', dict(CLOSURE_CURVE_SRC, note='(K2*G) + (-(K2*G)) == O')))
lanes.append(fixture('secp256k1-double-g', 'secp256k1-double', [_sec_compressed(PT_G)], 'hex',
                     _sec_compressed(PT_2G), dict(CLOSURE_CURVE_SRC, note='CheckedDouble(G) == 2G')))
lanes.append(fixture(
    'secp256k1-original-double-vector', 'secp256k1-original-double-vector', [],
    'hex', _sec_compressed(PT_2G),
    dict(CLOSURE_CURVE_SRC, note='Original law calls JacobianDouble(generator()) and checks JacobianEq to twoG; independent compressed SEC oracle for the same result.')))
assert GEN + (-GEN) == ecdsa.ellipticcurve.INFINITY
assert PT_2G + GEN == GEN + PT_2G == 3 * GEN
for case, expected, note in (
    ('add-duplicate', _sec_compressed(PT_2G), 'JacobianAdd(G, G) equals twoG.'),
    ('neg-vector', '00', 'JacobianAdd(G, pt_neg(G)) returns the Infinity constructor.'),
    ('assoc-vector', _sec_compressed(3 * GEN), 'JacobianAdd(twoG, G) equals JacobianAdd(G, twoG) and encodes 3G.'),
    ('scalar-two', _sec_compressed(2 * GEN), 'ScalarMul(2, G) equals twoG.'),
):
    name = 'secp256k1-original-' + case
    lanes.append(fixture(name, name, [], 'hex', expected, dict(CLOSURE_CURVE_SRC, note=note)))
lanes.append(fixture('secp256k1-double-k2g', 'secp256k1-double', [_sec_compressed(PT_K2)], 'hex',
                     _sec_compressed(PT_2K2), dict(CLOSURE_CURVE_SRC, note='CheckedDouble(K2*G) == 2*(K2*G)')))
lanes.append(fixture('secp256k1-double-infinity', 'secp256k1-double', ['00'], 'hex',
                     '00', dict(CLOSURE_CURVE_SRC, note='CheckedDouble(O) == O')))
lanes.append(fixture('secp256k1-add-self-k2g', 'secp256k1-add', [_sec_compressed(PT_K2), _sec_compressed(PT_K2)], 'hex',
                     _sec_compressed(PT_2K2), dict(CLOSURE_CURVE_SRC, note='CheckedAdd(K2*G, K2*G) == 2*(K2*G)')))
lanes.append(fixture('secp256k1-assoc-g-2g-k2g', 'secp256k1-assoc',
                     [_sec_compressed(PT_G), _sec_compressed(PT_2G), _sec_compressed(PT_K2)], 'hex',
                     _sec_compressed(PT_ASSOC_1_LHS), dict(CLOSURE_CURVE_SRC, note='(G + 2G) + K2*G == G + (2G + K2*G)')))
lanes.append(fixture('secp256k1-assoc-k1-k2-k3', 'secp256k1-assoc',
                     [_sec_compressed(PT_K1), _sec_compressed(PT_K2), _sec_compressed(PT_K3)], 'hex',
                     _sec_compressed(PT_ASSOC_2_LHS), dict(CLOSURE_CURVE_SRC, note='(K1*G + K2*G) + K3*G == K1*G + (K2*G + K3*G)')))
lanes.append(fixture('secp256k1-add-off-curve-reject', 'secp256k1-add',
                     ['04' + offcurve_x.to_bytes(32, 'big').hex() + offcurve_y.to_bytes(32, 'big').hex(), _sec_compressed(PT_G)],
                     'error', 'PublicKeyInvalid', dict(CLOSURE_CURVE_SRC, note='off-curve point rejected by SEC decode')))

# Same public test inputs as bsv_plan_crypto_sign_prep_then_verify.
fixed_digest = bytes(32)
fixed_key = ecdsa.SigningKey.from_secret_exponent(1, curve=SECP256k1)
fixed_r, fixed_s = fixed_key.sign_digest(fixed_digest, k=1, sigencode=lambda r, s, _: (r, s))
fixed_s = min(fixed_s, ORDER_N - fixed_s)
assert fixed_key.verifying_key.verify_digest(
    sigencode_string(fixed_r, fixed_s, ORDER_N), fixed_digest)
lanes.append(fixture(
    'crypto-check-sign-prep-k1-original', 'crypto-check-sign-prep-k1-original', [],
    'bool', 'true', {
        'name': 'Original fixed-nonce secp256k1 sign preparation and verification',
        'revision': 'python-ecdsa 0.19.2',
        'oracle': 'SigningKey.sign_digest(k=1), low-S normalization, VerifyingKey.verify_digest',
        'note': 'Private test scalar 1, nonce 1, zero digest, low-S, uncompressed generator public key; expected typed Done{True{}}.',
    }))

# ---------- CHECKSIG (SigContext lanes, driver-only) ----------
TX = {
    'version': 2,
    'locktime': 0,
    'input_index': 0,
    'source_satoshis': 100000,
    'inputs': [{'txid': '11' * 32, 'vout': 1, 'sequence': 4294967295}],
    'outputs': [
        {'amount': 50000, 'script': '76a9149d406276064c6e10bd9ebc096aa7a372ff4b65ff88ac'},
        {'amount': 40000, 'script': '76a914ed7b7a8910e6cfb26418ad73c04da734e069496c88ac'},
    ],
}
SCRIPT_P2PKH_A = TX['outputs'][0]['script']
PUB_A = '029460537fce31add16b4056f8af054c2018df4ae118f00ccf7c519714bf0f5fb7'
PUB_B = '03b3cdc640968020354df274114ee081ad918b8c8c77f7bcac53da682caaa50d46'
SIG_FORKID_ALL = '3045022100d0c1f344aebfc2b7f4a103ad1c225d27278e8f8920460c6013e3f44857cdb7ec022050931526e3d67e8bd7c170254f0166c5544c5ee6f3a5f4e5fbb9498821629cfb41'
SIG_FORKID_ALL_B = '3046022100d8ac097e9416f2d26b434ddd6cd72c5c3086f34fd586005fc9c48db9c7e5a242022100f2560f59ab9b33e8ea7bd9809ebfbc4c51137ed0f08a3812fcf85bcc1cd8fcfd41'
SIG_LEGACY_01 = '3045022100b04d36886d923f9a5703edcb3b677dd1911477f16b2d30682d496c5b67b0a50802206593357e4d4215e51c4620a861e904c85b29d05806deaf0087e5504894605ca601'
SIG_LEGACY_41 = '3045022100ab45515c6a701de5488efeb13d3ba986b5dbd21d72e9f1d83570c0f971f21ee0022061592d48178f1f05e5e27475079539ebb46e2d5712b6f2acd1c42d347a0672a741'
HIGH_S_SIG = '3046022100cc5f3dee9c7436a0fc5a010fc9226d3c4a5f44e4320cf004200c1db5da049103022100b4a43a686fb4d610bc65ce0610ac99c6e66c77ef4e10aecf0b4c4e3d04ff44e441'

# Independent recomputation of the BIP-143 digest (double-SHA256 preimage).
def ser_u32le(n):
    return n.to_bytes(4, 'little')


def ser_u64le(n):
    return n.to_bytes(8, 'little')


def ser_varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + n.to_bytes(2, 'little')
    if n <= 0xffffffff:
        return b'\xfe' + n.to_bytes(4, 'little')
    return b'\xff' + n.to_bytes(8, 'little')


def ser_outputs(outputs):
    # BIP-143 hashOutputs: double-SHA256 of concatenated output records,
    # without a varint output-count prefix.
    out = b''
    for o in outputs:
        script = bytes.fromhex(o['script'])
        out += ser_u64le(o['amount']) + ser_varint(len(script)) + script
    return out


def bip143_digest(tx, script_hex, scope):
    outpoint_all = b''.join(bytes.fromhex(i['txid'])[::-1] + i['vout'].to_bytes(4, 'little') for i in tx['inputs'])
    prevout_hash = hashlib.sha256(hashlib.sha256(outpoint_all).digest()).digest()
    seq_hash = hashlib.sha256(hashlib.sha256(
        b''.join(i['sequence'].to_bytes(4, 'little') for i in tx['inputs'])).digest()).digest()
    out_hash = hashlib.sha256(hashlib.sha256(ser_outputs(tx['outputs'])).digest()).digest()
    script = bytes.fromhex(script_hex)
    outpoint = bytes.fromhex(tx['inputs'][tx['input_index']]['txid'])[::-1] + tx['inputs'][tx['input_index']]['vout'].to_bytes(4, 'little')
    preimage = (ser_u32le(tx['version']) + prevout_hash + seq_hash + outpoint +
                ser_varint(len(script)) + script +
                ser_u64le(tx['source_satoshis']) + ser_u32le(tx['inputs'][tx['input_index']]['sequence']) +
                out_hash + ser_u32le(tx['locktime']) + ser_u32le(scope))
    return hashlib.sha256(hashlib.sha256(preimage).digest()).hexdigest()


DIGEST_PINNED = 'f0641c25d6688812c439cbff31a009af56275a91f8e1aa31e510f7631b4becda'
recomputed = bip143_digest(TX, SCRIPT_P2PKH_A, 0x41)
assert recomputed == DIGEST_PINNED, f'BIP-143 digest drift: {recomputed}'
sig_check = sk(bytes.fromhex('c9afa9d845ba75166b5c2157677963a03caee32f5a6534a8821cf2a79ef79cab'))
rs = sig_check.sign_digest_deterministic(bytes.fromhex(DIGEST_PINNED), hashfunc=hashlib.sha256, sigencode=sigencode_string)
print('RFC6979 half of pinned sig recomputes to r =', rs.hex()[:64])

FLAGS_BASE = {'fork_id_enabled': True, 'ignore_chronicle': False, 'nullfail': False,
              'require_low_s': False, 'chronicle_enabled': False, 'null_dummy': True}


def checksig_fixture(fid, op, stack_hex, context_override, flags_override, ekind, evalue, note):
    flags = dict(FLAGS_BASE)
    flags.update(flags_override or {})
    context = {'tx': TX, 'script': SCRIPT_P2PKH_A, 'separator': None,
               'input_index': TX['input_index'], 'source_satoshis': TX['source_satoshis'],
               'flags': flags}
    context.update(context_override or {})
    return {'id': fid, 'capability': op,
            'stack': list(stack_hex),
            'context': context,
            'expected': {'kind': ekind, 'value': evalue},
            'source': dict(SOURCES['checksig'], note=note)}


def mutate_der_tag(sig_hex):
    b = bytearray.fromhex(sig_hex)
    b[2] = 0x03  # INTEGER tag -> not INTEGER
    return b.hex()


def flip_byte(sig_hex, idx):
    b = bytearray.fromhex(sig_hex)
    b[idx] ^= 0x01
    return b.hex()


CHECK_LANES = [
    checksig_fixture('checksig-forkid-all-valid', 'checksig', [PUB_A, SIG_FORKID_ALL], None, None, 'stack', 'true-push',
                     'BIP-143 FORKID|ALL, correct context pushes 1'),
    checksig_fixture('checksig-wrong-amount', 'checksig', [PUB_A, SIG_FORKID_ALL], {'source_satoshis': TX['source_satoshis'] + 1}, None,
                     'stack', 'false-push', 'BIP-143 commits to source amount; +1 sat rejects'),
    checksig_fixture('checksig-wrong-key', 'checksig', [PUB_B, SIG_FORKID_ALL], None, None, 'stack', 'false-push',
                     'signature under a different pubkey rejects'),
    checksig_fixture('checksig-legacy-0x01-forkclear', 'checksig', [PUB_A, SIG_LEGACY_01], None, None,
                     'stack', 'true-push', 'FORKID bit clear routes to OTDA digest'),
    checksig_fixture('checksig-legacy-0x41-noforkid', 'checksig', [PUB_A, SIG_LEGACY_41], None, {'fork_id_enabled': False},
                     'stack', 'true-push', 'FORKID bit set with context disabled routes to OTDA'),
    checksig_fixture('checksig-flipped-sig-byte', 'checksig', [PUB_A, flip_byte(SIG_FORKID_ALL, 6)], None, None,
                     'stack', 'false-push', 'single-bit corruption of r encoding keeps DER valid, fails verify'),
    checksig_fixture('checksig-require-low-s-fail', 'checksig', [PUB_A, HIGH_S_SIG], None, {'require_low_s': True},
                     'error', 'LowSRequired', 'raw high-S rejected at the encoding gate'),
    checksig_fixture('checksig-der-bad-integer-tag', 'checksig', [PUB_A, mutate_der_tag(SIG_FORKID_ALL)], None, None,
                     'error', 'BadSignatureEncoding', 'INTEGER tag must be 0x02'),
    checksig_fixture('checksig-der-too-short', 'checksig', [PUB_A, '3045022100'], None, None,
                     'error', 'BadSignatureEncoding', 'DER shorter than minimal rejected'),
    checksig_fixture('checksig-bad-pubkey-prefix', 'checksig', ['05' + PUB_A[2:], SIG_FORKID_ALL], None, None,
                     'error', 'BadPublicKeyEncoding', 'prefix 0x05 rejected'),
    checksig_fixture('checksig-insufficient-stack', 'checksig', [PUB_A], None, None,
                     'error', 'InsufficientStackItems', 'pubkey without signature cannot execute'),
    checksig_fixture('checksigverify-valid', 'checksigverify', [PUB_A, SIG_FORKID_ALL], None, None,
                     'stack', 'empty', 'CHECKSIGVERIFY success empties the used items'),
    checksig_fixture('checksigverify-wrong-amount', 'checksigverify', [PUB_A, SIG_FORKID_ALL],
                     {'source_satoshis': TX['source_satoshis'] + 1}, None, 'error', 'CheckSigVerifyFailed',
                     'CHECKSIGVERIFY turns a false push into an error'),
    checksig_fixture('checkmultisig-2of2-valid', 'checkmultisig', ['02', PUB_B, PUB_A, '02', SIG_FORKID_ALL_B, SIG_FORKID_ALL, ''],
                     None, None, 'stack', 'true-push', '2-of-2 with matching sigs pushes 1'),
    checksig_fixture('checkmultisig-2of2-nonempty-dummy', 'checkmultisig', ['02', PUB_B, PUB_A, '02', SIG_FORKID_ALL_B, SIG_FORKID_ALL, '01'],
                     None, None, 'error', 'NullDummy', 'non-empty multisig dummy rejected (Genesis NULLDUMMY)'),
    checksig_fixture('checkmultisig-wrong-profile-sig', 'checkmultisig', ['02', PUB_B, PUB_A, '02', SIG_FORKID_ALL_B, SIG_LEGACY_41, ''],
                     None, None, 'stack', 'false-push', 'sig under the wrong sighash profile does not match'),
]

n_check = len(CHECK_LANES)
fixtures_path = os.path.join(HERE, 'fixtures.jsonl')
# Preserve any retained supplemental fixtures already present in fixtures.jsonl
# (e.g. BRC-43 / DER-roundtrip / RFC6979-nonce / BRC-42 tweak-sum lanes) that
# are not synthesized by this generator.
gen_ids = {lane['id'] for lane in lanes}
preserved = []
if os.path.exists(fixtures_path):
    with open(fixtures_path, 'r', encoding='utf-8') as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            if obj['id'] not in gen_ids:
                preserved.append(obj)
all_lanes = lanes + preserved
with open(fixtures_path, 'w', encoding='utf-8', newline='\n') as f:
    for lane in all_lanes:
        f.write(json.dumps(lane, separators=(',', ':')) + '\n')
with open(os.path.join(HERE, 'checksig.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for lane in CHECK_LANES:
        f.write(json.dumps(lane, separators=(',', ':')) + '\n')
print(f'wrote {len(all_lanes)} hex-arg lanes to fixtures.jsonl ({len(lanes)} generated, {len(preserved)} preserved)')
print(f'wrote {n_check} SigContext lanes to checksig.jsonl')
