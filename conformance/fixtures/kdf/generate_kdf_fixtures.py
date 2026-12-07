#!/usr/bin/env python3
"""Regenerate the retained SHA-512/HMAC/PBKDF2 regression fixtures.

Expected bytes NEVER come from the Bend implementation. They are derived from
Python's standard-library ``hashlib`` (SHA-512, SHA-256) and ``hmac`` / the
C-backed ``hashlib.pbkdf2_hmac``. The BRC-75 mnemonic profile is pinned against
the published private key in ReferenceRepos/BRCs/key-derivation/0075.md and is
asserted here; regeneration aborts on any drift.

Outputs (both derived from the same pinned lane list):
  fixtures.jsonl  readable fixture records with decimal iteration/count fields
  kdf_batch.txt   pipe-delimited batch consumed by conformance/kdf_runner.bend
                  (counts are encoded as fixed-width big-endian hex)

Usage: python conformance/fixtures/kdf/generate_kdf_fixtures.py
"""
import hashlib
import hmac
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def lane(fid, cap, args, ekind, evalue, source):
    return {'id': fid, 'capability': cap, 'args': list(args),
            'expected': {'kind': ekind, 'value': evalue}, 'source': source}


ORACLE = {'oracle': 'python hashlib/hmac (SHA-512, SHA-256, PBKDF2-HMAC-SHA512)',
          'revision': 'CPython standard library',
          'note': 'independent of the Bend implementation under test'}

lanes = []


def sha_arg(b):
    return b.hex()


def count_hex(n, width):
    return n.to_bytes(width, 'big').hex()


def add_sha(fid, msg, source):
    lanes.append(lane(fid, 'sha512', [sha_arg(msg)], 'hex',
                      hashlib.sha512(msg).hexdigest(), source))


# ---------- SHA-512: empty, abc, padding boundaries, multi-block ----------
add_sha('sha512-empty', b'', dict(ORACLE, note='empty message'))
add_sha('sha512-abc', b'abc', dict(ORACLE, note='NIST/FIPS abbreviated vector'))
add_sha('sha512-boundary-111', bytes(range(111)), dict(ORACLE, note='L mod 128 = 111 (one pad block)'))
add_sha('sha512-boundary-112', bytes(range(112)), dict(ORACLE, note='L mod 128 = 112 (one pad block)'))
add_sha('sha512-boundary-112-zero', b'\x00' * 112, dict(ORACLE, note='all-zero 112-byte message'))
add_sha('sha512-two-block', bytes(range(200)), dict(ORACLE, note='multi-block message'))


def add_hmac(fid, key, msg, source):
    mac = hmac.new(key, msg, hashlib.sha512).digest()
    lanes.append(lane(fid, 'hmac512', [sha_arg(key), sha_arg(msg)], 'hex', mac.hex(), source))


# ---------- HMAC-SHA512: RFC 4231 vectors + long-key normalization ----------
add_hmac('hmac-rfc4231-1', b'\x0b' * 20, b'Hi There',
         dict(ORACLE, note='RFC 4231 test case 1'))
add_hmac('hmac-rfc4231-2', b'Jefe', b'what do ya want for nothing?',
         dict(ORACLE, note='RFC 4231 test case 2'))
add_hmac('hmac-long-key', bytes((i * 7 + 3) & 0xff for i in range(200)), b'long key message',
         dict(ORACLE, note='key > 128 bytes must be SHA-512 digested first'))
add_hmac('hmac-empty-msg', b'\x0b' * 20, b'',
         dict(ORACLE, note='empty message'))


def add_pbkdf2(fid, pw, salt, iters, dklen, source):
    out = hashlib.pbkdf2_hmac('sha512', pw, salt, iters, dklen)
    lanes.append(lane(fid, 'pbkdf2', [sha_arg(pw), sha_arg(salt), count_hex(iters, 2), count_hex(dklen, 1)],
                      'hex', out.hex(), source))


# ---------- PBKDF2: short profiles plus the pinned BRC-75/BIP-39 profile ----------
SRC_SHORT = dict(ORACLE, note='short PBKDF2-HMAC-SHA512 profile')
add_pbkdf2('pbkdf2-1iter', b'password', b'salt', 1, 64, SRC_SHORT)
add_pbkdf2('pbkdf2-2iter', b'password', b'salt', 2, 64, SRC_SHORT)
add_pbkdf2('pbkdf2-3iter-32bytes', b'pass', b'salty', 3, 32, SRC_SHORT)
add_pbkdf2('pbkdf2-empty-pw', b'', b'salt', 1, 64, SRC_SHORT)

MNEMONIC = 'dial tunnel valid cry exhaust stand match purse hope since demand palace'
SEED = hashlib.pbkdf2_hmac('sha512', MNEMONIC.encode('utf-8'), b'mnemonic', 2048, 64)
PRIV = hashlib.sha256(SEED).hexdigest()
assert PRIV == '1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250', \
    'BRC-75 published private key pin drift: ' + PRIV
add_pbkdf2('pbkdf2-brc75-mnemonic-2048', MNEMONIC.encode('utf-8'), b'mnemonic', 2048, 64,
           {'oracle': 'BRC-75 published vector, recomputed with hashlib.pbkdf2_hmac',
            'revision': 'ReferenceRepos/BRCs/key-derivation/0075.md',
            'note': 'sha256(seed) pinned to published private key'})

# ---------- invalid parameter rejection ----------
lanes.append(lane('pbkdf2-zero-iterations', 'pbkdf2',
                  [b'password'.hex(), b'salt'.hex(), count_hex(0, 2), count_hex(64, 1)],
                  'error', 'BadIterations', dict(ORACLE, note='iteration count must be positive')))
lanes.append(lane('pbkdf2-zero-dklen', 'pbkdf2',
                  [b'password'.hex(), b'salt'.hex(), count_hex(1, 2), count_hex(0, 1)],
                  'error', 'BadDkLen', dict(ORACLE, note='output length must be positive')))


with open(os.path.join(HERE, 'fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for x in lanes:
        f.write(json.dumps(x, separators=(',', ':')) + '\n')

with open(os.path.join(HERE, 'kdf_batch.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for x in lanes:
        cap = x['capability']
        fields = x['args']
        e = x['expected']
        f.write('|'.join([x['id'], cap] + fields + [e['kind'], e['value']]) + '\n')

print('wrote', len(lanes), 'lanes to fixtures.jsonl and kdf_batch.txt')
print('BRC-75 seed:', SEED.hex())
print('BRC-75 private key pin:', PRIV)
