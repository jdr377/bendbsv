#!/usr/bin/env python3
"""
Refresh generator-owned rows in the retained wire regression suite.

  conformance/fixtures/wire/fixtures.jsonl   hex-argument lanes, executed by the
                                             retained Bend runner
                                             (conformance/wire_runner.bend)
  conformance/fixtures/wire/pins.json        pinned inputs (committed);
                                             re-derived checks below

Expected data provenance (expected bytes NEVER come from the implementation
under test):
  - BUMP roots for the published 813706 compound and the four synthetic
    trees are recomputed here from the pinned bytes with python double-SHA256;
    the published root matches the BRC-002 display value byte-for-byte
    reversed (wire order), and the module's byte-array constant cross-checks.
  - TSC expected roots are recomputed here the same way.
  - The published BRC-74 compound BUMP bytes come from ReferenceRepos/BRCs/
    transactions/0074.md itself (the spec embeds the example) and from
    ts-stack Beef.test.ts; this file's BUMP_PUBLISHED pin equals both.
  - The raw mainnet transaction bytes come from ReferenceRepos/ts-stack
    Beef.test.ts; its dSHA-256 txid matches the published value
    e002e4b69ab071c42796c0e92241d5ce7c16749ae8f41427d19007044bcb55f3.
  - BEEF outcome classes (ok / Fail variant names) follow the implementation's
    documented semantics (bsv-plan-beef-atomic/bsv-plan-beef-merge acceptance
    tables); no byte-level expectation is taken from Bend code that did not
    already publish it.
  - The shared-ancestor diamond lanes assert outcomes from the pinned
    accepted-diamond scenario (d=anchor, p=d:0, q=d:1, s=p+q).

Other wire rows and the separate Atomic BEEF suite have their own provenance.
Refreshing the generated subset preserves those rows and their source metadata.

Requirements: python >= 3.8 only (stdlib hashlib). Regeneration runs the
recomputation self-checks and aborts on any mismatch.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
PINS = json.load(open(os.path.join(HERE, 'pins.json'), encoding='utf-8'))

DSHA256 = hashlib.sha256


def dsha(b: bytes) -> bytes:
    return DSHA256(DSHA256(b).digest()).digest()


# ---------- BUMP fold (BRC-002 algorithm, byte domain) ----------

def varint(bs, pos):
    h = bs[pos]
    if h < 0xfd:
        return h, pos + 1
    if h == 0xfd:
        return int.from_bytes(bs[pos + 1:pos + 3], 'little'), pos + 3
    if h == 0xfe:
        return int.from_bytes(bs[pos + 1:pos + 5], 'little'), pos + 5
    return int.from_bytes(bs[pos + 1:pos + 9], 'little'), pos + 9


def parse_bump(bs):
    pos = 0
    bh, pos = varint(bs, pos)
    th = bs[pos]
    pos += 1
    levels = []
    while pos < len(bs):
        count, pos = varint(bs, pos)
        leaves = []
        for _ in range(count):
            off, pos = varint(bs, pos)
            flags = bs[pos]
            pos += 1
            if flags & 1:
                h = None
            else:
                h = bs[pos:pos + 32]
                pos += 32
            leaves.append((off, flags, h))
        levels.append(leaves)
    return bh, th, levels


def bump_root(levels, txid):
    if len(levels) == 1 and len(levels[0]) == 1:
        return txid
    index = None
    for off, flags, h in levels[0]:
        if flags & 2 and h == txid:
            index = off
            break
    assert index is not None, 'marked txid absent'
    working = txid
    for height, leaves in enumerate(levels):
        off = (index >> height) ^ 1
        leaf = next((l for l in leaves if l[0] == off), None)
        assert leaf is not None, f'missing sibling at height {height} offset {off}'
        _, flags, h = leaf
        if flags & 1:
            working = dsha(working + working)
        elif off % 2:
            working = dsha(working + h)
        else:
            working = dsha(h + working)
    return working


def bump_roots(name):
    bs = bytes.fromhex(PINS[name])
    bh, th, levels = parse_bump(bs)
    marked = [(off, h) for off, flags, h in levels[0] if flags & 2]
    roots = []
    for off, txid in marked:
        roots.append(bump_root(levels, txid))
    return roots, bh, th


BUMP_ROOT_PUBLISHED = [180, 131, 180, 41, 205, 216, 100, 59, 164, 2, 250, 220, 61, 211,
                       255, 242, 40, 71, 44, 6, 78, 182, 255, 116, 113, 105, 27, 251,
                       230, 182, 170, 87]
BUMP_ROOT_3 = [216, 235, 57, 196, 71, 192, 201, 246, 245, 163, 65, 174, 113, 59, 244, 92,
               106, 113, 237, 101, 80, 40, 173, 182, 92, 61, 91, 226, 82, 229, 146, 169]
BUMP_ROOT_5 = [203, 31, 91, 217, 79, 20, 70, 60, 244, 203, 172, 183, 27, 62, 171, 117,
               31, 138, 231, 34, 92, 205, 61, 120, 156, 141, 158, 18, 203, 83, 182, 1]
BUMP_ROOT_3C = [198, 220, 231, 199, 47, 32, 77, 250, 238, 217, 43, 82, 50, 199, 69, 48,
                17, 224, 59, 27, 0, 152, 114, 11, 67, 218, 62, 155, 5, 121, 50, 204]
BUMP_ROOT_1 = [249, 5, 177, 149, 66, 237, 8, 201, 169, 194, 101, 67, 204, 163, 46, 87,
               17, 210, 7, 220, 255, 184, 27, 76, 219, 68, 206, 11, 152, 148, 49, 201]
for name, want, n_marked in [('BUMP_PUBLISHED', BUMP_ROOT_PUBLISHED, 2),
                             ('BUMP3', BUMP_ROOT_3, 1),
                             ('BUMP5', BUMP_ROOT_5, 1),
                             ('BUMP3C', BUMP_ROOT_3C, 1),
                             ('BUMP1', BUMP_ROOT_1, 1)]:
    roots, bh, th = bump_roots(name)
    assert len(roots) == n_marked, (name, len(roots))
    assert all(list(r) == want for r in roots), (name, [r.hex() for r in roots])

raw = bytes.fromhex(PINS['RAW_MAINNET'])
assert len(raw) == 1455, f'raw mainnet pin must be 1455 bytes, got {len(raw)}'
txid_main = dsha(raw).hex()
assert txid_main == 'f355cb4b040790d12714f4e89a74167cced54122e9c09627c471b09ab6e402e0', txid_main
assert dsha(raw)[::-1].hex() == 'e002e4b69ab071c42796c0e92241d5ce7c16749ae8f41427d19007044bcb55f3'

# ---------- TSC root recompute ----------
def varint_tsc(bs, pos):
    return varint(bs, pos)


def parse_tsc(bs):
    pos = 0
    flags = bs[pos]; pos += 1
    full_tx = bool(flags & 1)
    ttype = (flags >> 1) & 3
    index, pos = varint(bs, pos)
    if full_tx:
        count, pos = varint(bs, pos)
        tx_or_id = bs[pos:pos + count]
        pos += count
    else:
        tx_or_id = bs[pos:pos + 32]
        pos += 32
    if ttype in (0, 2):
        pos += 32
    elif ttype == 1:
        pos += 80
    else:
        _, pos = varint(bs, pos)
    node_count, pos = varint(bs, pos)
    nodes = []
    for _ in range(node_count):
        ntype = bs[pos]; pos += 1
        if ntype == 0:
            nodes.append(('hash', bs[pos:pos + 32]))
            pos += 32
        elif ntype == 1:
            nodes.append(('dup',))
        else:
            raise ValueError(f'unsupported node type {ntype}')
    assert pos == len(bs), f'trailing {len(bs) - pos} bytes'
    return flags, index, tx_or_id, nodes


def tsc_root(txid, index, nodes):
    working = txid
    for i, (ntype, *rest) in enumerate(nodes):
        offset = (index >> i) & 1
        if ntype == 'dup':
            working = dsha(working + working)
            continue
        (h,) = rest
        working = dsha(h + working) if offset else dsha(working + h)
    return working


TSC_EXPECTED = [112, 47, 97, 187, 145, 58, 194, 6, 62, 15, 42, 237, 109, 147, 61, 51,
                134, 35, 77, 165, 200, 235, 158, 48, 228, 152, 239, 210, 95, 183, 203, 150]
TSC_DUP_EXPECTED = [205, 136, 108, 119, 104, 89, 25, 254, 27, 46, 34, 71, 26, 37, 127, 164,
                    119, 150, 221, 54, 30, 238, 213, 31, 67, 85, 232, 232, 66, 3, 82, 87]
for name, want in [('TSC_PUBLISHED', TSC_EXPECTED), ('TSC_BRC11', TSC_EXPECTED),
                   ('TSC_DUP', TSC_DUP_EXPECTED)]:
    flags, index, tx_or_id, nodes = parse_tsc(bytes.fromhex(PINS[name]))
    got = tsc_root(tx_or_id, index, nodes)
    assert list(got) == want, (name, got.hex())

print('self-checks PASS: published BUMP root, synthetic BUMP roots, TSC roots, raw txid')

# ---------- emit fixtures ----------
SOURCES = {
    'bump': {'name': 'published BRC-74 compound BUMP (block 813706, tree height 12)',
             'revision': 'ReferenceRepos/BRCs/transactions/0074.md (spec embeds the example); ts-stack MerklePath.test.ts',
             'oracle': 'python hashlib double-SHA256 fold (recomputed at regeneration); byte order verified'},
    'bump_syn': {'name': 'synthetic odd-tail BUMP (3-txid and 5-txid trees, blocks 1000/1001/1002)',
                 'revision': 'pinned 2026-11-14, module-internal fixture set',
                 'oracle': 'python hashlib double-SHA256 fold (recomputed at regeneration)'},
    'tsc': {'name': 'published TS 2020.010-31 v0.5 / BRC-002 proof vectors',
            'revision': 'ReferenceRepos/ts-stack/packages/sdk/src/primitives/TSProof.ts fixture set',
            'oracle': 'python hashlib double-SHA256 walk (recomputed at regeneration)'},
    'ef': {'name': 'BRC-30 Extended Format tx-004 / small synthetic vectors',
           'revision': 'conformance/vectors/serialization.json provenance pinned in pkgs/transactions/ef_bytes.bend',
           'oracle': 'hex bytes pinned by module fixture set; raw projection re-serialized by the Bend runner and compared byte-for-byte'},
    'tx': {'name': 'raw mainnet transaction (block proof tests)',
           'revision': 'ReferenceRepos/ts-stack/packages/sdk/src/transaction/__tests/Beef.test.ts',
           'oracle': 'python hashlib double-SHA256 txid (recomputed at regeneration)'},
    'beef': {'name': 'BEEF V1/V2 minimal and multi-bump vectors',
             'revision': 'spec BRC-62/BRC-002; module fixture set',
             'oracle': 'roundtrip codec identity; outcome classes from documented semantics'},
    'atomic': {'name': 'Atomic BEEF (BRC-0095) outcome vectors',
               'revision': 'spec BRC-0095; bsv-plan-beef-atomic acceptance table',
               'oracle': 'outcome classes pinned from the accepted-aggregate scenario semantics'},
    'rpuzzle': {'name': 'BRC-17 Pay to R Puzzle Hash (20-byte HASH160 template)',
                'revision': 'ReferenceRepos/BRCs/scripts/0017.md @ 99ee33ea',
                'oracle': 'Independent BRC-17 opcode assembly: OVER(78) 3(53) SPLIT(7f) NIP(77) TRUE(51) SPLIT(7f) SWAP(7c) SPLIT(7f) DROP(75) HASH160(a9) PUSH20(14) <20-byte hash> EQUALVERIFY(88) CHECKSIG(ac)'},
}


def fixture(fid, cap, args, ekind, evalue, source, note=None):
    src = dict(source)
    if note:
        src['note'] = note
    return {'id': fid, 'capability': cap, 'args': list(args),
            'expected': {'kind': ekind, 'value': evalue}, 'source': src}


lanes = []
P = lambda name: PINS[name]
root_hex = lambda b: bytes(b).hex()

# --- raw tx ---
lanes.append(fixture('raw-mainnet-parse', 'tx-parse', [P('RAW_MAINNET')], 'bool', 'true',
                     dict(SOURCES['tx'], note='1455-byte mainnet tx parses')))
lanes.append(fixture('raw-mainnet-txid', 'tx-txid', [P('RAW_MAINNET')], 'hex', txid_main,
                     dict(SOURCES['tx'], note='internal (wire-order) dSHA-256 txid; display form is its reverse')))

# --- EF ---
lanes.append(fixture('ef-known-roundtrip', 'ef-roundtrip', [P('EF_KNOWN')], 'bool', 'true',
                     dict(SOURCES['ef'], note='tx-004 parses and re-serializes byte-exactly')))
lanes.append(fixture('ef-known-hi-roundtrip', 'ef-roundtrip', [P('EF_KNOWN_HI')], 'bool', 'true',
                     dict(SOURCES['ef'], note='2^39-satoshi prevout crosses the two-limb boundary')))
lanes.append(fixture('ef-small-roundtrip', 'ef-roundtrip', [P('EF_SMALL')], 'bool', 'true',
                     dict(SOURCES['ef'], note='small synthetic vector')))
lanes.append(fixture('ef-small-hi-roundtrip', 'ef-roundtrip', [P('EF_SMALL_HI')], 'bool', 'true',
                     dict(SOURCES['ef'], note='small synthetic vector, high U32 word set')))
lanes.append(fixture('ef-known-project', 'ef-project', [P('EF_KNOWN')], 'hex', P('EF_KNOWN_RAW'),
                     dict(SOURCES['ef'], note='raw projection byte-compared')))
lanes.append(fixture('ef-small-project', 'ef-project', [P('EF_SMALL')], 'hex', P('EF_SMALL_RAW'),
                     dict(SOURCES['ef'], note='raw projection byte-compared')))
lanes.append(fixture('ef-bad-marker', 'ef-error', [P('EF_BAD_MARKER')], 'error', 'BadMarker',
                     dict(SOURCES['ef'], note='marker byte 9 != 0xEF rejected')))
lanes.append(fixture('ef-truncated', 'ef-error', [P('EF_TRUNCATED')], 'error', 'Truncated',
                     dict(SOURCES['ef'], note='cut inside the scriptSig rejected')))
lanes.append(fixture('ef-trailing', 'ef-error', [P('EF_TRAILING')], 'error', 'Trailing',
                     dict(SOURCES['ef'], note='bytes remaining after locktime rejected')))

# --- checked count guards (bsv-plan-checked-tx-count-bounds) ---
# Synthetic count values; both public deserializers; the count is compared
# against the remaining cursor bytes (Cursor.fits) before its low word is
# converted to Nat. The high word is checked first.
lanes.append(fixture('raw-count-zero', 'tx-parse', [P('RAW_COUNT_ZERO')], 'bool', 'true',
                     dict(SOURCES['tx'], note='zero-count boundary: version-1 empty transaction parses')))
lanes.append(fixture('raw-count-lomax', 'tx-error', [P('RAW_COUNT_LOMAX')], 'error', 'TooLong',
                     dict(SOURCES['tx'], note='declared n_in 4294967295 (4-byte form) rejected by the remaining-bytes fits check, not by Nat conversion')))
lanes.append(fixture('raw-count-hi', 'tx-error', [P('RAW_COUNT_HI')], 'error', 'TooLong',
                     dict(SOURCES['tx'], note='64-bit form with a nonzero high count word rejected before any Nat conversion')))
lanes.append(fixture('raw-count-fits-exact', 'tx-error', [P('RAW_COUNT_FITS_EXACT')], 'error', 'Truncated',
                     dict(SOURCES['tx'], note='count equals the remaining bytes exactly: fits branch taken, parse still fails Truncated')))
lanes.append(fixture('raw-count-fits-minus1', 'tx-error', [P('RAW_COUNT_FITS_MINUS1')], 'error', 'TooLong',
                     dict(SOURCES['tx'], note='count exceeds the remaining bytes by exactly one: rejected TooLong')))
lanes.append(fixture('ef-count-zero', 'ef-roundtrip', [P('EF_COUNT_ZERO')], 'bool', 'true',
                     dict(SOURCES['ef'], note='zero-count EF transaction roundtrips')))
lanes.append(fixture('ef-count-lomax', 'ef-error', [P('EF_COUNT_LOMAX')], 'error', 'TooLong',
                     dict(SOURCES['ef'], note='declared n_in 4294967295 (4-byte form) rejected by the remaining-bytes fits check, not by Nat conversion')))
lanes.append(fixture('ef-count-hi', 'ef-error', [P('EF_COUNT_HI')], 'error', 'TooLong',
                     dict(SOURCES['ef'], note='64-bit form with a nonzero high count word rejected before any Nat conversion')))
lanes.append(fixture('ef-count-fits-exact', 'ef-error', [P('EF_COUNT_FITS_EXACT')], 'error', 'Truncated',
                     dict(SOURCES['ef'], note='count equals the remaining bytes exactly: fits branch taken, parse still fails Truncated')))
lanes.append(fixture('ef-count-fits-minus1', 'ef-error', [P('EF_COUNT_FITS_MINUS1')], 'error', 'TooLong',
                     dict(SOURCES['ef'], note='count exceeds the remaining bytes by exactly one: rejected TooLong')))

# --- STUMP (BRC-119 SubTree Unified Merkle Path) ---
lanes.append(fixture('stump-nohash-roundtrip', 'stump-roundtrip', [P('STUMP_NOHASH')], 'bool', 'true',
                     SOURCES['bump'], note='published STUMP without trailing block hash roundtrips'))
lanes.append(fixture('stump-withhash-roundtrip', 'stump-roundtrip', [P('STUMP_WITHHASH')], 'bool', 'true',
                     SOURCES['bump'], note='published STUMP with 32-byte block hash trailer roundtrips'))
for suffix, present in [('NOHASH', 'false'), ('WITHHASH', 'true')]:
    lanes.append(fixture(f'stump-{suffix.lower()}-trailer', 'stump-trailer', [P(f'STUMP_{suffix}')], 'bool', present,
                         SOURCES['bump'], note='Check the parsed optional block-hash trailer.'))
lanes.append(fixture('stump-trailer16', 'stump-error', [P('STUMP_TRAILER16')], 'error', 'BadBlockHash',
                     SOURCES['bump'], note='short trailer rejected'))
lanes.append(fixture('stump-trailer31', 'stump-error', [P('STUMP_TRAILER31')], 'error', 'BadBlockHash',
                     SOURCES['bump'], note='31-byte trailer rejected'))
lanes.append(fixture('stump-trailer33', 'stump-error', [P('STUMP_TRAILER33')], 'error', 'Trailing',
                     SOURCES['bump'], note='33-byte trailer rejected'))
lanes.append(fixture('stump-zero-height', 'stump-error', [P('STUMP_ZERO_HEIGHT')], 'error', 'BadHeight',
                     SOURCES['bump'], note='height zero rejected'))
lanes.append(fixture('stump-height65', 'stump-error', [P('STUMP_HEIGHT65')], 'error', 'BadHeight',
                     SOURCES['bump'], note='height 65 rejected'))
lanes.append(fixture('stump-compose-bad-offset', 'stump-compose', [P('STUMP_BAD_OFFSET'), P('STUMP_BLOCK')], 'error', 'Unsupported',
                     SOURCES['bump'], note='subtree slot out of range rejected at compose time'))

# --- BUMP validate ---
lanes.append(fixture('bump-published-813706', 'bump-validate', [P('BUMP_PUBLISHED')], 'hex', root_hex(BUMP_ROOT_PUBLISHED),
                     SOURCES['bump']))
lanes.append(fixture('bump3-synthetic', 'bump-validate', [P('BUMP3')], 'hex', root_hex(BUMP_ROOT_3),
                     SOURCES['bump_syn']))
lanes.append(fixture('bump5-synthetic', 'bump-validate', [P('BUMP5')], 'hex', root_hex(BUMP_ROOT_5),
                     SOURCES['bump_syn']))
for name, lane, height, depth, root in [('BUMP3', 'bump3', 1000, 2, BUMP_ROOT_3),
                                         ('BUMP5', 'bump5', 1001, 3, BUMP_ROOT_5)]:
    roots, wire_height, wire_depth = bump_roots(name)
    assert (wire_height, wire_depth, roots) == (height, depth, [bytes(root)])
    fields = height.to_bytes(8, 'little') + bytes([depth]) + bytes(root)
    lanes.append(fixture(f'{lane}-synthetic-full-validation', 'bump-validate-full', [P(name)], 'hex', fields.hex(),
                         SOURCES['bump_syn'], note='Exact ValidateOk height (LE64), depth and root.'))
lanes.append(fixture('bump3-corrupt-sibling', 'bump-validate', [P('BUMP3C')], 'hex', root_hex(BUMP_ROOT_3C),
                     SOURCES['bump_syn'], note='corrupt sibling yields a DIFFERENT root, byte-compared'))
lanes.append(fixture('bump5-unmarked', 'bump-validate', [P('BUMP5_UNMARKED')], 'error', 'NoMarkedTxid',
                     SOURCES['bump_syn'], note='NUL-flag marked path rejected'))
lanes.append(fixture('bump1-single', 'bump-validate', [P('BUMP1')], 'hex', root_hex(BUMP_ROOT_1),
                     SOURCES['bump_syn'], note='single-txid path: root == the txid itself'))
lanes.append(fixture('bump-conflict-hash', 'bump-validate', [P('P_CONFLICT_HASH')], 'error', 'ConflictingHash',
                     SOURCES['bump_syn'], note='conflicting sibling hashes at one offset rejected'))
lanes.append(fixture('bump-truncated', 'bump-validate', ['01'], 'error', 'BumpParseError',
                     SOURCES['bump_syn'], note='byte-level parse failure recognized'))

# --- BUMP combine/trim ---
lanes.append(fixture('bump-combine-p1-p2', 'bump-combine', [P('P1'), P('P2')], 'hex', P('P_MERGED'),
                     SOURCES['bump_syn'], note='merge of two disjoint paths re-serializes byte-exactly'))
for lane, left, right, expected in [
    ('p1-p1-exact', 'P1', 'P1', 'P1'),
    ('p2-p1', 'P2', 'P1', 'P_MERGED'),
    ('mark-upgrade', 'P_UPGRADE', 'P1', 'P_UPGRADE'),
    ('mark-upgrade-reverse', 'P1', 'P_UPGRADE', 'P_UPGRADE'),
]:
    lanes.append(fixture(f'bump-combine-{lane}', 'bump-combine', [P(left), P(right)], 'hex', P(expected),
                         SOURCES['bump_syn'], note='Exact merge bytes preserve marked leaves.'))
lanes.append(fixture('bump-combine-alt-sibling', 'bump-combine', [P('P1'), P('P1_ALT_SIBLING')], 'error', 'RootMismatch',
                     SOURCES['bump_syn'], note='same offsets/flags, different sibling hash: merged root diverges'))
lanes.append(fixture('bump-combine-alt-height', 'bump-combine', [P('P1'), P('P1_ALT_HEIGHT')], 'error', 'HeightMismatch',
                     SOURCES['bump_syn'], note='block height differs: cannot combine'))
lanes.append(fixture('bump-combine-conflict-hash', 'bump-combine', [P('P1'), P('P_CONFLICT_HASH')], 'error', 'HeightMismatch',
                     SOURCES['bump_syn'], note='conflicting tree height rejected before merge'))
lanes.append(fixture('bump-trim-p-merged-identity', 'bump-trim', [P('P_MERGED')], 'hex', P('P_MERGED'),
                     SOURCES['bump_syn'], note='trim is a no-op on an already-compounded proof'))
lanes.append(fixture('bump-trim-p-extra', 'bump-trim', [P('P_EXTRA')], 'hex', P('P_TRIMMED'),
                     SOURCES['bump_syn'], note='trim folds away the unmarked subtree, preserving empty levels'))

lanes.append(fixture('bump-extract-p-merged-both', 'bump-extract', [P('P_MERGED'), 'aa' * 32, 'cc' * 32],
                     'hex', P('P_MERGED'), SOURCES['bump_syn'],
                     note='Extraction of both original marked targets retains the merged BUMP.'))

# The extra tree is valid, but neither marked leaf has the requested hash.
unknown_target = bytes([0x99]) * 32
extra_height, extra_depth, extra_levels = parse_bump(bytes.fromhex(P('P_EXTRA')))
assert (extra_height, extra_depth) == (100, 3)
marked = [digest for _, flags, digest in extra_levels[0] if flags & 2]
assert len(marked) == 2 and unknown_target not in marked
assert len({bump_root(extra_levels, digest) for digest in marked}) == 1
lanes.append(fixture('bump-extract-extra-unknown-target', 'bump-extract-one',
                     [P('P_EXTRA'), unknown_target.hex()], 'error', 'TargetNotFound', SOURCES['bump_syn']))

# One sibling for txid bb.. at index 1 and block height 100.
tsc_odd = '0601' + 'bb' * 32 + '640100' + 'aa' * 32
bump_left = '6401020002' + 'aa' * 32 + '0100' + 'bb' * 32
bump_both = '6401020002' + 'aa' * 32 + '0102' + 'bb' * 32
lanes.append(fixture('tsc-odd-index-combine-both-marks', 'tsc-combine',
                     [tsc_odd, (100).to_bytes(8, 'little').hex(), bump_left], 'hex', bump_both,
                     SOURCES['bump_syn'], note='Convert a TSC odd-index path and preserve both marks after merge.'))

# --- TSC ---
lanes.append(fixture('tsc-published-roundtrip', 'tsc-roundtrip', [P('TSC_PUBLISHED')], 'bool', 'true',
                     SOURCES['tsc'], note='BRC-002 flags=00 txid-target proof roundtrips'))
lanes.append(fixture('tsc-brc11-roundtrip', 'tsc-roundtrip', [P('TSC_BRC11')], 'bool', 'true',
                     SOURCES['tsc'], note='BRC-11 flags=06 height-target proof roundtrips'))
lanes.append(fixture('tsc-dup-roundtrip', 'tsc-roundtrip', [P('TSC_DUP')], 'bool', 'true',
                     SOURCES['tsc'], note='duplicate-txid marker proof roundtrips'))
lanes.append(fixture('tsc-empty-roundtrip', 'tsc-roundtrip', [P('TSC_EMPTY')], 'bool', 'true',
                     SOURCES['tsc'], note='empty path: txid \'s root is the txid'))
lanes.append(fixture('tsc-published-root', 'tsc-root', [P('TSC_PUBLISHED')], 'hex', root_hex(TSC_EXPECTED),
                     SOURCES['tsc'], note='fold re-derived byte-exactly from the pin'))
lanes.append(fixture('tsc-brc11-root', 'tsc-root', [P('TSC_BRC11')], 'hex', root_hex(TSC_EXPECTED),
                     SOURCES['tsc'], note='same fold, height-target encoding'))
for name, shape, tag in [('TSC_PUBLISHED', 'block-hash', '00'), ('TSC_PUBLISHED', 'index-12', '01'),
                    ('TSC_PUBLISHED', 'five-nodes', '02'), ('TSC_BRC11', 'height-800000', '03')]:
    lanes.append(fixture(f'tsc-shape-{shape}', 'tsc-shape', [P(name), tag], 'bool', 'true',
                         SOURCES['tsc'], note=f'Exact parsed {shape} assertion.'))
lanes.append(fixture('tsc-dup-root', 'tsc-root', [P('TSC_DUP')], 'hex', root_hex(TSC_DUP_EXPECTED),
                     SOURCES['tsc'], note='duplicate working hash fold'))
lanes.append(fixture('tsc-reject-truncated-sibling', 'tsc-error', [P('TSC_TRUNC_SIBLING')], 'error', 'Truncated',
                     SOURCES['tsc'], note='sibling truncated inside the proof'))
lanes.append(fixture('tsc-reject-trailing', 'tsc-error', [P('TSC_TRAILING')], 'error', 'Trailing',
                     SOURCES['tsc'], note='byte remains after the proof'))
lanes.append(fixture('tsc-reject-truncated-target', 'tsc-error', [P('TSC_TRUNC_TARGET')], 'error', 'Truncated',
                     SOURCES['tsc'], note='target bytes truncated'))
lanes.append(fixture('tsc-reject-node-type2', 'tsc-error', [P('TSC_NODE_TYPE2')], 'error', 'UnsupportedNodeType',
                     SOURCES['tsc'], note='extension node type rejected'))
lanes.append(fixture('tsc-reject-flags-tree', 'tsc-error', [P('TSC_FLAGS_TREE')], 'error', 'UnsupportedFlag',
                     SOURCES['tsc'], note='proofType tree (0x08) rejected'))
lanes.append(fixture('tsc-reject-flags-composite', 'tsc-error', [P('TSC_FLAGS_COMPOSITE')], 'error', 'UnsupportedFlag',
                     SOURCES['tsc'], note='proofType composite (0x10) rejected'))
lanes.append(fixture('tsc-reject-cap', 'tsc-error', [P('TSC_CAP')], 'error', 'TooLong',
                     SOURCES['tsc'], note='65+ nodes rejected by the cap rule'))

# --- BEEF V1 ---
lanes.append(fixture('beef-v1-minimal-roundtrip', 'beef-v1-roundtrip', [P('V1_MINIMAL')], 'bool', 'true',
                     SOURCES['beef'], note='presence=0x00 record, no bump'))
lanes.append(fixture('beef-v1-minimal-bump-roundtrip', 'beef-v1-roundtrip', [P('V1_MINIMAL_BUMP')], 'bool', 'true',
                     SOURCES['beef'], note='presence=0x01 with one bump'))
lanes.append(fixture('beef-v1-brc62-roundtrip', 'beef-v1-roundtrip', [P('V1_BRC62')], 'bool', 'true',
                     SOURCES['beef'], note='published BRC-62 vector, block 814435'))
lanes.append(fixture('beef-v1-bad-presence', 'beef-v1-error', [P('V1_BAD_PRESENCE')], 'error', 'BadPresenceFlag',
                     SOURCES['beef'], note='presence byte other than 00/01 rejected'))
lanes.append(fixture('beef-v1-bad-bump-index', 'beef-v1-check', [P('V1_BAD_BUMP_INDEX')], 'error', 'BadBumpIndex',
                     SOURCES['beef'], note='parse ok, check_bump_indices rejects'))
lanes.append(fixture('beef-v1-trailing', 'beef-v1-error', [P('V1_TRAILING')], 'error', 'Trailing',
                     SOURCES['beef'], note='bytes after the last record rejected'))

# --- BEEF V2 ---
lanes.append(fixture('beef-v2-minimal-roundtrip', 'beef-v2-roundtrip', [P('V2_MINIMAL')], 'bool', 'true',
                     SOURCES['beef'], note='txid-only record'))
lanes.append(fixture('beef-v2-minimal-bump-roundtrip', 'beef-v2-roundtrip', [P('V2_MINIMAL_BUMP')], 'bool', 'true',
                     SOURCES['beef'], note='txid-only record with one bump'))
lanes.append(fixture('beef-v2-multi-bump-roundtrip', 'beef-v2-roundtrip', [P('V2_MULTI_BUMP')], 'bool', 'true',
                     SOURCES['beef'], note='two bumps interleaved, indices resolve'))
lanes.append(fixture('beef-v2-bad-format', 'beef-v2-error', [P('V2_BAD_FORMAT')], 'error', 'BadFormatFlag',
                     SOURCES['beef'], note='format byte other than 00/01/02 rejected'))
lanes.append(fixture('beef-v2-truncated-txid', 'beef-v2-error', [P('V2_TRUNC_TXID')], 'error', 'Truncated',
                     SOURCES['beef'], note='txid bytes truncated'))
lanes.append(fixture('beef-v2-trailing', 'beef-v2-error', [P('V2_TRAILING')], 'error', 'Trailing',
                     SOURCES['beef'], note='trailing byte rejected'))

# The checked format supersedes the toy BEEF encoder and decoder.
for lane, value, capability, kind, expected in [
    ('empty-roundtrip', '0100beef0000', 'beef-v1-roundtrip', 'bool', 'true'),
    ('bad-version', '0200beef0000', 'beef-v1-error', 'error', 'BadVersion'),
    ('truncated-record', '0100beef000101', 'beef-v1-error', 'error', 'Truncated'),
]:
    lanes.append(fixture(f'beef-v1-{lane}', capability, [value], kind, expected, SOURCES['beef']))

for lane, wire, op, kind, expected in [
    ('beef-v1-brc62-shape', P('V1_BRC62'), '00', 'bool', 'true'),
    ('beef-v1-brc62-indices', P('V1_BRC62'), '01', 'bool', 'true'),
    ('beef-v2-multi-bump-shape', P('V2_MULTI_BUMP'), '02', 'bool', 'true'),
    ('beef-v2-multi-bump-indices', P('V2_MULTI_BUMP'), '03', 'bool', 'true'),
    ('beef-v2-bad-bump-index', '0200beef0001010001000000000000000000', '04', 'error', 'BadBumpIndex'),
]:
    lanes.append(fixture(lane, 'beef-wire-observe', [wire, op], kind, expected, SOURCES['beef']))

# --- diamond (shared-ancestor) lane: merge correctness is byte-exact ---
lanes.append(fixture('beef-merge-diamond-ok', 'beef-merge', [P('D_V2_L'), P('D_V2_R')], 'bool', 'true',
                     SOURCES['atomic'], note='diamond halves merge: same anchor preserved once'))
lanes.append(fixture('beef-merge-diamond-dedup-parent', 'beef-merge-contains', [P('D_V2_L'), P('D_V2_R'), P('TXID_D')], 'bool', 'true',
                     SOURCES['atomic'], note='shared ancestor appears exactly once after merge'))
lanes.append(fixture('beef-merge-diamond-right-branch', 'beef-merge-contains', [P('D_V2_L'), P('D_V2_R'), P('TXID_DQ')], 'bool', 'true',
                     SOURCES['atomic'], note='right branch retained'))
lanes.append(fixture('beef-merge-diamond-left-branch', 'beef-merge-contains', [P('D_V2_L'), P('D_V2_R'), P('TXID_DP')], 'bool', 'true',
                     SOURCES['atomic'], note='left branch retained'))

# --- BRC-17 R-puzzle HASH160 (bsv-plan-law-apply-script) ---
RPUZZLE_H160_20 = bytes(range(1, 21))
RPUZZLE_H160_21 = bytes(range(1, 22))
RPUZZLE_H160_SCRIPT = bytes([0x78, 0x53, 0x7f, 0x77, 0x51, 0x7f, 0x7c, 0x7f, 0x75, 0xa9, 0x14]) + RPUZZLE_H160_20 + bytes([0x88, 0xac])
assert len(RPUZZLE_H160_20) == 20 and len(RPUZZLE_H160_SCRIPT) == 33
lanes.append(fixture('rpuzzle-hash160-build', 'rpuzzle-hash160-build', [RPUZZLE_H160_20.hex()], 'hex', RPUZZLE_H160_SCRIPT.hex(),
                     SOURCES['rpuzzle'], note='20-byte HASH160 build matches BRC-17 template bytes'))
lanes.append(fixture('rpuzzle-hash160-checked-build', 'rpuzzle-hash160-build-checked', [RPUZZLE_H160_20.hex()], 'hex', RPUZZLE_H160_SCRIPT.hex(),
                     SOURCES['rpuzzle'], note='rpuzzle_lock_bytes_checked matches rpuzzle_lock_bytes byte-for-byte'))
lanes.append(fixture('rpuzzle-hash160-recognize', 'rpuzzle-hash160-recognize', [RPUZZLE_H160_SCRIPT.hex()], 'hex', RPUZZLE_H160_20.hex(),
                     SOURCES['rpuzzle'], note='20-byte HASH160 script recognized and exact digest recovered'))
lanes.append(fixture('rpuzzle-hash160-reject-21bytes', 'rpuzzle-hash160-build', [RPUZZLE_H160_21.hex()], 'error', 'Invalid',
                     SOURCES['rpuzzle'], note='21-byte HASH160 digest rejected by rpuzzle_lock_bytes'))
lanes.append(fixture('rpuzzle-hash160-checked-reject-21bytes', 'rpuzzle-hash160-build-checked', [RPUZZLE_H160_21.hex()], 'error', 'Invalid',
                     SOURCES['rpuzzle'], note='21-byte HASH160 digest rejected by rpuzzle_lock_bytes_checked'))
lanes.append(fixture('rpuzzle-hash160-reject-bad-octet', 'rpuzzle-hash160-bad-octet', [RPUZZLE_H160_20.hex()], 'error', 'Invalid',
                     SOURCES['rpuzzle'], note='invalid U32 >= 256 octet rejected by rpuzzle_lock_bytes'))
lanes.append(fixture('rpuzzle-hash160-checked-reject-bad-octet', 'rpuzzle-hash160-checked-bad-octet', [RPUZZLE_H160_20.hex()], 'error', 'Invalid',
                     SOURCES['rpuzzle'], note='invalid U32 >= 256 octet rejected by rpuzzle_lock_bytes_checked'))

# Use the same fixture row as the retained ESM package driver.
with open(os.path.join(HERE, '..', 'spv-package', 'fixtures.jsonl'), encoding='utf-8') as f:
    op_true, = (row for row in map(json.loads, f) if row['id'] == 'spv-beef-op-true-original')
view, policy = op_true['view'], op_true['policy']
header, = view['headers_hex']
assert view['base_height'] == view['anchor']['height'] == '1000'
assert policy == {'budget': 20, 'chronicle': False, 'minimum_tx_fee': '1', 'finality': None}
expected = op_true['expected']['txid'] + int(op_true['expected']['total_fee']).to_bytes(8, 'little').hex()
lanes.append(fixture(op_true['id'], 'spv-op-true', [op_true['bytes'], header, view['anchor']['id']],
                     'hex', expected, op_true['source']))

fixture_path = os.path.join(HERE, 'fixtures.jsonl')
with open(fixture_path, encoding='utf-8') as f:
    retained = [json.loads(line) for line in f if line.strip()]
generated = {lane['id']: lane for lane in lanes}
assert len(generated) == len(lanes), 'duplicate generated fixture ID'
assert len({lane['id'] for lane in retained}) == len(retained), 'duplicate retained fixture ID'
merged = []
for lane in retained:
    updated = generated.pop(lane['id'], None)
    if updated is not None:
        assert {k: v for k, v in lane.items() if k != 'source'} == {
            k: v for k, v in updated.items() if k != 'source'
        }, f'generated fields disagree with retained fixture {lane["id"]}'
    merged.append(lane)
merged.extend(generated.values())
with open(fixture_path, 'w', encoding='utf-8', newline='\n') as f:
    for lane in merged:
        f.write(json.dumps(lane, separators=(',', ':')) + '\n')
print(f'wrote {len(merged)} wire lanes ({len(generated)} new)')
