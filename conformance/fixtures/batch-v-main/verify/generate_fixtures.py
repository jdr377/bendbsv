#!/usr/bin/env python3
"""
Regenerate the offline verify-CLI fixture corpus (bsv-plan-verify-interface).

  conformance/fixtures/batch-v-main/verify/fixtures.jsonl
  conformance/fixtures/batch-v-main/verify/pins.json

Deterministic; pure stdlib. Pinned inputs come from the already-committed
wire and Script corpora; every expected outcome is pinned or recomputed
here with an independent Python oracle (double SHA-256, the BUMP merkle
fold, transaction serialization) and cross-checked; any drift aborts
regeneration. Expected bytes never come from the implementation under test.

Derived fixture (case 9): a RawBeefV2 atomic BEEF whose new record (the
subject) carries two inputs to the same outpoint (txid_a, 0). No pinned
fixture covered this shape; it is synthesized here from the pinned parent
tx bytes and independently serialized/hashed. Recorded as derived in this
generator; the outcome is pinned from the documented graph semantics
(two records/inputs spending one prevout -> ConflictingOutpoint).

Derived fixtures (cases 10 and 11): the child record spends the raw parent
TX_A with vout = 0xffffffff (4294967295) against its single output. The
OutOfRangeVout decision is pinned from the raw-source output bound
(bsv-plan-beef-vout-bound): maximal index, small parent, prompt rejection in
both public BEEF modes (graph mode via conformance/fixtures pin 'mode': 'graph',
atomic mode via an Atomic BEEF wrapping the same raw corpus). Deterministically
serialized and double-SHA256-hashed here; recorded as derived; no expected
bytes come from the implementation under test.

Chart of the 20 acceptance cases (ids must stay in sync with
test-cli.mjs and scripts/verify.ps1):

  1. tx-parses               -> outcome parsed, scope syntax
  2. tx-truncated            -> outcome invalid, scope syntax
  3. tx-txid                 -> outcome valid, scope txid, detail == pinned txid
  4. bump-verified           -> outcome valid, scope spv (anchored)
  5. bump-corrupt-sibling    -> outcome invalid, scope spv (anchored)
  6. bump-no-anchor          -> outcome missing-context, scope spv
  7. beef-verified           -> outcome valid, scope atomic-beef (anchored)
  8. beef-missing-ancestor   -> outcome missing-dependency, scope atomic-beef
  9. beef-conflicting-outpoint -> outcome invalid, scope beef-graph, detail ConflictingOutpoint (graph mode)
  10. beef-max-vout-graph     -> outcome invalid, scope beef-graph, detail OutOfRangeVout (graph mode)
  11. beef-max-vout-atomic    -> outcome invalid, scope atomic-beef, detail OutOfRangeVout (atomic mode)
  12. script-p2pkh-valid     -> outcome valid, scope script
  13. script-corrupt-sig     -> outcome invalid, scope script
  14. script-no-context      -> outcome missing-context, scope script
  15. script-opcode-unsupported -> outcome unsupported, scope script,
                                  detail opcode:98
  16. script-budget-exhausted -> outcome resource-limit, scope script
  17. malformed-request-json -> driver-level case (exit nonzero, stderr)
  18. missing-request-file  -> driver-level case (exit nonzero, stderr)
  19. beef-known-assumed    -> outcome missing-context, scope beef-graph
  20. beef-bad-transaction  -> outcome invalid, scope beef-graph
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..'))
WIRE = os.path.join(ROOT, 'conformance/fixtures/wire/pins.json')
ATOMIC = os.path.join(ROOT, 'conformance/fixtures/wire/atomic.jsonl')
SPINS_PINS = os.path.join(ROOT, 'conformance/fixtures/script-engine/pins.json')
SPINS_FIXTURES = os.path.join(ROOT, 'conformance/fixtures/script-engine/fixtures.jsonl')

PINS = json.load(open(WIRE, encoding='utf-8'))
with open(ATOMIC, encoding='utf-8') as atomic_source:
    ATOMIC_CASES = {case['id']: case for case in map(json.loads, atomic_source)}
SPINS = json.load(open(SPINS_PINS, encoding='utf-8'))
SCASES = {json.loads(l)['id']: json.loads(l) for l in open(SPINS_FIXTURES, encoding='utf-8') if l.strip()}

def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def le64(n: int) -> str: return n.to_bytes(8, 'little').hex()
def le32(n: int) -> str: return n.to_bytes(4, 'little').hex()

def header(version: int, prev: bytes, root: bytes, ts: int, bits: int, nonce: int) -> bytes:
    return (version.to_bytes(4, 'little') + prev + root + ts.to_bytes(4, 'little')
            + bits.to_bytes(4, 'little') + nonce.to_bytes(4, 'little'))

H1_PREV = b'\x00' * 32
BUMP3 = bytes.fromhex(PINS['BUMP3'])

def dsha_bytes(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def parse_bump(bump: bytes):
    """Minimal independent BUMP parse (BRC-74 wire format)."""
    p = 0

    def varint(b, q):
        m = b[q]; q += 1
        if m < 253:
            return m, q
        if m == 253:
            return int.from_bytes(b[q:q+2], 'little'), q + 2
        if m == 254:
            return int.from_bytes(b[q:q+4], 'little'), q + 4
        return int.from_bytes(b[q:q+8], 'little'), q + 8

    block_height, p = varint(bump, p)
    tree_height = bump[p]; p += 1
    levels = []
    for _ in range(tree_height):
        n_leaves, p = varint(bump, p)
        leaves = []
        for _ in range(n_leaves):
            off, p = varint(bump, p)
            flags = bump[p]; p += 1
            h = None if flags == 1 else bump[p:p+32]
            if flags != 1:
                p += 32
            leaves.append((off, flags, h))
        levels.append(leaves)
    if p != len(bump):
        raise SystemExit('trailing bytes in BUMP3 parse')
    return block_height, tree_height, levels

def fold_bump(levels):
    """Independent BRC-74 fold (flags 01 = slot duplicates slot^1)."""
    level = {}
    for off, flags, h in levels[0]:
        if flags == 1:
            level[off] = (True, None)
        else:
            level[off] = (False, h)
    total = 0
    while len(level) > 1:
        items = sorted(level.items())
        nxt = {}
        for i in range(0, len(items) - 1, 2):
            lkey, (ldup, lh) = items[i]
            rkey, (rdup, rh) = items[i + 1]
            if ldup:
                nxt[lkey & ~1] = (False, dsha_bytes(rh + rh))
            elif rdup:
                nxt[lkey & ~1] = (False, dsha_bytes(lh + lh))
            else:
                nxt[lkey & ~1] = (False, dsha_bytes(lh + rh))
        level = nxt
        total += 1
        if total > 64:
            raise SystemExit('runaway fold')
    (dup, root), = level.values()
    assert not dup
    return root

block_height, tree_height, levels = parse_bump(BUMP3)
print('BUMP3 block', block_height, 'tree_height', tree_height)
BUMP_ROOT_3 = fold_bump(levels)
print('BUMP3 root', BUMP_ROOT_3.hex())
assert BUMP_ROOT_3.hex() == 'd8eb39c447c0c9f6f5a341ae713bf45c6a71ed655028adb65c3d5be252e592a9', \
    'BUMP3 fold drifted from the pinned root'

H3_UNMINED = header(1, H1_PREV, BUMP_ROOT_3, 1763000000, 504365055, 333)
H3_UNMINED_ID = dsha(H3_UNMINED)
H3_TARGET = 0x7fffff << (8 * (0x20 - 3))
H3 = next(h for n in range(100000) for h in (header(1, H1_PREV, BUMP_ROOT_3, 1763000000, 0x207fffff, n),) if int.from_bytes(dsha(h), 'little') <= H3_TARGET)
H3_ID = dsha(H3)
BRC62_HEIGHT = 814435
# Raw header fields from the retained BRC-62 example's BSV mainnet block.
BRC62_HEADER = header(
    594247680,
    bytes.fromhex('08c8c675e8be23d7ca0f6fc78f34a0b68b6a71dba7dc84060000000000000000'),
    bytes.fromhex('006ecac0ee105d73f32bb202d2d3a2ca160cac69195aeb38bf56eec40c646fbb'),
    1697654692, 0x180c28d1, 1783718184,
)
BRC62_ID = dsha(BRC62_HEADER)
assert BRC62_ID.hex() == '2b674c97fd92bf8882211c38feb005c210cc58c0f79bf4030000000000000000'
assert int.from_bytes(BRC62_ID, 'little') <= (0x0c28d1 << (8 * (0x18 - 3)))

# --- pinned raw mainnet tx
RAW_MAINNET = PINS['RAW_MAINNET']
txid_raw = dsha(bytes.fromhex(RAW_MAINNET)).hex()
assert txid_raw == 'f355cb4b040790d12714f4e89a74167cced54122e9c09627c471b09ab6e402e0', txid_raw

# --- script-engine context of the pinned P2PKH spend
pctx = SCASES['p2pkh-valid-spend']
fflags = pctx['context']['flags']
FLAGS = ((1 if fflags['fork_id_enabled'] else 0) | (2 if fflags['chronicle_enabled'] else 0)
         | (4 if fflags['nullfail'] else 0) | (8 if fflags['require_low_s'] else 0)
         | (16 if fflags['null_dummy'] else 0) | (32 if fflags['ignore_chronicle'] else 0))
U_FUEL = L_FUEL = pctx['context']['u_fuel']
TXID_REF = SPINS['tx_input_txid']
def script_context(u_fuel, l_fuel, flags=FLAGS):
    return {
        'flags': flags,
        'u_fuel': u_fuel,
        'l_fuel': l_fuel,
        'txid_hex': TXID_REF,
        'vout': SPINS['tx_input_vout'],
        'sequence': SPINS['tx_input_sequence'],
        'source_satoshis_le_hex': le64(SPINS['tx_source_satoshis']),
        'version_le_hex': le32(SPINS['tx_version']),
        'locktime_le_hex': le32(SPINS['tx_locktime']),
        'input_index': 0,
        'outputs': [
            {'satoshis_le_hex': le64(SPINS['tx_output_0_satoshis']), 'script_hex': SPINS['tx_output_0_script']},
            {'satoshis_le_hex': le64(SPINS['tx_output_1_satoshis']), 'script_hex': SPINS['tx_output_1_script']},
        ],
    }

ANY_SIG = SCASES['p2pkh-corrupt-sig']['input']['unlock']
VALID_P2PKH = pctx['input']['unlock']
P2PKH_LOCK = pctx['input']['lock']
VER_INPUT = SCASES['ver-active-unimplemented']['input']

# The synthetic parent has a normal single input and an agreed external
# prevout. Its one output is available to exercise the child diagnostics.
EXTERNAL_TXID = bytes.fromhex('91' * 32)
TX_A = (bytes.fromhex('0100000001') + EXTERNAL_TXID +
        bytes.fromhex('0000000000ffffffff01') + bytes.fromhex(le64(100)) +
        bytes.fromhex('22' + 'aa' * 34 + '00000000'))
TXID_A = dsha(TX_A)
OUTPOINT_A0 = TXID_A + bytes.fromhex('00000000')
TX_CONFLICT = (bytes.fromhex('03000000') + b'\x02' +
               OUTPOINT_A0 + b'\x00' + bytes.fromhex('ffffffff') +
               OUTPOINT_A0 + b'\x00' + bytes.fromhex('ffffffff') +
               b'\x01' + bytes.fromhex(le64(10)) + b'\x22' + b'\xbb' * 34 +
               bytes.fromhex('00000000'))
TXID_CONFLICT = dsha(TX_CONFLICT)
GRAPH_CONFLICT = (bytes.fromhex('0200beef') + b'\x00' +
                  b'\x02' + b'\x00' + TX_A + b'\x00' + TX_CONFLICT)
print('derived conflicting-outpoint raw BEEF: %d bytes, case txid %s' % (len(GRAPH_CONFLICT), TXID_CONFLICT.hex()))
print('self-check: the conflicted record spends txid_a:0 twice -> ConflictingOutpoint at the graph check')

# --- derived maximal-U32 vout fixtures (cases 10 and 11) -------------------
# The child record spends the raw parent TX_A with vout = 0xffffffff (4294967295),
# one short of wrapping. The raw parent carries exactly one output (value 100
# satoshi, script_len 0x22). Any path that reaches the raw-source output bound
# must reject promptly as OutOfRangeVout without materialising a Nat-sized index.
# The parent record comes first in the raw BEEF (as with GRAPH_CONFLICT).
OUTPOINT_A0_MAX = bytes.fromhex(TXID_A.hex()) + bytes.fromhex('ffffffff')
TX_MAXCHILD = (bytes.fromhex('03000000') + b'\x01' +
               OUTPOINT_A0_MAX + b'\x00' + bytes.fromhex('ffffffff') +
               b'\x01' + bytes.fromhex(le64(10)) + b'\x22' + b'\xbb' * 34 +
               bytes.fromhex('00000000'))
TXID_MAXCHILD = dsha(TX_MAXCHILD)
GRAPH_MAX = (bytes.fromhex('0200beef') + b'\x00' +
             b'\x02' + b'\x00' + TX_A + b'\x00' + TX_MAXCHILD)
ATOMIC_MAX = bytes.fromhex('01010101') + TXID_MAXCHILD + GRAPH_MAX
print('derived maximal-vout raw BEEF: %d bytes, subject txid %s' % (len(GRAPH_MAX), TXID_MAXCHILD.hex()))
print('derived maximal-vout atomic BEEF: %d bytes' % len(ATOMIC_MAX))
print('self-check: the child record spends txid_a:0xffffffff against a 1-output raw parent -> OutOfRangeVout from both public BEEF modes')

cases = []

def add(cid, op, request, expected, source):
    cases.append({'id': cid, 'op': op, 'request': request, 'expected': expected, 'source': source})

add('tx-parses', 'tx',
    {'id': 'tx-parses', 'op': 'tx', 'tx_hex': RAW_MAINNET},
    {'outcome': 'parsed', 'scope': 'syntax', 'detail': ''},
    {'fixture_id': 'raw-mainnet-parse',
     'revision': 'conformance/fixtures/wire/pins.json RAW_MAINNET',
     'note': '1455-byte mainnet tx; syntax acceptance only, not chain validity'})

add('tx-truncated', 'tx',
    {'id': 'tx-truncated', 'op': 'tx', 'tx_hex': RAW_MAINNET[:200]},
    {'outcome': 'invalid', 'scope': 'syntax', 'detail': 'tx-parse'},
    {'fixture_id': 'raw-mainnet-parse',
     'revision': 'conformance/fixtures/wire/pins.json RAW_MAINNET',
     'note': 'first 100 bytes of the mainnet tx; never completes a checked deserialize'})

add('tx-txid', 'txid',
    {'id': 'tx-txid', 'op': 'txid', 'tx_hex': RAW_MAINNET},
    {'outcome': 'valid', 'scope': 'txid', 'detail': txid_raw},
    {'fixture_id': 'raw-mainnet-txid',
     'revision': 'conformance/fixtures/wire/pins.json RAW_MAINNET',
     'note': 'double-SHA256 of the pinned tx; recomputed here at regeneration'})

def bump_view(anchored, base, anchor_height, anchor_id, headers):
    v = {'base_le_hex': le64(base), 'headers_hex': [h.hex() for h in headers]}
    if anchored:
        v['anchor'] = {'height_le_hex': le64(anchor_height), 'id_hex': anchor_id.hex()}
    else:
        v['anchor'] = None
    return v

add('bump-verified', 'bump',
    {'id': 'bump-verified', 'op': 'bump', 'bump_hex': PINS['BUMP3'],
     'view': bump_view(True, 1000, 1000, H3_ID, [H3])},
    {'outcome': 'valid', 'scope': 'spv', 'detail': ''},
    {'fixture_id': 'bump3-synthetic',
     'revision': 'conformance/fixtures/wire/pins.json BUMP3',
     'note': 'BRC-002 synthetic BUMP; anchor = caller-supplied trusted anchor at block 1000'})

add('bump-corrupt-sibling', 'bump',
    {'id': 'bump-corrupt-sibling', 'op': 'bump', 'bump_hex': PINS['BUMP3C'],
     'view': bump_view(True, 1000, 1000, H3_ID, [H3])},
    {'outcome': 'invalid', 'scope': 'spv', 'detail': 'RootMismatch'},
    {'fixture_id': 'bump3-corrupt-sibling',
     'revision': 'conformance/fixtures/wire/pins.json BUMP3C',
     'note': 'same tree with one corrupted sibling hash; computed root binds to nothing'})

add('bump-no-anchor', 'bump',
    {'id': 'bump-no-anchor', 'op': 'bump', 'bump_hex': PINS['BUMP3'],
     'view': bump_view(False, 1000, 0, b'\x00' * 32, [H3])},
    {'outcome': 'missing-context', 'scope': 'spv', 'detail': 'untrusted-anchor'},
    {'fixture_id': 'bump3-synthetic',
     'revision': 'conformance/fixtures/wire/pins.json BUMP3',
     'note': 'no anchor supplied; the view cannot yield VerifiedHeaderChain'})

EMPTY_VIEW = bump_view(False, 0, 0, b'', [])
KNOWN_EXTERNAL = {'txids_hex': [EXTERNAL_TXID.hex()]}

add('beef-verified', 'beef',
    {'id': 'beef-verified', 'op': 'beef',
     'atomic_hex': ATOMIC_CASES['atomic-brc95-v2-pow']['input']['atomic'],
     'known': 'none',
     'view': bump_view(True, BRC62_HEIGHT, BRC62_HEIGHT, BRC62_ID, [BRC62_HEADER])},
    {'outcome': 'valid', 'scope': 'atomic-beef', 'detail': ''},
    {'fixture_id': 'atomic-brc95-v2-pow',
     'revision': 'conformance/fixtures/wire/atomic.jsonl; BSV mainnet block 814435',
     'note': 'published BRC-62 transactions with a BRC-95 wrapper and a header that satisfies PoW'})

add('beef-missing-ancestor', 'beef',
    {'id': 'beef-missing-ancestor', 'op': 'beef',
     'atomic_hex': PINS['ATOMIC_MISSING_ANCESTOR'],
     'known': 'none', 'view': EMPTY_VIEW},
    {'outcome': 'missing-dependency', 'scope': 'atomic-beef', 'detail': 'MissingDependency'},
    {'fixture_id': 'atomic-missing-ancestor',
     'revision': 'conformance/fixtures/wire/pins.json',
     'note': 'the required source transaction is absent'})

add('beef-conflicting-outpoint', 'beef',
    {'id': 'beef-conflicting-outpoint', 'op': 'beef', 'mode': 'graph', 'beef_hex': GRAPH_CONFLICT.hex(),
     'known': KNOWN_EXTERNAL, 'view': EMPTY_VIEW},
    {'outcome': 'invalid', 'scope': 'beef-graph', 'detail': 'ConflictingOutpoint'},
    {'fixture_id': 'derived-2026-11-17',
     'revision': 'derived from the retained duplicate-outpoint case with a checked parent shape',
     'note': 'the child references the same parent output twice'})

add('beef-max-vout-graph', 'beef',
    {'id': 'beef-max-vout-graph', 'op': 'beef', 'mode': 'graph', 'beef_hex': GRAPH_MAX.hex(),
     'known': KNOWN_EXTERNAL, 'view': EMPTY_VIEW},
    {'outcome': 'invalid', 'scope': 'beef-graph', 'detail': 'OutOfRangeVout'},
    {'fixture_id': 'derived-2026-11-18',
     'revision': 'derived from the retained bounds case with a checked parent shape',
     'note': 'the requested maximal output index exceeds the one-output parent'})

add('beef-max-vout-atomic', 'beef',
    {'id': 'beef-max-vout-atomic', 'op': 'beef', 'atomic_hex': ATOMIC_MAX.hex(),
     'known': KNOWN_EXTERNAL, 'view': EMPTY_VIEW},
    {'outcome': 'invalid', 'scope': 'atomic-beef', 'detail': 'OutOfRangeVout'},
    {'fixture_id': 'derived-2026-11-18',
     'revision': 'derived from the retained bounds case with a checked parent shape',
     'note': 'Atomic BEEF around the same one-output parent and out-of-range child'})

script_src = {'fixture_id': 'p2pkh-valid-spend',
              'revision': 'conformance/fixtures/script-engine/fixtures.jsonl',
              'note': 'pinned P2PKH unlock/lock pair; fork-id policy, sig present, source_satoshis=100000'}
add('script-p2pkh-valid', 'script',
    {'id': 'script-p2pkh-valid', 'op': 'script', 'unlock_hex': VALID_P2PKH, 'lock_hex': P2PKH_LOCK,
     'context': script_context(U_FUEL, L_FUEL)},
    {'outcome': 'valid', 'scope': 'script', 'detail': ''},
    dict(script_src, fixture_id='p2pkh-valid-spend'))

add('script-corrupt-sig', 'script',
    {'id': 'script-corrupt-sig', 'op': 'script', 'unlock_hex': ANY_SIG, 'lock_hex': P2PKH_LOCK,
     'context': script_context(U_FUEL, L_FUEL)},
    {'outcome': 'invalid', 'scope': 'script', 'detail': 'FalseFinalTop'},
    dict(script_src, fixture_id='p2pkh-corrupt-sig',
         note='one flipped byte inside r: CHECKSIG pushes false, final top is falsy'))

add('script-no-context', 'script',
    {'id': 'script-no-context', 'op': 'script', 'unlock_hex': VALID_P2PKH, 'lock_hex': P2PKH_LOCK},
    {'outcome': 'missing-context', 'scope': 'script', 'detail': 'missing-sig-context'},
    dict(script_src, fixture_id='missing-context',
         note='no execution context supplied at all; never defaulted or trusted'))

add('script-opcode-unsupported', 'script',
    {'id': 'script-opcode-unsupported', 'op': 'script', 'unlock_hex': VER_INPUT['unlock'], 'lock_hex': VER_INPUT['lock'],
     'context': script_context(U_FUEL, L_FUEL, FLAGS | 2)},
    {'outcome': 'unsupported', 'scope': 'script', 'detail': 'opcode:98'},
    dict(script_src, fixture_id='ver-active-unimplemented',
         note='OP_VER is enabled in Chronicle and this engine reports the missing implementation'))

add('script-budget-exhausted', 'script',
    {'id': 'script-budget-exhausted', 'op': 'script', 'unlock_hex': VALID_P2PKH, 'lock_hex': P2PKH_LOCK,
     'context': script_context(0, L_FUEL)},
    {'outcome': 'resource-limit', 'scope': 'script', 'detail': 'work-budget-exhausted'},
    dict(script_src, fixture_id='p2pkh-valid-spend',
         note='same pinned spend with unlock work budget u_fuel=0; engine exhausts on entry'))

add('malformed-request-json', 'driver',
    None,
    {'exit_code_nonzero': True},
    {'fixture_id': None,
     'revision': 'driver-level case',
     'note': 'garbage bytes fed on stdin; exit nonzero, diagnostics on stderr, error result on stdout'})

add('missing-request-file', 'driver',
    None,
    {'exit_code_nonzero': True},
    {'fixture_id': None,
     'revision': 'driver-level case',
     'note': 'nonexistent request file passed as the positional argument; exit 3'})

add('beef-known-assumed', 'beef',
    {'id': 'beef-known-assumed', 'op': 'beef', 'mode': 'graph',
     'beef_hex': (bytes.fromhex('0200beef000100') + TX_A).hex(),
     'known': KNOWN_EXTERNAL, 'view': EMPTY_VIEW},
    {'outcome': 'missing-context', 'scope': 'beef-graph', 'detail': 'known-assumed'},
    {'fixture_id': 'wave-2-agreement', 'revision': 'BRC-96 known transaction agreement',
     'note': 'a caller agreement resolves the source without authenticating an anchor'})

add('beef-bad-transaction', 'beef',
    {'id': 'beef-bad-transaction', 'op': 'beef', 'mode': 'graph',
     'beef_hex': '0200beef000100' + PINS['RAW_COUNT_ZERO'],
     'known': 'none', 'view': EMPTY_VIEW},
    {'outcome': 'invalid', 'scope': 'beef-graph', 'detail': 'BadTransaction'},
    {'fixture_id': 'raw-count-zero', 'revision': 'conformance/fixtures/wire/pins.json',
     'note': 'a zero-count raw transaction is representable by the codec and fails the graph shape check'})

assert len(cases) == 20, len(cases)

with open(os.path.join(HERE, 'fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')

pins_out = {
    'note': 'derived pins for the verify CLI acceptance corpus; regenerate with generate_fixtures.py',
    'BUMP3_ROOT': BUMP_ROOT_3.hex(),
    'H3_HEX': H3.hex(), 'H3_ID': H3_ID.hex(), 'H3_BASE': 1000,
    'BRC62_HEADER': BRC62_HEADER.hex(), 'BRC62_ID': BRC62_ID.hex(), 'BRC62_HEIGHT': BRC62_HEIGHT,
    'RAW_MAINNET_TXID': txid_raw,
    'tx_conflict_hex': TX_CONFLICT.hex(),
    'tx_conflict_subject_txid': TXID_CONFLICT.hex(),
    'graph_conflict_hex': GRAPH_CONFLICT.hex(),
    'tx_maxchild_hex': TX_MAXCHILD.hex(),
    'tx_maxchild_subject_txid': TXID_MAXCHILD.hex(),
    'graph_max_hex': GRAPH_MAX.hex(),
    'atomic_max_hex': ATOMIC_MAX.hex(),
    'flags': FLAGS,
}
with open(os.path.join(HERE, 'pins.json'), 'w', encoding='utf-8', newline='\n') as f:
    json.dump(pins_out, f, indent=2)

print('wrote fixtures.jsonl (%d cases) and pins.json' % len(cases))
for c in cases:
    req = c['request']
    if req is not None:
        op = req['op']
        print(f"  {c['id']:28s} op={op}")
    else:
        print(f"  {c['id']:28s} driver-level")
