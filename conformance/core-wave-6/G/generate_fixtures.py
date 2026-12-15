"""Frozen acceptance fixtures for Ember wave-6 Track G (bsv-av1e.35).

Run from the repository root:
  python3 -B conformance/core-wave-6/G/generate_fixtures.py

Expectations are frozen here BEFORE any Bend run, from an independent
Python oracle (the secp256k1/HMAC arithmetic in
planning/brc-reviews/payment-receipt-spend/check.py, written independently
of Bend). The oracle is first validated against all ten published BRC-42
vectors (ReferenceRepos/BRCs/key-derivation/0042.md); generation aborts
unless it matches 10/10. BRC-29 locking scripts are recomputed from the
exact invoice text "2-3241645161d8-<prefix> <suffix>" (BRC-29 pin,
 payments/0029.md:36-45,121: derivation strings are the literal strings
used in the key ID, preserved exactly, never base64-decoded/re-encoded)
on both sender-public and recipient-private sides and asserted equal
before any transaction is built.

Lanes (driver.mjs):
  iface  engine_call rows against pkgs/wallet/interface100.bend
         (value + post_outputs compared)
  rcv    pure-transitions rows against pkgs/protocols/receive_discovery.bend
         (value compared; states serialized canonically)

Outputs (this directory):
  G01.jsonl  BRC-100/BRC-29 derivation-text parity (interface validation)
  G02.jsonl  Unicode text: composed/decomposed, case, controls, malformed
  G03.jsonl  two distinct output indices of one payment (iface lane)
  G03-rcv.jsonl  discovery decision -> failed/successful internalization
  G04.jsonl  candidate state, failed save, adoption, snapshot restart,
             unsee/reorg/rediscovery, allocate/prune/deep-scan/recover
  consumer_vectors.json  frozen vectors for the C/JS consumer drivers
"""
import base64
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

_spec = importlib.util.spec_from_file_location(
    'chk', ROOT / 'planning/brc-reviews/payment-receipt-spend/check.py')
chk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(chk)

sha256, sha256d = chk.sha256, chk.sha256d
D = chr(36)  # '$' tag key in Bend JSON

# --------------------------------------------------------------------------
# 1. Validate the independent oracle against the published BRC-42 vectors.
# The frozen published tables (BRC-42 pin lines 81-151) are loaded from
# the already-validated wave-3 H generator by AST (single frozen copy,
# no retyping); validation below aborts unless the oracle matches 10/10.
# --------------------------------------------------------------------------
import ast as _ast
_src = (ROOT / 'conformance/core-sweep-3/H/generate_fixtures.py').read_text(encoding='utf-8')
_tree = _ast.parse(_src)
_PUB_PRIV = _PUB_PUB = None
for _node in _tree.body:
    if isinstance(_node, _ast.Assign) and len(_node.targets) == 1 and isinstance(_node.targets[0], _ast.Name):
        if _node.targets[0].id == '_PUB_PRIV':
            _PUB_PRIV = _ast.literal_eval(_node.value)
        elif _node.targets[0].id == '_PUB_PUB':
            _PUB_PUB = _ast.literal_eval(_node.value)
assert _PUB_PRIV is not None and len(_PUB_PRIV) == 5, 'published private table shape'
assert _PUB_PUB is not None and len(_PUB_PUB) == 5, 'published public table shape'

_ok = 0
for _sp, _rp, _inv, _want in _PUB_PRIV:
    _ok += chk.brc42_derive_private(int(_rp, 16), bytes.fromhex(_sp), _inv.encode()).to_bytes(32, 'big').hex() == _want
for _sp, _rp, _inv, _want in _PUB_PUB:
    _ok += chk.brc42_derive_public(int(_sp, 16), bytes.fromhex(_rp), _inv.encode()).hex() == _want
assert _ok == 10, f'oracle validation failed: {_ok}/10 published BRC-42 vectors'

# --------------------------------------------------------------------------
# 2. Synthetic keys and mined funding parent (block 1000)
# --------------------------------------------------------------------------
PRIV_A = int('11' * 32, 16)
PRIV_B = int('22' * 32, 16)
PRIV_C = int('33' * 32, 16)
PRIV_ANY = 1
PUB_A = chk.compress(chk.point_mul(PRIV_A))
PUB_B = chk.compress(chk.point_mul(PRIV_B))
PUB_C = chk.compress(chk.point_mul(PRIV_C))
PUB_ANY = chk.compress(chk.point_mul(PRIV_ANY))
LOCK_A = chk.p2pkh_lock(PUB_A)
LOCK_B = chk.p2pkh_lock(PUB_B)
LOCK_C = chk.p2pkh_lock(PUB_C)
FUND = 20000
_n_parent = 64
PARENT_TX = chk.build_tx(1, [(b'\x00' * 32, 0xFFFFFFFF, b'\x04\x13\x00\x00\x00', 0xFFFFFFFF)],
                         [(FUND, LOCK_A)] * _n_parent, 0)
PARENT_TXID = sha256d(PARENT_TX)
_SIB = sha256(b'w6g-funding-parent-sibling')
HEADER_1000, ID_1000 = chk.mine_header(b'\x00' * 32, sha256d(PARENT_TXID + _SIB), 1700000000)
BUMP_1000 = chk.make_bump_two_leaf(1000, PARENT_TXID, _SIB)
_next_vout = [0]


def invoice_bytes(prefix: str, suffix: str) -> bytes:
    return f'2-3241645161d8-{prefix} {suffix}'.encode('utf-8')


def derived_lock(sender_priv, sender_pub, recip_priv, recip_pub, prefix, suffix):
    inv = invoice_bytes(prefix, suffix)
    child_pub_s = chk.brc42_derive_public(sender_priv, recip_pub, inv)
    child_priv_r = chk.brc42_derive_private(recip_priv, sender_pub, inv)
    assert chk.compress(chk.point_mul(child_priv_r)) == child_pub_s, 'bilateral derivation mismatch'
    return chk.p2pkh_lock(child_pub_s)


def make_payment(outputs):
    vout = _next_vout[0]
    _next_vout[0] += 1
    assert vout < _n_parent
    tx = chk.sign_single_p2pkh_tx(PARENT_TXID, vout, FUND, PRIV_A, outputs)
    txid = sha256d(tx)
    atomic = chk.encode_atomic_beef(
        txid, chk.encode_beef_v2([BUMP_1000], [(1, PARENT_TX, 0), (0, tx, None)]))
    return {'tx': tx, 'txid': txid, 'atomic': atomic, 'funder_vout': vout}


def standard_payment(prefix, suffix, amount, sender_priv=PRIV_A, sender_pub=PUB_A,
                     recip_priv=PRIV_B, recip_pub=PUB_B, sender_lock=LOCK_A):
    lock = derived_lock(sender_priv, sender_pub, recip_priv, recip_pub, prefix, suffix)
    change = FUND - amount - 1000
    assert change > 0
    return make_payment([(amount, lock), (change, sender_lock)])


def tracked_row(txid: bytes, vout: int, satoshis: int):
    return {'txid_hex': txid.hex(), 'vout': vout, 'satoshis': satoshis}


def post_str(tracked):
    return ';'.join(f"{r['txid_hex']}.{r['vout']}:{r['satoshis']}" for r in tracked)


_SRC29 = 'ReferenceRepos/BRCs/payments/0029.md'
_SRC100 = 'ReferenceRepos/BRCs/wallet/0100.md'
_SRC155 = 'ReferenceRepos/BRCs/wallet/0155.md'


def iface_row(card, n, scenario, source, pay, specs, identity_priv=PRIV_B,
              tracked=(), expected_value='accepted:true'):
    outputs = [{
        D: 'InternalizeOutput', 'outputIndex': idx, 'protocol': {D: 'WalletPaymentTag'},
        'paymentRemittance': {D: 'Some', 'value': {
            D: 'WalletPayment', 'derivationPrefix': pre, 'derivationSuffix': suf,
            'senderIdentityKey': skey}},
        'insertionRemittance': {D: 'None'},
    } for (idx, pre, suf, skey) in specs]
    post = list(tracked)
    if expected_value == 'accepted:true':
        amounts = {}
        # oracle-read amounts from the constructed payment tx outputs:
        # pay['_amounts'] maps output index -> satoshis (set by builders)
        for (idx, *_r) in specs:
            amounts[idx] = pay['_amounts'][idx]
        post = post + [{'txid_hex': pay['txid'].hex(), 'vout': idx,
                        'satoshis': amounts[idx]} for (idx, *_r) in specs]
    return {
        'id': f"w6-g{card[1:]}-{n:02d}-{scenario}",
        'card': card, 'scenario': scenario, 'source': source,
        'capability': 'engine_call',
        'ctx': {
            'identity_priv_hex': identity_priv.to_bytes(32, 'big').hex(),
            'chain_view': {'height': 1000, 'anchor_hex': ID_1000.hex(),
                           'headers_hex': [HEADER_1000.hex()]},
            **({'tracked_outputs': [dict(t) for t in tracked]} if tracked else {}),
        },
        'input': {D: 'ReqInternalizeAction', 'args': {
            D: 'InternalizeActionArgs', 'tx': list(pay['atomic']), 'outputs': outputs,
            'description': f'incoming w6g {card} payment',
            'labels': {D: 'None'}, 'seekPermission': {D: 'None'}}},
        'expected': {'value': expected_value, 'post_outputs': post_str(post)},
    }


def std_pay(prefix, suffix, amount, **kw):
    pay = standard_payment(prefix, suffix, amount, **kw)
    pay['_amounts'] = {0: amount, 1: FUND - amount - 1000}
    return pay


def two_out_pay(prefix):
    lock0 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, prefix, 'out-0')
    lock1 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, prefix, 'out-1')
    pay = make_payment([(3000, lock0), (4000, lock1), (12000, LOCK_A)])
    pay['_amounts'] = {0: 3000, 1: 4000, 2: 12000}
    return pay


# ==========================================================================
# G01 derivation-text parity at the BRC-100 interface validation layer.
# Oracle rule (BRC-29 pin :121 + BRC-43 keyID 1..800 via downstream
# make_key_id): literal UTF-8 text, each component >= 1 byte, combined
# keyID "<prefix> <suffix>" <= 800 UTF-8 bytes. Sender script is derived
# from the literal text; any base64 decoding would derive a different key.
# ==========================================================================
_S1 = (f'BRC-0029-R014 {_SRC29}:119-121 exact-text preservation; '
       f'BRC-0100-R025 {_SRC100}:882-903 (Base64String naming is sender '
       f'generation, not a decode instruction); BRC-0043 keyID bound via '
       f'downstream make_key_id total 1..800 UTF-8 bytes')
_g01 = []

pay = std_pay('inv-brc29-restart', 'out-0', 5000)
_g01.append(iface_row('G01', 1, 'nonb64-hyphen-literal', _S1, pay,
                      [(0, 'inv-brc29-restart', 'out-0', PUB_A.hex())]))
pay = std_pay('dGVzdA==', 'QQ==', 5100)
_g01.append(iface_row('G01', 2, 'b64-looking-literal-preserved', _S1, pay,
                      [(0, 'dGVzdA==', 'QQ==', PUB_A.hex())]))
pay = std_pay('test', 'A', 5200)
_g01.append(iface_row('G01', 3, 'b64-decoded-bytes-not-literal', _S1, pay,
                      [(0, 'dGVzdA==', 'QQ==', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
pay = std_pay('QQ', 'Qg', 5300)
_g01.append(iface_row('G01', 4, 'unpadded-literals', _S1, pay,
                      [(0, 'QQ', 'Qg', PUB_A.hex())]))
pay = std_pay('Q==Q', '==Qg', 5400)
_g01.append(iface_row('G01', 5, 'mid-padding-literals', _S1, pay,
                      [(0, 'Q==Q', '==Qg', PUB_A.hex())]))
pay = std_pay('CasePrefix', 'Out-0', 5500)
_g01.append(iface_row('G01', 6, 'case-distinct-accepted', _S1, pay,
                      [(0, 'CasePrefix', 'Out-0', PUB_A.hex())]))
pay = std_pay('winter payment', 'out 1', 5600)
_g01.append(iface_row('G01', 7, 'spaces-in-text', _S1, pay,
                      [(0, 'winter payment', 'out 1', PUB_A.hex())]))
pay = std_pay('ab-_12', '-_8', 5700)
_g01.append(iface_row('G01', 8, 'urlsafe-alphabet-literals', _S1, pay,
                      [(0, 'ab-_12', '-_8', PUB_A.hex())]))
pay = std_pay('CasePrefix', 'Out-0', 5800)
_g01.append(iface_row('G01', 9, 'case-altered-remittance', _S1, pay,
                      [(0, 'caseprefix', 'Out-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
pay = std_pay('xvalid', 'out-0', 5900)
_g01.append(iface_row('G01', 10, 'empty-prefix-rejected', _S1, pay,
                      [(0, '', 'out-0', PUB_A.hex())],
                      expected_value='error:ERR_INVALID_ARGS'))
pay = std_pay('validpre', 'out-0', 6000)
_g01.append(iface_row('G01', 11, 'empty-suffix-rejected', _S1, pay,
                      [(0, 'validpre', '', PUB_A.hex())],
                      expected_value='error:ERR_INVALID_ARGS'))
pay = std_pay('validpre', 'out-0', 6100)
_g01.append(iface_row('G01', 12, 'lone-surrogate-prefix-rejected', _S1, pay,
                      [(0, '\ud800x', 'out-0', PUB_A.hex())],
                      expected_value='error:ERR_INVALID_ARGS'))
pay = std_pay('p' * 512, 's' * 10, 6200)
_g01.append(iface_row('G01', 13, 'prefix-512-bytes', _S1, pay,
                      [(0, 'p' * 512, 's' * 10, PUB_A.hex())]))
pay = std_pay('p' * 700, 's' * 99, 6300)
_g01.append(iface_row('G01', 14, 'combined-800-boundary', _S1, pay,
                      [(0, 'p' * 700, 's' * 99, PUB_A.hex())]))
pay = std_pay('p' * 700, 's' * 100, 6400)
_g01.append(iface_row('G01', 15, 'combined-801-rejected', _S1, pay,
                      [(0, 'p' * 700, 's' * 100, PUB_A.hex())],
                      expected_value='error:ERR_INVALID_ARGS'))
pay = std_pay('validpre', 'out-0', 6500)
_g01.append(iface_row('G01', 16, 'truncated-sender-key', _S1, pay,
                      [(0, 'validpre', 'out-0', PUB_A.hex()[:32])],
                      expected_value='error:ERR_INVALID_ARGS'))
pay = std_pay('validpre', 'out-0', 6600)
_g01.append(iface_row('G01', 17, 'wrong-sender-valid-shape', _S1, pay,
                      [(0, 'validpre', 'out-0', PUB_C.hex())],
                      expected_value='error:ERR_INTERNALIZE'))

# ==========================================================================
# G02 Unicode text. No normalization anywhere in the stack: composed and
# decomposed forms are different bytes, different keys.
# ==========================================================================
_S2 = (f'BRC-0029-R014 {_SRC29}:119-121 exact text preserved; invoice is '
       f'exact UTF-8 bytes (BRC-0042-R020); case/codepoint alteration of '
       f'remittance derives a different child key and must mismatch')
_g02 = []
pay = std_pay('café-one', 'sørt-0', 5000)
_g02.append(iface_row('G02', 1, 'composed-accepted', _S2, pay,
                      [(0, 'café-one', 'sørt-0', PUB_A.hex())]))
pay = std_pay('café-two', 'out-0', 5100)
_g02.append(iface_row('G02', 2, 'decomposed-accepted', _S2, pay,
                      [(0, 'café-two', 'out-0', PUB_A.hex())]))
pay = std_pay('café-one', 'sørt-0', 5200)
_g02.append(iface_row('G02', 3, 'composed-pay-decomposed-remit', _S2, pay,
                      [(0, 'café-one', 'sørt-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
pay = std_pay('支付-前缀', '输出-0', 5300)
_g02.append(iface_row('G02', 4, 'cjk-accepted', _S2, pay,
                      [(0, '支付-前缀', '输出-0', PUB_A.hex())]))
pay = std_pay('pay-🚀-1', 'out-🚀', 5400)
_g02.append(iface_row('G02', 5, 'astral-accepted', _S2, pay,
                      [(0, 'pay-🚀-1', 'out-🚀', PUB_A.hex())]))
pay = std_pay('a\tb-pay', 'out-0', 5500)
_g02.append(iface_row('G02', 6, 'tab-in-prefix-accepted', _S2, pay,
                      [(0, 'a\tb-pay', 'out-0', PUB_A.hex())]))
pay = std_pay('Äpfel-pay', 'out-0', 5600)
_g02.append(iface_row('G02', 7, 'uppercase-umlaut-altered', _S2, pay,
                      [(0, 'äpfel-pay', 'out-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
pre600 = 'é' * 300  # 600 UTF-8 bytes
pay = std_pay(pre600, 's' * 199, 5700)
_g02.append(iface_row('G02', 8, 'multibyte-combined-800', _S2, pay,
                      [(0, pre600, 's' * 199, PUB_A.hex())]))
pay = std_pay(pre600, 's' * 200, 5800)
_g02.append(iface_row('G02', 9, 'multibyte-combined-801', _S2, pay,
                      [(0, pre600, 's' * 200, PUB_A.hex())],
                      expected_value='error:ERR_INVALID_ARGS'))
pay = std_pay('café-one', 'sørt-0', 5900, sender_priv=PRIV_C, sender_pub=PUB_C)
_g02.append(iface_row('G02', 10, 'unicode-wrong-sender', _S2, pay,
                      [(0, 'café-one', 'sørt-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
pay = std_pay('café-one', 'sørt-0', 6000)
_g02.append(iface_row('G02', 11, 'unicode-wrong-recipient', _S2, pay,
                      [(0, 'café-one', 'sørt-0', PUB_A.hex())],
                      identity_priv=PRIV_C,
                      expected_value='error:ERR_INTERNALIZE'))

# ==========================================================================
# G03 iface lane: one payment, two distinct valid output indices.
# ==========================================================================
_S3 = (f'BRC-0029-R015 {_SRC29}:119 output index must identify intended '
       f'output; BRC-0100 internalize dedups per outpoint (txid.vout), a '
       f'distinct index is a distinct credit; failure leaves state unchanged')
_g03 = []
_pre3 = 'g03-two-out-é'
pay = two_out_pay(_pre3)
_r0 = tracked_row(pay['txid'], 0, 3000)
_r1 = tracked_row(pay['txid'], 1, 4000)
_g03.append(iface_row('G03', 1, 'both-indices-one-call', _S3, pay,
                      [(0, _pre3, 'out-0', PUB_A.hex()), (1, _pre3, 'out-1', PUB_A.hex())]))
_g03.append(iface_row('G03', 2, 'replay-idx0-rejected', _S3, pay,
                      [(0, _pre3, 'out-0', PUB_A.hex())], tracked=[_r0],
                      expected_value='error:ERR_INTERNALIZE'))
_g03.append(iface_row('G03', 3, 'idx1-after-idx0-tracked', _S3, pay,
                      [(1, _pre3, 'out-1', PUB_A.hex())], tracked=[_r0]))
_g03.append(iface_row('G03', 4, 'failed-idx1-wrong-suffix', _S3, pay,
                      [(1, _pre3, 'out-9', PUB_A.hex())], tracked=[_r0],
                      expected_value='error:ERR_INTERNALIZE'))
_g03.append(iface_row('G03', 5, 'retry-idx1-after-failure', _S3, pay,
                      [(1, _pre3, 'out-1', PUB_A.hex())], tracked=[_r0]))
_g03.append(iface_row('G03', 6, 'swapped-suffixes', _S3, pay,
                      [(0, _pre3, 'out-1', PUB_A.hex()), (1, _pre3, 'out-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
_g03.append(iface_row('G03', 7, 'duplicated-requested-index', _S3, pay,
                      [(0, _pre3, 'out-0', PUB_A.hex()), (0, _pre3, 'out-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
_g03.append(iface_row('G03', 8, 'change-output-as-payment', _S3, pay,
                      [(2, _pre3, 'out-0', PUB_A.hex())],
                      expected_value='error:ERR_INTERNALIZE'))
_g03.append(iface_row('G03', 9, 'idx1-only-delivered-first', _S3, pay,
                      [(1, _pre3, 'out-1', PUB_A.hex())]))

# ==========================================================================
# rcv lanes: independent Python model of the pinned BRC-155 transitions.
# decide/finish/commit/discover/unsee precedence is the local delivery
# policy documented in receive_discovery.bend; seen-after-success,
# unsee, and atomic candidate/adopt are pinned BRC-155 clauses.
# ==========================================================================
def m_bytes_ok(xs):
    return all(0 <= x < 256 for x in xs)


def m_decide(ev, st):
    if not (m_bytes_ok(ev['source_id']) and m_bytes_ok(ev['outpoint'])):
        return 'reject:malformed-event'
    if ev['source_id'] != st['source_id']:
        return 'reject:source-mismatch'
    if ev['generation'] < st['generation']:
        return 'reject:old-generation'
    if ev['generation'] > st['generation']:
        return 'reject:unknown-generation'
    if ev['cursor'] < st['next_cursor']:
        return 'reject:behind-cursor'
    if ev['outpoint'] in st['seen_outpoints']:
        return 'skip-duplicate'
    return 'accept'


def m_commit(kind, ev, st):
    if kind != 'accept':
        return st
    return {'source_id': st['source_id'], 'generation': st['generation'],
            'next_cursor': min(ev['cursor'] + 1, 2 ** 64 - 1),
            'seen_outpoints': [ev['outpoint']] + st['seen_outpoints']}


def m_finish(ev, st, ingestion):
    if ingestion != 'InternalizedDurably':
        return st
    return m_commit(m_decide(ev, st), ev, st)


def m_can_discover(rs, index, op):
    if not (index < rs['next_index'] and m_bytes_ok(op) and len(op) > 0):
        return False
    return any(e['index'] == index and e['active'] and op not in e['seen'] for e in rs['entries'])


def m_discover(rs, index, op, ingestion):
    if ingestion != 'InternalizedDurably' or not m_can_discover(rs, index, op):
        return rs
    entries = []
    for e in rs['entries']:
        if e['index'] == index and e['active']:
            entries.append({'index': e['index'], 'active': True, 'seen': [op] + e['seen']})
        else:
            entries.append(e)
    return {'next_index': rs['next_index'], 'entries': entries}


def m_unsee(rs, index, op):
    entries = []
    for e in rs['entries']:
        if e['index'] == index and op in e['seen']:
            entries.append({'index': e['index'], 'active': True,
                            'seen': [s for s in e['seen'] if s != op]})
        else:
            entries.append(e)
    return {'next_index': rs['next_index'], 'entries': entries}


def m_allocate(rs):
    nxt = rs['next_index']
    if nxt == 2 ** 64 - 1:
        return None
    return {'next_index': nxt + 1,
            'entries': rs['entries'] + [{'index': nxt, 'active': True, 'seen': []}]}


def m_prune(rs, stale, funded, ingestion):
    if len(stale) != len(rs['entries']) or len(funded) != len(rs['entries']):
        return rs
    # Atomicity: a funded stale entry needs durable internalization;
    # otherwise the whole candidate is discarded (state unchanged).
    for e, st_, fu in zip(rs['entries'], stale, funded):
        if e['active'] and st_ and fu and ingestion != 'InternalizedDurably':
            return rs
    entries = []
    for e, st_, fu in zip(rs['entries'], stale, funded):
        if e['active'] and st_ and not fu:
            entries.append({'index': e['index'], 'active': False, 'seen': e['seen']})
        else:
            entries.append(e)
    return {'next_index': rs['next_index'], 'entries': entries}


def m_deep(rs, index, funded, ingestion):
    entries = []
    for e in rs['entries']:
        if e['index'] == index and not e['active'] and funded and ingestion == 'InternalizedDurably':
            entries.append({'index': e['index'], 'active': True, 'seen': e['seen']})
        else:
            entries.append(e)
    return {'next_index': rs['next_index'], 'entries': entries}


def m_recover(rs, force, counter, n):
    if counter != n or counter >= 2 ** 32:
        return None
    nonempty = rs['next_index'] != 0 or len(rs['entries']) > 0
    if nonempty and not force:
        return None
    return {'next_index': counter,
            'entries': [{'index': i, 'active': True, 'seen': []} for i in range(n)]}


def ser_hex(xs):
    return ''.join(f'{x:02x}' for x in xs)


def ser_state(st):
    return (f"src={ser_hex(st['source_id'])};gen={st['generation']};"
            f"cursor={st['next_cursor']};seen=" + '|'.join(ser_hex(o) for o in st['seen_outpoints']))


def ser_receipt(rs):
    body = ';'.join(
        f"{e['index']}:{1 if e['active'] else 0}:" + '|'.join(ser_hex(o) for o in e['seen'])
        for e in rs['entries'])
    return f"next={rs['next_index']};entries={body}"


def rcv_row(card, n, scenario, source, capability, inp, value):
    return {
        'id': f"w6-g{card[1:]}-{n:02d}-{scenario}",
        'card': card, 'scenario': scenario, 'source': source,
        'capability': capability, 'input': inp, 'expected': {'value': value},
    }


def outpoint_str(txid_hex, vout):
    return list(f'{txid_hex}.{vout}'.encode('ascii'))


SRC = list(b'discover-source-01')
OP_SEEN = outpoint_str('11' * 32, 0)
OP_A = outpoint_str('aa' * 32, 0)
OP_B = outpoint_str('aa' * 32, 1)   # same payment txid, distinct vout
OP_C = outpoint_str('cc' * 32, 0)
ST0 = {'source_id': SRC, 'generation': 5, 'next_cursor': 100, 'seen_outpoints': [OP_SEEN]}
EV_A = {'source_id': SRC, 'generation': 5, 'cursor': 100, 'outpoint': OP_A, 'satoshis': 3000}
EV_B = {'source_id': SRC, 'generation': 5, 'cursor': 101, 'outpoint': OP_B, 'satoshis': 4000}

# G03 rcv: discovery decision through failed then successful internalization,
# repeated completion, two distinct outpoints of one payment.
_S3R = (f'BRC-0155-R008 {_SRC155}:66 seen recorded only after successful '
        f'internalize; failed steps leave state retryable; repeated '
        f'completion is a no-op (idempotent per outpoint, R005 :58)')
_ST1 = m_finish(EV_A, ST0, 'InternalizedDurably')
_ST2 = m_finish(EV_B, _ST1, 'InternalizedDurably')
_EV_A102 = {**EV_A, 'cursor': 102}
_g03rcv = [
    rcv_row('G03', 101, 'decide-accept', _S3R, 'decide',
            {'event': EV_A, 'state': ST0}, m_decide(EV_A, ST0)),
    rcv_row('G03', 102, 'finish-verification-failed', _S3R, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'VerificationFailed'},
            ser_state(m_finish(EV_A, ST0, 'VerificationFailed'))),
    rcv_row('G03', 103, 'decide-still-accept-after-failure', _S3R, 'decide',
            {'event': EV_A, 'state': m_finish(EV_A, ST0, 'VerificationFailed')},
            m_decide(EV_A, m_finish(EV_A, ST0, 'VerificationFailed'))),
    rcv_row('G03', 104, 'finish-succeeds', _S3R, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(_ST1)),
    rcv_row('G03', 105, 'second-outpoint-decide-accept', _S3R, 'decide',
            {'event': EV_B, 'state': _ST1}, m_decide(EV_B, _ST1)),
    rcv_row('G03', 106, 'finish-second-outpoint', _S3R, 'finish',
            {'event': EV_B, 'state': _ST1, 'ingestion': 'InternalizedDurably'},
            ser_state(_ST2)),
    rcv_row('G03', 107, 'repeated-completion-noop', _S3R, 'finish',
            {'event': EV_B, 'state': _ST2, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(EV_B, _ST2, 'InternalizedDurably'))),
    rcv_row('G03', 108, 'stale-first-outpoint-behind-cursor', _S3R, 'decide',
            {'event': EV_A, 'state': _ST2}, m_decide(EV_A, _ST2)),
    rcv_row('G03', 109, 'frontier-duplicate-skip', _S3R, 'decide',
            {'event': _EV_A102, 'state': _ST2}, m_decide(_EV_A102, _ST2)),
    rcv_row('G03', 110, 'persistence-failed-after-completion', _S3R, 'finish',
            {'event': EV_B, 'state': _ST2, 'ingestion': 'PersistenceFailed'},
            ser_state(m_finish(EV_B, _ST2, 'PersistenceFailed'))),
]

# G04: candidate/adopt, snapshot restart, unsee/reorg/rediscovery,
# allocate/prune/deep-scan/recover pure transitions (host facts supplied).
_S4 = (f'BRC-0155-R017 {_SRC155}:91-93 atomic candidate+persist+adopt; '
       f'R018 :95 read isolation; R012 :70 unsee/reorg; R006-R010 '
       f':59-72 nextAddress/prune/deepScan/recover. save/load/scan/clock '
       f'remain host duties; only the pure transitions are exercised here')
RS0 = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': []},
    {'index': 1, 'active': True, 'seen': [OP_B]},
    {'index': 2, 'active': False, 'seen': [OP_C]},
]}
RS_CAND = m_discover(RS0, 0, OP_A, 'InternalizedDurably')
RS_REORG = m_unsee(RS_CAND, 0, OP_A)
RS_EMPTY = {'next_index': 0, 'entries': []}
RS_MAX = {'next_index': 2 ** 64 - 1, 'entries': []}
MAXU = 2 ** 64 - 1
_g04 = []
_n = [0]


def g4(scenario, cap, inp, value):
    _n[0] += 1
    _g04.append(rcv_row('G04', _n[0], scenario, _S4, cap, inp, value))


g4('counter', 'counter', {'state': RS0}, str(RS0['next_index']))
_a = m_allocate(RS0)
g4('allocate-next', 'allocate', {'state': RS0},
   f"allocated:{RS0['next_index']}:{ser_receipt(_a)}")
g4('allocate-empty', 'allocate', {'state': RS_EMPTY},
   f"allocated:0:{ser_receipt(m_allocate(RS_EMPTY))}")
# JSON numbers cannot represent 2^64-1 exactly; carry the counter as a
# decimal string (driver u64() feeds it to BigInt). Expectation unchanged.
_RS_MAX_IN = {'next_index': str(RS_MAX['next_index']), 'entries': []}
g4('allocate-exhausted', 'allocate', {'state': _RS_MAX_IN}, 'exhausted')
_a2 = m_allocate(_a)
g4('allocate-twice-chained', 'allocate', {'state': _a},
   f"allocated:{_a['next_index']}:{ser_receipt(_a2)}")
# candidate + failed save + adoption
g4('candidate-discover', 'discover',
   {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
   ser_receipt(RS_CAND))
g4('adopt-after-failed-save', 'adopt',
   {'saved': False, 'candidate': RS_CAND, 'live': RS0}, ser_receipt(RS0))
g4('adopt-after-successful-save', 'adopt',
   {'saved': True, 'candidate': RS_CAND, 'live': RS0}, ser_receipt(RS_CAND))
g4('adopt-delivery-failed-save', 'adopt_delivery',
   {'saved': False, 'candidate': _ST1, 'live': ST0}, ser_state(ST0))
g4('adopt-delivery-successful-save', 'adopt_delivery',
   {'saved': True, 'candidate': _ST1, 'live': ST0}, ser_state(_ST1))
g4('discover-persistence-failed-clean', 'discover',
   {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'PersistenceFailed'},
   ser_receipt(m_discover(RS0, 0, OP_A, 'PersistenceFailed')))
# supplied snapshot restart: replay against adopted candidate is a no-op
g4('restart-duplicate-noop', 'discover',
   {'state': RS_CAND, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
   ser_receipt(m_discover(RS_CAND, 0, OP_A, 'InternalizedDurably')))
g4('restart-finish-frontier-skip-noop', 'finish',
   {'event': {**EV_A, 'cursor': 101}, 'state': _ST1, 'ingestion': 'InternalizedDurably'},
   ser_state(m_finish({**EV_A, 'cursor': 101}, _ST1, 'InternalizedDurably')))
# unsee / reorg / rediscovery
g4('unsee-after-adopt', 'unsee',
   {'state': RS_CAND, 'index': 0, 'outpoint': OP_A}, ser_receipt(RS_REORG))
g4('rediscover-verification-fails-clean', 'discover',
   {'state': RS_REORG, 'index': 0, 'outpoint': OP_A, 'ingestion': 'VerificationFailed'},
   ser_receipt(m_discover(RS_REORG, 0, OP_A, 'VerificationFailed')))
g4('rediscover-succeeds-once', 'discover',
   {'state': RS_REORG, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
   ser_receipt(m_discover(RS_REORG, 0, OP_A, 'InternalizedDurably')))
# prune (host supplies fresh-scan funded flags + staleness + ingestion)
g4('prune-stale-unfunded-retires', 'prune',
   {'state': RS0, 'stale': [True, False, False], 'funded': [False, True, False],
    'ingestion': 'InternalizedDurably'},
   ser_receipt(m_prune(RS0, [True, False, False], [False, True, False], 'InternalizedDurably')))
g4('prune-stale-funded-absorbed-keeps-active', 'prune',
   {'state': RS0, 'stale': [True, False, False], 'funded': [True, True, False],
    'ingestion': 'InternalizedDurably'},
   ser_receipt(m_prune(RS0, [True, False, False], [True, True, False], 'InternalizedDurably')))
g4('prune-funded-internalize-failed-aborts-all', 'prune',
   {'state': RS0, 'stale': [True, True, False], 'funded': [True, False, False],
    'ingestion': 'VerificationFailed'},
   ser_receipt(m_prune(RS0, [True, True, False], [True, False, False], 'VerificationFailed')))
g4('prune-not-stale-unchanged', 'prune',
   {'state': RS0, 'stale': [False, False, False], 'funded': [False, False, False],
    'ingestion': 'InternalizedDurably'},
   ser_receipt(m_prune(RS0, [False, False, False], [False, False, False], 'InternalizedDurably')))
g4('prune-flag-length-mismatch-unchanged', 'prune',
   {'state': RS0, 'stale': [True], 'funded': [False, False, False],
    'ingestion': 'InternalizedDurably'},
   ser_receipt(m_prune(RS0, [True], [False, False, False], 'InternalizedDurably')))
# deep scan
g4('deep-resurrect-funded-pruned', 'deep_scan',
   {'state': RS0, 'index': 2, 'funded': True, 'ingestion': 'InternalizedDurably'},
   ser_receipt(m_deep(RS0, 2, True, 'InternalizedDurably')))
g4('deep-persistence-failed-stays-pruned', 'deep_scan',
   {'state': RS0, 'index': 2, 'funded': True, 'ingestion': 'PersistenceFailed'},
   ser_receipt(m_deep(RS0, 2, True, 'PersistenceFailed')))
g4('deep-unfunded-stays-pruned', 'deep_scan',
   {'state': RS0, 'index': 2, 'funded': False, 'ingestion': 'InternalizedDurably'},
   ser_receipt(m_deep(RS0, 2, False, 'InternalizedDurably')))
g4('deep-range-lists-pruned', 'deep_range', {'state': RS0},
   ','.join(str(e['index']) for e in RS0['entries'] if not e['active']))
g4('deep-range-after-resurrect-empty', 'deep_range',
   {'state': m_deep(RS0, 2, True, 'InternalizedDurably')}, '')
# recover
_r = m_recover(RS_EMPTY, False, 3, 3)
g4('recover-full-counter', 'recover',
   {'state': RS_EMPTY, 'force': False, 'counter': 3, 'count': 3}, f'ok:{ser_receipt(_r)}')
g4('recover-nonempty-refused-without-force', 'recover',
   {'state': RS0, 'force': False, 'counter': 3, 'count': 3}, f'refused:{ser_receipt(RS0)}')
_r2 = m_recover(RS0, True, 2, 2)
g4('recover-force-rebuilds', 'recover',
   {'state': RS0, 'force': True, 'counter': 2, 'count': 2}, f'ok:{ser_receipt(_r2)}')
g4('recover-counter-mismatch-refused', 'recover',
   {'state': RS_EMPTY, 'force': False, 'counter': 3, 'count': 2}, f'refused:{ser_receipt(RS_EMPTY)}')
g4('recover-zero-counter', 'recover',
   {'state': RS_EMPTY, 'force': False, 'counter': 0, 'count': 0},
   f"ok:{ser_receipt(m_recover(RS_EMPTY, False, 0, 0))}")
g4('recover-counter-beyond-u32-refused', 'recover',
   {'state': RS_EMPTY, 'force': False, 'counter': 4294967296, 'count': 0},
   f'refused:{ser_receipt(RS_EMPTY)}')

# ==========================================================================
# G06 consumer vectors: one payment, two recipient outputs, unicode
# non-base64 derivation text; mined at 1001 for the spend leg.
# ==========================================================================
def build_consumer_vectors():
    g_prefix = 'w6-g-réçu-☃'
    g_suf0 = 'out-0'
    g_suf1 = 'out-1'
    inv0 = invoice_bytes(g_prefix, g_suf0)
    inv1 = invoice_bytes(g_prefix, g_suf1)
    child0_pub = chk.brc42_derive_public(PRIV_A, PUB_B, inv0)
    child0_priv = chk.brc42_derive_private(PRIV_B, PUB_A, inv0)
    assert chk.compress(chk.point_mul(child0_priv)) == child0_pub
    child1_pub = chk.brc42_derive_public(PRIV_A, PUB_B, inv1)
    child1_priv = chk.brc42_derive_private(PRIV_B, PUB_A, inv1)
    assert chk.compress(chk.point_mul(child1_priv)) == child1_pub
    lock0 = chk.p2pkh_lock(child0_pub)
    lock1 = chk.p2pkh_lock(child1_pub)
    lock_next_priv = int('44' * 32, 16)
    lock_next = chk.p2pkh_lock(chk.compress(chk.point_mul(lock_next_priv)))
    # dedicated parent for the consumer payment (fresh vout allocation)
    parent_tx = chk.build_tx(
        1, [(b'\x00' * 32, 0xFFFFFFFF, b'\x04\x13\x00\x00\x00', 0xFFFFFFFF)],
        [(20000, LOCK_A)], 0)
    parent_txid = sha256d(parent_tx)
    sib1000 = sha256(b'w6g-consumer-block-1000-sibling')
    hdr1000, id1000 = chk.mine_header(b'\x00' * 32, sha256d(parent_txid + sib1000), 1700000000)
    bump1000 = chk.make_bump_two_leaf(1000, parent_txid, sib1000)
    pay_tx = chk.sign_single_p2pkh_tx(parent_txid, 0, 20000, PRIV_A,
                                      [(3000, lock0), (4000, lock1), (12000, LOCK_A)])
    pay_txid = sha256d(pay_tx)
    atomic_unconf = chk.encode_atomic_beef(
        pay_txid, chk.encode_beef_v2([bump1000], [(1, parent_tx, 0), (0, pay_tx, None)]))
    sib1001 = sha256(b'w6g-consumer-block-1001')
    hdr1001, id1001 = chk.mine_header(id1000, sha256d(pay_txid + sib1001), 1700000600)
    bump1001 = chk.make_bump_two_leaf(1001, pay_txid, sib1001)
    atomic_mined = chk.encode_atomic_beef(
        pay_txid, chk.encode_beef_v2([bump1001], [(1, pay_tx, 0)]))
    spend_draft = chk.build_tx(1, [(pay_txid, 0, b'', 0xFFFFFFFF)], [(2500, lock_next)], 0)
    return {
        'prefix': g_prefix, 'suffix0': g_suf0, 'suffix1': g_suf1,
        'sender_pub': PUB_A.hex(),
        'receiver_priv': PRIV_B.to_bytes(32, 'big').hex(),
        'receiver_pub': PUB_B.hex(),
        'anyone_pub': PUB_ANY.hex(),
        'next_lock': lock_next.hex(),
        'child0_priv': child0_priv.to_bytes(32, 'big').hex(),
        'child0_pub': child0_pub.hex(),
        'child1_pub': child1_pub.hex(),
        'lock0': lock0.hex(), 'lock1': lock1.hex(),
        'header_1000': hdr1000.hex(), 'id_1000': id1000.hex(),
        'header_1001': hdr1001.hex(), 'id_1001': id1001.hex(),
        'payment_txid': pay_txid.hex(),
        'payment_atomic_unconf': atomic_unconf.hex(),
        'payment_atomic_mined': atomic_mined.hex(),
        'spend_draft': spend_draft.hex(),
        'expected_fee_500': (500).to_bytes(8, 'little').hex(),
    }


def dump(name, rows):
    text = ''.join(json.dumps(r, ensure_ascii=True) + '\n' for r in rows)
    (HERE / name).write_text(text, encoding='utf-8', newline='\n')
    print(f'{name}: {len(rows)} rows')


def main():
    assert len('é'.encode('utf-8')) == 2
    assert 'café-one' != 'café-one'
    assert len({r['id'] for r in _g01}) == len(_g01)
    dump('G01.jsonl', _g01)
    dump('G02.jsonl', _g02)
    dump('G03.jsonl', _g03)
    dump('G03-rcv.jsonl', _g03rcv)
    dump('G04.jsonl', _g04)
    vecs = build_consumer_vectors()
    (HERE / 'consumer_vectors.json').write_text(
        json.dumps(vecs, ensure_ascii=True, indent=1) + '\n', encoding='utf-8', newline='\n')
    print(f"consumer_vectors.json: prefix={ascii(vecs['prefix'])} payment_txid={vecs['payment_txid'][:16]}...")


if __name__ == '__main__':
    main()
