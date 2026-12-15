"""Deterministic generator for Wave-3 track H fixtures (W3-H01..H12).

Run from the repository root:
  python3 -B conformance/core-sweep-3/H/generate_fixtures.py

Expectations are frozen here BEFORE any Bend run:
  * BRC-29 payments are built with the independent Python oracle in
    planning/brc-reviews/payment-receipt-spend/check.py (secp256k1/HMAC
    arithmetic written independently of Bend). The oracle is first
    validated against all ten published BRC-42 vectors
    (ReferenceRepos/BRCs/key-derivation/0042.md:81-151); generation
    aborts unless it matches 10/10. Locking scripts are recomputed from
    the exact invoice text "2-3241645161d8-<prefix> <suffix>" (BRC-29)
    on both the sender-public and recipient-private sides and asserted
    equal before any transaction is built.
  * BRC-155 delivery expectations come from the independent Python
    model of the pinned BRC-155 operations below (discover records
    `seen` only after successful internalize; unsee reverses a mark;
    atomicity: failure leaves state unchanged), labelled where the
    cursor/generation/source precedence is the local delivery policy
    documented in pkgs/protocols/receive_discovery.bend.

Outputs: conformance/core-sweep-3/H/W3-H01.jsonl .. W3-H12.jsonl
Cards H01-H06 use the interface lane (shared engine_call row format,
plus expected.post_outputs checked by H/driver.mjs in iface mode);
cards H07-H12 use H/driver.mjs in rcv mode over
pkgs/protocols/receive_discovery.bend.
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
# 1. Validate the independent oracle against the published BRC-42 vectors
#    (0042.md:81-114 private derivation, 116-151 public derivation).
#    The published invoiceNumber string is used as literal invoice bytes.
# --------------------------------------------------------------------------
_PUB_PRIV = [
    ('033f9160df035156f1c48e75eae99914fa1a1546bec19781e8eddb900200bff9d1', '6a1751169c111b4667a6539ee1be6b7cd9f6e9c8fe011a5f2fe31e03a15e0ede', 'f3WCaUmnN9U=', '761656715bbfa172f8f9f58f5af95d9d0dfd69014cfdcacc9a245a10ff8893ef'),
    ('027775fa43959548497eb510541ac34b01d5ee9ea768de74244a4a25f7b60fae8d', 'cab2500e206f31bc18a8af9d6f44f0b9a208c32d5cca2b22acfe9d1a213b2f36', '2Ska++APzEc=', '09f2b48bd75f4da6429ac70b5dce863d5ed2b350b6f2119af5626914bdb7c276'),
    ('0338d2e0d12ba645578b0955026ee7554889ae4c530bd7a3b6f688233d763e169f', '7a66d0896f2c4c2c9ac55670c71a9bc1bdbdfb4e8786ee5137cea1d0a05b6f20', 'cN/yQ7+k7pg=', '7114cd9afd1eade02f76703cc976c241246a2f26f5c4b7a3a0150ecc745da9f0'),
    ('02830212a32a47e68b98d477000bde08cb916f4d44ef49d47ccd4918d9aaabe9c8', '6e8c3da5f2fb0306a88d6bcd427cbfba0b9c7f4c930c43122a973d620ffa3036', 'm2/QAsmwaA4=', 'f1d6fb05da1225feeddd1cf4100128afe09c3c1aadbffbd5c8bd10d329ef8f40'),
    ('03f20a7e71c4b276753969e8b7e8b67e2dbafc3958d66ecba98dedc60a6615336d', 'e9d174eff5708a0a41b32624f9b9cc97ef08f8931ed188ee58d5390cad2bf68e', 'jgpUIjWFlVQ=', 'c5677c533f17c30f79a40744b18085632b262c0c13d87f3848c385f1389f79a6'),
]
_PUB_PUB = [
    ('583755110a8c059de5cd81b8a04e1be884c46083ade3f779c1e022f6f89da94c', '02c0c1e1a1f7d247827d1bcf399f0ef2deef7695c322fd91a01a91378f101b6ffc', 'IBioA4D/OaE=', '03c1bf5baadee39721ae8c9882b3cf324f0bf3b9eb3fc1b8af8089ca7a7c2e669f'),
    ('2c378b43d887d72200639890c11d79e8f22728d032a5733ba3d7be623d1bb118', '039a9da906ecb8ced5c87971e9c2e7c921e66ad450fd4fc0a7d569fdb5bede8e0f', 'PWYuo9PDKvI=', '0398cdf4b56a3b2e106224ff3be5253afd5b72de735d647831be51c713c9077848'),
    ('d5a5f70b373ce164998dff7ecd93260d7e80356d3d10abf928fb267f0a6c7be6', '02745623f4e5de046b6ab59ce837efa1a959a8f28286ce9154a4781ec033b85029', 'X9pnS+bByrM=', '0273eec9380c1a11c5a905e86c2d036e70cbefd8991d9a0cfca671f5e0bbea4a3c'),
    ('46cd68165fd5d12d2d6519b02feb3f4d9c083109de1bfaa2b5c4836ba717523c', '031e18bb0bbd3162b886007c55214c3c952bb2ae6c33dd06f57d891a60976003b1', '+ktmYRHv3uQ=', '034c5c6bf2e52e8de8b2eb75883090ed7d1db234270907f1b0d1c2de1ddee5005d'),
    ('7c98b8abd7967485cfb7437f9c56dd1e48ceb21a4085b8cdeb2a647f62012db4', '03c8885f1e1ab4facd0f3272bb7a48b003d2e608e1619fb38b8be69336ab828f37', 'PPfDTTcl1ao=', '03304b41cfa726096ffd9d8907fe0835f888869eda9653bca34eb7bcab870d3779'),
]
_ok = 0
for _sp, _rp, _inv, _want in _PUB_PRIV:
    _ok += chk.brc42_derive_private(int(_rp, 16), bytes.fromhex(_sp), _inv.encode()).to_bytes(32, 'big').hex() == _want
for _sp, _rp, _inv, _want in _PUB_PUB:
    _ok += chk.brc42_derive_public(int(_sp, 16), bytes.fromhex(_rp), _inv.encode()).hex() == _want
assert _ok == 10, f'oracle validation failed: {_ok}/10 published BRC-42 vectors'

# --------------------------------------------------------------------------
# 2. Synthetic keys and the mined funding parent (block 1000).
# --------------------------------------------------------------------------
PRIV_A = int('11' * 32, 16)   # sender A / recipient in swapped & self cases
PRIV_B = int('22' * 32, 16)   # recipient B
PRIV_C = int('33' * 32, 16)   # unrelated third party
PRIV_ANY = 1                  # BRC-43 anyone convention: counterparty = 1*G
PUB_A = chk.compress(chk.point_mul(PRIV_A))
PUB_B = chk.compress(chk.point_mul(PRIV_B))
PUB_C = chk.compress(chk.point_mul(PRIV_C))
PUB_ANY = chk.compress(chk.point_mul(PRIV_ANY))
LOCK_A = chk.p2pkh_lock(PUB_A)
LOCK_B = chk.p2pkh_lock(PUB_B)
LOCK_C = chk.p2pkh_lock(PUB_C)
LOCK_ANY = chk.p2pkh_lock(PUB_ANY)
FUND = 20000

# parent vouts: 0..39 -> A (40 payments), 40..43 -> B, 44..47 -> anyone
_parent_outs = ([(FUND, LOCK_A)] * 40 + [(FUND, LOCK_B)] * 4 + [(FUND, LOCK_ANY)] * 4)
PARENT_TX = chk.build_tx(1, [(b'\x00' * 32, 0xFFFFFFFF, b'\x04\x13\x00\x00\x00', 0xFFFFFFFF)], _parent_outs, 0)
PARENT_TXID = sha256d(PARENT_TX)
_SIB = sha256(b'w3h-funding-parent-sibling')
HEADER_1000, ID_1000 = chk.mine_header(b'\x00' * 32, sha256d(PARENT_TXID + _SIB), 1700000000)
BUMP_1000 = chk.make_bump_two_leaf(1000, PARENT_TXID, _SIB)
_next_vout = {'A': 0, 'B': 40, 'ANY': 44}
_PRIV = {'A': PRIV_A, 'B': PRIV_B, 'ANY': PRIV_ANY}


def lit(seed: bytes) -> str:
    """Base64 literal text as generated by a sender (BRC-29:0029.md:121)."""
    return base64.b64encode(seed).decode('ascii')


def invoice_bytes(prefix: str, suffix: str) -> bytes:
    return f'2-3241645161d8-{prefix} {suffix}'.encode('utf-8')


def derived_lock(sender_priv: int, sender_pub: bytes, recip_priv: int, recip_pub: bytes,
                 prefix: str, suffix: str):
    """Sender-public derivation; asserted equal to recipient-private side."""
    inv = invoice_bytes(prefix, suffix)
    child_pub_s = chk.brc42_derive_public(sender_priv, recip_pub, inv)
    child_priv_r = chk.brc42_derive_private(recip_priv, sender_pub, inv)
    assert chk.compress(chk.point_mul(child_priv_r)) == child_pub_s, 'bilateral derivation mismatch'
    return chk.p2pkh_lock(child_pub_s)


def make_payment(funder: str, outputs):
    """Sign a payment spending the next parent vout of `funder`."""
    vout = _next_vout[funder]
    _next_vout[funder] += 1
    tx = chk.sign_single_p2pkh_tx(PARENT_TXID, vout, FUND, _PRIV[funder], outputs)
    txid = sha256d(tx)
    atomic = chk.encode_atomic_beef(
        txid, chk.encode_beef_v2([BUMP_1000], [(1, PARENT_TX, 0), (0, tx, None)]))
    return {'tx': tx, 'txid': txid, 'atomic': atomic, 'funder_vout': vout}


def standard_payment(prefix, suffix, amount, funder='A', recip_priv=PRIV_B, recip_pub=PUB_B,
                     sender_priv=PRIV_A, sender_pub=PUB_A, sender_lock=LOCK_A):
    lock = derived_lock(sender_priv, sender_pub, recip_priv, recip_pub, prefix, suffix)
    change = FUND - amount - 1000
    assert change > 0
    return make_payment(funder, [(amount, lock), (change, sender_lock)])


def tracked_row(txid: bytes, vout: int, satoshis: int):
    return {'txid_hex': txid.hex(), 'vout': vout, 'satoshis': satoshis}


def post_str(tracked):
    return ';'.join(f"{r['txid_hex']}.{r['vout']}:{r['satoshis']}" for r in tracked)


_SRC29_PIN = 'ReferenceRepos/BRCs/payments/0029.md'
_SRC155_PIN = 'ReferenceRepos/BRCs/wallet/0155.md'
_SRC100_PIN = 'ReferenceRepos/BRCs/wallet/0100.md'
_SRC42_PIN = 'ReferenceRepos/BRCs/key-derivation/0042.md'


def iface_row(card, n, scenario, source, pay, specs, identity_priv,
              tracked=(), expected_value='accepted:true', extra_tracked_post=()):
    """specs: [(outputIndex, prefix, suffix, sender_pub_hex), ...]"""
    outputs = [{
        D: 'InternalizeOutput', 'outputIndex': idx, 'protocol': {D: 'WalletPaymentTag'},
        'paymentRemittance': {D: 'Some', 'value': {
            D: 'WalletPayment', 'derivationPrefix': pre, 'derivationSuffix': suf,
            'senderIdentityKey': skey}},
        'insertionRemittance': {D: 'None'},
    } for (idx, pre, suf, skey) in specs]
    accepted = expected_value == 'accepted:true'
    # post-state tracked list: pre-existing rows in order, then (on accept)
    # one appended row per requested output, in request order.
    post = list(tracked)
    if accepted:
        amounts = {i: (None,) for i in range(8)}
        post = post + [{'txid_hex': pay['txid'].hex(), 'vout': idx,
                        'satoshis': extra_tracked_post[k]} for k, (idx, *_r) in enumerate(specs)]
    return {
        'id': f"w3-h{int(card[4:]):02d}-{n:02d}-{scenario}",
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
            'description': f'incoming w3h {card} payment',
            'labels': {D: 'None'}, 'seekPermission': {D: 'None'}}},
        'expected': {'value': expected_value, 'post_outputs': post_str(post)},
    }


def outpoint_str(txid_hex: str, vout: int) -> list:
    return list(f'{txid_hex}.{vout}'.encode('ascii'))


# --------------------------------------------------------------------------
# 3. Independent Python model of the BRC-155 delivery transitions
#    (H07-H12, rcv lane). Precedence in decide_delivery is the local
#    delivery policy of pkgs/protocols/receive_discovery.bend:16-20;
#    seen-after-success / unsee / atomicity are pinned BRC-155 clauses.
# --------------------------------------------------------------------------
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


def m_commit(decision_kind, ev, st):
    if decision_kind != 'accept':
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
        'id': f"w3-h{int(card[4:]):02d}-{n:02d}-{scenario}",
        'card': card, 'scenario': scenario, 'source': source,
        'capability': capability, 'input': inp, 'expected': {'value': value},
    }


# shared rcv fixtures (exact bytes, ASCII "txid.vout" outpoints)
SRC = list(b'discover-source-01')
OP_SEEN = outpoint_str('11' * 32, 0)
OP_A = outpoint_str('aa' * 32, 0)
OP_B = outpoint_str('bb' * 32, 1)
OP_C = outpoint_str('cc' * 32, 0)
OP_D = outpoint_str('dd' * 32, 2)
ST0 = {'source_id': SRC, 'generation': 5, 'next_cursor': 100, 'seen_outpoints': [OP_SEEN]}
EV_A = {'source_id': SRC, 'generation': 5, 'cursor': 100, 'outpoint': OP_A, 'satoshis': 5000}
RS0 = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': []},
    {'index': 1, 'active': True, 'seen': [OP_B]},
    {'index': 2, 'active': False, 'seen': []},
]}

files = {}

# ==========================================================================
# H01 prefix/suffix preservation through the exact BRC-29 invoice
# ==========================================================================
_S1 = (f'BRC-0029-R004 {_SRC29_PIN}:34-45; BRC-0029-R014 {_SRC29_PIN}:119-121; '
       f'BRC-0042-R020 {_SRC42_PIN}:116-151; expectation: independent oracle '
       f'(validated 10/10 vs published 0042 vectors), invoice is the literal '
       f'2-3241645161d8-<prefix> <suffix> text, locking script recomputed '
       f'from sender-public derivation before any Bend run')
_pa = lit(b'w3h-preserve-alpha')
_h01 = []
_pairs_h01 = [
    ('anchor-plain', _pa, lit(b'out-0'), 5000),
    ('same-prefix-other-suffix', _pa, lit(b'out-1'), 5100),
    ('unpadded-b64-literals', lit(b'pref01'), lit(b'suff02'), 5200),
    ('plain-word-literals', 'test', 'AAAA', 5300),
    ('long-prefix', lit(b'w3h-long-prefix-padding-0123456789abcdef'), lit(b'out-long'), 5400),
    ('single-byte-decoded', 'QQ==', 'Qg==', 5500),
    ('plus-slash-literals', '+/+8', '/w==', 5600),
    ('double-pad-suffix', lit(b'w3h-pad-alpha'), lit(b'sfx9'), 5700),
    ('mixed-case-literals', lit(b'CaseSensitive'), lit(b'Out-0'), 5800),
    ('prefix-equals-suffix', lit(b'same-text'), lit(b'same-text'), 5900),
]
for _i, (_name, _pre, _suf, _amt) in enumerate(_pairs_h01, 1):
    _pay = standard_payment(_pre, _suf, _amt)
    _h01.append(iface_row('W3-H01', _i, _name, _S1, _pay,
                          [(0, _pre, _suf, PUB_A.hex())], PRIV_B,
                          extra_tracked_post=[_amt]))
files['W3-H01'] = _h01

# ==========================================================================
# H02 sender public vs recipient private derivation + locking script
# ==========================================================================
_S2 = (f'BRC-0029-R008 {_SRC29_PIN}:62-74; BRC-0029-R007 {_SRC29_PIN}:56-58; '
       f'BRC-0029-R004 {_SRC29_PIN}:34-45; BRC-0042-R019 {_SRC42_PIN}:81-114; '
       f'BRC-0042-R020 {_SRC42_PIN}:116-151; expectation: oracle bilateral '
       f'assert (sender-public child == recipient-private child) and '
       f'recomputed P2PKH locking script paid by the constructed transaction')
_h02 = []
_pre = lit(b'w3h-bilateral-alpha'); _suf = lit(b'out-0')
_pay = standard_payment(_pre, _suf, 5000)
_h02.append(iface_row('W3-H02', 1, 'bilateral-a-to-b', _S2, _pay,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B, extra_tracked_post=[5000]))
_pre = lit(b'w3h-anyone-alpha')
_pay = standard_payment(_pre, _suf, 6000, funder='ANY', sender_priv=PRIV_ANY,
                        sender_pub=PUB_ANY, sender_lock=LOCK_ANY)
_h02.append(iface_row('W3-H02', 2, 'anyone-to-b', _S2, _pay,
                      [(0, _pre, _suf, PUB_ANY.hex())], PRIV_B, extra_tracked_post=[6000]))
_pre = lit(b'w3h-swapped-alpha')
_pay = standard_payment(_pre, _suf, 7000, funder='B', recip_priv=PRIV_A, recip_pub=PUB_A,
                        sender_priv=PRIV_B, sender_pub=PUB_B, sender_lock=LOCK_B)
_h02.append(iface_row('W3-H02', 3, 'swapped-b-to-a', _S2, _pay,
                      [(0, _pre, _suf, PUB_B.hex())], PRIV_A, extra_tracked_post=[7000]))
_pre = lit(b'w3h-self-alpha')
_pay = standard_payment(_pre, _suf, 8000, funder='A', recip_priv=PRIV_A, recip_pub=PUB_A)
_h02.append(iface_row('W3-H02', 4, 'self-a-to-a', _S2, _pay,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_A, extra_tracked_post=[8000]))
_pre = lit(b'w3h-multi-alpha')
_s0, _s1 = lit(b'out-0'), lit(b'out-1')
_l0 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre, _s0)
_l1 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre, _s1)
_pay = make_payment('A', [(3000, _l0), (4000, _l1), (12000, LOCK_A)])
_h02.append(iface_row('W3-H02', 5, 'multi-two-outputs-one-call', _S2, _pay,
                      [(0, _pre, _s0, PUB_A.hex()), (1, _pre, _s1, PUB_A.hex())], PRIV_B,
                      extra_tracked_post=[3000, 4000]))
_pre2 = lit(b'w3h-bilateral-beta')
_pay = standard_payment(_pre2, _suf, 9000)
_h02.append(iface_row('W3-H02', 6, 'second-prefix-separation', _S2, _pay,
                      [(0, _pre2, _suf, PUB_A.hex())], PRIV_B, extra_tracked_post=[9000]))
_pre = lit(b'w3h-anyone-beta')
_pay = standard_payment(_pre, _s1, 6500, funder='ANY', sender_priv=PRIV_ANY,
                        sender_pub=PUB_ANY, sender_lock=LOCK_ANY)
_h02.append(iface_row('W3-H02', 7, 'anyone-second-suffix', _S2, _pay,
                      [(0, _pre, _s1, PUB_ANY.hex())], PRIV_B, extra_tracked_post=[6500]))
_pre = lit(b'w3h-amount-alpha')
_pay = standard_payment(_pre, _suf, 14999)
_h02.append(iface_row('W3-H02', 8, 'large-amount', _S2, _pay,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B, extra_tracked_post=[14999]))
files['W3-H02'] = _h02

# ==========================================================================
# H03 wrong sender / wrong recipient / altered suffix / unrelated lock
# ==========================================================================
_S3 = (f'BRC-0029-R019 {_SRC29_PIN}:145-147; BRC-0029-R005 {_SRC29_PIN}:47-54; '
       f'BRC-0100-R025 {_SRC100_PIN}:873-917; expectation: recipient checks '
       f'forSelf derivation from (senderIdentityKey, prefix, suffix) against '
       f'the actual output script; any altered input mismatches the '
       f'oracle-recomputed locking script')
_pre = lit(b'w3h-wrong-alpha'); _suf = lit(b'out-0')
_pay = standard_payment(_pre, _suf, 5000)
_h03 = []
_h03.append(iface_row('W3-H03', 1, 'wrong-sender-key', _S3, _pay,
                      [(0, _pre, _suf, PUB_C.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h03.append(iface_row('W3-H03', 2, 'wrong-recipient-priv', _S3, _pay,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_C,
                      expected_value='error:ERR_INTERNALIZE'))
_h03.append(iface_row('W3-H03', 3, 'altered-suffix', _S3, _pay,
                      [(0, _pre, lit(b'out-9'), PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h03.append(iface_row('W3-H03', 4, 'altered-prefix', _S3, _pay,
                      [(0, lit(b'w3h-wrong-beta'), _suf, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h03.append(iface_row('W3-H03', 5, 'swapped-sender-recipient', _S3, _pay,
                      [(0, _pre, _suf, PUB_B.hex())], PRIV_A,
                      expected_value='error:ERR_INTERNALIZE'))
_h03.append(iface_row('W3-H03', 6, 'anyone-claimed-for-a-lock', _S3, _pay,
                      [(0, _pre, _suf, PUB_ANY.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_pay_unrel = make_payment('A', [(5000, LOCK_C), (14000, LOCK_A)])
_h03.append(iface_row('W3-H03', 7, 'unrelated-locking-script', _S3, _pay_unrel,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h03.append(iface_row('W3-H03', 8, 'truncated-sender-key', _S3, _pay,
                      [(0, _pre, _suf, PUB_A.hex()[:32])], PRIV_B,
                      expected_value='error:ERR_INVALID_ARGS'))
_h03.append(iface_row('W3-H03', 9, 'valid-control', _S3, _pay,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B, extra_tracked_post=[5000]))
_h03.append(iface_row('W3-H03', 10, 'uppercased-suffix-literal', _S3, _pay,
                      [(0, _pre, _suf.upper(), PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
files['W3-H03'] = _h03

# ==========================================================================
# H04 matching output index vs missing / adjacent / duplicated index
# ==========================================================================
_S4 = (f'BRC-0029-R015 {_SRC29_PIN}:119-119; BRC-0100-R025 {_SRC100_PIN}:873-917; '
       f'BRC-0029-R010 {_SRC29_PIN}:86-86; expectation: the requested '
       f'outputIndex must identify the output whose script matches the '
       f'oracle derivation for the supplied suffix; duplicated requested '
       f'indices and out-of-range indices are rejected, state unchanged')
_pre = lit(b'w3h-idx-alpha'); _s0, _s1 = lit(b'out-0'), lit(b'out-1')
_l0 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre, _s0)
_l1 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre, _s1)
_pay = make_payment('A', [(3000, _l0), (4000, _l1), (12000, LOCK_A)])
_h04 = []
_h04.append(iface_row('W3-H04', 1, 'match-index0', _S4, _pay,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B, extra_tracked_post=[3000]))
_h04.append(iface_row('W3-H04', 2, 'match-index1', _S4, _pay,
                      [(1, _pre, _s1, PUB_A.hex())], PRIV_B, extra_tracked_post=[4000]))
_h04.append(iface_row('W3-H04', 3, 'adjacent-index1-with-suffix0', _S4, _pay,
                      [(1, _pre, _s0, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h04.append(iface_row('W3-H04', 4, 'adjacent-index0-with-suffix1', _S4, _pay,
                      [(0, _pre, _s1, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h04.append(iface_row('W3-H04', 5, 'change-output-as-payment', _S4, _pay,
                      [(2, _pre, _s0, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h04.append(iface_row('W3-H04', 6, 'missing-index-eq-len', _S4, _pay,
                      [(3, _pre, _s0, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h04.append(iface_row('W3-H04', 7, 'missing-index-99', _S4, _pay,
                      [(99, _pre, _s0, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h04.append(iface_row('W3-H04', 8, 'duplicated-requested-index', _S4, _pay,
                      [(0, _pre, _s0, PUB_A.hex()), (0, _pre, _s0, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h04.append(iface_row('W3-H04', 9, 'both-indices-one-call', _S4, _pay,
                      [(0, _pre, _s0, PUB_A.hex()), (1, _pre, _s1, PUB_A.hex())], PRIV_B,
                      extra_tracked_post=[3000, 4000]))
_h04.append(iface_row('W3-H04', 10, 'duplicated-index-other-suffix', _S4, _pay,
                      [(0, _pre, _s0, PUB_A.hex()), (0, _pre, _s1, PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
files['W3-H04'] = _h04

# ==========================================================================
# H05 valid internalization records outpoint + amount once
# ==========================================================================
_S5 = (f'BRC-0100-R025 {_SRC100_PIN}:873-917; BRC-0029-R019 {_SRC29_PIN}:145-147; '
       f'expectation: accepted internalize appends exactly one tracked '
       f'output per requested index with the transaction amount at that '
       f'index (oracle-read from the constructed transaction), preserving '
       f'pre-existing tracked outputs; rejections append nothing')
_pre = lit(b'w3h-record-alpha'); _suf = lit(b'out-0')
_pay1 = standard_payment(_pre, _suf, 5000)
_pre2 = lit(b'w3h-record-beta'); _s0, _s1 = lit(b'out-0'), lit(b'out-1')
_l0 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre2, _s0)
_l1 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre2, _s1)
_pay2 = make_payment('A', [(3000, _l0), (4000, _l1), (12000, LOCK_A)])
_other = tracked_row(bytes.fromhex('ef' * 32), 5, 777)
_h05 = []
_h05.append(iface_row('W3-H05', 1, 'records-single-once', _S5, _pay1,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B, extra_tracked_post=[5000]))
_h05.append(iface_row('W3-H05', 2, 'preserves-unrelated-tracked', _S5, _pay1,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B, tracked=[_other],
                      extra_tracked_post=[5000]))
_h05.append(iface_row('W3-H05', 3, 'records-two-outputs-once-each', _S5, _pay2,
                      [(0, _pre2, _s0, PUB_A.hex()), (1, _pre2, _s1, PUB_A.hex())], PRIV_B,
                      extra_tracked_post=[3000, 4000]))
_h05.append(iface_row('W3-H05', 4, 'records-second-output-only', _S5, _pay2,
                      [(1, _pre2, _s1, PUB_A.hex())], PRIV_B, extra_tracked_post=[4000]))
_h05.append(iface_row('W3-H05', 5, 'rejection-records-nothing', _S5, _pay1,
                      [(0, _pre, lit(b'out-9'), PUB_A.hex())], PRIV_B,
                      expected_value='error:ERR_INTERNALIZE'))
_h05.append(iface_row('W3-H05', 6, 'already-tracked-not-twice', _S5, _pay1,
                      [(0, _pre, _suf, PUB_A.hex())], PRIV_B,
                      tracked=[tracked_row(_pay1['txid'], 0, 5000)],
                      expected_value='error:ERR_INTERNALIZE'))
_h05.append(iface_row('W3-H05', 7, 'sibling-tracked-then-second', _S5, _pay2,
                      [(1, _pre2, _s1, PUB_A.hex())], PRIV_B,
                      tracked=[tracked_row(_pay2['txid'], 0, 3000)],
                      extra_tracked_post=[4000]))
_pre3 = lit(b'w3h-record-gamma')
_pay3 = standard_payment(_pre3, _suf, 1)
_h05.append(iface_row('W3-H05', 8, 'one-sat-recorded-exactly', _S5, _pay3,
                      [(0, _pre3, _suf, PUB_A.hex())], PRIV_B, extra_tracked_post=[1]))
files['W3-H05'] = _h05

# ==========================================================================
# H06 replay of identical payment + different output of same transaction
# ==========================================================================
_S6 = (f'BRC-0155-R005 {_SRC155_PIN}:58-58; BRC-0155-R008 {_SRC155_PIN}:66-66; '
       f'BRC-0100-R025 {_SRC100_PIN}:873-917; expectation: internalize is '
       f'idempotent per outpoint (txid.vout identity): an already-tracked '
       f'outpoint is rejected with state unchanged, a different output of '
       f'the same transaction is a distinct credit')
_pre = lit(b'w3h-replay-alpha'); _s0, _s1 = lit(b'out-0'), lit(b'out-1')
_l0 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre, _s0)
_l1 = derived_lock(PRIV_A, PUB_A, PRIV_B, PUB_B, _pre, _s1)
_pay = make_payment('A', [(3000, _l0), (4000, _l1), (12000, LOCK_A)])
_t0 = tracked_row(_pay['txid'], 0, 3000)
_t1 = tracked_row(_pay['txid'], 1, 4000)
_pay2 = standard_payment(_pre, _s0, 6000)
_h06 = []
_h06.append(iface_row('W3-H06', 1, 'trace1-accept-idx0', _S6, _pay,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B, extra_tracked_post=[3000]))
_h06.append(iface_row('W3-H06', 2, 'trace2-replay-idx0-rejected', _S6, _pay,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B, tracked=[_t0],
                      expected_value='error:ERR_INTERNALIZE'))
_h06.append(iface_row('W3-H06', 3, 'trace3-accept-other-output', _S6, _pay,
                      [(1, _pre, _s1, PUB_A.hex())], PRIV_B, tracked=[_t0],
                      extra_tracked_post=[4000]))
_h06.append(iface_row('W3-H06', 4, 'trace4-replay-idx1-rejected', _S6, _pay,
                      [(1, _pre, _s1, PUB_A.hex())], PRIV_B, tracked=[_t0, _t1],
                      expected_value='error:ERR_INTERNALIZE'))
_h06.append(iface_row('W3-H06', 5, 'replay-despite-tracked-amount', _S6, _pay,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B,
                      tracked=[tracked_row(_pay['txid'], 0, 9999)],
                      expected_value='error:ERR_INTERNALIZE'))
_h06.append(iface_row('W3-H06', 6, 'atomic-mixed-valid-and-tracked', _S6, _pay,
                      [(1, _pre, _s1, PUB_A.hex()), (0, _pre, _s0, PUB_A.hex())], PRIV_B,
                      tracked=[_t0], expected_value='error:ERR_INTERNALIZE'))
_h06.append(iface_row('W3-H06', 7, 'other-tx-same-derivation-not-replay', _S6, _pay2,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B, tracked=[_t0],
                      extra_tracked_post=[6000]))
_h06.append(iface_row('W3-H06', 8, 'replay-of-other-tx', _S6, _pay2,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B,
                      tracked=[_t0, tracked_row(_pay2['txid'], 0, 6000)],
                      expected_value='error:ERR_INTERNALIZE'))
_h06.append(iface_row('W3-H06', 9, 'second-output-delivered-first', _S6, _pay,
                      [(1, _pre, _s1, PUB_A.hex())], PRIV_B, extra_tracked_post=[4000]))
_h06.append(iface_row('W3-H06', 10, 'restart-replay-idx0', _S6, _pay,
                      [(0, _pre, _s0, PUB_A.hex())], PRIV_B, tracked=[_t0, _t1],
                      expected_value='error:ERR_INTERNALIZE'))
files['W3-H06'] = _h06

# ==========================================================================
# H07 internalization failure then retry + success (rcv lane)
# ==========================================================================
_S7 = (f'BRC-0155-R008 {_SRC155_PIN}:66-66; BRC-0155-R005 {_SRC155_PIN}:58-58; '
       f'BRC-0155-R017 {_SRC155_PIN}:91-93; expectation: seen is recorded '
       f'only after a successful (InternalizedDurably) internalize, so a '
       f'failed verification or persistence step leaves the exact prior '
       f'state and the same delivery is retryable; a completed delivery is '
       f'not recorded twice. Ingestion outcomes are explicit supplied '
       f'host/engine inputs (the BEEF/SPV proof itself is engine-side)')
_ST1 = m_finish(EV_A, ST0, 'InternalizedDurably')
_EV_A101 = {**EV_A, 'cursor': 101}
_RS1 = m_discover(RS0, 0, OP_A, 'InternalizedDurably')
_RS2 = m_discover(_RS1, 1, OP_C, 'InternalizedDurably')
_h07 = [
    rcv_row('W3-H07', 1, 'decide-before-attempt', _S7, 'decide',
            {'event': EV_A, 'state': ST0}, m_decide(EV_A, ST0)),
    rcv_row('W3-H07', 2, 'finish-verification-failed', _S7, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'VerificationFailed'},
            ser_state(m_finish(EV_A, ST0, 'VerificationFailed'))),
    rcv_row('W3-H07', 3, 'finish-persistence-failed', _S7, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'PersistenceFailed'},
            ser_state(m_finish(EV_A, ST0, 'PersistenceFailed'))),
    rcv_row('W3-H07', 4, 'finish-retry-succeeds', _S7, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(_ST1)),
    rcv_row('W3-H07', 5, 'decide-after-completion-frontier', _S7, 'decide',
            {'event': _EV_A101, 'state': _ST1}, m_decide(_EV_A101, _ST1)),
    rcv_row('W3-H07', 6, 'finish-duplicate-completion-noop', _S7, 'finish',
            {'event': _EV_A101, 'state': _ST1, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(_EV_A101, _ST1, 'InternalizedDurably'))),
    rcv_row('W3-H07', 7, 'discover-verification-failed', _S7, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'VerificationFailed'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'VerificationFailed'))),
    rcv_row('W3-H07', 8, 'discover-persistence-failed', _S7, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'PersistenceFailed'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'PersistenceFailed'))),
    rcv_row('W3-H07', 9, 'discover-retry-succeeds', _S7, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(_RS1)),
    rcv_row('W3-H07', 10, 'discover-duplicate-noop', _S7, 'discover',
            {'state': _RS1, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS1, 0, OP_A, 'InternalizedDurably'))),
    rcv_row('W3-H07', 11, 'discover-other-index-progresses', _S7, 'discover',
            {'state': _RS1, 'index': 1, 'outpoint': OP_C, 'ingestion': 'InternalizedDurably'},
            ser_receipt(_RS2)),
    rcv_row('W3-H07', 12, 'discover-pruned-index-unchanged', _S7, 'discover',
            {'state': _RS2, 'index': 2, 'outpoint': OP_C, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS2, 2, OP_C, 'InternalizedDurably'))),
]
files['W3-H07'] = _h07

# ==========================================================================
# H08 duplicate delivery before/after completion (rcv lane)
# ==========================================================================
_S8 = (f'BRC-0155-R008 {_SRC155_PIN}:66-66; BRC-0155-R005 {_SRC155_PIN}:58-58; '
       f'expectation: before durable completion a redelivery is a retry '
       f'(accept, not skip) because seen is written only after success; '
       f'after completion the same outpoint at the frontier is '
       f'skip-duplicate and a stale behind-cursor redelivery is rejected '
       f'(local delivery-policy precedence, receive_discovery.bend:16-20). '
       f'Idempotency rests on the supplied seen-state, not on the hint')
_EV_SEEN100 = {'source_id': SRC, 'generation': 5, 'cursor': 100, 'outpoint': OP_SEEN, 'satoshis': 5000}
_RS_SEEN = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': [OP_A]},
    {'index': 1, 'active': True, 'seen': []},
    {'index': 2, 'active': True, 'seen': []},
]}
_RS_EMPTY0 = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': []},
    {'index': 1, 'active': True, 'seen': []},
    {'index': 2, 'active': True, 'seen': []},
]}
_h08 = [
    rcv_row('W3-H08', 1, 'before-completion-accept', _S8, 'decide',
            {'event': EV_A, 'state': ST0}, m_decide(EV_A, ST0)),
    rcv_row('W3-H08', 2, 'before-completion-failed-finish', _S8, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'VerificationFailed'},
            ser_state(m_finish(EV_A, ST0, 'VerificationFailed'))),
    rcv_row('W3-H08', 3, 'before-completion-redelivery-still-accept', _S8, 'decide',
            {'event': EV_A, 'state': m_finish(EV_A, ST0, 'VerificationFailed')},
            m_decide(EV_A, m_finish(EV_A, ST0, 'VerificationFailed'))),
    rcv_row('W3-H08', 4, 'completion-records-seen', _S8, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(_ST1)),
    rcv_row('W3-H08', 5, 'after-completion-frontier-skip', _S8, 'decide',
            {'event': _EV_A101, 'state': _ST1}, m_decide(_EV_A101, _ST1)),
    rcv_row('W3-H08', 6, 'after-completion-stale-behind-cursor', _S8, 'decide',
            {'event': EV_A, 'state': _ST1}, m_decide(EV_A, _ST1)),
    rcv_row('W3-H08', 7, 'duplicate-completion-no-readd', _S8, 'finish',
            {'event': _EV_A101, 'state': _ST1, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(_EV_A101, _ST1, 'InternalizedDurably'))),
    rcv_row('W3-H08', 8, 'frontier-duplicate-preseen-skip', _S8, 'decide',
            {'event': _EV_SEEN100, 'state': ST0}, m_decide(_EV_SEEN100, ST0)),
    rcv_row('W3-H08', 9, 'finish-of-skip-decision-noop', _S8, 'finish',
            {'event': _EV_SEEN100, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(_EV_SEEN100, ST0, 'InternalizedDurably'))),
    rcv_row('W3-H08', 10, 'discover-duplicate-after-completion', _S8, 'discover',
            {'state': _RS_SEEN, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS_SEEN, 0, OP_A, 'InternalizedDurably'))),
    rcv_row('W3-H08', 11, 'discover-before-completion-fails-clean', _S8, 'discover',
            {'state': _RS_EMPTY0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'VerificationFailed'},
            ser_receipt(m_discover(_RS_EMPTY0, 0, OP_A, 'VerificationFailed'))),
    rcv_row('W3-H08', 12, 'discover-retry-then-records-once', _S8, 'discover',
            {'state': _RS_EMPTY0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS_EMPTY0, 0, OP_A, 'InternalizedDurably'))),
]
files['W3-H08'] = _h08

# ==========================================================================
# H09 reorg unsee then rediscovery, isolating index and outpoint (rcv lane)
# ==========================================================================
_S9 = (f'BRC-0155-R012 {_SRC155_PIN}:70-70; BRC-0155-R008 {_SRC155_PIN}:66-66; '
       f'expectation: unsee(index, outpoint) removes only that outpoint '
       f'mark at that index (resurrecting a pruned entry only when the '
       f'mark was present), leaving other indices untouched, so the next '
       f'discover re-checks and re-internalizes exactly that deposit')
_RS90 = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': [OP_A, OP_B]},
    {'index': 1, 'active': True, 'seen': [OP_C]},
    {'index': 2, 'active': False, 'seen': [OP_A]},
]}
_RS91 = m_unsee(_RS90, 0, OP_A)
_RS92 = m_discover(_RS91, 0, OP_A, 'InternalizedDurably')
_RS93 = m_unsee(_RS92, 0, OP_A)
_RS_DUP = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': [OP_A, OP_A, OP_B]},
    {'index': 1, 'active': True, 'seen': []},
    {'index': 2, 'active': True, 'seen': []},
]}
_h09 = [
    rcv_row('W3-H09', 1, 'unsee-isolates-index-and-outpoint', _S9, 'unsee',
            {'state': _RS90, 'index': 0, 'outpoint': OP_A}, ser_receipt(_RS91)),
    rcv_row('W3-H09', 2, 'rediscover-after-unsee', _S9, 'discover',
            {'state': _RS91, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(_RS92)),
    rcv_row('W3-H09', 3, 'unsee-wrong-index-noop', _S9, 'unsee',
            {'state': _RS92, 'index': 1, 'outpoint': OP_A}, ser_receipt(m_unsee(_RS92, 1, OP_A))),
    rcv_row('W3-H09', 4, 'unsee-absent-outpoint-noop', _S9, 'unsee',
            {'state': _RS92, 'index': 0, 'outpoint': OP_C}, ser_receipt(m_unsee(_RS92, 0, OP_C))),
    rcv_row('W3-H09', 5, 'unsee-pruned-present-resurrects', _S9, 'unsee',
            {'state': _RS90, 'index': 2, 'outpoint': OP_A}, ser_receipt(m_unsee(_RS90, 2, OP_A))),
    rcv_row('W3-H09', 6, 'unsee-pruned-absent-stays-pruned', _S9, 'unsee',
            {'state': _RS90, 'index': 2, 'outpoint': OP_B}, ser_receipt(m_unsee(_RS90, 2, OP_B))),
    rcv_row('W3-H09', 7, 'discover-pruned-ineligible', _S9, 'discover',
            {'state': _RS90, 'index': 2, 'outpoint': OP_D, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS90, 2, OP_D, 'InternalizedDurably'))),
    rcv_row('W3-H09', 8, 'trace-unsee-again', _S9, 'unsee',
            {'state': _RS92, 'index': 0, 'outpoint': OP_A}, ser_receipt(_RS93)),
    rcv_row('W3-H09', 9, 'trace-rediscovery-verification-fails', _S9, 'discover',
            {'state': _RS93, 'index': 0, 'outpoint': OP_A, 'ingestion': 'VerificationFailed'},
            ser_receipt(m_discover(_RS93, 0, OP_A, 'VerificationFailed'))),
    rcv_row('W3-H09', 10, 'trace-rediscovery-succeeds', _S9, 'discover',
            {'state': _RS93, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS93, 0, OP_A, 'InternalizedDurably'))),
    rcv_row('W3-H09', 11, 'unsee-removes-all-occurrences', _S9, 'unsee',
            {'state': _RS_DUP, 'index': 0, 'outpoint': OP_A}, ser_receipt(m_unsee(_RS_DUP, 0, OP_A))),
    rcv_row('W3-H09', 12, 'discover-out-of-range-index', _S9, 'discover',
            {'state': _RS92, 'index': 5, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RS92, 5, OP_A, 'InternalizedDurably'))),
]
files['W3-H09'] = _h09

# ==========================================================================
# H10 malformed hint / hint without proof creates no verified credit (rcv)
# ==========================================================================
_S10 = (f'BRC-0155-R020 {_SRC155_PIN}:83-83; BRC-0155-R004 {_SRC155_PIN}:25-57; '
        f'BRC-0155-R008 {_SRC155_PIN}:66-66; expectation: an untrusted scan '
        f'hint never credits; malformed (non-byte or empty) outpoints and '
        f'deliveries whose supplied internalize outcome is not '
        f'InternalizedDurably leave the exact prior state. The DeliveredEvent '
        f'type has no proof field: proof-gating is represented solely by '
        f'the supplied Ingestion outcome (host/engine boundary)')
_EV_BADOP = {'source_id': SRC, 'generation': 5, 'cursor': 100, 'outpoint': [256, 65], 'satoshis': 5000}
_EV_BADSRC = {'source_id': [999], 'generation': 5, 'cursor': 100, 'outpoint': OP_A, 'satoshis': 5000}
_EV_EMPTYSRC = {'source_id': [], 'generation': 5, 'cursor': 100, 'outpoint': OP_A, 'satoshis': 5000}
_h10 = [
    rcv_row('W3-H10', 1, 'malformed-outpoint-byte', _S10, 'decide',
            {'event': _EV_BADOP, 'state': ST0}, m_decide(_EV_BADOP, ST0)),
    rcv_row('W3-H10', 2, 'malformed-source-byte', _S10, 'decide',
            {'event': _EV_BADSRC, 'state': ST0}, m_decide(_EV_BADSRC, ST0)),
    rcv_row('W3-H10', 3, 'empty-source-is-mismatch-not-malformed', _S10, 'decide',
            {'event': _EV_EMPTYSRC, 'state': ST0}, m_decide(_EV_EMPTYSRC, ST0)),
    rcv_row('W3-H10', 4, 'discover-malformed-outpoint-no-credit', _S10, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': [256, 65], 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(RS0, 0, [256, 65], 'InternalizedDurably'))),
    rcv_row('W3-H10', 5, 'discover-empty-outpoint-no-credit', _S10, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': [], 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(RS0, 0, [], 'InternalizedDurably'))),
    rcv_row('W3-H10', 6, 'hint-without-proof-discover-no-credit', _S10, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'VerificationFailed'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'VerificationFailed'))),
    rcv_row('W3-H10', 7, 'hint-without-proof-finish-no-credit', _S10, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'VerificationFailed'},
            ser_state(m_finish(EV_A, ST0, 'VerificationFailed'))),
    rcv_row('W3-H10', 8, 'hint-persistence-failed-no-credit', _S10, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'PersistenceFailed'},
            ser_state(m_finish(EV_A, ST0, 'PersistenceFailed'))),
    rcv_row('W3-H10', 9, 'wellformed-hint-decision-accept-control', _S10, 'decide',
            {'event': EV_A, 'state': ST0}, m_decide(EV_A, ST0)),
    rcv_row('W3-H10', 10, 'hint-plus-durable-outcome-credits-control', _S10, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'InternalizedDurably'))),
    rcv_row('W3-H10', 11, 'can-discover-malformed-false', _S10, 'can_discover',
            {'state': RS0, 'index': 0, 'outpoint': [256, 65]},
            str(m_can_discover(RS0, 0, [256, 65])).lower()),
    rcv_row('W3-H10', 12, 'can-discover-valid-true-control', _S10, 'can_discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A},
            str(m_can_discover(RS0, 0, OP_A)).lower()),
]
files['W3-H10'] = _h10

# ==========================================================================
# H11 save failure vs successful adoption (rcv) — exact host boundary
# ==========================================================================
_S11 = (f'BRC-0155-R017 {_SRC155_PIN}:91-93; BRC-0155-R018 {_SRC155_PIN}:95-95; '
        f'BRC-0155-R006 {_SRC155_PIN}:59-61; expectation: the pure lane '
        f'adopts a candidate state only on the supplied '
        f'InternalizedDurably outcome; PersistenceFailed (and any failed '
        f'step) discards the candidate and leaves live state byte-identical. '
        f'The save() call itself is the host boundary: the pure module '
        f'exposes only an Unavailable persistence port, so durability is '
        f'an explicit supplied assumption, never claimed here')
_EV_BIG = {**EV_A, 'satoshis': 9999}
_h11 = [
    rcv_row('W3-H11', 1, 'save-failed-discover-discards-candidate', _S11, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'PersistenceFailed'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'PersistenceFailed'))),
    rcv_row('W3-H11', 2, 'save-ok-discover-adopts-candidate', _S11, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'InternalizedDurably'))),
    rcv_row('W3-H11', 3, 'save-failed-finish-cursor-held', _S11, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'PersistenceFailed'},
            ser_state(m_finish(EV_A, ST0, 'PersistenceFailed'))),
    rcv_row('W3-H11', 4, 'save-ok-finish-adopts-candidate', _S11, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(_ST1)),
    rcv_row('W3-H11', 5, 'commit-accept-adopts', _S11, 'commit',
            {'decision': {'kind': 'accept', 'event': EV_A}, 'state': ST0},
            ser_state(m_commit('accept', EV_A, ST0))),
    rcv_row('W3-H11', 6, 'commit-skip-duplicate-holds', _S11, 'commit',
            {'decision': {'kind': 'skip-duplicate'}, 'state': ST0}, ser_state(ST0)),
    rcv_row('W3-H11', 7, 'commit-reject-holds', _S11, 'commit',
            {'decision': {'kind': 'reject', 'reason': 'BehindCursor'}, 'state': ST0},
            ser_state(ST0)),
    rcv_row('W3-H11', 8, 'verification-failure-also-holds', _S11, 'discover',
            {'state': RS0, 'index': 0, 'outpoint': OP_A, 'ingestion': 'VerificationFailed'},
            ser_receipt(m_discover(RS0, 0, OP_A, 'VerificationFailed'))),
    rcv_row('W3-H11', 9, 'persistence-port-unavailable-witness', _S11, 'port',
            {'port': 'persistence'}, 'unavailable'),
    rcv_row('W3-H11', 10, 'internalize-port-unavailable-witness', _S11, 'port',
            {'port': 'internalize'}, 'unavailable'),
    rcv_row('W3-H11', 11, 'elision-amount-5000', _S11, 'finish',
            {'event': EV_A, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(EV_A, ST0, 'InternalizedDurably'))),
    rcv_row('W3-H11', 12, 'elision-amount-9999-same-poststate', _S11, 'finish',
            {'event': _EV_BIG, 'state': ST0, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(_EV_BIG, ST0, 'InternalizedDurably'))),
]
files['W3-H11'] = _h11

# ==========================================================================
# H12 restart from committed state, partial scan failure, independent
# subsequent delivery (rcv). Persistence/restart itself is a supplied
# assumption: the input state IS the committed snapshot a host load()
# returned; no durability is claimed by the pure lane.
# ==========================================================================
_S12 = (f'BRC-0155-R008 {_SRC155_PIN}:66-66; BRC-0155-R017 {_SRC155_PIN}:91-93; '
        f'BRC-0155-R006 {_SRC155_PIN}:59-61; expectation: from the supplied '
        f'committed snapshot, replayed frontier deliveries skip, stale '
        f'ones are behind-cursor, a scan/internalize failure on one index '
        f'leaves that entry untouched and does not block an independent '
        f'entry, and a later retry on the failed entry succeeds exactly '
        f'once. load()/save() durability is host-side and out of scope')
_EV_B101 = {'source_id': SRC, 'generation': 5, 'cursor': 101, 'outpoint': OP_B, 'satoshis': 7000}
_STC = {'source_id': SRC, 'generation': 5, 'next_cursor': 101, 'seen_outpoints': [OP_A, OP_SEEN]}
_RSC = {'next_index': 3, 'entries': [
    {'index': 0, 'active': True, 'seen': [OP_A]},
    {'index': 1, 'active': True, 'seen': []},
    {'index': 2, 'active': True, 'seen': [OP_C]},
]}
_RSC6 = m_discover(_RSC, 1, OP_B, 'InternalizedDurably')
_RSC7 = m_discover(_RSC6, 0, OP_B, 'InternalizedDurably')
_h12 = [
    rcv_row('W3-H12', 1, 'restart-frontier-replay-skips', _S12, 'decide',
            {'event': _EV_A101, 'state': _STC}, m_decide(_EV_A101, _STC)),
    rcv_row('W3-H12', 2, 'restart-stale-replay-behind-cursor', _S12, 'decide',
            {'event': EV_A, 'state': _STC}, m_decide(EV_A, _STC)),
    rcv_row('W3-H12', 3, 'restart-independent-delivery-accepts', _S12, 'decide',
            {'event': _EV_B101, 'state': _STC}, m_decide(_EV_B101, _STC)),
    rcv_row('W3-H12', 4, 'restart-independent-finish-adopts', _S12, 'finish',
            {'event': _EV_B101, 'state': _STC, 'ingestion': 'InternalizedDurably'},
            ser_state(m_finish(_EV_B101, _STC, 'InternalizedDurably'))),
    rcv_row('W3-H12', 5, 'partial-scan-failure-entry-untouched', _S12, 'discover',
            {'state': _RSC, 'index': 0, 'outpoint': OP_B, 'ingestion': 'VerificationFailed'},
            ser_receipt(m_discover(_RSC, 0, OP_B, 'VerificationFailed'))),
    rcv_row('W3-H12', 6, 'independent-entry-progresses-anyway', _S12, 'discover',
            {'state': _RSC, 'index': 1, 'outpoint': OP_B, 'ingestion': 'InternalizedDurably'},
            ser_receipt(_RSC6)),
    rcv_row('W3-H12', 7, 'failed-entry-retry-after-restart', _S12, 'discover',
            {'state': _RSC6, 'index': 0, 'outpoint': OP_B, 'ingestion': 'InternalizedDurably'},
            ser_receipt(_RSC7)),
    rcv_row('W3-H12', 8, 'committed-seen-respected-on-restart', _S12, 'discover',
            {'state': _RSC7, 'index': 2, 'outpoint': OP_C, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RSC7, 2, OP_C, 'InternalizedDurably'))),
    rcv_row('W3-H12', 9, 'restart-out-of-range-index-noop', _S12, 'discover',
            {'state': _RSC7, 'index': 9, 'outpoint': OP_B, 'ingestion': 'InternalizedDurably'},
            ser_receipt(m_discover(_RSC7, 9, OP_B, 'InternalizedDurably'))),
    rcv_row('W3-H12', 10, 'restart-can-discover-independent', _S12, 'can_discover',
            {'state': _RSC, 'index': 1, 'outpoint': OP_B},
            str(m_can_discover(_RSC, 1, OP_B)).lower()),
    rcv_row('W3-H12', 11, 'persistence-port-unavailable-witness', _S12, 'port',
            {'port': 'persistence'}, 'unavailable'),
    rcv_row('W3-H12', 12, 'failed-subsequent-delivery-holds-state', _S12, 'finish',
            {'event': _EV_B101, 'state': _STC, 'ingestion': 'VerificationFailed'},
            ser_state(m_finish(_EV_B101, _STC, 'VerificationFailed'))),
]
files['W3-H12'] = _h12

# --------------------------------------------------------------------------
# write fixtures (deterministic order, one JSON object per line)
# --------------------------------------------------------------------------
for _card in sorted(files):
    _rows = files[_card]
    _ids = [r['id'] for r in _rows]
    assert len(set(_ids)) == len(_ids), f'duplicate ids in {_card}'
    for _r in _rows:
        assert _r['card'] == _card
        for _k in ('id', 'card', 'scenario', 'source'):
            assert _k in _r and _r[_k], f'missing {_k} in {_card}'
    _path = HERE / f'{_card}.jsonl'
    _path.write_text(''.join(json.dumps(r) + '\n' for r in _rows), encoding='utf-8')
    print(f'{_card}: {len(_rows)} rows')
print('oracle: 10/10 published BRC-42 vectors')
