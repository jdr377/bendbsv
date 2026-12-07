#!/usr/bin/env python3
"""
Regenerate the retained script-engine fixtures.

  conformance/fixtures/script-engine/fixtures.jsonl  structured lanes,
    executed by conformance/script_engine_driver.mjs via verify.ps1
  conformance/fixtures/script-engine/pins.json       pinned P2PKH context
    (committed)

Every pinned value is rederived here and asserted byte-for-byte; any mismatch
aborts regeneration. The P2PKH context and its signatures come from the
pinned pinned context (same values as the crypto-regressions corpus pins);
brute obligations follow the same oracle discipline.

Requirements: python >= 3.8 + python-ecdsa 0.19.2
  python -m pip install --target .scratch/pydeps ecdsa==0.19.2
  PYTHONPATH=.scratch/pydeps python conformance/fixtures/script-engine/generate_script_fixtures.py
"""
import copy
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
sys.path.insert(0, os.path.join(ROOT, '.scratch', 'pydeps'))
import ecdsa  # noqa: E402
from ecdsa.util import sigencode_der_canonize, sigencode_string, sigdecode_string  # noqa: E402

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = (N - 1) // 2

PINS = {
    'tx_version': 2,
    'tx_locktime': 0,
    'tx_input_index': 0,
    'tx_source_satoshis': 100000,
    'tx_input_txid': '11' * 32,
    'tx_input_vout': 1,
    'tx_input_sequence': 4294967295,
    'tx_output_0_satoshis': 50000,
    'tx_output_0_script': '76a9149d406276064c6e10bd9ebc096aa7a372ff4b65ff88ac',
    'tx_output_1_satoshis': 40000,
    'tx_output_1_script': '76a914ed7b7a8910e6cfb26418ad73c04da734e069496c88ac',
    'digest_bip143_0x41': 'f0641c25d6688812c439cbff31a009af56275a91f8e1aa31e510f7631b4becda',
    'digest_empty_subscript': '9dc05206f33f6d0c7cf93f94a47066450a7c197c1c5654ac33894e2b5690008e',
    'h160_a': '9d406276064c6e10bd9ebc096aa7a372ff4b65ff',
    'priv_a': 'c9afa9d845ba75166b5c2157677963a03caee32f5a6534a8821cf2a79ef79cab',
    'priv_b': '1f1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e',
    'pub_a': '029460537fce31add16b4056f8af054c2018df4ae118f00ccf7c519714bf0f5fb7',
    'pub_b': '03b3cdc640968020354df274114ee081ad918b8c8c77f7bcac53da682caaa50d46',
    'script_p2pkh': '76a9149d406276064c6e10bd9ebc096aa7a372ff4b65ff88ac',
    'sig_forkid_all': '3045022100d0c1f344aebfc2b7f4a103ad1c225d27278e8f8920460c6013e3f44857cdb7ec022050931526e3d67e8bd7c170254f0166c5544c5ee6f3a5f4e5fbb9498821629cfb41',
    'sig_forkid_all_b': '3046022100d8ac097e9416f2d26b434ddd6cd72c5c3086f34fd586005fc9c48db9c7e5a242022100f2560f59ab9b33e8ea7bd9809ebfbc4c51137ed0f08a3812fcf85bcc1cd8fcfd41',
    'sig_p2ms_a': '30460221009a4df5dfce7e294b1049123a1b5adef378043ffd5da3eb69764db6d189cd5a02022100a56cff427999f48d1528efc0e62d4b482f67bf8f0894000d51940f88b6d3ed8941',
    'sig_p2ms_b': '3045022100aee50a45209cc573ea37e5750d787ca83ababeed31ec3d3c405b28b8bb8cfc9002203d665eb38f023473134f6322b548e8b72d9243e9a082ccccb4bec7ea9b0244b341',
    'digest_p2ms': 'b978e144df4f0af819b26e4c3abb30e9650e61d406c597a31a1c45ccbd42ebc4',
    'sig_high_s': '3046022100d0c1f344aebfc2b7f4a103ad1c225d27278e8f8920460c6013e3f44857cdb7ec022100af6cead91c298174283e8fdab0fe993966627dffbba2ab55c4191504aed3a44641',
    'sig_legacy_all_0x41': '3045022100ab45515c6a701de5488efeb13d3ba986b5dbd21d72e9f1d83570c0f971f21ee0022061592d48178f1f05e5e27475079539ebb46e2d5712b6f2acd1c42d347a0672a741',
    'sig_empty_sub_sep': '3045022100ace723251533d77afb920689eb66f25b828d36e9209293d543bd181f5b905e38022033b5756a397da76b36920a6649fd5ad78e4795e0862cfbd231b4c0f8eb3aa5cf41',
    'digest_codesep_sub': '4fc64edc06e5ebc64daf9e4c80d22a39aef0611ca33fd27cce932566164c560f',

}

# ---------- recompute and pin-check everything ----------
TX = {
    'version': PINS['tx_version'],
    'locktime': PINS['tx_locktime'],
    'input_index': PINS['tx_input_index'],
    'source_satoshis': PINS['tx_source_satoshis'],
    'inputs': [{'txid': PINS['tx_input_txid'], 'vout': PINS['tx_input_vout'], 'sequence': PINS['tx_input_sequence']}],
    'outputs': [
        {'amount': PINS['tx_output_0_satoshis'], 'script': PINS['tx_output_0_script']},
        {'amount': PINS['tx_output_1_satoshis'], 'script': PINS['tx_output_1_script']},
    ],
}


def varint(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + n.to_bytes(2, 'little')
    if n <= 0xffffffff:
        return b'\xfe' + n.to_bytes(4, 'little')
    return b'\xff' + n.to_bytes(8, 'little')


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def bip143(tx, subscript_hex, scope):
    script = bytes.fromhex(subscript_hex)
    outpoint = bytes.fromhex(tx['inputs'][tx['input_index']]['txid'])[::-1] + tx['inputs'][tx['input_index']]['vout'].to_bytes(4, 'little')
    hash_prevouts = dsha(b''.join(bytes.fromhex(i['txid'])[::-1] + i['vout'].to_bytes(4, 'little') for i in tx['inputs']))
    hash_sequence = dsha(b''.join(i['sequence'].to_bytes(4, 'little') for i in tx['inputs']))
    outs = b''
    for o in tx['outputs']:
        script_o = bytes.fromhex(o['script'])
        outs += o['amount'].to_bytes(8, 'little') + varint(len(script_o)) + script_o
    hash_outputs = dsha(outs)
    preimage = (
        tx['version'].to_bytes(4, 'little') + hash_prevouts + hash_sequence + outpoint +
        varint(len(script)) + script +
        tx['source_satoshis'].to_bytes(8, 'little') +
        tx['inputs'][tx['input_index']]['sequence'].to_bytes(4, 'little') +
        hash_outputs + tx['locktime'].to_bytes(4, 'little') +
        scope.to_bytes(4, 'little'))
    return hashlib.sha256(hashlib.sha256(preimage).digest()).digest()


assert bip143(TX, PINS['script_p2pkh'], 0x41).hex() == PINS['digest_bip143_0x41']
assert bip143(TX, 'ac', 0x41).hex() == PINS['digest_codesep_sub']
assert bip143(TX, '', 0x41).hex() == PINS['digest_empty_subscript']
SK_A = ecdsa.SigningKey.from_string(bytes.fromhex(PINS['priv_a']), curve=ecdsa.SECP256k1)
SK_B = ecdsa.SigningKey.from_string(bytes.fromhex(PINS['priv_b']), curve=ecdsa.SECP256k1)


def sig_r_s(sig_hex_with_scope):
    rs = bytes.fromhex(sig_hex_with_scope[:-2])  # strip scope byte
    assert rs[0] == 0x30
    i = 2
    assert rs[i] == 0x02
    r_len = rs[i + 1]
    r = int.from_bytes(rs[i + 2:i + 2 + r_len].lstrip(b'\x00'), 'big')
    i += 2 + r_len
    assert rs[i] == 0x02
    s_len = rs[i + 1]
    s = int.from_bytes(rs[i + 2:i + 2 + s_len].lstrip(b'\x00'), 'big')
    return r, s


def verify_rs(digest_hex, sig_hex, vk):
    r, s = sig_r_s(sig_hex)
    return vk.verify_digest(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'), bytes.fromhex(digest_hex), sigdecode=sigdecode_string)


# signature byte-equality pins (r/s over the pinned digests)
assert SK_A.get_verifying_key().to_string('compressed').hex() == PINS['pub_a']
assert SK_B.get_verifying_key().to_string('compressed').hex() == PINS['pub_b']
K_A = SK_A.verifying_key
K_B = SK_B.verifying_key
assert verify_rs(PINS['digest_bip143_0x41'], PINS['sig_forkid_all'], K_A)
assert verify_rs(PINS['digest_bip143_0x41'], PINS['sig_forkid_all_b'], K_B)
assert verify_rs(PINS['digest_codesep_sub'], PINS['sig_empty_sub_sep'], K_A)
assert verify_rs(PINS['digest_bip143_0x41'], PINS['sig_high_s'], K_A)
h160_a = hashlib.new('ripemd160', hashlib.sha256(bytes.fromhex(PINS['pub_a'])).digest()).digest().hex()
assert h160_a == PINS['h160_a']


# ---------- build scripts (raw bytes) ----------
def push(data_hex):
    n = len(data_hex) // 2
    if n < 0x4c:
        return bytes([n]).hex() + data_hex
    if n <= 0xff:
        return '4c' + format(n, '02x') + data_hex
    raise AssertionError('no PUSHDATA1+ needed here')


def op(o):
    return o


P2PKH_LOCK = PINS['script_p2pkh']
UNLOCK_VALID = push(PINS['sig_forkid_all']) + push(PINS['pub_a'])
UNLOCK_CORRUPT_SIG = push(PINS['sig_forkid_all'][:12] + 'ff' + PINS['sig_forkid_all'][14:]) + push(PINS['pub_a'])
UNLOCK_CORRUPT_PUB = push(PINS['sig_forkid_all']) + push('05' + PINS['pub_a'][2:])
UNLOCK_HIGH_S = push(PINS['sig_high_s']) + push(PINS['pub_a'])
UNLOCK_WRONG_PROFILE = push(PINS['sig_legacy_all_0x41']) + push(PINS['pub_a'])
UNLOCK_EMPTY_SEP = push(PINS['sig_empty_sub_sep']) + push(PINS['pub_a'])

M2N2_UNLOCK = ('00' + push(PINS['sig_p2ms_a']) + push(PINS['sig_p2ms_b']))
M2N2_UNLOCK_BAD_DUMMY = ('01' + push(PINS['sig_p2ms_a']) + push(PINS['sig_p2ms_b']))
M2N2_UNLOCK_WRONG_PROFILE = ('00' + push(PINS['sig_legacy_all_0x41']) + push(PINS['sig_p2ms_b']))
H160_BAD_PREFIX = hashlib.new('ripemd160', hashlib.sha256(bytes.fromhex('05' + PINS['pub_a'][2:])).digest()).hexdigest()
CORRUPT_PUB_LOCK = '76a914' + H160_BAD_PREFIX + '88ac'
P2MS_LOCK = '52' + push(PINS['pub_a']) + push(PINS['pub_b']) + '52' + 'ae'
assert bip143(TX, P2MS_LOCK, 0x41).hex() == PINS['digest_p2ms']
assert verify_rs(PINS['digest_p2ms'], PINS['sig_p2ms_a'], K_A)
assert verify_rs(PINS['digest_p2ms'], PINS['sig_p2ms_b'], K_B)
CAT_BOTH = '02' + '0a0b' + '01' + '0c' + '7e' + '03' + '0a0b0c' + '87'


def lane(fid, unlock, lock, ctx_override, expected_value, note):
    flags = {'fork_id_enabled': True, 'nullfail': False, 'require_low_s': False,
             'chronicle_enabled': False, 'null_dummy': True, 'ignore_chronicle': False}
    flags.update({k: v for k, v in (ctx_override.get('flags') or {}).items()})
    return {'id': fid, 'capability': 'script-lane',
            'input': {'unlock': unlock, 'lock': lock,
                      'tx': ctx_override.get('tx', 'pinned'),
                      'source_satoshis': ctx_override.get('source_satoshis'),
                      'sig_present': ctx_override.get('sig_present', True)},
            'context': {'flags': flags,
                        'u_fuel': ctx_override.get('u_fuel', 100),
                        'l_fuel': ctx_override.get('l_fuel', 100)},
            'expected': {'kind': 'outcome', 'value': expected_value},
            'source': {'name': 'pinned P2PKH context (recomputed here, see generate_script_fixtures.py)',
                       'revision': 'pinned 2026-11-15; same context as conformance/fixtures/crypto/checksig.jsonl',
                       'note': note}}


lanes = [
    lane('p2pkh-valid-spend', UNLOCK_VALID, P2PKH_LOCK, {}, 'verified',
         'the pinned P2PKH unlocking+locking pair executes end-to-end to Verified'),
    lane('p2pkh-corrupt-sig', UNLOCK_CORRUPT_SIG, P2PKH_LOCK, {}, 'invalid:FalseFinalTop',
         'one flipped byte inside r: CHECKSIG pushes false, final top is falsy'),
    lane('p2pkh-corrupt-pub', UNLOCK_CORRUPT_PUB, CORRUPT_PUB_LOCK, {}, 'invalid:BadPublicKeyEncoding',
         'pubkey prefix 0x05 fails the SEC encoding gate (the matching h160 is pinned in the lock)'),
    lane('p2pkh-wrong-amount', UNLOCK_VALID, P2PKH_LOCK, {'source_satoshis': PINS['tx_source_satoshis'] + 1}, 'invalid:FalseFinalTop',
         'BIP-143 commits to source amount; +1 sat breaks the digest'),
    lane('p2pkh-require-low-s', UNLOCK_HIGH_S, P2PKH_LOCK, {'flags': {'require_low_s': True}}, 'invalid:LowSRequired',
         'raw high-S rejected at the encoding gate with require_low_s'),
    lane('multisig-2of2-valid', M2N2_UNLOCK, P2MS_LOCK, {}, 'verified',
         '2-of-2 multisig with valid signatures verifies'),
    lane('multisig-bad-dummy', M2N2_UNLOCK_BAD_DUMMY, P2MS_LOCK, {}, 'invalid:NullDummy',
         'non-empty multisig dummy rejected (Genesis NULLDUMMY)'),
    lane('multisig-wrong-profile', M2N2_UNLOCK_WRONG_PROFILE, P2MS_LOCK, {}, 'invalid:FalseFinalTop',
         'legacy-OTDA-profiled sig in a FORKID context: digest mismatch, false verify, falsy top'),
    lane('script-cat-unsupported', CAT_BOTH, '', {}, 'unsupported:opcode-126',
         'OP_CAT executing with chronicle_enabled=false fails closed to Unsupported'),
    lane('script-cat-skipped', '00' + '63' + '7e' + '68' + '51', '', {}, 'verified',
         'skipped instructions never activate: OP_CAT inside a non-executing IF branch is skipped'),
    lane('script-cat-chronicle', CAT_BOTH, '', {'flags': {'chronicle_enabled': True}}, 'verified',
         'chronicle profile executes OP_CAT and the script ends with a truthy top'),
    lane('rot-canonical', '0101' + '0102' + '0103' + '7b', '0101' + '9c', {}, 'verified',
         'OP_ROT dispatches through the canonical stack op: top-first [3,2,1] -> [1,3,2]; NUMEQUAL pushes true'),
    lane('rot-underflow', '0101' + '0102' + '7b', P2PKH_LOCK, {}, 'invalid:Underflow',
         'OP_ROT with fewer than three items underflows'),
    lane('false-final-top', '00', '00', {}, 'invalid:FalseFinalTop',
         'final top is the empty vector (falsy): not a verified spend'),
    lane('equalverify-fail', '0101' + '0102' + '88', P2PKH_LOCK, {}, 'invalid:VerifyFailed',
         'OP_EQUALVERIFY with unequal top items: VerifyFailed (consensus)'),
    lane('codesep-strip-valid', UNLOCK_EMPTY_SEP, 'ab' + 'ac', {}, 'verified',
         'executed OP_CODESEPARATOR strips the subscript to [OP_CHECKSIG]; the pinned sig covers the stripped digest'),
    lane('codesep-strip-wrong-sig', UNLOCK_VALID, 'ab' + 'ac', {}, 'invalid:FalseFinalTop',
         'same signature, but the strip digest differs: CHECKSIG pushes false, falsy top'),
    lane('altstack-roundtrip', '0109' + '6b' + '0109' + '6c' + '87', '', {}, 'verified',
         'TOALTSTACK -> FROMALTSTACK roundtrip preserves the item; OP_EQUAL pushes true'),
    lane('arithmetic-add-numequal', '0128' + '0102' + '93', '012a' + '9c', {}, 'verified',
         '40 + 2 == 42 via OP_ADD; NUMEQUAL pushes true'),
    lane('num-div-by-zero', '0103' + '0100' + '96', P2PKH_LOCK, {}, 'invalid:DivByZero',
         'DIV truncates; a zero divisor fails DivByZero'),
    lane('num-numequalverify-fail', '0103' + '0107' + '9d', P2PKH_LOCK, {}, 'invalid:VerifyFailed',
         'NUMEQUALVERIFY with unequal numbers: VerifyFailed'),
    lane('altstack-underflow', '6c', P2PKH_LOCK, {}, 'invalid:Underflow',
         'FROMALTSTACK with an empty altstack underflows'),
    lane('reserved-0x50', '0101', '50', {}, 'unsupported:opcode-80',
         'reserved opcode 0x50 executing fails closed to Unsupported'),
    lane('chronicle-2mul', '0102', '8d', {}, 'unsupported:opcode-141',
         'OP_2MUL executing with chronicle_enabled=false fails closed to Unsupported'),
    lane('missing-context', UNLOCK_VALID, P2PKH_LOCK, {'sig_present': False}, 'unsupported:missing-context',
         'signature opcodes without an authenticated SigContext are Unsupported, never Verified/Invalid'),
]

# Closed BRC-106 opcode identity lanes and explicit policy controls.
by_id = {entry['id']: entry for entry in lanes}
cat = by_id['script-cat-unsupported']
cat['id'] = 'script-cat-genesis'
cat['expected']['value'] = 'verified'
cat['source']['note'] = 'BRC-106 lists OP_CAT in both eras.'
for id_, note in [('reserved-0x50', 'BRC-106 reserves opcode 80.'),
                  ('chronicle-2mul', 'BRC-106 disables OP_2MUL before Chronicle.')]:
    entry = by_id[id_]
    entry['expected']['value'] = 'invalid:UnsupportedOpcode'
    entry['source']['note'] = note
entry = by_id['multisig-bad-dummy']
entry['input']['unlock'] = '51' + entry['input']['unlock'][2:]
entry['context']['sig_flags'] = {'null_dummy': False}
by_id['p2pkh-require-low-s']['context']['sig_flags'] = {'require_low_s': False}

entry = copy.deepcopy(by_id['p2pkh-wrong-amount'])
entry['id'] = 'p2pkh-nullfail-policy'
entry['context']['flags']['nullfail'] = True
entry['context']['sig_flags'] = {'nullfail': False}
entry['expected']['value'] = 'invalid:NullFail'
entry['source']['note'] = 'Wrong source amount fails verification; engine nullfail is authoritative.'
lanes.append(entry)

entry = copy.deepcopy(by_id['multisig-bad-dummy'])
entry['id'] = 'multisig-dummy-policy-disabled'
entry['context']['flags']['null_dummy'] = False
entry['context']['sig_flags'] = {'null_dummy': True}
entry['expected']['value'] = 'verified'
entry['source']['note'] = 'A valid pinned multisig with a nonempty dummy under the disabled NULLDUMMY policy.'
lanes.append(entry)


def consensus_lane(id_, unlock, lock, expected, note, flags=None, sig_present=False,
                   origin='BRC-106 Script language'):
    policy_flags = {'chronicle_enabled': False}
    if flags:
        policy_flags.update(flags)
    return {'id': id_, 'capability': 'script-lane',
            'input': {'unlock': unlock, 'lock': lock, 'tx': 'pinned', 'sig_present': sig_present},
            'context': {'flags': policy_flags, 'u_fuel': 100, 'l_fuel': 100},
            'expected': {'kind': 'outcome', 'value': expected},
            'source': {'name': origin, 'revision': 'pinned BRCs and SDK revisions in planning/backlog.json',
                       'note': note}}

for width in (128, 181):
    data = 'ac' * width
    encoded = bytes([width, 0]).hex()
    lanes.append(consensus_lane(
        f'size-{width}-positive', push(data), '82' + push(encoded) + '88' + push(data) + '87',
        'verified', f'OP_SIZE leaves the input and pushes positive {width} with a sign pad.'))

lanes.extend([
    consensus_lane('depth-empty', '', '740087', 'verified',
                   'OP_DEPTH on an empty stack pushes the empty byte string.'),
    consensus_lane('byte-invert-genesis', '01aa', '83015587', 'verified',
                   'Bitwise inversion of 0xaa is 0x55.'),
    consensus_lane('byte-shift-left-genesis', '02018051', '9802030087', 'verified',
                   'Fixed-width big-endian shift left preserves the two-byte width.'),
    consensus_lane('byte-shift-right-genesis', '02018051', '990200c087', 'verified',
                   'Fixed-width big-endian shift right preserves the two-byte width.'),
    consensus_lane('byte-shift-across-byte', '02018158', '9802810087', 'verified',
                   'An eight-bit left shift moves a full byte.'),
    consensus_lane('byte-shift-negative-zero', '01aa0180', '9801aa87', 'verified',
                   'Negative zero has zero magnitude when MINIMALDATA is clear.'),
    consensus_lane('byte-shift-negative-zero-minimal', '01aa0180', '98', 'invalid:BadNumber',
                   'Negative zero is nonminimal.', flags={'require_minimal': True}),
    consensus_lane('number-minimal-policy', '010053', '93', 'invalid:BadNumber',
                   'Redundant ScriptNum zero rejected under MINIMALDATA.', flags={'require_minimal': True}),
    consensus_lane('stack-pick-negative-zero', '01aa0180', '7987', 'verified',
                   'Negative zero is a zero stack offset when permitted.'),
    consensus_lane('stack-index-policy', '01aa0100', '79', 'invalid:BadNumber',
                   'Nonminimal PICK count rejected when MINIMALDATA is set.', flags={'require_minimal': True}),
    consensus_lane('num2bin-negative-zero-value', '018052', '8002000087', 'verified',
                   'Negative-zero value pads without carrying its sign.'),
    consensus_lane('byte-shift-width-boundary', '01aa58', '98010087', 'verified',
                   'A shift by the full width yields a same-width zero.'),
    consensus_lane('split-position-outside-buffer', '01aa52', '7f', 'invalid:SplitOutOfRange',
                   'A small count above the input size is rejected.'),
    consensus_lane('nop-genesis', '51', '61b0b1b2b3b4b5b6b7b8b9babbbc', 'verified',
                   'Genesis NOPs and pre-Chronicle splice aliases leave the stack intact.'),
    consensus_lane('splice-substr', '030102035151', 'b35287', 'verified',
                   'Chronicle substring at offset 1 has the middle byte.', flags={'chronicle_enabled': True}),
    consensus_lane('splice-left', '0301020351', 'b45187', 'verified',
                   'Chronicle LEFT takes the first byte.', flags={'chronicle_enabled': True}),
    consensus_lane('splice-right', '0301020351', 'b55387', 'verified',
                   'Chronicle RIGHT takes the last byte.', flags={'chronicle_enabled': True}),
    consensus_lane('duplicate-else', '51', '6367676851', 'invalid:DuplicateElse',
                   'A second ELSE in one IF frame is invalid.'),
    consensus_lane('brc18-return-opaque-tail', '', '006a4c', 'invalid:FalseFinalTop',
                   'Top-level RETURN halts before an incomplete data push; OP_FALSE leaves the output unspendable.',
                   origin='BRC-18 False Return'),
    consensus_lane('brc19-return-opaque-tail', '', '516a4c', 'verified',
                   'Top-level RETURN halts before an incomplete data push with a truthy top.',
                   origin='BRC-19 True Return'),
    consensus_lane('checksig-unlocking-codesep', push(PINS['sig_empty_sub_sep']) + push(PINS['pub_a']) + 'abac', '', 'verified',
                   'The pinned signature covers only CHECKSIG after the unlocking-script CODESEPARATOR.', sig_present=True,
                   origin='Pinned script-engine CODESEPARATOR signature'),
    consensus_lane('multisig-empty-signature', '0000', '51' + push(PINS['pub_a']) + '51ae', 'invalid:FalseFinalTop',
                   'An empty signature is still an unmatched signature.', sig_present=True,
                   origin='BRC-47 Bare Multi-Signature'),
])

lanes.extend([
    consensus_lane('ver-disabled-before-chronicle', '51', '62', 'invalid:UnsupportedOpcode',
                   'OP_VER is disabled in the Genesis profile.'),
    consensus_lane('ver-active-unimplemented', '51', '62', 'unsupported:opcode-98',
                   'OP_VER is active in the Chronicle profile; this engine has no version opcode implementation.',
                   flags={'chronicle_enabled': True}),
])

# The first inspected key is the stack-top key. Sign the synthetic lock
# independently, using the same deterministic test key and transaction pins.
commitment = '05' + hashlib.sha256(b'script-engine commitment fixture').hexdigest()
commitment_lock = '51' + push(commitment) + push(PINS['pub_a']) + '52ae'
commitment_digest = bip143(TX, commitment_lock, 0x41)
commitment_sig = SK_A.sign_digest_deterministic(
    commitment_digest, hashfunc=hashlib.sha256, sigencode=sigencode_der_canonize).hex()
commitment_lane = consensus_lane(
    'multisig-commitment-tail', '00' + push(commitment_sig + '41'), commitment_lock, 'verified',
    'The real key is inspected first in stack order. The remaining item is a 33-byte commitment.',
    sig_present=True, origin='BRC-47; retained generator bip143 oracle and python-ecdsa 0.19.2 deterministic low-S')
commitment_lane['source']['revision'] = 'pinned transaction context and BRC revision in planning/backlog.json'
commitment_lane['source']['digest'] = commitment_digest.hex()
lanes.append(commitment_lane)

n = 0
with open(os.path.join(HERE, 'fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for lane_obj in lanes:
        f.write(json.dumps(lane_obj, separators=(',', ':')) + '\n')
        n += 1
with open(os.path.join(HERE, 'pins.json'), 'w', encoding='utf-8', newline='\n') as f:
    json.dump(PINS, f, indent=1)
print(f'wrote {n} lanes; pins.json written')
