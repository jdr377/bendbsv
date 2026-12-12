"""Generate identical trusted-adapter inputs for both consumer packages."""
import hashlib
import json
from pathlib import Path


def write_inputs(app):
    here = Path(__file__).parent
    v = json.loads((here / 'color207.json').read_text())
    tx = bytes.fromhex(v['tx'])
    payment = bytes.fromhex(v['payment'])
    txid = bytes.fromhex(v['asset'])[::-1]
    owner = [(11).to_bytes(32, 'big'), bytes.fromhex(v['anyone']), b'AQ==', b'Ag==']
    scope = v['basket'].encode()
    version = v['version'].encode()
    public = owner + [v['invoice'].encode()]
    inventory = owner + [scope, tx, txid]
    transfer = inventory + [payment, b'Aw==', b'Ag==', b'AQ==', b'AA==', (10).to_bytes(8, 'little')]
    rows = []

    def add(name, method, fields, status='ok', approved=1, metadata=version):
        args = [bytes([method, approved]), metadata, *fields]
        rows.append(dict(id=name, fields=[f.hex() for f in args], status=status))

    add('color-A01', 0, [], approved=0)
    add('color-A02', 0, [], 'unsupported', 0, v['omitted'].encode())
    add('color-A03', 0, [], 'unsupported', 0, version.replace(b'=4', b'=5'))
    add('color-early-revision', 0, [], 'unsupported', 0, version.replace(b'=4', b'=3'))
    add('color-escaped-digit', 0, [], 'unsupported', 0, version.replace(b'=4', b'=%34'))
    add('color-duplicate', 0, [], 'unsupported', 0, version + b' brc207-color=4;')
    add('color-other-attributes', 0, [], 'ok', 0, version + b' account-label=Caf%C3%A9;')
    add('color-truncated-escape', 0, [], 'unsupported', 0, version + b' foo=%C3;')
    add('color-A04', 1, public)
    add('color-A05', 1, [owner[0], bytes.fromhex(v['peer']), *public[2:]])
    add('color-noncompressed', 1, [owner[0], bytes(65), *public[2:]], 'invalid-format')
    add('color-A07', 1, owner + [public[-1].upper()], 'invalid-format')
    add('color-A09', 3, inventory)
    add('color-A14', 4, transfer)
    add('color-denied', 4, transfer, 'permission-denied', 0)
    add('color-no-capability', 4, transfer, 'unsupported', 1, v['omitted'].encode())
    add('color-no-admission', 4, transfer[:6] + [b''] + transfer[7:], 'missing-dependency')
    add('color-wrong-admission', 3, inventory[:-1] + [bytes(32)], 'missing-dependency')
    add('color-wrong-basket', 3, owner + [scope + b' authority', tx, txid], 'invalid-format')
    add('color-wrong-asset', 4, inventory + [payment[:1] + bytes(32) + payment[33:]] + transfer[8:], 'invalid-format')
    add('color-other-owner', 3, [(22).to_bytes(32, 'big')] + inventory[1:], 'invalid-format')
    add('color-overspend', 4, inventory + [payment.replace(b'\x02\x2c\x01', b'\x02\xe9\x03')] + transfer[8:], 'invalid-format')
    # Recompute the id and admission. An authentic BRC-209 declaration can
    # never be counted as a baseline conserved token, even with a host grant.
    leaf = json.loads((here.parent / 'fixtures/wallet-assets/appendix-a.json').read_text())
    info = json.loads(leaf['instructions'])
    profile = bytes.fromhex(info['profileData']['https://brc.dev/209'][info['assetId']]['declarationTx'])
    pid = hashlib.sha256(hashlib.sha256(profile).digest()).digest()
    add('color-required-profile', 3, owner + [('p color '+pid[::-1].hex()+'v0').encode(), profile, pid], 'unsupported')
    pinned = (here.parent / 'fixtures/brc-fortification.jsonl').read_text().splitlines()
    expected = {r['id']: r['expected'] for r in map(json.loads, pinned) if r['module'] == 'color207'}
    assert {r['id']: r['status'] for r in rows} == expected
    (app / 'color-cases.json').write_text(json.dumps(rows))
    lines = []
    for row in rows:
        fields = ', '.join('{(const uint8_t *)"%s", %d}' % (''.join('\\x%02x' % b for b in bytes.fromhex(f)), len(f)//2)
                           for f in row['fields'])
        lines.append('{"%s", %d, {%s}},' % (row['id'], len(row['fields']), fields))
    (app / 'color-cases.h').write_text('\n'.join(lines) + '\n')
    return [row['id'] for row in rows]
