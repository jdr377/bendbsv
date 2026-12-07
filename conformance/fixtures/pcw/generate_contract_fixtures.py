#!/usr/bin/env python3
"""
Regenerate the PCW-1 contract corpus (bsv-plan-cat-pcw).

  conformance/fixtures/pcw/contract_fixtures.jsonl

Sources: BRC-109 (PCW-1 message frames §14.1/§14.2/§14.3 and receipt/log/§10/§11
shapes). The operation selector pins the five PCW-1 message families; execution
is a typed unavailable port bound for the BRC-100 side.
Expected bytes never come from the implementation under test.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note, kind='value'):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": 'error' if expected_value.startswith('error:') else 'value',
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("pcw-policy-ok", "pcw-policy-ok", "op-dispatch:policy",
    "BRC-109 §14.1 (policy frame: anchor, bounds, feerate floor, expiry, signature required)",
    "policy record with valid SEC1 anchor 0x02; bounds ok; accepted", kind="value")
add("pcw-policy-bad-anchor", "pcw-policy-bad-anchor", "error:policy-bad-anchor",
    "BRC-109 §14.1 (pk_anchor MUST be 33-byte SEC1 compressed, 0x02/0x03)",
    "anchor prefix 0x04; not a valid compressed SEC1 prefix; rejected", kind="error")
add("pcw-policy-vmin-zero", "pcw-policy-vmin-zero", "error:policy-bad-bounds",
    "BRC-109 §14.1 (vmin >= 1)",
    "vmin = 0; bounds invalid for any payee floor; rejected", kind="error")
add("pcw-policy-vmax-lt-vmin", "pcw-policy-vmax-lt-vmin", "error:policy-bad-bounds",
    "BRC-109 §14.1 (vmax >= vmin)",
    "vmax < vmin; bounds internally inconsistent; rejected", kind="error")
add("pcw-policy-bad-feerate", "pcw-policy-bad-feerate", "error:policy-bad-feerate",
    "BRC-109 §14.1 (feerate_floor >= 1)",
    "fee-rate floor zero; rejected", kind="error")
add("pcw-policy-bad-sig", "pcw-policy-bad-sig", "error:policy-bad-sig",
    "BRC-109 §14.1 (detached signature required under k_B)",
    "empty signature; rejected", kind="error")
add("pcw-invoice-ok", "pcw-invoice-ok", "op-dispatch:invoice",
    "BRC-109 §14.2 (invoice frame: total >= 1, 32-byte policy_hash)",
    "invoice record with full field set; accepted", kind="value")
add("pcw-invoice-zero-total", "pcw-invoice-zero-total", "error:invoice-bad-total",
    "BRC-109 §14.2 (total >= 1)",
    "total = 0; rejected", kind="error")
add("pcw-invoice-policy-hash-short", "pcw-invoice-policy-hash-short", "error:invoice-bad-policy-hash",
    "BRC-109 §14.2 (policy_hash is 32-byte SHA-256)",
    "policy_hash 16 bytes; rejected", kind="error")
add("pcw-invoice-bad-sig", "pcw-invoice-bad-sig", "error:invoice-bad-sig",
    "BRC-109 §14.2 (detached signature required under k_A)",
    "empty signature; rejected", kind="error")
add("pcw-note-meta-ok", "pcw-note-meta-ok", "op-dispatch:note-meta",
    "BRC-109 §14.3 (NoteMeta frame shape)",
    "note-meta record with 32-byte hashes, nonempty addr; accepted", kind="value")
add("pcw-note-meta-bad-invoice-hash", "pcw-note-meta-bad-invoice-hash", "error:note-meta-bad-invoice-hash",
    "BRC-109 §14.3 (invoice_hash is 32-byte)",
    "invoice_hash 16 bytes; rejected", kind="error")
add("pcw-note-meta-bad-amount", "pcw-note-meta-bad-amount", "error:note-meta-bad-amount",
    "BRC-109 §14.3 (amount >= 1)",
    "zero amount; rejected", kind="error")
add("pcw-note-meta-bad-txid", "pcw-note-meta-bad-txid", "error:note-meta-bad-txid",
    "BRC-109 §14.3 (txid is 32-byte hex)",
    "33-byte txid; rejected", kind="error")
add("pcw-receipt-ok", "pcw-receipt-ok", "op-dispatch:receipt",
    "BRC-109 §10.8 (receipt proof frames)",
    "receipt record with full field set; accepted", kind="value")
add("pcw-receipt-bad-root", "pcw-receipt-bad-root", "error:receipt-bad-merkle-root",
    "BRC-109 §10.6/10.9 (merkle_root is 32-byte SHA-256)",
    "31-byte merkle root; rejected", kind="error")
add("pcw-log-event-ok", "pcw-log-event-ok", "op-dispatch:log-event",
    "BRC-109 §11 (log events are signed records chained by prev_hash)",
    "log-event record with full field set; accepted", kind="value")
add("pcw-log-event-bad-prev-hash", "pcw-log-event-bad-prev-hash", "error:log-event-bad-prev-hash",
    "BRC-109 §11 (prev_hash is 32-byte SHA-256)",
    "17-byte prev_hash; rejected", kind="error")
add("pcw-unknown-operation", "pcw-unknown-operation", "error:unknown operation",
    "BRC-109 §14 (only spec-named operations may dispatch)",
    "operation 'assets'; rejected", kind="error")
add("pcw-missing-policy-record", "pcw-missing-policy-record", "error:policy record required for policy operation",
    "BRC-109 §14.1 (frames and records travel together)",
    "policy operation without the policy record; rejected", kind="error")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
