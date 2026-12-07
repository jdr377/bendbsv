#!/usr/bin/env python3
"""
Regenerate the actions contract corpus (bsv-plan-cat-actions).

  conformance/fixtures/actions/contract_fixtures.jsonl

Sources: BRC-1 §§Transaction Creation Request/Response (description non-empty; output script non-empty; satoshis > 0);
BRC-4 (input redemption: subject outpoint txid 32 bytes; outputsToRedeem[.] binding non-empty);
BRC-50 §§Payment Submission/Acknowledgment (protocol, envelope, senderIdentityKey 33 bytes, derivationPrefix, note).
Expected bytes never come from the implementation under test.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": "error" if expected_value.startswith(("create-error", "redeem-error", "internalize-error")) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("actions-create-ok", "actions-create-ok", "create-ok",
    "BRC-1 §Specification (Transaction Creation Request: description and outputs required)",
    "one output with nonempty lockingScript and 3301 satoshis; description present; accepted")
add("actions-create-empty-description", "actions-create-empty-description", "create-error:empty-description",
    "BRC-1 §Transaction Creation Request (description required, non-empty)",
    "description omitted/empty; rejected")
add("actions-create-no-outputs", "actions-create-no-outputs", "create-error:no-outputs",
    "BRC-1 §Transaction Creation Request (outputs required, at least one Output Object)",
    "empty outputs array; rejected")
add("actions-create-zero-satoshis", "actions-create-zero-satoshis", "create-error:zero-satoshis",
    "BRC-1 §Output Objects (satoshis is a positive integer)",
    "output with zero satoshis; rejected")
add("actions-redeem-ok", "actions-redeem-ok", "redeem-ok",
    "BRC-4 §Specification (outputsToRedeem binding: index and unlockingScript required)",
    "subject 3 outputs; txid 32 bytes; unlockingScript nonempty; index 0; accepted")
add("actions-redeem-duplicate-binding", "actions-redeem-duplicate-binding", "redeem-error:duplicate-binding",
    "BRC-4 §Specification (the same output cannot be bound twice to one action)",
    "same txid and output index twice; rejected")
add("actions-redeem-binding-txid-length", "actions-redeem-binding-txid-length", "redeem-error:binding-txid-length",
    "BRC-12 (txid is 32 bytes)",
    "txid of 3 bytes; rejected")
add("actions-redeem-binding-index-out-of-range", "actions-redeem-binding-index-out-of-range", "redeem-error:binding-index-out-of-range",
    "BRC-4 §Specification (index must denote which output to redeem; within range)",
    "output index 9 with only 3 declared outputs; rejected")
add("actions-internalize-ok", "actions-internalize-ok", "internalize-ok",
    "BRC-50 §§Payment Submission/Acknowledgment (protocol, transaction, senderIdentityKey, note required)",
    "full BRC-50 field set with 33-byte compressed pubkey and envelope; accepted")
add("actions-internalize-sender-identity-key-length", "actions-internalize-sender-identity-key-length", "internalize-error:sender-identity-key-length",
    "BRC-50 §Payment Submission Message (senderIdentityKey is a 33-byte compressed pubkey)",
    "2-byte senderIdentityKey; rejected")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
