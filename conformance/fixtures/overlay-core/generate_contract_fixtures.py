#!/usr/bin/env python3
"""
Regenerate the overlay-core contract corpus (bsv-plan-cat-overlay-core).

  conformance/fixtures/overlay-core/contract_fixtures.jsonl

Sources: BRC-22 §Specification (submission body framing; topic-name expectation
`tm_`), BRC-24 §Specification (lookup framing; service-name expectation `ls_`;
the `output-list` answer structure and its compact octet-stream alternative,
typed records here because no byte widths are pinned), BRC-64 §Specification
(coinsToRetain input indices distinct from admitted output indices).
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
        "expected": {"kind": "error" if expected_value not in ("ok", "unavailable") else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-22 (submission framing) ---
add("submit-ok-plain", "submit-ok-plain", "ok",
    "BRC-22 §Specification (POST /submit, application/octet-stream)",
    "plain BEEF body (magic bytes only); topic tm_example admitted downstream")
add("submit-ok-offchain", "submit-ok-offchain", "ok",
    "BRC-22 §API Endpoint and Parameters (x-includes-off-chain-values)",
    "VarInt(7) || 7-byte synthetic BEEF || 2 off-chain bytes [99, 98]; off-chain bytes preserved")
add("submit-ok-empty-offchain", "submit-ok-empty-offchain", "ok",
    "BRC-22 §API Endpoint and Parameters",
    "length-prefixed body with zero trailing off-chain bytes; accepted, nothing preserved")
add("submit-rej-length-beef", "submit-rej-length-beef", "TruncatedBeef",
    "BRC-22 §API Endpoint and Parameters (VarInt(beefByteLength))",
    "length prefix declares 7 but only 3 bytes follow before the off-chain area")
add("submit-rej-beef-magic", "submit-rej-beef-magic", "BadBeef",
    "BRC-22 §Overlay Network Node Processing Steps (step 1)",
    "body does not start with the 0200beef magic; rejected as BadBeef")
add("submit-topics-ok", "submit-topics-ok", "ok",
    "BRC-22 §API Endpoint and Parameters (X-Topics)",
    "topics [\"tm_example\"] all pass the tm_ prefix rule")
add("submit-rej-topic-prefix", "submit-rej-topic-prefix", "bad-topic",
    "BRC-22 §API Endpoint and Parameters (Topic names expected to begin with tm_)",
    "topic name does not begin with tm_; rejected")
add("submit-port-topic-admit-unavailable", "submit-port-topic-admit-unavailable", "unavailable",
    "BRC-22 §Specification (admission policy is caller-supplied)",
    "the topic-admission port is typed Unavailable; policy is never inferred from bytes")

# --- BRC-22 step 5 / BRC-64 (admittance instructions) ---
add("admittance-ok", "admittance-ok", "ok",
    "BRC-22 §Overlay Network Node Processing Steps (step 5)",
    "topic tm_example; admitted outputs [0, 2]; retain [0, 3]; remove []; namespaces distinct")
add("admittance-ok-empty", "admittance-ok-empty", "ok",
    "BRC-22 §Overlay Network Node Processing Steps (step 5)",
    "empty admit/retain/remove; nothing admitted or retained")
add("admittance-rej-admit-dup", "admittance-rej-admit-dup", "DuplicateIndex",
    "BRC-22 §Overlay Network Node Processing Steps (step 5)",
    "duplicate index in outputsToAdmit")
add("admittance-rej-retain-dup", "admittance-rej-retain-dup", "DuplicateIndex",
    "BRC-64 §Changes to the BRC-22 Standard (coinsToRetain)",
    "duplicate index in coinsToRetain")
add("admittance-rej-remove-dup", "admittance-rej-remove-dup", "DuplicateIndex",
    "BRC-64 §Changes to the BRC-22 Standard (coinsRemoved)",
    "duplicate index in coinsRemoved")
add("admittance-rej-topic-prefix", "admittance-rej-topic-prefix", "BadTopicPrefix",
    "BRC-22 §API Endpoint and Parameters",
    "topic name does not begin with tm_")

# --- BRC-24 (lookup services) ---
add("lookup-ok-service", "lookup-ok-service", "ok",
    "BRC-24 §API Endpoint and Parameters (ls_ prefix)",
    "service name ls_example passes the ls_ prefix rule")
add("lookup-rej-service-prefix", "lookup-rej-service-prefix", "BadLookupPrefix",
    "BRC-24 §API Endpoint and Parameters (ls_ prefix)",
    "service name does not begin with ls_; rejected")
add("lookup-rej-service-empty", "lookup-rej-service-empty", "BadLookupPrefix",
    "BRC-24 §API Endpoint and Parameters",
    "empty service name; rejected")
add("lookup-ok-output-list", "lookup-ok-output-list", "ok",
    "BRC-24 §Overlay Network Node Processing Steps (Lookup Answer)",
    "output-list answer: two outputs with beef magic ok, one carrying service context preserved")
add("lookup-rej-output-beef", "lookup-rej-output-beef", "BadBeef",
    "BRC-24 §Overlay Network Node Processing Steps (BEEF payloads)",
    "an answer output carries beef without the 0200beef magic")
add("lookup-ok-compact", "lookup-ok-compact", "ok",
    "BRC-24 §API Endpoint and Parameters (compact octet-stream alternative, typed records)",
    "compact answer: 2 outputs, per-output txid 32 bytes, shared beef magic ok, count matches")
add("lookup-rej-compact-txid", "lookup-rej-compact-txid", "CompactTxid",
    "BRC-24 §API Endpoint and Parameters (compact octet-stream alternative)",
    "compact entry txid field is 31 bytes")
add("lookup-rej-compact-count", "lookup-rej-compact-count", "CompactCount",
    "BRC-24 §API Endpoint and Parameters (compact octet-stream alternative)",
    "declared count 1 but two outputs present and the shared beef is otherwise valid")
add("lookup-port-lookup-execute-unavailable", "lookup-port-lookup-execute-unavailable", "unavailable",
    "BRC-24 §Lookup Services (execution is a host duty)",
    "the lookup-execution port is typed Unavailable")
add("admit-port-topic-admit-unavailable", "admit-port-topic-admit-unavailable", "unavailable",
    "BRC-64 §Changes to the BRC-22 Standard (topic admission is a host duty)",
    "the admittance port is typed Unavailable")
add("deliver-port-unavailable", "deliver-port-unavailable", "unavailable",
    "BRC-22 §Overlay Network Node Processing Steps (step 6, peer synchronization)",
    "the delivery port is typed Unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
