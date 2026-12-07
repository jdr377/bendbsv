#!/usr/bin/env python3
"""Regenerate the linkage contract corpus (bsv-plan-cat-linkage).

  conformance/fixtures/linkage/contract_fixtures.jsonl

Sources: BRC-72 (transport records), BRC-97 (proof-type envelope), BRC-69
(claim kinds), BRC-94 (Schnorr verification behind the typed port).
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
        "expected": {"kind": "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("linkage-cp-ok", "linkage-cp-ok", "ok",
    "BRC-72 §Counterparty Revelation Payload (valid `counterparty-revelation` record bound to a Method-1 claim)",
    "prover/verifier/counterparty and the record binding match; accepted")
add("linkage-cp-self-linkage", "linkage-cp-self-linkage", "SelfLinkage",
    "BRC-69 §Method 1 (revelation must never be used where the counterparty is the user themself)",
    "claim whose counterparty is the prover is rejected before any record check")
add("linkage-cp-kind-mismatch", "linkage-cp-kind-mismatch", "KindMismatch",
    "BRC-72 §Specific Revelation Payload + BRC-69 (a counterparty-revelation record cannot satisfy a Method-2 claim binding)",
    "record type vs claim kind mismatch rejected")
add("linkage-cp-encrypted-empty", "linkage-cp-encrypted-empty", "BadProofPayload",
    "BRC-72 §Payload Fields (`encryptedLinkage` MUST carry the payload; an empty field is malformed)",
    "counterparty record with empty encrypted linkage rejected")
add("linkage-spc-ok", "linkage-spc-ok", "ok",
    "BRC-72 §Specific Revelation Payload + BRC-97 §Proof Formats (proof-type 0, empty payload)",
    "valid specific-revelation record bound to a Method-2 claim with proof-type 0; accepted")
add("linkage-spc-counterparty-mismatch", "linkage-spc-counterparty-mismatch", "CounterpartyContext",
    "BRC-72 §Payload Fields (counterparty field carried in the record)",
    "record counterparty differs from the claim; proof-type 0 envelope still present; binding rejected")
add("linkage-spc-wrong-security-level", "linkage-spc-wrong-security-level", "SecurityLevelContext",
    "BRC-72 §Specific Revelation Payload (protocolID = [security level, protocol] — the security level must match the claim)",
    "security level 1 vs claim level 2 rejected; ordinary vs privileged exclusions still apply")
add("linkage-spc-wrong-protocol", "linkage-spc-wrong-protocol", "ProtocolContext",
    "BRC-72 §Specific Revelation Payload (protocolID carries the disclosed linkage's protocol)",
    "record protocol `loans` vs claim `social` rejected")
add("linkage-spc-wrong-key-id", "linkage-spc-wrong-key-id", "KeyIdContext",
    "BRC-72 §Specific Revelation Payload (keyID is the disclosed linkage's key ID)",
    "record key ID `9` vs claim `4` rejected")
add("linkage-spc-proof-type-unsupported", "linkage-spc-proof-type-unsupported", "UnsupportedProofType",
    "BRC-97 §Proof-Type Enumeration (proof-types 1..255 reserved; none is published; 0 = no proof)",
    "proof-type 1 returns the typed unsupported-type result; no silent trust decision")
add("linkage-spc-proof-payload", "linkage-spc-proof-payload", "BadProofPayload",
    "BRC-97 §Proof-Type Zero (when Proof-Type is zero, the Proof payload is empty)",
    "proof-type 0 with a non-empty payload is malformed; rejected")
add("schnorr-verify-available", "schnorr-verify-available", "available",
    "BRC-94 §Verifier Side (verification of z*G = R + eA and z*B = S' + eS — curve arithmetic behind the typed port)",
    "the catalog routes checked transcripts to the delivered DLEQ verifier")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
