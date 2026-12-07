#!/usr/bin/env python3
"""
Regenerate the coin-canonical contract corpus (bsv-plan-coin-canonical).

  conformance/fixtures/coin-canonical/contract_fixtures.jsonl

Sources: BRC-221 §4.1 (canonical outpoint serialisation: txid internal
byte order, vout as unsigned 32-bit little-endian), §4.2 (canonical group
and member order), R12 (duplicate/conflict rejection — fail closed),
plus this bead's duplicate/conflict/overflow requirements.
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
        "expected": {"kind": kind, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("cc-permutation-a", "cc-permutation-a", "ok",
    "BRC-221 §4.2/R1 (the canonical order makes selection invariant under enumeration permutation)",
    "same 6-candidate set as permutation-b; identical candidate identities/groups; accepted")
add("cc-permutation-b", "cc-permutation-b", "ok",
    "BRC-221 §4.2/R1 (the canonical order makes selection invariant under enumeration permutation)",
    "reversed enumeration of the same set; identical identities/groups; accepted")
add("cc-duplicate-outpoint", "cc-duplicate-outpoint", "error:duplicate-outpoint",
    "BRC-221 R12 (an enumeration presenting one outpoint more than once is malformed; must reject or reduce)",
    "identical candidate twice; reject all copies fail-closed")
add("cc-conflicting-outpoint-sats", "cc-conflicting-outpoint-sats", "error:conflicting-outpoint",
    "BRC-221 §1 (outpoints are globally unique); this bead (an outpoint with different satoshis is conflicting)",
    "identical outpoint, different satoshis; rejected (conflicting, never coalesced)")
add("cc-conflicting-outpoint-key", "cc-conflicting-outpoint-key", "error:conflicting-outpoint",
    "BRC-221 §1 (outpoints are globally unique); this bead (an outpoint under two group keys is conflicting)",
    "identical outpoint, different group keys; rejected")
add("cc-bad-txid-length", "cc-bad-txid-length", "error:bad-txid-length",
    "BRC-221 §4.1 (txid is 32 bytes; vout is 4 bytes)",
    "31-byte txid; rejected at shape check")
add("cc-overflow", "cc-overflow", "error:overflow",
    "BRC-221 §4.2 (group totals in checked amounts); this bead (total must not wrap or saturate)",
    "0xffffffffffffffff + 1 anywhere saturates to overflow error")
add("cc-empty-set", "cc-empty-set", "ok",
    "BRC-221 §4.2 (an empty candidate set is well-formed and trivially canonical)",
    "empty set; accepted")

add("cc-brc221-six-spec", "cc-brc221-six-spec", "groups=04;settotal=d052000000000000;{key=4b33;min=020900971f1d8de12cc826be6cddbfc5daa49f5f9f4d7770608008a7b5c916b900000000;n=02;total=9411000000000000},{key=4b31;min=0b4b17ad1c04a695a5fabca7cadf8e1b2d2b980ac7a17d93954f260b50c85ef401000000;n=02;total=9411000000000000},{key=4b34;min=640597bc40cbca9b3014d9e1184070c73979cb50ed776da01a3f0ed12fd3d54c07000000;n=01;total=581b000000000000},{key=4b32;min=8d0b322962f4674f6761faf9a0f7fabe8e76f55792fb0d1848128dd5da3b019400000000;n=01;total=5014000000000000}",
    "BRC-221 §4.2/§7 (the published six-candidate vector): groups in ascending group-min-outpoint order; members in canonical outpoint order; all-or-nothing K1/K3 units; canonical serialised candidate format; totals 4500+4500+5200+7000=21200",
    "published candidate set, spec order: 4 groups (K3 echo/delta, K1 bravo/alpha, K4 foxtrot, K2 charlie); expected order (K3,K1,K4,K2) by group-min serialisation; identical under any permutation")
add("cc-brc221-six-reversed", "cc-brc221-six-reversed", "groups=04;settotal=d052000000000000;{key=4b33;min=020900971f1d8de12cc826be6cddbfc5daa49f5f9f4d7770608008a7b5c916b900000000;n=02;total=9411000000000000},{key=4b31;min=0b4b17ad1c04a695a5fabca7cadf8e1b2d2b980ac7a17d93954f260b50c85ef401000000;n=02;total=9411000000000000},{key=4b34;min=640597bc40cbca9b3014d9e1184070c73979cb50ed776da01a3f0ed12fd3d54c07000000;n=01;total=581b000000000000},{key=4b32;min=8d0b322962f4674f6761faf9a0f7fabe8e76f55792fb0d1848128dd5da3b019400000000;n=01;total=5014000000000000}",
    "BRC-221 §5 R1/R11 (a reversed enumeration is a valid permutation; the selection structure must be identical); §4.2 group order is a function of the set",
    "same set, reversed enumeration; groups, members, minima and totals must equal the published-space result")
add("cc-brc221-six-shifted", "cc-brc221-six-shifted", "groups=04;settotal=d052000000000000;{key=4b33;min=020900971f1d8de12cc826be6cddbfc5daa49f5f9f4d7770608008a7b5c916b900000000;n=02;total=9411000000000000},{key=4b31;min=0b4b17ad1c04a695a5fabca7cadf8e1b2d2b980ac7a17d93954f260b50c85ef401000000;n=02;total=9411000000000000},{key=4b34;min=640597bc40cbca9b3014d9e1184070c73979cb50ed776da01a3f0ed12fd3d54c07000000;n=01;total=581b000000000000},{key=4b32;min=8d0b322962f4674f6761faf9a0f7fabe8e76f55792fb0d1848128dd5da3b019400000000;n=01;total=5014000000000000}",
    "BRC-221 §5 R1/R11 (a shifted enumeration is a valid permutation); §4.2 order invariance over the set",
    "same set, shifted enumeration; groups, members, minima and totals identical")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
