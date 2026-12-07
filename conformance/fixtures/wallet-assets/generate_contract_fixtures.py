#!/usr/bin/env python3
"""
Regenerate the wallet-assets contract corpus (bsv-plan-cat-wallet-assets).

  conformance/fixtures/wallet-assets/contract_fixtures.jsonl

Sources: BRC-214 §2 (closed registered profile table + capability fields),
BRC-209 minimal-resource profile (params {"version":1,...}, bound 1665
UTF-8 bytes for the 209 profile URL, 1000 otherwise; published example
records exactly 1665 bytes), BRC-213 coin profile bindings.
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
        "expected": {"kind": "error" if expected_value.startswith(("asset-malformed", "asset-unknown", "resource-malformed", "resource-limit")) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-214 §2 registered profile table ---
add("wa-profile-1sat-ok", "wa-profile-1sat-ok", "asset-ok:1sat",
    "BRC-214 §2 (registered profile 1sat; capability fields per §1)",
    "profile 1sat; scope per-action; bnt=false; registered table accepts")
add("wa-profile-bsv-ok", "wa-profile-bsv-ok", "asset-ok:bsv",
    "BRC-214 §2 (registered profile bsv; payment scope)",
    "profile bsv; scope payment; bnt=false; registered table accepts")
add("wa-profile-coin-ltc-ok", "wa-profile-coin-ltc-ok", "asset-ok:coin:ltc",
    "BRC-214 §2 (registered profile coin:ltc; payment scope per §2/§3)",
    "profile coin:ltc; scope payment; bnt=false; registered table accepts")
add("wa-profile-unknown", "wa-profile-unknown", "asset-unknown-profile",
    "BRC-214 (only the registered profiles after normalization are valid; unknown ids fail)",
    "profile id 'garage'; not registered; rejected")
add("wa-capability-bnt-mismatch", "wa-capability-bnt-mismatch", "asset-malformed:bnt flag does not match the registered table",
    "BRC-214 (BNT flag per profile; only bntft/bntnft carry bnt=true)",
    "1sat with bnt=true; registered bnt=false; rejected malformed")
add("wa-capability-scope-mismatch", "wa-capability-scope-mismatch", "asset-malformed:scope does not match the registered table",
    "BRC-214 §3 (only coin profiles share the payment budget; coin profile with per-action scope is not what was registered)",
    "coin:ltc with per-action; registered scope payment; rejected malformed")

# --- BRC-209 minimal-resource declaration records ---
add("wa-resource-209-ok", "wa-resource-209-ok", "resource-ok",
    "BRC-209 (params {\"version\":1,...}; instruction bound 1665 UTF-8 bytes under profile URL https://brc.dev/209)",
    "declaration: 209 URL, v1, non-empty declarationTx, assetId non-empty, 1665 bytes; accepted")
add("wa-resource-209-too-large", "wa-resource-209-too-large", "resource-limit",
    "BRC-209 §A.11 (a module receipt exceeding the aggregate bound is rejected before large allocation)",
    "1666 bytes instruction under the 209 profile; explicit resource-limit outcome")
add("wa-resource-params-version-2", "wa-resource-params-version-2", "resource-malformed:unsupported params version",
    "BRC-209 (descriptor uses version exactly 1; 2 is unsupported)",
    "params_version = 2; rejected as malformed")
add("wa-resource-default-url-missing", "wa-resource-default-url-missing", "resource-malformed:unknown profile url",
    "BRC-214 (only the profile URL(s) named by the profile are valid; unrecognized url is not a resource declaration for this module)",
    "profile_url is not https://brc.dev/209; rejected malformed")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
