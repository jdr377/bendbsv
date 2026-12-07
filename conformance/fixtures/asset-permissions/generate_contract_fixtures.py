#!/usr/bin/env python3
"""
Regenerate the asset-permissions contract corpus (bsv-plan-cat-asset-permissions).

  conformance/fixtures/asset-permissions/contract_fixtures.jsonl

Sources: BRC-165 §View scopes (close vocabulary: all|collection|app|creator|id),
§5 (approval events are supplied, per action), §Scopes (non-all require axis tag;
selector prefix `collection:` / `app:` / `creator:` / `id:`; prefix-exact).
Module registry recognition through the existing bsv-plan-cat-modules boundary.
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
        "expected": {"kind": "error" if expected_value.startswith(("denied",)) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

REG = "pinned BRC-123 §4 registry (Modulos.pinned_basket_registry())"

add("ap-view-all-approved", "ap-view-all-approved", "approved:approval-supplied",
    "BRC-165 §View (scope all; approval event settles this action)",
    "View over `all`; no axis tag required; supplied approval event matches -> approved")
add("ap-view-collection-approved", "ap-view-collection-approved", "approved:approval-supplied",
    "BRC-165 §View (collection scope; value rides collection: tags)",
    "coherent `collection:xyz` tag; supplied approval event matches -> approved")
add("ap-id-scope-approved", "ap-id-scope-approved", "approved:approval-supplied",
    "BRC-165 §Scopes (scope id; value rides id: tags)",
    "coherent `id:abc` tag; supplied approval event matches -> approved")
add("ap-spend-input-id-approved", "ap-spend-input-id-approved", "approved:approval-supplied",
    "BRC-165 §Spend (p 1sat input id <key>; per-action approval)",
    "spend ActionView/Spend{}; identity scope; supplied approval event matches -> approved")
add("ap-view-unknown-scope", "ap-view-unknown-scope", "denied:unknown-scope",
    "BRC-165 §Scopes (unknown scope tokens MUST be rejected)",
    "scope token not in the closed vocabulary; reject")
add("ap-view-mismatched-selector", "ap-view-mismatched-selector", "denied:mismatched-selector",
    "BRC-165 §Scope ceiling (a tag with a mismatched axis prefix MUST NOT authorise; mismatch)",
    "collection scope with only an `app:` tag; reject as mismatched selector")
add("ap-view-missing-selector", "ap-view-missing-selector", "denied:missing-selector",
    "BRC-165 §Scopes (non-all scopes require >= 1 matching axis tag)",
    "collection scope with no collection: tag; reject")
add("ap-view-approval-mismatch", "ap-view-approval-mismatch", "denied:approval-mismatch",
    "BRC-165 §Spend (approval settles exactly this action, scope and axis values)",
    "coherent tag but supplied event values differ from requested values; no approval")
add("ap-view-approval-missing", "ap-view-approval-missing", "denied:approval-missing",
    "BRC-165 §Spend (approval is per action and supplied, never inferred)",
    "coherent tag; no supplied approval event; reject")
add("ap-scheme-unregistered", "ap-scheme-unregistered", "denied:unregistered-scheme",
    "BRC-98/BRC-99 (wallets MUST reject unknown scheme IDs; recognition via registered module)",
    "supplied registry lacks scheme 1sat; reject at recognition boundary")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
