#!/usr/bin/env python3
"""Regenerate the substrates contract corpus (bsv-plan-cat-substrates).

  conformance/fixtures/substrates/contract_fixtures.jsonl

Sources: BRC-5 (HTTP substrate), BRC-6 (XDM substrate), BRC-7 (window CWI),
BRC-56 (unified messaging layer). Expected values pinned per clause.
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

# BRC-5 HTTP substrate: POST /<BRC-100 methodName>, framing per substrate.
add("sub-http-binary-route", "sub-http-binary-route", "valid",
    "BRC-5 § Specification (substrate 1: binary wallet wire, octet-stream, POST /createAction)",
    "published route from the BRC-5 standard table")
add("sub-http-json-route", "sub-http-json-route", "valid",
    "BRC-5 § Specification (substrate 2: JSON wallet API, application/json, POST /createAction)",
    "published route from the BRC-5 standard table")
add("sub-http-unknown-route", "sub-http-unknown-route", "invalid:route",
    "BRC-5 § Specification (routes are method names exactly; no others exist)",
    "unknown route name fails the pinned 29-name table")
add("sub-http-versioned-route", "sub-http-versioned-route", "invalid:route",
    "BRC-5 § Status Note (no /v1 prefix; deprecated historical table)",
    "/v1/createAction is rejected; no /v1 prefix is used by the current substrates")
add("sub-http-wrong-content-type", "sub-http-wrong-content-type", "invalid:content-type",
    "BRC-5 § Specification (binary substrate uses application/octet-stream only)",
    "binary substrate with JSON content type is rejected")
add("sub-http-not-post", "sub-http-not-post", "invalid:method",
    "BRC-5 § Specification (every row of the route table: POST)",
    "GET on /createAction is rejected")
add("sub-http-origin-present", "sub-http-origin-present", "valid",
    "BRC-5 § Specification (Originator conveyed via the Origin header when available; origin present is well-formed)",
    "binary substrate request with present Origin header is valid")

# BRC-6 XDM envelopes: correlation id, isInvocation drain, isTrusted gate.
add("sub-xdm-invocation-valid", "sub-xdm-invocation-valid", "valid",
    "BRC-6 § Specification (all messages carry type 'CWI'; an outgoing message sets isInvocation true)",
    "well-formed outgoing invocation; id non-empty; call in the pinned table")
add("sub-xdm-invoke-legacy-call", "sub-xdm-invoke-legacy-call", "invalid",
    "BRC-6 § Status Note (legacy call values such as createCertificate deprecated; current method names required)",
    "historical alias call name rejected")
add("sub-xdm-binding-ok", "sub-xdm-binding-ok", "ok",
    "BRC-6 § Application Message Processing (drop events where type != CWI, echo of isInvocation, mismatched id; otherwise result usable)",
    "matching response: type CWI, not invocation, trusted, id matches, result present")
add("sub-xdm-binding-id-mismatch", "sub-xdm-binding-id-mismatch", "id-mismatch",
    "BRC-6 § Application Message Processing (drop events whose id does not match the generated message id)",
    "response with different id is rejected")
add("sub-xdm-binding-echo", "sub-xdm-binding-echo", "echo",
    "BRC-6 § Application Message Processing (drop events carrying the isInvocation flag)",
    "response with isInvocation true is treated as an echo and dropped")
add("sub-xdm-binding-type-wrong", "sub-xdm-binding-type-wrong", "wrong-type",
    "BRC-6 § Application Message Processing (drop events where type != CWI)",
    "response with wrong type is rejected")
add("sub-xdm-binding-untrusted", "sub-xdm-binding-untrusted", "untrusted",
    "BRC-6 § Application Message Processing (drop events where isTrusted is not true)",
    "untrusted response is rejected")
add("sub-xdm-binding-exclusive", "sub-xdm-binding-exclusive", "exclusive",
    "BRC-6 § Wallet Message Receipt, Processing and Response (response carries result or an error, never both)",
    "response with both an error record and result is malformed")

# BRC-7 window CWI: current BRC-100-named functions.
add("sub-window-function-known", "sub-window-function-known", "valid",
    "BRC-7 § Standard CWI Functions (current set: BRC-100 method names)",
    "getPublicKey is a published current method")
add("sub-window-legacy-alias", "sub-window-legacy-alias", "invalid",
    "BRC-7 § Status Note (createCertificate deprecated for new implementations)",
    "historical alias window function name rejected")

# BRC-56 JSON error form: shared shape of HMAC/Public Key/Certificate List errors.
add("sub-error-form-ok", "sub-error-form-ok", "ok",
    "BRC-56 § HMAC Error (example JSON: status error + code ERR_PERMISSION_DENIED + human-readable description)",
    "well-formed shared error form")
add("sub-error-form-missing-description", "sub-error-form-missing-description", "invalid:description",
    "BRC-56 § HMAC Error (all errors must have a human-readable description field)",
    "empty description is rejected")
add("sub-error-form-bad-status", "sub-error-form-bad-status", "invalid:status",
    "BRC-56 § HMAC Error (status should always be the string 'error')",
    "status other than 'error' is rejected")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
