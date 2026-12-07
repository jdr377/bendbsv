#!/usr/bin/env python3
"""
Regenerate the permissions decision contract corpus (bsv-plan-cat-permissions).

  conformance/fixtures/permissions/contract_fixtures.jsonl

Sources: BRC-73 §Specification (grouped permission shape), BRC-116 §3.4
(deterministic permission evaluation), §4.1 (protocol scope), §5.3-§5.6
(PACT: Requires specific Level 2 counterparty; counterparty permissions),
§6.2 (high-level flow), §7.3 (expiry), §4.4 (subset semantics).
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
        "expected": {"kind": "error" if expected_value.startswith(("denied",)) else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- Granted paths ---
add("prm-granted-admin", "prm-granted-admin", "granted:admin_originator",
    "BRC-116 §6.2 (admin originator is allowed)",
    "request from the admin originator returns Granted{admin_originator}")
add("prm-granted-token", "prm-granted-token", "granted:token_matched",
    "BRC-116 §3.4 (canonical permission state allows)",
    "valid, unexpired DPACP token for the originator+level+name+counterparty scope")
add("prm-granted-whitelisted", "prm-granted-whitelisted", "granted:whitelisted",
    "BRC-116 §5.7 (whitelist MAY allow without prompting)",
    "counterparty+protocol whitelisted for the requested L2 protocol")
add("prm-granted-policy-off", "prm-granted-policy-off", "granted:seeking_disabled",
    "BRC-116 §6.5 (policy MAY disable prompting for an operation category)",
    "wallet policy disables prompt seeking; explicit approval required elsewhere")
add("prm-granted-basket-token", "prm-granted-basket-token", "granted:token_matched",
    "BRC-116 §4.3 (basket tokens are binary per basket name)",
    "BasketRequest covered by a valid DBAP token; basket name exact match")
add("prm-granted-pact-all-matched", "prm-granted-pact-all-matched", "granted:token_matched",
    "BRC-116 §5.6 (PACT established when every protocol in the set is valid)",
    "every protocol in the supplied PACT set already holds a valid token for (originator, counterparty)")

# --- Denied paths ---
add("prm-denied-reserved-admin", "prm-denied-reserved-admin", "denied:admin_reserved",
    "BRC-116 §6.2 (non-admin originators MUST be denied admin-reserved names)",
    "non-admin originator requests protocol id [1, \"admin spend\"]")
add("prm-denied-reserved-prefix", "prm-denied-reserved-prefix", "denied:admin_reserved",
    "BRC-116 §6.2 (admin/'p ' prefixes denied for non-admin originator)",
    "basket request \"p color asset\" from a non-admin originator; denies without token lookup")
add("prm-denied-pact-deny", "prm-denied-pact-deny", "denied:counterparty_denied",
    "BRC-116 §5.6 (counterparty trust denied)",
    "supplied counterparty_policy = PactDeny; request is denied regardless of tokens")

# --- Prompt-needed paths ---
add("prm-prompt-pact-needed", "prm-prompt-pact-needed", "prompt-needed:pact_needed",
    "BRC-116 §5.6 (missing protocol in PACT set -> PACT prompt)",
    "L2 protocol present in the supplied pact_set without a token; PACT prompt required")
add("prm-prompt-individual", "prm-prompt-individual", "prompt-needed:individual",
    "BRC-116 §6.2 (material not in manifest coverage -> individual prompt)",
    "L2 protocol NOT in the supplied pact_set; fall through to an individual prompt")
add("prm-prompt-grouped-missing", "prm-prompt-grouped-missing", "prompt-needed:grouped",
    "BRC-116 §3.2/§6.3 (spending request matches a group only if a spendingAuthorization is declared)",
    "spending request with no DSAP token and no relief -> grouped prompt")
add("prm-prompt-basket-missing", "prm-prompt-basket-missing", "prompt-needed:grouped",
    "BRC-116 §4.3/§6.3",
    "basket request not covered by a DBAP token; prompt required")
add("prm-prompt-cert-missing", "prm-prompt-cert-missing", "prompt-needed:grouped",
    "BRC-116 §4.4/§3.2",
    "certificate request not covered by a DCAP token; grouped prompt required")
add("prm-cert-fields-subset-grant", "prm-cert-fields-subset-grant", "granted:token_matched",
    "BRC-116 §4.4 (scoped certificate grant: every requested field must occur in the granted set; subset rule)",
    "request [1],[2] against granted [1],[2],[3]; all requested fields are granted; grant")
add("prm-cert-fields-reordered-grant", "prm-cert-fields-reordered-grant", "granted:token_matched",
    "BRC-116 §4.4 (scoped certificate grant: granted-set order is irrelevant; set equivalence)",
    "request [1],[2] against granted [3],[2],[1]; order-independent acceptance")
add("prm-cert-fields-extra-field", "prm-cert-fields-extra-field", "prompt-needed:grouped",
    "BRC-116 §4.4 (extra requested field is not authorized by the token; prompt required, never granted)",
    "request [1],[2],[4] against granted [1],[2],[3]; absent field is not implied; not granted")
add("prm-cert-fields-wrong-verifier", "prm-cert-fields-wrong-verifier", "prompt-needed:grouped",
    "BRC-116 §4.4 (type and verifier must both match; substitution is not authorized)",
    "request verifier [2] vs granted token verifier [3]; verifier mismatch; not granted")
add("prm-cert-legacy-missing-scope", "prm-cert-legacy-missing-scope", "prompt-needed:grouped",
    "BRC-116 §4.4 (fieldless legacy token does not authorize a field-bearing request)",
    "legacy CertificateToken (type+verifier match, fields, no evidence); no grant")

# --- Token validity boundaries ---
add("prm-token-expired", "prm-token-expired", "prompt-needed:pact_needed",
    "BRC-116 §7.3 (expired token triggers renewal handling)",
    "expiry = 1000, now = 2000 (after expiry); expired token is invisible -> L2 in the PACT set must be re-requested")
add("prm-token-never-expiry", "prm-token-never-expiry", "granted:token_matched",
    "BRC-116 §7.3 (expiry == 0 never expires)",
    "expiry = 0 (never); treated as valid forever")
add("prm-token-expiry-equals-now", "prm-token-expiry-equals-now", "granted:token_matched",
    "BRC-116 §7.3 (expiry vs now boundary)",
    "expiry = 2000, now = 2000; the token is not expired (equal is not after)")
add("prm-token-wrong-originator", "prm-token-wrong-originator", "prompt-needed:pact_needed",
    "BRC-116 §3.1 (permissions are scoped to originator)",
    "token for a different originator does not count -> L2 in the PACT set must be re-requested")
add("prm-token-prefix-originator", "prm-token-prefix-originator", "prompt-needed:pact_needed",
    "BRC-116 §3.1 / bsv-8k0e (exact originator match; token for 'ap' must not authorize 'app')",
    "token whose originator is strict prefix 'ap' must not match request from originator 'app'")
add("prm-basket-prefix-token", "prm-basket-prefix-token", "prompt-needed:grouped",
    "BRC-116 §4.3 / bsv-8k0e (exact basket match; DBAP token for 'my-token' must not authorize 'my-tokens')",
    "basket token whose name is strict prefix 'my-token' must not match basket request 'my-tokens'")
add("prm-protocol-granted-level1", "prm-protocol-granted-level1", "prompt-needed:individual",
    "BRC-116 §4.1 (Level 1 = application-scoped, no counterparty)",
    "Level 1 protocol request with no token: individual prompt (no PACT applies)")

# --- Ports ---
add("prm-port-admin-basket-unavailable", "prm-port-admin-basket-unavailable", "unavailable",
    "BRC-116 §7.1 (admin basket writes are a host duty)",
    "the admin basket write port is typed Unavailable")
add("prm-port-manifest-unavailable", "prm-port-manifest-unavailable", "unavailable",
    "BRC-116 §3.2 (manifest fetch is a host duty)",
    "the manifest fetch port is typed Unavailable")
add("prm-port-pact-write-unavailable", "prm-port-pact-write-unavailable", "unavailable",
    "BRC-116 §5.6 (PACT creation is a host duty)",
    "the PACT write port is typed Unavailable")
add("prm-port-prompt-unavailable", "prm-port-prompt-unavailable", "unavailable",
    "BRC-116 §6.2 (UI approval is a host duty)",
    "the prompt port is typed Unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
