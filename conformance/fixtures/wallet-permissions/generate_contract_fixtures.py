#!/usr/bin/env python3
"""
Regenerate the wallet-permissions contract corpus (bsv-plan-wallet-permissions).

  conformance/fixtures/wallet-permissions/contract_fixtures.jsonl

Sources: BRC-43 (security levels 0/1/2), BRC-73 (grouped-permission declaration
shape), BRC-98/BRC-99/BRC-111/BRC-123 (extension scheme namespaces, only the
basket registry is pinned), BRC-116 (grant state, revocation),
BRC-43 rule for level-2: per-counterparty grants required.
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
        "expected": {"kind": "error" if not expected_value.startswith("authorized:") else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-43 rules ---
add("wp-level0-open", "wp-level0-open", "authorized:security-level-0",
    "BRC-43 §Rules level 0 (no permissions required, always allowed)",
    "level 0 protocol 'Hello World'; no grant supplied; allowed")
add("wp-level1-grant", "wp-level1-grant", "authorized:grant-matched",
    "BRC-43 §Rules level 1 (any counterparty; grant required per app)",
    "level 1 'Convo'; matching originator grant; authorized")
add("wp-level1-no-grant", "wp-level1-no-grant", "prompt-required:no matching grant",
    "BRC-43 §Rules level 1 (grant required per app)",
    "level 1 'Convo'; no grants; prompt requested")
add("wp-level2-counterparty-match-grant", "wp-level2-counterparty-match-grant", "authorized:grant-matched",
    "BRC-43 §Rules level 2 / BRC-116 (originator + counterparty grant required)",
    "level 2 'Convo'; originator grant naming the exact counterparty; authorized")
add("wp-counterparty-mismatch", "wp-counterparty-mismatch", "prompt-required:no matching grant",
    "BRC-43 §Rules level 2 (grants are counterparty-specific)",
    "level 2 'Convo'; grant for self only; mismatched counterparty; prompt")
add("wp-origin-mismatch", "wp-origin-mismatch", "prompt-required:no matching grant",
    "BRC-116 (granting permission to one originator never extends to another)",
    "level 2 'Convo'; grant issued to a different originator; prompt")
add("wp-grant-revoked", "wp-grant-revoked", "prompt-required:no matching grant",
    "BRC-116 §4.1 (revocation MUST invalidate grants immediately)",
    "level 2 'Convo'; otherwise-perfect grant revoked by the host; prompt")

# --- Certificate scopes (BRC-52/BRC-116 + bsv-plan-cert-grant-field-scope repair) ---
add("wp-cert-subset-grant", "wp-cert-subset-grant", "authorized:grant-matched",
    "BRC-116 §4.4 (requested fields subset of granted set, bytewise, order-free)",
    "certificate request [1],[2] against granted [1],[2],[3]; authorized")
add("wp-cert-legacy-fieldless", "wp-cert-legacy-fieldless", "prompt-required:no matching grant",
    "BRC-116 §4.4 (legacy fieldless token cannot authorize a field-bearing request)",
    "field-bearing request against legacy CertificateToken; prompt")

# --- Spending (BRC-116) ---
add("wp-spend-within-grant", "wp-spend-within-grant", "authorized:grant-matched",
    "BRC-116 §Spending Permissions (amount compared in U64)",
    "1000-unit request under a 4000-unit spending grant; authorized")
add("wp-spend-over-grant", "wp-spend-over-grant", "prompt-required:no matching grant",
    "BRC-116 §Spending Permissions (amount compared in U64)",
    "5000-unit request exceeds the 4000-unit grant; prompt")

# --- Basket/unknown extension (BRC-123 registry; BRC-98/99 open namespaces) ---
add("wp-basket-unknown-scheme", "wp-basket-unknown-scheme", "unknown-extension:unknown extension",
    "BRC-123 §3.1 (unknown extension scheme IDs MUST be rejected; [a-z0-9]{2,30})",
    "basket 'p zztop x'; scheme id 'zztop' not in the pinned registry; unknown extension")
add("wp-protocol-unknown-extension", "wp-protocol-unknown-extension", "unknown-extension:unknown extension",
    "BRC-98 §Specification (scheme ID grammar [a-z0-9]{1,30}; 'ZZ' does not match)",
    "protocol name 'p ZZ none'; uppercase scheme; unknown extension")

# --- Approval events vs prompt requests (BRC-116) ---
add("wp-approval-event-approve", "wp-approval-event-approve", "authorized:approval-event",
    "BRC-116 (an explicit approved authorization event authorizes the exact request)",
    "no grant; matching approved approval event supplied by host; authorized")
add("wp-approval-event-deny", "wp-approval-event-deny", "denied:approval-denied",
    "BRC-116 (an explicit denial event refuses the exact request)",
    "no grant; matching denial event supplied by host; denied")

# --- Status methods are open; cross-family pairing rejected ---
add("wp-status-no-grant", "wp-status-no-grant", "authorized:status-method",
    "BRC-100 (status methods carry no permission family)",
    "GetVersion; no grant; allowed and distinct from a permission grant")
add("wp-method-op-mismatch", "wp-method-op-mismatch", "denied:method/op mismatch",
    "BRC-100 (each method family binds exactly one permission scope)",
    "ListOutputs (basket family) paired with a crypto operation; rejected")

# --- Originator binding for ApprovalEvent & exact originator equality (BRC-100 / BRC-116 §3.1) ---
add("wp-approval-event-origin-mismatch", "wp-approval-event-origin-mismatch", "prompt-required:no matching grant",
    "BRC-116 §3.1 @ 99ee33ea lines 66-67 (permissions and approvals are scoped per originator)",
    "Approved SpendOp event for other_originator does not authorize app_originator")
add("wp-approval-event-deny-origin-mismatch", "wp-approval-event-deny-origin-mismatch", "authorized:grant-matched",
    "BRC-116 §3.1 @ 99ee33ea lines 66-67 (denial event for another originator does not affect this originator)",
    "Denial event for other_originator ignored; app_originator's 4000-sat grant authorizes 1000-sat spend")
add("wp-originator-prefix-no-impersonation", "wp-originator-prefix-no-impersonation", "prompt-required:no matching grant",
    "BRC-116 §3.1 @ 99ee33ea lines 66-67 (originator comparison must be exact, never prefix)",
    "Approval event for 'ap' does not authorize 'app'")

# --- Multi-token extension names & extension registry enforcement (BRC-98 / BRC-99 / BRC-123) ---
add("wp-basket-multi-token-registered-grant", "wp-basket-multi-token-registered-grant", "authorized:grant-matched",
    "BRC-99 @ 99ee33ea lines 22, 48-49 + BRC-123 §4 (multi-token 'p <scheme> <payload>' parses cleanly and checks registry)",
    "Registered basket 'p color my gold token' with matching grant is authorized")
add("wp-basket-multi-token-registered-no-grant", "wp-basket-multi-token-registered-no-grant", "prompt-required:no matching grant",
    "BRC-99 @ 99ee33ea lines 22, 48-49 (registered extension still requires authorization grant)",
    "Registered basket 'p color my gold token' without grant requests prompt rather than unknown-extension")
add("wp-basket-missing-payload-reject", "wp-basket-missing-payload-reject", "unknown-extension:unknown extension",
    "BRC-99 @ 99ee33ea lines 22, 49 (space and payload MUST follow scheme ID)",
    "Basket 'p color' with no separating space or payload fails closed")
add("wp-basket-reserved-app-reject", "wp-basket-reserved-app-reject", "unknown-extension:unknown extension",
    "BRC-123 §4 + BRC-99 (ReservedScheme 'app' is not a registered module scheme)",
    "Basket 'p app item' rejected as unknown/unsupported extension")
add("wp-basket-prefix-collision-reject", "wp-basket-prefix-collision-reject", "unknown-extension:unknown extension",
    "BRC-99 @ 99ee33ea line 48 (exact scheme ID registry match; prefix collision rejected)",
    "Basket 'p colorx item' does not match registered scheme 'color'")
add("wp-protocol-unregistered-wellformed-reject", "wp-protocol-unregistered-wellformed-reject", "unknown-extension:unknown extension",
    "BRC-98 @ 99ee33ea lines 15, 48-49 (unregistered 'p <scheme> ...' rejected regardless of security level)",
    "Level 0 protocol 'p 222 my proto' with basket-only registry fails closed")
add("wp-protocol-registered-multi-token-grant", "wp-protocol-registered-multi-token-grant", "authorized:grant-matched",
    "BRC-98 @ 99ee33ea lines 22, 38, 49 (registered ProtocolScheme allows multi-token protocol authorization)",
    "Level 1 protocol 'p 222 my proto' with ProtocolScheme '222' registered and matching grant is authorized")
add("wp-protocol-cross-namespace-reject", "wp-protocol-cross-namespace-reject", "unknown-extension:unknown extension",
    "BRC-98 / BRC-99 namespace separation (BasketScheme registration never authorizes ProtocolScheme)",
    "Protocol 'p color my proto' rejected when 'color' is only registered in BasketScheme")

# --- Cumulative DSAP spending allowance accounting (BRC-116 §4.2) ---
cases.append({
    "id": "wp-dsap-cumulative-sequence",
    "capability": "wp-dsap-cumulative-sequence",
    "args": [],
    "expected": {"kind": "value", "value": "ok,ok,prompt,ok,prompt,spent=4000"},
    "source": {
        "oracle": "BRC-116 §4.2 @ 99ee33ea lines 542, 553 (cumulative monthly spend deducted against DSAP allowance; excess rejected without mutating ledger)",
        "note": "4000-sat allowance: 1500 (ok) + 2000 (ok) + 600 (prompt) + 500 (ok) + 1 (prompt) -> exact cumulative spent=4000",
    },
})
add("wp-dsap-other-originator-spend-isolated", "wp-dsap-other-originator-spend-isolated", "authorized:grant-matched",
    "BRC-116 §3.1, §4.2 @ 99ee33ea (cumulative spend ledger is isolated per originator)",
    "other_originator spent 4000; app_originator's own 4000 allowance still permits 3000")
add("wp-dsap-cumulative-overflow-reject", "wp-dsap-cumulative-overflow-reject", "prompt-required:no matching grant",
    "BRC-116 §4.2 + checked U64 arithmetic (prior_spent + requested uint64 overflow fails closed, never wraps)",
    "prior_spent = 2^64-1 + requested 1 overflows and cannot match max-U64 spending grant")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
