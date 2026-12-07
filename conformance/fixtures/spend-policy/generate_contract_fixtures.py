#!/usr/bin/env python3
"""
Regenerate the spend-policy contract corpus (bsv-plan-cat-spend-policy).

  conformance/fixtures/spend-policy/contract_fixtures.jsonl

Sources: BRC-177 §Label namespace (expiry mode forms, canonical base-10,
duration > 0), BRC-181 §5.2 (ordered first-failure-wins checks; normative
reason prefixes; escalate only at checks 4/5), BRC-204 §3.4-3.9 (allowance
record, expiresAt, permittedPayees, lifetime cap boundary).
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
        "expected": {"kind": "error" if expected_value.startswith(("reject", "denied", "Nosend")) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-177 (label forms) ---
add("nosend-seconds-ok", "nosend-seconds-ok", "ok",
    "BRC-177 §Label namespace (p nosend expiry seconds <duration>)",
    "p nosend expiry seconds 300 parses as ExpirySeconds{300}")
add("nosend-timestamp-ok", "nosend-timestamp-ok", "ok",
    "BRC-177 §Label namespace (p nosend expiry timestamp <unixSeconds>)",
    "p nosend expiry timestamp 1798761600 parses as ExpiryTimestamp")
add("nosend-blockheight-ok", "nosend-blockheight-ok", "ok",
    "BRC-177 §Label namespace (p nosend expiry blockheight <height>)",
    "p nosend expiry blockheight 1000000 parses as ExpiryBlockheight")
add("nosend-never-ok", "nosend-never-ok", "ok",
    "BRC-177 §Label namespace (p nosend expiry never)",
    "p nosend expiry never parses as ExpiryNever; never takes no value")
add("nosend-bad-prefix", "nosend-bad-prefix", "NosendMissingPrefix",
    "BRC-177 §Label namespace (a protected root carries exactly one expiry label; p nosend is the module id)",
    "q nosend expiry seconds 300 carries no reserved prefix; rejected before funding")
add("nosend-unknown-mode", "nosend-unknown-mode", "NosendUnknownMode",
    "BRC-177 §Label namespace (only the four expiry modes; unknown forms MUST be rejected)",
    "p nosend expiry lunar 300 is not one of seconds/timestamp/blockheight/never")
add("nosend-zero-duration", "nosend-zero-duration", "NosendZeroDuration",
    "BRC-177 §Label namespace (duration MUST be greater than zero)",
    "duration zero rejected; the action would never expire by activation")
add("nosend-leading-zero", "nosend-leading-zero", "NosendLeadingZero",
    "BRC-177 §Label namespace (canonical unsigned base-10 integers; no leading zero unless the value is zero)",
    "0300 carries a leading zero; rejected")
add("nosend-empty", "nosend-empty", "NosendEmptyValue",
    "BRC-177 §Label namespace (each form requires its value; empty value rejected)",
    "p nosend expiry seconds with trailing space and no value; rejected")
add("nosend-bad-digit", "nosend-bad-digit", "NosendBadDigit",
    "BRC-177 §Label namespace (values are digits only)",
    "30d0 carries a non-decimal byte; rejected")
add("nosend-too-large", "nosend-too-large", "NosendTooLongValue",
    "BRC-177 §Label namespace (values fit U64; the boundary accepts at most 18 digits)",
    "20-digit value; rejected (BRC-181 requires <= 2^53-1 anyway)")
add("nosend-never-with-value", "nosend-never-with-value", "NosendUnknownMode",
    "BRC-177 §Label namespace (never takes no numeric value)",
    "p nosend expiry never 300 carries a trailing value after never; rejected as an unknown mode")

# --- BRC-177 (decision over supplied now/height) ---
add("expiry-seconds-at-boundary", "expiry-seconds-at-boundary", "expired",
    "BRC-177 §Specification (expiry of a root; boundary semantics chosen fail-closed)",
    "activated_at=1000 duration=300 now=1300; expired exactly AT the deadline")
add("expiry-seconds-one-before", "expiry-seconds-one-before", "active",
    "BRC-177 §Specification",
    "now=1299; active one second before the deadline")
add("expiry-blockheight-boundary", "expiry-blockheight-boundary", "expired",
    "BRC-177 §Specification (blockheight mode; >= height expires)",
    "observed_height == 1000000; expired")
add("expiry-blockheight-before", "expiry-blockheight-before", "active",
    "BRC-177 §Specification",
    "observed_height == 999999; active")
add("expiry-never", "expiry-never", "active",
    "BRC-177 §Label namespace (never mode)",
    "never mode is permanently active (until the roots' release/spend/reclaim cycle)")

# --- BRC-181 (ordered enforcement pipeline over supplied data) ---
add("policy-allow-exact-budget", "policy-allow-exact-budget", "allow-auto:policy satisfied",
    "BRC-181 §5.2 check 9 (budget: spent_total + total > total_budget rejects)",
    "spent=0 budget=100000 total=100000; equality boundary passes")
add("policy-budget-over-by-one", "policy-budget-over-by-one", "reject:total budget exhausted",
    "BRC-181 §5.2 check 9",
    "spent=0 budget=100000 total=100001; over by one rejects")
add("policy-period-cap-exact", "policy-period-cap-exact", "allow-auto:policy satisfied",
    "BRC-181 §5.2 check 7 (period: period_spent + total > period_cap rejects)",
    "period_spent=3000 cap=5000 total=2000; exact boundary passes")
add("policy-period-cap-over", "policy-period-cap-over", "reject:over period cap",
    "BRC-181 §5.2 check 7",
    "total=2001; over by one rejects")
add("policy-per-tx-cap-reject", "policy-per-tx-cap-reject", "reject:over per-tx cap",
    "BRC-181 §5.2 check 4 (per-tx cap; escalate only if escalate_over_per_tx)",
    "total=1001 cap=1000, escalate_over_per_tx=false; rejects")
add("policy-per-tx-cap-escalate", "policy-per-tx-cap-escalate", "escalate:over per-tx cap",
    "BRC-181 §5.2 check 4",
    "same but escalate_over_per_tx=true; escalates")
add("policy-frozen", "policy-frozen", "reject:frozen: manual freeze",
    "BRC-181 §5.2 check 1 (frozen kills everything, first)",
    "ledger frozen with reason manual freeze; rejects before any other check")
add("policy-rate-limit", "policy-rate-limit", "reject:rate limit exceeded",
    "BRC-181 §5.2 check 8 (count of actions in rolling window >= rate_limit rejects)",
    "actions_in_window == 3 == rate_limit; at-limit boundary rejects (strictly greater allowed)")
add("policy-circuit-breaker-burst", "policy-circuit-breaker-burst", "reject:circuit breaker: burst",
    "BRC-181 §5.2 check 10 (burst breaker trips at > cb_burst_per_s)",
    "cb_burst_per_s=3 burst_count=3; inflight is 4 > 3; trips and latches")
add("policy-off-allowlist-escalate", "policy-off-allowlist-escalate", "escalate:off-allowlist destination(s)",
    "BRC-181 §5.2 check 5 (off-allowlist; escalate only if escalate_off_allowlist)",
    "off_allowlist=1, escalate_off_allowlist=true; escalates")

# --- BRC-204 (allowance record boundary) ---
add("allowance-exact-limit", "allowance-exact-limit", "allowance funds available",
    "BRC-204 §3 (allowance cap; exact-limit spend allowed)",
    "funding=12500 spent=3500 amount=9000; exact total-budget boundary is allowed")
add("allowance-insufficient", "allowance-insufficient", "insufficient allowance",
    "BRC-204 §3 (allowance cap bounds total loss)",
    "amount=9001 exceeds the remainder by 1; denied")
add("allowance-expired-at", "allowance-expired-at", "allowance expired",
    "BRC-204 §3.9 (expiresAt)",
    "now == expires_at; allowance is unusable at equality (fail-closed)")
add("allowance-id-short", "allowance-id-short", "invalid allowance id",
    "BRC-204 §3.1 (allowanceId at least 16 random bytes; base64-encoded)",
    "allowance_id of 8 bytes; rejected at the boundary")
add("allowance-payee-denied", "allowance-payee-denied", "payee not permitted",
    "BRC-204 §3.4 (permittedPayees is advisory; SHOULD refuse)",
    "payee not in permittedPayees; refused at the boundary")
add("allowance-swept", "allowance-swept", "allowance revoked",
    "BRC-204 §3.8 (sweep)",
    "record already swept; allowance is unusable")
add("port-payment-broadcast-unavailable", "port-payment-broadcast-unavailable", "unavailable",
    "BRC-204 §3.7/BRC-177 §Specification (broadcast is a host duty)",
    "the payment broadcast port is typed Unavailable")
add("policy-zero-period-window", "policy-zero-period-window", "reject:invalid policy: period window is zero",
    "BRC-181 §3.1/§5.2 (period_window_s MUST be >= 1; a zeroed window makes the axis unreachable)",
    "policy period_window_s = 0; rejected at the boundary before any allow path")
add("policy-zero-rate-window", "policy-zero-rate-window", "reject:invalid policy: rate window is zero",
    "BRC-181 §3.1/§5.2 (rate window MUST be >= 1; a zeroed rate axis makes the axis unreachable)",
    "explicit rate window = 0; rejected at the explicit entrypoint before evaluation")
add("policy-lower-boundary-1s", "policy-lower-boundary-1s", "allow-auto:policy satisfied",
    "BRC-181 §3.1 (period_window_s >= 1 and rate window >= 1; the smallest non-zero window is the positive lower boundary)",
    "both windows = 1; a policy at the positive lower boundary reaches ordinary evaluation")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
