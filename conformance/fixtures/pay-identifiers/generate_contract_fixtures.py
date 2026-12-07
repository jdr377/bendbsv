#!/usr/bin/env python3
"""
Regenerate the pay-identifiers contract corpus (bsv-plan-cat-pay-identifiers).

  conformance/fixtures/pay-identifiers/contract_fixtures.jsonl

Sources: BRC-125 §Syntax (identity-key 66 lowercase hex, prefix 02/03;
sats=1*DIGIT, 0 means unspecified; unknown params ignored; percent-encoding
well-formedness) and BRC-235 §4 (handle), §5 (profile certificate), §6
(lookup query), §7 (reverse lookup), §8 (client verification).
The BRC-235 profile test vector (type, serial, subject/certifier key
025ad43a..., revocation outpoint zero, Alice's profile) is reproduced from
the pinned BRC text. Expected bytes never come from the implementation
under test. Self-contained; pure stdlib.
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
        "expected": {"kind": "error" if expected_value.startswith(("rejected",)) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

canon = "peerpay:020307452080baba84b28027a4f4152fd9d29bb4f9c966684f71e7f9427380f2a4"

add("peerpay-canonical", "peerpay-canonical", "ok:sats",
    "BRC-125 §Example (peerpay:<identity-key>?sats=12345 requests 12 345 sats)",
    "the canonical vector parses; sats=12345 present")
add("peerpay-no-sats", "peerpay-no-sats", "ok:unspecified",
    "BRC-125 §Example (amount omitted; wallet prompts the user)",
    "no sats param; amount unspecified")
add("peerpay-sats-zero", "peerpay-sats-zero", "ok:unspecified",
    "BRC-125 §Specification (sats MUST be non-negative; 0 is treated as unspecified)",
    "sats=0 maps to unspecified")
add("peerpay-extension-params", "peerpay-extension-params", "ok:sats",
    "BRC-125 §Specification (unknown query parameters MUST be ignored)",
    "unknown extension param ignored; sats=5 accepted")
add("peerpay-uppercase-key", "peerpay-uppercase-key", "rejected:identity-key",
    "BRC-125 §Specification (identity-key MUST be exactly 66 lowercase hexadecimal characters)",
    "uppercase hex identity key is rejected")
add("peerpay-bad-prefix", "peerpay-bad-prefix", "rejected:identity-key-prefix",
    "BRC-125 §Specification (33-byte DER-encoded compressed secp256k1 public key, prefix 02 or 03)",
    "prefix byte 04 is not a compressed key")
add("peerpay-bad-escaping", "peerpay-bad-escaping", "rejected:bad-escaping",
    "BRC-125 §Syntax (extension-param = token \"=\" *pchar; pchar is pct-encoded or unreserved)",
    "percent sign not followed by two HEXDIG is malformed")
add("peerpay-lone-percent", "peerpay-lone-percent", "rejected:bad-escaping",
    "BRC-125 §Syntax (percent-encoding is two HEXDIG characters)",
    "trailing lone percent in sats value is malformed")
add("peerpay-empty-query", "peerpay-empty-query", "rejected:empty-query",
    "BRC-125 §Syntax (query = param *( \"&\" param ); a bare '?' has no param)",
    "empty query section rejected")
add("peerpay-dup-sats", "peerpay-dup-sats", "rejected:duplicate-sats",
    "BRC-125 §Specification (sats is the payment amount; duplicates are ambiguous)",
    "duplicate sats params rejected (fail-closed; BRC-125 silent, recorded AMBIGUITY)")
add("peerpay-sats-overflow", "peerpay-sats-overflow", "rejected:sats-overflow",
    "BRC-125 §Specification (sats=1*DIGIT; BSV satoshi amounts fit in u64)",
    "20-digit sats value exceeds u64 and is rejected")
add("peerpay-sats-format", "peerpay-sats-format", "rejected:sats-format",
    "BRC-125 §Specification (sats=1*DIGIT)",
    "non-digit characters in sats value are rejected")
add("handle-ok", "handle-ok", "accepted",
    "BRC-235 §4 (handle: 1-32 of a-z0-9 . _ -, alphanumeric at each end)",
    "alice is a valid handle")
add("handle-bad", "handle-bad", "rejected:handle",
    "BRC-235 §4 (handle: alphanumeric at each end; lowercase per §1)",
    "Alice is not a valid handle")
add("profile-cert-ok", "profile-cert-ok", "accepted",
    "BRC-235 §5 rules 1-7 and §8 rules 2/3 (test vector, domain example.com)",
    "the pinned BRC-235 test vector passes every supplied-record check")
add("profile-cert-wrong-domain", "profile-cert-wrong-domain", "rejected:paymail-domain",
    "BRC-235 §8 rule 2 (fields.paymail ends with @<domain>, domain compared case-sensitively against the lowercase form)",
    "test vector for domain example.org is rejected")
add("profile-cert-tombstone", "profile-cert-tombstone", "rejected:tombstone",
    "BRC-235 §5 rule 6 / §8 rule 3 (released \"true\" is a tombstone; clients discard)",
    "released=true profile is discarded")
add("profile-cert-subject-mismatch", "profile-cert-subject-mismatch", "rejected:subject-certifier",
    "BRC-235 §5 rule 2 (subject MUST equal certifier, compared as public keys case-insensitively)",
    "subject and certifier differ; rejected")
add("profile-cert-bad-revocation", "profile-cert-bad-revocation", "rejected:revocation-outpoint",
    "BRC-235 §5 rule 4 (revocationOutpoint MUST be the zero outpoint)",
    "non-zero revocation outpoint is rejected")
add("profile-cert-bad-serial", "profile-cert-bad-serial", "rejected:serial",
    "BRC-235 §5 rule 5 (serialNumber MUST be 32 bytes in canonical base64)",
    "serialNumber that is not 32 bytes of canonical base64 is rejected")
add("profile-cert-bad-issued-at", "profile-cert-bad-issued-at", "rejected:issued-at",
    "BRC-235 §5 rule 6 (issuedAt MUST be an RFC 3339 timestamp)",
    "issuedAt that is not RFC 3339 shape is rejected")
add("reverse-ok", "reverse-ok", "accepted",
    "BRC-235 §8 rule 7 (subject MUST equal the queried key, hex case-insensitively)",
    "queried key equals the test vector key; accepted")
add("reverse-mismatch", "reverse-mismatch", "rejected:subject-mismatch",
    "BRC-235 §8 rule 7 (subject MUST equal the queried key)",
    "queried key differs from the profile subject; rejected")
add("paymail-exact-mismatch", "paymail-exact-mismatch", "rejected:paymail-exact",
    "BRC-235 §8 rule 6 (user typed a complete handle@domain; certificate must equal it exactly)",
    "complete paymail differs from the profile paymail; rejected")
add("query-ok", "query-ok", "ok:alice",
    "BRC-235 §6 (query is lowercased, trimmed, @domain suffix stripped; length 2..32)",
    "Alice@Example.com normalises to alice for example.com")
add("query-too-short", "query-too-short", "rejected:query-short",
    "BRC-235 §6 (one shorter than 2 characters after any @domain suffix is removed)",
    "a one-character query is rejected")
add("query-special-dots", "query-special-dots", "rejected:query-special",
    "BRC-235 §6 (a client MUST NOT send a query that is a path segment with special meaning, e.g. '.' or '..')",
    "'..' is rejected")
add("port-destination-resolution", "port-destination-resolution", "unavailable",
    "BRC-235 §3 (discovery via SRV + .well-known/bsvalias is a network adapter)",
    "destination resolution port reports unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|{}|{}\n'.format(c['id'], c['capability'], c['expected']['kind'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
