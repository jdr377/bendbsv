#!/usr/bin/env python3
"""Regenerate the wallet-math contract corpus (bsv-plan-cat-wallet-math).

  conformance/fixtures/wallet-math/contract_fixtures.jsonl

Sources: BRC-206 (Rabin module), BRC-229 (ECPM module). Expected error
classes come from each spec's Errors section; success values are 'ok'.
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

add("rabin-ok", "rabin-ok", "ok",
    "BRC-206 §Scheme and method / §Errors (valid key request: method encrypt, operation key, bits 2048)",
    "plaintext empty for key; counterparty self; accepted")
add("rabin-sign-ok", "rabin-sign-ok", "ok",
    "BRC-206 §Scheme and method (valid sign request: method encrypt, operation sign, bits 4096, plaintext 3 bytes)",
    "accepted")
add("rabin-rej-method", "rabin-rej-method", "MethodMismatch",
    "BRC-206 §Scheme and method (valid scheme only through BRC-100 encrypt; every other method rejected)",
    "method getPublicKey under p rabin rejected")
add("rabin-rej-operation", "rabin-rej-operation", "BadOperation",
    "BRC-206 §Scheme and method (operation is exactly `key` or `sign`)",
    "operation roast is rejected")
add("rabin-rej-bits", "rabin-rej-bits", "BadBits",
    "BRC-206 §Scheme and method (bits is exactly 2048, 3072, or 4096)",
    "bits 1024 rejected")
add("rabin-rej-key-plaintext", "rabin-rej-key-plaintext", "BadPlaintext",
    "BRC-206 §Scheme and method (for `key`, plaintext MUST be empty; a non-empty one MUST be rejected)",
    "key request with non-empty plaintext rejected")
add("rabin-rej-privileged-no-reason", "rabin-rej-privileged-no-reason", "BadPrivilegedReason",
    "BRC-206 §Privileged keys (when privileged is true, privilegedReason MUST be present and 5-50 bytes)",
    "privileged request without reason rejected; ordinary grants and privileged grants MUST NOT satisfy one another")
add("rabin-rej-privileged-reason-short", "rabin-rej-privileged-reason-short", "BadPrivilegedReason",
    "BRC-206 §Privileged keys (privilegedReason MUST be 5 to 50 bytes)",
    "4-byte reason rejected")
add("ecpm-ok", "ecpm-ok", "ok",
    "BRC-229 §Scheme and method (valid apply request: method getPublicKey, operation apply, 33-byte SEC-1 point)",
    "counterparty self; accepted")
add("ecpm-remove-ok", "ecpm-remove-ok", "ok",
    "BRC-229 §Scheme and method (remove)",
    "accepted")
add("ecpm-rej-method", "ecpm-rej-method", "MethodMismatch",
    "BRC-229 §Scheme and method (valid scheme only through BRC-100 getPublicKey; others rejected)",
    "method encrypt under p ecpm rejected")
add("ecpm-rej-operation", "ecpm-rej-operation", "BadOperation",
    "BRC-229 §Scheme and method (operation is exactly `apply` or `remove`)",
    "operation roast is rejected")
add("ecpm-rej-point-width", "ecpm-rej-point-width", "BadPointWidth",
    "BRC-229 §Point validation (exactly 33 bytes)",
    "32-byte point rejected")
add("ecpm-rej-point-prefix", "ecpm-rej-point-prefix", "BadPointPrefix",
    "BRC-229 §Point validation (first byte is 02 or 03)",
    "04 prefix rejected")
add("ecpm-rej-point-x", "ecpm-rej-point-x", "BadPointXRange",
    "BRC-229 §Point validation (x-coordinate less than the secp256k1 field prime p; check BEFORE any reducing parser)",
    "all-ff x rejected")
add("ecpm-rej-nonresidue", "ecpm-rej-nonresidue", "BadPointEncoding",
    "BRC-229 Point validation and conformance vector 5", "02 followed by x=5 has no curve point")
add("ecpm-rej-nonbyte", "ecpm-rej-nonbyte", "BadPointEncoding",
    "BRC-229 Point validation", "decoded list ends in 256")
add("ecpm-rej-peer-nonresidue", "ecpm-rej-peer-nonresidue", "BadCounterparty",
    "BRC-229 Point validation", "x=5 as the counterparty")
add("rabin-rej-peer-nonresidue", "rabin-rej-peer-nonresidue", "BadCounterparty",
    "BRC-206 Counterparty validation", "x=5 as the counterparty")
add("rabin-rej-key-byte", "rabin-rej-key-byte", "BadKeyId",
    "BRC-206 Key ID and BRC-100 keyID", "one code unit outside the byte domain")
add("ecpm-rej-key-utf8", "ecpm-rej-key-utf8", "BadKeyId",
    "BRC-229 Key ID and BRC-100 keyID", "overlong NUL encoding")
add("rabin-rej-reason-byte", "rabin-rej-reason-byte", "BadPrivilegedReason",
    "BRC-206 Privileged keys", "five entries with one outside the byte domain")
add("ecpm-rej-identity-key", "ecpm-rej-identity-key", "BadCounterparty",
    "BRC-229 §Scheme and method (identityKey: true is prohibited)",
    "identityKey true rejected")
add("ecpm-rej-for-self", "ecpm-rej-for-self", "BadCounterparty",
    "BRC-229 §Scheme and method (forSelf MUST be absent or false)",
    "forSelf true rejected")
add("reserved-rabin-tag", "reserved-rabin-tag", "rejected",
    "BRC-206 §Baskets and labels (every basket or label beginning with `p rabin` MUST be rejected)",
    "module defers the basket middleware to the host; the reserved-tag predicate itself returns non-OK")
add("rabin-arithmetic-unavailable", "rabin-arithmetic-unavailable", "unavailable",
    "BRC-206 §Canonical seed derivation / §Key generation / §Signing (arithmetic backend not wired)",
    "port typed unavailable; introspection of operations MUST NOT silently pass")
add("ecpm-vector-apply", "ecpm-vector-apply", "023414ffa833cb89ab8cdd631998921d6a7b05b77931d0c50c80740324df6ce4f2",
    "Pinned BRC-229 vector 1", "compiled execute_ecpm")
add("ecpm-vector-remove", "ecpm-vector-remove", "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
    "Pinned BRC-229 vector 2", "compiled execute_ecpm")
add("ecpm-vector-a-then-b", "ecpm-vector-a-then-b", "035eebd9a281022ce46ea790bd460f6c6320b08a9e07b560b4da36480605c0580d",
    "Pinned BRC-229 vector 3", "compiled execute_ecpm")
add("ecpm-vector-b-then-a", "ecpm-vector-b-then-a", "035eebd9a281022ce46ea790bd460f6c6320b08a9e07b560b4da36480605c0580d",
    "Pinned BRC-229 vector 3", "compiled execute_ecpm")
add("ecpm-vector-explicit-peer", "ecpm-vector-explicit-peer", "032406ec05e51aac7d0dcb1c7f1f3143b37e6336440ab728a552d668f2e397b8a4",
    "Pinned BRC-229 vector 4", "compiled execute_ecpm")
add("ecpm-privileged-root", "ecpm-privileged-root", "02f18356ae6fd98dfab511276de1c2c2466a40ac759f633b2176a29677da62b9b2",
    "Pinned BRC-229 Privileged keys, root 3 selected by host; Node OpenSSL compressed point for (5*d_B mod n), published vector 3 scalar", "compiled execute_ecpm")
add("ecpm-privileged-no-root", "ecpm-privileged-no-root", "MissingDependency",
    "Pinned BRC-229 Privileged keys, missing authorization", "compiled execute_ecpm")
add("ecpm-privileged-wrong-label", "ecpm-privileged-wrong-label", "MissingDependency",
    "Pinned BRC-229 Privileged keys, ordinary grant", "compiled execute_ecpm")
add("ecpm-ordinary-wrong-label", "ecpm-ordinary-wrong-label", "MissingDependency",
    "Pinned BRC-229 Privileged keys, privileged grant", "compiled execute_ecpm")
add("ecpm-rej-level", "ecpm-rej-level", "BadSecurityLevel",
    "BRC-229 Scheme and method, BRC-43 security levels", "outer security level 3")
add("ecpm-zero-root", "ecpm-zero-root", "Invalid",
    "Pinned BRC-229 Canonical scalar derivation, invalid root", "compiled execute_ecpm")
add("ecpm-arithmetic-available", "ecpm-arithmetic-available", "available",
    "BRC-229 Operation", "the pure apply and remove implementation is present")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
