#!/usr/bin/env python3
"""
Regenerate the wallet features contract corpus (bsv-plan-cat-features).

  conformance/fixtures/features/contract_fixtures.jsonl

Sources: BRC-179 (capability id grammar, tier set, default-exposure rule),
BRC-205 (extensible getVersion string grammar: base bytes, keys, values,
section bounds), BRC-184 (registry record shape), BRC-212 (brc212 compact
feature flags; alphabet and flag semantics).
Expected bytes never come from the implementation under test.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note, kind='error'):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": kind, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-179 ---
add("ft-capability-valid", "ft-capability-valid", "capability-valid",
    "BRC-179 §3/§4 (capability id grammar product.surface.method; printable ASCII)",
    "wallet.agent-mcp.getPublicKey; well-formed record; accepted", kind="value")
add("ft-capability-interior-dot", "ft-capability-interior-dot", "capability-malformed:id-has-interior-dot",
    "BRC-179 §4 (components MUST NOT contain '.'; ids are re-parseable)",
    "product component 'wal.let'; contains interior dot; rejected")
add("ft-capability-nonprintable-id", "ft-capability-nonprintable-id", "capability-malformed:id-not-printable-ascii",
    "BRC-179 §4 (every component of the id MUST be printable ASCII U+0020..U+007E)",
    "byte 7 in method component; rejected")
add("ft-capability-empty-component", "ft-capability-empty-component", "capability-malformed:empty-component",
    "BRC-179 §3 (each of product/surface/method is required; empty rejected)",
    "method empty; rejected")
add("ft-domain-schema-ok", "ft-domain-schema-ok", "schema-ok",
    "BRC-179 §2 (manifest schema must be byte-equal to bsv-capability-manifest/v1)",
    "schema string byte-equal; accepted", kind="value")
add("ft-domain-schema-mismatch", "ft-domain-schema-mismatch", "schema-malformed",
    "BRC-179 §2 (a manifest whose schema is not byte-equal MUST be rejected)",
    "schema string other/v1; rejected")

# --- BRC-205 ---
add("ft-version-ok", "ft-version-ok", "version-ok",
    "BRC-205 §1 (base vendor-major.minor.patch, 7-30 ASCII bytes; full string <= 2048)",
    "'example-1.2.3'; well-formed; accepted", kind="value")
add("ft-version-base-too-long", "ft-version-base-too-long", "version-malformed:base-shape",
    "BRC-205 §1 (base must be 7-30 ASCII bytes)",
    "31-byte base 'a(a repeated 31x)-1.0.0'; rejected")
add("ft-version-empty-vendor", "ft-version-empty-vendor", "version-malformed:base-shape",
    "BRC-205 §1 (base consists of a nonempty vendor and a three-part version)",
    "vendor component empty before the '-'; rejected")
add("ft-version-leading-zero", "ft-version-leading-zero", "version-malformed:base-shape",
    "BRC-205 §1 (SemVer without leading zeroes)",
    "'a-01.0.0'; minor part has leading zero; rejected")
add("ft-version-tail-bad-part", "ft-version-tail-bad-part", "version-malformed:base-shape",
    "BRC-205 §1 (three nonnegative integer parts without leading zeroes)",
    "'a-1.02.3'; middle part with leading zero; rejected")

# --- BRC-212 ---
add("ft-flag-set", "ft-flag-set", "flag-set",
    "BRC-212 §2 (base64url digit alphabet, little-endian six-bit digits)",
    "'P'; flag 0...3 asserted (P = 15); accepted", kind="value")
add("ft-flag-clear", "ft-flag-clear", "flag-clear",
    "BRC-212 §2/§3 (clear flag MUST NOT be treated as proof of non-support; A=0 clears all)",
    "'A'; no flags set for idx 0; accepted", kind="value")
add("ft-flag-invalid", "ft-flag-invalid", "flag-invalid",
    "BRC-212 §2 (chars outside the base64url digit alphabet invalidate the attribute)",
    "'+'; outside the alphabet; rejected")

# --- BRC-184 ---
add("ft-registry-valid", "ft-registry-valid", "registry-ok",
    "BRC-184 §2 (record carries kind, lookup identity and publisher)",
    "protomap record with identity + publisher; accepted", kind="value")
add("ft-registry-empty-identity", "ft-registry-empty-identity", "registry-malformed:empty identity",
    "BRC-184 §2 (identity of lookup bytes MUST be nonempty)",
    "empty identity; rejected")
add("ft-registry-empty-publisher", "ft-registry-empty-publisher", "registry-malformed:empty publisher",
    "BRC-184 §2 (publisher attribution MUST be nonempty)",
    "empty publisher; rejected")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
