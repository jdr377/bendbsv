#!/usr/bin/env python3
"""
Regenerate the overlay-sync contract corpus (bsv-plan-cat-overlay-sync).

  conformance/fixtures/overlay-sync/contract_fixtures.jsonl

Sources: BRC-88 (SHIP/SLAP token formats and validation/admission notes),
BRC-136 (TBA record and its defined binary encoding; display vs internal
byte order for hashes; admitted_count varint; TAC definition).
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
        "expected": {"kind": "error" if expected_value not in ("ok", "unavailable", "match", "mismatch", "roundtrip-ok") else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-136 (Topic Block Anchor; binary encoding) ---
add("tba-ok-roundtrip", "tba-ok-roundtrip", "ok",
    "BRC-136 §Topic Block Anchor — Wire Format (binary)",
    "topic 'tm_basm_test', height 850000, internal-order 32B block hash and BASM root (asymmetric byte sequences), admitted_count 47; encode then decode must agree")
add("tba-rej-truncated", "tba-rej-truncated", "Truncated",
    "BRC-136 §Topic Block Anchor — Wire Format (binary)",
    "encoded TBA truncated by 5 bytes; decode must reject as Truncated")
add("tba-rej-empty-topic", "tba-rej-empty-topic", "TopicEncoding",
    "BRC-136 §Topic Block Anchor — Wire Format (binary)",
    "topic length zero violates the wire format's mandatory nonempty topic presence; rejected as TopicEncoding")
add("tba-rej-hash-length", "tba-rej-hash-length", "HashLength",
    "BRC-136 §Topic Block Anchor — Wire Format (binary)",
    "encode with block_hash of 31 bytes; rejected as HashLength")
add("tba-rej-basm-length", "tba-rej-basm-length", "HashLength",
    "BRC-136 §Topic Block Anchor — Wire Format (binary)",
    "encode with basm_root of 31 bytes; rejected as HashLength")
add("tba-mismatch-root", "tba-mismatch-root", "mismatch",
    "BRC-136 §Topic Block Anchor (TBA equality is over all fields)",
    "two TBAs identical except basm_root byte 0; tba_matches must report mismatch")
add("tba-mismatch-height", "tba-mismatch-height", "mismatch",
    "BRC-136 §Topic Block Anchor (TBA equality is over all fields)",
    "two TBAs identical except block_height by 1; tba_matches must report mismatch")
add("tba-match-ok", "tba-match-ok", "match",
    "BRC-136 §Topic Block Anchor (TBA equality is over all fields)",
    "two identical TBAs; tba_matches must report match")
add("tba-display-roundtrip", "tba-display-roundtrip", "roundtrip-ok",
    "BRC-136 §Status Note / §Topic Block Anchor — Wire Format (internal byte order)",
    "internal -> display -> internal order restoration with asymmetric hashes (byte (i*3+1) & 0xff differs per position)")

# --- BRC-88 (SHIP/SLAP) ---
add("ship-token-ok", "ship-token-ok", "ok",
    "BRC-88 §SHIP Token Format / §Key Responsibilities",
    "SHIP token: 33-byte compressed identity key, https host, tm_ topic")
add("ship-token-rej-identity", "ship-token-rej-identity", "IdentityKeyLength",
    "BRC-88 §SHIP Token Format (Field 2 identity key)",
    "identity key field is 31 bytes")
add("ship-token-rej-topic-prefix", "ship-token-rej-topic-prefix", "TopicPrefix",
    "BRC-88 §SHIP Token Format (Field 4, tm_ expectation)",
    "topic does not begin with tm_")
add("ship-token-http-local-ok", "ship-token-http-local-ok", "ok",
    "BRC-88 §Status Note (HTTPS production; HTTP local development)",
    "http://localhost:8080 accepted for local development")
add("ship-token-rej-scheme", "ship-token-rej-scheme", "HostUrlRule",
    "BRC-88 §Status Note (HTTPS production; HTTP local development)",
    "http://non-local-host is not an allowed scheme for a production token")
add("ship-token-rej-scheme-ftp", "ship-token-rej-scheme-ftp", "HostUrlRule",
    "BRC-88 §Status Note",
    "ftp://example.overlay.com is not an allowed scheme at all")
add("slap-token-ok", "slap-token-ok", "ok",
    "BRC-88 §SLAP Token Format",
    "SLAP token: 33-byte compressed identity key, https host, ls_ service")
add("slap-token-rej-service-prefix", "slap-token-rej-service-prefix", "ServicePrefix",
    "BRC-88 §SLAP Token Format (Field 4, ls_ expectation)",
    "service does not begin with ls_")
add("slap-token-rej-identity", "slap-token-rej-identity", "IdentityKeyLength",
    "BRC-88 §SLAP Token Format (Field 2 identity key)",
    "identity key field is 30 bytes")
add("slap-token-rej-host-empty", "slap-token-rej-host-empty", "HostUrlRule",
    "BRC-88 §SLAP Token Format (Field 3, host base URL)",
    "host base URL empty; violates the HTTPS/local rule")

# --- BRC-136 frontier records (TIP_ANCHOR) ---
add("frontier-tip-anchor-ok", "frontier-tip-anchor-ok", "ok",
    "BRC-136 §Reconciliation Protocol (TIP_ANCHOR_RESPONSE)",
    "tip anchor response: topic tm_basm_test, tip height 850000, TAC 32 bytes")
add("frontier-tip-anchor-rej-tac", "frontier-tip-anchor-rej-tac", "HashLength",
    "BRC-136 §Reconciliation Protocol (TIP_ANCHOR_RESPONSE)",
    "TAC field is 31 bytes")
add("frontier-tip-anchor-rej-topic", "frontier-tip-anchor-rej-topic", "TopicEncoding",
    "BRC-136 §Reconciliation Protocol (TIP_ANCHOR_RESPONSE)",
    "topic bytes fail the UTF-8/nonempty rule")
add("advertiser-state-ok", "advertiser-state-ok", "ok",
    "BRC-88 §Key Responsibilities (Advertiser)",
    "node-local AdvertiserState: 32B txid_ref, https host, generation 0; local state is never encoded")
add("advertiser-state-rej-txid", "advertiser-state-rej-txid", "HashLength",
    "BRC-88 §Key Responsibilities (Advertiser)",
    "txid_ref field is 31 bytes")
add("port-token-admit-available", "port-token-admit-available", "available",
    "BRC-88 §Token Validation and Admission (verify locking-key linkage and the field signature)",
    "owner self verification and explicit public SDK verification are available")
add("port-sparse-tree-available", "port-sparse-tree-available", "available",
    "BRC-136 §Construction of the BASM Root",
    "Bend computes the ordered BASM root and admitted count")
add("port-reconcile-unavailable", "port-reconcile-unavailable", "unavailable",
    "BRC-136 §Reconciliation Protocol (the six-message loop is a later task)",
    "the reconciliation-driver port is typed Unavailable")
add("port-anchor-verify-available", "port-anchor-verify-available", "available",
    "BRC-136 §Security Considerations",
    "Bend checks anchor evidence against the supplied selected chain view")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
