#!/usr/bin/env python3
"""
Regenerate the modules registry contract corpus (bsv-plan-cat-modules).

  conformance/fixtures/modules/contract_fixtures.jsonl

Sources: BRC-98 (BRC-98: P Protocols), BRC-99 (BRC-99: P Baskets),
BRC-111 (BRC-111: P Labels), BRC-123 §3.1 (scheme ID rules), §4 (registry table).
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
        "expected": {"kind": "error" if expected_value not in ("ok", "unavailable", "registered", "reserved", "unknown-scheme") else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-98 (protocol schemes) ---
add("protocol-ok-registered", "protocol-ok-registered", "ok",
    "BRC-98 §Reserved Structure (p <scheme> <rest> parsing)",
    "structured protocol ID p 11 invoice; parse passes with NO wire semantics evaluated here")
add("protocol-rej-prefix", "protocol-rej-prefix", "MissingPrefix",
    "BRC-98 §Specification",
    "leading token is 'q ' not 'p '; the reserved prefix is absent")
add("protocol-rej-empty-scheme", "protocol-rej-empty-scheme", "EmptyScheme",
    "BRC-98 §Reserved Structure (p <scheme ID> <rest>)",
    "bare 'p ' followed directly by the payload with no scheme ID")
add("protocol-rej-bad-char", "protocol-rej-bad-char", "SchemeBadChar",
    "BRC-98 §Specification (scheme ID cannot contain spaces; the BRC gives no charset, boundary applies [a-z0-9])",
    "scheme ID contains 'X' (uppercase); rejected")
add("protocol-rej-too-long", "protocol-rej-too-long", "SchemeTooLong",
    "BRC-98 §Specification",
    "scheme ID is 31 bytes (bound 30)")
add("protocol-rej-empty-payload", "protocol-rej-empty-payload", "EmptyPayload",
    "BRC-98 §Reserved Structure (a space must separate the scheme ID from the rest)",
    "the closing token after the scheme ID is absent")
add("protocol-rej-double-space", "protocol-rej-double-space", "EmptyScheme",
    "BRC-98 §Reserved Structure (p <scheme ID> <rest>)",
    "double space after 'p'; the scheme token is blank; boundary reports EmptyScheme")
add("protocol-port-ref-lookup-unavailable", "protocol-port-ref-lookup-unavailable", "unavailable",
    "BRC-123 §5 (registry lookup is a host duty)",
    "the remote registry lookup port is typed Unavailable")

# --- BRC-99 / BRC-123 (basket schemes) ---
add("basket-ok-registered-color", "basket-ok-registered-color", "registered",
    "BRC-123 §4 (color, category 1 Asset, BRC-207)",
    "basket ID p color asset; scheme color is registered")
add("basket-ok-registered-1sat", "basket-ok-registered-1sat", "registered",
    "BRC-123 §4 (1sat, category 1 Asset, BRC-165)",
    "p 1sat collection; the 3-char scheme id is registered")
add("basket-ok-reserved-app", "basket-ok-reserved-app", "reserved",
    "BRC-123 §4 (app, category 3 Reserved)",
    "p app <rest>; reserved scheme id; the app scheme is future-defined")
add("basket-rej-unknown", "basket-rej-unknown", "unknown-scheme",
    "BRC-123 §5 (no module registered -> reject)",
    "p colorledger <rest>; no registry entry; rejected per BRC-99 rule")
add("basket-rej-prefix-colorx", "basket-rej-prefix-colorx", "unknown-scheme",
    "BRC-123 §5 / bsv-8k0e (exact scheme ID match; registered 'color' must not prefix-match 'colorx')",
    "p colorx <rest>; 'color' is a strict prefix of 'colorx' and must not match the pinned color entry")
add("basket-rej-prefix-ap", "basket-rej-prefix-ap", "unknown-scheme",
    "BRC-123 §5 / bsv-8k0e (exact scheme ID match; 'ap' must not prefix-match reserved 'app')",
    "p ap <rest>; 'ap' is a strict prefix of 'app' and must not match the pinned reserved app entry")
add("basket-rej-single-letter", "basket-rej-single-letter", "SchemeTooShort",
    "BRC-123 §3.1 (single letters reserved for core use)",
    "p c <rest>; single-letter scheme id; rejected")
add("basket-rej-uppercase", "basket-rej-uppercase", "SchemeBadChar",
    "BRC-123 §3.1 (scheme IDs match [a-z0-9]+)",
    "p Color x; uppercase in scheme id; rejected")
add("basket-rej-oversize", "basket-rej-oversize", "SchemeTooLong",
    "BRC-123 §3.1 (scheme IDs max 30 chars)",
    "scheme id is 31 bytes; rejected")
add("basket-rej-empty-payload", "basket-rej-empty-payload", "EmptyPayload",
    "BRC-99 §Reserved Structure (a space must follow the scheme ID)",
    "p color with no trailing space and no payload")
add("basket-rej-decimal-scheme", "basket-rej-decimal-scheme", "unknown-scheme",
    "BRC-99 §Reserved Structure / BRC-123 §5",
    "p 99 x: two-character digit id passes grammar; supplied registry contains only 9999; no match -> unknown-scheme")
add("basket-ok-num-scheme-registered", "basket-ok-num-scheme-registered", "registered",
    "BRC-123 §4 (registry entries are user-installed; numeric scheme IDs are allowed by [a-z0-9]+)",
    "p 9999 widget: numeric scheme id registered by a supplied entry")
add("basket-lookup-order", "basket-lookup-order", "reserved",
    "BRC-123 §3.1 (first match wins)",
    "supplied registry holds an app-reserved ReservedScheme for the color id before the pinned asset entry; first match wins and classification is reserved")

# --- BRC-111 (label schemes / module-defined labels) ---
add("label-ok-module", "label-ok-module", "ok",
    "BRC-111 §Specification (label begins with exactly 'p '; module ID >= 1 char; payload >= 1 char)",
    "p invoicing invoice 2026-02-02; well-formed module-defined label")
add("label-rej-prefix", "label-rej-prefix", "MissingPrefix",
    "BRC-111 §Specification",
    "label begins with 'q invoicing invoice 2026-02-02'; reserved prefix absent")
add("label-rej-no-scheme", "label-rej-no-scheme", "EmptyScheme",
    "BRC-111 §Specification (module ID >= 1 char)",
    "double space after 'p'; the module token is blank; boundary reports EmptyScheme")
add("label-rej-bad-char", "label-rej-bad-char", "SchemeBadChar",
    "BRC-111 §Specification (module ID cannot contain spaces)",
    "p in'voicing invoice; apostrophe in module id; rejected")
add("label-rej-empty-payload", "label-rej-empty-payload", "EmptyPayload",
    "BRC-111 §Specification (a single space must follow the module id; payload >= 1 char)",
    "p invoicing ; no payload follows the separating space; rejected")
add("label-ok-digit-module", "label-ok-digit-module", "ok",
    "BRC-111 §Specification (scheme IDs allowed per [a-z0-9]+ in the same BRC-100 set)",
    "p 2026 fiscal; digit module id; well-formed")
add("label-port-registry-sync-unavailable", "label-port-registry-sync-unavailable", "unavailable",
    "BRC-111 §Module Resolution and Permissions",
    "the module registry sync port is typed Unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
