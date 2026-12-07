#!/usr/bin/env python3
"""
Regenerate the wallet-discovery contract corpus (bsv-plan-cat-wallet-discovery).

  conformance/fixtures/wallet-discovery/contract_fixtures.jsonl

Sources: BRC-185 (Wallet substrate discovery, selection, encrypted mobile
connections §3 descriptor and §§4-6 handshake), BRC-325 (browser permission
states and the primer/blocked reporting duty). Encoded expressions are
ASCII-tagged bytes; exact numbers never come from the implementation under test.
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
        "expected": {"kind": kind if expected_value.startswith(("handshake-", "selection-malformed", "unsupported-permission")) else "value",
                     "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("wd-handshake-matched", "wd-handshake-matched", "handshake-matched",
    "BRC-185 §§3/4/6 (fully negotiated descriptor + epoch)",
    "valid descriptor + epoch; wire-version match", kind="value")
add("wd-handshake-version-2", "wd-handshake-version-2", "handshake-incompatible:incompatible version",
    "BRC-185 §1/§3 (wire version exactly 1 for this connection protocol)",
    "wire version 2; no negotiation allowed to broaden it")
add("wd-handshake-instance-not-v4", "wd-handshake-instance-not-v4", "handshake-malformed:instance id not v4",
    "BRC-185 §3 (instanceId lowercase UUIDv4 shape, 16 bytes, version nibble 4)",
    "version nibble not 4; rejected")
add("wd-handshake-instance-bad-variant", "wd-handshake-instance-bad-variant", "handshake-malformed:instance id not v4",
    "BRC-185 §3 (instanceId variant nibble 0b10)",
    "variant bits not 0b10; rejected")
add("wd-handshake-instance-short", "wd-handshake-instance-short", "handshake-malformed:instance id not v4",
    "BRC-185 §3 (instanceId is 16 bytes)",
    "3-byte instance id; rejected")
add("wd-handshake-continuity-key-length", "wd-handshake-continuity-key-length", "handshake-malformed:continuity key length",
    "BRC-185 §3 (continuityKey is a base64url 32-byte Ed25519 public key)",
    "1-byte continuity key; rejected")
add("wd-handshake-name-empty", "wd-handshake-name-empty", "handshake-malformed:name length",
    "BRC-185 §3 (name is plain text, 1-80 UTF-8 bytes)",
    "empty name; rejected")
add("wd-handshake-vendor-bad-char", "wd-handshake-vendor-bad-char", "handshake-malformed:vendor format",
    "BRC-185 §3 (vendor lowercase reverse-domain)",
    "uppercase label in vendor; rejected")
add("wd-handshake-endpoints-empty", "wd-handshake-endpoints-empty", "handshake-malformed:endpoint count",
    "BRC-185 §3 (endpoints 1-32 records)",
    "no endpoints; rejected")
add("wd-handshake-endpoint-id", "wd-handshake-endpoint-id", "handshake-malformed:endpoint id",
    "BRC-185 §3 (endpoint ids match [A-Za-z0-9._-]+, 1-64 chars)",
    "space in endpoint id; rejected")
add("wd-handshake-endpoint-type", "wd-handshake-endpoint-type", "handshake-malformed:endpoint type",
    "BRC-185 §3 (closed endpoint type set)",
    "endpoint type EpUnknown; rejected")
add("wd-handshake-endpoint-address-long", "wd-handshake-endpoint-address-long", "handshake-malformed:endpoint address length",
    "BRC-185 §3 (address at most 2048 UTF-8 bytes)",
    "2049-byte address; rejected")

add("wd-browser-granted", "wd-browser-granted", "probe-allowed",
    "BRC-325 §3.1 (granted permission: the probe can be issued)",
    "loopback permission granted; primer not required", kind="value")
add("wd-browser-prompt", "wd-browser-prompt", "primer-required",
    "BRC-325 §5 (prompt permission: application MUST show the primer first, on a deliberate user action)",
    "prompt permission; primer gates the probe", kind="value")
add("wd-browser-denied", "wd-browser-denied", "blocked-report",
    "BRC-325 §3.1/§6 (denied permission: do not probe; report blocked coverage)",
    "permission denied; scan reports blocked")
add("wd-browser-unknown", "wd-browser-unknown", "unsupported-permission:unrecognized browser permission state",
    "BRC-325 §3.1 (unrecognized state: fail closed; do not probe)",
    "unrecognized permission state; refused")

add("wd-selection-automatic", "wd-selection-automatic", "selection-ok:automatic",
    "BRC-185 §2 (automatic mode: controller selects the available substrate)",
    "mode=automatic; selection allowed", kind="value")
add("wd-selection-ask", "wd-selection-ask", "selection-ok:ask",
    "BRC-185 §2 (ask mode: application supplies chooser UI)",
    "mode=ask; selection allowed", kind="value")
add("wd-selection-explicit-ok", "wd-selection-explicit-ok", "selection-ok:explicit",
    "BRC-185 §2 (explicit mode with provider id: bind to it)",
    "mode=explicit, provider named; selection allowed", kind="value")
add("wd-selection-explicit-missing", "wd-selection-explicit-missing", "selection-malformed:missing provider in explicit mode",
    "BRC-185 §2 (explicit mode requires explicitProvider)",
    "mode=explicit without provider; rejected")
add("wd-selection-explicit-empty", "wd-selection-explicit-empty", "selection-malformed:missing provider in explicit mode",
    "BRC-185 §2 (explicitProvider must be a nonempty ASCII token)",
    "explicit mode with empty provider; rejected")
add("wd-selection-empty-originator", "wd-selection-empty-originator", "selection-malformed:empty application context or originator",
    "BRC-185 §1/§2 (applicationContext and originator are required)",
    "empty originator; rejected")
add("wd-selection-empty-context", "wd-selection-empty-context", "selection-malformed:empty application context or originator",
    "BRC-185 §2 (applicationContext is required)",
    "empty applicationContext; rejected")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
