#!/usr/bin/env python3
"""
Regenerate the labels contract corpus (bsv-plan-cat-labels).

  conformance/fixtures/labels/contract_fixtures.jsonl

Sources: BRC-65 §Specification (labels/listActions contract),
BRC-114 §Reserved Query Label Namespace / §Validation Rules,
BRC-153 §Reserved label form / §Reserved prefix (reference <hex>),
BRC-164 §Tag form (id:<key>).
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
        "expected": {"kind": "error" if expected_value not in ("ok", "unavailable", "id:report", "10") else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-114 (action time from/to labels) ---
add("time-from-ok", "time-from-ok", "ok",
    "BRC-114 §Timestamp Filter Labels (action time from <unixMillis>)",
    "action time from 1738368000000 accepted and parsed as millisecond timestamp")
add("time-to-ok", "time-to-ok", "ok",
    "BRC-114 §Timestamp Filter Labels (action time to <unixMillis>)",
    "action time to 1740787200000 accepted and parsed as millisecond timestamp")
add("time-from-to-ok", "time-from-to-ok", "ok",
    "BRC-114 §Required Behavior (timestamps filtered first, then labels)",
    "both bounds present and ordered; accepted")
add("time-from-ge-to-reject", "time-from-ge-to-reject", "FromGeqTo",
    "BRC-114 §Validation Rules (If both bounds are present and from >= to, the wallet must return an error)",
    "action time from 1740787200000 followed by action time to 1738368000000; from > to -> error")
add("time-from-eq-to-reject", "time-from-eq-to-reject", "FromGeqTo",
    "BRC-114 §Validation Rules (from >= to)",
    "equal from and to bounds; rejected")
add("time-from-nine-to-ten", "time-from-nine-to-ten", "ok",
    "BRC-114 §Validation Rules (unsigned decimal; from < to)",
    "Compare time from 9 with time to 10")
add("time-from-ten-to-nine", "time-from-ten-to-nine", "FromGeqTo",
    "BRC-114 §Validation Rules (unsigned decimal; from < to)",
    "Compare time from 10 with time to 9")
add("time-from-padded-equal", "time-from-padded-equal", "FromGeqTo",
    "BRC-114 §Validation Rules (unsigned decimal; from < to)",
    "Compare time from 0009 with time to 9")
add("time-from-zero-to-one", "time-from-zero-to-one", "ok",
    "BRC-114 §Validation Rules (unsigned decimal; from < to)",
    "Compare time from 000 with time to 1")
add("time-from-twenty-digit", "time-from-twenty-digit", "ok",
    "BRC-114 §Validation Rules (unsigned decimal; from < to)",
    "Compare time from 99999999999999999998 with time to 99999999999999999999")
add("time-from-over-limit", "time-from-over-limit", "TimestampTooLarge",
    "Local policy: 20 decimal digits",
    "Compare time from 999999999999999999999 with time to 1")
add("time-bad-digit", "time-bad-digit", "InvalidTimestamp",
    "BRC-114 §Validation Rules (values must be valid unsigned base-10 integers)",
    "action time from 1738a6800000 carries non-decimal digit -> error")
add("time-empty-payload", "time-empty-payload", "InvalidTimestamp",
    "BRC-114 §Validation Rules (separator must be followed by a single space, and each side carries a valid value)",
    "action time from with no value -> error")
add("time-dup-from", "time-dup-from", "DuplicateTimeFrom",
    "BRC-114 §Validation Rules (each request may include at most one action time from label)",
    "duplicate action time from entries -> error")
add("time-dup-to", "time-dup-to", "DuplicateTimeTo",
    "BRC-114 §Validation Rules (each request may include at most one action time to label)",
    "duplicate action time to entries -> error")
add("response-label-ordinary", "response-label-ordinary", "ok",
    "BRC-114 §Request vs Response Label Forms (action time <unixMillis> response form is not a control label)",
    "action time 1738368000000 is treated as an ordinary (non-control) label")

# --- BRC-153 (reference labels) ---
add("ref-ok", "ref-ok", "ok",
    "BRC-153 §Reserved label form (reference <hex>)",
    "reference 01ab2c…: lowercase hex, even length, no 0x prefix; accepted")
add("ref-bad-uppercase", "ref-bad-uppercase", "InvalidReference",
    "BRC-153 §Reserved label form (hex alphabet 0-9a-f, lowercase only)",
    "reference 01AB2C… uppercase A-F rejected")
add("ref-bad-odd-length", "ref-bad-odd-length", "InvalidReference",
    "BRC-153 §Reserved label form (hex value must have even length)",
    "odd-length hex value -> error")
add("ref-bad-prefix", "ref-bad-prefix", "InvalidReference",
    "BRC-153 §Reserved prefix (reference prefix is exactly 'reference ', lowercase, single trailing space)",
    "reference 0x01ab2c… includes a disallowed 0x prefix -> InvalidReference")
add("ref-empty-value", "ref-empty-value", "InvalidReference",
    "BRC-153 §Reserved label form (reference value must be non-empty)",
    "reference with no value -> InvalidReference")

# --- BRC-164 (output identity tags) ---
add("id-tag-ok", "id-tag-ok", "ok",
    "BRC-164 §Tag form (id:<key>; prefix is lowercase ASCII exactly 'id:'; key non-empty)",
    "id:mystoragekey…; accepted")
add("id-tag-empty-key", "id-tag-empty-key", "InvalidIdTag",
    "BRC-164 §Tag form (key is a non-empty string)",
    "id: with no key -> InvalidIdTag")
add("id-tag-mixed-case-key", "id-tag-mixed-case-key", "ok",
    "BRC-164 §Tag form (readers MUST treat tag equality as case-insensitive; key alphabet is caller vocabulary)",
    "id:MyKey passes through unchanged; no case policy is enforced at this boundary")
add("uid-prefix-ordinary", "uid-prefix-ordinary", "ok",
    "BRC-164 §Tag form (prefix is exactly 'id:', lowercase; anything else is an ordinary label)",
    "'uid:abc' carries no reserved prefix; treated as an ordinary label")

# --- BRC-65 (label records / pagination, supplied) ---
add("ordinary-ok", "ordinary-ok", "ok",
    "BRC-65 §Labels",
    "ordinary label byte form; accepted as ordinary (the length bound is recorded as a GAP, not enforced)")
add("limit-default", "limit-default", "10",
    "BRC-65 §List Actions (limit: current validation defaults to 10)",
    "no explicit limit; the boundary reports the default 10")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
