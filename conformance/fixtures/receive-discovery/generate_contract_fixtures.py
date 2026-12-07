#!/usr/bin/env python3
"""
Regenerate the receive-discovery contract corpus (bsv-plan-cat-receive-discovery).

  conformance/fixtures/receive-discovery/contract_fixtures.jsonl

Sources: BRC-155 §Data model (nextIndex/Generation/seen), §Operations
(discover, duplicate outpoint after a successful internalize, resume), §Durability
(atomicity: resume replays at the stored cursor).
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
        "expected": {"kind": "error" if expected_value.startswith(("reject",)) else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

SRC = b'discover-source-01'          # 18 bytes
SRC2 = b'discover-source-02'         # 18 bytes
SEEN = b'\xaa\xbb\x01\x02\x03\x04\x05\x06\x07\x08'   # an internalized outpoint, 10 bytes
SRC_B = '[' + ', '.join(str(x) for x in SRC) + ']'
SRC2_B = '[' + ', '.join(str(x) for x in SRC2) + ']'
SEEN_B = '[' + ', '.join(str(x) for x in SEEN) + ']'

# --- monotonic delivery rules ---
add("event-accept-fresh", "event-accept-fresh", "accept",
    "BRC-155 §Operations (discover internalizes outpoints not already in seen; order is cursor-filtered by SPV acceptance)",
    "same source, same generation, cursor == next_cursor, unseen outpoint; accepts")
add("event-duplicate-at-frontier", "event-duplicate-at-frontier", "skip-duplicate",
    "BRC-155 §Operations (internalize is idempotent per outpoint; seen outpoints recorded)",
    "frontier event carries an outpoint already in seen; skip; never credits twice")
add("event-behind-cursor", "event-behind-cursor", "reject:behind-cursor",
    "BRC-155 §Durability (resume at stored cursor; a replayed event from before the cursor is behind it)",
    "frontier source replayed an event with cursor < next_cursor; rejected")
add("event-old-generation", "event-old-generation", "reject:old-generation",
    "BRC-155 §Durability (durable persisted state is re-read at restart; older generation cannot present)",
    "event carries generation 3 while state is at 5; rejected")
add("event-unknown-generation", "event-unknown-generation", "reject:unknown-generation",
    "BRC-155 §Operations (recover() rebuilds from scratch only with force; unknown future generation is not loaded state)",
    "event carries generation 6 while state is at 5; rejected")
add("event-source-mismatch", "event-source-mismatch", "reject:source-mismatch",
    "BRC-155 §Data model (the tracked list is per-identity; an event for another source never joins this state)",
    "event signed by another source id; rejected")
add("event-same-generation-advance", "event-same-generation-advance", "accept",
    "BRC-155 §Data model (index/generation order; same generation events may advance the cursor)",
    "frontier event advances cursor; accepted")
add("resume-after-crash-replay", "resume-after-crash-replay", "reject:behind-cursor",
    "BRC-155 §Durability (resume continues at stored cursor; a replayed event after restart is behind it)",
    "crash-replay: after recording cursor=102, the same event with cursor=100 is rejected")
add("resume-frontier-duplicate", "resume-frontier-duplicate", "skip-duplicate",
    "BRC-155 §Operations (internalize idempotent per outpoint)",
    "crash-replay at frontier: same outpoint redelivered at the stored frontier; skipped; never re-internalized")
add("event-next-index-zero", "event-next-index-zero", "accept",
    "BRC-155 §Data model (nextIndex starts at 0)",
    "event at cursor 0 accepted on a fresh state with no seen outpoints")
add("event-gap-allowed", "event-gap-allowed", "accept",
    "BRC-155 §Data model (cursors need not be contiguous per address)",
    "cursor jump ahead is accepted (gap, not an error at this boundary)")

# --- ports ---
add("port-scan-unavailable", "port-scan-unavailable", "unavailable",
    "BRC-155 §Injected dependencies (scan is an adapter)",
    "the explorer scan port is typed Unavailable")
add("port-internalize-unavailable", "port-internalize-unavailable", "unavailable",
    "BRC-155 §Injected dependencies (internalize is an adapter)",
    "the internalize port is typed Unavailable")
add("port-persistence-unavailable", "port-persistence-unavailable", "unavailable",
    "BRC-155 §Durability (persistence is an adapter)",
    "the load/save port is typed Unavailable")
add("port-clock-unavailable", "port-clock-unavailable", "unavailable",
    "BRC-155 §Injected dependencies (now/pruneAgeMs is an adapter)",
    "the clock port is typed Unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
