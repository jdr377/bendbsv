#!/usr/bin/env python3
"""
Regenerate the graph-sync contract corpus (bsv-plan-cat-graph-sync).

  conformance/fixtures/graph-sync/contract_fixtures.jsonl

Sources: BRC-76 §Protocol Steps (INV/request/response semantics, the
three-way branch, anchoring requirement), BRC-83 §1-§7 (role/context
requirements). Expected bytes never come from the implementation under test.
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
        "expected": {"kind": "error" if expected_value not in ("ok", "available", "unavailable", "unsupported", "NoAction", "RequestTransaction", "RequestMetadata", "Accepted", "Rejected") else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-76 (GASP) ---
add("inv-ok-minimal", "inv-ok-minimal", "ok",
    "BRC-76 §Protocol Steps / §Security Measures",
    "record with outpoint (txid 32B, vout 0) and proof present; metadata absent; no spent inputs")
add("inv-ok-spent", "inv-ok-spent", "ok",
    "BRC-76 §Protocol Steps (Step 3: INV contents)",
    "record with one spent input (prev txid 32B, vout 1, metadata hash 32B); proof present")
add("inv-rej-outpoint-txid", "inv-rej-outpoint-txid", "OutpointTxid",
    "BRC-76 §Protocol Steps (Step 3)",
    "outpoint txid field is 31 bytes")
add("inv-rej-spent-txid", "inv-rej-spent-txid", "SpentTxid",
    "BRC-76 §Protocol Steps (Step 3)",
    "spent input prev txid field is 31 bytes")
add("inv-rej-spent-metadata-hash", "inv-rej-spent-metadata-hash", "SpentMetadataHash",
    "BRC-76 §Protocol Steps (Step 3)",
    "spent input metadata hash field is 31 bytes")
add("inv-rej-metadata-hash", "inv-rej-metadata-hash", "MetadataHash",
    "BRC-76 §Protocol Steps (Step 3)",
    "metadata field present with 31 bytes (hashes are 32)")
add("inv-decision-known", "inv-decision-known", "NoAction",
    "BRC-76 §Protocol Steps (Step 4)",
    "Alice has the transaction and the metadata hash matches: no request is issued")
add("inv-decision-unknown", "inv-decision-unknown", "RequestTransaction",
    "BRC-76 §Protocol Steps (Step 4)",
    "Alice lacks the transaction: she requests the entire transaction")
add("inv-decision-different", "inv-decision-different", "RequestMetadata",
    "BRC-76 §Protocol Steps (Step 4)",
    "Alice has the transaction but the metadata hash differs: she requests updated metadata")
add("inv-port-network-unavailable", "inv-port-network-unavailable", "unavailable",
    "BRC-76 (network I/O is a host duty)",
    "the network delivery port is typed Unavailable; presence of an INV is not delivery")
add("inv-port-bloom-unsupported", "inv-port-bloom-unsupported", "unsupported",
    "BRC-76 §Protocol Steps (Step 1)",
    "BRC-76 describes the Bloom filter role without pinning an interoperable wire format")

# --- BRC-83 (Scalable transaction processing) ---
add("b83-edge-ok", "b83-edge-ok", "ok",
    "BRC-83 §3 (edge-level summarization)",
    "PopEdgeValidator with subtree merkle root present and fees summed")
add("b83-edge-rej-no-root", "b83-edge-rej-no-root", "MissingMerkleRoot",
    "BRC-83 §3",
    "PopEdgeValidator missing a subtree merkle root")
add("b83-edge-rej-no-fees", "b83-edge-rej-no-fees", "MissingFeesSum",
    "BRC-83 §3",
    "PopEdgeValidator without summed miner fees")
add("b83-graph-ok", "b83-graph-ok", "ok",
    "BRC-83 §5 (global aggregation)",
    "GlobalAggregator with graph consistency and a valid PoW header")
add("b83-graph-rej-consistency", "b83-graph-rej-consistency", "MissingGraphConsistency",
    "BRC-83 §5 (graph consistency)",
    "GlobalAggregator with inconsistent graph edges (an edge consumed before it was created)")
add("b83-graph-rej-pow", "b83-graph-rej-pow", "MissingValidPow",
    "BRC-83 §5 (global aggregation)",
    "GlobalAggregator without a valid PoW header")
add("b83-notify-ok", "b83-notify-ok", "ok",
    "BRC-83 §6 (proof completion; notifier chain)",
    "DownstreamNotifier with children notified")
add("b83-notify-rej", "b83-notify-rej", "MissingChildNotification",
    "BRC-83 §6",
    "DownstreamNotifier with children not yet notified")
add("b83-port-merkle-available", "b83-port-merkle-available", "available",
    "BRC-76 Security Measures; local BRC-74 proof format",
    "scan_inv verifies mined outputs against an anchored header view")
add("b83-port-inv-deliver-unavailable", "b83-port-inv-deliver-unavailable", "unavailable",
    "BRC-83 (delivery is a host duty)",
    "the INV delivery port is typed Unavailable")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        kind = c['expected']['kind']
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
