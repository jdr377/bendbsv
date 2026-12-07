#!/usr/bin/env python3
"""
Regenerate the transaction-objects contract corpus (bsv-plan-cat-tx-envelopes).

  conformance/fixtures/tx-envelopes/contract_fixtures.jsonl

Sources: the pinned TX bytes are the deterministically-serialized, publicly
pinned `TX_A`-style minimal 1-in/1-out transaction (same construction as the
verify-cli lineage: version 1, prevout b388...c957bd:0, 100-satoshi P2PKH-like
output, sequence 0xffffffff, locktime 0). Raw tx parses through
`pkgs/transactions/tx_bytes.bend` (TBytes.deserialize_checked). All other
pinned expectations are written from the BRC texts.

Self-contained; pure stdlib. Expected bytes never come from the implementation
under test.
"""

import json
import os
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))

# Pinned minimal transaction TX_A (1 input, 1 output; used across the corpus).
TX_A = (bytes.fromhex('01000000') + b'\x01'
        + bytes.fromhex('b388e1b1055cf4a3cffeaeea20d9de818337220d06e86a800e6d4ccf85c957bd')
        + bytes.fromhex('00000000') + b'\x00' + bytes.fromhex('ffffffff')
        + b'\x01' + bytes.fromhex('6400000000000000') + b'\x22' + b'\xaa' * 34
        + bytes.fromhex('00000000'))

cases = []

def add(cid, capability, expected_value, source_oracle, note):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": "error" if expected_value not in ("ok", "unavailable") else "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-8 (Everett-style Transaction Envelope) ---
add("env-ok-single", "env-ok-single", "ok",
    "BRC-8 §Specification (proof optional; inputs required unless proof)",
    "root with SPV proof attachment (root/txid 32 bytes each, height 3001)")
add("env-ok-nested", "env-ok-nested", "ok",
    "BRC-8 §Tree Structure",
    "root without proof, child carrying proof; both levels satisfy proof-or-inputs")
add("env-ok-nested-two-levels", "env-ok-nested-two-levels", "ok",
    "BRC-8 §Tree Structure",
    "root + child + grandchild; grandchild carries proof")
add("env-rej-missing-proof-inputs", "env-rej-missing-proof-inputs", "MissingProofAndInputs",
    "BRC-8 §Specification",
    "root without proof and without inputs; inputs object required unless proof is provided")
add("env-rej-missing-proof-inputs-nested", "env-rej-missing-proof-inputs-nested", "MissingProofAndInputs",
    "BRC-8 §Tree Structure",
    "nested child with neither proof nor inputs; the rule applies at every level")
add("env-rej-raw-tx", "env-rej-raw-tx", "RawTxUnparsable",
    "BRC-12 raw transaction framing (via BRC-8 rawTx field)",
    "root rawTx bytes do not deserialize")
add("env-ok-headers", "env-ok-headers", "ok",
    "BRC-8 §Specification (headers field)",
    "headers array with exactly 80-byte entries; pruned=false; all unique")
add("env-rej-header-length", "env-rej-header-length", "BadHeaderLength",
    "BRC-8 §Specification (headers field)",
    "one headers entry is 79 bytes")
add("env-rej-spv-hash", "env-rej-spv-hash", "BadHashLength",
    "BRC-10 SPV proof (as embedded by BRC-8)",
    "SPV proof attachment root field is 31 bytes")
add("env-rej-mapi-hash", "env-rej-mapi-hash", "BadHashLength",
    "BRC-8 §Specification (mapiResponses field)",
    "mAPI response attachment txid is 31 bytes")
add("env-pruned-duplicate-ok", "env-pruned-duplicate-ok", "ok",
    "BRC-8 §Tree Structure (pruned:true)",
    "two identical raw records in the tree with root pruned=true; dedup accepted")
add("env-rej-duplicate-no-pruned", "env-rej-duplicate-no-pruned", "DuplicateTreeReferenceWithoutPruned",
    "BRC-8 §Tree Structure (pruned:true required for dedup)",
    "two identical raw records in the tree with root pruned=false")
add("env-port-spv-unavailable", "env-port-spv-unavailable", "unavailable",
    "BRC-8/BRC-10 (SPV verification is a host duty)",
    "the SPV proof verification port is typed Unavailable; presence of an attachment is not verification")

# --- BRC-13 (TXO — Transaction Object Format) ---
add("txo-ok-minimal", "txo-ok-minimal", "ok",
    "BRC-13 §Level 1",
    "32-byte tx hash, TX_A raw bytes, no block record, zero inputs/outputs")
add("txo-ok-blk", "txo-ok-blk", "ok",
    "BRC-13 §Level 1",
    "blk present with 32-byte hash, block index 10, time 12345 (as checked U64)")
add("txo-ok-out-edge", "txo-ok-out-edge", "ok",
    "BRC-13 §Level 3 (outgoing edge)",
    "one output entry at index 0 with an outgoing edge (v=100 satoshis, i=0)")
add("txo-ok-max-u64", "txo-ok-max-u64", "ok",
    "BRC-13 §Level 3 (outgoing edge v)",
    "outgoing edge amount is U64.U64{4294967295, 4294967295} (max two-word U64); never a Nat")
add("txo-ok-pushes", "txo-ok-pushes", "ok",
    "BRC-13 §Level 2 (push data)",
    "b0,b1 and s0 push fields; per-kind indices strictly increasing; out entry index 0")
add("txo-ok-coinbase", "txo-ok-coinbase", "ok",
    "BRC-13 §Specification (coinbase array)",
    "coinbase array carried without semantic validation; documented gap")
add("txo-rej-tx-hash", "txo-rej-tx-hash", "TxHashLength",
    "BRC-13 §Level 1 (tx.h)",
    "tx hash field is 31 bytes")
add("txo-rej-raw", "txo-rej-raw", "TxRawUnparsable",
    "BRC-12 raw transaction framing (via BRC-13 tx.r field)",
    "tx.r bytes do not deserialize")
add("txo-rej-blk-hash", "txo-rej-blk-hash", "BlkHashLength",
    "BRC-13 §Level 1 (blk.h)",
    "block hash field is 31 bytes")
add("txo-rej-in-index", "txo-rej-in-index", "InIndex",
    "BRC-13 §Level 2 (in[].i)",
    "input entry i=1 at position 0")
add("txo-rej-in-edge", "txo-rej-in-edge", "InEdgeHashLength",
    "BRC-13 §Level 3 (incoming edge h)",
    "incoming edge hash field is 31 bytes")
add("txo-rej-in-push-order", "txo-rej-in-push-order", "InPushOrder",
    "BRC-13 §Level 2 (push data b0..bN)",
    "b-pushes appear reversed (b1 then b0); strictly increasing per kind required")
add("txo-rej-out-index", "txo-rej-out-index", "OutIndex",
    "BRC-13 §Level 2 (out[].i)",
    "output entry i=1 at position 0")
add("txo-rej-out-edge-index", "txo-rej-out-edge-index", "OutEdgeIndex",
    "BRC-13 §Level 3 (outgoing edge i)",
    "outgoing edge i=5 at position 0; must equal the entry index")
add("txo-rej-out-push-order", "txo-rej-out-push-order", "OutPushOrder",
    "BRC-13 §Level 2 (push data b0..bN)",
    "b-pushes appear reversed (b1 then b0) in an output entry")
add("txo-port-txo-construct-unavailable", "txo-port-txo-construct-unavailable", "unavailable",
    "BRC-13 §Implementation (building TXO objects is a host duty)",
    "the TXO construction port is typed Unavailable; parsing is not construction")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')

batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
print('wrote', batch)
