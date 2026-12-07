#!/usr/bin/env python3
"""
Regenerate the wallet-queries contract corpus (bsv-plan-wallet-queries).

  conformance/fixtures/wallet-queries/contract_fixtures.jsonl

Sources: BRC-100 (listOutputs/listActions; absent vs empty filters;
deterministic offset/limit pagination), BRC-112 (balance extension).
Rows are supplied by the caller; quantity assertions ride in the LAW set
(Nat.is_eq / U64 compare laws), fixture lanes pin the outcome discriminators.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note, kind='value'):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": kind, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("qb-unauthorized-empty", "qb-unauthorized-empty", "denied:approval-denied",
    "BRC-100 (permission checks gate listOutputs; no rows leave the boundary without authorization)",
    "Denied decision; row set empty; nothing returned", kind="error")
add("qb-list-savings", "qb-list-savings", "ok",
    "BRC-100 (outputs admitted by basket filter; permission by grant)",
    "saving basket; authorized; filtered rows returned")
add("qb-empty-filter", "qb-empty-filter", "ok",
    "BRC-100 (empty filter list = matches nothing; total = 0)",
    "Some{[]} tags; zero rows; outcome ok")
add("qb-first-page", "qb-first-page", "ok",
    "BRC-100 (deterministic offset pagination; first page boundary)",
    "limit 1, offset 0; first row")
add("qb-last-page", "qb-last-page", "ok",
    "BRC-100 (deterministic offset pagination; last page boundary)",
    "limit 1, offset 2; third row")
add("qb-offset-beyond", "qb-offset-beyond", "ok",
    "BRC-100 (offset beyond filtered length yields empty page; total unchanged)",
    "offset 99; empty page, total still 2")
add("qb-time-window", "qb-time-window", "ok",
    "BRC-100 (time-window field filters; bounds are inclusive)",
    "row outside [1.5e6, 2.5e6] excluded; total in bounds")
add("qb-duplicate-identities", "qb-duplicate-identities", "ok",
    "BRC-100 (records presenting the same identity are duplicates at this boundary)",
    "same outpoint twice; counted once")
add("qb-balance-sum-32bit-boundary", "qb-balance-sum-32bit-boundary", "balance-ok",
    "BRC-112 (sum replaces output list; exact U64, no saturation; > 2^32 sum accepted)",
    "5 x 900,000,000 satoshis; sum = 4,500,000,000; no outputs enumerated; balance allowed")
add("qb-balance-module-reject", "qb-balance-module-reject", "error:module balance unsupported",
    "BRC-112/BRC-99 (balance p <module> … is never allowed; rejected)",
    "'balance p 1sat savings'; module-prefixed balance; rejected", kind="error")
add("qb-tags-tagall", "qb-tags-tagall", "ok",
    "BRC-100 (tagQueryMode all; ALL filter tags must occur)",
    "TagAll with tag [1]; tag [1] present in all rows; rows pass")
add("qb-actions-basic", "qb-actions-basic", "ok",
    "BRC-100 (listActions over caller rows; permission-gated)",
    "two action rows, no filter; returned under grant")
add("qb-actions-tagall-empty", "qb-actions-tagall-empty", "ok",
    "BRC-100 (empty tag list = matches nothing)",
    "Some{[]} labels, TagAll; zero rows")
add("qb-actions-first-page", "qb-actions-first-page", "ok",
    "BRC-100 (offset/limit, first page)",
    "limit 1, offset 0")
add("qb-actions-last-page", "qb-actions-last-page", "ok",
    "BRC-100 (offset/limit, last page)",
    "limit 1, offset 1")
add("qb-actions-unauthorized", "qb-actions-unauthorized", "denied:approval-denied",
    "BRC-100 (permission checks gate listActions as well)",
    "Denied decision; no rows returned", kind="error")
add("qb-list-mixed-spendable-only", "qb-list-mixed-spendable-only", "ok:2:2:000000006b49d200:true",
    "BRC-100 @ 99ee33ea lines 920-922, 957-958, 2013 (ordinary listOutputs returns only spendable outputs)",
    "Mixed spendable (2 x 900M = 0x6b49d200) and non-spendable (900M + max U64) rows; only 2 spendable rows returned and summed")
add("qb-list-all-nonspendable-empty", "qb-list-all-nonspendable-empty", "ok:0:0:0000000000000000:true",
    "BRC-100 @ 99ee33ea lines 920-922, 957-958, 2013 (non-spendable rows excluded from ordinary listOutputs)",
    "Only non-spendable rows (including max U64); empty result, zero total, no overflow")
add("qb-list-unspendable-no-dedup-shadow", "qb-list-unspendable-no-dedup-shadow", "ok:1:1:0000000035a4e900:true",
    "BRC-100 @ 99ee33ea lines 920-922, 957-958 + LOCAL POLICY (spendability filter precedes outpoint deduplication)",
    "Non-spendable row (100 sat) precedes spendable row (900M = 0x35a4e900) with same outpoint; spendable row is retained")
add("qb-balance-mixed-32bit-exact", "qb-balance-mixed-32bit-exact", "balance-ok:000000010c388d00",
    "BRC-112 @ 99ee33ea lines 25-31, 63-65 (balance applies the same spendability filter as listOutputs and exact U64 sum)",
    "5 spendable x 900M (4,500,000,000 = 0x000000010c388d00) + 2 non-spendable (900M and max U64); non-spendable excluded without overflow")
add("qb-balance-all-nonspendable-zero", "qb-balance-all-nonspendable-zero", "balance-ok:0000000000000000",
    "BRC-112 @ 99ee33ea lines 25-31 (balance over only non-spendable rows yields 0)",
    "Only non-spendable rows in target basket; balance is exact zero")
add("qb-balance-spendable-overflow-reject", "qb-balance-spendable-overflow-reject", "error:balance overflow",
    "BRC-112 @ 99ee33ea lines 63-65 (checked U64 overflow produces explicit error, never wrap or saturation)",
    "Two spendable rows (max U64 + 1) overflow uint64; explicit balance overflow error", kind="error")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
