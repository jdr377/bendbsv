#!/usr/bin/env python3
"""Regenerate the coin-search contract corpus (bsv-plan-coin-search).

  conformance/fixtures/coin-search/contract_fixtures.jsonl

Sources: BRC-221 section 4.5/4.6/7 and the published Test Vectors
(wallet secret, second secret, candidate set, groups, the five targets
and the keyed tie case at R = 9700). Selection strings are comma-joined
display outpoints (`<txid>.<vout>`, display order), globally ordered by
their wire outpoint bytes as required by R13.
"""

import hashlib
import hmac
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


PUB_TARGET_NOTE = "BRC-221 \u00a7Test Vectors (published selections for the test candidate set)"
ORDER_INVARIANT = "BRC-221 R1/R11 (the selection MUST be invariant under every permutation of the enumeration)"
SECOND = "BRC-221 \u00a7Test Vectors (the keyed tie-break selects on the wallet secret; w2 selects the other tied subset {K1, K2})"
SEED = "BRC-221 \u00a74.4 / Test Vectors (publish K for both wallet secrets)"
INSUFF = "BRC-221 \u00a7Test Vectors (insufficient funds for the published candidate set; R = 999999)"

add("coin-search-seed-spec", "coin-search-seed-spec",
    "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    SEED, "published seed key K for the wallet-secret test vector")
add("coin-search-seed-reversed", "coin-search-seed-reversed",
    "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    SEED, "reversed candidate order yields the identical seed key (R1)")
add("coin-search-seed-shifted", "coin-search-seed-shifted",
    "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    SEED, "shifted candidate order yields the identical seed key (R1)")
add("coin-search-seed-scrambled", "coin-search-seed-scrambled",
    "4a22662a1d001beffbe5a1c5912036401979242467c6d0bcc8a81d711c17bd20",
    SEED, "scrambled candidate order yields the identical seed key (R1)")
add("coin-search-seed-second", "coin-search-seed-second",
    "a358122447ea2ee30ad1ebf10bb455cbd6e1c7834f51b299792011b3f168e143",
    SEED, "seed key for the second wallet secret (SHA-256 of the second label)")

# selections printed in R13 canonical outpoint order:
# echo, bravo, foxtrot, charlie, delta, alpha
ECHO = "b916c9b5a708806070774d9f5f9fa4dac5bfdd6cbe26c82ce18d1d1f97000902.0"
BRAVO = "f45ec8500b264f95937da1c70a982b2d1b8edfcaa7bcfaa595a6041cad174b0b.1"
FOXTROT = "4cd5d32fd10e3f1aa06d77ed50cb7939c7704018e1d914309bcacb40bc970564.7"
CHARLIE = "94013bdad58d1248180dfb9257f5768ebefaf7a0f9fa61674f67f46229320b8d.0"
DELTA = "30ad4eaae0b6ce1a8ee11a16590a6ee102bc877ae58c22bc71c53dcef42d138f.2"
ALPHA = "60c3af876af45e05c5b00dbb8d30ef3339ac42a5ce223408b56b4b8fe9f9e1c8.0"
K4 = FOXTROT
K1_K3 = ECHO + "," + BRAVO + "," + DELTA + "," + ALPHA
K2_K3 = ECHO + "," + CHARLIE + "," + DELTA
K1_K2 = BRAVO + "," + CHARLIE + "," + ALPHA
K4_K2 = FOXTROT + "," + CHARLIE
ALL6 = ECHO + "," + BRAVO + "," + FOXTROT + "," + CHARLIE + "," + DELTA + "," + ALPHA
CAP1 = ECHO + "," + FOXTROT + "," + DELTA

for suffix, order in (("", "spec"), ("-reversed", "reversed"), ("-shifted", "shifted"), ("-scrambled", "scrambled")):
    add(f"coin-search-target-6000{suffix}", f"coin-search-target-6000{suffix}", K4,
        PUB_TARGET_NOTE, f"R = 6000; K4 (foxtrot, 7000 satoshi) is the unique sufficient single group ({order} order)")
    add(f"coin-search-target-9000{suffix}", f"coin-search-target-9000{suffix}", K1_K3,
        PUB_TARGET_NOTE, f"R = 9000; K1 + K3 (alpha, bravo, echo, delta); 9000 satoshi ({order} order)")
    add(f"coin-search-target-9700{suffix}", f"coin-search-target-9700{suffix}", K2_K3,
        PUB_TARGET_NOTE, f"R = 9700; the keyed tie-break for this secret picks K2 + K3 (charlie, echo, delta) ({order} order)")
for suffix, order in (("-second", "second-secret spec"), ("-second-reversed", "second-secret reversed"),
                      ("-second-shifted", "second-secret shifted"), ("-second-scrambled", "second-secret scrambled")):
    add(f"coin-search-target-9700{suffix}", f"coin-search-target-9700{suffix}", K1_K2,
        SECOND, f"R = 9700; the tie for this secret picks K1 + K2 (alpha, bravo, charlie) ({order})")
for suffix, order in (("", "spec"), ("-reversed", "reversed"), ("-shifted", "shifted"), ("-scrambled", "scrambled")):
    add(f"coin-search-target-12000{suffix}", f"coin-search-target-12000{suffix}", K4_K2,
        PUB_TARGET_NOTE, f"R = 12000; the only sufficient two-group set is K2 + K4 (charlie, foxtrot) ({order} order)")
    add(f"coin-search-target-20000{suffix}", f"coin-search-target-20000{suffix}", ALL6,
        PUB_TARGET_NOTE, f"R = 20000; every group is required ({order} order)")

add("coin-search-insufficient-999999", "coin-search-insufficient-999999", "insufficient-funds",
    INSUFF, "the candidate set totals 21200 satoshi; 999999 is beyond it (spec order)")
add("coin-search-insufficient-999999-reversed", "coin-search-insufficient-999999-reversed", "insufficient-funds",
    INSUFF, "the same insufficient-funds outcome in the reversed enumeration (R1)")

add("coin-search-target-zero", "coin-search-target-zero", "empty-selection",
    "BRC-221 \u00a74.5 step 2 (a zero target is satisfied by the empty set; returning it spends nothing)",
    "R = 0 -> empty selection; no candidates are spent")

add("coin-search-budget-cap0-target-9000", "coin-search-budget-cap0-target-9000",
    "search-limit",
    "Batch XII dispatch (budget boundary; choose_with_budget with cap = 0 attempts zero shuffles and records only sufficient singles, which none exist at this target)",
    "cap = 0 -> no attempt runs; no sufficient singles exist; the resource boundary is reported, never a funds statement")
add("coin-search-budget-cap1-target-9000", "coin-search-budget-cap1-target-9000",
    CAP1,
    "Batch XII dispatch (budget boundary; choose_with_budget with cap = 1 attempts exactly one shuffle)",
    "cap = 1, R = 9000; the single shuffled attempt records the prefix it sees; pinned to the deterministic outcome of the construction")
add("coin-search-budget-cap100-target-9700-second", "coin-search-budget-cap100-target-9700-second",
    K1_K2,
    SECOND, "cap = 100 is choose's full budget; the second secret's tied winner under the full budget")

add("coin-search-duplicate-outpoint", "coin-search-duplicate-outpoint",
    "error:duplicate-outpoint",
    "BRC-221 R12 (an enumeration that presents one outpoint more than once is malformed)",
    "the same bravo outpoint occurs twice with identical candidate data")
add("coin-search-short-txid", "coin-search-short-txid",
    "error:bad-txid-length",
    "BRC-221 \u00a74.1 (a candidate txid must be 32 bytes)",
    "a candidate with an 8-byte txid is rejected before any sum or shuffle")
add("coin-search-empty-secret", "coin-search-empty-secret",
    "empty-secret",
    "BRC-221 R4 (the wallet secret must carry at least 256 bits; R4 keys the pseudo-random source)",
    "no secret is provided; the seed fails MalformedSecret before any draw")

R4 = "BRC-221 R4 and byte-domain validation"
TXID = "BRC-221 section 4.1 (32-byte transaction ID)"
for suffix, expected, oracle, note in (
    ("short-secret", "empty-secret", R4, "choose rejects a one-byte secret"),
    ("nonbyte-secret", "invalid-secret", R4, "seed_key rejects a 32-element secret containing 256"),
    ("nonbyte-txid", "error:bad-txid-byte", TXID, "choose rejects a 32-element txid containing 256"),
    ("seed-nonbyte-txid", "invalid-candidate-txid", TXID, "seed_key rejects non-byte txids before HMAC"),
):
    cap = f"coin-search-{suffix}"
    add(cap, cap, expected, oracle, note)

STREAM = "BRC-221 section 4.4 and Python standard library HMAC-SHA256"
key = bytes.fromhex(cases[0]["expected"]["value"])
blocks = b"".join(
    hmac.digest(key, b"bsv/coin-selection/v1/stream" + counter.to_bytes(8, "little"), hashlib.sha256)
    for counter in range(3)
)
for count in (33, 65):
    cap = f"coin-search-multiblock-{count}"
    add(cap, cap, f"{blocks[:count].hex()}:{count}", STREAM,
        f"read {count} consecutive bytes across HMAC blocks and advance the cursor")
add("coin-search-multiblock-over-budget", "coin-search-multiblock-over-budget",
    "read-too-large", "Caller-specified stream read budget",
    "a 33-byte request exceeds the caller's 32-byte budget")

FEE = "Bitcoin raw transaction field sizes and exact integer fee accounting"
for suffix, expected, note in (
    ("change", "10000:9774:226:226:774", "25-byte change script adds 34 bytes to the 192-byte signed draft"),
    ("dust", "10000:9300:700:192:0", "474 satoshis after pricing change is below the 546-satoshi floor"),
    ("change-at-floor", "10000:9774:226:226:546", "keep change of exactly 546 satoshis"),
    ("cost-retry", "11000:10774:226:226:874", "10000 covers 9900 alone; fee raises target to 10092 and selects 11000"),
    ("attempt-limit", "funding-limit", "one attempt leaves the fee-adjusted target unsearched"),
    ("compactsize-output-count", "10000:7286:2714:2714:7034", "adding change to 252 ten-byte outputs adds 34 output bytes and 2 count-prefix bytes"),
    ("unsigned-raw-ef", "119", "raw draft has 10 overhead, 41 unsigned input, and 68 output bytes; EF projects to it"),
):
    cap = f"coin-builder-{suffix}"
    add(cap, cap, expected, FEE, note)

add("coin-builder-canonical-input-order", "coin-builder-canonical-input-order", K1_K3,
    "BRC-221 R13 and the published Test Vectors",
    "reversed funding candidates select K1 + K3; unsigned raw inputs follow the global outpoint order")

with open(os.path.join(HERE, "contract_fixtures.jsonl"), "w", encoding="utf-8", newline="\n") as f:
    for case in cases:
        f.write(json.dumps(case, ensure_ascii=False) + "\n")

with open(os.path.join(HERE, "contract_fixtures.txt"), "w", encoding="utf-8", newline="\n") as f:
    for case in cases:
        f.write(f"{case['id']}|{case['capability']}|value|{case['expected']['value']}\n")

print(f"wrote {len(cases)} cases")
