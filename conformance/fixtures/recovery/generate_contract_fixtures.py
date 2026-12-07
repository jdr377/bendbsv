#!/usr/bin/env python3
"""Regenerate the recovery contract corpus (bsv-plan-cat-recovery).

  conformance/fixtures/recovery/contract_fixtures.jsonl

Sources: BRC-140 (Threshold Key Sharing / Shamir's scheme), BRC-157
(Entropy-rooted backup and recovery). Expected values pinned per cited
clause, including the published example share strings.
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
        "expected": {"kind": "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

SH1 = "45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M"
SY1 = "A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8"
SH2 = "7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3"
SY2 = "CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9"

add("rec-share-ok", "rec-share-ok", "valid",
    "BRC-140 §Backup serialization (published example share: threshold 3, integrity 2f804d43)",
    "published BRC-140 (3,5) example share from the spec")
add("rec-share-bad-field-count", "rec-share-bad-field-count", "invalid:field-count",
    "BRC-140 §Backup serialization (a parser MUST reject any share that does not split into exactly four fields)",
    "five-field share rejected at text level")
add("rec-share-empty-field", "rec-share-empty-field", "invalid:empty-field",
    "BRC-140 §Backup serialization (each field is non-empty)",
    "leading separator yields an empty x field")
add("rec-share-x-bad-base58", "rec-share-x-bad-base58", "invalid:x",
    "BRC-140 §Backup serialization (x is Base58 without checksum; 0, O, I, l are outside the alphabet)",
    "x coordinate outside Base58 alphabet rejected")
add("rec-share-integrity-uppercase", "rec-share-integrity-uppercase", "invalid:integrity",
    "BRC-140 §Integrity tag (8-character hex integrity tag; hex is lowercase by the spec alphabet)",
    "uppercase integrity hex rejected")
add("rec-share-bad-threshold-one", "rec-share-bad-threshold-one", "invalid:threshold",
    "BRC-140 §Parameter constraints (threshold n >= 2; a threshold of 1 is disallowed)",
    "threshold 1 rejected")
add("rec-share-bad-threshold-zero", "rec-share-bad-threshold-zero", "invalid:threshold",
    "BRC-140 §Parameter constraints (threshold n >= 2)",
    "threshold 0 rejected")
add("rec-set-threshold-mismatch", "rec-set-threshold-mismatch", "threshold-mismatch",
    "BRC-140 §Backup serialization (a parser MUST reject a set of shares whose threshold fields are not all equal)",
    "pair of shares with different thresholds rejected")
add("rec-set-integrity-mismatch", "rec-set-integrity-mismatch", "integrity-mismatch",
    "BRC-140 §Backup serialization (a parser MUST reject a set of shares whose integrity fields are not all equal)",
    "pair of shares with different integrity tags rejected")
add("rec-set-duplicate-index", "rec-set-duplicate-index", "duplicate-index",
    "BRC-140 §Reconstruction step 2 (verify that no two shares used share the same x-coordinate; reject duplicates)",
    "pair of shares with identical x-coordinate rejected")
add("rec-set-consistent", "rec-set-consistent", "valid",
    "BRC-140 §Reconstruction (shares of one key carry common threshold, common tag and distinct coordinates)",
    "published example shares are mutually consistent")
add("rec-threshold-pair-2-of-3", "rec-threshold-pair-2-of-3", "valid",
    "BRC-140 §Parameter constraints (n >= 2, m >= 2, n <= m)",
    "2-of-3 threshold pair is valid")
add("rec-threshold-pair-exceeds-m", "rec-threshold-pair-exceeds-m", "invalid",
    "BRC-140 §Parameter constraints (n <= m)",
    "threshold 5 of 3 rejected")
add("rec-entropy-zero", "rec-entropy-zero", "invalid:zero",
    "BRC-157 §Validation (zero MUST be rejected — reachable through valid BIP-39 sentences)",
    "all-zero entropy rejected")
add("rec-entropy-length-32", "rec-entropy-length-32", "valid",
    "BRC-157 §Entropy generation (entropy is exactly 32 bytes; 16/20/24/28 also valid for imports)",
    "32-byte nonzero entropy accepted")
add("rec-mnemonic-word-count-24", "rec-mnemonic-word-count-24", "valid",
    "BRC-157 §Validation (word count MUST be 12, 15, 18, 21, or 24)",
    "24-word sentence accepted")
add("rec-mnemonic-word-count-13", "rec-mnemonic-word-count-13", "invalid",
    "BRC-157 §Validation (word count MUST be 12, 15, 18, 21, or 24)",
    "13-word sentence rejected")
add("rec-backup-operation-known", "rec-backup-operation-known", "valid",
    "BRC-154 §Share endpoints (operations enroll / retrieve / rotate / delete are the defined set)",
    "retrieve is a recognized share-vault operation")
add("rec-backup-operation-unknown", "rec-backup-operation-unknown", "invalid",
    "BRC-154 §Share endpoints (no other share-vault operations exist in the profile)",
    "unknown operation name rejected")
add("rec-share-integrity-len", "rec-share-integrity-len", "invalid:integrity",
    "BRC-140 §Integrity tag (the first 8 hexadecimal characters of HASH160 of the compressed public key)",
    "7-character integrity tag rejected")
add("rec-share-x-empty", "rec-share-x-empty", "invalid:x",
    "BRC-140 §Backup serialization (fields are non-empty)",
    "empty x coordinate rejected")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
