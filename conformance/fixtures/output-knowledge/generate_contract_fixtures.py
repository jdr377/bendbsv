#!/usr/bin/env python3
"""Generator for the output-knowledge contract fixture suite
(bsv-plan-cat-output-knowledge, BRC-192).

All values are deterministic byte strings derived from named test keys; no
randomness, no timestamps. Every lane records the exact pinned local BRC
text it cites. The fixtures pin the pure source-knowledge surface of
BRC-192 (section 2 observations/dedup/equivocation, section 8 records and
gates, section 10.5 membership order and reset); whole-BRC conformance is
explicitly not claimed. The maker/verifier/reconciliation surface is
out of scope by the bead's Required approach.
"""
import json
import os

ORACLE = "BRC-192 (apps/0192.md)"
REVISION = "pinned local BRC text (ReferenceRepos/BRCs)"

lanes = [
    # --- batch scope validation (section 8 "The trusted adapter checks the entire scope") ---
    ("ok-validate-batch", "ok-validate-batch",
     "value", "ok",
     "BRC-192 §8 — a batch whose provenance, coverage and every observation carry exactly the established session scope passes validation"),
    ("bad-scope-provenance", "bad-scope-provenance",
     "error", "BadScope",
     "BRC-192 §8 — a batch whose provenance session differs from the established scope is refused before receipt or cursor commit"),
    ("bad-scope-coverage", "bad-scope-coverage",
     "error", "BadScope",
     "BRC-192 §8 — coverage carries the established scope; a different one is refused"),
    ("bad-scope-observation", "bad-scope-observation",
     "error", "BadScope",
     "BRC-192 §8 — every observation in the batch carries the established scope; a different one refuses the whole batch"),
    ("finite-nonzero-sequence", "finite-nonzero-sequence",
     "error", "OutOfOrder",
     "BRC-192 §8 — a finite source maps its entire response to groups with sequence zero"),
    ("groups-not-ascending", "groups-not-ascending",
     "error", "OutOfOrder",
     "BRC-192 §8/§10.5 — live membership groups are processed in ascending sequence"),

    # --- dedup / equivocation (section 2) ---
    ("dedup-identical", "dedup-identical",
     "value", "false",
     "BRC-192 §2 — an identical replay of the same (partition, scope, id) key with identical normalized bytes is not equivocation"),
    ("equivocation", "equivocation",
     "value", "true",
     "BRC-192 §2 — reusing the dedup key with different normalized observation bytes is equivocation"),
    ("distinct-key-not-equivocation", "distinct-key-not-equivocation",
     "value", "false",
     "BRC-192 §2 — observations under a different id are different keys, never equivocation"),

    # --- membership (section 10.5: output/withdraw/re-entry; generation and sequence) ---
    ("membership-withdraw", "membership-withdraw",
     "value", "false",
     "BRC-192 §2/§10.5 — a withdraw removes that source's membership assertion for the outpoint"),
    ("membership-reentry", "membership-reentry",
     "value", "true",
     "BRC-192 §10.5 — a later output for an already-spent outpoint makes that source's assertion present again"),
    ("stale-replay", "stale-replay",
     "value", "stale-replay",
     "BRC-192 §10.5 — re-applying an old group (stale replay) changes nothing; a later withdraw/re-entry stands"),
    ("generation-fence", "generation-fence",
     "error", "StaleGeneration",
     "BRC-192 §10.5 — a retired generation's events are refused (the fence)"),
    ("pending-fence", "pending-fence",
     "error", "StaleGeneration",
     "BRC-192 §10.5 — while a snapshot is staged, old-generation events are fenced; their effects cannot survive the swap"),
    ("snapshot-publish", "snapshot-publish",
     "value", "true",
     "BRC-192 §10.5 — a source reset stages a snapshot generation; publication swaps the membership atomically and advances the generation"),

    # --- store commit/replay revision contract (section 8) ---
    ("store-commit-ok", "store-commit-ok",
     "value", "true",
     "BRC-192 §8 — a successful receive mutation increments received (checked) and returns its revision"),
    ("store-commit-accept", "store-commit-accept",
     "value", "true",
     "BRC-192 §8 — an accept mutation increments both received and accepted (checked)"),
    ("store-replay", "store-replay",
     "value", "true",
     "BRC-192 §8 — replay with the same key and body returns the saved revisions and does not re-increment (replay precedes revision comparison)"),
    ("store-equivocation", "store-equivocation",
     "value", "true",
     "BRC-192 §8 — the same mutation key with different bytes is equivocation; no write happens"),
    ("store-conflict", "store-conflict",
     "value", "conflict",
     "BRC-192 §8 — a mismatched expected revision is conflict with no partial write"),
    ("store-overflow", "store-overflow",
     "value", "limited",
     "BRC-192 §8 — checked U64 arithmetic overflow is limited before any mutation happens"),
    ("store-get-saved", "store-get-saved",
     "value", "true",
     "BRC-192 §8 — the lost-commit contract: getMutation returns the saved committed result"),
    ("store-get-absent", "store-get-absent",
     "value", "ok",
     "BRC-192 §8 — the lost-commit contract: absent permits repeating the operation"),

    # --- projector presentation ordering (section 8; NEVER an event order) ---
    ("projector-sorted", "projector-sorted",
     "value", "true",
     "BRC-192 §8 — projector inputs are in ascending byte order of (key, id)"),
    ("projector-not-sorted", "projector-not-sorted",
     "value", "false",
     "BRC-192 §8 — out-of-order projector inputs are refused (presentation sorting is not arrival)"),

    # --- expiry and Currentness record coherence (sections 2 and 8) ---
    ("expired-boundary", "expired-boundary",
     "value", "true",
     "BRC-192 §1 — an expiry is exclusive: the record is expired when now >= expiresAt"),
    ("not-expired", "not-expired",
     "value", "false",
     "BRC-192 §1 — a record with now < expiresAt is not expired"),
    ("unspent-requires-scope-expiry", "unspent-requires-scope-expiry",
     "value", "true",
     "BRC-192 §8 — a source-reported unspent assessment requires origin.kind=source, its exact scope and an expiry"),
    ("local-unspent-rejected", "local-unspent-rejected",
     "value", "false",
     "BRC-192 §8 — a locally-origin unspent assessment is not a source-reported one"),
    ("unspent-without-expiry-rejected", "unspent-without-expiry-rejected",
     "value", "false",
     "BRC-192 §8 — a source-reported unspent assessment without an expiry is not legal"),
    ("spent-without-evidence-rejected", "spent-without-evidence-rejected",
     "value", "false",
     "BRC-192 §3/§8 — `spent` requires evidence actually consuming the named outpoint"),
    ("spent-with-evidence-ok", "spent-with-evidence-ok",
     "value", "true",
     "BRC-192 §3/§8 — a `spent` assessment naming evidence satisfies the evidence rule"),

    # --- outpoint identity (section 8: outpoint equality compares all components) ---
    ("outpoint-eq-same", "outpoint-eq-same",
     "value", "true",
     "BRC-192 §1/§8 — outpoint equality compares chain (both fields), txid and outputIndex"),
    ("outpoint-eq-distinct-genesis", "outpoint-eq-distinct-genesis",
     "value", "false",
     "BRC-192 §1/§8 — the genesis hash separates otherwise identically-named chains; equal network names, different genesis, no equality"),

    # --- explicit ports ---
    ("se-needed-backend", "se-needed-backend",
     "error", "MissingDependency",
     "BRC-192 — the verification this boundary would need is an explicit dependency; reported as typed MissingDependency, never a boolean"),
    ("se-port-unavailable", "se-port-unavailable",
     "value", "Unavailable",
     "BRC-192 — storage/network/verification ports report typed Unavailable; the commit contract is modeled pure, persistence is the host's"),
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "contract_fixtures.jsonl")
    ids = [l[0] for l in lanes]
    assert len(ids) == len(set(ids)), "duplicate lane ids"
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for lane_id, cap, kind, value, note in lanes:
            rec = {"id": lane_id, "capability": cap, "args": [],
                   "expected": {"kind": kind, "value": value},
                   "source": {"oracle": ORACLE, "revision": REVISION, "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
