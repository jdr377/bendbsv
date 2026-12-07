#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/subject-evidence/contract_fixtures.jsonl.

The runner conformance/subject_evidence_contract_runner.bend carries every
pinned constant as a Bend literal; this generator only emits the lane list
with the expected values, re-derived here from the pinned constants.

Provenance (BRC texts win; nothing is invented):
  * BRC-158 (transactions/0158): `16a7beef` + 32-byte subject TXID (internal
    byte order) + 4-byte little-endian vout + BEEF body; body bytes opaque;
    parse and re-encode are inverse operations.
  * BRC-233 (transactions/0233): `5709beef` + 32-byte subject TXID + BEEF V2
    body (V1 bodies rejected, per the BRC-233 table).
  * BRC-237 (transactions/0237): the typed payment-evidence statement; the
    pure binding rules of section 5; the canonical form of section 4. The
    published S1 and S6 statements are reproduced byte-for-byte by the
    encoder and pinned as fixtures and laws. Anchors/unconfirmed/validated
    arrays are strictly ascending (no duplicates).
"""
import json
import os

S1 = '{"anchors":[{"blockHash":"d73120d63050557443631be249d95eaaae2ee72d05375d199b9d8d33e34c5e9e","height":950001,"txid":"2c0746d0edc5d2afb97495acbcc4584087bdc07027360aa03b28cbf40e6ee344"}],"conflicts":{"at":1793318340,"checked":true,"found":false,"kind":"own-node","scope":"unconfirmed"},"distanceMax":1,"distanceMin":1,"fullyAnchored":true,"lowestFeeRate":{"bytes":192,"satoshis":50},"madeAt":1793318400,"status":{"depth":null,"event":"handed-to-broadcaster"},"tip":{"blockHash":"e125c62d3654c2f138f1c39bb74c56181e6d325c38844fd30cc1939d701c493a","height":950010},"txid":"e2127516adc12a98fdc758e7d6ab36c38505cb6731f6c9b68c3cdc02b3a33896","unconfirmed":["e2127516adc12a98fdc758e7d6ab36c38505cb6731f6c9b68c3cdc02b3a33896"],"unresolved":[],"validated":["e2127516adc12a98fdc758e7d6ab36c38505cb6731f6c9b68c3cdc02b3a33896"],"validation":"all","version":"bsv-payment-evidence/v1"}'
S6 = '{"anchors":[{"blockHash":"ee55e78df915a761c888acb74bf87c5290c24af8a170e8510e7e43f6104e2916","height":950004,"txid":"2749e001f0e6a84653059d4a2404641852717ebd373d935d0ec80b240afd8bae"}],"conflicts":{"checked":false},"distanceMax":null,"distanceMin":2,"fullyAnchored":false,"lowestFeeRate":{"bytes":192,"satoshis":50},"madeAt":1793318400,"status":{"depth":null,"event":"received"},"tip":{"blockHash":"e125c62d3654c2f138f1c39bb74c56181e6d325c38844fd30cc1939d701c493a","height":950010},"txid":"df3f2029548cb31866c12a73d1ff6da9e3515acf66ce6c145ef34ce2e2ef9d6c","unconfirmed":["6208df575795dfb167aabee64512316b37caf163e0d4bf67b2262cb37997a595","df3f2029548cb31866c12a73d1ff6da9e3515acf66ce6c145ef34ce2e2ef9d6c"],"unresolved":[{"txid":"3721db44eccd6e28b0b7cb36cbab33dbdb1f8643603f4d437ace61442800466b","vout":0}],"validated":["6208df575795dfb167aabee64512316b37caf163e0d4bf67b2262cb37997a595"],"validation":"partial","version":"bsv-payment-evidence/v1"}'

lanes = [
    # --- BRC-233: Subject BEEF ---
    ("se-subject-ok", "se-subject-ok",
     "value", "ok",
     "BRC-233 — 5709beef + 32-byte txid + 0200beef + opaque body; parse accepts"),
    ("se-subject-roundtrip-ok", "se-subject-roundtrip-ok",
     "value", "true",
     "BRC-233 — parse then re-encode reproduces the input byte-identically"),
    ("se-subject-bad-prefix", "se-subject-bad-prefix",
     "error", "BadPrefix",
     "BRC-233/BRC-95 — the Atomic BEEF prefix 01010101 is not a Subject BEEF prefix; refused"),
    ("se-subject-v1-body-rejected", "se-subject-v1-body-rejected",
     "error", "UnsupportedBody",
     "BRC-233 — the table pins 'Body | BEEF V2 (BRC-96)'; a V1 (0100beef) body is rejected"),
    ("se-subject-truncated", "se-subject-truncated",
     "error", "Truncated",
     "BRC-233 — prefix + 32-byte subject + only 3 bytes of the BEEF V2 version tag; the frame ends early, refused"),
    ("se-subject-binding-ok", "se-subject-binding-ok",
     "value", "ok",
     "BRC-233 — an attachment for exactly this subject txid is accepted for the selector"),
    ("se-subject-binding-mismatch", "se-subject-binding-mismatch",
     "error", "SubjectMismatch",
     "BRC-233 — an attachment for a different subject txid is rejected for this selector"),

    # --- BRC-158: Outpoint BEEF ---
    ("se-outpoint-ok", "se-outpoint-ok",
     "value", "ok",
     "BRC-158 — 16a7beef + 32-byte txid + 4-byte LE vout (3) + 0200beef + opaque body; parse accepts"),
    ("se-outpoint-roundtrip-ok", "se-outpoint-roundtrip-ok",
     "value", "true",
     "BRC-158 — parse then re-encode reproduces the input byte-identically"),
    ("se-outpoint-v1-body-ok", "se-outpoint-v1-body-ok",
     "value", "ok",
     "BRC-158 — 'Body | BEEF (same rules)' admits V1 (0100beef) and V2 (0200beef) bodies"),
    ("se-outpoint-bad-prefix", "se-outpoint-bad-prefix",
     "error", "BadPrefix",
     "BRC-158 — the Subject BEEF prefix 5709beef is not an Outpoint BEEF prefix; refused"),
    ("se-outpoint-truncated", "se-outpoint-truncated",
     "error", "Truncated",
     "BRC-158 — prefix + 32-byte subject + 4-byte LE vout + only 3 bytes of the BEEF V2 version tag; the frame ends early, refused"),
    ("se-outpoint-binding-ok", "se-outpoint-binding-ok",
     "value", "ok",
     "BRC-158 — an attachment for exactly this outpoint (txid + vout 3) is accepted for the selector"),
    ("se-outpoint-binding-mismatch-vout", "se-outpoint-binding-mismatch-vout",
     "error", "OutpointMismatch",
     "BRC-158 — an attachment for vout 4 is rejected for the vout-3 selector"),
    ("se-outpoint-binding-mismatch-txid", "se-outpoint-binding-mismatch-txid",
     "error", "OutpointMismatch",
     "BRC-158 — an attachment for a different txid is rejected for this selector"),

    # --- BRC-237: payment evidence statements ---
    ("se-s1-validate-ok", "se-s1-validate-ok",
     "value", "ok",
     "BRC-237 §5/§2.3 — the published S1 statement passes every binding rule"),
    ("se-s1-emit-ok", "se-s1-emit-ok",
     "value", S1,
     "BRC-237 §4 — the encoder emits the published S1 canonical bytes exactly (byte-for-byte)"),
    ("se-s6-validate-ok", "se-s6-validate-ok",
     "value", "ok",
     "BRC-237 §5/§2.3 — the published S6 statement (partial validation; one unresolved input) passes every binding rule"),
    ("se-s6-emit-ok", "se-s6-emit-ok",
     "value", S6,
     "BRC-237 §4 — the encoder emits the published S6 canonical bytes exactly (byte-for-byte)"),
    ("se-fully-anchored-lie", "se-fully-anchored-lie",
     "error", "BadBinding",
     "BRC-237 §5 — fullyAnchored true with a non-empty unresolved list is not a legal statement"),
    ("se-validated-all-lie", "se-validated-all-lie",
     "error", "BadValidation",
     "BRC-237 §2.3/§5 — validation 'all' with a validated list that leaves unconfirmed transactions out is not legal"),
    ("se-version-bad", "se-version-bad",
     "error", "BadVersion",
     "BRC-237 §3/R3 — the only version is bsv-payment-evidence/v1"),
    ("se-anchor-height-above-tip", "se-anchor-height-above-tip",
     "error", "BadAnchor",
     "BRC-237 §5 — every anchor's height is at most tip.height; anchor at 950011 > tip 950010 rejected"),
    ("se-distance-max-null-with-fully-anchored", "se-distance-max-null-with-fully-anchored",
     "error", "BadDistance",
     "BRC-237 §5 — distanceMax is null exactly when the payment is not fully anchored; here it is fully anchored with distanceMax null"),
    ("se-conflicts-at-after-madeat", "se-conflicts-at-after-madeat",
     "error", "BadBinding",
     "BRC-237 §5 — conflicts.at, when present, is at most madeAt"),
    ("se-unresolved-in-anchors", "se-unresolved-in-anchors",
     "error", "BadBinding",
     "BRC-237 §5 — the txid of an unresolved entry is not in anchors"),
    ("se-unsorted-unconfirmed", "se-unsorted-unconfirmed",
     "error", "NonAscending",
     "BRC-237 §3/§5 — arrays are strictly ascending; descending unconfirmed rejected"),
    ("se-payment-validated-not-fully-anchored", "se-payment-validated-not-fully-anchored",
     "error", "BadBinding",
     "BRC-237 §5 — the payment is in validated only if validated equals unconfirmed and fullyAnchored is true (reader refusal shape R9)"),
    ("se-payment-validated-without-ancestors", "se-payment-validated-without-ancestors",
     "error", "BadBinding",
     "BRC-237 §5 — the payment validated while an unconfirmed ancestor is not (reader refusal shape R11)"),
    ("se-status-mined-without-anchor", "se-status-mined-without-anchor",
     "error", "BadStatusEvent",
     "BRC-237 §2.5/§5 — status.event is mined exactly when the payment is in anchors"),
    ("se-mined-depth-wrong", "se-mined-depth-wrong",
     "error", "BadStatusEvent",
     "BRC-237 §5 — for a payment in anchors, status.depth is tip.height less the anchor height, plus 1; here it is wrong"),
    ("se-payment-not-located", "se-payment-not-located",
     "error", "BadBinding",
     "BRC-237 §5 — the payment is either in anchors or in unconfirmed; a payment in neither is not legal"),
    ("se-lowest-fee-null-with-validated", "se-lowest-fee-null-with-validated",
     "error", "BadBinding",
     "BRC-237 §5 — lowestFeeRate is null exactly when validated is empty; here validated is non-empty with lowestFeeRate null"),

    # --- Explicit ports ---
    ("se-beef-port-available", "se-beef-port-available",
     "value", "Available",
     "BRC-158/233/237 — BEEF/SPV verification uses the checked package verifier"),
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
                   "source": {"oracle": "BRC-158 (transactions/0158); BRC-233 (transactions/0233); BRC-237 (transactions/0237, sections 3/4/5)",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
