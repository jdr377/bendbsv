#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/native-assets/contract_fixtures.jsonl.

The runner conformance/native_assets_contract_runner.bend carries every pinned
constant inline as a Bend literal; this generator emits the lane list with
expected values derived from the pinned local BRC texts (BRC-251/252/253/255)
or from the pinned decisions recorded in planning/requirements/native-assets.md.
Each constant below is either the BRC's own example shape or a boundary of a
pinned rule; none was invented.
"""
import json
import os

lanes = [
    ("native-assets-id-derive-aa-0", "native-assets-id-derive-aa-0",
     "value", "4de45add9f5f0b6887081cfcfe3aca6da9eb3365",
     "BRC-251/255 Terms - asset id = HASH160(deploy txid in internal byte order || deploy output index as one byte); pinned: 0xaa x 32 deploy, index 0"),
    ("native-assets-id-derive-aa-5", "native-assets-id-derive-aa-5",
     "value", "237babac460aada6d57b7d4e37fbc401d7f5b3fc",
     "BRC-251/255 Terms - same preimage, deploy output index 5; the index byte is part of the preimage"),
    ("native-assets-id-derive-one-0", "native-assets-id-derive-one-0",
     "value", "faad84a5405c8723c523167dd3c0d319baeba8b9",
     "BRC-251/255 Terms - second pinned preimage: 0x01 x 32 deploy, index 0"),
    ("native-assets-output-deploy-fixed-ok", "native-assets-output-deploy-fixed-ok",
     "value", "deploy",
     "BRC-255 Terms + A2 - deploy output: <marker 62 6e 74> <supply as minimal script number> <payload push> OP_2DROP OP_DROP <clause>; supply 21000000"),
    ("native-assets-output-deploy-authority-ok", "native-assets-output-deploy-authority-ok",
     "value", "deploy",
     "BRC-255 Terms + A2 - authority deploy: same wire shape; the authority bit travels in the (opaque) deploy payload, not the prefix"),
    ("native-assets-output-held-ok", "native-assets-output-held-ok",
     "value", "held",
     "BRC-255 Terms - held output: <marker+asset id> (23-byte push) <minimal amount> OP_2DROP <clause>"),
    ("native-assets-output-authority-ok", "native-assets-output-authority-ok",
     "value", "authority",
     "BRC-255 Terms - authority output: marker+id push, OP_0, OP_2DROP, clause"),
    ("native-assets-output-capped-ok", "native-assets-output-capped-ok",
     "value", "capped",
     "BRC-255 Parameters (A4) - capped authority: OP_0 <units issued> <members issued> OP_2DROP OP_2DROP <clause>"),
    ("native-assets-output-max-amount-ok", "native-assets-output-max-amount-ok",
     "value", "held",
     "BRC-255 Terms - the amount domain caps at 2^64 - 1 (nine bytes, high zero sign byte); the boundary value itself is valid"),
    ("native-assets-output-over-max-amount", "native-assets-output-over-max-amount",
     "error", "BadAmount",
     "BRC-255 Terms - an amount above 2^64 - 1 or non-minimal/negative encodings are invalid"),
    ("native-assets-output-bad-marker", "native-assets-output-bad-marker",
     "error", "BadMarker",
     "BRC-255 Terms - the first push of a held or authority output is a 23-byte direct push of marker+asset id; 'bnu' is rejected by name"),
    ("native-assets-output-id-24-push", "native-assets-output-id-24-push",
     "error", "BadMarker",
     "BRC-255 Terms - a marker+id push of 24 bytes is not the pinned 23-byte form; fail closed"),
    ("native-assets-output-capped-one-drop", "native-assets-output-capped-one-drop",
     "error", "DropMismatch",
     "BRC-255 Terms - the capped form carries two OP_2DROPs (one per value pair); a missing pair rejects"),
    ("native-assets-output-held-bad-2drop", "native-assets-output-held-bad-2drop",
     "error", "Bad2Drop",
     "BRC-255 Terms - OP_2DROP MUST follow the amount slot; a payload directly before the clause is not a prefix"),
    ("native-assets-bnt-ipt-marker-disjoint", "native-assets-bnt-ipt-marker-disjoint",
     "error", "BadCountersign",
     "BRC-253 A2 - an IPT output whose clause is the BNT holder-only shape is not an IPT countersign clause; the marker alone decides the class, the clause shape must match it"),
    ("native-assets-ipt-one-key-ok", "native-assets-ipt-one-key-ok",
     "value", "held",
     "BRC-253 A2 one-issuer-key clause - holder signs, issuer signs with 0x41 notation bytes; the issuer co-signs every transfer"),
    ("native-assets-ipt-shared-2of3-ok", "native-assets-ipt-shared-2of3-ok",
     "value", "held",
     "BRC-253 A2 shared-set clause - OP_2 ... OP_3 OP_CHECKMULTISIG with SEC keys in deploy order (order unenforced here - see ledger); 2m > n"),
    ("native-assets-ipt-release-secret-ok", "native-assets-ipt-release-secret-ok",
     "value", "held",
     "BRC-253 A2 one-release secret - OP_HASH160 <20 bytes> OP_EQUAL; the release branch keeps the holder when the issuer is gone"),
    ("native-assets-ipt-release-keyset-ok", "native-assets-ipt-release-keyset-ok",
     "value", "held",
     "BRC-253 A2 key-set release - k-of-j, 1<=k<=j<=5, no release key may be an issuer key; one new release key, k=j=1"),
    ("native-assets-ipt-release-keyset-issuer-dup", "native-assets-ipt-release-keyset-issuer-dup",
     "error", "BadCountersign",
     "BRC-253 A2 key-set release - a release key equal to an issuer key violates the release set's disjointness rule; fail closed"),
    ("native-assets-claim-ok", "native-assets-claim-ok",
     "value", "ok",
     "BRC-252 A4 - the claim blob: txid || count u16 LE || assets ascending by id; single auth asset, no flags set beyond the auth bit"),
    ("native-assets-claim-ascending-ok", "native-assets-claim-ascending-ok",
     "value", "ok",
     "BRC-252 A4 - two assets ascending by id, first carries the max flag with u64 LE max 21000000"),
    ("native-assets-claim-descending", "native-assets-claim-descending",
     "error", "BadStepClaim",
     "BRC-252 A4 - assets MUST be presented in ascending id order; an out-of-order pair rejects"),
    ("native-assets-claim-unknown-flag", "native-assets-claim-unknown-flag",
     "error", "BadStepClaim",
     "BRC-252 A4 - unknown flag bits (0xf0 mask) are reserved; a set bit rejects"),
    ("native-assets-bnt-step-1-envelope-ok", "native-assets-bnt-step-1-envelope-ok",
     "value", "ok",
     "BRC-252 A4 - bnt-step-1: u16 LE public-values length || public values || proof bytes"),
    ("native-assets-proof-package-ok", "native-assets-proof-package-ok",
     "value", "ok",
     "BRC-255 A6 - v == 1, subject 32 bytes, txs nonempty hex with txs[0] == subject hex, deploys hex (may be empty)"),
    ("native-assets-proof-package-bad-v", "native-assets-proof-package-bad-v",
     "error", "BadProofPackage",
     "BRC-255 A6 - v is exactly 1; any other value rejects before any further processing"),
    ("native-assets-needed-backend-missing", "native-assets-needed-backend-missing",
     "value", "MissingDependency",
     "BRC-252 ports - no host crypto/network/storage backend is wired; MissingDependency, never a fabricated verdict"),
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
                   "source": {"oracle": "BRC-251 §Terms & §Class & §Wallet duties; BRC-252 §4 Step proofs & bnt-step-1; BRC-253 §2 Countersign clauses & §3 Countersigned items; BRC-255 §Terms & §1 & §2 Deploy & §3 & §6 Delivery & §7 Walk",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")

if __name__ == "__main__":
    main()
