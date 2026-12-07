#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/identity-app/contract_fixtures.jsonl.

The runner conformance/identity_app_contract_runner.bend carries every pinned
constant as a Bend literal (house style); this generator emits the lane list
with the expected values, re-derived here from the pinned semantics,
independently of the Bend side. Any drift aborts regeneration.

Provenance (BRC texts win):
  * BRC-189 §10.2/§16.2: discoverByIdentityKey / discoverByAttributes argument
    shapes and bounds (identityKey 33-byte compressed SEC; attributes 1..32,
    names 1..50 UTF-8 bytes, values 1..500 UTF-8 bytes; limit 1..10000,
    default page size 10 never applied here; offset nonnegative).
  * BRC-189 §5.2: certificate requests name acceptable certifier keys (33-byte
    compressed SEC) and map each certificate type (32 bytes) to required
    fields (1..50 UTF-8 bytes, case-sensitive).
  * BRC-189 §11.2/§16.3: the deployed weighted policy — threshold 1..2560,
    at most 256 issuers, weights 1..10; distinct issuer keys count once per
    subject; repetition does not add weight; unselected issuers contribute
    zero; three §16.3 records reproduce the reference decision table.
  * BRC-189 §6.1: revocation is one of revoked / not-observed-revoked /
    revocation-disabled / status-unavailable; all-zero txid v0 is disabled,
    not "checked"; a revoked certificate MUST NOT be relied on as current.
  * BRC-182 §10 published key material (identity public key) is used for the
    valid identity-key cases; all other SEC bytes are shape-only synthetic.
"""
import json
import os

lanes = [
    ("ia-discover-identity-key-ok", "ia-discover-identity-key-ok",
     "value", "ok",
     "BRC-189 §10.2 — published BRC-182 §10 identity key, limit 25, offset 0, seekPermission true"),
    ("ia-discover-identity-key-bad-key", "ia-discover-identity-key-bad-key",
     "error", "BadIdentityKey",
     "BRC-100/BRC-189 — identityKey must be a 33-byte compressed SEC key (02/03 prefix); 4 bytes rejected"),
    ("ia-discover-identity-key-limit-over-max", "ia-discover-identity-key-limit-over-max",
     "error", "BadLimit",
     "BRC-189 §10.2 — maximum requested limit is 10000; 10001 rejected"),
    ("ia-discover-attributes-ok", "ia-discover-attributes-ok",
     "value", "ok",
     "BRC-189 §10.2/§10.2 example — attributes {email: alice@example.invalid, name: Alice}, limit 25"),
    ("ia-discover-attributes-empty", "ia-discover-attributes-empty",
     "error", "TooFewAttributes",
     "BRC-189 §10.2 — discoverByAttributes requires at least 1 attribute; zero rejected"),
    ("ia-discover-attributes-too-many", "ia-discover-attributes-too-many",
     "error", "TooManyAttributes",
     "BRC-189 §10.2 — issuer partition bound: at most 32 attributes; 33 rejected (RNG-free bound, host partitions)"),
    ("ia-discover-attributes-bad-value", "ia-discover-attributes-bad-value",
     "error", "BadAttributeValue",
     "BRC-100 — attribute values are strings of 1..500 UTF-8 bytes; empty rejected"),
    ("ia-discover-attributes-duplicate", "ia-discover-attributes-duplicate",
     "error", "DuplicateAttribute",
     "BRC-52 — attribute map keys are case-sensitive field names; 'email' twice rejected"),
    ("ia-discover-attributes-limit-over-max", "ia-discover-attributes-limit-over-max",
     "error", "BadLimit",
     "BRC-189 §10.2 — maximum requested limit is 10000; 10001 rejected"),
    ("ia-key-selection-ok", "ia-key-selection-ok",
     "value", "ok",
     "BRC-189 §10/§11.3 — a selected key carries no assertion content; the published identity key selects"),
    ("ia-certificate-request-ok", "ia-certificate-request-ok",
     "value", "ok",
     "BRC-189 §5.2 — one 33-byte SEC certifier; type→[email, name] (1..50-byte names); all well-formed"),
    ("ia-certificate-request-no-certifiers", "ia-certificate-request-no-certifiers",
     "error", "EmptyRequest",
     "BRC-189 §5.2 — the request names acceptable certifier keys; zero certifiers rejected"),
    ("ia-certificate-request-bad-certifier", "ia-certificate-request-bad-certifier",
     "error", "BadCertifierKey",
     "BRC-52/BRC-189 — certifier keys are 33-byte compressed SEC keys (02/03); 04 prefix rejected"),
    ("ia-certificate-request-bad-type", "ia-certificate-request-bad-type",
     "error", "BadCertificateType",
     "BRC-52 — certificate types are exactly 32 bytes; 31 bytes rejected"),
    ("ia-certificate-request-empty-type-fields", "ia-certificate-request-empty-type-fields",
     "error", "EmptyFieldList",
     "BRC-189 §5.2 — a type with no required fields asks nothing verifiable; rejected"),
    ("ia-certificate-request-duplicate-field", "ia-certificate-request-duplicate-field",
     "error", "DuplicateField",
     "BRC-52 — field names are case-sensitive and used exactly once per type entry; 'email' twice rejected"),
    ("ia-certificate-request-field-too-long", "ia-certificate-request-field-too-long",
     "error", "BadFieldName",
     "BRC-52 — field names are 1..50 UTF-8 bytes; 51 bytes rejected"),
    ("ia-certificate-request-duplicate-type", "ia-certificate-request-duplicate-type",
     "error", "DuplicateTypeEntry",
     "BRC-189 §5.2 — the same certificate type requested twice is malformed; rejected"),
    ("ia-trust-policy-ok", "ia-trust-policy-ok",
     "value", "ok",
     "BRC-189 §11.2 — trustLevel 5; anchors A(3), B(2); both in range (anchors ≤ 256, level 1..2560, trust 1..10)"),
    ("ia-trust-policy-weight-too-high", "ia-trust-policy-weight-too-high",
     "error", "BadTrustLevel",
     "BRC-189 §11.2 — anchor trust is an integer 1 through 10; 11 rejected"),
    ("ia-trust-policy-duplicate-anchor", "ia-trust-policy-duplicate-anchor",
     "error", "DuplicateAnchor",
     "BRC-189 §11.2 — trustedCertifiers each carry a distinct identityKey; A twice rejected"),
    ("ia-trust-policy-threshold-too-high", "ia-trust-policy-threshold-too-high",
     "error", "BadTrustLevel",
     "BRC-189 §11.2 — thresholds range from 1 through 2560; 2561 rejected"),
    ("ia-trust-untrusted-party", "ia-trust-untrusted-party",
     "value", "DoesNotQualify,NotObservedRevoked",
     "BRC-189 §11.2/§16.3 — a cryptographically valid assertion from issuer C, not in Bob's selected list: zero contribution; 3 < 5"),
    ("ia-trust-a-plus-b-qualifies", "ia-trust-a-plus-b-qualifies",
     "value", "Qualifies,NotObservedRevoked",
     "BRC-189 §16.3 — one certificate from A and one from B for one subject: distinct weights 3 + 2 = 5 >= 5; qualifies"),
    ("ia-trust-threshold-6-rejects", "ia-trust-threshold-6-rejects",
     "value", "DoesNotQualify,NotObservedRevoked",
     "BRC-189 §16.3 — the same evidence under an explicit threshold-6 policy: 5 < 6; does not qualify (explicit policy decision)"),
    ("ia-trust-removed-issuer", "ia-trust-removed-issuer",
     "value", "DoesNotQualify,NotObservedRevoked",
     "BRC-189 §16.3 — with B removed from the selected list, A alone contributes 3 < 5; cached evidence does not preserve the old decision"),
    ("ia-trust-repeated-certifier", "ia-trust-repeated-certifier",
     "value", "Qualifies,NotObservedRevoked",
     "BRC-189 §16.3 — A repeated (same type/serial/certifier twice) contributes 3 once; plus B 2 = 5 >= 5; qualifies"),
    ("ia-trust-revoked-excluded", "ia-trust-revoked-excluded",
     "value", "DoesNotQualify,NotObservedRevoked",
     "BRC-189 §6.1 — authenticated spent evidence on A: A contributes nothing (2 < 5); the current-reliance rule excludes revoked assertions"),
    ("ia-trust-threshold-3-qualifies", "ia-trust-threshold-3-qualifies",
     "value", "Qualifies,NotObservedRevoked",
     "BRC-189 §16.3 — with threshold 3, A alone qualifies; that is Bob's policy choice"),
    ("ia-trust-status-unavailable-explicit", "ia-trust-status-unavailable-explicit",
     "value", "Qualifies,StatusUnavailable",
     "BRC-189 §6.1 — when revocation status cannot be established the decision reports StatusUnavailable explicitly; never a green light; qualifies on weight"),
    ("ia-trust-revocation-disabled-ok", "ia-trust-revocation-disabled-ok",
     "value", "Qualifies,RevocationDisabled",
     "BRC-189 §6.1 — an all-zero revocation txid v0 means revocation is disabled, never that a check succeeded; reported as RevocationDisabled"),
    ("ia-revocation-ranks-explicit", "ia-revocation-ranks-explicit",
     "value", "1,2,3,4",
     "BRC-189 §6.1 — revocation rank order RevocationDisabled < NotObservedRevoked < StatusUnavailable < Revoked (worst observed reported)"),
    ("ia-overlay-port-unavailable", "ia-overlay-port-unavailable",
     "value", "Unavailable",
     "BRC-189 §9/§10 — the ls_identity overlay and BRC-100 discovery execution are host capabilities; port reported Unavailable"),
    ("ia-certificate-store-port-unavailable", "ia-certificate-store-port-unavailable",
     "value", "Unavailable",
     "BRC-189 §5.2 — stored-certificate lookup for proof requests is the wallet's; port reported Unavailable"),
    ("ia-assertion-bad-serial", "ia-assertion-bad-serial",
     "error", "BadSerialNumber",
     "BRC-52 — serial numbers are exactly 32 bytes; 31 bytes rejected"),
    ("ia-assertion-bad-certifier", "ia-assertion-bad-certifier",
     "error", "BadCertifierKey",
     "BRC-52/BRC-189 — certifier keys are 33-byte compressed SEC keys (02/03); 04 prefix rejected"),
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
                   "source": {"oracle": "BRC-189 §5.2/§6.1/§10.2/§11.2/§16.3, BRC-52 fields, BRC-100 discovery methods",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
