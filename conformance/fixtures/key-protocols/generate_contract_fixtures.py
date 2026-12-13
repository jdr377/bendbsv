#!/usr/bin/env python3
"""Regenerate the key-protocols contract corpus (bsv-plan-cat-key-protocols).

  conformance/fixtures/key-protocols/contract_fixtures.jsonl

Sources: BRC-44 (reserved namespaces), BRC-84 (Linked Key Derivation),
BRC-86 (BAD Privacy invoice framing). Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

KEY_VALID = "02" + "a" * 64           # 66 hex chars, SEC-1 compressed
KEY_WIDE = "02" + "a" * 65            # 67 hex chars, wrong width
NONCE = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
SIG = "7f8a9b0c1d2e3f405162738495a6b7c8d"
KEY_ID = "deck mask 1"

def record_string() -> str:
    return "2-BAD Privacy-%s %s %s %s" % (KEY_VALID, NONCE, SIG, KEY_ID)

def record_wide_key() -> str:
    return "2-BAD Privacy-%s %s %s %s" % (KEY_WIDE, NONCE, SIG, KEY_ID)

def record_trailing_space() -> str:
    return "2-BAD Privacy-%s %s %s " % (KEY_VALID, NONCE, SIG)

def record_bad_nonce() -> str:
    return "2-BAD Privacy-%s 00gg11 %s %s" % (KEY_VALID, SIG, KEY_ID)

cases = []

def add(cid, capability, expected_value, source_oracle, note):
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": "value", "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

add("keyproto-admin-reserved-sign", "keyproto-admin-reserved-sign", "AdminReserved",
    "BRC-44 §Fully internal namespaces (any protocol ID starting with `admin` is reserved regardless of level)",
    "admin-prefixed protocol rejected for a private-key operation")
add("keyproto-admin-reserved-verify", "keyproto-admin-reserved-verify", "AdminReserved",
    "BRC-44 §Fully internal namespaces (any protocol ID starting with `admin` is reserved regardless of level)",
    "admin-prefixed protocol rejected for signature verification too; no method carve-out")
add("keyproto-brc29-sign", "keyproto-brc29-sign", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (signing/encryption/decryption/HMAC/linkage rejected at every level)",
    "private-key operation against `3241645161d8` rejected")
add("keyproto-brc29-decrypt", "keyproto-brc29-decrypt", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (signing/encryption/decryption/HMAC/linkage rejected at every level)",
    "decryption against `3241645161d8` rejected")
add("keyproto-brc29-public-derivation", "keyproto-brc29-public-derivation", "ok",
    "BRC-44 §BRC-29 payment namespace (public derivation remains available under ordinary permissions)",
    "public derivation carve-out accepted")
add("keyproto-brc29-signature-verify", "keyproto-brc29-signature-verify", "ok",
    "BRC-44 §BRC-29 payment namespace (signature verification remains available under ordinary permissions)",
    "signature verification carve-out accepted")
add("keyproto-regular-protocol", "keyproto-regular-protocol", "ok",
    "BRC-44 §Fully internal namespaces (an ordinary, unreserved application protocol)",
    "unreserved protocol passes under ordinary permissions")
add("keyproto-admin-alias-sign", "keyproto-admin-alias-sign", "AdminReserved",
    "BRC-44 §Fully internal namespaces (normalize under BRC-43 before prefix check)",
    "mixed-case padded admin alias rejected for signing")
add("keyproto-admin-alias-verify", "keyproto-admin-alias-verify", "AdminReserved",
    "BRC-44 §Fully internal namespaces (normalize under BRC-43 before prefix check)",
    "mixed-case padded admin alias rejected for signature verification too")
add("keyproto-brc29-alias-sign", "keyproto-brc29-alias-sign", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (normalize under BRC-43 before exact match)",
    "mixed-case padded payment alias rejected for signing")
add("keyproto-brc29-alias-encrypt", "keyproto-brc29-alias-encrypt", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (normalize under BRC-43 before exact match)",
    "mixed-case padded payment alias rejected for encryption")
add("keyproto-brc29-alias-hmac", "keyproto-brc29-alias-hmac", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (normalize under BRC-43 before exact match)",
    "mixed-case padded payment alias rejected for HMAC")
add("keyproto-brc29-alias-linkage", "keyproto-brc29-alias-linkage", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (normalize under BRC-43 before exact match)",
    "mixed-case padded payment alias rejected for specific key linkage")
add("keyproto-brc29-alias-pub", "keyproto-brc29-alias-pub", "ok",
    "BRC-44 §BRC-29 payment namespace (public derivation carve-out after normalization)",
    "mixed-case padded payment alias accepted for public derivation")
add("keyproto-brc29-alias-verify", "keyproto-brc29-alias-verify", "ok",
    "BRC-44 §BRC-29 payment namespace (signature verification carve-out after normalization)",
    "mixed-case padded payment alias accepted for signature verification")
add("keyproto-brc29-suffix-sign", "keyproto-brc29-suffix-sign", "ok",
    "BRC-44 §BRC-29 payment namespace (exact match only; suffixed protocol is distinct)",
    "suffixed protocol `3241645161d8 extra` permitted for signing")
add("keyproto-root-linkage-denied", "keyproto-root-linkage-denied", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (root counterparty linkage exposes payment keys)",
    "zero-protocol root linkage gate rejects unconditionally")
add("keyproto-root-linkage-regular-denied", "keyproto-root-linkage-regular-denied", "Brc29Payment",
    "BRC-44 §BRC-29 payment namespace (root counterparty linkage has no protocol scoping)",
    "protocol_ok(_, RootLinkage) rejects even when passed an ordinary protocol string")
add("keyproto-linked-public-ok", "keyproto-linked-public-ok", "ok",
    "BRC-84 §Public Key Derivation (masterPubKey + counterpartyPubKey + invoice; anyone may derive)",
    "valid linked public-derivation request; SEC-1 widths checked")
add("keyproto-linked-public-badmaster", "keyproto-linked-public-badmaster", "BadMasterPublicKey",
    "BRC-84 §Identity Keys (master public key, compressed SEC-1)",
    "malformed master public key rejected before any HMAC/point step")
add("keyproto-linked-public-empty-invoice", "keyproto-linked-public-empty-invoice", "BadInvoice",
    "BRC-84 §Key Derivation Process (invoice number is required for derivation)",
    "empty invoice rejected before any arithmetic")
add("keyproto-linked-private-ok", "keyproto-linked-private-ok", "ok",
    "BRC-84 §Private Key Derivation (masterPrivKey + masterPubKey + counterpartyPubKey + invoice)",
    "valid linked private-derivation request; owner-only step, SEC-1 + scalar nonzero checked")
add("keyproto-bad-privacy-ok", "keyproto-bad-privacy-ok", "ok",
    "BRC-86 §Specification (`2-BAD Privacy-<key> <nonce> <sig> <keyID>` framing; key 66 hex chars)",
    "valid BAD Privacy invoice; keyID may contain spaces; verification arithmetic stays behind the port")
add("keyproto-bad-privacy-framing", "keyproto-bad-privacy-framing", "BadPrivacyParse",
    "BRC-86 §Specification (invoice number framing `2-BAD Privacy-<key> <nonce> <sig> <keyID>`)",
    "wrong framing prefix rejected")
add("keyproto-bad-privacy-keywidth", "keyproto-bad-privacy-keywidth", "BadPrivacyKeyField",
    "BRC-86 §Specification (key field is the serialized compressed key: 66 lowercase hex chars)",
    "67-hex key field rejected")
add("keyproto-bad-privacy-nonce-field", "keyproto-bad-privacy-nonce-field", "BadPrivacyNonceField",
    "BRC-86 §Specification (nonce field; lowercase hex bytes)",
    "nonce containing a non-hex character rejected")
add("keyproto-bad-privacy-empty-keyid", "keyproto-bad-privacy-empty-keyid", "BadPrivacyParse",
    "BRC-86 §Specification (`<keyID>` is the tail of the framing; empty tail is malformed)",
    "trailing-space invoice rejected at framing; recorded as AMBIGUITY-preserving outcome")
add("keyproto-linked-derive-port", "keyproto-linked-derive-port", "available",
    "BRC-84 §Key Derivation Process (HMAC, scalar multiplication and elliptic-curve addition)",
    "checked linked public and private derivation is available")
add("keyproto-bad-privacy-verify-port", "keyproto-bad-privacy-verify-port", "available",
    "BRC-86 §Specification / BRC-3 (BRC-3 ECDSA verification using the anyone counterparty)",
    "checked BRC-86 invoice verification is available")

with open(os.path.join(HERE, 'contract_fixtures.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
with open(os.path.join(HERE, 'contract_fixtures.txt'), 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))
print('wrote', os.path.join(HERE, 'contract_fixtures.jsonl'), '(%d lanes)' % len(cases))
