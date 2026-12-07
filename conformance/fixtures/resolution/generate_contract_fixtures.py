#!/usr/bin/env python3
"""
Regenerate the resolution contract corpus (bsv-plan-cat-resolution).

  conformance/fixtures/resolution/contract_fixtures.jsonl

Sources:
  BRC-26 (Universal Hash Resolution Protocol): the advertisement-token
    boundary — protocol prefix, 32-byte content hash, HTTPS url, UTF-8
    decimal expiryTime/contentLength (checked uint64 parse).
  BRC-35 (Layered Key-Value Store): global and local KV token record
    boundaries; the global query-schema records (at-least-one-selector;
    tagQueryMode all|any; sortOrder asc|desc); canonical ls_kvstore/tm_kvstore
    names. The PushDrop framing itself is BRC-48 territory and is NOT parsed.
  BRC-167 (CHIRP v1): the immutable Merkle-object node boundary — common
    prefix, canonical CompactSize, 41-byte child references, 256-child and
    65536-byte node ceilings, 16384-byte aggregate extension ceiling,
    extension registry rules, mediaType extension, the empty-stream rule, and
    the pinned BRC-167 golden vectors (empty / hello / hello+mediaType root
    bytes, their SHA-256 root hashes and identifiers).
Expected bytes never come from the implementation under test.
Self-contained; pure stdlib.
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

cases = []

def add(cid, capability, expected_value, source_oracle, note, kind=None):
    k = kind or ("error" if expected_value[:1].isupper() else "value")
    cases.append({
        "id": cid,
        "capability": capability,
        "args": [],
        "expected": {"kind": k, "value": expected_value},
        "source": {"oracle": source_oracle, "note": note},
    })

# --- BRC-26 (UHRP advertisement boundary) ---
add("uhrp-ok", "uhrp-ok", "ok",
    "BRC-26 §Specification (UHRP advertisement token: prefix, address, hash, url, expiryTime, contentLength, signature)",
    "well-formed advert bound to the pinned BRC-167 hello-root hash (93 bytes, contentLength '93')")
add("uhrp-rej-prefix", "uhrp-rej-prefix", "BadPrefix",
    "BRC-26 §Specification (Protocol prefix: value 1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG)",
    "prefix field carries the wrong string (last char U->H)")
add("uhrp-rej-url", "uhrp-rej-url", "BadUrl",
    "BRC-26 §Specification (<url>: The HTTPS URL where the host is advertising)",
    "plain http url rejected; https required")
add("uhrp-rej-hash-length", "uhrp-rej-hash-length", "BadHashLength",
    "BRC-26 §Specification (<hash>: The next 32 bytes are the SHA-256 hash of the content)",
    "content hash field is 31 bytes")
add("uhrp-rej-expiry-nonnumeric", "uhrp-rej-expiry-nonnumeric", "BadDecimal",
    "BRC-26 §Specification (<expiryTime>: A UTF-8 encoded version of a decimal integer)",
    "'12x4' is not a decimal integer")
add("uhrp-rej-content-length-overflow", "uhrp-rej-content-length-overflow", "BadDecimal",
    "BRC-26 §Specification (<contentLength>: decimal integer; fail clean rather than round or truncate)",
    "'18446744073709551616' = 2^64; the advert boundary flattens field-level parse failures to BadDecimal (the exact clean-fail is pinned separately by decimal-rej-overflow)")
add("decimal-ok-max-uint64", "decimal-ok-max-uint64", "ok",
    "BRC-167 §Integer and Extension Encoding (uint64 range 0 .. 2^64-1)",
    "'18446744073709551615' = 2^64-1 accepted exactly")
add("decimal-rej-overflow", "decimal-rej-overflow", "DecimalOverflow",
    "BRC-167 §Integer and Extension Encoding / BRC-26 §Specification (fail clean rather than round or truncate)",
    "'18446744073709551616' = 2^64 rejected with a typed overflow; never rounded or truncated")
add("decimal-rej-empty", "decimal-rej-empty", "BadDecimal",
    "BRC-26 §Specification (expiryTime/contentLength are nonempty decimal integers)",
    "empty field rejected")

# --- BRC-35 (KV token records) ---
add("kv-global-ok", "kv-global-ok", "ok",
    "BRC-35 §3.2 (global token: protocolID, key, value, controller, tags, signature)",
    "tagged form: 33-byte controller (prefix 0x02), JSON-tuple protocolID, JSON-array tags, nonempty signature")
add("kv-global-ok-legacy", "kv-global-ok-legacy", "ok",
    "BRC-35 §3.2 (legacy no-tags form; emitters MAY omit the tags field for compatibility)",
    "legacy form without tags accepted")
add("kv-global-rej-protocol-shape", "kv-global-rej-protocol-shape", "BadProtocolId",
    "BRC-35 §2.2 (protocolID is encoded as the UTF-8 JSON serialization of the wallet protocol tuple)",
    "protocolID field lacks the [...] JSON-tuple shape")
add("kv-global-rej-controller-prefix", "kv-global-rej-controller-prefix", "BadController",
    "BRC-35 §3.2/§2.2 (controller is the raw bytes of the compressed public key; prefix 0x02/0x03)",
    "controller prefix byte 0x04")
add("kv-global-rej-tags-not-json-array", "kv-global-rej-tags-not-json-array", "BadTags",
    "BRC-35 §2.2 (tags are encoded as the UTF-8 JSON serialization of a string array)",
    "tags field lacks the [...] JSON-array shape")
add("kv-global-rej-signature-empty", "kv-global-rej-signature-empty", "BadSignature",
    "BRC-35 §3.3 (the signature field MUST be the final field and nonempty-bearing)",
    "signature field is zero bytes")
add("kv-local-fields-ok-1", "kv-local-fields-ok-1", "ok",
    "BRC-35 §4.4 (local parsers MUST accept one-field payloads)",
    "one field accepted")
add("kv-local-fields-ok-2", "kv-local-fields-ok-2", "ok",
    "BRC-35 §4.4 (local parsers MUST accept two-field payloads)",
    "two fields accepted")
add("kv-local-fields-rej-0", "kv-local-fields-rej-0", "BadFieldCount",
    "BRC-35 §4.4 (payloads with zero fields MUST be treated as invalid local KV tokens)",
    "zero fields rejected")
add("kv-local-fields-rej-3", "kv-local-fields-rej-3", "BadFieldCount",
    "BRC-35 §4.4 (payloads with more than two fields MUST be treated as invalid local KV tokens)",
    "three fields rejected")
add("kv-query-ok", "kv-query-ok", "ok",
    "BRC-35 §3.5 (queries MUST include at least one selector from key, controller, protocolID, or tags)",
    "key selector alone satisfies the rule")
add("kv-query-rej-no-selector", "kv-query-rej-no-selector", "BadSelector",
    "BRC-35 §3.5 (Queries MUST include at least one selector)",
    "empty query object rejected")
add("kv-query-rej-mode", "kv-query-rej-mode", "BadTagQueryMode",
    "BRC-35 §3.5 (tagQueryMode is 'all'|'any'; omitted means 'all')",
    "tagQueryMode 'some' rejected")
add("kv-query-rej-sort", "kv-query-rej-sort", "BadSortOrder",
    "BRC-35 §3.5 (sortOrder is 'asc'|'desc')",
    "sortOrder 'sideways' rejected")
add("kv-canonical-names-ok", "kv-canonical-names-ok", "ok",
    "BRC-35 §3.1 / Conformance Appendix C (canonical names ls_kvstore, tm_kvstore)",
    "ls_kvstore recognised as canonical")
add("kv-canonical-names-rej", "kv-canonical-names-rej", "bad-name",
    "BRC-35 §3.1 / Conformance Appendix C (canonical names ls_kvstore, tm_kvstore)",
    "ls_other is not the canonical name")

# --- BRC-167 (CHIRP node boundary; pinned golden vectors) ---
add("chirp-ok-empty", "chirp-ok-empty", "ok",
    "BRC-167 §Minimal golden vectors (empty logical content) + §Root node / §Empty stream rule",
    "BRC-pinned empty-content rootBytes (52 bytes) parse and pass the empty-stream rule (contentHash = SHA-256(empty))")
add("chirp-ok-hello", "chirp-ok-hello", "ok",
    "BRC-167 §Minimal golden vectors (UTF-8 hello)",
    "BRC-pinned hello rootBytes (93 bytes) parse and pass the length-sum rule")
add("chirp-ok-mediatype", "chirp-ok-mediatype", "ok",
    "BRC-167 §v1 extension registry (type 1 mediaType, root only, advisory) + §Minimal golden vectors (hello with mediaType = text/plain)",
    "root carrying the pinned mediaType extension passes the mediaType rule")
add("chirp-ok-branch", "chirp-ok-branch", "ok",
    "BRC-167 §Branch node (1..256 children; sum of child lengths MUST equal the branch logicalLength)",
    "minimal 1-child branch node parses")
add("chirp-rej-magic", "chirp-rej-magic", "BadMagic",
    "BRC-167 §Common prefix (magic: ASCII CHIRP 43 48 49 52 50)",
    "first magic byte corrupted (C -> X)")
add("chirp-rej-major", "chirp-rej-major", "BadMajorVersion",
    "BRC-167 §Common prefix (majorVersion: uint8 1; unknown major MUST be rejected)",
    "majorVersion 2 rejected")
add("chirp-rej-nodekind", "chirp-rej-nodekind", "BadNodeKind",
    "BRC-167 §Common prefix (nodeKind: uint8 0 root, 1 branch; unknown kinds MUST be rejected)",
    "nodeKind 2 rejected")
add("chirp-rej-childkind", "chirp-rej-childkind", "BadChildKind",
    "BRC-167 §Child reference (childKind: uint8 0 blob, 1 branch; unknown kinds MUST be rejected)",
    "child childKind 7 rejected")
add("chirp-rej-truncated", "chirp-rej-truncated", "TruncatedNode",
    "BRC-167 §Common prefix / §Root node (the node body is exactly as many bytes as declared)",
    "hello rootBytes missing the final byte")
add("chirp-rej-trailing", "chirp-rej-trailing", "TrailingBytes",
    "BRC-167 §Root node (no bytes may follow the extension vector)",
    "hello rootBytes with one extra trailing byte")
add("chirp-rej-length-mismatch", "chirp-rej-length-mismatch", "LengthMismatch",
    "BRC-167 §Root node (The sum of child logicalLength values MUST equal the root logicalLength)",
    "root logicalLength changed 5 -> 6; child sum no longer matches")
add("chirp-rej-nonminimal-compactsize", "chirp-rej-nonminimal-compactsize", "BadCompactSize",
    "BRC-167 §CompactSize (The shortest possible representation MUST be used; a decoder MUST reject a non-minimal CompactSize value)",
    "childCount encoded fd 01 00 (2-byte value 1) rejected as non-minimal")
add("chirp-rej-branch-zero-children", "chirp-rej-branch-zero-children", "BadChildCount",
    "BRC-167 §Branch node (A branch MUST contain between 1 and 256 children)",
    "branch with zero children rejected")
add("chirp-rej-branch-length-mismatch", "chirp-rej-branch-length-mismatch", "LengthMismatch",
    "BRC-167 §Branch node (The sum of child lengths MUST equal the branch length)",
    "branch logicalLength changed 5 -> 6")
add("chirp-rej-mediatype-on-branch", "chirp-rej-mediatype-on-branch", "BadExtension",
    "BRC-167 §v1 extension registry (mediaType: root only) + §Extensions (A known extension appearing on a node kind for which it is not registered MUST be rejected)",
    "type 1 mediaType present on a branch node rejected")
add("chirp-rej-media-type-charset", "chirp-rej-media-type-charset", "BadExtension",
    "BRC-167 §v1 extension registry (mediaType: exactly one '/'; lower-case ASCII media-type essence)",
    "mediaType value with zero '/' rejected")
add("chirp-rej-critical-unknown-ext", "chirp-rej-critical-unknown-ext", "BadExtension",
    "BRC-167 §Extensions (Even-numbered types are critical; a consumer that does not understand a critical extension MUST reject the node)",
    "unknown even extension type 2 rejected")
add("chirp-ext-advisory-ok", "chirp-ext-advisory-ok", "ok",
    "BRC-167 §Extensions (Odd-numbered types are advisory; a consumer MAY ignore an unknown advisory extension after enforcing its length and the general resource limits)",
    "unknown odd extension type 3 accepted")
add("chirp-rej-extension-order", "chirp-rej-extension-order", "BadExtension",
    "BRC-167 §Extensions (Extension entries MUST be strictly ordered by ascending extensionType and MUST NOT repeat a type)",
    "two extension entries of type 3 rejected (not ascending)")
add("chirp-object-hash-ok", "chirp-object-hash-ok", "ok",
    "BRC-167 §Cryptographic Construction (objectHash = SHA-256 of the exact stored object bytes; BRC-167 §Minimal golden vectors: hello rootHash)",
    "SHA-256 of the pinned hello rootBytes reproduces the pinned rootHash")
add("chirp-object-hash-rej", "chirp-object-hash-rej", "NodeHashMismatch",
    "BRC-167 §Resolution and Verification step 8 (verify every complete object hash)",
    "expected hash does not match the object bytes")
add("binding-ok", "binding-ok", "ok",
    "BRC-167 §Advertisement meaning (hash is the SHA-256 of the exact root-node bytes; contentLength is the serialized root-node byte length) + BRC-26 §Specification",
    "advertised content_hash and contentLength ('93') bind to the pinned hello rootBytes")
add("binding-rej-hash", "binding-rej-hash", "NodeHashMismatch",
    "BRC-167 §Advertisement meaning (hash is the SHA-256 of the exact root-node bytes)",
    "advertised content_hash does not match the root bytes")
add("binding-rej-length", "binding-rej-length", "LengthMismatch",
    "BRC-167 §Advertisement meaning (contentLength is the serialized root-node byte length, not the logical content length)",
    "advertised contentLength ('52') does not match the root-node byte length (93)")
add("chirp-uri-ok", "chirp-uri-ok", "ok",
    "BRC-167 §Root addressing (chirp://<rootIdentifier>; lower-case producers)",
    "pinned BRC-167 chirp URL (hello rootIdentifier) accepted")
add("chirp-uri-compact-ok", "chirp-uri-compact-ok", "ok",
    "BRC-167 §Root addressing (Parsers MAY accept the equivalent compact form chirp:<rootIdentifier>, but MUST canonicalize it to the double-slash form)",
    "compact form accepted at the boundary (canonicalization is the caller's duty)")
add("chirp-to-uhrp", "chirp-to-uhrp", "uhrp://XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC",
    "BRC-167 §Root addressing (chirp://<rootIdentifier> derives uhrp://<rootIdentifier> without hashing again)",
    "the derivation replaces the scheme only; the identifier is carried verbatim")
add("chirp-uri-rej-base58", "chirp-uri-rej-base58", "BadChirpUri",
    "BRC-167 §Root addressing (rootIdentifier MUST be a valid BRC-26 UHRP object identifier: Base58Check)",
    "identifier contains '0', 'O', 'I', 'l' — outside the Base58 alphabet")
add("chirp-uri-rej-query", "chirp-uri-rej-query", "BadChirpUri",
    "BRC-167 §Root addressing (The canonical URI MUST NOT contain user information, a port, path segments, query parameters, or a fragment)",
    "query component rejected by the identifier alphabet")
add("chirp-uri-rej-path", "chirp-uri-rej-path", "BadChirpUri",
    "BRC-167 §Root addressing (The canonical URI MUST NOT contain path segments)",
    "trailing slash rejected by the identifier alphabet")

# --- Ports (host duties; never performed here) ---
add("port-uhrp-resolve", "port-uhrp-resolve", "unavailable",
    "BRC-26 §Status Note / BRC-167 §Relationship to UHRP (ls_uhrp lookup execution is a host duty)",
    "the UHRP resolution-execution port is typed Unavailable")
add("port-chirp-storage", "port-chirp-storage", "unavailable",
    "BRC-167 §Complete-Host HTTP Retrieval Profile (serving closure objects is a host duty)",
    "the storage port is typed Unavailable")
add("port-chirp-fetch", "port-chirp-fetch", "unavailable",
    "BRC-167 §Complete-Host HTTP Retrieval Profile (GET of the object route is a host duty)",
    "the fetch port is typed Unavailable")
add("port-kv-lock-link-available", "port-kv-lock-link-available", "available",
    "BRC-35 §3.2 (the PushDrop lock is derived under the same protocolID and key scope; linkage is crypto)",
    "global lock linkage uses the BRC-43 public counterparty")
add("port-kv-signature-available", "port-kv-signature-available", "available",
    "BRC-35 §3.3 (Readers MUST verify the appended signature before accepting the token)",
    "global field signatures have ECDSA verification")
add("port-kv-encrypt-available", "port-kv-encrypt-available", "available",
    "BRC-35 §4.5 (the wallet MUST encrypt the value using protocolID [2, context], keyID key)",
    "local value encryption and authenticated opening use BRC-2")

jsonl = os.path.join(HERE, 'contract_fixtures.jsonl')
with open(jsonl, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write(json.dumps(c, sort_keys=False) + '\n')
batch = os.path.join(HERE, 'contract_fixtures.txt')
with open(batch, 'w', encoding='utf-8', newline='\n') as f:
    for c in cases:
        f.write('{}|{}|value|{}\n'.format(c['id'], c['capability'], c['expected']['value']))

print('wrote', jsonl, '(%d fixtures)' % len(cases))
