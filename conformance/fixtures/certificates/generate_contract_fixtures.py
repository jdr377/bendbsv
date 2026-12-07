#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/certificates/contract_fixtures.jsonl.

Every lane cites ReferenceRepos/BRCs (0052 identity certificates, 0053
certificate creation and revelation). The expected values are the PUBLISHED
conformance checks from BRC-52 (UTF-8 byte lengths for U+00E9 vs U+0065
U+0301; the `02 c3 a9 04 41 51 3d 3d` field-entry vector) plus locally
derived structural expectations pinned here by construction. No host crypto
is used and no certificate is signed anywhere in this suite.

Run: python3 conformance/fixtures/certificates/generate_contract_fixtures.py
"""

import json
import os

AC = "c3a9"                       # U+00E9 LATIN SMALL LETTER E WITH ACUTE (2 bytes)
E_COMBINING = "65cc81"            # U+0065 U+0301 e + COMBINING ACUTE (3 bytes)
EM_DASH_IN = "41513d3d"           # ASCII "AQ==" - the Base64 ciphertext text, NOT the decoded byte
SENTINEL_TXID = "00" * 32
SENTINEL_TEXT_TAIL = ".0"
MAX_VOUT = "4294967295"


def h(b: bytes) -> str:
    return b.hex()


def lanes():
    L = []

    def add(i, cap, args, kind, value, src, note):
        L.append({
            "id": i,
            "capability": cap,
            "args": args,
            "expected": {"kind": kind, "value": value},
            "source": {
                "oracle": "published protocol vectors and checked-type laws (no host crypto)",
                "revision": src,
                "note": note,
            },
        })

    # ---- Field entries (BRC-52 §Field Encoding and Historical Ordering) ----
    src52 = "ReferenceRepos/BRCs/peer-to-peer/0052.md (Compatibility and Serialization Checks, checks 1 and 2)"
    add("field-entry-ac", "field-entry", [AC, EM_DASH_IN], "ok", "02c3a90441513d3d", src52,
        "published check 2: name 'é' (U+00E9) + value 'AQ==' frame as 02 c3 a9 04 41 51 3d 3d")
    add("field-entry-combining-e", "field-entry", [E_COMBINING, EM_DASH_IN], "ok",
        "0365cc810441513d3d", src52,
        "published check 1: 'e'+U+0301 is a 3-byte name and frames distinctly from U+00E9")
    add("field-entry-50-byte-name-ok", "field-entry", ["41" * 50, EM_DASH_IN], "ok",
        h(bytes([50]) + b"A" * 50 + bytes([4]) + b"AQ=="), "ReferenceRepos/BRCs/peer-to-peer/0052.md (CertificateFieldName 1..50 UTF-8 bytes)",
        "name length 50 is the accepted upper bound")
    add("field-entry-51-byte-name", "field-entry", ["41" * 51, EM_DASH_IN], "error", "BadFieldName",
        "ReferenceRepos/BRCs/peer-to-peer/0052.md (CertificateFieldName 1..50 UTF-8 bytes)",
        "name length 51 exceeds the 50-byte bound")
    add("field-entry-empty-name", "field-entry", ["", EM_DASH_IN], "error", "BadFieldName",
        "ReferenceRepos/BRCs/peer-to-peer/0052.md",
        "field names are at least one byte")
    add("field-entry-invalid-utf8", "field-entry", ["ff", EM_DASH_IN], "error", "BadFieldName",
        "ReferenceRepos/BRCs/peer-to-peer/0052.md",
        "field names are UTF-8 bytes; bare 0xff is not valid UTF-8")
    add("field-entry-overlong-utf8", "field-entry", ["c0af", EM_DASH_IN], "error", "BadFieldName",
        "ReferenceRepos/BRCs/peer-to-peer/0052.md",
        "overlong encodings are rejected by strict UTF-8 validation")
    add("field-entry-empty-value", "field-entry", ["41", ""], "ok", "014100",
        "ReferenceRepos/BRCs/peer-to-peer/0052.md",
        "an empty Base64 string is a 0-byte value field; only the name bound applies")

    # ---- Type and serial (32 bytes each; Base64 in JSON) ----
    src_t = "ReferenceRepos/BRCs/peer-to-peer/0052.md (Core Certificate tables)"
    add("certificate-type-ok", "certificate-type", ["07" * 32], "ok", "-", src_t, "exactly 32 bytes")
    add("certificate-type-31", "certificate-type", ["07" * 31], "error", "BadType", src_t, "31 bytes is short")
    add("certificate-type-33", "certificate-type", ["07" * 33], "error", "BadType", src_t, "33 bytes is long")
    add("certificate-serial-ok", "certificate-serial", ["09" * 32], "ok", "-", src_t, "exactly 32 bytes")
    add("certificate-serial-31", "certificate-serial", ["09" * 31], "error", "BadSerial", src_t, "31 bytes is short")
    add("certificate-serial-33", "certificate-serial", ["09" * 33], "error", "BadSerial", src_t, "33 bytes is long")

    # ---- Identity keys (33-byte compressed shape) ----
    src_k = "ReferenceRepos/BRCs/peer-to-peer/0052.md (subject/certifier 33-byte compressed secp256k1)"
    add("identity-key-even-ok", "identity-key", ["02" + "11" * 32], "ok", "-", src_k, "compressed prefix 02")
    add("identity-key-odd-ok", "identity-key", ["03" + "12" * 32], "ok", "-", src_k, "compressed prefix 03")
    add("identity-key-anyone-marker", "identity-key", ["00"], "error", "BadIdentityKey", src_k,
        "the 0x00 anyone marker is not a certificate identity key")
    add("identity-key-uncompressed", "identity-key", ["04" + "11" * 32], "error", "BadIdentityKey", src_k,
        "uncompressed SEC keys are rejected by the compressed-shape rule")
    add("identity-key-32-bytes", "identity-key", ["11" * 32], "error", "BadIdentityKey", src_k, "32 bytes is short")
    add("identity-key-34-bytes", "identity-key", ["02" + "11" * 33], "error", "BadIdentityKey", src_k, "34 bytes is long")

    # ---- Revocation outpoint text form: <64-hex txid>.<decimal vout> ----
    src_r = "ReferenceRepos/BRCs/peer-to-peer/0052.md (RevocationOutpoint table and disabled sentinel)"

    def text_lane(s: str) -> str:
        return h(s.encode("ascii"))

    add("outpoint-text-disabled-sentinel", "outpoint-text", [text_lane(SENTINEL_TXID + SENTINEL_TEXT_TAIL)], "ok", "-", src_r,
        "the disabled sentinel 0000...0000.0 parses")
    add("outpoint-text-max-vout", "outpoint-text", [text_lane("ff" * 32 + "." + MAX_VOUT)], "ok", "-", src_r,
        "vout 4294967295 (U32 max) parses")
    add("outpoint-text-overflow-vout", "outpoint-text", [text_lane(SENTINEL_TXID + ".4294967296")], "error", "BadRevocation", src_r,
        "vout one above U32 max is rejected")
    add("outpoint-text-leading-zero-vout", "outpoint-text", [text_lane(SENTINEL_TXID + ".01")], "error", "BadRevocation", src_r,
        "vout with a leading zero is not canonical")
    add("outpoint-text-empty-vout", "outpoint-text", [text_lane(SENTINEL_TXID + ".")], "error", "BadRevocation", src_r,
        "a trailing dot with no vout is rejected")
    add("outpoint-text-no-dot", "outpoint-text", [text_lane(SENTINEL_TXID + "0")], "error", "BadRevocation", src_r,
        "the text form always carries exactly one '.' separator")
    add("outpoint-text-short-txid", "outpoint-text", [text_lane("00" * 31 + ".1")], "error", "BadRevocation", src_r,
        "txid is exactly 32 bytes (64 hex digits)")
    add("outpoint-text-long-txid", "outpoint-text", [text_lane("00" * 33 + ".1")], "error", "BadRevocation", src_r,
        "more than 64 hex digits is rejected")
    add("outpoint-text-nonhex-txid", "outpoint-text", [text_lane("zz" + "00" * 31 + ".1")], "error", "BadRevocation", src_r,
        "non-hex txid characters are rejected")
    add("outpoint-text-empty", "outpoint-text", [""], "error", "BadRevocation", src_r,
        "empty input is rejected")

    # ---- Revocation-disabled check (bool lane) ----
    add("revocation-disabled-sentinel", "revocation-disabled", [SENTINEL_TXID, "00000000"], "bool", "true", src_r,
        "all-zero txid with vout 0 is the disabled sentinel")
    add("revocation-disabled-nonzero-vout", "revocation-disabled", [SENTINEL_TXID, "00000001"], "bool", "false", src_r,
        "zero txid with a nonzero vout is not the sentinel")
    add("revocation-disabled-nonzero-txid", "revocation-disabled", ["01" + "00" * 31, "00000000"], "bool", "false", src_r,
        "a nonzero txid is revocation-active")

    # ---- Structural signature width policy (1..72 octets) ----
    src_s = "ReferenceRepos/BRCs/peer-to-peer/0052.md (signature table; SDK MAX_CERTIFICATE_SIGNATURE_BYTES = 72)"
    add("signature-72-bytes", "signature", ["30" * 72], "ok", "-", src_s, "72 bytes is the accepted upper bound")
    add("signature-73-bytes", "signature", ["30" * 73], "error", "BadSignature", src_s, "73 bytes exceeds the DER ECDSA bound")
    add("signature-empty", "signature", [""], "error", "BadSignature", src_s, "a signature is at least one byte")

    # ---- Keyring values (Base64(IV(32) || ct || tag(16)); IV 32 bytes) ----
    src_k2 = "ReferenceRepos/BRCs/peer-to-peer/0052.md (Keyring Encryption; BRC-2 behavior)"
    add("keyring-value-48-bytes", "keyring-value", ["00" * 48], "bool", "true", src_k2,
        "48 bytes is IV(32) || empty ciphertext || tag(16), the accepted minimum")
    add("keyring-value-47-bytes", "keyring-value", ["00" * 47], "bool", "false", src_k2,
        "47 bytes cannot hold IV || tag")
    add("keyring-value-64-bytes", "keyring-value", ["00" * 64], "bool", "true", src_k2,
        "a typical keyring value is accepted")

    # ---- Exact structural-record examples formerly in LAWS.bend ----
    src_core = (
        "BRC-52 Certificate Binary Format and Field Encoding and Historical Ordering "
        "(99ee33ea5980313a5c2b01a02a1e42569d981fd6); "
        "LAWS.bend at 7f77b21 (bsv_plan_cat_certificates_certificate_core{,_duplicate_field}_fixture)"
    )
    fixed = ["01" * 32, "02" * 32, "02" + "04" * 32, "03" + "05" * 32, "07" * 32]
    signature = "3006020104020103"
    ordered = [*fixed, "ffffffff", "42", "41", "41", "42", signature]
    # Expected record is independently written in its original B-before-A order.
    expected_record = ":".join([
        "01" * 32, "02" * 32, "02" + "04" * 32, "03" + "05" * 32, "07" * 32,
        "ffffffff", "42", "41", "41", "42", "3006020104020103",
    ])
    add("certificate-core-preserves-input-field-order", "certificate-core", ordered,
        "ok", expected_record, src_core,
        "the shape-only constructor returns the full original record, including fields B=A, A=B")
    add("certificate-core-duplicate-field-rejected", "certificate-core",
        [*fixed, "00000000", "61", "78", "61", "79", signature],
        "error", "BadFieldName", src_core,
        "the original second field repeats name a with value y after a with value x")

    return L


def main():
    lane_list = lanes()
    ids = [l["id"] for l in lane_list]
    assert len(ids) == len(set(ids)), "duplicate ids"
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "contract_fixtures.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for l in lane_list:
            f.write(json.dumps(l, separators=(",", ":")) + "\n")
    print(f"wrote {len(lane_list)} lanes")


if __name__ == "__main__":
    main()
