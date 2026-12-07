#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/messages/contract_fixtures.jsonl.

Every lane cites ReferenceRepos/BRCs peer-to-peer documents; the expected
values are the PUBLISHED vectors, not host-computed oracles. The only
host-derived value is rid1 (BRC-369 section 5.2 keyID derivation for epoch 1),
computed by the same SHA-256 construction cited there and re-derived here at
regeneration time.

Run: python3 conformance/fixtures/messages/generate_contract_fixtures.py
"""
import hashlib
import json
import sys, os

BRC77_SIGNER = "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1"
BRC77_VERIFIER = "02e5e1a150745253aff65cdbcef722873110d89c396223e3d8715f018e72f7d4f8"
BRC77_KEYID = "8166f775e9128dfea9ddb8fc92c655cfaae6795e18911d7d1b6d981ac8664e36"
BRC78_SENDER = BRC77_SIGNER
BRC78_RECIPIENT = BRC77_VERIFIER
BRC78_KEYID = "46a897fa6c3b4e1269284f28fb46827dc3a6a88d424f7570aca296e587612c52"
BRC78_PUBLISHED_VERSION = "10334242"
BRC78_SDK_VERSION = "42421033"
BRC77_VERSION = "42423301"
CONTENT_KEY = "0ff730f7b66f7bb6626229ca20c5b4c2c47ecc32248203a14cd247ef7ed298d8"
CONTENT_ID = "4506d4b11347776160524138f6711c7c747d65e6bf0ea2d3f5947b98dec25a97"
RELEASE_KEYID = "7c588ec5954b41fb98efd3a7b30210a3c5f9bc44777e623df365e9637c74b36e"
SYM_KEY = "42dcb945809f42a6f827c8336affc7a04c284dfd6e4b65c6663f6e864240ad0e"
COM_KEY = "2013064f87db545aa20f273b3abc8bdb470ddc69349cac55b7b397585af15797"
CT_HASH = "00fdc251d4d520fe8e343c471e293dfbfd20ef352cdd6cbb7b1fc4d266c8988a"
INVOICE_SIGN = "322d6d657373616765207369676e696e672d6757623364656b536a66367033626a386b735a567a36726d655634596b523139473232594773686d546a593d"
INVOICE_ENC = "322d6d65737361676520656e6372797074696f6e2d527169582b6d773754684a704b45386f2b30614366634f6d7149314354335677724b4b57355964684c46493d"
INVOICE_RELEASE = "322d6b6579656420636f6e74656e742072656c656173652d6646694f785a564c5166755937394f6e737749516f38583576455233666d493938325870593378307332343d"
# The published 694-byte RFC 8785 canonical descriptor of the BRC-369 Test
# Vectors, verbatim (signature member absent). Pinned here so the generator is
# self-contained; the same bytes are cited in the fixture's source field.
DESCRIPTOR = b'{"author":"@crumbs@nexus.app","content":{"cipher":"aes-256-gcm","hash":"00fdc251d4d520fe8e343c471e293dfbfd20ef352cdd6cbb7b1fc4d266c8988a","length":192,"locator":["uhrp://XUSuDZnz4PW5xBBn68YkcJWxZhE22a1ZXraTHPpTLcxrZVXsiiE6"],"salt":"4168fb26","segment":64},"epoch":0,"key":{"digest":"2013064f87db545aa20f273b3abc8bdb470ddc69349cac55b7b397585af15797"},"metanetKeyedContent":"1.0","release":{"condition":"payment","on":"broadcast","payees":[{"handle":"@crumbs@nexus.app","share":9300},{"handle":"@fees@nexus.app","share":700}],"price":{"amount":"1.00","currency":"USD"},"releasers":[{"delegation":"d6e8f0c2a41b5937e2c8d1f4a70b6e35c9d2f81a4b7e0c63d5a9f2e841b7c06d_1","handle":"@keys@nexus.app"}]}}'

def lanes():
    L = []
    def add(i, cap, args, kind, value, src, note):
        L.append({"id": i, "capability": cap, "args": args,
                  "expected": {"kind": kind, "value": value},
                  "source": {"oracle": "published protocol vectors (no host crypto)", "revision": src, "note": note}})
    # ---- Form 1: BRC-77 signed transcript context ----
    add("signed-transcript-ok", "signed-transcript", [BRC77_VERSION, BRC77_SIGNER, BRC77_VERIFIER, BRC77_KEYID], "ok", "-",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md (version row, both hex examples)", "designated verifier example")
    add("signed-transcript-anyone", "signed-transcript", [BRC77_VERSION, BRC77_SIGNER, "00", BRC77_KEYID], "ok", "-",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md (verifier 0x00 row)", "anyone-verifiable example")
    add("signed-transcript-bad-version", "signed-transcript", ["01423301", BRC77_SIGNER, BRC77_VERIFIER, BRC77_KEYID], "error", "BadVersion",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "version mismatch must be rejected")
    add("signed-transcript-short-signer", "signed-transcript", [BRC77_VERSION, "00" * 32, BRC77_VERIFIER, BRC77_KEYID], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "signer must be a 33-byte compressed key")
    add("signed-transcript-anyone-as-signer", "signed-transcript", [BRC77_VERSION, "00", BRC77_VERIFIER, BRC77_KEYID], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "the 0x00 anyone marker is valid only as verifier")
    add("signed-transcript-bad-verifier-prefix", "signed-transcript", [BRC77_VERSION, BRC77_SIGNER, "05" + BRC77_VERIFIER[2:], BRC77_KEYID], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "uncompressed/invalid verifier prefix")
    add("signed-transcript-anyone-two-bytes", "signed-transcript", [BRC77_VERSION, BRC77_SIGNER, "0000", BRC77_KEYID], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "anyone marker is exactly one 0x00 byte")
    add("signed-transcript-short-keyid", "signed-transcript", [BRC77_VERSION, BRC77_SIGNER, BRC77_VERIFIER, BRC77_KEYID[:62]], "error", "BadKeyId",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "key ID is exactly 32 bytes")
    add("invoice-sign", "invoice-sign", [BRC77_KEYID], "ok", INVOICE_SIGN,
        "ReferenceRepos/BRCs/peer-to-peer/0077.md + ts-stack SignedMessage.ts", "published signing example invoice (2-message signing-<b64(keyID)>)")
    add("invoice-sign-short-keyid", "invoice-sign", [BRC77_KEYID[:62]], "error", "BadKeyId",
        "ReferenceRepos/BRCs/peer-to-peer/0077.md", "invoice key ID must be exactly 32 bytes")
    # ---- Form 2: BRC-78 encrypted transcript context ----
    add("encrypted-transcript-brc-ok", "encrypted-transcript-brc", [BRC78_PUBLISHED_VERSION, BRC78_SENDER, BRC78_RECIPIENT, BRC78_KEYID], "ok", "-",
        "ReferenceRepos/BRCs/peer-to-peer/0078.md (hex example version 10334242)", "published BRC-78 example, BRC-text version word")
    add("encrypted-transcript-sdk-ok", "encrypted-transcript-sdk", [BRC78_SDK_VERSION, BRC78_SENDER, BRC78_RECIPIENT, BRC78_KEYID], "ok", "-",
        "ReferenceRepos/ts-stack/packages/sdk/src/messages/EncryptedMessage.ts (VERSION = 42421033)", "same example under the pinned SDK word")
    add("encrypted-transcript-sdk-rejects-brc-word", "encrypted-transcript-sdk", [BRC78_PUBLISHED_VERSION, BRC78_SENDER, BRC78_RECIPIENT, BRC78_KEYID], "error", "BadVersion",
        "see module header: version word discrepancy", "SDK lane must not accept the BRC-text word")
    add("encrypted-transcript-brc-rejects-sdk-word", "encrypted-transcript-brc", [BRC78_SDK_VERSION, BRC78_SENDER, BRC78_RECIPIENT, BRC78_KEYID], "error", "BadVersion",
        "see module header: version word discrepancy", "BRC-text lane must not accept the SDK word")
    add("encrypted-transcript-anyone-recipient", "encrypted-transcript-brc", [BRC78_PUBLISHED_VERSION, BRC78_SENDER, "00", BRC78_KEYID], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0078.md ('anyone is not permitted')", "anyone recipient rejected for encrypted data")
    add("encrypted-transcript-anyone-sender", "encrypted-transcript-brc", [BRC78_PUBLISHED_VERSION, "00", BRC78_RECIPIENT, BRC78_KEYID], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0078.md", "anyone sender rejected; sender must be a compressed key")
    add("encrypted-transcript-short-keyid", "encrypted-transcript-brc", [BRC78_PUBLISHED_VERSION, BRC78_SENDER, BRC78_RECIPIENT, BRC78_KEYID[:62]], "error", "BadKeyId",
        "ReferenceRepos/BRCs/peer-to-peer/0078.md", "key ID is exactly 32 bytes")
    add("invoice-enc", "invoice-enc", [BRC78_KEYID], "ok", INVOICE_ENC,
        "ReferenceRepos/BRCs/peer-to-peer/0078.md + ts-stack EncryptedMessage.ts", "published encryption example invoice (2-message encryption-<b64(keyID)>)")
    add("invoice-release", "invoice-release", [RELEASE_KEYID], "ok", INVOICE_RELEASE,
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (Test Vectors: invoice number)", "published BRC-369 release invoice over the published release key ID")
    # ---- Form 3: BRC-369 keyed content / conditional release ----
    add("keyed-symmetric", "keyed-symmetric", [CONTENT_KEY], "ok", SYM_KEY,
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.1.3, Test Vectors)", "published symmetric key")
    add("keyed-symmetric-short-key", "keyed-symmetric", [CONTENT_KEY[:62]], "error", "BadKeyId",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md section 2.1.1", "content key is exactly 32 bytes")
    add("keyed-commitment", "keyed-commitment", [CONTENT_KEY], "ok", COM_KEY,
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (sections 2.2.1/2.2.3, Test Vectors)", "published digest commitment; domain differs from symmetric")
    assert hashlib.sha256(DESCRIPTOR).hexdigest() == CONTENT_ID, "embedded descriptor does not match the published content id"
    add("keyed-content-id", "keyed-content-id", [DESCRIPTOR.hex()], "ok", CONTENT_ID,
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (sections 4.1/4.2, Test Vectors)", "published 694-byte RFC 8785 descriptor hashes to the published content id")
    add("keyed-release-key-id", "keyed-release-key-id", [CONTENT_ID, "00000000"], "ok", RELEASE_KEYID,
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 5.2, Test Vectors)", "keyID = SHA-256(content id || epoch as 4-byte BE), epoch 0")
    add("keyed-release-key-id-epoch1", "keyed-release-key-id", [CONTENT_ID, "00000001"], "ok",
        hashlib.sha256(bytes.fromhex(CONTENT_ID) + (1).to_bytes(4, "big")).hexdigest(),
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 5.2)", "epoch 1 derivation, recomputed by regeneration per cited construction")
    add("segment-iv-0", "segment-iv", ["4168fb26", "00000000"], "ok", "4168fb260000000000000000",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.3, Test Vectors)", "published segment 0 IV")
    add("segment-iv-1", "segment-iv", ["4168fb26", "00000001"], "ok", "4168fb260000000000000001",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.3, Test Vectors)", "published segment 1 IV")
    add("segment-iv-2", "segment-iv", ["4168fb26", "00000002"], "ok", "4168fb260000000000000002",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.3, Test Vectors)", "published segment 2 IV")
    add("segment-iv-short-salt", "segment-iv", ["4168fb", "00000000"], "error", "BadHash",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.3: 4-byte salt)", "salt must be exactly 4 bytes")
    add("segment-iv-first-wide-index", "segment-iv", ["4168fb26", "0000000100000000"],
        "ok", (bytes.fromhex("4168fb26") + (1 << 32).to_bytes(8, "big")).hex(),
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.3.2)", "preserve the high word of index 2^32")
    add("segment-iv-max-index", "segment-iv", ["4168fb26", "ffffffffffffffff"],
        "ok", (bytes.fromhex("4168fb26") + ((1 << 64) - 1).to_bytes(8, "big")).hex(),
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 2.3.2)", "preserve all eight bytes at the maximum index")
    add("payees-total-published-split", "payees-total", ["2454", "02bc"], "bool", "true",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 7.2, Test Vectors: 9300 + 700)", "published payee split sums to exactly 10000 basis points")
    add("payees-total-original-published-handles", "payees-total",
        ["@crumbs@nexus.app".encode("ascii").hex(), "2454", "@fees@nexus.app".encode("ascii").hex(), "02bc"],
        "bool", "true",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 7.2, Test Vectors: Payee division)",
        "exact original payee records with their published handles and shares")
    add("payees-total-under-allocated", "payees-total", ["2454", "0259"], "bool", "false",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 7.2.1 shares MUST sum to 10000)", "under-allocation rejected")
    add("payees-total-over-allocated", "payees-total", ["2454", "2711"], "bool", "false",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 7.2.1)", "one share above 10000 rejected")
    add("payees-total-modular-wrap", "payees-total", ["ffffffff", "2711"], "bool", "false",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 7.2.1)", "4294967295 + 10001 wraps to 10000 at 32 bits but is invalid")
    add("payees-total-exact-single", "payees-total", ["2710", "0000"], "bool", "true",
        "ReferenceRepos/BRCs/peer-to-peer/0369.md (section 7.2.1)", "10000 + 0 sums to exactly 10000")
    # ---- Form 4: BRC-85 PIKE records ----
    pike_hash = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    add("pike-contact-ok", "pike-contact", [pike_hash, BRC77_SIGNER], "ok", "-",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md (flow: 32-byte random hash, compressed key)", "structural acceptance for a well-formed contact record")
    add("pike-contact-short-hash", "pike-contact", [pike_hash[:62], BRC77_SIGNER], "error", "BadHash",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md", "PIKE random hash is exactly 32 bytes")
    add("pike-contact-anyone-key", "pike-contact", [pike_hash, "00"], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md", "contact key must be a 33-byte compressed key")
    add("pike-contact-uncompressed-key", "pike-contact", [pike_hash, "04" + BRC77_SIGNER[2:]], "error", "BadIdentityKey",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md", "uncompressed key rejected by the compressed-shape rule")
    add("paymail-ok", "paymail", ["6140622e636f"], "bool", "true",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md (contact paymail addresses)", "opaque identifier with at sign and printable ASCII")
    add("paymail-missing-at", "paymail", ["616c696365"], "bool", "false",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md", "no at-sign rejected (identifier check is intentionally weaker than a paymail grammar)")
    add("paymail-empty", "paymail", [""], "bool", "false",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md", "empty identifier rejected")
    add("paymail-control-char", "paymail", ["61014062"], "bool", "false",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md", "non-printable byte rejected")
    add("totp-code-6-ok", "totp-code", ["313233343536"], "ok", "-",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md (TOTP confirmation step) + RFC 6238", "6-digit code accepted")
    add("totp-code-8-ok", "totp-code", ["3132333435363738"], "ok", "-",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md + RFC 6238", "8-digit code accepted (local policy window, not a BRC-85 rule)")
    add("totp-code-too-short", "totp-code", ["3132333435"], "error", "BadEncoding",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md + RFC 6238", "5-digit code rejected")
    add("totp-code-too-long", "totp-code", ["313233343536373839"], "error", "BadEncoding",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md + RFC 6238", "9-digit code rejected")
    add("totp-code-non-digit", "totp-code", ["313261343536"], "error", "BadEncoding",
        "ReferenceRepos/BRCs/peer-to-peer/0085.md + RFC 6238", "non-digit byte rejected")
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
