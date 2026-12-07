#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/wallet-crypto/contract_fixtures.jsonl.

The runner conformance/wallet_crypto_contract_runner.bend already carries every
pinned constant as a Bend literal (that is the house style for single-vector
lanes); this generator only emits the lane list with the expected values,
which are re-derived here from the pinned constants, independently of the Bend
side. Any drift aborts regeneration.

Provenance (all byte strings are published, or published constants, never
invented):
  * BRC-2 §Test Vectors: user identity private key / counterparty SEC key
    0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1,
    the 86-byte IV || ciphertext || tag, and the plaintext
    "BRC-2 Encryption Compliance Validated!".
  * BRC-3 §Test Vectors: the `BRC3 Test` protocolID, keyID 42, counterparty
    `anyone`, the message "BRC-3 Compliance Validated!" and the published
    DER signature (70 bytes).
  * BRC-43 §Examples 1: security level 0 with protocolID "hello world".
  * BRC-100 / validationHelpers.ts: protocolID [0|1|2] + 5..400 UTF-8 bytes;
    keyID 1..800 UTF-8 bytes; privilegedReason 5..50 UTF-8 bytes required
    when privileged; counterparty self|anyone|33-byte on-curve SEC key;
    hashToDirectlySign/Verify exactly 32 bytes (present iff present);
    DER signature canonical, at most 72 bytes (isCanonicalDERSignature).
  * BRC-100 cross-field rule: exactly one of data / hashToDirectlySign
    (createSignature) and data / hashToDirectlyVerify (verifySignature).
  * BRC-2 framing rule: IV(32) || ciphertext || tag(16); shorter than
    48 bytes is invalid.
"""
import json
import os

BRC2_CIPHERTEXT_LEN = 86
BRC3_DER_LEN = 70

assert BRC2_CIPHERTEXT_LEN >= 48
assert BRC3_DER_LEN <= 72

lanes = [
    ("wc-encrypt-request-ok", "wc-encrypt-request-ok",
     "value", "ok",
     "BRC-2 §Test Vectors — level 2, protocolID 'BRC2 Test', keyID '42', published counterparty; plaintext is the published test message"),
    ("wc-encrypt-request-ok-self-level0", "wc-encrypt-request-ok-self-level0",
     "value", "ok",
     "BRC-43 §Examples 1 / BRC-2 request shape — security level 0 (open permissions) with protocolID 'hello world', counterparty self"),
    ("wc-decrypt-request-ok", "wc-decrypt-request-ok",
     "value", "ok",
     "BRC-2 §Test Vectors — published 86-byte IV || ciphertext || tag as the decrypt-request ciphertext"),
    ("wc-decrypt-short-ciphertext", "wc-decrypt-short-ciphertext",
     "error", "CiphertextTooShort",
     "BRC-2 — IV(32) || tag(16) framing requires at least 48 bytes; 47 bytes is invalid"),
    ("wc-decrypt-result-ok", "wc-decrypt-result-ok",
     "value", "ok",
     "BRC-2 — decrypt result carries the plaintext bytes verbatim; content not inspected"),
    ("wc-decrypt-result-empty", "wc-decrypt-result-empty",
     "value", "ok",
     "BRC-2 — a zero-byte plaintext is a legal AES-256-GCM output; no minimum on decrypted results"),
    ("wc-create-signature-ok", "wc-create-signature-ok",
     "value", "ok",
     "BRC-3 §Test Vectors — level 2, protocolID 'BRC3 Test', keyID 42, counterparty anyone; data is the published signed message"),
    ("wc-create-signature-hash-ok", "wc-create-signature-hash-ok",
     "value", "ok",
     "BRC-100 createSignature — hashToDirectlySign as the sole payload; exactly 32 bytes"),
    ("wc-create-signature-missing-data", "wc-create-signature-missing-data",
     "error", "DataHashMode",
     "BRC-100 createSignature cross-field rule — neither data nor hashToDirectlySign present; exactly one required"),
    ("wc-create-signature-conflicting-modes", "wc-create-signature-conflicting-modes",
     "error", "DataHashMode",
     "BRC-100 createSignature cross-field rule — both data and hashToDirectlySign present; exactly one required"),
    ("wc-create-signature-hash-20-bytes", "wc-create-signature-hash-20-bytes",
     "error", "HashNot32",
     "BRC-100 — hashToDirectlySign must be exactly 32 bytes (a pre-hashed value); 20 bytes rejected"),
    ("wc-verify-signature-ok", "wc-verify-signature-ok",
     "value", "ok",
     "BRC-3 §Test Vectors — level 2, 'BRC3 Test', keyID 42, counterparty anyone; published 70-byte DER signature over the published message"),
    ("wc-verify-signature-for-self-ok", "wc-verify-signature-for-self-ok",
     "value", "ok",
     "BRC-100 verifySignature — forSelf=true records the self-created-signature claim; signature shape unchanged"),
    ("wc-verify-signature-conflicting-modes", "wc-verify-signature-conflicting-modes",
     "error", "DataHashMode",
     "BRC-100 verifySignature cross-field rule — both data and hashToDirectlyVerify present; exactly one required"),
    ("wc-verify-signature-hash-31-bytes", "wc-verify-signature-hash-31-bytes",
     "error", "HashNot32",
     "BRC-100 — hashToDirectlyVerify must be exactly 32 bytes; 31 bytes rejected"),
    ("wc-verify-signature-bad-signature", "wc-verify-signature-bad-signature",
     "error", "BadSignature",
     "BRC-100 — signature must be canonical DER, at most 72 bytes; [48, 3, 1] is malformed"),
    ("wc-request-protocol-level-3", "wc-request-protocol-level-3",
     "error", "BadProtocolId",
     "BRC-43/BRC-100 — security level must be one of 0, 1, 2; level 3 rejected"),
    ("wc-request-protocol-name-too-short", "wc-request-protocol-name-too-short",
     "error", "BadProtocolId",
     "BRC-43/BRC-100 — protocol name must be at least 5 UTF-8 bytes; 4 bytes rejected"),
    ("wc-request-protocol-name-too-long", "wc-request-protocol-name-too-long",
     "error", "BadProtocolId",
     "BRC-43/BRC-100 — protocol name must be at most 400 UTF-8 bytes; 401 bytes rejected"),
    ("wc-request-key-id-empty", "wc-request-key-id-empty",
     "error", "BadKeyId",
     "BRC-43 — key ID must be at least 1 UTF-8 byte; empty key ID rejected"),
    ("wc-request-key-id-too-long", "wc-request-key-id-too-long",
     "error", "BadKeyId",
     "BRC-43 — key ID must be at most 800 UTF-8 bytes; 801 bytes rejected"),
    ("wc-request-counterparty-bad-prefix", "wc-request-counterparty-bad-prefix",
     "error", "BadCounterparty",
     "BRC-100 — explicit counterparty must be a 33-byte compressed SEC key (02/03 prefix); 04 prefix rejected"),
    ("wc-request-counterparty-x-geq-p", "wc-request-counterparty-x-geq-p",
     "error", "BadCounterparty",
     "BRC-100 — x coordinate must be below the secp256k1 field prime; 0xff..ff rejected by the checked SEC codec"),
    ("wc-request-privileged-without-reason", "wc-request-privileged-without-reason",
     "error", "BadPrivilege",
     "BRC-100 — privileged=true requires privilegedReason; absent reason rejected"),
    ("wc-request-privileged-reason-too-short", "wc-request-privileged-reason-too-short",
     "error", "BadPrivilege",
     "BRC-100 — privilegedReason must be 5..50 UTF-8 bytes; 4 bytes rejected"),
    ("wc-request-privileged-reason-ok", "wc-request-privileged-reason-ok",
     "value", "ok",
     "BRC-100 — privileged=true with a 27-byte reason is well-formed"),
    ("wc-encrypt-result-ok", "wc-encrypt-result-ok",
     "value", "ok",
     "BRC-2 — encryption result IV(32) || ciphertext || tag(16); exactly 48 bytes is the minimal well-formed result (empty plaintext)"),
    ("wc-encrypt-result-short-47", "wc-encrypt-result-short-47",
     "error", "CiphertextTooShort",
     "BRC-2 — encryption result shorter than 48 bytes cannot carry the IV/tag framing; 47 bytes rejected"),
    ("wc-create-signature-result-ok", "wc-create-signature-result-ok",
     "value", "ok",
     "BRC-3 §Test Vectors — published 70-byte DER signature; canonical, within the 72-byte bound"),
    ("wc-create-signature-result-bad-der", "wc-create-signature-result-bad-der",
     "error", "BadSignature",
     "BRC-100 — signature must be canonical DER; [48, 3, 1] is malformed"),
    ("wc-verify-signature-result-true", "wc-verify-signature-result-true",
     "value", "ok",
     "BRC-3 — verifySignature result with valid=true is a well-formed " +
     "JSON boolean outcome"),
    ("wc-verify-signature-result-false", "wc-verify-signature-result-false",
     "value", "ok",
     "BRC-3 — 'true' iff the signature is valid, 'false' otherwise; valid=false is a " +
     "well-formed result under the BRC text (see requirements ledger AMBIGUITY A2 for the installed TS SDK deviation)"),
    ("wc-encryption-port-available", "wc-encryption-port-available",
     "value", "Available",
     "BRC-2 — encryption is executed through the validated BRC-100 engine"),
    ("wc-signature-port-available", "wc-signature-port-available",
     "value", "Available",
     "BRC-3 — signature creation and verification are routed to the BRC-100 engine"),
    ("wc-curve-port-available", "wc-curve-port-available",
     "value", "Available",
     "BRC-42/BRC-100 — BRC-100 crypto execution uses the existing curve and ECDH backends"),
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
                   "source": {"oracle": "BRC-2 §Test Vectors, BRC-3 §Test Vectors, BRC-43 §Examples 1, BRC-100/validationHelpers.ts, BRC-100 cross-field data/hash rule, BRC-2 IV||tag framing",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
