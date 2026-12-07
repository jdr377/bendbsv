#!/usr/bin/env python3
"""Fixture generator for bsv-plan-cat-identity-discovery (identity_discovery_contract_runner).

Line format (.txt): <id>|<capability>|<arg0>|<arg1>|...|value|<expected>
JSONL mirror (.jsonl): {"id":..., "capability":..., "args":[...], "expected":{"kind":"value","value":...}}

Argument conventions (matching scripts/conformance.py's harness contract):
  * Every String field crosses as hex of its UTF-8 bytes (e.g. a messagebox
    URL, an identity key, a SHA-256 digest, the SIGMA signature string);
    the runner decodes those by hex_to_string. Hex-typed String fields are
    therefore hex-of-string themselves, which is what their validators
    consume (they run from_hex internally where applicable).
  * The one exception: the BRC-248 image byte payload crosses as raw
    lowercase hex of the BYTES, decoded by hex_to_bytes in the runner.
  * U32 fields (HTTP status, cert/image counts, serialized length) cross as
    hex of their canonical decimal ASCII form; the runner parses them.
  * List fields (BRC-247 MAP keys) cross as hex of comma-separated values.

Provenance: every positive vector is cited from the referenced BRC text
(see planning/requirements/identity-discovery.md for the per-clause mapping).
Synthesized keys/hashes are marked synthesized; they are not real keys.
"""

import json
import sys

def hexs(s: str) -> str:
    return s.encode("utf-8").hex()

def hexb(s: str) -> str:
    return s  # raw lowercase hex bytes field, passed through

# Well-known / cited values
LKUP_MANIFEST_KEY = "0371f0ec5992a9d38e09fe528e367890969c66eaebdb01b4d35a2fc0d61251b3f9"  # BRC-169 section 5.1 manifest example
SIGNICERT_KEY = "0295bf1c7842d14babf60daf2c733956c331f9dcb2c79e41f85fd1dda6a3fa4549"         # BRC-68 example (SigniCert)
P2P_GENESIS_ADDRESS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"                                    # well-known public base58 P2PKH address (genesis block payout); not a secret
GENERATOR_P = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"           # secp256k1 generator, BRC-202 worked example
DID_KEY_EXAMPLE = "did:key:zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9"                # BRC-202 conformance worked example

# Synthesized values (not real keys/digests; marked as such in the ledger)
SUBJECT_KEY = "02a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5"[:66]
ISSUER_KEY = LKUP_MANIFEST_KEY
OTHER_KEY = "03b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6"[:66]
DEPLOY_SHA = "5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"            # synthesized 64 lowercase hex
OUTPUT0_SHA = DEPLOY_SHA
UHRP_SHA = "7c1d2e3f4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233441a"              # synthesized 64 lowercase hex
IMAGE_BYTES_16 = "89504e470d0a1a0a0000000d49484452"                                             # PNG magic + IHDR start, 16 bytes
SIG_HEX = "3045022100" + "ab" * 32 + "022100" + "cd" * 32                                       # opaque 72-byte DER-shaped synthetic
MAP_ID = "1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5"                                                   # MAP protocol constant (BRC-247)


def single_fold(ch: str) -> str:
    table = {
        "0": "o", "o": "o",
        "1": "l", "i": "l", "l": "l",
        "5": "s", "s": "s",
        "2": "z", "z": "z",
        "8": "b", "b": "b",
    }
    return table.get(ch, ch)


def skeleton(s: str) -> str:
    # reference model of brc169_skeleton (case fold, punct removal, digraph folds)
    step1 = [single_fold(c) for c in s.lower() if c not in "._-"]
    out = []
    i = 0
    while i < len(step1):
        if i + 1 < len(step1) and step1[i] == "r" and step1[i + 1] == "n":
            out.append("m")
            i += 2
            continue
        if i + 1 < len(step1) and step1[i] == "v" and step1[i + 1] == "v":
            out.append("w")
            i += 2
            continue
        out.append(step1[i])
        i += 1
    return "".join(out)


FIXTURES = [
    # --- BRC-68 trust anchor (manifest `metanet.trust` entry) ---------------
    ("brc68-signicert-ok", "trust-anchor",
     [hexs("SigniCert"), hexs("Certifies legal first and last name, and photos"),
      hexs("https://signia.babbage.systems/images/signiaIcon.png"), hexs(SIGNICERT_KEY)],
     "accepted"),
    ("brc68-lkup-name-4chars-reject", "trust-anchor",
     [hexs("LkUp"), hexs("Handle registry and messagebox for the LkUp ecosystem"),
      hexs("https://lkup.net/icon.png"), hexs(LKUP_MANIFEST_KEY)],
     "rejected:trust-name"),
    ("brc68-name-too-short-reject", "trust-anchor",
     [hexs("Lk"), hexs("Handle registry and messagebox"), hexs("https://lkup.net/icon.png"), hexs(LKUP_MANIFEST_KEY)],
     "rejected:trust-name"),
    ("brc68-name-too-long-reject", "trust-anchor",
     [hexs("Certifies-legal-names-and-photos-of-everyone"), hexs("Handle registry and messagebox"), hexs("https://lkup.net/icon.png"), hexs(LKUP_MANIFEST_KEY)],
     "rejected:trust-name"),
    ("brc68-note-too-long-reject", "trust-anchor",
     [hexs("SigniCert"), hexs("N" * 51), hexs("https://signia.babbage.systems/images/signiaIcon.png"), hexs(SIGNICERT_KEY)],
     "rejected:trust-note"),
    ("brc68-icon-not-https-reject", "trust-anchor",
     [hexs("SigniCert"), hexs("Certifies legal first and last name, and photos"), hexs("http://signia.babbage.systems/images/signiaIcon.png"), hexs(SIGNICERT_KEY)],
     "rejected:trust-icon"),
    ("brc68-icon-empty-host-reject", "trust-anchor",
     [hexs("SigniCert"), hexs("Certifies legal first and last name, and photos"), hexs("https://"), hexs(SIGNICERT_KEY)],
     "rejected:trust-icon"),
    ("brc68-key-uncompressed-reject", "trust-anchor",
     [hexs("SigniCert"), hexs("Certifies legal first and last name, and photos"), hexs("https://signia.babbage.systems/images/signiaIcon.png"), hexs("04" + SIGNICERT_KEY[2:])],
     "rejected:identity-key"),
    ("brc68-key-uppercase-reject", "trust-anchor",
     [hexs("SigniCert"), hexs("Certifies legal first and last name, and photos"), hexs("https://signia.babbage.systems/images/signiaIcon.png"), hexs(SIGNICERT_KEY.upper())],
     "rejected:identity-key"),

    # --- BRC-169 section 2.1: handle grammar --------------------------------
    ("brc169-handle-fqdn-ok", "handle", [hexs("@deggen@lkup.net")], "accepted"),
    ("brc169-handle-subhandle-ok", "handle", [hexs("@deggen+conf2036@lkup.net")], "accepted"),
    ("brc169-handle-bare-ok", "handle", [hexs("@deggen")], "accepted"),
    ("brc169-handle-alias-ok", "handle", [hexs("@deggen@lkup")], "accepted"),
    ("brc169-handle-alias-multi-dash-ok", "handle", [hexs("@deggen@my-ecosystem")], "accepted"),
    ("brc169-handle-ip-like-fqdns-ok", "handle", [hexs("@deggen@a.b-c.co")], "accepted"),
    ("brc169-handle-no-at-reject", "handle", [hexs("deggen@lkup.net")], "rejected:handle"),
    ("brc169-handle-uppercase-reject", "handle", [hexs("@Deggen@lkup.net")], "rejected:handle"),
    ("brc169-handle-tag-too-long-reject", "handle", [hexs("@deggen+" + "a" * 33 + "@lkup.net")], "rejected:tag"),
    ("brc169-handle-tag-edge-punct-reject", "handle", [hexs("@deggen+-tag@lkup.net")], "rejected:tag"),
    ("brc169-handle-empty-ecosystem-reject", "handle", [hexs("@deggen@")], "rejected:ecosystem"),
    ("brc169-handle-alias-underscore-reject", "handle", [hexs("@deggen@lk_up")], "rejected:ecosystem"),
    ("brc169-handle-leading-punct-reject", "handle", [hexs("@-deggen@lkup.net")], "rejected:handle"),
    ("brc169-handle-double-dot-label-reject", "handle", [hexs("@deggen@a..b.com")], "rejected:ecosystem"),
    ("brc169-handle-leading-dash-label-reject", "handle", [hexs("@deggen@-a.com")], "rejected:ecosystem"),
    ("brc169-handle-handle-65-reject", "handle", [hexs("@" + "a" * 65 + "@lkup.net")], "rejected:handle"),

    # --- BRC-169 section 2.3: confusable-handle skeleton --------------------
    ("brc169-skeleton-brand0n", "skeleton", [hexs("brand0n")], skeleton("brand0n")),
    ("brc169-skeleton-brandon", "skeleton", [hexs("brandon")], skeleton("brandon")),
    ("brc169-skeleton-ac-dot", "skeleton", [hexs("ac.me")], skeleton("ac.me")),
    ("brc169-skeleton-ac-underscore", "skeleton", [hexs("ac_me")], skeleton("ac_me")),
    ("brc169-skeleton-ac-dash", "skeleton", [hexs("ac-me")], skeleton("ac-me")),
    ("brc169-skeleton-crn", "skeleton", [hexs("crn")], skeleton("crn")),
    ("brc169-skeleton-cvv", "skeleton", [hexs("cvv")], skeleton("cvv")),

    # --- BRC-169 sections 5.2/5.4: resolution response (200) -----------------
    ("brc169-resolution-ok", "resolution",
     [hexs("1.0"), hexs("deggen"), hexs("lkup.net"), hexs(LKUP_MANIFEST_KEY),
      hexs("https://messagebox.lkup.net"), hexs("false"), hexs("3600")],
     "accepted"),
    ("brc169-resolution-revoked-true-reject", "resolution",
     [hexs("1.0"), hexs("deggen"), hexs("lkup.net"), hexs(LKUP_MANIFEST_KEY),
      hexs("https://messagebox.lkup.net"), hexs("true"), hexs("3600")],
     "rejected:revoked"),
    ("brc169-resolution-version-reject", "resolution",
     [hexs("2.0"), hexs("deggen"), hexs("lkup.net"), hexs(LKUP_MANIFEST_KEY),
      hexs("https://messagebox.lkup.net"), hexs("false"), hexs("3600")],
     "rejected:resolution-version"),
    ("brc169-resolution-ttl-alpha-reject", "resolution",
     [hexs("1.0"), hexs("deggen"), hexs("lkup.net"), hexs(LKUP_MANIFEST_KEY),
      hexs("https://messagebox.lkup.net"), hexs("false"), hexs("36O0")],
     "rejected:ttl"),
    ("brc169-resolution-messagebox-http-reject", "resolution",
     [hexs("1.0"), hexs("deggen"), hexs("lkup.net"), hexs(LKUP_MANIFEST_KEY),
      hexs("http://messagebox.lkup.net"), hexs("false"), hexs("3600")],
     "rejected:messagebox"),

    # --- BRC-169 section 5.3: error response ---------------------------------
    ("brc169-error-404-ok", "error", [hexs("1.0"), hexs("handle-not-found"), hexs("404")], "accepted"),
    ("brc169-error-503-unknown-code-ok", "error", [hexs("1.0"), hexs("bogus-code"), hexs("503")], "accepted"),
    ("brc169-error-pair-mismatch-reject", "error", [hexs("1.0"), hexs("rate-limited"), hexs("404")], "rejected:error-code"),
    ("brc169-error-status-200-reject", "error", [hexs("1.0"), hexs("unavailable"), hexs("200")], "rejected:error-code"),
    ("brc169-error-version-reject", "error", [hexs("1.1"), hexs("unavailable"), hexs("503")], "rejected:resolution-version"),
    ("brc169-error-effective-unknown", "error-effective", [hexs("bogus-code")], "unavailable"),
    ("brc169-error-effective-known", "error-effective", [hexs("rate-limited")], "rate-limited"),

    # --- BRC-169 section 4.1: certificate binding (rules 2, 3, 4) ------------
    ("brc169-cert-binding-ok", "certificate-binding",
     [hexs(LKUP_MANIFEST_KEY), hexs(LKUP_MANIFEST_KEY), hexs(SUBJECT_KEY), hexs(SUBJECT_KEY),
      hexs("deggen"), hexs("deggen"), hexs("lkup.net"), hexs("lkup.net")],
     "accepted"),
    ("brc169-cert-binding-certifier-mismatch-reject", "certificate-binding",
     [hexs(OTHER_KEY), hexs(LKUP_MANIFEST_KEY), hexs(SUBJECT_KEY), hexs(SUBJECT_KEY),
      hexs("deggen"), hexs("deggen"), hexs("lkup.net"), hexs("lkup.net")],
     "rejected:certificate"),
    ("brc169-cert-binding-subject-mismatch-reject", "certificate-binding",
     [hexs(LKUP_MANIFEST_KEY), hexs(LKUP_MANIFEST_KEY), hexs(SUBJECT_KEY), hexs(OTHER_KEY),
      hexs("deggen"), hexs("deggen"), hexs("lkup.net"), hexs("lkup.net")],
     "rejected:certificate"),
    ("brc169-cert-binding-handle-mismatch-reject", "certificate-binding",
     [hexs(LKUP_MANIFEST_KEY), hexs(LKUP_MANIFEST_KEY), hexs(SUBJECT_KEY), hexs(SUBJECT_KEY),
      hexs("brandon"), hexs("deggen"), hexs("lkup.net"), hexs("lkup.net")],
     "rejected:certificate"),
    ("brc169-cert-binding-domain-mismatch-reject", "certificate-binding",
     [hexs(LKUP_MANIFEST_KEY), hexs(LKUP_MANIFEST_KEY), hexs(SUBJECT_KEY), hexs(SUBJECT_KEY),
      hexs("deggen"), hexs("deggen"), hexs("example.com"), hexs("lkup.net")],
     "rejected:certificate"),
    ("brc169-cert-binding-keyshape-reject", "certificate-binding",
     [hexs("04" + LKUP_MANIFEST_KEY[2:]), hexs(LKUP_MANIFEST_KEY), hexs(SUBJECT_KEY), hexs(SUBJECT_KEY),
      hexs("deggen"), hexs("deggen"), hexs("lkup.net"), hexs("lkup.net")],
     "rejected:identity-key"),

    # --- BRC-202: did:key (structural subset) --------------------------------
    ("brc202-did-key-generator-ok", "did-key", [hexs(DID_KEY_EXAMPLE)], "accepted"),
    ("brc202-did-key-wrong-method-reject", "did-key", [hexs("did:web:" + DID_KEY_EXAMPLE[8:])], "rejected:did-key"),
    ("brc202-did-key-zero-alphabet-reject", "did-key", [hexs("did:key:zQ3shVc2U0AfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9")], "rejected:did-key"),
    ("brc202-did-key-fragment-reject", "did-key", [hexs(DID_KEY_EXAMPLE + "#zQ3shVc2UkAfJCdc1TR8E66J85h48P43r93q8jGPkPpjF9Ef9")], "rejected:did-key"),
    ("brc202-did-key-short-reject", "did-key", [hexs(DID_KEY_EXAMPLE[:-1])], "rejected:did-key"),
    ("brc202-did-key-prefix-case-reject", "did-key", [hexs("DID:KEY:Z" + DID_KEY_EXAMPLE[9:])], "rejected:did-key"),

    # --- BRC-247: identity-key issuer attestation -----------------------------
    ("brc247-stamp-ok", "stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs(ISSUER_KEY)],
     "accepted"),
    ("brc247-stamp-vin-minus1-reject", "stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("-1"), hexs(ISSUER_KEY)],
     "rejected:stamp"),
    ("brc247-stamp-algorithm-bsm-reject", "stamp",
     [hexs(MAP_ID), hexs("BSM"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs(ISSUER_KEY)],
     "rejected:stamp"),
    ("brc247-stamp-map-protocol-reject", "stamp",
     [hexs("not-the-map-protocol"), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs(ISSUER_KEY)],
     "rejected:stamp"),
    ("brc247-stamp-empty-signature-reject", "stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(""), hexs("0"), hexs(ISSUER_KEY)],
     "rejected:stamp"),
    ("brc247-stamp-issuer-keyshape-reject", "stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs("04" + ISSUER_KEY[2:])],
     "rejected:identity-key"),
    ("brc247-deploy-stamp-ok", "deploy-stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs(ISSUER_KEY), hexs(DEPLOY_SHA), hexs(OUTPUT0_SHA)],
     "accepted"),
    ("brc247-deploy-stamp-hash-mismatch-reject", "deploy-stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs(ISSUER_KEY), hexs(UHRP_SHA), hexs(OUTPUT0_SHA)],
     "rejected:deploy-hash"),
    ("brc247-deploy-stamp-hash-shape-reject", "deploy-stamp",
     [hexs(MAP_ID), hexs("BRC77"), hexs(P2P_GENESIS_ADDRESS), hexs(SIG_HEX), hexs("0"), hexs(ISSUER_KEY), hexs("zz"), hexs(OUTPUT0_SHA)],
     "rejected:deploy-hash"),
    ("brc247-map-keys-ok", "map-keys", [hexs("issuer,deploy,custom-key")], "accepted"),
    ("brc247-map-keys-duplicate-reject", "map-keys", [hexs("issuer,issuer")], "rejected:map-keys"),

    # --- BRC-248: offline issuer identity packages (v2) -----------------------
    ("brc248-package-ok", "package",
     [hexs("2"), hexs(LKUP_MANIFEST_KEY), hexs("2"), hexs("1"), hexs("90000")],
     "accepted"),
    ("brc248-package-v1-reject", "package",
     [hexs("1"), hexs(LKUP_MANIFEST_KEY), hexs("2"), hexs("1"), hexs("90000")],
     "rejected:package"),
    ("brc248-package-cert-overflow-reject", "package",
     [hexs("2"), hexs(LKUP_MANIFEST_KEY), hexs("9"), hexs("1"), hexs("90000")],
     "rejected:package"),
    ("brc248-package-image-overflow-reject", "package",
     [hexs("2"), hexs(LKUP_MANIFEST_KEY), hexs("2"), hexs("3"), hexs("90000")],
     "rejected:package"),
    ("brc248-package-size-overflow-reject", "package",
     [hexs("2"), hexs(LKUP_MANIFEST_KEY), hexs("2"), hexs("1"), hexs("163841")],
     "rejected:package"),
    ("brc248-package-keyshape-reject", "package",
     [hexs("2"), hexs("04" + LKUP_MANIFEST_KEY[2:]), hexs("2"), hexs("1"), hexs("90000")],
     "rejected:identity-key"),
    ("brc248-image-png-ok", "image",
     [hexs("image/png"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA)],
     "accepted"),
    ("brc248-image-jpeg-ok", "image",
     [hexs("image/jpeg"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA)],
     "accepted"),
    ("brc248-image-webp-ok", "image",
     [hexs("image/webp"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA)],
     "accepted"),
    ("brc248-image-gif-type-reject", "image",
     [hexs("image/gif"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA)],
     "rejected:image-type"),
    ("brc248-image-empty-bytes-reject", "image",
     [hexs("image/png"), hexs(""), hexs(UHRP_SHA), hexs(UHRP_SHA)],
     "rejected:image-bytes"),
    ("brc248-image-hash-mismatch-reject", "image",
     [hexs("image/png"), hexb(IMAGE_BYTES_16), hexs(DEPLOY_SHA), hexs(UHRP_SHA)],
     "rejected:image-hash"),
    ("brc248-images-zero-ok", "images-zero",
     [],
     "accepted"),
    ("brc248-images-two-ok", "images-two",
     [hexs("image/png"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA),
      hexs("image/webp"), hexb(IMAGE_BYTES_16), hexs(DEPLOY_SHA), hexs(DEPLOY_SHA)],
     "accepted"),
    ("brc248-images-three-reject", "images-three",
     [hexs("image/png"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA),
      hexs("image/webp"), hexb(IMAGE_BYTES_16), hexs(DEPLOY_SHA), hexs(DEPLOY_SHA),
      hexs("image/jpeg"), hexb(IMAGE_BYTES_16), hexs(UHRP_SHA), hexs(UHRP_SHA)],
     "rejected:package"),
    ("brc248-label-ok", "label", [hexs("Brandon C")], "accepted"),
    ("brc248-label-leading-space-reject", "label", [hexs(" Brandon")], "rejected:label"),
    ("brc248-label-newline-reject", "label", [hexs("Bran\ndon")], "rejected:label"),
    ("brc248-label-81-chars-reject", "label", [hexs("n" * 81)], "rejected:label"),
]


def main(out_prefix: str) -> int:
    txt_lines = []
    jsonl_lines = []
    for fid, cap, args, expected in FIXTURES:
        txt_lines.append("|".join([fid, cap, *args, "value", expected]))
        jsonl_lines.append(json.dumps({"id": fid, "capability": cap, "args": args,
                                       "expected": {"kind": "value", "value": expected}},
                                      separators=(",", ":")))
    out_txt = "\n".join(txt_lines) + "\n"
    out_jsonl = "\n".join(jsonl_lines) + "\n"
    with open(out_prefix + ".txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(out_txt)
    with open(out_prefix + ".jsonl", "w", encoding="utf-8", newline="\n") as f:
        f.write(out_jsonl)
    print(f"wrote {len(FIXTURES)} fixtures")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
