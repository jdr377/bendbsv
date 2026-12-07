#!/usr/bin/env python3
"""
Regenerate standard and exact-codec message interop fixtures.

Provenance: the three base vectors were produced once with the pinned
TypeScript SDK (@bsv/sdk@4.0.1, the version pinned by the reference corpus at
ReferenceRepos/ts-stack). The corpus itself was NOT executed (its sources use
.js specifiers that do not resolve under plain node); the npm artifact of the
same version was used instead and spot-checked against the corpus sources
(dist/esm/src/messages/*.js matches the corpus src; dist/esm/src/primitives
matches shared implementations; package.json version equals 4.0.1). The Bend
implementation was then checked against those vectors.

Key material: S = 0x1000...0001, R = 0x2000...0002 (big-endian 32-byte
scalars, valid secp256k1 private keys). NOT secrets.

All other lanes are derivations of those vectors (point mutations at pinned
byte offsets, computed here) or Bend-internal checks of the wired backend
(deterministic sign/encrypt lanes with a fixed key ID and IV).
"""
import json
import os

SDK_DESIGNATED = "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153b2153481b241890eda06c6833cb2aca815c3782e2aa0a110c7eff8ce05f2e1703045022100fa32f39b525a6b966e6e09adfaa500d73dd4128a14e26dc7669db66d6c00d62d02202eaab6f466c16add43f0d594a72805f023aef123720e18f5a81b0f7b48f6333f"
SDK_ANYONE = "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df7460067f044466bcfd8ddf09a0ff98d69671692a85e83974490e38458221459cbf39530440220564999309ed01531075346c20bca1efc3063278e22519ac6c10e1db10347a1c30220084085b120dd5287bb30744dd985200c6023ac11f8a1f5fdfb169035b0a05f10"
SDK_ENCRYPTED = "4242103302347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff07215356a303574313ae58d0132a92faaaeab0e3920f9ba077f19b004594a141bcea7308bfb7d1721b08c6abe1617e665eb37c08a1a0d305556daf84f2da8fc393c81e8399842255d0a74b77cd224d0db7cf771f6a9a0b708ef174c07d4504e7495ab9771f56715bfc5c0d093637cafb472335ac59ba8c882fabf60e148faa82200887c197cffdd2b2a22ad8681fa4"
SDK_PLAINTEXT = "42656e642d425356204261746368205620776f726b65723a2073656c65637469766520726576656c6174696f6e20696e7465726f7020766563746f72"
FIXED_KEY_ID = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
ONE_PRIV = "00" * 31 + "01"
ANYONE_SEC = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
OFF_CURVE_SEC = "02" + "00" * 32  # x=0 would require a square root of 7.

# Published BRC-77 anyone example (ReferenceRepos/BRCs/peer-to-peer/0077.md)
PUBLISHED_SIGNED_ANYONE_WIRE = (
    "42423301032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a100"
    "e8ff1624ede8d6ca5303badb68dec8f226284385bed3bc7c19b578a905866587"
    "3045022100b304d38e25106c732f0247fab70b9cf47d5434c08d7a94ef4ad7069bae9a9a0e"
    "02202f4e3b4e5d7d698cfebe64f643dbcddc1631e6f09aece0850613f602ec4d50e6"
)
PUBLISHED_SIGNED_ANYONE_FIELDS = (
    "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1",
    "00",
    "e8ff1624ede8d6ca5303badb68dec8f226284385bed3bc7c19b578a905866587",
    "3045022100b304d38e25106c732f0247fab70b9cf47d5434c08d7a94ef4ad7069bae9a9a0e02202f4e3b4e5d7d698cfebe64f643dbcddc1631e6f09aece0850613f602ec4d50e6",
)

# Published BRC-78 example with BRC text version word 10334242 (ReferenceRepos/BRCs/peer-to-peer/0078.md)
PUBLISHED_ENCRYPTED_BRC_WIRE = (
    "10334242"
    "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1"
    "02e5e1a150745253aff65cdbcef722873110d89c396223e3d8715f018e72f7d4f8"
    "46a897fa6c3b4e1269284f28fb46827dc3a6a88d424f7570aca296e587612c52"
    "7511245c12f83e8e5ad5bd2e536ce33e06cdb76bfb80022830e0976db7866a66"
    "07cede3f9b5c95011a0cb04b0816c9c3586f106be31effc73dd8e24d1eca818b"
    "c3cdf0f9d330e2696786d375ea8c8bc38ac7f67eb2436eb4daf5c7739047d9d3"
    "41cdd8eaa10d7f577122726b2ab08ffa8ca88fb2ad2c69f04edcf877a1712c29"
    "99f8a85cf94e5ae94a13862d00ec4ffd71782b7ab8b98f8844d0e011cf3843db"
    "b3f763087e3d94693d24d57a9d389aa466bd3779adbe862ba146bbec8ac59991"
    "d56a5f2fe282720b42ce058838f0fd577d39a2e2309b4ac765f3cd64b38ed829"
    "6bd044641b814000a840fa8c0577d89ff74578c75b4b7883180bf3f994fba623"
)
PUBLISHED_ENCRYPTED_BRC_FIELDS = (
    "10334242",
    "032e5bd6b837cfb30208bbb1d571db9ddf2fb1a7b59fb4ed2a31af632699f770a1",
    "02e5e1a150745253aff65cdbcef722873110d89c396223e3d8715f018e72f7d4f8",
    "46a897fa6c3b4e1269284f28fb46827dc3a6a88d424f7570aca296e587612c52",
    "7511245c12f83e8e5ad5bd2e536ce33e06cdb76bfb80022830e0976db7866a66"
    "07cede3f9b5c95011a0cb04b0816c9c3586f106be31effc73dd8e24d1eca818b"
    "c3cdf0f9d330e2696786d375ea8c8bc38ac7f67eb2436eb4daf5c7739047d9d3"
    "41cdd8eaa10d7f577122726b2ab08ffa8ca88fb2ad2c69f04edcf877a1712c29"
    "99f8a85cf94e5ae94a13862d00ec4ffd71782b7ab8b98f8844d0e011cf3843db"
    "b3f763087e3d94693d24d57a9d389aa466bd3779adbe862ba146bbec8ac59991"
    "d56a5f2fe282720b42ce058838f0fd577d39a2e2309b4ac765f3cd64b38ed829"
    "6bd044641b814000a840fa8c0577d89ff74578c75b4b7883180bf3f994fba623",
)

# Independent wire and field constants transcribed from the four closed laws
# at 9dc09bb12881dbafcc2f152f395786a8554aa461:LAWS.bend (6225–6239).
# Keep both sides explicit so these cases do not infer expectations from Bend
# or from the reverse codec.
ORIGINAL_SIGNED_WIRE = (
    "4242330102347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c"
    "830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153a3373425c923ec86508c"
    "d0165f4f5593bc46f91d2f26d018f04f829acb5993ef304502210094e660bb5c1172f60b490d1a7a"
    "6b387fc8aba7ca484a4d4ebb255fd8c95ea6200220793e5a65ca4eb653e74e9d248cd87a1e2a60ab"
    "4ea118eb1aaa0bc66ffc63e295"
)

ORIGINAL_SIGNED_FIELDS = (
    (
        "02347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746"
    ),
    (
        "035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153"
    ),
    (
        "a3373425c923ec86508cd0165f4f5593bc46f91d2f26d018f04f829acb5993ef"
    ),
    (
        "304502210094e660bb5c1172f60b490d1a7a6b387fc8aba7ca484a4d4ebb255fd8c95ea620022079"
        "3e5a65ca4eb653e74e9d248cd87a1e2a60ab4ea118eb1aaa0bc66ffc63e295"
    ),
)

ORIGINAL_ENCRYPTED_WIRE = (
    "4242103302347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746035e7c"
    "830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff07215369b3ac5915579e29225a"
    "91ba8f2f291ff745c49dc27f2c7fff7e08e9c585bbd6efa9927b40aebd25de81444c73814831e08e"
    "8972f125fc54e083e70eeb2f5441bd4db82055cb215e3973c20d79513dac0c5cb4002dc05954168b"
    "91da8948f72861f2eda0812f8c58ae8dfe6da137107b90b0929fe81de137575f96ff45fe5ce923cc"
    "8a2f7fb3784a8ad8a081"
)

ORIGINAL_ENCRYPTED_FIELDS = (
    (
        "42421033"
    ),
    (
        "02347d79020cf8914031ed69aae2dd7f6e6ce7e036d2976e50c3e3c412165df746"
    ),
    (
        "035e7c830fcdd0ca30dc875beae26e8c805ba633ae3451ec335550696fff072153"
    ),
    (
        "69b3ac5915579e29225a91ba8f2f291ff745c49dc27f2c7fff7e08e9c585bbd6"
    ),
    (
        "efa9927b40aebd25de81444c73814831e08e8972f125fc54e083e70eeb2f5441bd4db82055cb215e"
        "3973c20d79513dac0c5cb4002dc05954168b91da8948f72861f2eda0812f8c58ae8dfe6da137107b"
        "90b0929fe81de137575f96ff45fe5ce923cc8a2f7fb3784a8ad8a081"
    ),
)

def flip(h, byte_offset):
    b = bytearray.fromhex(h)
    b[byte_offset] ^= 0x01
    return b.hex()

def lanes():
    L = []
    def add(i, cap, args, kind, value, note, *, brc=None):
        oracle = "pinned SDK @bsv/sdk@4.0.1 (npm), fixed vector"
        revision = "generate_interop_fixtures.py (pinned constants)"
        if brc is not None:
            oracle = "BRC-derived expectation; locally constructed or mutated fixed SDK bytes"
            revision = f"ReferenceRepos/BRCs/peer-to-peer/{brc:04d}.md"
        L.append({"id": i, "capability": cap, "args": args,
                  "expected": {"kind": kind, "value": value},
                  "source": {"oracle": oracle,
                             "revision": revision,
                             "note": note}})
    add("verify-designated-sdk", "auth-true", [SDK_DESIGNATED], "ok", "-",
        "SDK-produced designated-verifier signed message; the Bend verifier must accept")
    add("verify-anyone-sdk", "auth-true", [SDK_ANYONE], "ok", "-",
        "SDK-produced anyone-verifiable signed message; the Bend verifier must accept")
    add("verify-wrong-recipient-sdk", "verify-wrong-recipient", [SDK_DESIGNATED], "error", "WrongRecipient",
        "designated envelope verified with the sender's private key must fail with WrongRecipient")
    add("verify-wrong-message-sdk", "verify-wrong-message", [SDK_DESIGNATED], "error", "BadSignature",
        "SDK-produced envelope verified over a different message must fail with BadSignature")
    add("verify-tampered-signature", "verify-tampered-signed", [flip(SDK_DESIGNATED, 120)], "error", "BadSignature",
        "one byte of the DER signature flipped; ECDSA must reject")
    add("verify-tampered-signer-parity", "verify-wrong-message", [flip(SDK_DESIGNATED, 4)], "error", "BadSignature",
        "signer SEC prefix 02 -> 03 (same x, flipped y parity); a valid point, verifies false over the same message")
    add("verify-trailing-bytes-sdk", "verify-trailing", [SDK_DESIGNATED + "00"], "error", "BadSignature",
        "envelope with trailing byte appended; strict DER parse rejects", brc=77)
    add("decrypt-sdk-vector", "decrypt-encrypted", [SDK_ENCRYPTED], "ok", SDK_PLAINTEXT,
        "SDK-produced BRC-78 (version 42421033) message; the Bend decryptor must recover the plaintext")
    add("decrypt-wrong-recipient-sdk", "decrypt-wrong-recipient", [SDK_ENCRYPTED], "error", "WrongRecipient",
        "SDK-produced envelope decrypted with the sender's private key must fail with WrongRecipient")
    add("decrypt-tampered-iv", "decrypt-encrypted", [flip(SDK_ENCRYPTED, 102)], "error", "BadCiphertext",
        "first IV byte flipped; GCM tag must fail")
    add("decrypt-tampered-ciphertext", "decrypt-encrypted", [flip(SDK_ENCRYPTED, 134)], "error", "BadCiphertext",
        "first ciphertext byte (after the 32-byte IV) flipped; GCM tag must fail")
    add("decrypt-tampered-tag", "decrypt-encrypted", [flip(SDK_ENCRYPTED, 200)], "error", "BadCiphertext",
        "a byte inside the authentication tag flipped; GCM tag must fail")
    add("roundtrip-encrypted-sdk-word", "roundtrip-encrypted", [SDK_ENCRYPTED], "bool", "true",
        "parse of the SDK version word must roundtrip byte-exactly (retained version semantics)")
    add("roundtrip-signed-designated-sdk", "roundtrip-signed", [SDK_DESIGNATED], "bool", "true",
        "SDK envelope must roundtrip byte-exactly")
    add("sign-designated-verify", "sign-designated-verify", [FIXED_KEY_ID], "ok", "-",
        "Bend signs with the pinned message/key material; the Bend verifier must accept")
    add("sign-anyone-verify", "sign-anyone-verify", [FIXED_KEY_ID], "ok", "-",
        "Bend anyone-verifiable signature; the Bend verifier must accept")
    add("sign-designated-wrong-recipient", "sign-designated-wrong-recipient", [FIXED_KEY_ID], "error", "WrongRecipient",
        "Bend-signed designated envelope verified with the sender private key must fail with WrongRecipient")
    add("sign-designated-wrong-message", "sign-designated-wrong-message", [FIXED_KEY_ID], "error", "BadSignature",
        "Bend-signed envelope verified over a different message must fail with BadSignature")
    add("encrypt-decrypt-roundtrip", "encrypt-decrypt", [FIXED_KEY_ID], "bool", "true",
        "Bend encrypts with pinned message/key/iv; the Bend decryptor must recover the message")
    add("signed-off-curve-signer", "parse-signed", [SDK_DESIGNATED[:8] + OFF_CURVE_SEC + SDK_DESIGNATED[74:]],
        "error", "BadIdentityKey", "signer SEC x=0 is off curve", brc=77)
    add("signed-off-curve-verifier", "parse-signed", [SDK_DESIGNATED[:74] + OFF_CURVE_SEC + SDK_DESIGNATED[140:]],
        "error", "BadIdentityKey", "verifier SEC x=0 is off curve", brc=77)
    add("signed-non-der", "parse-signed", [SDK_DESIGNATED[:204] + "ff" * 8],
        "error", "BadSignature", "complete frame with a non-Sequence signature", brc=77)
    add("signed-truncated-der", "parse-signed", [SDK_DESIGNATED[:-2]],
        "error", "ShortInput", "DER sequence declares more bytes than remain", brc=77)
    add("encrypted-off-curve-sender", "parse-encrypted", [SDK_ENCRYPTED[:8] + OFF_CURVE_SEC + SDK_ENCRYPTED[74:]],
        "error", "BadIdentityKey", "sender SEC x=0 is off curve", brc=78)
    add("encrypted-off-curve-recipient", "parse-encrypted", [SDK_ENCRYPTED[:74] + OFF_CURVE_SEC + SDK_ENCRYPTED[140:]],
        "error", "BadIdentityKey", "recipient SEC x=0 is off curve", brc=78)
    add("encrypted-minimum-frame", "roundtrip-encrypted", [SDK_ENCRYPTED[:300]],
        "bool", "true", "exact structural minimum is 150 bytes; parse does not authenticate GCM", brc=78)
    add("encrypted-below-minimum-frame", "parse-encrypted", [SDK_ENCRYPTED[:298]],
        "error", "BadCiphertext", "149 bytes cannot carry the complete IV and GCM tag", brc=78)
    add("encrypted-anyone-recipient", "parse-encrypted", [SDK_ENCRYPTED[:74] + ANYONE_SEC + SDK_ENCRYPTED[140:]],
        "error", "BadIdentityKey", "recipient SEC key of scalar one is reserved for anyone", brc=78)
    add("encrypted-anyone-sender", "parse-encrypted", [SDK_ENCRYPTED[:8] + ANYONE_SEC + SDK_ENCRYPTED[74:]],
        "error", "BadIdentityKey", "sender SEC key of scalar one is reserved for anyone", brc=78)
    add("encrypt-anyone-recipient", "encrypt-rejected-recipient", [ANYONE_SEC],
        "error", "BadIdentityKey", "encryption rejects the anyone public key", brc=78)
    add("encrypt-anyone-sender-secret", "encrypt-rejected-sender", [ONE_PRIV],
        "error", "BadIdentityKey", "encryption rejects private scalar one as sender secret", brc=78)
    add("decrypt-anyone-secret", "decrypt-anyone", [SDK_ENCRYPTED],
        "error", "BadIdentityKey", "decryption rejects private scalar one", brc=78)
    add("decrypt-anyone-sender-record", "decrypt-anyone-sender-record", [SDK_ENCRYPTED[204:]],
        "error", "BadIdentityKey", "record decryption rejects the reserved anyone sender public key", brc=78)
    for frame, brc, first_line, wire, fields in (
        ("signed-designated", 77, 6225, ORIGINAL_SIGNED_WIRE, ORIGINAL_SIGNED_FIELDS),
        ("encrypted", 78, 6234, ORIGINAL_ENCRYPTED_WIRE, ORIGINAL_ENCRYPTED_FIELDS),
    ):
        codec = frame.split("-")[0]
        for operation, args, expected, law_line in (
            ("parse", [wire], ",".join(fields), first_line),
            ("serialize", list(fields), wire, first_line + 4),
        ):
            add(f"{operation}-{frame}-original-sdk-fields", f"{operation}-{codec}-fields",
                args, "ok", expected,
                f"Exact original SDK {operation} assertion; field boundaries are checked independently.")
            L[-1]["source"]["revision"] = f"9dc09bb12881dbafcc2f152f395786a8554aa461:LAWS.bend:{law_line}"
            L[-1]["source"]["clause"] = f"BRC-{brc} Serialization format"
    for frame, brc, wire, fields, label in (
        ("signed-anyone-published", 77, PUBLISHED_SIGNED_ANYONE_WIRE, PUBLISHED_SIGNED_ANYONE_FIELDS, "published BRC-77 anyone example"),
        ("encrypted-brc-word-published", 78, PUBLISHED_ENCRYPTED_BRC_WIRE, PUBLISHED_ENCRYPTED_BRC_FIELDS, "published BRC-78 10334242 example"),
    ):
        codec = frame.split("-")[0]
        for operation, args, expected in (
            ("parse", [wire], ",".join(fields)),
            ("serialize", list(fields), wire),
        ):
            add(f"{operation}-{frame}-fields", f"{operation}-{codec}-fields",
                args, "ok", expected,
                f"Direct {operation} field-layout check for the {label}.", brc=brc)
            L[-1]["source"]["clause"] = f"BRC-{brc} Serialization format"
    return L

def write_lanes(here, filename, cases):
    with open(os.path.join(here, filename), "w", encoding="utf-8", newline="\n") as handle:
        for case in cases:
            handle.write(json.dumps(case, separators=(",", ":")) + "\n")
    print(f"wrote {len(cases)} lanes to {filename}")

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    cases = lanes()
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids)), "duplicate ids"
    codec = [case for case in cases if case["capability"].endswith("-fields")]
    assert len(codec) == 8
    write_lanes(here, "fixtures.jsonl", [case for case in cases if case not in codec])
    write_lanes(here, "codec_fixtures.jsonl", codec)

if __name__ == "__main__":
    main()
