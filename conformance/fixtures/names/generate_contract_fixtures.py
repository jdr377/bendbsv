#!/usr/bin/env python3
"""Fixture generator for bsv-plan-cat-names (names_contract_runner).

Line format (.txt): <id>|<capability>|<arg0>|<arg1>|...|value|<expected>
JSONL mirror (.jsonl): {"id":..., "capability":..., "args":[...], "expected":{"kind":"value","value":...}}

Argument conventions (matching scripts/conformance.py's harness contract):
  * Every String field crosses as hex of its UTF-8 bytes; the runner decodes
    them by hex_to_string.
  * The BRC-174 identity key (a 33-byte compressed secp256k1 key) crosses as
    the ASCII hex string of its 66 hex characters, hex-encoded once more
    (hex-of-string), exactly like the 66-hex keys of the identity-discovery
    suite. Byte-list identity keys passed to brc174_binding_decision (its
    id_key parameter is +List<U32>) are passed as raw lowercase hex of the
    33 BYTES and decoded by hex_to_bytes in the runner - the one raw-bytes
    argument, mirroring the image-payload convention of the
    identity-discovery runner.
  * Lists of slot strings (BRC-174 presentation slots) cross as separate
    fixed-arity arguments, one per slot position.

Provenance: the spec's motivating name is `archie` (BRC-174 Abstract);
names are strings over `a-z`, `0-9`, `-` (sections 2.4/9). All keys/hashes
and txids are synthesized values, marked as such; they are not real keys
or on-chain data.
"""

import json
import sys

def hexs(s: str) -> str:
    return s.encode("utf-8").hex()

def hexb(s: str) -> str:
    return s  # raw lowercase hex of BYTES, decoded by hex_to_bytes in the runner

ID_KEY_BYTES = "02" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"[:64]
assert len(ID_KEY_BYTES) == 66
ID_KEY_BYTES_RAW = ID_KEY_BYTES  # 33 bytes? no: this is the 66-char hex string of 33 bytes? No - this is 66 chars = 33 bytes when decoded.
TIP_TXID = "22" * 32
ORIGIN_TXID = "33" * 32
ROOT_TXID = "a1" * 32
CANDIDATE_TXID = "44" * 32
SIG_HEX = "3046022100" + "ab" * 32 + "022100" + "cd" * 32
assert len(SIG_HEX) == 144
AVATAR = "55" * 36  # 36-byte origin outpoint, hex-encoded (72 chars)
assert len(AVATAR) == 72


FIXTURES = [
    # --- BRC-174: canonical name syntax --------------------------------------
    ("name-archie-ok", "name", [hexs("archie")], "accepted"),
    ("name-dash-ok", "name", [hexs("a-b8-c")], "accepted"),
    ("name-single-digit-ok", "name", [hexs("0")], "accepted"),
    ("name-hyphen-edges-ok", "name", [hexs("-a-")], "accepted"),
    ("name-255-ok", "name", [hexs("a" * 255)], "accepted"),
    ("name-uppercase-reject", "name", [hexs("Archie")], "rejected:name"),
    ("name-empty-reject", "name", [hexs("")], "rejected:name"),
    ("name-punct-reject", "name", [hexs("archie!")], "rejected:name"),
    ("name-256-reject", "name", [hexs("a" * 256)], "rejected:name"),
    ("name-space-reject", "name", [hexs("ar chie")], "rejected:name"),

    # --- Outpoint records -----------------------------------------------------
    ("outpoint-ok", "outpoint", [hexs(ROOT_TXID), hexs("0")], "accepted"),
    ("outpoint-txid-63-reject", "outpoint", [hexs(ROOT_TXID[:-1]), hexs("0")], "rejected:outpoint"),
    ("outpoint-txid-uppercase-reject", "outpoint", [hexs(ROOT_TXID.upper()), hexs("0")], "rejected:outpoint"),
    ("outpoint-vout-alpha-reject", "outpoint", [hexs(ROOT_TXID), hexs("1a")], "rejected:outpoint"),
    ("outpoint-vout-empty-reject", "outpoint", [hexs(ROOT_TXID), hexs("")], "rejected:outpoint"),

    # --- keyID (`opns:{txid}_{vout}`) -----------------------------------------
    ("key-id-ok", "key-id", [hexs(f"opns:{ROOT_TXID}_0")], "accepted"),
    ("key-id-multi-digit-vout-ok", "key-id", [hexs(f"opns:{ROOT_TXID}_123")], "accepted"),
    ("key-id-wrong-prefix-reject", "key-id", [hexs(f"opnsx:{ROOT_TXID}_0")], "rejected:key-id"),
    ("key-id-txid-63-reject", "key-id", [hexs(f"opns:{ROOT_TXID[:-1]}_0")], "rejected:key-id"),
    ("key-id-trailing-garbage-reject", "key-id", [hexs(f"opns:{ROOT_TXID}_0_1")], "rejected:key-id"),
    ("key-id-empty-vout-reject", "key-id", [hexs(f"opns:{ROOT_TXID}_")], "rejected:key-id"),

    # --- BRC-174 section 3: identity binding record ---------------------------
    ("binding-ok", "binding",
     [hexs("[0, 'p 1sat']"), hexs("true"), hexs("anyone"), hexs(f"opns:{ROOT_TXID}_0"), hexb(ID_KEY_BYTES_RAW), hexs(SIG_HEX)],
     "accepted"),
    ("binding-protocol-reject", "binding",
     [hexs("[2, 'p 1sat']"), hexs("true"), hexs("anyone"), hexs(f"opns:{ROOT_TXID}_0"), hexb(ID_KEY_BYTES_RAW), hexs(SIG_HEX)],
     "rejected:binding"),
    ("binding-for-self-false-reject", "binding",
     [hexs("[0, 'p 1sat']"), hexs("false"), hexs("anyone"), hexs(f"opns:{ROOT_TXID}_0"), hexb(ID_KEY_BYTES_RAW), hexs(SIG_HEX)],
     "rejected:binding"),
    ("binding-counterparty-self-reject", "binding",
     [hexs("[0, 'p 1sat']"), hexs("true"), hexs("self"), hexs(f"opns:{ROOT_TXID}_0"), hexb(ID_KEY_BYTES_RAW), hexs(SIG_HEX)],
     "rejected:binding"),
    ("binding-key-id-reject", "binding",
     [hexs("[0, 'p 1sat']"), hexs("true"), hexs("anyone"), hexs(f"opns:{ROOT_TXID}_x"), hexb(ID_KEY_BYTES_RAW), hexs(SIG_HEX)],
     "rejected:key-id"),
    ("binding-id-key-uncompressed-reject", "binding",
     [hexs("[0, 'p 1sat']"), hexs("true"), hexs("anyone"), hexs(f"opns:{ROOT_TXID}_0"), hexb("04" + ID_KEY_BYTES_RAW[2:]), hexs(SIG_HEX)],
     "rejected:identity-key"),
    ("binding-signature-empty-reject", "binding",
     [hexs("[0, 'p 1sat']"), hexs("true"), hexs("anyone"), hexs(f"opns:{ROOT_TXID}_0"), hexb(ID_KEY_BYTES_RAW), hexs("")],
     "rejected:signature"),

    # --- BRC-174 section 3.1: presentation slots -------------------------------
    ("slots-display-ok", "slots-1", [hexs("Brandon C")], "accepted"),
    ("slots-avatar-only-ok", "slots-2", [hexs(""), hexs(AVATAR)], "accepted"),
    ("slots-display-and-avatar-ok", "slots-2", [hexs("Brandon C"), hexs(AVATAR)], "accepted"),
    ("slots-trailing-empty-reject", "slots-2", [hexs("Brandon C"), hexs("")], "rejected:slots"),
    ("slots-display-control-reject", "slots-1", [hexs("Bran\ndon")], "rejected:slots"),
    ("slots-avatar-shape-reject", "slots-2", [hexs(""), hexs("zz11")], "rejected:avatar"),
    ("slots-third-slot-ignored-ok", "slots-3", [hexs("Brandon C"), hexs(AVATAR), hexs("unrecognized-slot-content")], "accepted"),

    # --- BRC-174 section 4: verified resolution request / result ----------------
    ("resolution-request-ok", "resolution-request",
     [hexs("archie"), hexs(ROOT_TXID), hexs("0")],
     "accepted"),
    ("resolution-request-name-reject", "resolution-request",
     [hexs("Archie"), hexs(ROOT_TXID), hexs("0")],
     "rejected:name"),
    ("resolution-request-namespace-reject", "resolution-request",
     [hexs("archie"), hexs("zz"), hexs("0")],
     "rejected:namespace"),
    ("candidate-ok", "candidate",
     [hexs("archie"), hexs(CANDIDATE_TXID), hexs("1")],
     "accepted"),
    ("candidate-name-reject", "candidate",
     [hexs("Archie"), hexs(CANDIDATE_TXID), hexs("1")],
     "rejected:name"),
    ("candidate-outpoint-reject", "candidate",
     [hexs("archie"), hexs("zz"), hexs("1")],
     "rejected:outpoint"),
    ("resolution-result-ok", "resolution-result",
     [hexs("archie"), hexs(TIP_TXID), hexs("0"), hexs(ORIGIN_TXID), hexs("0"), hexs(ID_KEY_BYTES_RAW)],
     "accepted"),
    ("resolution-result-tip-reject", "resolution-result",
     [hexs("archie"), hexs("zz"), hexs("0"), hexs(ORIGIN_TXID), hexs("0"), hexs(ID_KEY_BYTES_RAW)],
     "rejected:outpoint"),
    ("resolution-result-origin-reject", "resolution-result",
     [hexs("archie"), hexs(TIP_TXID), hexs("0"), hexs("zz"), hexs("0"), hexs(ID_KEY_BYTES_RAW)],
     "rejected:outpoint"),
    ("resolution-result-id-key-reject", "resolution-result",
     [hexs("archie"), hexs(TIP_TXID), hexs("0"), hexs(ORIGIN_TXID), hexs("0"), hexs("04" + ID_KEY_BYTES_RAW[2:])],
     "rejected:identity-key"),

    # --- Confusable names (BRC-174 section 9; reuses BRC-169 section 2.3) ------
    ("confusable-brand0n", "confusable-skeleton", [hexs("brand0n")], "brandon"),
    ("confusable-brandon", "confusable-skeleton", [hexs("brandon")], "brandon"),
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
