#!/usr/bin/env python3
"""Fixture generator for bsv-plan-cat-offline-swaps (offline_swaps_contract_runner).

Line format (.txt): <id>|<capability>|<arg0>|<arg1>|...|value|<expected>
JSONL mirror (.jsonl): {"id":..., "capability":..., "args":[...], "expected":{"kind":"value","value":...}}

Argument conventions (matching scripts/conformance.py's harness contract):
  * Every String field crosses as hex of its UTF-8 bytes; the runner decodes
    them by hex_to_string. Hex-typed String fields (txids, keys, signatures,
    nonces, secrets) are hex-of-string themselves.
  * Byte-list fields (compressed identity keys, transaction bytes, attestation
    outputs) cross as raw lowercase hex of the BYTES and are decoded by
    hex_to_bytes. Attestation output lists encode each U32 output index as a
    4-byte big-endian word, concatenated.
  * List fields (submissions, attestations) cross as comma-separated entries;
    each submission entry is "txid:offchainhex" where offchain may be empty;
    each attestation entry is "txid:outputs_hex:signature_hex:signer_hex"
    where outputs_hex is raw hex of concatenated 4-byte big-endian U32 words
    and signer_hex is raw 33-byte compressed key hex.
  * U32 fields (version byte, bundle version, role discriminants) cross as
    hex of their ASCII decimal form; the runner parses them with u32_parse_dec.
  * Bool fields (for_self in BRC-256-funded? no - forSelf is fixed True in the
    binding check; none here) - there are no Bool arguments.

Provenance: BRC-175 and BRC-256 test constants (senderKey, attester key,
asset id 'a1'*32_0 - the conformance example vector) are cited from the
referenced BRC texts. Synthesized digests are marked in the ledger.
"""

import json
import sys

def hexs(s: str) -> str:
    return s.encode("utf-8").hex()

def hexb(s: str) -> str:
    return s  # raw lowercase hex of BYTES, decoded by hex_to_bytes in the runner

# BRC-175 test values (conformance section): asset id, prefix/suffix, keys
ASSET_ID = "a1" * 32 + "_0"   # canonical <64 lowercase hex>_<decimal vout>
SESSION_PREFIX = "AQ=="
SESSION_SUFFIX = "Ag=="

SENDER_KEY = "024d4dd4c2ad973e10065a593d0203dda4174292bb36e4e99fb2fbb1373a17874b"  # A' (blinded) from BRC-175 test vectors
PAYEE_KEY = "0271b357df56cfc77291b75e5f550d72687c1bef84ff9eadb4946eb55516a89d6f"   # B (payee identity) from BRC-175 test vectors
ATTESTER_KEY = "02798b81951a6a8c7ef8beda09b06a23031d7efaf37b663265e0188ab378124046"  # attester identity key from BRC-175 test vectors
GENESIS_TXID = "c3" * 32   # "c3" repeated 32, cited in BRC-175 attestation example
SUBMISSION_TXID = "b2" * 32   # "b2" repeated 32, cited in BRC-175 bundle example

MAKER_KEY = PAYEE_KEY   # reuse payee key as a maker identity key (synthesized role)
TAKER_KEY = "02a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"  # synthesized
NONCE = ("1f2e3d4c" * 8)
assert len(NONCE) == 64
SWAP_ID = "00112233445566778899aabbccddeeff"
assert len(SWAP_ID) == 32
SECRET = ("f0e1d2c3" * 8)
assert len(SECRET) == 64
SIG_HEX = "3045022100" + "ab"*32 + "022100" + "cd"*32
assert len(SIG_HEX) == 144
DEPLOY_SHA = "5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"
assert len(DEPLOY_SHA) == 64
IMAGE_BYTES = "89504e470d0a1a0a0000000d49484452"
assert len(IMAGE_BYTES) == 32

def u32be_hex(n: int) -> str:
    return n.to_bytes(4, "big").hex()

def att(txid, outputs, sig=SIG_HEX, signer=ATTESTER_KEY):
    """attestation csv entry: txid:outputs_hex:signature_hex:signer_key_hex"""
    oh = "".join(u32be_hex(o) for o in outputs)
    return f"{txid}:{oh}:{sig}:{signer}"

def sub(txid, offchain=""):
    """submission csv entry: txid:offchain_hex (offchain may be empty)"""
    return f"{txid}:{offchain}"

FIXTURES = [
    # --- BRC-175: attestation message --------------------------------------
    ("brc175-attestation-ok", "attestation-message",
     [hexs("tm_color_" + ASSET_ID), hexs(GENESIS_TXID), hexs("0,2")], "accepted"),
    ("brc175-attestation-bad-txid-reject", "attestation-message",
     [hexs("tm_color_" + ASSET_ID), hexs("zz" + "aa"*31), hexs("0,2")], "rejected:outpoint"),
    ("brc175-attestation-wrong-topic-reject", "attestation-message",
     [hexs("tm_colorX_" + ASSET_ID), hexs(GENESIS_TXID), hexs("0,2")], "rejected:topic"),
    ("brc175-attestation-bad-asset-topic-reject", "attestation-message",
     [hexs("tm_color_deadbeef_0"), hexs(GENESIS_TXID), hexs("0,2")], "rejected:asset-id"),
    ("brc175-attestation-outputs-unsorted-reject", "attestation-message",
     [hexs("tm_color_" + ASSET_ID), hexs(GENESIS_TXID), hexs("2,0")], "rejected:outputs"),
    ("brc175-attestation-outputs-ok-leading-zero-reject", "attestation-message",
     [hexs("tm_color_" + ASSET_ID), hexs(GENESIS_TXID), hexs("00,2")], "rejected:outputs"),
    ("brc175-attestation-outputs-empty-reject", "attestation-message",
     [hexs("tm_color_" + ASSET_ID), hexs(GENESIS_TXID), hexs("")], "rejected:outputs"),
    ("brc175-attestation-record-ok", "attestation-record",
     [hexs(GENESIS_TXID), hexs("0,2"), hexs(SIG_HEX), hexb(ATTESTER_KEY)], "accepted"),
    ("brc175-attestation-record-empty-sig-reject", "attestation-record",
     [hexs(GENESIS_TXID), hexs("0,2"), hexs(""), hexb(ATTESTER_KEY)], "rejected:signature"),
    ("brc175-attestation-record-bad-key-reject", "attestation-record",
     [hexs(GENESIS_TXID), hexs("0,2"), hexs(SIG_HEX), hexb("04" + ATTESTER_KEY[2:])], "rejected:key"),
    ("brc175-attestation-record-empty-outputs-reject", "attestation-record",
     [hexs(GENESIS_TXID), hexs(""), hexs(SIG_HEX), hexb(ATTESTER_KEY)], "rejected:outputs"),
    # --- outputs validator ---------------------------------------------------
    ("brc175-outputs-ok", "outputs", [hexs("0,2,100,200")], "accepted"),
    ("brc175-outputs-unsorted-reject", "outputs", [hexs("0,2,1")], "rejected:outputs"),
    ("brc175-outputs-dup-reject", "outputs", [hexs("0,0,2")], "rejected:outputs"),
    ("brc175-outputs-trailing-comma-reject", "outputs", [hexs("0,2,")], "rejected:outputs"),
    ("brc175-outputs-leading-zero-reject", "outputs", [hexs("0,01")], "rejected:outputs"),
    ("brc175-outputs-double-zero-reject", "outputs", [hexs("0,00")], "rejected:outputs"),
    # --- bundle typed-record --------------------------------------------------
    ("brc175-bundle-ok", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs("hello payee"), hexb("01020304")],
     "accepted"),
    ("brc175-bundle-empty-note-ok", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "accepted"),
    ("brc175-bundle-version-reject", "bundle",
     [hexs("2"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "rejected:version"),
    ("brc175-bundle-bad-key-reject", "bundle",
     [hexs("1"), hexb("04" + SENDER_KEY[2:]), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "rejected:key"),
    ("brc175-bundle-remittance-whitespace-reject", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs("AQ =="), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "rejected:message"),
    ("brc175-bundle-bad-asset-reject", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs("zz"),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "rejected:asset-id"),
    ("brc175-bundle-dup-submission-reject", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID) + "," + sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "rejected:submissions"),
    ("brc175-bundle-cross-listed-reject", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(GENESIS_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("01020304")],
     "rejected:bundle"),
    ("brc175-bundle-no-attestations-ok", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(""), hexs(""), hexb("01020304")],
     "accepted"),
    ("brc175-bundle-empty-transaction-reject", "bundle",
     [hexs("1"), hexb(SENDER_KEY), hexs("1"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID),
      hexs(sub(SUBMISSION_TXID)), hexs(att(GENESIS_TXID, [0, 2])), hexs(""), hexb("")],
     "rejected:bundle"),
    # --- bundle session context ---------------------------------------------
    ("brc175-session-exact-amount-ok", "session-context",
     [hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000")],
     "accepted"),
    ("brc175-session-payer-chooses-ok", "session-context",
     [hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("")],
     "accepted"),
    ("brc175-session-mismatch-reject", "session-context",
     [hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000"),
      hexs("QQ=="), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000")],
     "rejected:message"),
    ("brc175-session-amount-mismatch-reject", "session-context",
     [hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("29000000")],
     "rejected:message"),
    ("brc175-session-asset-mismatch-reject", "session-context",
     [hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs(ASSET_ID), hexs("28000000"),
      hexs(SESSION_PREFIX), hexs(SESSION_SUFFIX), hexs("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2_0"), hexs("28000000")],
     "rejected:message"),
    # --- BRC-256: offer -------------------------------------------------------
    ("brc256-offer-ok", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
      hexs("https://box.example.com/v1/messagebox"), hexs("1800000060000")],
     "accepted"),
    ("brc256-offer-no-messagebox-ok", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
      hexs(""), hexs("1800000060000")],
     "accepted"),
    ("brc256-offer-same-asset-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("bsv"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
      hexs(""), hexs("1800000060000")],
     "rejected:asset"),
    ("brc256-offer-unknown-asset-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("doge2"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
      hexs(""), hexs("1800000060000")],
     "rejected:asset"),
    ("brc256-offer-bounds-inverted-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("35000000"), hexs("3500000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
      hexs(""), hexs("1800000060000")],
     "rejected:price"),
    ("brc256-offer-window-too-long-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800864000001"), hexs(NONCE),
      hexs(""), hexs("1800000060000")],
     "rejected:times"),
    ("brc256-offer-expired-reject", "offer",
      [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
       hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
       hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
       hexs(""), hexs("1800086400000")],
      "rejected:times"),
    ("brc256-offer-expires-before-create-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800086400000"), hexs("1800000000000"), hexs(NONCE),
      hexs(""), hexs("1800000060000")],
     "rejected:times"),
    ("brc256-offer-created-in-future-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000600000"), hexs("1800086400000"), hexs(NONCE),
      hexs(""), hexs("1800000000000")],
     "rejected:times"),
    ("brc256-offer-nonce-garbage-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs("zz"),
      hexs(""), hexs("1800000060000")],
     "rejected:nonce"),
    ("brc256-offer-messagebox-http-reject", "offer",
     [hexs("1"), hexs(MAKER_KEY), hexs("ltc"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("1800000000000"), hexs("1800086400000"), hexs(NONCE),
      hexs("http://box.example.com/v1/messagebox"), hexs("1800000060000")],
     "rejected:message"),
    # --- BRC-256: take --------------------------------------------------------
    ("brc256-take-ok", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs(""), hexs(""), hexs("10000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs(DEPLOY_SHA),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "accepted"),
    ("brc256-take-nothing-left-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs(""), hexs(""), hexs("10000"), hexs("980000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs(DEPLOY_SHA),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:nothing-left"),
    ("brc256-take-fee-taker-ok", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs("taker"), hexs("17500"), hexs("1000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "accepted"),
    ("brc256-take-same-party-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(MAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs(""), hexs(""), hexs("10000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(MAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:key"),
    ("brc256-take-wrong-receive-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980001"), hexs(""), hexs(""), hexs("10000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:receive"),
    ("brc256-take-below-min-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("1000000"), hexs("280000"), hexs(""), hexs(""), hexs("10000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:price"),
    ("brc256-take-fill-overflow-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs(""), hexs(""), hexs("10000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("35000000"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:price"),
    ("brc256-take-fee-wrong-leg-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs("maker"), hexs("17500"), hexs("3500"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:fee"),
    ("brc256-take-fee-wrong-amount-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs("taker"), hexs("17499"), hexs("3500"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259300"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:fee"),
    ("brc256-take-fee-uneconomic-reject", "take",
      [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
       hexs("3500000"), hexs("980000"), hexs("taker"), hexs("17500"), hexs("3500"),
       hexs("5000"), hexs("bsv"),
       hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
       hexs("0"), hexs("1800000100000"),
       hexs("1800259300"), hexs("1800172900"),
       hexs(DEPLOY_SHA),
       hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
      "rejected:fee"),
    ("brc256-take-fee-amount-without-leg-reject", "take",
      [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
       hexs("3500000"), hexs("980000"), hexs(""), hexs("17500"), hexs("1000"),
       hexs("5000"), hexs("bsv"),
       hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
       hexs("0"), hexs("1800000100000"),
       hexs("1800259300"), hexs("1800172900"),
       hexs(DEPLOY_SHA),
       hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
      "rejected:fee"),
    ("brc256-take-time-wrong-reject", "take",
     [hexs("2"), hexs(SWAP_ID), hexs(TAKER_KEY), hexs(MAKER_KEY),
      hexs("3500000"), hexs("980000"), hexs(""), hexs(""), hexs("10000"),
      hexs("5000"), hexs("bsv"),
      hexs("28000000"), hexs("100000000"), hexs("3500000"), hexs("35000000"),
      hexs("0"), hexs("1800000100000"),
      hexs("1800259301"), hexs("1800172900"),
      hexs("5d2b4e8f0a1c3d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6"),
      hexs(TAKER_KEY), hexs(MAKER_KEY), hexs("1800000100000")],
     "rejected:times"),
    # --- BRC-256: messages ---------------------------------------------------
    ("brc256-funded-ok", "funded",
     [hexs(SWAP_ID), hexs("taker"), hexs(GENESIS_TXID), hexs("0")], "accepted"),
    ("brc256-funded-leg-reject", "funded",
     [hexs(SWAP_ID), hexs("neither"), hexs(GENESIS_TXID), hexs("0")], "rejected:message"),
    ("brc256-funded-txid-reject", "funded",
     [hexs(SWAP_ID), hexs("taker"), hexs("zz"), hexs("0")], "rejected:outpoint"),
    ("brc256-accept-ok", "accept",
     [hexs(SWAP_ID), hexs(MAKER_KEY)], "accepted"),
    ("brc256-accept-key-reject", "accept",
     [hexs(SWAP_ID), hexs("04" + MAKER_KEY[2:])], "rejected:key"),
    ("brc256-decline-ok", "decline",
     [hexs(SWAP_ID), hexs("out-of-bounds")], "accepted"),
    ("brc256-decline-reason-reject", "decline",
     [hexs(SWAP_ID), hexs("because-reasons")], "rejected:message"),
    ("brc256-secret-ok", "secret",
     [hexs(SWAP_ID), hexs(SECRET)], "accepted"),
    ("brc256-secret-reject", "secret",
     [hexs(SWAP_ID), hexs("zz")], "rejected:nonce"),
    ("brc256-abort-ok", "abort",
     [hexs(SWAP_ID), hexs("counterparty went away")], "accepted"),
    ("brc256-abort-reason-control-reject", "abort",
     [hexs(SWAP_ID), hexs("counterparty\tleft")], "rejected:message"),
    ("brc256-outcome-ok", "outcome", [hexs("swapped")], "accepted"),
    ("brc256-outcome-reject", "outcome", [hexs("half-swapped")], "rejected:message"),
    # --- BRC-256: cancel/fill report message construction -------------------
    ("brc256-cancel-message", "cancel-message", [hexs(NONCE)],
     "hexvalue:" + hexs(f"handcash swap offer cancel v1\n{NONCE}")),
    ("brc256-fill-report-message", "fill-report-message", [hexs(NONCE), hexs("17500")],
     "hexvalue:" + hexs(f"handcash swap offer filled v1\n{NONCE}\n17500")),
    # --- BRC-256: fee decision (exercised via take for the main flows) ------
    # --- BRC-175 / BRC-256 unavailable ports (typed) -----------------------
]


def main(out_prefix: str) -> int:
    txt_lines = []
    jsonl_lines = []
    for fid, cap, args, expected in FIXTURES:
        if expected.startswith("hexvalue:"):
            kind, value = "hexvalue", expected[len("hexvalue:"):]
        else:
            kind, value = "value", expected
        txt_lines.append("|".join([fid, cap, *args, kind, value]))
        jsonl_lines.append(json.dumps({"id": fid, "capability": cap, "args": args,
                                       "expected": {"kind": kind, "value": value}},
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
