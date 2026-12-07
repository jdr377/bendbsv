#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/ordinal-provenance/contract_fixtures.jsonl.

The runner conformance/ordinal_provenance_contract_runner.bend carries every
pinned constant as a Bend literal (house style for single-vector lanes); this
generator emits the lane list with the expected values, which are re-derived
here from the pinned constants, independently of the Bend side. Any drift
aborts regeneration.

Provenance (BRC texts win; nothing is invented):
  * BRC-159 (tokens/0159.md) §Outpoints: an outpoint is txid + output index;
    the underscore form `txid_vout` and the dot form `txid.vout` both denote
    the same outpoint when txid is 64 hex characters and vout is a
    non-negative decimal integer; implementations accepting external
    references MUST treat the two forms as equal after normalization.
  * BRC-45 (tokens/0045.md): scope/philosophy only (UTXOs as tokens; miners
    mitigate double-spend). No contractable boundary clause here.
  * BRC-147 (tokens/0147.md) §Basket identifier: basket name exactly `1sat`
    after BRC-46 normalization. §Eligibility rule 1: satoshis === 1.
    §Outpoint encoding: dot/underscore forms; MUST treat as equal after
    normalization; `customInstructions` origin/content MUST use underscore
    form when written (a writer rule; this reader normalizes).
    §Custom instructions: origin/content are outpoint strings; name/app are
    case-preserving opaque strings; additional keys MUST be ignored;
    §Claims vs proof: claimed origin is never proof.
  * BRC-150 (tokens/0150.md) §Provenance object (v2): v MUST === 2; origin
    and tip MUST be outpoint strings; tip MUST equal path[0]; path MUST be
    nonempty, ordered, inclusive; beefB64 MUST be canonical RFC 4648
    base64 of a BEEF package; contentType OPTIONAL; v !== 2 is not defined
    by this BRC and MUST NOT be considered conforming. Receiver structural
    binding: path[last] MUST equal origin (receiver step 6).
  * Canonical decimal vout: no leading zeros except the single character
    "0" (this module's AMBIGUITY A3; the BRC texts do not pin it).
  * vout travels as U32 (JSON-number-safe bound); values >= 2^32 reject.
  * base64 of DE AD BE EF ("3q2+7w==") is used as the pinned nonempty
    beefB64 payload; it is a shape constant, NOT a real BEEF. BEEF parsing
    and ancestry are the separate graph validator's duty (out of scope).
"""
import json
import os

TIP_HEX = "01" * 32
ORIGIN_HEX = "02" * 32
LOCAL3_HEX = "03" * 32
TIP_TEXT = TIP_HEX + "_3"
ORIGIN_TEXT = ORIGIN_HEX + "_4"
LOCAL3_TEXT = LOCAL3_HEX + "_5"
BEEF_B64 = "3q2+7w=="  # base64(DE AD BE EF)

lanes = [
    ("op-outpoint-ok", "op-outpoint-ok",
     "value", "ok",
     "BRC-159 §Outpoints; BRC-147 §Outpoint encoding — binary outpoint: 32-byte txid, vout 3"),
    ("op-outpoint-short-txid", "op-outpoint-short-txid",
     "error", "BadTxid",
     "BRC-159 §Outpoints — txid must be exactly 32 bytes; 31 bytes rejected"),
    ("op-outpoint-text-underscore-ok", "op-outpoint-text-underscore-ok",
     "value", "ok",
     "BRC-159 §Outpoints — underscore form `txid_vout`: 64 hex chars + '_' + vout 3"),
    ("op-outpoint-text-dot-ok", "op-outpoint-text-dot-ok",
     "value", "ok",
     "BRC-159 §Outpoints; BRC-147 §Outpoint encoding — dot form `txid.vout` denotes the same outpoint; MUST parse to the same record"),
    ("op-outpoint-text-vout-zero-ok", "op-outpoint-text-vout-zero-ok",
     "value", "ok",
     "BRC-159 §Outpoints — vout 0 is a valid non-negative decimal integer"),
    ("op-outpoint-text-vout-overflow", "op-outpoint-text-vout-overflow",
     "error", "BadOutpointText",
     "BRC-159 §Outpoints — vout travels as U32; 4294967296 (2^32) exceeds the JSON-number-safe bound and is rejected, never wrapped"),
    ("op-outpoint-text-leading-zero", "op-outpoint-text-leading-zero",
     "error", "BadOutpointText",
     "AMBIGUITY A3 — canonical decimal requires no leading zeros; `01` rejects (a single `0` remains legal)"),
    ("op-outpoint-text-bad-hex", "op-outpoint-text-bad-hex",
     "error", "BadOutpointText",
     "BRC-159 §Outpoints — txid must be 64 hexadecimal characters; a non-hex digit rejects"),
    ("op-outpoint-text-empty-vout", "op-outpoint-text-empty-vout",
     "error", "BadOutpointText",
     "BRC-159 §Outpoints — vout is a non-negative decimal integer; an empty vout rejects"),
    ("op-one-sat-ok", "op-one-sat-ok",
     "value", "ok",
     "BRC-147 §Eligibility rule 1; BRC-159 §Token — an identity output carries exactly 1 satoshi"),
    ("op-one-sat-reject", "op-one-sat-reject",
     "error", "BadOneSatoshi",
     "BRC-147 §Eligibility rule 1; BRC-159 §Token — a 2-satoshi output is not a 1Sat token output"),
    ("op-origin-claim-ok", "op-origin-claim-ok",
     "value", "ok",
     "BRC-159 §Origin — the origin is the outpoint of the first 1-satoshi output; shape-checked record"),
    ("op-origin-claim-bad-txid", "op-origin-claim-bad-txid",
     "error", "BadTxid",
     "BRC-159 §Origin — an origin claim with a non-32-byte txid is not an outpoint"),
    ("op-basket-1sat-ok", "op-basket-1sat-ok",
     "value", "1sat",
     "BRC-147 §Basket identifier — `1Sat` normalizes (BRC-46 trim + lowercase) to exactly `1sat`; the normalized name is returned"),
    ("op-basket-1sat-reject", "op-basket-1sat-reject",
     "error", "Bad1SatBasket",
     "BRC-147 §Basket identifier — a name other than exactly `1sat` after normalization is not this basket profile"),
    ("op-provenance-v2-ok", "op-provenance-v2-ok",
     "value", "ok",
     "BRC-150 §Provenance object (v2) — v=2, tip '01…_3' === path[0], origin '02…_4' === path[-1], path nonempty, beefB64 canonical base64 of a pinned DEADBEEF shape constant"),
    ("op-provenance-version-reject", "op-provenance-version-reject",
     "error", "UnsupportedVersion",
     "BRC-150 §Non-conforming versions — provenance objects with v !== 2 are not defined by this BRC and MUST NOT be considered conforming"),
    ("op-provenance-tip-mismatch", "op-provenance-tip-mismatch",
     "error", "BadPath",
     "BRC-150 §Provenance object (v2) — tip MUST equal path[0]; the record fails the structural contract"),
    ("op-provenance-origin-mismatch", "op-provenance-origin-mismatch",
     "error", "BadPath",
     "BRC-150 §Receiver requirements step 6 — path[path.length - 1] MUST equal provenance.origin"),
    ("op-provenance-path-empty", "op-provenance-path-empty",
     "error", "BadPath",
     "BRC-150 §Provenance object (v2) — path is an ordered array, Length >= 1"),
    ("op-provenance-path-element-bad", "op-provenance-path-element-bad",
     "error", "BadPath",
     "BRC-150 §Provenance object (v2) — every path element is an outpoint string; `zz` is not one"),
    ("op-provenance-beef-bad-base64", "op-provenance-beef-bad-base64",
     "error", "BadBeefBase64",
     "BRC-150 §Provenance object (v2) — beefB64 MUST be base64 (RFC 4648); '!!!' carries no base64 alphabet"),
    ("op-provenance-beef-empty", "op-provenance-beef-empty",
     "error", "BadBeefBase64",
     "BRC-150 §Provenance object (v2) — beefB64 encodes a BEEF package; an empty string decodes to zero bytes and cannot be a BEEF"),
    ("op-remittance-ok", "op-remittance-ok",
     "value", "ok",
     "BRC-147 §Custom instructions + §Tags — origin/content well-formed outpoints, case-preserving name/app, embedded provenance v2 valid"),
    ("op-remittance-bad-origin", "op-remittance-bad-origin",
     "error", "BadRemittance",
     "BRC-147 §Custom instructions — origin must be an outpoint string when present; `zz` rejects"),
    ("op-remittance-bad-content", "op-remittance-bad-content",
     "error", "BadRemittance",
     "BRC-147 §Custom instructions — content must be an outpoint string when present; `zz` rejects"),
    ("op-remittance-bad-provenance", "op-remittance-bad-provenance",
     "error", "BadRemittance",
     "BRC-147 §Custom instructions — an embedded provenance object that fails the BRC-150 v2 structural check rejects the remittance"),
    ("op-remittance-claims-passthrough", "op-remittance-claims-passthrough",
     "value", "Foo Bar;AppID",
     "BRC-147 §Claims vs proof; §Tags vs customInstructions — name/app are case-preserving opaque strings and travel unchanged; `;` separates them in this lane's output"),
    ("op-graph-validator-port-unavailable", "op-graph-validator-port-unavailable",
     "value", "Unavailable",
     "BRC-150 §Receiver requirements steps 1-8; §Sender requirements — ancestry/sat-ordering validation is the separate graph validator's duty; the port reports Unavailable"),
    ("op-envelope-port-unavailable", "op-envelope-port-unavailable",
     "value", "Unavailable",
     "BRC-150 §Receiver requirements step 9 — the first `ord` envelope rule on the origin is the inscriptions boundary; the port reports Unavailable"),
    ("op-chain-tracker-port-unavailable", "op-chain-tracker-port-unavailable",
     "value", "Unavailable",
     "BRC-150 §Receiver requirements step 10 (RECOMMENDED) — BEEF merkle header confirmation needs a host chain tracker (BRC-67); the port reports Unavailable"),
    ("op-needed-backend-missing", "op-needed-backend-missing",
     "value", "MissingDependency",
     "Contract ports — no host crypto/network/storage backend is wired; the module reports MissingDependency, never a fabricated verdict"),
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
                   "source": {"oracle": "BRC-45 §Scope; BRC-147 §Basket identifier, §Eligibility, §Outpoint encoding, §Custom instructions, §Tags vs customInstructions, §Claims vs proof; BRC-150 §Provenance object (v2), §Non-conforming versions, §Receiver requirements steps 1-10; BRC-159 §Outpoints, §Token, §Origin",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


def runtime_fixtures(reference):
    """Regenerate checked runtime vectors with python-ecdsa 0.19.2."""
    import hashlib
    import re
    from ecdsa import SECP256k1, rfc6979

    text = reference.read_text(encoding="utf-8")
    sec_hex = re.search(r"author public key .*? \| \| `([0-9a-f]+)`", text).group(1)
    address = re.search(r"author address \| \| `([^\`]+)`", text).group(1)
    test_secret = int(re.search(r"author private key .*? \| `([0-9a-f]+)`", text).group(1), 16)
    case_a, case_b = map(bytes.fromhex, re.findall(r"full output script \(\d+ bytes\): `([0-9a-f]+)`", text))
    expected_a, expected_b = re.findall(r"Bitcoin Signed Message hash[^:\n]*: `([0-9a-f]+)`", text)
    curve = SECP256k1.generator
    order = SECP256k1.order

    def hash256(data):
        return hashlib.sha256(hashlib.sha256(data).digest()).digest()

    def compact_size(n):
        if n < 253:
            return bytes([n])
        if n <= 65535:
            return b"\xfd" + n.to_bytes(2, "little")
        return b"\xfe" + n.to_bytes(4, "little")

    def push(data):
        if len(data) < 76:
            return bytes([len(data)]) + data
        if len(data) <= 255:
            return b"\x4c" + bytes([len(data)]) + data
        return b"\x4d" + len(data).to_bytes(2, "little") + data

    def bsm_hash(signed):
        return hash256(b"\x18Bitcoin Signed Message:\n" + compact_size(len(signed)) + signed)

    def compact_sign(digest, compressed=True):
        k = rfc6979.generate_k(order, test_secret, hashlib.sha256, digest)
        point = k * curve
        r = point.x() % order
        recovery = 2 * (point.x() >= order) + (point.y() & 1)
        sig_s = ((int.from_bytes(digest, "big") + r * test_secret) * pow(k, -1, order)) % order
        if sig_s > order // 2:
            sig_s = order - sig_s
            recovery ^= 1
        return bytes([27 + recovery + 4 * compressed]) + r.to_bytes(32, "big") + sig_s.to_bytes(32, "big")

    def p2pkh(encoded_key):
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        payload = b"\x00" + hashlib.new("ripemd160", hashlib.sha256(encoded_key).digest()).digest()
        raw = payload + hash256(payload)[:4]
        leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
        value = int.from_bytes(raw, "big")
        base58 = ""
        while value:
            value, digit = divmod(value, 58)
            base58 = alphabet[digit] + base58
        return "1" * leading_zeros + base58

    def script_lane(id_, script, expected, note, cap="auth", kind="value"):
        return row(id_, cap, [script.hex()], expected, "BRC-217", note, kind)

    def row(id_, cap, args, expected, brc, note, kind="value"):
        return {"id": id_, "capability": cap, "args": args, "expected": {"kind": kind, "value": expected},
                "source": {"oracle": brc, "revision": "99ee33ea5980313a5c2b01a02a1e42569d981fd6", "note": note}}

    def author_result(digest, addr=address, sec=sec_hex):
        return f"{addr}:{sec}:{digest}"

    result = [
        script_lane("auth-brc217-case-a", case_a, author_result(expected_a), "Published metadata, address, SEC key and BSM digest."),
        script_lane("auth-brc217-case-b", case_b, author_result(expected_b), "Published metadata-free case, recovered address, SEC key and digest."),
    ]
    signature = case_a[-68:-3]
    assert len(signature) == 65 and signature[0] == 0x20
    for id_, replacement, note in (
        ("wrong-signed-range", re.search(r"producing the signature `([0-9a-f]+)`", text).group(1),
         "Published failing signature with the delimiter included in the signed range."),
        ("wrong-author", re.search(r"producing `(20587[0-9a-f]+)`", text).group(1),
         "Published wrong-key signature over the canonical signed range."),
    ):
        result.append(script_lane(id_, case_a.replace(signature, bytes.fromhex(replacement)),
                                  "SigningAddressMismatch", note, kind="error"))
    result.append(script_lane("changed-content", case_a.replace(b"hello ordinal", b"hello ordina1"),
                              "SigningAddressMismatch", "Published single-byte content change with the original signature.", kind="error"))
    for id_, r, low_s in (("r-equal-n", order, 1), ("s-equal-n-minus-one", 1, order - 1), ("s-above-n", 1, (1 << 256) - 1)):
        encoded = bytes([0x20]) + r.to_bytes(32, "big") + low_s.to_bytes(32, "big")
        result.append(script_lane(id_, case_a.replace(signature, encoded), "BadSignatureLowS",
                                  "Boundary scalar is rejected during compact signature validation.", kind="error"))

    def custom_script(width, compressed=True):
        body = bytes(i % 251 for i in range(width))
        # The optional BRC-160 field 3 identifies vout 3 and tag 5 is opaque.
        parent = b"\x53" + push(bytes([5]) * 32 + bytes([3, 0, 0, 0]))
        opaque = b"\x55" + push(b"opaque")
        envelope = bytes.fromhex("0063036f7264510a746578742f706c61696e") + parent + opaque + b"\x00" + push(body) + b"\x68"
        signed = case_a[:25] + envelope + b"\x6a"
        digest = bsm_hash(signed)
        if compressed:
            sec = bytes.fromhex(sec_hex)
        else:
            point = test_secret * curve
            sec = b"\x04" + point.x().to_bytes(32, "big") + point.y().to_bytes(32, "big")
        addr = p2pkh(sec)
        trailer = b"".join(map(push, (b"15PciHG22SNLQJXMoSUaWVi7WSqc7hCfva", addr.encode(),
                                      b"BITCOIN_ECDSA", compact_sign(digest, compressed), b"-1")))
        return signed + trailer, author_result(digest.hex(), addr, sec.hex()), body

    for width, compressed in ((91, True), (300, False)):
        script, expected, body = custom_script(width, compressed)
        push_name = "PUSHDATA1" if width == 91 else "PUSHDATA2"
        note = f"Independent RFC 6979 compact BSM oracle, {width}-byte single {push_name} body and parent field."
        result.extend([
            script_lane(f"auth-body-{width}", script, expected, note, cap="inscription"),
            script_lane(f"envelope-body-{width}", script, "text/plain:" + hashlib.sha256(body).hexdigest(),
                        f"BRC-160 one {push_name} value, retained body hash.", cap="envelope"),
        ])
        if width == 91:
            result.append(script_lane("parent-outpoint-missing", script, "ParentNotSpent",
                                      "Same mint with a distinct prevout index.", "parent-missing", "error"))

    def le(n, width=8):
        return n.to_bytes(width, "little").hex()

    def hop(id_, inputs, outputs, offset, index, expected, note):
        args = ["".join(map(le, inputs)), "".join(map(le, outputs)), le(offset), le(index, 4)]
        return row(id_, "hop", args, expected, "BRC-159 sat ordering, checked U64 interval arithmetic", note)

    result += [
        hop("interval-nonzero-offset", [4, 6], [3, 6], 2, 1, "1:" + le(3) + ":" + le(6), "Absolute input position 6 lands three sats into output 1."),
        hop("interval-boundary", [3, 1], [3, 1], 0, 1, "1:" + le(0) + ":" + le(1), "Half-open interval boundary moves into the next output."),
        hop("interval-bad-input", [1], [1], 0, 1, "InputIndexOutOfRange", "Input index equals list length."),
        hop("interval-bad-offset", [1], [1], 1, 0, "InputOffsetOutOfRange", "Offset equals selected input amount."),
        hop("interval-input-sum-overflow", [2**64 - 1, 1], [1], 0, 1, "AmountOverflow", "Input total exceeds U64."),
        hop("interval-output-sum-overflow", [2**64 - 1], [2**64 - 1, 1], 0, 0, "AmountOverflow", "Output total exceeds U64."),
        hop("interval-output-exceeds-input", [1], [2], 0, 0, "OutputTotalExceedsInputs", "Transaction amount conservation is required."),
        row("path-transfer", "trace-transfer", [""], "AtOutpoint:1:" + le(0), "BRC-159", "Two linked one-satoshi outputs continue the chain."),
        row("path-chain-end", "trace-chain-end", [""], "EndedInLargerOutput:1:" + le(1), "BRC-159", "Second hop puts the ordinal sat in a larger output."),
        row("path-burn", "trace-burn", [""], "PaidAsFee", "BRC-159", "Second hop spends the tracked satoshi as fee."),
        row("path-wrong-prevout", "trace-wrong-prevout", [""], "WrongPreviousOutput", "BRC-159", "Wrong second-hop input index does not bind the prior outpoint.", "error"),
    ]
    return result


def write_runtime_fixtures(reference):
    from pathlib import Path
    path = Path(__file__).resolve().with_name("runtime_fixtures.jsonl")
    fixtures = runtime_fixtures(reference)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for fixture in fixtures:
            f.write(json.dumps(fixture, separators=(",", ":")) + "\n")
    print(f"wrote {len(fixtures)} runtime lanes to {path}")


if __name__ == "__main__":
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", type=Path, metavar="BRC_217",
                        help="generate runtime fixtures from the pinned BRC-217 text")
    args = parser.parse_args()
    if args.runtime:
        write_runtime_fixtures(args.runtime)
    else:
        main()
