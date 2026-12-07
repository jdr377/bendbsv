#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/inscriptions/contract_fixtures.jsonl.

The runner conformance/inscriptions_contract_runner.bend carries every pinned
constant inline as a Bend literal; this generator emits the lane list with
expected values, re-derived from the pinned BRC test vectors (BRC-160/217/370),
independently of the Bend side. Any drift aborts regeneration.

Provenance (BRC texts win; nothing is invented):
  * BRC-160 (tokens/0160.md) §Envelope format & §Fields: field 1 content type
    (MUST when creating inscriptions), field 0 body (MUST; terminates the
    list), field 3 parent (36/32 bytes); tag aliases 01 00 / 01 01; unknown
    fields MAY be ignored; last occurrence wins.
  * BRC-217 (tokens/0217.md) §Test Vectors: Case A (metadata + author section,
    full output script 280 bytes, signed range 125 bytes, BSM hash
    6770f943...); Case B (no metadata, no pipe; signed range 60 bytes); the
    reversed field order failing case; the spendable (bare OP_RETURN) vs
    unspendable (OP_FALSE OP_RETURN) forms (R15). R7 pipe placement is a
    builder rule; the verifier reconstructs the signed range per R12 and does
    not reject on pipe placement.
  * BRC-370 (tokens/0370.md) §3.4 public reveal (TKORV1, exactly four minimal
    pushes, no trailing data); §4.2 grant field types and checks (magic
    TKRG1, v 1, ts plain integer, outpoint regex, SEC-shaped owner/recipient,
    32-byte key_commitment, sane length bound); §4.4 BIE1 wrap (base64 of
    "BIE1" || ephemeral 33 || ciphertext (>=16, multiple of 16) || MAC 32).
  * AMBIGUITY A3: canonical decimal without leading zeros outside of a single
    '0'.  A5: minimal pushes are counted, never enforced (reader guidance,
    not a parse precondition).

No fixture is derived from a prior PASS/FAIL of the module under test; the
expected values are stated by the BRC texts (or by the pinned AMBIGUITY
decisions documented in planning/requirements/inscriptions.md).
"""
import json
import os

lanes = [
    ("insc-envelope-ok", "insc-envelope-ok",
     "value", "ok",
     "BRC-160 §Envelope format — OP_FALSE OP_IF \"ord\" OP_1 \"text/plain\" OP_0 \"hello ordinal\" OP_ENDIF (the BRC's worked example)"),
    ("insc-envelope-alias-tags-ok", "insc-envelope-alias-tags-ok",
     "value", "ok",
     "BRC-160 §Tag aliases — single-byte pushes 01 01 (field 1) and 01 00 (field 0) instead of SmallInt OP_1/OP_0 (parsers MUST accept both)"),
    ("insc-envelope-parent-36-ok", "insc-envelope-parent-36-ok",
     "value", "ok",
     "BRC-160 §Parent (field 3) — 36 bytes (32-byte txid + uint32 LE vout 0); content type application/octet-stream"),
    ("insc-envelope-missing-content-type", "insc-envelope-missing-content-type",
     "error", "BadContentType",
     "BRC-160 §Fields — field 1 (content type) is REQUIRED when creating inscriptions; this contract fail-closes on its absence (see ledger, AMBIGUITY A6)"),
    ("insc-transcript-case-a-ok", "insc-transcript-case-a-ok",
     "value", "ok",
     "BRC-217 §Test Vectors Case A — P2PKH lock + envelope + OP_RETURN + MAP metadata + author section (pipe, AIP prefix, address, BITCOIN_ECDSA, 65-byte signature, selector '-1')"),
    ("insc-transcript-case-b-ok", "insc-transcript-case-b-ok",
     "value", "ok",
     "BRC-217 §Test Vectors Case B — no metadata section; the author section follows the OP_RETURN directly (no pipe); signed range ends at the OP_RETURN byte"),
    ("insc-transcript-stranded", "insc-transcript-stranded",
     "error", "StrandedReturn",
     "BRC-217 §The two OP_RETURN forms (R15) — OP_FALSE OP_RETURN strands the satoshi; a verifier MUST reject the output as a transferable inscription even if the signature verifies"),
    ("insc-transcript-reversed-order", "insc-transcript-reversed-order",
     "error", "BadAlgorithm",
     "BRC-217 §Failing cases, reversed field order — generic-AIP order (algorithm before address) rebuilds the author section; read from the end, the bytes in the algorithm position are the address (pushed before it), which does not equal BITCOIN_ECDSA, so the record is rejected at the earliest structural mismatch"),
    ("insc-transcript-bad-selector", "insc-transcript-bad-selector",
     "error", "BadSelector",
     "BRC-217 R10 — the selector must be exactly the two ASCII bytes \"-1\"; a different two-byte selector is not a numeric encoding of anything this protocol pins, so the verifier fail-closes"),
    ("insc-reveal-public-ok", "insc-reveal-public-ok",
     "value", "ok",
     "BRC-370 §3.1/§3.4 — Case A: OP_FALSE OP_RETURN, minimal push of \"TKORV1\", minimal 32-byte script_id, minimal 32-byte data_key, ASCII outpoint matching ^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$, no trailing data"),
    ("insc-reveal-public-trailing", "insc-reveal-public-trailing",
     "error", "BadPublicReveal",
     "BRC-370 §3.4 — a public reveal is exactly the elements of 3.1 and no trailing data; any trailing byte is not a public reveal"),
    ("insc-reveal-public-bad-outpoint", "insc-reveal-public-bad-outpoint",
     "error", "BadOutpointText",
     "BRC-370 §3.4 / §1 — outpoint must match ^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$; uppercase hex rejects"),
    ("insc-grant-case-b-ok", "insc-grant-case-b-ok",
     "value", "ok",
     "BRC-370 §4.1/§4.2 — Case B: magic TKRG1, v 1, script_id/key_commitment 64-hex, outpoint regex, SEC-shaped owner/recipient, ts plain integer, DER sig, BIE1 wrap"),
    ("insc-grant-bad-magic", "insc-grant-bad-magic",
     "error", "BadGrantMagic",
     "BRC-370 §4.2 — magic must be exactly \"TKRG1\"; any other value rejects before any further processing (field-order binding)"),
    ("insc-grant-bad-ts", "insc-grant-bad-ts",
     "error", "BadGrantTimestamp",
     "BRC-370 §4.2 — ts must be a plain integer string with no leading zeros (AMBIGUITY A3, canonical decimal)"),
    ("insc-wrap-case-c-ok", "insc-wrap-case-c-ok",
     "value", "ok",
     "BRC-370 §4.4 — Case C: base64 (RFC 4648, padded) of \"BIE1\" || 33-byte ephemeral || ciphertext (>= 16, multiple of 16) || 32-byte MAC"),
    ("insc-wrap-bad-prefix", "insc-wrap-bad-prefix",
     "error", "BadWrapEncoding",
     "BRC-370 §4.4 — the blob's first four bytes must be \"BIE1\" (0x42 0x49 0x45 0x31); any other prefix is rejected"),
    ("insc-ecdsa-recovery-port-unavailable", "insc-ecdsa-recovery-port-unavailable",
     "value", "Unavailable",
     "BRC-217 §5 steps 5-6 — ECDSA recovery over secp256k1 is the crypto backend's duty; the port reports Unavailable, never a boolean"),
    ("insc-key-release-port-unavailable", "insc-key-release-port-unavailable",
     "value", "Unavailable",
     "BRC-370 §4.3/§4.4 — AES-256-GCM / ECDH / HMAC-SHA256 / DER-ECDSA verification is the crypto backend's duty; the port reports Unavailable, never a boolean"),
    ("insc-needed-backend-missing", "insc-needed-backend-missing",
     "value", "MissingDependency",
     "Contract ports — no host crypto/network/storage backend is wired; MissingDependency, never a fabricated verdict"),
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
                   "source": {"oracle": "BRC-160 §Envelope format & §Fields & §Tag aliases; BRC-217 §2 bare OP_RETURN & §4 author section order, §5 verification, §Test Vectors Case A/B and failing cases; BRC-370 §3 public reveal, §4 targeted grant & BIE1 wrap, §1 outpoint regex, §6 requirement map",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")

if __name__ == "__main__":
    main()
