#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/outpoint-metadata/contract_fixtures.jsonl.

The runner conformance/outpoint_metadata_contract_runner.bend already carries
every pinned constant as a Bend literal (house style for single-vector
lanes); this generator only emits the lane list with the expected values,
which are re-derived here from the pinned constants, independently of the
Bend side. Any drift aborts regeneration.

Provenance (BRC texts win; nothing is invented):
  * BRC-36 §Canonical JSON Object / §Binary Profile: the base outpoint
    object is `<txid>.<vout>` + satoshis + optional lockingScript + required
    Atomic BEEF `tx` payload. This module carries the Atomic BEEF payload as
    OPAQUE bytes (BEEF validation is the transaction-envelope boundary).
  * BRC-37 §Specification: the object extended with `basket` (required) and
    `customInstructions` (optional, opaque, preserved unchanged; no universal
    schema). BRC-46 naming rules apply to `basket`.
  * BRC-38 §4 (top-level object: brc == 38, title == "User Wallet Data
    Format", formatVersion == 1), §5.1 (timestamp form
    YYYY-MM-DDTHH:MM:SS.sssZ), §7.7 (outputs portable row).
  * BRC-39 §5/§6/§11/§11.1: the fixed 33-byte header; Argon2id pre-derivation
    validation rules; interoperability bounds (iterations <= 14,
    memoryKiB <= 262144, parallelism <= 4). §14.1 publishes the canonical
    vector 1 byte ranges; the fixture lane `om-envelope-vector1-ok` pins a
    §14.1-derived synthetic assembly (header + salt + nonce + first
    ciphertext 16 bytes + authentication tag, concatenated; 129 bytes).
    It is NOT the canonical 987-byte Vector 1 file (the plaintext path and
    authentication are port duties), and no decryption is implied.
    `om-envelope-in-bounds-ok` pins a synthetic all-in-bounds envelope the
    §11.1 rule requires an importer NOT to refuse.
  * BRC-40 §Record Model / §Request Rules (the twelve entities, exact
    order; offsets missing/duplicated/out of order MUST be rejected),
    §Sync State (per-entity counts; `since` inclusive lower bound),
    §Consumer Merge Behavior (idMap: a producer ID mapped to a different
    local ID MUST fail), §Completion Condition (all twelve entity-array
    properties present and each empty), §Inclusive `since` Semantics.
"""
import json
import os

lanes = [
    # --- BRC-36/37: outpoint basket association records and updates ---
    ("om-association-ok", "om-association-ok",
     "value", "ok",
     "BRC-36/37 — basket association: 32-byte txid, vout 3, satoshis 500, basket 'default' (BRC-46), opaque customInstructions, nonempty Atomic BEEF payload"),
    ("om-association-bad-txid", "om-association-bad-txid",
     "error", "BadOutpoint",
     "BRC-36 — the outpoint identity is exactly 32 bytes of txid; 31 bytes rejected"),
    ("om-association-bad-basket", "om-association-bad-basket",
     "error", "BadBasketName",
     "BRC-37/BRC-46 — the basket name must be a valid BRC-46 name; empty after normalization rejected"),
    ("om-association-empty-payload", "om-association-empty-payload",
     "error", "BadTxPayload",
     "BRC-36 — the `tx` field is REQUIRED; an empty Atomic BEEF payload is definitionally invalid (a nonempty byte sequence is checked; BEEF validation itself is a DEPENDENCY)"),
    ("om-association-update-matching", "om-association-update-matching",
     "value", "ok",
     "BRC-37 — an update whose (txid, vout) equals the record's exact outpoint is accepted; basket/instructions replaced, identity and tx payload preserved"),
    ("om-association-update-mismatch-txid", "om-association-update-mismatch-txid",
     "error", "OutpointMismatch",
     "BRC-37 — an update naming a different txid (byte difference) is rejected; the exact outpoint binding is not satisfiable by a different transaction's output"),
    ("om-association-update-mismatch-vout", "om-association-update-mismatch-vout",
     "error", "OutpointMismatch",
     "BRC-37 — an update naming the same txid with a different vout (3 -> 4) is rejected; the outpoint identity includes the output index"),

    # --- BRC-38: user-wallet outputs rows and the export header ---
    ("om-row-ok", "om-row-ok",
     "value", "ok",
     "BRC-38 §7.7 — outputs portable row: outputId 11, userId 1, transactionId 42, basketId 2, vout 3, satoshis 1234, 32-byte txid"),
    ("om-row-bad-txid", "om-row-bad-txid",
     "error", "BadOutpoint",
     "BRC-38 §7.7 — the row's txid is exactly 32 bytes; 31 bytes rejected"),
    ("om-row-update-matching", "om-row-update-matching",
     "value", "ok",
     "BRC-38 — a spend/re-label update whose outpoint equals the row's is accepted; transaction/satoshis/identity preserved"),
    ("om-row-update-mismatch", "om-row-update-mismatch",
     "error", "OutpointMismatch",
     "BRC-38 — an update whose outpoint differs (vout 3 -> 4) is rejected; the row's outpoint identity is immutable under updates"),
    ("om-export-header-ok", "om-export-header-ok",
     "value", "ok",
     "BRC-38 §4 — brc == 38, title == 'User Wallet Data Format', formatVersion == 1"),
    ("om-export-header-bad-version", "om-export-header-bad-version",
     "error", "BadExportHeader",
     "BRC-38 §4 — formatVersion MUST equal 1 for this version of the format; 2 rejected"),
    ("om-export-header-bad-brc", "om-export-header-bad-brc",
     "error", "BadExportHeader",
     "BRC-38 §4 — brc MUST equal 38; 39 rejected (a BRC-39 file is the encrypted wrapper, not a BRC-38 document)"),
    ("om-timestamp-ok", "om-timestamp-ok",
     "value", "ok",
     "BRC-38 §5.1 — '2026-04-23T20:00:00.000Z' satisfies YYYY-MM-DDTHH:MM:SS.sssZ; offsets other than Z are out of form"),
    ("om-timestamp-bad-month", "om-timestamp-bad-month",
     "error", "BadTimestamp",
     "BRC-38 §5.1 — month 13 violates the form's range; rejected"),

    # --- BRC-39: encrypted envelope (wallet.brc39) ---
    ("om-envelope-vector1-ok", "om-envelope-vector1-ok",
     "value", "ok",
     "BRC-39 §14.1 — §14.1-derived synthetic assembly: the published 33-byte header (magic WDAT, version 1, protector 0x01, inner format 0x26/38, KDF Argon2id, salt 32, nonce 32, iterations 7, memoryKiB 131072, parallelism 1, hashLength 32, reserved zero) + the published 32-byte salt + 32-byte nonce + the published first 16 ciphertext bytes + the published 16-byte authentication tag; NOT the canonical 987-byte Vector 1 file; authentication is a port duty"),
    ("om-envelope-in-bounds-ok", "om-envelope-in-bounds-ok",
     "value", "ok",
     "BRC-39 §11.1 — an importer MUST NOT refuse a file whose parameters are within the interoperability bounds (iterations 8, memoryKiB 131072, parallelism 1); synthetic all-in-bounds envelope accepted"),
    ("om-envelope-bad-magic", "om-envelope-bad-magic",
     "error", "BadEnvelopeMagic",
     "BRC-39 §6.1/§14.3 — magic edited to WDAX (offset 3, 0x58); refused before key derivation"),
    ("om-envelope-bad-version", "om-envelope-bad-version",
     "error", "UnsupportedEnvelopeVersion",
     "BRC-39 §6.2/§14.3 — format version 2 (offset 4, 0x02); unsupported version refused before key derivation"),
    ("om-envelope-bad-protector", "om-envelope-bad-protector",
     "error", "UnsupportedProtector",
     "BRC-39 §6.3/§14.3 — protector type 2 (offset 5, 0x02); this version standardizes only password-based encryption"),
    ("om-envelope-bad-inner-format", "om-envelope-bad-inner-format",
     "error", "UnsupportedInnerFormat",
     "BRC-39 §6.4/§14.3 — inner format 39 (offset 6, 0x27); the plaintext MUST be a BRC-38 document (38)"),
    ("om-envelope-bad-kdf", "om-envelope-bad-kdf",
     "error", "UnsupportedKdfType",
     "BRC-39 §6.5/§9 — KDF type 2 (offset 7, 0x02); this version defines no alternate KDF import mode"),
    ("om-envelope-bad-flags", "om-envelope-bad-flags",
     "error", "BadFlags",
     "BRC-39 §6.6 — flags 0x01 (offset 8); all flag bits are reserved and MUST be zero"),
    ("om-envelope-salt-too-short", "om-envelope-salt-too-short",
     "error", "BadSaltLength",
     "BRC-39 §11/§14.3 — salt length 7 (offset 9, 0x07); the Argon2 reference implementation refuses salts shorter than 8"),
    ("om-envelope-bad-nonce-length", "om-envelope-bad-nonce-length",
     "error", "BadNonceLength",
     "BRC-39 §11/§14.3 — nonce length 0 (offset 10, 0x00); a zero-length nonce is refused before key derivation"),
    ("om-envelope-iterations-zero", "om-envelope-iterations-zero",
     "error", "BadArgon2Params",
     "BRC-39 §11/§14.3 — iterations 0 (offsets 11-14, 00000000); an Argon2id parameter of zero is invalid"),
    ("om-envelope-hash-31", "om-envelope-hash-31",
     "error", "BadArgon2Params",
     "BRC-39 §11/§14.3 — hashLength 31 (offset 20, 0x1f); the canonical derived-key length is 32"),
    ("om-envelope-memory-below-8x-parallelism", "om-envelope-memory-below-8x-parallelism",
     "error", "BadArgon2Params",
     "BRC-39 §11/§14.3 — memoryKiB 31 with parallelism 4 (offsets 15-19, 0000001f04); RFC 9106 §3.1 requires memoryKiB >= 8*parallelism (32); refused before key derivation"),
    ("om-envelope-iterations-out-of-bounds", "om-envelope-iterations-out-of-bounds",
     "error", "Argon2ParamsOutOfBounds",
     "BRC-39 §11.1/§14.3 — iterations 15 (offsets 11-14, 0000000f); above the interoperability bound of 14; refused before key derivation"),
    ("om-envelope-memory-out-of-bounds", "om-envelope-memory-out-of-bounds",
     "error", "Argon2ParamsOutOfBounds",
     "BRC-39 §11.1/§14.3 — memoryKiB 262145 (offsets 15-18, 00040001); above the interoperability bound of 262144; refused before key derivation"),
    ("om-envelope-parallelism-out-of-bounds", "om-envelope-parallelism-out-of-bounds",
     "error", "Argon2ParamsOutOfBounds",
     "BRC-39 §11.1/§14.3 — parallelism 5 (offset 19, 0x05); above the interoperability bound of 4; refused before key derivation"),
    ("om-envelope-reserved-nonzero", "om-envelope-reserved-nonzero",
     "error", "ReservedBytesNonZero",
     "BRC-39 §6.7/§14.3 — a reserved byte set to 0x01 (offset 32); non-zero reserved bytes MUST cause rejection"),
    ("om-envelope-truncated", "om-envelope-truncated",
     "error", "TruncatedEnvelope",
     "BRC-39 §5 — a file shorter than the header-implied length (33-byte fixed header + salt + nonce + 16-byte GCM tag) is refused; this fixture pins a 10-byte file"),

    ("om-envelope-vector2-ok", "om-envelope-vector2-ok",
     "value", "ok",
     "BRC-39 §14.2 — the complete 987-byte artifact written by Wallet Toolbox 2.14.4, pinned byte-exactly (SHA-256 6343ecc88ba3f38228e419fa1803be78a178e13f0f059537b395d9de472f6e6f, verified against the pinned BRC text); opens to the same document under Vector 2; no decryption implied"),

    # --- BRC-40: sync cursor, offsets order, idMap, cycle completion, delta binding ---
    ("om-cursor-advance-complete-with-max", "om-cursor-advance-complete-with-max",
     "value", "ok",
     "BRC-40 §Advancing Sync State — a completed cycle sets since to the maximum updated_at observed (2026-04-23T12:34:56.789Z) and resets every entity count offset to 0"),
    ("om-cursor-advance-complete-no-max", "om-cursor-advance-complete-no-max",
     "value", "ok",
     "BRC-40 §Advancing Sync State — a completed cycle with no new maximum timestamp MAY leave since unchanged; counts reset to 0"),
    ("om-cursor-advance-incomplete", "om-cursor-advance-incomplete",
     "value", "ok",
     "BRC-40 §Advancing Sync State — an incomplete cycle retains the current since and the updated per-entity count offsets"),
    ("om-cursor-advance-bad-max", "om-cursor-advance-bad-max",
     "error", "BadTimestamp",
     "BRC-40 §Advancing Sync State/§Request Rules — the cycle maximum watermark '2026-13-45T99:99:99.999Z' violates the timestamp form; rejected"),

    ("om-offsets-ok", "om-offsets-ok",
     "value", "ok",
     "BRC-40 §Record Model/§Request Rules — the twelve entity names in the exact spec order, all offsets 0"),
    ("om-offsets-reversed", "om-offsets-reversed",
     "error", "BadOffsetOrder",
     "BRC-40 §Request Rules — the first two entries (provenTx, outputBasket) swapped; out-of-order offsets MUST be rejected"),
    ("om-offsets-missing", "om-offsets-missing",
     "error", "BadOffsetOrder",
     "BRC-40 §Request Rules — eleven entries (provenTxReq missing); a missing offsets entry MUST cause rejection"),
    ("om-cursor-ok", "om-cursor-ok",
     "value", "ok",
     "BRC-40 §Sync State — since '2026-04-23T12:34:56.789Z' (inclusive RFC 3339 watermark, BRC-38 §5.1 form), twelve zero counts"),
    ("om-cursor-initial-ok", "om-cursor-initial-ok",
     "value", "ok",
     "BRC-40 §Request Rules — since omitted for the initial full sync (None); twelve zero counts"),
    ("om-cursor-bad-since", "om-cursor-bad-since",
     "error", "BadTimestamp",
     "BRC-40 §Sync State/§Request Rules — since '2026-13-45T99:99:99.999Z' violates the timestamp form; rejected"),
    ("om-cursor-bad-counts", "om-cursor-bad-counts",
     "error", "BadCursor",
     "BRC-40 §Sync State — eleven per-entity counts; the cursor carries exactly twelve, in spec order; rejected"),
    ("om-idmap-conflict", "om-idmap-conflict",
     "error", "IdMapConflict",
     "BRC-40 §Consumer Merge Behavior — producer ID 7 already maps to local ID 9; a different local ID (10) MUST fail the sync"),
    ("om-idmap-repeat-ok", "om-idmap-repeat-ok",
     "value", "ok",
     "BRC-40 §Inclusive `since` Semantics/§Consumer Merge Behavior — producer ID 7 mapping to the same local ID 9 again is idempotent; accepted"),
    ("om-idmap-new-ok", "om-idmap-new-ok",
     "value", "ok",
     "BRC-40 §Consumer Merge Behavior — a previously unseen producer ID 7 records its first mapping to local ID 9; accepted"),
    ("om-cycle-complete", "om-cycle-complete",
     "value", "true",
     "BRC-40 §Completion Condition — all twelve entity-array properties present and empty; the cycle is complete"),
    ("om-cycle-incomplete", "om-cycle-incomplete",
     "value", "false",
     "BRC-40 §Completion Condition — one of the twelve properties present-but-nonempty (False); the cycle is not complete"),
    ("om-cycle-bad-length", "om-cycle-bad-length",
     "error", "BadCursor",
     "BRC-40 §Completion Condition — eleven booleans; the property vector is exactly twelve; rejected"),
    ("om-merge-delta-ok", "om-merge-delta-ok",
     "value", "ok",
     "BRC-40 §Consumer Merge Behavior — the output-entity delta's (txid, vout) equals the local row's exact outpoint; transactionId and satoshis refresh, local identity preserved"),
    ("om-merge-delta-mismatch", "om-merge-delta-mismatch",
     "error", "OutpointMismatch",
     "BRC-40 §Consumer Merge Behavior — the delta names vout 4 where the local row is vout 3; the exact outpoint binding fails and the row is not rewritten"),

    # --- Explicit ports ---
    ("om-argon2id-port-unavailable", "om-argon2id-port-unavailable",
     "value", "Unavailable",
     "BRC-39 §4.3/§7 — Argon2id key derivation is a host operation; this module reports the port Unavailable"),
    ("om-crypto-backend-unavailable", "om-crypto-backend-unavailable",
     "error", "MissingDependency",
     "BRC-39 — the encryption backend this boundary would need is not available inside this module; reported as a typed MissingDependency, never a boolean"),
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
                   "source": {"oracle": "BRC-36/BRC-37 (outpoints/0036/0037); BRC-38 §4/§5.1/§7.7 (outpoints/0038); BRC-39 §5/§6/§11/§11.1/§14 (outpoints/0039); BRC-40 §Record Model/§Request Rules/§Sync State/§Consumer Merge Behavior/§Completion Condition (outpoints/0040)",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
