#!/usr/bin/env python3
"""
Regenerate conformance/fixtures/legacy-merkle/contract_fixtures.jsonl.

The runner conformance/legacy_merkle_contract_runner.bend carries every
pinned constant as a Bend literal (house style); this generator only emits
the lane list with the expected values, re-derived here from the pinned
constants.

Provenance (BRC texts win; nothing is invented):
  * BRC-58 §Specification + §Merkle Proof JSON example: index 657813 and the
    four published path hashes; the txid is the object's filename/key and is
    NOT part of the object; the leaves are stored in the reverse of the
    displayed byte order (inverse-endian), so the pinned wire bytes are the
    byte-reverse of the displayed hex. JSON emission displays hex reversed
    (the display convention); parse of JSON is host scope.
  * BRC-61 §Specification + §Bytewise Breakdown + §JSON Encoding: the
    published binary example (height 2; levels maximum-first) round-trips
    byte-identically; the published JSON derivation answer for index 3 is
    pinned (ascending height order, which is the BUMP level order; the
    published array prints the answer top-first). The CMP leaves are stored
    in wire (inverse-endian) byte order, like the MPB example.
  * BRC-71 §Specification + §Bytewise Breakdown: index 136 (0x88), four
    leaves; round-trips byte-identically.
  * The stored wire order of the four leaves is identical in the BRC-58,
    BRC-61 and BRC-71 examples (they are the same dataset); the indices
    are not: 12 (BRC-58 dummy), 136 (BRC-71), and index 3 within the CMP
    example's 4-leaf block.
"""
import json
import os

lanes = [
    # --- BRC-58: legacy JSON path object ---
    ("lm-legacy-path-ok", "lm-legacy-path-ok",
     "value", "ok",
     "BRC-58 §Specification — index 657813, four path hashes (the §Merkle Proof example values); record validation accepts"),
    ("lm-legacy-path-bad-hash", "lm-legacy-path-bad-hash",
     "error", "BadHash",
     "BRC-58 §Specification — every path entry is exactly 32 bytes; a 31-byte hash rejected"),
    ("lm-legacy-empty-path-ok", "lm-legacy-empty-path-ok",
     "value", "ok",
     "BRC-58 — zero-length path is a legal record (single-transaction block; the txid is the root itself); conversion, not the record validator, rejects it (EmptyPath)"),
    ("lm-legacy-to-json-ok", "lm-legacy-to-json-ok",
     "value", "{\"index\":657813,\"path\":[\"6cf512411d03ab9b61643515e7aa9afd005bf29e1052ade95410b3475f02820c\",\"cd73c0c6bb645581816fa960fd2f1636062fcbf23cb57981074ab8d708a76e3b\",\"b4c8d919190a090e77b73ffcd52b85babaaeeb62da000473102aca7f070facef\",\"3470d882cf556a4b943639eba15dc795dffdbebdc98b9a98e3637fda96e3811e\"]}",
     "BRC-58 — deterministic emission of the object shape; hex displayed reversed (the display convention); the txid is not part of the object"),
    ("lm-legacy-to-bump-ok", "lm-legacy-to-bump-ok",
     "value", "ok",
     "BRC-58 §Use — conversion to the checked compound-path model; sibling offsets (index >> h) ^ 1; blockHeight caller-supplied (BRC-58 carries none)"),
    ("lm-legacy-to-bump-empty", "lm-legacy-to-bump-empty",
     "error", "EmptyPath",
     "BRC-58 — a checked BUMP cannot be built from a zero-length path (the single-transaction case has no siblings); conversion rejected, record itself remains legal"),
    ("lm-legacy-to-bump-bad-txid", "lm-legacy-to-bump-bad-txid",
     "error", "BadHash",
     "BRC-58 — the caller-supplied txid for the txid leaf must be exactly 32 bytes; 31 bytes rejected"),

    # --- BRC-71: Merkle Path Binary Format (MPB) ---
    ("lm-binary-path-ok", "lm-binary-path-ok",
     "value", "ok",
     "BRC-71 §Bytewise Breakdown — the published example parses: index 136 (0x88), nLeaves 4, four 32-byte leaves; exact consumption"),
    ("lm-binary-path-truncated", "lm-binary-path-truncated",
     "error", "Truncated",
     "BRC-71 — a file shorter than the record requires (pinned: the first 10 bytes of the example) is rejected"),
    ("lm-binary-path-trailing", "lm-binary-path-trailing",
     "error", "Trailing",
     "BRC-71 — trailing bytes after a complete record (one 0x00 appended to the example) are rejected; exact consumption is mandatory"),
    ("lm-binary-path-nonminimal", "lm-binary-path-nonminimal",
     "error", "NonMinimal",
     "BRC-71 — the example's 0x88 (index 136) re-encoded as 0xfd 0x88 0x00 is non-minimal for CompactSize (value < 253 must use one byte); rejected"),
    ("lm-binary-path-empty-ok", "lm-binary-path-empty-ok",
     "value", "ok",
     "BRC-71 — nLeaves 0 is a legal record (index 0, no siblings; single-transaction block)"),
    ("lm-binary-path-cross-cmp-rejected", "lm-binary-path-cross-cmp-rejected",
     "error", "Trailing",
     "BRC-71 — the BRC-61 example fed to the MPB parser: index 2, nLeaves 1, 32 bytes consumed, 203 trailing bytes rejected; the formats stay distinct"),
    ("lm-binary-to-bump-ok", "lm-binary-to-bump-ok",
     "value", "ok",
     "BRC-71 — conversion to the checked compound-path model (level 0 = txid leaf + sibling); blockHeight caller-supplied (BRC-71 carries none)"),
    ("lm-binary-to-bump-empty", "lm-binary-to-bump-empty",
     "error", "EmptyPath",
     "BRC-71 — a checked BUMP cannot be built from nLeaves 0; conversion rejected, record itself remains legal"),

    # --- BRC-61: Compound Merkle Path (CMP) ---
    ("lm-compound-path-ok", "lm-compound-path-ok",
     "value", "ok",
     "BRC-61 §Bytewise Breakdown — the published example parses: height 2, levels maximum-first, exact consumption"),
    ("lm-compound-path-roundtrip-ok", "lm-compound-path-roundtrip-ok",
     "value", "true",
     "BRC-61 — parse then canonical re-encode reproduces the published example byte-identically (235 bytes)"),
    ("lm-compound-path-truncated", "lm-compound-path-truncated",
     "error", "Truncated",
     "BRC-61 — a file shorter than the record requires (pinned: the first 20 bytes of the example) is rejected"),
    ("lm-compound-path-height-too-big", "lm-compound-path-height-too-big",
     "error", "UnsupportedHeight",
     "BRC-61 §Data Types — height is 'up to a max 64': height byte 65 (the example with the first byte edited) is rejected"),
    ("lm-compound-path-trailing", "lm-compound-path-trailing",
     "error", "Trailing",
     "BRC-61 — trailing bytes after a complete record (one 0x00 appended to the example) are rejected"),
    ("lm-compound-path-cross-mpb-rejected", "lm-compound-path-cross-mpb-rejected",
     "error", "UnsupportedHeight",
     "BRC-61 — the BRC-71 example fed to the CMP parser: height byte 0x88 (136) exceeds 64; unsupported format rejected, not silently reinterpreted"),
    ("lm-compound-extract-json-ok", "lm-compound-extract-json-ok",
     "value", "true",
     "BRC-61 §JSON Encoding + §Derivation — the typed JSON-example record (levels maximum-first) extracts index 3 to EXACTLY the published answer, in height-ascending order: [efac0f07…, 1e81e396…, 3b6ea708…] (the published top-first array reversed)"),
    ("lm-compound-extract-missing-sibling", "lm-compound-extract-missing-sibling",
     "error", "MissingSibling",
     "BRC-61 §Derivation — no hash exists for index 5 at height 0 (sibling offset 4 absent from the tracked set); rejected as the reference implementation throws"),
    ("lm-compound-missing-index", "lm-compound-missing-index",
     "error", "MissingIndex",
     "BRC-61 §Specification — 'We must include the txid and offset within a block at height 0': the index is absent at height 0; rejected"),
    ("lm-compound-txid-mismatch", "lm-compound-txid-mismatch",
     "error", "TxidMismatch",
     "BRC-61 — the height-0 leaf at the txid's index is compared to the caller's txid; different bytes rejected"),
    ("lm-compound-to-bump-ok", "lm-compound-to-bump-ok",
     "value", "ok",
     "BRC-61 — derivation + conversion to the checked compound-path model (level 0 = txid leaf + sibling); the height-0 leaf at the index must equal the caller's txid"),
    ("lm-compound-empty-level-ok", "lm-compound-empty-level-ok",
     "value", "ok",
     "BRC-61 — a level with nLeaves 0 parses (empty levels are not forbidden by the text; path derivation at that height would fail with MissingSibling if ever needed); pinned as a decision"),

    # --- Explicit ports ---
    ("lm-network-port-unavailable", "lm-network-port-unavailable",
     "value", "Unavailable",
     "BRC-58/61/71 — fetching the bytes is a host/network duty; this module reports the port Unavailable"),
    ("lm-needed-backend", "lm-needed-backend",
     "error", "MissingDependency",
     "BRC-58/61/71 — the checked path reducer this boundary converts into is an explicit dependency; reported as typed MissingDependency, never a boolean"),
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
                   "source": {"oracle": "BRC-58 (transactions/0058); BRC-61 (transactions/0061); BRC-71 (transactions/0071)",
                              "revision": "pinned local BRC text (ReferenceRepos/BRCs)",
                              "note": note}}
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"wrote {len(lanes)} lanes to {out}")


if __name__ == "__main__":
    main()
