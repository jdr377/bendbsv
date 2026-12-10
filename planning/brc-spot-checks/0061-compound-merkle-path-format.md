# BRC-61: Compound Merkle Path (CMP) Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0061.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `63dfdf0029c9dcb2756768088bc8a222534c1c73859487d9fe27669136ea0d9e`.
  Binary multi-txid paths for one block, minimal bandwidth.)
- **Normative dependencies read:** BRC-74 BUMP (conversion target —
  compounding semantics differ, §2), BRC-58 (single-path sibling).
- **Bend modules reviewed:** CMP section of
  `pkgs/protocols/legacy_merkle.bend` (`:576-1039` per research),
  `pkgs/merkle/bump_ops.bend` (merge target semantics).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**binary codec bounded;
  JSON encoding and multi-txid compounding absent**).

## 1. What the BRC requires

Single shared structure/one root for paths of multiple txids in one
block (lines 8, 20). Wire (28–38): `height` 1 byte (≤64); per height
(max first, implicit decrement): `nLeaves` VarInt, then `offset` VarInt
+ 32-byte `leaf` × nLeaves. No block height, per-leaf flags, txid-marking,
or root field. Height-0 MUST include txid+offset (44); txid hex
byte-reversed in blob (51). Reference parse + derivation: sibling at
`(index>>height)^1` per level, untracked indices error (103–202).
JSON encoding (127–145): outer array **ascending** (level 0 first) of
`{hash: offset}` objects — opposite order to binary wire.

## 2. Bend implementation map (`legacy_merkle.bend` CMP section)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Height byte ≤64, max-first levels, implicit decrement | `parse_compound_path` gate `height≤64` else `UnsupportedHeight`, levels = height+1 (`:649-666` per research) | Stored wire order; empty levels parse (deliberate A8) |
| VarInt count/offset + 32B leaves, exact consumption | Canonical CompactSize + exact-32 reads, `Trailing{}` on remainder (`:557-647`) | No sorting/normalization (BUMP wire sorts — CMP preserves input order on re-encode) |
| Canonical re-encode | Height byte + per-level count+leaves (`:697-708`) | Published 235B example roundtrips (law) |
| Derivation `(index>>h)^1`, missing ⇒ error | `extract_siblings` top-down, `MissingSibling{}` (`:782-806`) | **Returned ascending (BUMP order), reversed vs spec's printed top-first answer** (comment `:720-723`) |
| Height-0 txid inclusion | `compound_to_bump`: caller index must exist at level 0 (`MissingIndex`) and byte-equal caller txid (`TxidMismatch`) (`:815-849`) | Stronger binding than BRC-58 conversion |
| Compounding into BRC-74 | **No whole-CMP conversion:** one-index extraction → single-target BUMP; other txids discarded. Multi-target requires per-index extract + `BumpOps.combine` (same height/root, validated) | CMP sharing does not survive conversion; no dup marker (derivation hard-fails where BUMP duplicates) |
| JSON encoding (both directions) | **Not implemented** — "out of scope" (`:69-73`); GAP G2/G4 | Largest gap (§5.1) |
| Root/header proof | `verify_brc61_compound_against_header` (`:1038-1039`): parse→txid scan→extract→fold→header root/PoW | Caller-supplied header; no longest-chain |

Parser permissiveness: duplicate offsets in a level silently keep first
match at derivation (`pick_first`, `:726-735`); offsets unsorted/
unrange-checked at parse (BUMP validation would catch downstream).

## 3. Correctness argument

Binary codec correctness is exact: height gate, canonical varints,
exact consumption, byte-identical re-encode of the published example
(law-pinned), derivation offsets `(index>>h)^1`, height-0 txid binding.
Semantic equivalence to BRC-74 holds only at single-index
derivation/root level: wire orders differ (descending/no blockHeight vs
ascending/blockHeight-first), CMP has no duplicate marker, and
multi-txid sharing is lost on conversion (per-index extract + combine is
the only path, caller-orchestrated).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `CompoundPath{max_height, levels}` wire-order records + closed errors | No JSON representation |
| Vectors | Contract lanes: path-ok, roundtrip-ok (published example), truncated, height-too-big, trailing, cross-mpb-rejected, extract-json (typed record, not parsed JSON), missing-sibling/index, txid-mismatch, to-bump-ok, empty-level-ok (`contract_fixtures.jsonl:16-27`); verified synthetic CMP valid/txid-mismatch/root-mismatch (`verified_legacy_merkle.mjs:65-94`) | **No fixture proves published example folds to any root** (published binary/JSON examples are different datasets, not a consistent tree — ledger A5); root proof only synthetic |
| General proof | Closed laws: roundtrip, extract, truncated, height65, missing-sibling, txid-mismatch (`LAWS.bend:6824-6857`) + shared `is_32` quantified boundary | No quantified CMP derivation/root law; BUMP quantified laws support target model only |
| Kernel | Reflexivity proofs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `61/cl-61-compound` is `delivered-bounded`
("height bound; missing sibling rejected; extract-to-JSON preserves
bytes; roundtrip preserved") citing only truncated lane+law. Two defects:
title says "BSVTOCS" (nowhere in spec), and "extract-to-JSON" describes a
function that does not exist (extraction returns a hash list).

## 5. Gaps, divergences, and adapter-delegated parts

1. **JSON encoding entirely missing** (both directions) — largest gap.
   Runner's "JSON record" is a hand-built typed literal in wire order.
2. **No multi-txid compounding to BUMP** (§2): sharing discarded per-index.
3. **Published example root-unproven:** binary/JSON examples are
   inconsistent datasets (A5); only synthetic CMP root-verified.
4. **Parser permissiveness:** duplicate offsets (first-wins), unsorted/
   unrange-checked offsets, empty levels — caught downstream if at all.
5. **Block-height fabrication:** conversions need caller `block_height`
   CMP doesn't carry; wrong value passes silently into ValidateOk.
6. **No duplicate/odd-tail marker:** derivation fails where BUMP duplicates.
7. Clause text/title defects (§4) overclaim/mislabel the boundary.

## 6. Verdict

**Partial (delivered-bounded for the binary codec only).** Binary parse
(height ≤64, canonical varints, exact consumption), byte-identical
re-encode of the published example, single-index derivation, height-0
txid binding, and header-root verification are implemented and pinned.
JSON encoding, direct multi-target compounding into BRC-74, and any
root claim for the published example are absent. Fix clause title/text
("BSVTOCS", "extract-to-JSON") to match the binary-only boundary.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement CMP JSON encode/decode (ascending order) with cross-form
  lanes on a *consistent* synthetic tree (published examples can't serve).
- Reject duplicate offsets at parse; add multi-index compound→BUMP
  composition lane via `BumpOps.combine`.
