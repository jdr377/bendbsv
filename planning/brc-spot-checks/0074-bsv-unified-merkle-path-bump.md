# BRC-74: BSV Unified Merkle Path (BUMP) Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0074.md`
  (394 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c`)
- **Normative dependencies read:** BRC-62 (BEEF embeds BUMPs),
  BRC-71 (distinct legacy binary — see 0071 doc), TS SDK MerklePath
  (combine/extract/trim semantics Bend cites).
- **Bend modules reviewed:** `pkgs/merkle/bump_wire.bend` (codec),
  `bump_validate.bend` (reducer), `bump_ops.bend` (combine/extract/trim).
- **Review date / mode:** 2026-12-09; inspection only (entry points
  re-verified: `parse_bump :469`, `validate_bump :804`, `combine :494`).
  No code changed, no gate re-run.
- **Status:** spot-checked with findings (**implemented bounded —
  strongest of the merkle trio; JSON parse + general induction open**).

## 1. What the BRC requires

Wire: `blockHeight` VarInt ‖ `treeHeight` 1 byte ≤64 ‖ per level
(levels 0..treeHeight−1, root never encoded): `nLeaves` VarInt ‖ leaves
`offset VarInt ‖ flags 1B ‖ hash 0-or-32B` (lines 48–77). Flags:
00 data-not-txid, 01 duplicate (no data), 02 client txid (73–77).
Published example: height 813706, treeHeight 12, level-0 duplicate at
offset 3051 (85–155); JSON mirror (160–261). Root calc: sibling
`(index>>h)^1`; duplicate doubles working hash; odd sibling hashed
before working hash (326–345). Merging: same blockHeight + same root,
include all leaves dropping duplicates, never downgrade txid flag
(356–387). (Extract/trim are TS-SDK, not BRC-74 text.)

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Wire parse (fields above) | `parse_bump` (`bump_wire.bend:469`, verified): canonical CompactSize, treeHeight 1..64, flag dispatch (01⇒no hash, 00/02⇒32B, else `BadFlag`), exact consumption, empty level-0 ⇒ `EmptyLevelZero` | Canonical varints (`NonMinimal→BadVarint`) |
| Level ordering | Sort-on-parse to strictly ascending offsets; post-sort duplicate ⇒ `DuplicateOffset{}` (`:211-243` per research) | Matches spec JS sort; **encode does not sort/validate** — hand-built invalid Bumps serialize unchecked |
| Reduction semantics | `validate_bump` (`bump_validate.bend:804`, verified): level count == treeHeight, offset < 2^(h) bounds, dup only at odd right slot, absent partner ⇒ `MissingSibling` (never assumed), left-dup ⇒ `BadLeaf`, marked chains must reach singleton slot-0 root | Odd-tail = right-slot duplicate only; flag 03 rejected stricter than sample JS bit-tests |
| Combine | `combine` (`bump_ops.bend:494`, verified): same blockHeight **and** treeHeight, both validate, roots equal, level-wise merge (02 wins over 00, conflicts typed), re-validate output | Stricter than spec sketch (blockHeight+root only) — fail-closed |
| Extract/trim (SDK ops) | `extract` (targets must be marked level-0 leaves; sibling closure; root re-check), `trim ≡ extract(marked)` | Beyond BRC-74 text; TS-derived, fixture-pinned |
| JSON form | **Emission only** (`bump_to_json`): offsets/blockHeight >u32 ⇒ `Unsupported`; no parser (`bump_wire.bend:46-47`) | Host duty |
| Hex helpers | `bump_to_hex`/`hex_to_bump` (`:542-654`) | Generic conversion |

## 3. Correctness argument

Reducer correctness is the core: candidate parents from slot-halving,
dup only as right-slot odd-tail doubling, missing partners hard-fail,
computed parents merged against given nodes (hash conflicts typed),
acceptance iff every marked chain reaches the unique slot-0 root.
Quantified laws pin marked-presence soundness, slot-0 uniqueness,
offset bounds, and premise-conditional combine idempotence /
extract-missing — genuine general-proof fragments, unique among the
merkle trio. Remaining trust gaps are the usual ones: encode-side
validation absent (callers must validate), JSON parse absent, and the
general odd-tail/merge induction theorem is explicitly open
(capability assumption).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `Bump` + closed errors; parse-side canonicalization | Encode unchecked (caller obligation) |
| Vectors | Published mainnet example root `b483b429…` (813706), synthetic odd-tail family, corrupt-sibling (different root), unmarked reject, singleton, combine (alt-sibling/height/conflict/mark-upgrade/out-of-order), trim, extract (+unknown target), duplicate-offset parse (`fixtures.jsonl:30-43,78-79,97-118`) | Some lanes uncited in capability list |
| General proof | **Quantified:** merge-self identity (premise-laden), extract-missing, offset-bound/unique-root/missing-final-mark universals (`LAWS.bend:2065-2122, 10981-11008`); module universals in `bump_proofs.bend` (marked soundness, slot-0) | Premise-conditional, not unconditional induction; assumption states induction open |
| Kernel | Proof entries exist for quantified laws; manifest `delivered-bounded` (kernel not credited in capabilities) | Inspection-level verdict only |

Repo cross-check: clause `74/bump-roundtrip` is `delivered-bounded`
with the honest assumption (vectors pinned; induction proofs open).
Consistent.

## 5. Gaps, divergences, and adapter-delegated parts

1. **JSON parse absent** (emission only) — host duty.
2. **Encode unchecked:** no sort/flag/height/hash-length validation on
   serialize; invalid hand-built Bumps emit freely (validate is caller's gate).
3. **No general induction proof** (disclosed): odd-tail/merge-idempotence
   universals open; quantified laws are premise-conditional/narrow.
4. Deliberate strictness beyond spec sketch: flag 03 rejected; combine
   requires equal treeHeight + full re-validation (both fail-closed,
   published example unaffected).
5. Spec sample-code bug (`if (!index) throw` rejecting offset 0) correctly not reproduced.

## 6. Verdict

**Implemented (delivered-bounded; strongest of the three merkle spot-checks).**
Binary wire format, canonical sorting/duplicate rejection, reducer
duplicate/odd-tail semantics with no assumed partners, and root-checked
combine/extract/trim are implemented with published-mainnet vector +
~20 lanes + quantified premise laws. Residuals: JSON parse (adapter),
unchecked encode, open general induction — all disclosed. This is the
format on every live wire path (BEEF embedding, SPV packages), unlike
legacy BRC-71/58 boundaries.

## 7. Suggested follow-ups (separate tasks, not done here)

- Validate on encode (or assert-checked constructor) to close the
  unchecked-serialize hole.
- Cite uncited wire lanes in clause 74; pursue odd-tail induction proof.
