# BRC-119: SubTree Unified Merkle Path (STUMP) Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0119.md` (237 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7a8676eadbd5a7a9c56c8037273f65170583ff862bdaafb8782af34992161882`)
- **Normative dependencies read:** BRC-74 BUMP (composition target,
  doc 0074), BRC-61 CMP + legacy MPB (distinct formats, §2).
- **Bend modules reviewed:** `pkgs/merkle/stump_wire.bend`
  (`deserialize_checked :232`, `compose :429` — verified). Public cap 18
  (`library.bend:144`), distinct from BRC-74 (`:141`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**DELIVERED-BOUNDED wire codec as claimed; build/merge/callback absent; provenance label defect**).

## 1. What the BRC requires

Header 1B `treeHeight` max 64, BUMP block-height omitted (44–50).
Levels ×height (0…h−1): VarInt nLeaves + leaves (52–59). Leaf: VarInt
subtree-relative offset, flags `00` data/not-txid, `01`
duplicate/no-data, `02` data+client-txid, 0-or-32B hash (61–75).
Optional trailing 32B block hash: exactly 32 remaining = present, 0 =
absent (77–83). `treeHeight=log2(nextPow2(n))`, root never encoded
(85–101); duplicate padding flag `01` (103–105). Build (sibling
index XOR 1, sort by offset), verify walk (SHA256d, `offset/=2`), merge
(same height/blockHash, dedupe preferring `02`, sort), concatenation,
callback JSON base64 `stumpData` (107–167). Composition with
subtree-to-block path yields BRC-74 BUMP (169–177); worked hex examples
with/without block hash (179–226).

## 2. Bend implementation map

| Requirement | Bend disposition (`stump_wire.bend`) | Notes |
|---|---|---|
| Header height | 1B, `1..64` enforced (`:128-133`); `deserialize_checked :232` (verified); serialize `:244-248` | Block-height omitted vs BUMP ✓ |
| Levels/leaves | Reuses BRC-74 `BumpWire.read_levels` (`:142-143`), `Leaf` type (`:60-61`), error mapping (`:84-99`) | Distinct from CMP (legacy levels max→0, no flags) — module states distinctness |
| Trailer | `NoTrailer`/`BlockTrailer` (`:56-58`); 0→none, 32→hash, 1–31 `BadBlockHash`, >32 `Trailing` (`:169-191`) | Exact spec classification |
| Composition | `compose :429` (verified): offsets shift `(jj<<(S−h))+o`, slot/`S+B≤64` bounds (`:37-48,393-435`); marker demoted `02→00` (`:362-375`); result **UNVALIDATED** (`:49-51`) | Caller runs `validate_bump` (`:584-589`) |
| Build-from-txids, merge, height-from-n, callback JSON/base64, multi-STUMP concat parse | **Absent** (full-file read) | Spec §§107–167 largely unimplemented |

## 3. Correctness argument

Codec correctness: height bounds, ascending flag-bearing levels via
shared BUMP machinery, exact trailer-width classification, and
offset-shifting composition match spec (bytes match spec hex examples).
Verification is deliberately delegated — parsed STUMP "not SPV-verified
until caller runs reducer against trusted root" (`:52-53`) — so codec
conformance must not be quoted as proof verification. Composition
generalisation explicitly open (clause assumption).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed Stump/trailer/errors, public cap 18 | No build/merge/callback types |
| Vectors | 10 lanes: nohash/withhash roundtrips (spec hex bytes), trailer 16/31/33, zero-height, compose-bad-offset (`wire/fixtures.jsonl:22-29,95-96`, Python oracle) | **Provenance defect:** metadata labels lanes "published BRC-74 compound BUMP" — wrong label, correct bytes; composed-root oracle cites `.scratch` script + hard-coded root |
| General proof | 8 closed laws (trailer/height/root/bounds, `LAWS.bend:2027-2057`), no quantified law; clause cites 1 | No quantified roundtrip/composition proof |
| Kernel | No clause binds kernel; recorded corpus only; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `119/…` ("codec roundtrip and trailer-width
rejection", `delivered-bounded`; assumption composition generalisation
open) accurate. Fix fixture provenance label (74→119).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Spec build/merge/callback absent** (main bound, §2).
2. Composition unvalidated by design — caller reducer + trusted root duties.
3. Host: subtree construction, merge delivery, JSON/base64 callback, concatenated streams, root trust.
4. Provenance mislabel (§4).

## 6. Verdict

**DELIVERED-BOUNDED as claimed — wire codec only.** Parse/serialize/
trailer classification + single-instance composition implemented against
spec hex examples with Python-oracle composed-root checkpoint. Build,
merge, callback sections have no Bend implementation; no quantified
proof. Consistent with clause assumption.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix fixture provenance labels; bind all 8 closed laws under clause 119.
- If needed: build/merge functions + callback codec with spec-vector lanes.
