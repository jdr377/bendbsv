# BRC-11: TSC Proof Format with Heights — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0011.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7c4fc42f396f84679f20bcd3aa381a4a0672d544a53beaff4af8c92005f10fb5`)
- **Normative dependencies read:** BRC-10 + external TSC standard
  TS 2020.010-31 (see `0010-…md`); BRC-11 is an amendment to the same
  external standard.
- **Bend modules reviewed:** `pkgs/merkle/tsc_wire.bend` (shared codec,
  `TscHeight` target), `pkgs/merkle/bump_validate.bend`,
  `pkgs/merkle/spv.bend` (height binding — not composed).
- **Review date / mode:** 2026-12-09; inspection only (module header and
  height paths re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**height encoding delivered;
  height semantics never used**).

## 1. What the BRC requires

BRC-11 is an argumentative amendment (§1, lines 53–64) adding one concrete
thing to TSC: **`height` as `targetType` value 3** — binary form Bitcoin
VarInt, JSON form integer — alongside hash (0), header (1), merkleRoot
(2). Motivation (lines 38–49): a computed root matched against a trusted
header copy completes a proof, so `target`/`targetType` are mere
identifiers; looking the header up **by height** removes index
bookkeeping. §2 (lines 66–68) argues for *deprecating* the other
targetTypes — argumentative wording, no MUST-level rejection rule, and no
other field-level rules.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| targetType 3 encoding (flags bits1–2 = `11`) | `(flags&6)>>1 == 3` → `read_target.height` → `TscHeight{U64}` (`tsc_wire.bend:92, 301-310, 349-358` per research; type verified) | Binary: CompactSize varint (`:308, 560-561`) |
| JSON integer height | Emission only: decimal lo-word iff hi-word=0 else `Unsupported{}`, suffix `,"targetType":"height"` (`:745-768`) | Pinned by law (`LAWS.bend:11043-11045`: `"target":1`) |
| Height used for header lookup | **Never wired:** `to_bump(tsc, block_height)` takes height as a separate caller argument; embedded `TscHeight` is never extracted or compared (`:628-699`); header design note: "block_height is a caller-supplied value… the reducer ignores it — no height is ever invented silently" (`:71-74`, verified) | §5.1 main finding |
| Deprecation of other targetTypes (§2) | **Not enforced** — hash/header/merkleRoot remain fully parseable/serializable (`:313-347, 524-533`) | Consistent with argumentative wording |

Fixture proof: the published BRC-10 proof re-encoded with flags `0x06`
and varint height 800000 (`fe 00 35 0c 00`), same nodes and root
(`tsc_wire.bend:834-875` per research); `height_of` shape predicate
checks lo=800000/hi=0 (`:1002-1034`).

## 3. Correctness argument

Encoding correctness is straightforward: flags code 3 round-trips
through the canonical CompactSize varint in both directions, JSON
emission reproduces the integer spelling, and the re-encoded proof folds
to the identical root as its hash-target original (heights don't enter
the fold). Semantic correctness — "height locates the trusted header" —
has no Bend counterpart: conversion takes `block_height` from the
caller, the reducer merely carries it, and only `Spv.spv_verify` would
bind it to a header at that height. A proof claiming height 800000
converts identically under caller height 0 (the `tsc-root` runner lane
does exactly this), so height *confusion* is currently undetectable in
this layer.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `TscTarget` sum includes `TscHeight{U64}` (`tsc_wire.bend:88-92`); hi-word≠0 marks count `TooLong` at parse (`:191-198` per research) | No "height must match" type-level relation exists |
| Vectors | `tsc-brc11-roundtrip` + `tsc-brc11-root` (same root `702f61bb…` as hash-target proof), `tsc-shape-height-800000`, odd-index combine embedding height 100 (`conformance/fixtures/wire/fixtures.jsonl:45,49,105,107`) | Runner passes height 100 as a *separate fixture argument*, never reads it from the proof; Python oracle skips the height varint — height *values* pinned only by Bend-side shape predicate, not independently recomputed |
| General proof | No dedicated BRC-11 law; coverage via shared TSC closed laws + JSON height law (`LAWS.bend:1987-2021, 11043-11045`) | No law relates embedded height to conversion height |
| Kernel | Reflexivity entries; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `11/tsc-heights` is `delivered-bounded` with
assumption "Height-bearing semantics are pinned by these vectors; no
adversarial height-confusion corpus is retained." Accurate — and §5.1
is exactly that caveat, verified in code.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Height is parsed/serialized/emitted but never used (main finding).**
   Nothing extracts `TscHeight` into `Bump.block_height`, checks a
   caller-supplied height against it, or performs the motivating
   header-by-height lookup inside the TSC layer. The semantic payload of
   BRC-11 remains caller composition with no retained evidence.
2. **No deprecation enforcement** for hash/header/merkleRoot targets
   (§2 of the BRC is argumentative; recorded here so the heading isn't
   misread as a MUST Bend violates).
3. **JSON height is emission-only and 32-bit-bounded** (hi-word≠0 →
   `Unsupported{}`); no parser accepts `"targetType":"height"` inputs.
4. **No height-confusion corpus:** no negative fixture/law for
   proof-height ≠ trusted-height (explicitly acknowledged in the
   capability assumption).

## 6. Verdict

**Delivered-bounded (height target encoding only).** The targetType-3
varint encoding, JSON integer spelling, roundtrip, and identical-root
fold are implemented and pinned. BRC-11's semantic payload — locating
the trusted header by height, deprecating other targets — is **not**
implemented in the TSC layer: height is inert data today. The
`delivered-bounded` status with its height-confusion caveat is accurate;
full BRC-11 conformance is not present and not claimed.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire `TscHeight → Bump.block_height` in a composed TSC→SPV entry
  point, rejecting mismatch, with adversarial height-confusion fixtures.
- Decide/record whether §2 deprecation should ever be enforced.
