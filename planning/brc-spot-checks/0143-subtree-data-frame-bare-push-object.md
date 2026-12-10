# BRC-143: Subtree Data Frame Format (Bare Push Object) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0143.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `680b45900f938fe5cd05f87d93774b3c929ddde118589904db324614b186a4bc`.
  **Distinct from BRC-132** — bare push object, no multicast header. §1.)
- **Normative dependencies read:** BRC-132 (multicast subtree frame —
  different carriage/payload/module), BRC-144 (referenced object plane).
- **Bend modules reviewed:** `pkgs/protocols/block_frames.bend`
  (`parse_subtree_frame :358`, `verify_brc143_subtree_frame :1095` —
  verified). **Not** `multicast_fragments.bend` (its same-named parser is
  BRC-132 — conflation trap). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded codec + opt-in Merkle delivered, distinct from 132; law misfiles + stale header**).

## 1. What the BRC requires

Bare push object, no multicast header: root32@0 ∥ NodeCount-u64BE@32 ∥
NodeCount×32B hashes, 40B header, NodeCount sole delimiter (36–50).
Root in-band because push has no request path (20–32); fee/size/conflict
deliberately omitted (28–32). Coinbase placeholder `0xFF×32` at
NodeHashes[0] of first subtree, value-detected (52–58). Rebuild via node
API never byte-splice; height `ceil(log2(N))` (60–75); members by hash
only (77–82). References BRC-144, not 132 (90–96). Contrast **132**:
92B header FrameVer `0x05`, MsgType modes, SubtreeID@8, 24B totals
prefix, conflicts, 48B full nodes, group `0xFFFB` (0132:35–128).

## 2. Bend implementation map

| Requirement | Bend disposition (`block_frames.bend`) | Notes |
|---|---|---|
| Bare parse | Header cites 143 (`:15-28`); `parse_subtree_frame :358` (verified) decision `mc143_subtree_decision:950-951` | NodeCount delimiter exact-length |
| Verified layer | `verify_brc143_subtree_frame :1095` (verified): Merkle-root recomputation, placeholder probe (`:1112-1120`) | Header NOT-list "no merkle recomputation" (`:54-57`) **stale** |
| NodeCount=0 reject | Derived (degenerate ceil-log), not explicit spec MUST | Labelled local derivation |
| NodeCount cap | <2²¹ derived local work bound (`:319`); spec none | Local policy |
| Node-API insertion/fee-store/fetch | Host duties (`:59-62`) | Push consumer side absent |
| Same-name trap | `multicast_fragments.parse_subtree_frame` = BRC-132 parser | Docs/callers must disambiguate module |

## 3. Correctness argument

Bare-object framing (root/count/hashes exact consumption) and opt-in
Merkle-root recomputation incl. coinbase-placeholder probing are
correct when verified entry invoked. Framing decision alone proves
shape, not root validity — split must be named.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed bare frame + verified entry | No node-store types |
| Vectors | 10 `mc143-*` lanes capability cites 3; verified runner 4 (placeholder-valid, Merkle-mismatch, non-byte) uncited | Spec-section oracles |
| General proof | Cited `plane_range` laws are **BRC-148 predicates misfiled**; genuine 143 evidence uncited: coinbase-placeholder closed law (`LAWS.bend:9177-9178`) + **quantified byte-domain reject** on parser (`:15564-15567` — batch's only quantified in this group) | Rebind citations |
| Kernel | Not re-run here | Inspection-level verdict only |

Repo cross-check: clause `143/…` (title "Block Frames Object-Plane",
`delivered-bounded`) generic; law misfiles (§4) are the defect, code sound.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Push-consumer machinery absent:** node-API insertion, store sourcing, member fetch host-side.
2. Derived NodeCount=0 rejection + 2²¹ cap — label local provenance.
3. Stale module header vs verified layer (§2).

## 6. Verdict

**Bounded codec + opt-in Merkle verification delivered, distinct from
BRC-132.** Fix capability citations (drop plane-range laws; cite
placeholder + quantified law + verified lanes); refresh stale header.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 143 evidence; disambiguate same-named parsers in ledger (132 fragments vs 143 block_frames).
