# BRC-148: Multicast Shard Domain Partitioning and the BEEF Object Plane — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0148.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `097dc5b1f8291c3ed553f702aedbd6e047cf63aef21262bf5f1a8966b554f980`.
  Supersedes BRC-129 free-space section only.)
- **Normative dependencies read:** BRC-129 (domain 0 bit-identical,
  doc 0129), BRC-139 (manifest DomainsValid carrier), BRC-149 (BEEF plane).
- **Bend modules reviewed:** `pkgs/protocols/block_frames.bend`
  (`plane_base_of :523`, `parse_domains :935` — verified) +
  `multicast_control.bend` flag-only presence. Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded partitioning/descriptor codec; plane operation absent; manifest composition gap is strongest defect**).

## 1. What the BRC requires

16-bit IDX = 4-bit domain nibble ∥ shard; `planeBase=domain<<12`;
`IDX=planeBase+shardIndex` (99–140); `shardBits=0` single-group plane
MUST special-case (142–153). Registry: 0x0 tx, 0x1 BEEF, 0x2–0xE
reserved, **0xF forbidden** (control overlap), residual `0xF000–0xF7FF`
MUST NOT join (163–179). Growth BEEF upward from `0x1000` bits≤15,
future downward from 0xE (181–195). Wide planes SlotSpan
`ceil(2^bits/4096)`, `planeBase+2^bits≤0xF800`, no overlap, domain0 ≤12
(197–212). BEEF plane carries three markers verbatim, fabric never
parses BEEF (214–232); topical `TopicID=SHA256(name)`, multi-topic once
keyed first (234–285); dedup `(ContentID,TopicID)` (287–310);
topic+version filtering MUSTs (330–390); carriage ContentID@8 TopicID@56
HashKey excludes TopicID (394–439). Domains extension: flag bit7,
descriptor 24B+optional successor, domain-0 agreement with top-level,
Authoritative required, RoleHint 6/7, SSM inheritance (441–583).

## 2. Bend implementation map

| Requirement | Bend disposition (`block_frames.bend`) | Notes |
|---|---|---|
| Plane arithmetic | `plane_base_of :523` (verified), selector<15 (`:526`), domain0 cap (`:529-555`), zero-bits case, `plane_range_ok base+2^bits<63489` ≡≤0xF800 (`:592-593`), `slot_span_ok` (`:617-618`) | Exact predicates |
| Descriptor grammar | Core parse (`:731-738`), domain-0 gate (`:854-857`), successor diff/range (`:765-768`), dup/overlap gates (`:796-868`); entry `parse_domains :935` (verified) | Standalone suffix parser |
| **Composition with manifest** | **Absent:** control `manifest_end_gate` ignores trailing bytes when DomainsValid (`multicast_control.bend:1087-1092`); block_frames claims locating "is a BRC-139 concern" (`:61-62`) — nobody locates it | Domain-0 agreement (528–529), Authoritative (530–534), per-domain adoption (538–551) unenforceable in shipped composition |
| 129 free-space partition | Unreflected in control's 129 section (doc 0129 gap stands) | Cross-doc inconsistency |
| Plane operation (joins/filter/dedup/SSM inherit) | Absent host duties (`:54-62`; spec MUSTs 374–390 no counterpart) | Hot-topic spread spec-deferred (275–280) |

## 3. Correctness argument

Partition predicates/descriptor grammar are exact standalone
correctness (bounds, overlap, successor ±1, forbidden domain). System
correctness fails at composition: a 139 manifest with DomainsValid
passes Bend control decoding with suffix unlocated, so the spec's
agreement/adoption invariants cannot be checked by any shipped path —
parser exists, wiring doesn't (same pattern as 114 filter).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed plane/descriptor predicates | No operation/filter types |
| Vectors | 32 `bc148-*` lanes (domains/plane/range/marker); capability cites 4 | Strong lane set, thin citation |
| General proof | Successor laws genuine (`LAWS.bend:9168-9172`) + plane closed laws (`:9132-9167`); no quantified 148 law | Closed tier |
| Kernel | Not re-run here | Inspection-level verdict only |

Repo cross-check: clause `148/…` ("successor widths/shard bounds pinned;
overlap/bad-bits rejected", `delivered-bounded`) accurate for standalone
codec; composition gap undisclosed.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Manifest→suffix composition missing** (main finding, §2).
2. **Plane operation absent:** domain joins, SSM discovery, per-flow tracking, topic/version fan-out filtering, DeliverCount ingress policy — host duties.
3. 129 free-space partition unreflected in control (cross-fix with 0129 follow-up).
4. Spec-deferred hot-topic spread — no duty.

## 6. Verdict

**Bounded partitioning/descriptor codec delivered; plane operation
absent.** Strongest gap compositional: manifest→Domains location and
domain-0 agreement not wired. Cite standalone predicates only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire suffix location into manifest pipeline (control→block_frames) with agreement/Authoritative checks + lanes.
- Reflect 148 partition in 129 control decisions (free-range handling).
