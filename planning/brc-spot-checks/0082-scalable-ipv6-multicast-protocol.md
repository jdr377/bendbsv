# BRC-82: Scalable IPv6 Multicast Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0082.md`
  (66 lines, architecture prose; pinned SHA-256 in
  `planning/brc-coverage.json`: `5def95553242466fdfd5edbeaac4352a29d151cedbf1dc8b259a5927d182fbc0`)
- **Normative dependencies read:** BRC-80 (opinion it builds on),
  BRC-124/126/127/129/139 (successor concretizations — relationship
  from their own texts, §2).
- **Bend modules reviewed:** `pkgs/protocols/multicast_control.bend`
  (header `:57-70` verified), sibling multicast modules data/fragments/anchors.
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no gate re-run.
- **Status:** spot-checked with findings (**NOT implemented as a BRC;
  architecture unimplemented by design, successor codecs mislabeled**).

## 1. What the BRC requires

Layered router architecture (lines 7–45): MLDv2 edge subscriptions
(incl. address blocks), mBGP inter-AS exchange, regional
aggregation/summarization. Addressing in one vague sentence: traffic
"addressed to specific multicast groups based on transaction attributes
such as version numbers and portions of transaction IDs" (39) — no
prefix, derivation formula, scope, index, or wire format anywhere.
Operation: periodic aggregation updates (43–45). Payment MUST:
subscriptions/advertisements without associated payment **must be
ignored and dropped** (49), while payment integration is simultaneously
future work (51); authenticate/authorize subscriptions + monitoring
(55–56); algorithms left to future research (60).

## 2. Bend implementation map

Module headers are explicit (`multicast_control.bend:57-70`, verified):
"BRC-82 … is background context: it specifies routers, tiers and
payment integration, none of which has a wire form… No joins, no
multicast operations… Joining is an MLD/mBGP/routing concern (BRC-82),
a host duty."

| BRC-82 clause | Bend disposition |
|---|---|
| MLDv2 edges / mBGP core / aggregation tiers | **Absent** — no joins, registry, timers, dispatch, or routing code (module header + ledger DEPENDENCY/ADAPTER rows) |
| Attribute-based addressing (39) | **Absent as BRC-82** — concretized only by successors: BRC-129 shard/group derivation in `multicast_control` (`group_index`, `shard_index_ok<4096`, control indices, IPv6 assembly `:536-1945` per research) |
| Drop-unpaid MUST (49) | **Explicit GAP** (ledger `multicast-control.md:36-37`) — no payment logic anywhere |
| Auth/monitoring (55–56) | GAP/ADAPTER |

What *is* implemented belongs to successors and must be credited there:
126 NACK/flags, 127 announce, 129 addressing, 139 manifest (control);
124/128/142/149 data framing; 130–132 fragments; 133–135 anchors.
Their headers cite only their own numbers. Relationship per texts:
129 fills 82's unspecified address scheme (0129.md:22–28); 126 adds
reliability over 124; 128 payload variant; 139 observation-only —
**concretize and sit on top of** 82, do not supersede its architecture.

Local-policy notes in successor code: unchecked `group_index` collapses
all errors to 0 (a valid shard — lossy by construction; checked variant
exists); payload ceilings inconsistent across modules (16MiB vs 128MiB)
where specs pin none/one.

## 3. Correctness argument

There is no BRC-82 wire or addressing to be correct against — the
module itself states this (`:57-60`). Successor codecs have their own
correctness arguments (see their future docs); nothing here argues
MLDv2/mBGP/payment conformance because no such code exists. The one
soundness-relevant trap: unchecked `group_index` returning 0 on error
could silently misroute if a caller uses it instead of the checked deriver.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Successor-module headers explicitly ledger 82 clauses as dependency/adapter/GAP | No BRC-82 representation |
| Vectors | Multicast-control 49 lanes are 126/127/129/139-provenanced (`mc126/127/129/139-*`) | **Zero BRC-82 lanes**; sibling suites likewise successor-only |
| General proof | Closed flag/shard/CRC laws + 1 quantified byte-domain law (`LAWS.bend:8920-8979, 15540`) under successor provenance | No BRC-82 law exists or could |
| Kernel | Manifest `wire_compatible: false, fully_conformant: false`; multicast not in public graph | Inspection-level verdict only |

Repo cross-check (**misattribution defect**): clause `82/cl-82-control`
("BRC-82 control plane records: NACK flags… dispatch rules pinned")
cites BRC-126/127 fixtures + 2 flag laws; fixture oracles themselves say
BRC-126/127. "Dispatch pinned" also contradicts code/assumption
(dispatch host-side). Title is not BRC-82's.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Architecture unimplemented by design** (main finding): MLDv2/mBGP/
   aggregation/payment/subscription-auth/monitoring all host/GAP;
   core MUST (drop unpaid) is an explicit GAP.
2. **Capability mislabeling:** successor evidence filed under 82's number
   with a title that isn't 82's — re-attribute to 126/127/129/139.
3. **Lossy unchecked deriver** (§3) and inconsistent local payload ceilings.
4. No multicast code in public `library.bend` graph.

## 6. Verdict

**Not implemented as a BRC; bounded successor-codec slice only.**
`delivered-bounded` is defensible only for the 126/127/129/139 parsers.
For BRC-82 itself: zero wire code, zero MLDv2/mBGP/payment logic, and
cited evidence is successor fixtures relabeled. Spot-check verdict:
architecture unimplemented by design (host/router plane); addressing/
framing supplied by later BRCs that build on — do not supersede — 82.

## 7. Suggested follow-ups (separate tasks, not done here)

- Re-attribute clause 82 evidence to successor BRCs; record 82 itself
  architecture-only/host-duty in the ledger.
- Prefer checked `group_index_checked` everywhere; deprecate unchecked deriver.
