# BRC-155: Pull-Based Receive Discovery — Spot Check

> Historical review. The [December 12 implementation follow-up](../evidence/brc-p1-bend.md) records the revised behavior, tests and remaining limits.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0155.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`)
- **Normative dependencies read:** BRC-42 (pure derive), BRC-29/50 +
  BRC-100 internalize (unwired adjacency, §2), BRC-185/325 (distinct
  wallet_discovery module — fenced).
- **Bend modules reviewed:** `pkgs/protocols/receive_discovery.bend`
  (`decide_delivery :324`, ports `:351-369` — verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded cursor predicate as coded; BRC-155 conformance not delivered — invented model, pre-marking divergence**).

## 1. What the BRC requires

Model `State{nextIndex,entries[]}`; Entry: derivation index (durable,
re-derivable any device), address, keyID, createdAt, status
active|pruned, advisory everFunded, seen outpoints, optional
amount/label/expiresAt (32–50). Four injected capabilities: pure
deterministic `derive` MUST be pure(identity,index) (54–61); untrusted
hint `scan` (may 0-conf); `internalize` BEEF+SPV vs own chain,
**MUST idempotent per outpoint**; optional load/save. Ops:
`nextAddress` allocate/append/increment (65); `discover` marks seen
**only after successful internalize**, per-address failure isolation
(66); `prune` requires fresh scan, absorbs funded, status-flip retire,
never delete (67); `deepScan` resurrects pruned-funded, caller throttle
(68–69); `unsee` reverses 0-conf reorg mark (70); `recover` full-range
synced nextIndex else gap-scan, refuse non-empty (71); counter/snapshot
(72–73). Callbacks defensive/no-reentry (77); scan never credits (83–89);
atomic mutations private-copy→persist→adopt, copy-isolated readers
(93–95); serialized mutations, multi-device CAS (99–107).

## 2. Bend implementation map

Header scopes to "cursor/generation boundary", disclaims polling/SPV/
mutation/persistence/prune semantics (`receive_discovery.bend:6-27`).

| Spec area | Bend disposition | Notes |
|---|---|---|
| Data model | **Invented instead:** `DeliveredEvent{source_id,generation,cursor,outpoint,satoshis}` + `DiscoverySourceState{...seen_outpoints}` (`:193-197`) | No entries/nextIndex/address/keyID/status/expiry — source/generation/cursor concepts absent from spec |
| Operations | **None exist:** no nextAddress/discover/prune/deepScan/recover/unsee/counter/snapshot functions | Entire state machine missing |
| Mark-seen timing | **Diverges:** accept advances cursor + **pre-marks outpoint seen** (`:243-322` chain, `decide_delivery :324` verified) — inverse of 66 (only-after-internalize); host following state pre-internalize loses retryability | Load-bearing ordering bug vs spec |
| Capabilities | Ports `scan/internalize/persistence/clock=Unavailable` (`:351-369` verified) | All four duties typed host ports |
| Internalize adjacency | Unwired: legacy BRC-50 opaque "No BEEF/SPV" (`actions.bend:8-29`); real step interface100 exec_internalize (SPV view/policy) never called by module | No composition path |

## 3. Correctness argument

Decision chain (malformed→source→generation→cursor→duplicate→accept)
is a coherent dedup/resume predicate for *supplied events* — internally
sound, closed-law pinned. Against spec it answers a different problem:
no tracked addresses exist, cursor advancement conflates delivery with
internalization, and pre-marking breaks failure isolation/retry that
66 requires. Fixture oracles stretch spec citations onto invented
generation concepts (generator `:47-55`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed event/state/decision | No entries/derivation types |
| Vectors | 11 event + 4 port lanes, spec-§ oracles (expected never from impl); capability cites `event-accept-fresh` only | Invented-concept predicates |
| General proof | 8 closed laws (`LAWS.bend:6233-6267` "closed vectors"); quantified law generic bytes_eq only | No behavioral theorem |
| Kernel | `kernel_refs:0`, `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `155/cl-155-cursor` ("cursor/generation resume,
behind-cursor reject, frontier dup skip, source mismatch", `delivered-bounded`;
assumption SPV/scan adapter) accurately describes *coded* predicate —
it does not describe BRC-155. `fully_conformant:false` correct.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Whole spec absent** (main finding): BRC-42 derive, scan, idempotent SPV internalize, unsee monitoring, atomic persistence, prune/gap/deepScan, snapshot isolation, multi-device allocation.
2. **Pre-marking divergence** (§2) — fix ordering before any host composes.
3. Host: explorer hints, chain headers, storage/CAS, clock, UI throttling/warnings.
4. Fence: `wallet_discovery.bend` is BRC-185/325, not evidence here.

## 6. Verdict

**Bounded cursor predicate delivered as coded; BRC-155 conformance not
delivered.** Module implements invented source/generation/cursor
boundary while omitting tracked-address state machine. Cite only as
duplicate/stale-event decision evidence, never as receive discovery.

## 7. Suggested follow-ups (separate tasks, not done here)

- Defer seen-marking until after internalize success (return candidate, commit on success).
- If 155 required: entries/nextIndex model + four capability ports composition with spec operation lanes.
