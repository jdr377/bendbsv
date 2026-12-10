# BRC-76: Graph Aware Sync Protocol (GASP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0076.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `9cf40545c102f8cf2e8c94d1efb71a9f2140d0264b589b3fd722d0fa05a5ddb4`.
  **Exploratory proposal** per its own status warning, line 10 — not the
  current toolbox protocol (BRC-40 sync; BEEF/Atomic exchange).)
- **Normative dependencies read:** BRC-62/95 (proof attachments),
  BRC-9/67 (validity duties the scan step imports).
- **Bend modules reviewed:** `pkgs/protocols/graph_sync.bend` (sole frontier
  module). No bloom/transport code anywhere in `pkgs/` (searched).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**typed frontier only;
  sync protocol itself absent**).

## 1. What the BRC requires

Recursive reconciliation for legitimacy/completeness (line 6):
(1–2) Alice sends Bloom filter of spendable TXID+VOUTs, Bob returns
non-member list (18–22); (3) INV carries output, transaction, merkle
proof, metadata, spent VOUTs with metadata hashes, hash preimages
(24–30); (4) Alice requests unknown txs wholesale, updates metadata on
hash mismatch, else nothing (32–35); (5) recursive INV exchange;
(6) errors ignored; (7) finalize when no INVs remain; (8) role reversal
(37–53). Security: merkle proofs/longest chain, recursion, invalidation
of unanchored txs (55–58). **No wire encoding, filter parameters, or
message serialization defined anywhere.**

## 2. Bend implementation map (`graph_sync.bend`)

Module self-describes as "named frontier boundary," not transport
(`:16-36`): typed inventory records + one pure decision; Bloom/transport/
storage/chain-selection host inputs; metadata/preimages are presence +
32B hashes only, never computed here.

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| INV record shape | `InvRecord{outpoint, raw_tx?, proof?, metadata?, spent[]}`, `InvProof = MinedBump \| AtomicAncestry` (`:43-54` per research) | Proof encoding is local profile choice (spec leaves open) |
| Shape validation | `inv_ok`: outpoint/spent/metadata hashes 32B+byte-domain, attachments byte-checked (`:56-195`) | Shape only; metadata authenticity out of scope |
| Step-4 decisions | `Unknown→RequestTransaction`, `Known→NoAction`, `KnownDifferentMetadata→RequestMetadata` (`:199-216`) | Knowledge tag **caller-supplied** — nothing derives it from filter/wallet |
| Scan (steps 3/6 validation) | `scan_inv`: missing raw/proof ⇒ Rejected; recomputes txid, output exists; BUMP path marked-leaf + anchored PoW; Atomic path `FullSpvVerified`+subject equality (`:242-306`) | Real SPV-bound validation, caller view |
| Bloom filter steps 1–2 | **Port:** bloom `SyncUnsupported` "without pinning wire encoding" (`:422-441`) | Absent |
| Recursion/finalization/role reversal (steps 5,7,8) | **Absent** — no driver/state machine; network/delivery/branch ports unavailable | Host |
| Chain selection/anchor trust | Caller-supplied view (as BRC-9 doc) | Host |

## 3. Correctness argument

What is proved: inventory record shapes, exact step-4 decision mapping
for caller-supplied knowledge states, and scan rejection (missing
tx/proof never accepted; mined/ancestry proof must verify against
anchored view). What cannot be argued: sync completeness/convergence —
no filter, exchange loop, recursion driver, or finalization exists to
reason about. Metadata hash authenticity is shape-only by design.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed INV records + decision/scan entrypoints | Knowledge state/delivery host-asserted |
| Vectors | Graph-sync lanes: inv ok/spent, shape rejects, three decisions, ports; mined/ancestry JS suites exist in ledger but are **not** cited by clause 76 | Runner-held synthetic records; no live exchange |
| General proof | Closed decision laws + **quantified** missing-tx/missing-proof scan rejections + nonbyte attachment rejection (`LAWS.bend:5500-5533`) | Quantified only for rejection gates, not sync completeness |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `76/gasp-inventory-and-scan-validation` is
`delivered-bounded` (assumption: peer messaging/storage host adapters).
Accurate for the frontier; mined/ancestry suites uncited there.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No sync protocol exists in Bend** (main gap): bloom construction/
   matching, INV exchange, recursion, finalization, role reversal — all absent/host.
2. **Knowledge derivation absent:** step-4 decision trusts caller tag;
   nothing computes unknown/known/different from filter or wallet state.
3. **Metadata authenticity out of scope:** hash shape only; preimage
   encoding/policy unpinned by spec and unchecked here.
4. **Proof-attachment profile is Bend's choice** (Bump vs Atomic),
   spec-open; anchor trust caller-supplied (see 0009 §5.1 unwired
   fork-choice caveat applies equally).
5. Spec itself exploratory/superseded (line 10) — bounded frontier is
   the proportionate deliverable; don't upgrade claim.

## 6. Verdict

**Delivered-bounded as a typed frontier only — inventory validation,
step-4 decisions, and anchored scan rejection are real and law-backed;
the sync protocol itself (bloom, transport, recursion, finalization) is
deliberately absent**, matching the spec's own exploratory status note
and the capability assumption. Any "GASP implemented" claim without the
frontier qualifier overstates by an order of magnitude.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite mined/ancestry JS suites in clause 76 evidence or record exclusion.
- If GASP sync is ever required, bloom + exchange driver is new host work.
