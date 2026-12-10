# BRC-83: Scalable Transaction Processing in the BSV Network — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0083.md`
  (114 lines, descriptive process model; pinned SHA-256 in
  `planning/brc-coverage.json`: `da47724cd4c0054398216c0f9e4db75d9ebc2d2198c07b4b2df24f39bc691a53`. Word "Teranode" appears
  nowhere in spec or code — only in the evidence id.)
- **Normative dependencies read:** none pinned — no encoding, widths,
  thresholds, fee units, or edge-check algorithm anywhere in text;
  §8 is future quantitative modelling (65–113).
- **Bend modules reviewed:** BRC-83 section of
  `pkgs/protocols/graph_sync.bend` (`:27-36, 315-330` headers verified;
  `role_context_ok :415`, verified). Shared file with BRC-76 (GASP scan).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT implemented as protocol;
  five-Boolean role stub only; clause overclaims**).

## 1. What the BRC requires

Pipeline (lines 7–59): PoP edge nodes do preliminary script/signature
checks then batching (11–14); stripping (consumed TXIDs+indices, own
TXID, new-output count) forms graph nodes (18–24); edge summarization
with merkle root + fee totals, partial paths local-only (28–35);
regional aggregation of subtrees, multi-level parallel (39–43);
global aggregation **checks graph edges for consistency — no edge
consumed before created** — block template with correct-fee coinbase,
PoW header propagated (49–51); proof completion cascades down Notifier
Chain to end-users (55–59). No wire format defined anywhere.

## 2. Bend implementation map

Module header is precise (`graph_sync.bend:27-32`): BRC-83 descriptive,
no wire format invented; transport/Bloom/storage host inputs. Section
(`:315-330`): validates caller-supplied role against caller-supplied
context; all network/merkle/template ops adapter duties.

| Spec duty | Bend disposition |
|---|---|
| §1 preliminary script/sig checks | **Absent in role path** (DEPENDENCY; real SPV lives in BRC-76 `scan_inv`, different function) |
| §2 stripping / §3 summarization formats | **Absent by design** (ledger GAPs); no stripped-tx/subtree/fee encoding exists |
| §4 regional aggregation (consumed/created lists) | Collapsed: RegionalAggregator mapped to *edge* function (`:406-407`) |
| §5 edge consistency + coinbase template | **Boolean only:** `graph_consistent` caller flag trusted (`RoleContext :339-340`); no DAG traversal/ordering/double-consume check; Global/BlockAssembler share one function (`:408-411`), template duty collapsed |
| Fees/merkle/PoW | Presence Booleans only (`merkle_root_present`, `fees_summed`, `pow_valid`) — no sums, roots, coinbase amounts, or header inspection in role path |
| §6 notifier chain | `children_notified` Bool only; delivery port unavailable (`:437-438`) |
| §8 quantitative model | Not implemented anywhere |

The only real computation in file is BRC-76 `scan_inv` (txid/output
match + BUMP/Atomic SPV) — GASP step 6, not §5 edge consistency, and
never invoked by `role_context_ok` (`:415`, verified).

## 3. Correctness argument

`role_context_ok` correctly implements a five-Boolean dispatch table:
edge roles require merkle+fees flags, global/block require
consistency+PoW flags, notifier requires children flag. That is the
entire semantics — every substantive check (scripts, fees, merkle
roots, consistency, PoW, notification) is asserted by caller Booleans.
Conforming inputs to a real protocol cannot even be expressed (no
graph/fee/root values exist in types), let alone rejected.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed roles + 5-Bool context + closed errors | No graph/fee/root representation |
| Vectors | 10 `b83-*` lanes: runner literals flip one Boolean (`graph_sync_contract_runner.bend:91-194`) | Boolean-dispatch tests only; no edge/fee/root values ever present |
| General proof | **No law over `role_context_ok` exists** (grep-verified); sole cited law is BRC-76 missing-proof scan rejection | Quantified GASP law borrowed — touches no 83 property |
| Kernel | n/a (no laws); manifest `fully_conformant: false` | Inspection-level verdict only |

Repo cross-check (**clause overclaims**): `83/teranode-graph-edge-validation`
text asserts "validate fees, consistency, PoW checks, and notification
envelopes" — none is validated (Booleans/absence), no notification
envelope type exists, "Teranode" appears in neither spec nor code.
Assumption (host adapters) is accurate; clause text is not. Ledger GAPs
(stripped/subtree/fee formats, consistency algorithm, partial paths)
agree with code.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Protocol not implemented** (main finding): no represented graph
   edge is ever traversed, fee-summed, merkle-rooted, or PoW-checked.
2. **Structural invention worse than a wrong constant:** five-flag
   context + role conflation (§2) cannot express real protocol inputs.
3. §1 checks, §2–3 formats, §5 algorithm/template, §6 chain, §8 model:
   all GAP/DEPENDENCY/host per ledger.
4. Naming: retire "teranode-graph-edge-validation" — term exists in
   neither spec text nor code.

## 6. Verdict

**Not implemented as a protocol; descriptive role-shape stub.**
Evidence proves exactly a five-Boolean dispatch table (10 lanes, no
laws) plus borrowed BRC-76 scan rejection. Reclassify the clause from
graph-edge *validation* to shape-only contract with all §1–§6 duties
adapter/GAP. The honest boundary is already written in the module
header and ledger — the overclaim lives only in capability clause text.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rewrite clause 83 text (drop fees/consistency/PoW/notification claims;
  rename id without "teranode").
- If scalable processing is ever required, graph/fee/root computation is
  new work on SPV-package substrate, not an extension of the Bool stub.
