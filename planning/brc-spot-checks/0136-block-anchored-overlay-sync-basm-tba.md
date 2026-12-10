# BRC-136: Block-Anchored Overlay Synchronization via BASM (TBA Sync) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0136.md` (243 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7b4e9c06b8a43992ce42c511a4f3b5f754785e6bac2371cfcaf301fc52b7c071`)
- **Normative dependencies read:** BRC-88 (peer discovery reference,
  0136:34; doc 0088), BRC-74 BUMP (compound proofs), BRC-87 (topic
  strictness contrast §5).
- **Bend modules reviewed:** `pkgs/protocols/overlay_sync.bend`
  (`encode_tba :341`, `decode_tba :492`, `decode_tba_json :547`,
  `verify_tba :822`, `advance_tac :846`, `reconcile_tba :889`,
  `reconcile_availability :907` — verified), `pkgs/merkle/tree.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial/delivered-bounded pure core substantiated; exchange driver + 4/6 messages absent; header overstates typing; evidence still misfiled under 88**).

## 1. What the BRC requires

Definitions: deterministic admission predicate identical on honest nodes
(41–42); Admitted List preserves block order, indices not renumbered
(44); BASM leaves = list in block order (45). **TBA tuple**
`(topic,H,blockHash,R,|A|)` (47); **TAC** cumulative from genesis (48).
Construction internal order: `k=0`→zero32 (54); `k=1`→`A[0]` no hashing
(55); `k≥2` binary tree SHA256d pairs, odd tail duplicated (56–59).
Block order MUST preserve, MUST NOT sort/dedupe/reorder (65); count-
inconsistent anchors MUST reject (71); coinbase per predicate (69);
re-org discards/recompute (70). Wire JSON canonical: lowercase hex
**display (reversed)**, MUST reverse before hashing (75–87). Binary:
`topic_len varint‖topic UTF-8‖height u32-LE‖blockHash 32B internal‖
root 32B internal‖count varint` (91–100). TAC genesis-1 zero;
`TAC(H)=SHA256d(TAC(H−1)‖blockHash‖root)` (106–113). Six messages
TIP/HEIGHT_RANGE/ADMITTED_LIST req/resp (119–126, range SHOULD cap
1024 at 123); flow tip→search→diff→BUMP→fetch→recompute (130–138).
MUSTs: blockHash vs chain tracker (168), BUMP before admit (173),
re-org TAC invalidation (172).

## 2. Bend implementation map

| Requirement | Bend disposition (`overlay_sync.bend`) | Notes |
|---|---|---|
| TBA record/binary codec | `Tba` 5 fields (`:270-271`); `encode_tba :341` (verified) field order/varints/u32-LE; `decode_tba :492` truncation+excess reject (`:349-493`) | Exact spec layout |
| JSON wire | **Decode only** `decode_tba_json :547` (verified): closed 5-field set, display→internal reversal, 8192B cap pre-parse (`:547-548` local) | **No JSON encoder** |
| BASM construction | Caller-supplied `AdmittedTx{offset,txid}` (`:691-694`), strict-increasing offsets (`:721-748`), `k=0` zero via None (`:750-762`) → `Tree.root_seq_of` odd-dup reducer (`tree.bend:186-220`) | k=0/1/≥2 all honored; caller supplies admitted subset (predicate host-side) |
| Anchored verify | `verify_tba :822` (verified): root/count match, blockHash bound to view, BUMP marked-leaf + SPV/PoW; empty=PoW-only, nonempty-missing⇒`BasmMissingProof`, empty-unexpected-proof (`:797-833`) | Count-inconsistency MUST (71) discharged here |
| TAC | `advance_tac :846` (verified): zero genesis, contiguous height/topic, SHA256d chain | No persistence (host) |
| Pure difference | `reconcile_tba :889` (verified): same topic/height/blockHash else mismatch, offset-merge diff (`:855-895`) | Pure step only |
| Six messages | **Only TIP_ANCHOR pair typed** (`:273-277`, shape-check `:636-639`); **no HEIGHT_RANGE/ADMITTED_LIST records, no TIP codec, no driver** | Header falsely claims six typed (`:37-40`) — 0088 finding reconfirmed |
| Ports | sparse/anchor `SyncAvailable`; `reconcile_availability :907` (verified) = `SyncUnavailable` | Honestly typed |

## 3. Correctness argument

Pure core equalities hold: binary layout reversal conventions, k-case
construction via shared reducer (double-SHA256), anchored binding
(root+count+blockHash+BUMP membership+PoW), TAC chaining, and pure
difference are each correct and lane-pinned. Protocol-level correctness
(binary search, list fetch, BUMP/fetch loop, recompute) has no code —
host driver must sequence the pure steps; Bend verdicts don't compose
into a sync session by themselves.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed TBA/TAC/difference + closed errors | No exchange-driver types |
| Vectors | Contract: 9 tba binary/display + frontier + ports. Verified: 39 cases (JSON decode/projection/dup/unknown/casing/limit; construction incl odd-dup/repeated-txid; verify wrong-* /reorg/missing-proof; TAC; reconcile) independent JS sha256d oracle (`verified_basm.mjs:86-125`) | Strong lane **cited by neither clause** |
| General proof | Quantified: missing-proof ∀ (`LAWS.bend:5644-5650`), JSON-limit ∀ via fits-helper only (`:5652-5655`); closed empty/port/display (`:5622-5659`); no quantified k≥2/TAC/verify/reconcile law | Construction rests on fixtures |
| Kernel | Reflexivity defs exist; recorded `kernel_checked:false, kernel_refs:0`; not re-run here | Inspection-level verdict only |

Repo cross-check (**attribution defect persists**): 0088 prescribed split
not applied — clause `88/overlay-sync-ship-slap-and-tba` still merges
136 ("TBA wire roundtrip") citing 136-oracle fixtures/law; proper 136
clause exists but cites only 3 contract fixtures + 2 laws, omitting the
39-case verified lane and JSON-limit law. Code header attribution correct;
evidence filing wrong.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Exchange driver + 4/6 messages absent** (main finding, §2): search/fetch/recompute loop, TIP codecs, JSON encode.
2. **Header overstatement:** "six messages typed" false (`:37-40`) — fix.
3. Host duties: admission predicate + ordered list supply, chain-tracker view, transport/discovery (88), TBA/TAC persistence, re-org invalidation, rate-limit/cache.
4. Local policies labelled: 8192B JSON cap; strict-increasing offsets (caller pre-orders; consistent with MUST-NOT-reorder); repeated-txid preserved at construction, CVE-2012-2459 discharged only via verify membership.
5. Topic check nonempty-UTF8 only (no `tm_` in TBA lane) — spec-conformant (arbitrary deterministic string) but dual strictness in one module vs 88 lane.

## 6. Verdict

**Partial / delivered-bounded — substantiated for pure core only.**
TBA binary codec, JSON decode+reversal, BASM k=0/1/≥2, anchored verify,
TAC, pure difference delivered + fixture-proven (39-case oracle lane).
Not delivered: HEIGHT_RANGE/ADMITTED_LIST, TIP codecs, JSON encode,
exchange driver. Status accurate under host-adapter assumption;
defects are header overstatement + evidence misfiling under 88.

## 7. Suggested follow-ups (separate tasks, not done here)

- Split evidence: cite verified_basm lane + JSON-limit law under 136 clause; remove TBA citations from 88 clause.
- Correct module header message-typing claim; add JSON encoder if wire completeness required.
