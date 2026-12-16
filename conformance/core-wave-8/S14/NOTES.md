# Sweep 8 · S14 · Worker E — BRC-74 odd-tail proposals rechecked (bsv-av1e.33)

Status: **proposal only, UNRUN**. This worker created only this directory
(`conformance/core-wave-8/S14/`: this NOTES.md, `PROPOSED_LAWS.bend`,
`generate_s14_sketch.py`, `W8-S14-sketch.jsonl`). No `LAWS.bend`/`PROOF.bend`
edit, no commit, no bend/proof/agent_job run. The only executions were a
read-only SHA-256 recomputation and the light Python sketch generator
(hashlib oracle; `--check` passes). Coordinator lands laws serialized and
runs every command in §6.

## 1. Pin verification

- Pinned text: `ReferenceRepos/BRCs/transactions/0074.md` ("BSV Unified
  Merkle Path (BUMP) Format", trees/Levels/Flags tables, JSON encoding,
  "Calculating the Merkle Root from a BUMP", "Merging").
- `planning/brc-coverage.json` number 74:
  `27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c`
  (path `ReferenceRepos/BRCs/transactions/0074.md`, bead `bsv-plan-bump-codec`).
- Recomputed locally over the checked-out file bytes:
  `27dff591ed606a6d80cc1fd5e83c3fa68190cb79b17d62396c61e992ccf7e97c` — **matches**.
- Strength note: the pinned text defines the formats in tables/prose and
  the merging note says "The first check should always be the blockHeight"
  (lowercase, no RFC-2119 keyword for the flag/height/hash clauses below).
  Proposed laws therefore cite the format table and label the
  checked-encode gate **LOCAL POLICY** (AGENTS.md §3.1), as the
  `bump_wire.bend` header already does. No MUST is invented.

Landed check (grep, this session): `bsv_w6e` in `LAWS.bend` = 0 hits, in
`PROOF.bend` = 0 hits; `odd_tail_*` defs exist only in
`conformance/core-wave-6/E/proposed_proofs.bend:22-35`. **No E law proposal
has landed.** Pre-existing related laws (closed scope unless noted):
`bsv_bump_wire_flag_*`, `…_empty_level0`, `…_bad_height` (`LAWS.bend:1454-1479`,
parse lane only); `bsv_plan_tree_three_leaf_odd_tail` (`:1513`, closed);
`bsv_plan_proof_merkle_fold_three_leaf_odd_tail` (`:4438`, closed);
quantified `bsv_plan_proof_merkle_tree_roots_match_sequential` (`:4441`);
conditional `bsv_plan_bump_merge_self_after_validation` (`:2091`, takes
`merge_levels(sort_levels(lv), sort_levels(lv)) == Done{lv}` as its `merged`
premise); `bsv_plan_bump_spv_security_fix_*` (`:11214+`, anchor binding).
Production E01–E04/E06 code is in tree (P03-P07 §E audit agrees):
checked `encode_bump`/`encode_shape` (`pkgs/merkle/bump_wire.bend:534-699`),
exact `u64_decimal` (`:887`), `json_to_bump` (`:1783`), library aliases +
capability 15/BRC-74 (`library.bend:38-40,156`). Consumer bridge still
exposes no BUMP op (grep `Bump` over `adapters/consumer/`: 0 hits).

## 2. Disposition per E01–E06 proposal

| Item | Production | Vectors (W6-E, 121 rows) | Laws | S14 disposition |
|---|---|---|---|---|
| E01 checked encode | landed | landed (15 rows) | 0 landed | **Tractable subset now** (Job 1, §3); quantified duplicate/bad-order **open** (needs cmp reflexivity + shape-`None` `Bool.and` decomposition before order error fires) |
| E02 U64/CompactSize/exact JSON decimal | landed | landed (18 rows + corrected `w3-i12-15`) | 0 landed | Quantified `json_u64_decimal_exact` **open** (fuel induction over `u64_decimal.go`/`divmod10` + `parse_u64_dec` loop inverse); no closed max laws — §3.5 single-input evidence, fixtures suffice |
| E03 JSON round trip | landed, bounded domain (`bump_wire.bend:62-81`) | landed (43 rows) | 0 landed | General quantified round trip **open** (parser/emitter inverse + E05(1) congruence); vectors stay vectors-tier, never a theorem substitute |
| E04 odd widths; computed root vs anchor | landed pre-existing `validate_bump` | landed (37 rows, widths 1/3/4/5) | closed odd-tail laws pre-exist; quantified tree steps 0 landed | Tree quantified lemmas **tractable now** (Job 2, §3); validate-fold = E05(1) open. Corrupt-sibling→corrupted-root fixture is by design (anchor layer rejects), do not "fix" |
| E05 quantified proofs | n/a | sublemmas proved track-locally | 0 landed | **Open** (§5 verbatim). Proved `{==}` sublemmas (tree odd-tail, `merge_levels_nil`) are the tractable lifts in Jobs 1–2 |
| E06 library/consumer exposure | library landed; consumer bridge absent | landed (8 rows) | 0 landed | Library: no new law owed here. Bridge BUMP ops: **open, other lane** (not S14 law work; grep-verified absent above) |

Full-width vectors (§3.3): all S14 fixture hashes/roots are compiled
`conformance/` rows, not laws. The only literal hash inside a proposed law
is the fixed 32×`17` boundary leaf in `…_bad_height_65`, whose proof must
ignore it (height fires first); if the coordinator's check-only shows the
leaf is evaluated, drop that law to a fixture row instead of weakening it.

## 3. Tractable-now laws (exact text: `PROPOSED_LAWS.bend`)

Two jobs, one prefix each, run sequentially by the coordinator:

- **Job 1 — `bsv_w6e_bump_`** (8 laws): compositional gate laws
  `…_encode_fails_with_shape_error`, `…_tojson_fails_with_shape_error`
  (premise `encode_shape(b) == Some{e}` ⇒ `Fail{e}`; one-congruence proofs,
  cf. `%Equal.sym` pattern in `bump_ops_proofs.bend:13-18,25-29`); literal-shape
  rejects quantified over the remaining variables
  `…_encode_rejects_bad_flag3`, `…_encode_rejects_flag1_with_hash`,
  `…_encode_rejects_bad_height_zero`, `…_encode_rejects_bad_height_65`,
  `…_encode_rejects_empty_level0` (expected `{==}`: literal flag/height
  match selects the production catch-all/reject branch without inspecting
  the quantified offset/hash); `…_merge_levels_nil` (lift of proved
  `merge_levels_nil` base case). Names state their narrow scope (§3.5).
- **Job 2 — `bsv_w6e_tree_`** (4 laws): lifts of the proved
  `proposed_proofs.bend:22-35` defs with `h2` inlined —
  `…_pair_hashes_singleton_dup`, `…_pair_hashes_three`, `…_root_seq_three`,
  `…_pair_trees_singleton_dup`. No 32-byte premise: `pair_hashes` checks
  none, so these claim structural duplication only.

If a Job-1/Job-2 prefix comes back red, that law returns to **open** with
its failing goal recorded — it is not weakened, split into samples, or
retired to turn the gate green (AGENTS.md §3.4). Ledger: each landed law
is class **ADD** in `planning/LEGACY-LAW-SCOPE.md` (coordinator-owned);
nothing corrected/retired/moved-to-fixtures by S14.

## 4. Compiled malformed-tree controls — design (UNRUN)

Runner: reuse `conformance/core-wave-6/E/runner_wave6e.bend` unchanged
(lanes `root` = wire parse+validate → `ok:<root>|failwire:<BumpError>|fail:<BumpValidateError>`;
`enc`/`tojson` = typed descriptor → checked encode/JSON;
`fromjson` = JSON parse → checked encode). No new lane is needed.
Checker pattern: copy `E/check.py` (batch `id|cap|args|expected`, per-item
counts, exact id set, `RESULT ok`, plus altered-expectation control that
must FAIL on the flipped id). Artifacts under `.scratch/`, never committed.

Sketch: `W8-S14-sketch.jsonl` (17 rows, ids `W8-S14-*`, zero overlap with
W6-E ids verified locally), generated by `generate_s14_sketch.py`
(hashlib double-SHA256 oracle, roots double-computed level-fold vs
recursive-fold; seeds `w8s14-txid-*`, heights 3100–3107 so no W6 bytes
are reused). Groups:

- Odd-tail widths: width-6 root-t5 + missing L1 dup marker
  (`fail:MissingSibling`) + explicit-hash neighbour (`ok`); width-7
  root-t6 + missing L0 dup marker; width-5 t0 missing L2 sibling;
  width-6 dup marker at even offset 4 (`fail:BadLeaf`).
- Bad flags: wire flag `03` at L0 and `04` at L1 (`failwire:BadFlag` —
  parser rejects at the flag byte, `bump_wire.bend:175-184`); enc flag 04
  singleton; enc flag-00 empty hash at L1 (`fail:BadHashLength`).
- Duplicate indices: wire duplicate offset at L0 and at L1
  (`failwire:DuplicateOffset` — parser sorts then rejects non-strict order,
  `bump_wire.bend:263-271,302`); enc duplicate at L1; JSON duplicate at L1
  (W6 covered L0 in each lane).
- Framing: trailing byte (`failwire:Trailing`), truncated final hash
  (`failwire:Truncated`).

Mark: **UNRUN**. Promotion = coordinator freezes the sketch as
`W8-S14.jsonl`, adds the S14 checker, runs §6; any expected-string mismatch
is triaged as a finding (per `generate_s14_sketch.py` header), not edited
to match output without a clause citation.

## 5. E05 — minimal stuck goals (verbatim), assumptions, missing induction

Sources: `E/NOTES.md:125-144`, `E/proposed_proofs.bend:47-101`,
`core-wave-7/P03-P07/NOTES.md:133-149` (same goals, abbreviated there).

### E05(1) BUMP width-3 validate-fold == tree fold — OPEN

Attempted statement (width-3 instance; general form replaces `[a,b,c]`
by a txid list and the two levels by the canonical BUMP builder):

```
{BV.validate_bump(width3_bump(a, b, c)) ==
  Done{BV.ValidateOk{U64.U64{1001, 0}, 2, h2(h2(a, b), h2(c, c))}}}
```
with `h2(x,y) = Hash.hash256(List.append(&2, U32, x, y))`.

Assumptions (premises): `Validated.exactly_32` and `Validated.bytes_ok`
for `a, b, c` — i.e. `count_at_least(32n,x) && rest_is_nil(drop_n(32n,x))`
and every byte `< 256` (`pkgs/primitives/validated.bend:58-118`) — plus
the same two properties for the interior hashes `h2(a,b)`, `h2(c,c)`.
Last reduction step reached: the naive `{==}` proof reduces to the
expected `Done{ValidateOk{…, root}}` **everywhere except the first
leaf-ingestion check**; the root expression already matches the
`Tree.root_seq_of` fold. Minimal stuck goal (verbatim, full form from
`proposed_proofs.bend:63-68`):

```
BV.leaf_level.go([Leaf{1,0,b}, Leaf{2,2,c}, Leaf{3,1,[]}],
  [], [],
  BV.leaf_step.go(BV.leaf_to_node.hash({0,0}, 2, a,
    Bool.and(Bool.and(count_at_least(32n,a),
                     rest_is_nil(drop_n(32n,a))),
             bytes_ok.go(a, True{}))), [], [], True{}))
```
Minimal core subterm: `BV.leaf_to_node.hash({0,0}, 2, a,
Bool.and(Bool.and(count_at_least(32n,a), rest_is_nil(drop_n(32n,a))),
bytes_ok.go(a, True{})))` — the `valid` argument of `leaf_to_node.hash`
(`bump_validate.bend:283-304`) will not reduce to `True{}` on variable `a`.

Missing work / induction, precisely: (i) **congruence, not induction** —
`Bool.and` decomposition/congruence rewrites for the ten variable-hash
checks (`exactly_32`/`bytes_ok` on `a,b,c,h2(a,b),h2(c,c)`) threaded
`leaf_to_node.hash → leaf_step.go → leaf_level.go →
validate_bump.seed_of/onel/shape`, in the `%Equal.sym` style of
`pkgs/merkle/bump_proofs.bend`; no such `exactly_32`-decomposition lemma
exists in the bump namespace today. (ii) **the missing induction** — a
`Hash.hash256` length/byte lemma (`exactly_32(hash256(m))` and
`bytes_ok(hash256(m))` for arbitrary `m`) by structural induction over
the hash output construction; in-tree consumers only take length 32 as a
premise (e.g. `tx_frame_proofs.bend:61`), never prove it for `hash256`.
(iii) For the *general* width form (beyond 3): structural induction on
the txid list / level fuel aligned with `leaf_level.go` and
`validate_bump.onel` recursion. Samples (W6-E04 fixtures) do not discharge
any of this and must not replace the theorem.

### E05(2) merge idempotence — OPEN

Attempted statement (singleton instance; general form
`merge_levels(sort_levels(lv), sort_levels(lv)) == Done{lv}` under
canonical-order + leaf-shape premises — the `merged` premise already
consumed by landed `bsv_plan_bump_merge_self_after_validation`):

```
{BO.merge_leaves([l], [l], Nil{}) == Done{[l]}}   for variable l
```
Assumptions: `l` canonical — flags ∈ {0,1,2} coupled with hash presence
(flag 01 ⇔ empty hash), hash exactly 32 bytes; multi-leaf form adds
strictly-ascending offsets per level (canonical order). Last reduction
step reached: naive `{==}` reduces to the branch-selection goal below
and stops. Minimal stuck goal (verbatim, `proposed_proofs.bend:87-94`):

```
BO.merge_leaves.go([], [l], [], l, U64.cmp_u64(offset_of(l), offset_of(l)),
  EqInfo{eq_flag.go(Cmp.is_eq(U32.cmp(flags,1)),
                    Cmp.is_eq(U32.cmp(flags,1))),
         list_eq(hash,hash,True),
         Cmp.is_eq(U32.cmp(flags,2)),
         Cmp.is_eq(U32.cmp(flags,2))}) == Done{[l]}
```
(`flags`/`hash` above are `flags_of(l)`/`hash_of(l)` in the rendered goal.)

Missing work / induction, precisely, in order:
1. **U64 comparison reflexivity** `U64.cmp_u64(x,x) == EQ{}` — induction
   on `Word(n)` width. Update to E/NOTES ("none exist today"): the
   *pattern* exists in-tree (`word_cmp_refl` in
   `pkgs/primitives/word_proofs.bend:1556`, `header_chain_proofs.bend:172`,
   `beef_proofs.bend:191`; converse direction proved in
   `bump_proofs.bend:158` `u64_cmp_eq_implies_eq`), but
   `bump_ops_proofs.bend` imports only `BumpOps/Validate/BumpWire/U64`
   and has no reflexivity lemma in the bump namespace. Coordinator proof
   work: port the induction into the bump proof module.
2. **`list_eq(xs,xs,True{}) == True{}`** by list induction, with
   `U32.is_eq(h,h)` reflexivity at each step (`bump_ops.bend:54-67`);
   the `exactly_32` premise bounds the induction in the proposal.
3. **3-way flag case split** (flags ∈ {0,1,2}) evaluating
   `eq_flag(f,f)` (`bump_ops.bend:104-120`) — case split, not induction.
4. Multi-leaf: **sortedness preservation** for the merge walk
   (`canonical_order` premise) by induction over `merge_leaves.go` —
   no current lemma provides it.

Neither obligation is weakened by S14; both general theorems stay open
until a coordinator proof job discharges §5(i)–(iv). Do not substitute
the §4 fixtures for them.

## 6. Exact coordinator commands (agent_job forms; serialized)

```bash
# 0. Sketch integrity (light; probe = 120s) — UNRUN marker must stay until step 5
bash scripts/agent_job.sh probe -- python3 -B conformance/core-wave-8/S14/generate_s14_sketch.py --check

# 1. Retained W6-E checker: structural validate, self-test, full compiled run
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/E/check.py --self-test
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/E/check.py --validate
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/E/check.py

# 2. Module checks for modules touched by the landing (this worker touched none;
#    coordinator adds: LAWS.bend, PROOF.bend, plus any new *_proofs helper module)
bash scripts/agent_job.sh job -- bend pkgs/merkle/bump_wire.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/merkle/bump_validate.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/merkle/bump_ops.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/merkle/tree.bend --check-only
bash scripts/agent_job.sh job -- bend conformance/core-wave-6/E/proposed_proofs.bend --check-only
bash scripts/agent_job.sh job -- bend LAWS.bend --check-only
bash scripts/agent_job.sh job -- bend PROOF.bend --check-only
# if a helper module is created, e.g.:
# bash scripts/agent_job.sh job -- bend pkgs/merkle/bump_wire_proofs.bend --check-only

# 3. Proof prefixes — ONE per job, sequential, never concurrent normalizers
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_bump_
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_tree_
# neighbours that must stay green after the landing (one prefix per job):
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_bump_wire_
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_plan_bump_

# 4. Evidence repair after ledger/citation rows are added by coordinator
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py

# 5. S14 fixture promotion (coordinator creates check_s14.py from E/check.py
#    pattern + freezes W8-S14-sketch.jsonl as W8-S14.jsonl, then):
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-8/S14/check_s14.py --self-test
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-8/S14/check_s14.py
```
Law-change summary for the ledger (AGENTS.md §2): **added** (proposed,
pending §6.3): Job-1 ×8, Job-2 ×4; **corrected**: none; **retired**: none;
**moved to fixtures**: none (sketch rows are new vectors). Kernel
`--verdict`: no claim by this worker.
