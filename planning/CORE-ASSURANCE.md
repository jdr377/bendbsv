# BendBSV core assurance plan

This is the active work order under [AGENTS.md](../AGENTS.md). Beads records live status.

**Direct assignment.** When the owner asks to implement BRC-N end-to-end, [start with that document](../AGENTS.md#implement-brc-n-end-to-end). The assignment authorizes work on its requirements and necessary dependencies. The queue below governs selection of unassigned work. A named BRC does not release unrelated holds, authorize live operations or start a sweep.

[BRC-42](brc-reviews/0042.md) demonstrates this approach. Bilateral derivation passed independent executable checks, including both public projections and offline signing. Independent review, universal curve proofs and deployment qualification remain separate. Sweep 20 remains paused. The owner must release the [held assignment](brc-reviews/EMBER-SWEEP-20.md) before dispatch.

## Resync checkpoint

[Evidence and offline replay](brc-formalization/README.md#resync-checkpoint) use core 5e45b40 and sibling 0c2ba70. The 15 broken references prompted a semantic review of 30 records. Three more references were masked by a global substring fallback. Read the current JSON evidence before relying on older prose. The installed wallet still fails the affirmative approval control. Staging the same source with 04f4256 clears it.

Local priority order is bsv-av1e.46, bsv-av1e.45, then bsv-j64p.265. The 12 original layer, plan and guidance epics are historical containers with all child issues disposed. Three programme epics remain open for traceability. Desktop, catalogue, recovery and other unfinished streams are deferred. Preserve the individual acceptance gaps. Review the queue with `bd list --status in_progress`, `bd ready --limit 3` and `bd list --status deferred --limit 0`.

Before releasing the pilot, record the precise production signatures and mutation in its Bead. Stop for a decision at either outcome. No automatic follow-on or wallet installation.

## Product and release decision

Keep the primary product a clause-traceable Bend library that independent wallets can consume through stable C and JS interfaces. Maintain the offline verifier as a useful product and regression oracle. Treat the wallet as a downstream acceptance client. Keep the current release at developer preview until the applicable interfaces and deployment profiles have evidence. Avoid a separate host implementation of protocol decisions.

Outside direct assignments, pause new catalogue features and further receipt feature expansion. Continue to address demonstrated correctness defects. A pass through a patch series is a staging result. It cannot establish that a customer can install and use the released package.

## What the evidence says

- The maintainer reported a passing integrated gate on the Sweep 19 sources. The checked-in LAWS and PROOF hashes match the reported prefixes c3cd2127ec57 and cde528c6f114. Of 147 groups, 68 were reused and 79 checked fresh. This establishes acceptance of the checked statements and retained tests. It does not establish completeness against the BRCs.
- The [kernel log](KERNEL-RESULTS.md) ends with a full 135-group run at 95112d5 using 1.6B fuel. The 116/130 result is an earlier checkpoint. The BRC-12 scoped result in the [release review](RELEASE-REVIEW.md) is another revision. Current kernel status remains unqualified. The current [build pins](../scripts/build-manifest.json) are Bend 2.0.41, Clang 18 and Node 22. Leave historical tool versions intact.
- [Sweep 19](../conformance/core-wave-19/REPORT.md) repaired genuine decoder and reply-size defects. The coordinator reran the shared raw corpus against the retained 04f4256 build through JS, direct compiled Bend and C. The C host frames op 69 and forwards bytes. JS also has a GAP1 helper. There are multiple interpretations, but three independent complete GAP1 codecs would overstate the duplication.
- Persistent C workers already exist through [bendbsv_session_open](../adapters/consumer/bendbsv.h) and [host.c](../adapters/consumer/host.c). One-shot calls spawn workers. Five seconds is a default deadline. Distinguish virtual address reservation, resident memory and compile-time peaks. No GPU acceleration or browser production qualification is assumed.
- W11–19 produced useful crash, ordering, retry, identity and malformed-frame controls. The repeated work exposed a planning failure. We treated the exported contract and adoption as successive discoveries, repeatedly stopped at a disposable patch, and let each newly found residual define the next sweep. Require a named consumer, intended property, negative control and exit condition before assigning a workstream.

## Read the statement before the proof

Use these read-only commands. A prefix selects names, not complete BRC coverage.

~~~bash
python3 -B scripts/inventory_laws.py --scope-prefix=
python3 -B scripts/inventory_laws.py --scope-prefix bsv_plan_cat_receive_discovery_gap_
python3 -B scripts/test_inventory_laws.py
~~~

Syntactic audit at dcbc110, for triage only. Direct means the complete proof body is the literal equality witness after stripping comments and whitespace.

| Statement | Direct {==} | Other body | Total |
|---|---:|---:|---:|
| Has a for binder | 322 | 570 | 892 |
| Closed | 2,181 | 4 | 2,185 |

Of the closed statements, 2,104 have the same name and parsed proposition as a closed statement in e199657. This does not compare imported implementation semantics or assign authorship. The imbalance predates recent sweeps. No syntactic self-equalities were flagged by the existing heuristic. Vacuous premises and weak specifications still need review.

- [Stopped ignores any observation](../LAWS.bend#L16137) quantifies over the stop index, hit list and observation. [Its direct proof](../PROOF.bend#L11428) works because the transition reduces to the input for the entire branch.
- [Exact stop](../LAWS.bend#L16157) fixes cursor 2, two prior misses and limit 3. Keep this boundary example. A general obligation would cover every valid scanning state with positive limit and misses below that limit, distinguish the last empty from earlier empties, and show activity resets and unavailable preserves progress. Exact first stop over lists additionally needs a reachable-prefix argument.
- [BRC-42 zero-sum rejection](../LAWS.bend#L11658) is conditional. Review the domain, whether the premise is reachable, and whether the exported call actually invokes the proved path. An implication can be weak even with many binders.

Do not reward proof length or counts. For each priority clause write down the domain, failure consequences and one plausible wrong implementation. Ask whether the theorem excludes it and whether the compiled caller detects it. Keep cheap examples. Move bulk vectors only under the existing gated-fixture and ledger procedure. Never replace a theorem with tests. Keep canonical declarations serialized until profiling shows a reason to change proof grouping. Put reusable lemmas with their pure modules.

## Work order

| Order | Owner | Finish line |
|---|---|---|
| P0.1 | Codec lead, bsv-av1e.46 | One production primitive with reusable proofs, or the smallest reproducible obstruction. [Held pilot](brc-reviews/EMBER-SWEEP-20.md). |
| P0.2 | Wallet integration lead | [Installed offline acceptance](#installed-wallet) under bsv-av1e.45. |
| P1 | Authorization lead | BRC-100 request, approval scope and spend intent preserved through signing. Start from bsv-j64p.265. |
| Review queue | Coordinator | BRC-42/43 key identity, BRC-12 lengths and sighash, then BRC-74/62 proof binding. Reuse prior evidence. File repairs only for demonstrated gaps. |

When a ticket meets its original criteria, close it with evidence. Keep later deployment obligations separate. For example, bsv-av1e.35 covers the BRC-29 validator and shared recovery exports. A wallet installation has a different acceptance test.

### Proof adequacy

Start from the pinned clause or explicitly named local ABI rule. Use the production function and state the domain independently of successful decoding. Prove value roundtrip for representable inputs and byte roundtrip for every accepted complete canonical frame. Cursor reads must preserve arbitrary suffixes. For noncanonical formats specify normalization. U32 alone does not enforce a u16 bound. Keep v2 signatures and use established checked word and cursor lemmas.

In a disposable archive, change one rule at a time. Record the intended property, a distinguishing witness, and which proof group or fixture detects it. Require the unmodified baseline to pass and the mutant to type-check. Count an unrelated failure, timeout or missing tool as inconclusive. A surviving non-equivalent mutant identifies a missing constraint. A fixture-only rejection is executable evidence. Passing a mutation campaign does not prove completeness.

### Installed wallet

With owner authorization, review the staged runtime diff, install a freshly pinned package, and replay receive, duplicate, restart, reorg and spend from a clean sibling checkout without patches. Keep field testing separate. Before profiling, set latency, throughput and RSS budgets for the intended wallet workload. Measure cold C startup, warm session and ESM p50/p95, failures, RSS and address reservation separately. Measure compilation independently. Require a real browser smoke test before claiming support. If a profile misses its budget, withhold that deployment claim and investigate the measured bottleneck.

### Tooling maintenance

The coordinator owns the WSL launch path, replay discipline and evidence checks. Use the existing agent_job.sh doctor and job commands. The next maintenance change should give one cross-shell entry point for a targeted run with explicit input paths, fresh ignored output, exit and marker checks, and no tracked writes. Test it with a clean archive, a stale artifact and a false success marker. Keep independent gate stages intact when extracting shared runner logic. Do not rewrite the full gate as a side project.

For every assignment follow [AGENTS.md](../AGENTS.md). Run Bend in WSL with the pinned tools, one heavy job at a time under the default resource guards and 600s job fence. Check changed modules, proof prefixes, fixtures, controls, ledger and affected evidence. Only the maintainer runs the full gate and kernel verdict. Record the tested source separately from the evidence commit.

## Evidence hygiene from now on

- Version the oracle, inputs, test IDs, negative controls, one command and a compact receipt. Keep raw iterations, build products and logs in a fresh ignored directory. A replay must accept explicit paths or build from a clean checkout without yesterday's scratch tree. Preserve failed counterexamples as minimal fixtures. Prior reports remain historical evidence. Remove old logs only after mapping references and reproducing replacements.
- Derive expected cases before execution. Fail strict runs for missing, stale, duplicate, orphaned, filtered or mismatched results. Store per-surface outcomes, original requirement IDs, pin, manifest and input hashes. An unavailable surface is a gap. Separate missing evidence from failure. Do not calculate project conformance from issue closures.
- The current capability binding check passes. It verifies references. The [formalization inventory](brc-formalization/README.md) began at 9354719 and contains dated reassessments. Validation checks references and selected bindings. Unreviewed rows retain their historical evidence tier. The separate legacy law-evidence snapshot contains 2,827 entries and the old generator has obsolete backend and kernel tables. Its classification diagnostics are tooling debt. Do not overwrite the ledger to suppress them. Repair the tables or retire that report through a reviewed migration, then refresh changed requirement rows using actual replay evidence.
- Use implementation agents for narrowly specified encoders, test cases and independent callers. Reserve human or independent review for clause interpretation, theorem adequacy, trust boundaries and authorization decisions. Self-audit must repair achievable omissions. A separate reviewer must challenge the expected result before closing a high-impact claim.


## Archived material

Git revision `14b84db` retains the original prompts through Sweep 19, preliminary spot checks and superseded run logs. For example, use `git show 14b84db:planning/brc-reviews/EMBER-SWEEP-9.md`. The [formalization generator](brc-formalization/README.md) reproduces the merged views locally from the individual reviews.
