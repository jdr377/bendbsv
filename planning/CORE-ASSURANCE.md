# BendBSV core assurance plan

Coordinator review of core dcbc110 and sibling 0c2ba70, 18 December 2026. This is a proposed work order, subject to [AGENTS.md](../AGENTS.md). [Next assignment](brc-reviews/EMBER-SWEEP-20.md).

## Product and release decision

Keep the primary product a clause-traceable Bend library that independent wallets can consume through stable C and JS interfaces. Maintain the offline verifier as a useful product and regression oracle. Treat the wallet as a downstream acceptance client. Keep the current release at developer preview until the applicable interfaces and deployment profiles have evidence. Avoid a separate host implementation of protocol decisions.

Pause new catalogue features and further receipt feature expansion. Continue to address demonstrated correctness defects. A pass through a patch series is a staging result. It cannot establish that a customer can install and use the released package.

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

## Order of work and exit conditions

1. **Codec pilot, one bounded assignment.** Extract a pure, proof-visible local ABI codec. Prove or precisely delimit both canonical directions. Use GAP1 as the regression witness and test reuse on another format. Generate repetitive layouts, constants and bindings only where they eliminate a second implementation. Keep independent raw vectors. A proof about a reference codec alone earns no claim for the production decoder.
2. **Real consumer milestone.** Independently of the pilot, prepare a reviewed landing of the staged series in the sibling with the owner's authorization. Consolidate and review the actual runtime diff and dependency pin. Require a fresh package installation, no patch loader, clean offline tests and a restartable receive → duplicate → spend example with the installed package. Preserve the synthetic wallet boundary. No network or spending authorization follows from acceptance. Do not make unrelated BRC work wait for live testing.
3. **Return to high-impact clauses.** First BRC-100 authorization and spend intent from draft to signed transaction, then BRC-42/43 key and invoice identity, then BRC-12 lengths and signing bytes and BRC-74/62 proof-to-transaction binding. Treat these as review targets, not assumed failures. Reuse the existing BRC-12 [suffix](../LAWS.bend#L13279) and [wide](../LAWS.bend#L14293) work. Follow with BRC-38/39 backup and restore. Run each vertical slice against a stable requirement denominator. Publish missing or unsupported surfaces separately.
4. **Measure deployment cost alongside the installed milestone.** On the same seeded offline corpus measure cold C process startup, warm session and ESM latency (median and p95), throughput, peak RSS, virtual size, and failures at documented limits. Separate compile cost. Exercise a browser import and operation in a real browser before claiming support. Set budgets from the target wallet workload. If they fail, keep the oracle and verifier useful and limit supported deployment profiles while addressing the measured bottleneck.
5. **Qualification at a stable candidate.** Recheck changed proof groups and enabled fixtures for each change. Reserve full gate and kernel work for the maintainer. Record exact source, compiler, relevant imports, control outcomes and remaining exclusions. Distinguish execution from kernel acceptance.

## Evidence hygiene from now on

- Version the oracle, inputs, test IDs, negative controls, one command and a compact receipt. Keep raw iterations, build products and logs in a fresh ignored directory. A replay must accept explicit paths or build from a clean checkout without yesterday's scratch tree. Preserve failed counterexamples as minimal fixtures. Prior reports remain historical evidence. Remove old logs only after mapping references and reproducing replacements.
- Derive expected cases before execution. Fail strict runs for missing, stale, duplicate, orphaned, filtered or mismatched results. Store per-surface outcomes, original requirement IDs, pin, manifest and input hashes. An unavailable surface is a gap. Separate missing evidence from failure. Do not calculate project conformance from issue closures.
- The current capability binding check passes. It verifies references. The [formalization inventory](brc-formalization/README.md) is a snapshot from 9354719, with 15 previously reported stale references to re-adjudicate. The separate legacy law-evidence snapshot contains 2,827 entries and the old generator has obsolete backend and kernel tables. Its classification diagnostics are tooling debt. Do not overwrite the ledger to suppress them. Repair the tables or retire that report through a reviewed migration, then refresh changed requirement rows using actual replay evidence.
- Use implementation agents for narrowly specified encoders, test cases and independent callers. Reserve human or independent review for clause interpretation, theorem adequacy, trust boundaries and authorization decisions. Self-audit must repair achievable omissions. A separate reviewer must challenge the expected result before closing a high-impact claim.
