# Sweep 18 — complete the BRC-155 recovery path through Bend, C, JS and wallet

## Prompt A — implementation lead

Start from bbfb6a9 or a checked descendant. Read AGENTS.md, W17 REPORT, REGISTER, B/SEMANTICS.md, the pinned wallet/0155.md (especially lines 65–107), its review and the sibling guidelines. Verify the hash against planning/brc-coverage.json. Record both HEADs and statuses. Every worker runs the following in WSL from /mnt/e/bendbsv and records one rule applied.

~~~bash
bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'
~~~

Use the job wrapper (600s) and default resource guards. Serialize heavy jobs. No verify.ps1, --verdict, pushes, Beads sync, package installation, network, secrets, live wallets or funds. Follow W17 staging on disposable archives of sibling 0c2ba70 through the final W17 patch. Leave the sibling untouched. Preserve historical reproductions and write new evidence in conformance/core-wave-18/. Use separate run directories and no tracked receipt writes on replay.

Deliver a working public gap decision and demonstrate the wallet uses it. A owns pure Bend and library, B owns adapters and independent callers, C owns the disposable wallet patch and tests. Lead owns shared law/proof files, ledger, builds, joins and commits. Agree on types and wire contract first. Work concurrently on oracles, caller fixtures and staging if available. Otherwise run A → B → C. Do not declare delivery if a required surface is absent.

### A — completion semantics before export

Coordinator observed a distinguishing case on compiled bbfb6a9. Copy the first gap_recover row of W17 B/recovery-corpus.json into three disposable cases. Keep frontier 6, gap_limit 3 and cut funded to lengths 6, 8 and 9. Use the W17 pure runner with the receive_discovery.bend artifact. All three returned recovered with hits 0,2,5. Only length 9 reached three consecutive misses. W17's forced-nonempty success also ends on a hit. A list of hits alone does not attest completion.

Separate a partial collection helper from a final recovery decision. Make incomplete progress distinguishable from completion and refusal. Preserve v2 commitments, document preconditions, and avoid a parallel implementation of the rule. Give hosts a bounded incremental decision or equivalent way to know when to stop without repeatedly rescanning the entire prefix. A partial scan cannot publish final state. Include gap reset, exact stop, trailing hit ignored, empty and zero-limit inputs, nonempty guard, explicit counter zero, frontier policy and sparse index preservation. Never treat transport errors as confirmed empty addresses. Keep funding observations and SPV trust assumptions explicit.

Add small useful quantified laws for transition invariants, e.g. a hit resets progress, terminal state ignores later observations, or a nonterminal state cannot finalize. Preserve clause strength and label local choices. Apply AGENTS.md proof, ledger, graph, module and capability checks. Keep large traces in compiled fixtures. Report any unproved property explicitly.

### B — public C/JS, independent callers

Inspect the opcode registry and actual dispatch. Allocate free space without changing op 65 full-range semantics. Wire the pure decision through library.bend, adapters/consumer/wallet_bridge.bend, the C header and JS runtime/types. Specify domain, bounds, framing, errors and ownership of returned buffers. Reject malformed, oversized and trailing inputs before expensive work. Rebuild fresh artifacts. Verify changed public symbols and worker dispatch. Baseline W17's 23 identical hashes do not establish a new export.

Execute shared, pin-derived expected results through compiled Bend, a standalone C caller using absolute workers, and public JS. Include all three coordinator prefixes, truncation, reset, exact stop, sparse RCV1, explicit full range and next allocation. Reject one altered expectation on each lane on the intended ID. Demonstrate the C/JS operation calls Bend and returns its actual state. Publish a minimal offline caller example that needs no fixture internals.

### C — wallet consumes the result

Replace independent host decisions about stopping and selecting sparse entries with the exported transition. Keep address derivation, network lookup, SPV, warnings, progress, persistence and conflict handling at the appropriate boundaries. Prove the wallet changes behaviour or refuses adoption when the actual bridge decision is altered, disabled or malformed. An op 59 codec refusal does not test recovery dependence. Keep W17 destination controls, no-callback proof-backed deposit, forced allocation race and restart tests. Compare absent versus explicit 6, next allocation and duplicate credit.

Inspect W17 scanAndAbsorb. It returns foundAny for a nonempty indexer response and catches broad exceptions. Distinguish an untrusted hint, spent-only rows, ownership failure, durable credit, unavailable proof, failed persistence and fatal internal errors. Test repeated unusable hints with a finite synthetic source and bounded cancellation. Do not let a failing store masquerade as successful recovery or declare a partial scan complete on budget exhaustion. Document which observations may affect scanning separately from credit. Use actual supported paths and deterministic injections.

### Integration gate

Ship a single bounded replay command, register, report, and stable case receipts. Determine expected IDs and applicability before execution. Reject removed results, switched surfaces, incorrect preselection values and stale artifacts. Include the strict W16 controls and W17 baseline on its original revision where semantics change. Use the final fresh build for affected native, JS and staged wallet checks. Keep inventory drift visible. Give exact tested hashes, positive and negative IDs and clean statuses. Commit only scoped files locally. Do not spend time on Beads remotes. Run Prompt B before returning.

## Prompt B — audit, repair and reverify

Preserve the initial submission SHA. Reproduce from a clean archive and repair achievable gaps while you retain context. For each issue retain a failing before-state, fix its cause, run the unchanged test and rerun affected neighbours. Repeat until only concrete blockers remain.

Show the 6/8/9 prefix decisions on all public surfaces. What prevents an interrupted scan from publishing? Which real wallet test fails if the new Bend call disappears and the W17 JS loop returns? Prove a late hit is never queried after completion. Can a bad indexer keep the scan alive indefinitely or make a failed save look successful? Show durable versions and observed lookup identities. Remove one receipt before comparison and demonstrate the verdict degrades without a smaller denominator.

Inspect generated artifacts and actual caller paths. Separate kernel results, proof groups, executable examples, host duties and unsupported platforms. Record original and final revisions, before → fix → after evidence, remaining limitations and exact rerun commands. Commit follow-up repairs separately. Only freeze the final reviewed evidence.
