# Sweep 13 — Prevent lost wallet updates and prove restart behavior

## Prompt A · kickoff

> Read AGENTS.md and planning/brc-reviews/EMBER-SWEEP-13.md. Execute W01–W08. The coordinator reproduced two successful commits of the same version with one update lost. Fix this in the real wallet storage path, then prove op 60 and op 64 dependence and recovery after a failed adoption. Deliver executable implementation and a fresh replay. A proposal, serial child run or timeout does not count. Report the first failing trace and the first passing repair. Work offline with public synthetic data in disposable directories. No verify.ps1, --verdict, push, live store, credentials, network, funds or broadcast. Commit reviewed slices locally and leave a reproducible handoff.

## Independent intake

At core fa40898, wallet 0c2ba70, verified consumer build 1824326, the coordinator reran the complete retained Sweep 12 replay. Native S08/S13, all seven patched snapshot suites and W10 C/JS controls passed. This supersedes the replay freshness concern only for those checks. The sibling checkout remains unmodified. No npm-wide, field, kernel or multi-device claim follows.

The submitted crash trace is genuine recovery on explicit retry. Version 3 durably holds one 800-satoshi credit and a seen mark with status pruned. Version 4 restores active with no replacement hint. A duplicate leaves version 4 unchanged. This is useful idempotence evidence. A single mutation spanning both durable writes remains unproved. Distinguish external engine internalization from the coupled discovery state in this particular store. The W12 agent retracted full R03/R05/R06/R07 coverage. Keep that correction visible with the original register.

**New blocking counterexample.** The coordinator ran conformance/core-wave-12/check_store_interleaving.py against the committed, unpatched FileCasStore, unchanged by the W11/W12 patches. Two separate Node processes start at version 0. Instrumentation pauses inside _atomicWrite after commitCas checks the version, then calls the original write unchanged. Both writers returned success at version 1. Only writer A remained in the file. Either winner demonstrates the lost update. Only synthetic metadata was at risk. Rename protects a file replacement. It does not serialize the read, version check and replacement together. The submitted spawnSync race demonstrates stale-version detection only.

## Baseline and replay

Read the pinned ReferenceRepos/BRCs/wallet/0155.md lines 59–105, verify its hash against planning/brc-coverage.json and map applicable IDs including R009, R010, R015–R020. Read bd show bsv-av1e.35. Review src/adapters/store_file_cas.mjs, src/runtime/wallet_runtime.mjs, wallet_reconciler.mjs and the three staged patches. Check both HEADs and worktrees. Record the exact deployment and platform scope.

Use WSL from the core root. The existing trusted build on this machine may be reused if the checked inputs match. For a new build use a fresh directory. The first command after setup is a counterexample probe. Expect the specific failure on the original revision. Any other nonzero result, timeout or missing marker is inconclusive.

```bash
bash scripts/agent_job.sh doctor
w=.scratch/wallet11/run.WjEcuSc6
# Optional fresh setup if necessary:
# w=$(mktemp -d .scratch/s13.XXXXXXXX)
# bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out "$w/build" > "$w/build.json"
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label cas-before -- python3 -B conformance/core-wave-12/check_store_interleaving.py "$w/build" "$w/build.json"
# Original only: expect exit 1 and FAIL same-version double success, one update lost.
bash conformance/core-wave-12/replay.sh "$w/build" "$w/build.json"
```

The probe checks the committed sibling, not an uncommitted patch. Its after-check barrier is designed for the original buggy implementation. A correct lock may prevent the second participant reaching that barrier. Keep it as historical reproduction. Build the fixed test with a start barrier **before** entry to the protected region plus deterministic contention while one writer holds ownership. A barrier timeout cannot constitute refusal.

## Required work

One owner for store/runtime integration. Give independent workers the concurrency reproducer and operation controls, in disjoint paths. Coordinator owns shared files, heavy jobs, Beads and commits. Finish W01–03 before expanding functionality. If quota interrupts, resume from the first missing test. Avoid unrelated protocol work.

| ID | Deliverable | Decisive acceptance |
|---|---|---|
| W01 | Reproduce and retain the original counterexample. | Two independent processes, both read N, different candidate metadata. Print both return values, final version, unique markers and child exits. Never use real wallet records. Distinguish stale-version retry from simultaneous admission. |
| W02 | Implement one supported writer model. | Prefer enforceable single durable writer for a local wallet unless a real interprocess transaction primitive is available. Enforce ownership before initialization and every mutation, including markDelivered, counter allocation, internalization and adoption. Avoid advisory conventions callers can bypass. Document supported filesystem, process lifetime and recovery. No stale-lock breaking based on time alone, no in-memory-only mutex for separate processes. |
| W03 | Test contention and process death with bounded independent children. | On a shared version exactly one attempt commits and the other explicitly conflicts or is refused by ownership. Show no success returning for a lost update. Reload, retry correctly and preserve both intended non-conflicting changes. Race initialization, allocation, prune versus deposit, and markDelivered versus a wallet commit. Check duplicate allocation absent, outbox flags durable and process death releases or safely recovers ownership. Test both writer orders without sleeps as proof. |
| W04 | Resolve the discovery transaction boundary. | Read pinned lines 93–95. Use a single durable candidate for locally coupled fields where possible. Otherwise demonstrate explicit, durable recovery before the first affected operation and state remaining gaps. Record versions, balances, seen marks, output count, status, counter, deepScanRange and writer at every barrier. Test failed second address, failed final save, interrupted retry, reader during save, by-reference alias, restart without new hint and duplicate. Distinguish controlled exit before write from torn-write or power-loss claims. |
| W05 | Verify reorg unsee (60) and deep resurrection (64) independently. | Real wallet invocation, positive trace, one altered result, disabled and bypass with explicit exact IDs. For 60, return unchanged bytes for a selected known mark and require refusal with no adoption. For 64, keep 63 genuine, change only the selected funded entry in the decoded reply and run the original funded-success assertion unchanged. It must fail on the intended deep ID, then pass with the real reply. No deliberately broken host needed. Include unrelated entry, unchanged balance and reverified redelivery. |
| W06 | Stage a maintainable wallet implementation. | Use the actual sibling only if authorized. Otherwise apply the W11 test patch, W11 bridge patch, W12 atomicity patch and this implementation to an isolated clean 0c2ba70 snapshot. Deliver a single consolidated, cleanly applicable patch or a reproducible ordered patch series with hashes. Keep the real install untouched. Document how the wallet resolves the correct local core. |
| W07 | One clean replay and an offline operator demonstration. | On the same staged package run the new tests, W12 seven suites, sibling's full offline npm test scope, native S08/S13 and W10 demo. Record artifact hashes, actual exit statuses and IDs. Check a fresh second copy and run the decisive control against it. Show the user a short before/after transcript and one command to reproduce. |
| W08 | Reconcile and close out. | Record every W01–08 disposition, original vs patched SHA, input hashes, tested vs final revisions, first unmet criterion and exact next command. Add one evidence-based note to the relevant Bead. Never close wider BRC-155 work because a store test passes. Distinguish installed, patched, read-only observation and live spending. |

## Constraints

Do not edit the user’s stores, shell profiles or installed dependencies. No network downloads. No secrets in outputs. Preserve earlier evidence. Use scripts/agent_job.sh job (600 s) and run_bounded.py for standalone data and test commands. Probe (120 s) only for cheap diagnostics. Retain all standard resource guards and defaults. One heavy process tree at a time. A process test can use two small coordinated children inside the same bounded job. Treat 123/124/125 as resource, time or descendant failures. Never kill by process name. One narrower diagnostic with a recorded hypothesis, then continue independent work. Follow AGENTS.md for affected module, proof and fixture checks. No changing pinned expectations to obtain green. Keep protocol decisions in pure Bend, host persistence and OS synchronization in the wallet adapter.

Out of scope for this sweep are delivery-source ops 61/62 without a genuine source cursor, implicit force recovery (65), new desktop features, BRC-39 crypto ports, network observation and any live payment. Do not use these to excuse incomplete storage work.

## Prompt B · paste immediately after submission

> Freeze edits. Audit the submission against W01–W08 using actual git diffs, committed sources and captured results. No repairs, regrading, Beads changes or new commits. In disposable storage rerun the shortest decisive contention case and the op 60 and op 64 controls from the submitted patch or commits. Give the exact build and patch identities, exit codes and failure IDs. Report each row VERIFIED, PARTIAL, BLOCKED or NOT RUN. Explain the first unmet obligation and the strongest counterexample to every broad claim.
>
> Show the writer timeline for both processes. Where did the start barrier sit relative to the version check? Did the loser receive a genuine refusal or simply wait, crash or time out? Which same-version write, initialization path or outbox update could still bypass exclusion? Show the state after writer death and retry. State which guarantees hold on one machine and which across devices.
>
> Give before, interrupted, resumed and duplicate versions for credit and discovery state separately. What still needs an explicit scan? Which test would pass if the host ignored the Bend reply? Show that each negative exercised the intended operation and failed an unchanged positive assertion. Identify every stale, skipped, simulated or partial check. Explain what was inherited, implemented, actually executed and actually installed. State exactly why anything remains unfinished and give the smallest next reproducer. Finish with separate offline, installed-wallet, read-only and live-spend verdicts. Do not access a live wallet, run the user gate or initiate any network activity.
