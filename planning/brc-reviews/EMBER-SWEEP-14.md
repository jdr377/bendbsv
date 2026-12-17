# Sweep 14 — protect the writer and measure the exported decisions

## Prompt A — give this section to the implementation lead

Sweep 13 passed ordinary contention tests and still lost an acknowledged update in recovery. Ship a reproducible offline repair and a small requirement-level evidence update. Keep these two deliverables independent. A green JS suite alone cannot satisfy either.

### Start here

Read AGENTS.md and both wallet guidelines if present. Every worker must run the following from WSL in /mnt/e/bendbsv before implementation. Record one relevant guide rule and where you applied it. Node is supplied by the wrapper. Do not install a second copy.

~~~bash
bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'
d=.scratch/wallet11/run.WjEcuSc6
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label historical -- python3 -B conformance/core-wave-13/replay.py "$d/build" "$d/build.json" --audit-lock
~~~

Expect exit 1 AND the exact line "COUNTEREXAMPLE both writers acknowledged version 1, Q update lost". A missing build, exception or timeout does not count. Use a fresh disposable build via adapters/consumer/build.py --out if necessary, retain stdout as build.json and its final JSON line as manifest.json. Verify the hashes and consumer inputs. Read the W13 replay, patches, report and the counterexample. Record both HEADs and git status, bd show bsv-av1e.35 and the current hash of ReferenceRepos/BRCs/wallet/0155.md against planning/brc-coverage.json. Read lines 59–105 and applicable review IDs directly.

No verify.ps1, --verdict, pushes, secrets, network, live wallets or changes to the sibling checkout. Apply the retained W13 series to disposable archives of sibling 0c2ba70 only. Keep historical failures reproducible. One implementation owner for store changes, one independent test owner and one export/evidence worker if available. Serialize heavy jobs, use the 600s job wrapper and standard resource guards without overrides. Reserve 120s probes for diagnostics. Follow AGENTS.md for any Bend edits. Keep storage in the host.

### A — writer exclusion comes first

1. Retain a failing regression on the W13 series. Pause a stale recoverer after reading dead S. Let P acquire, resume stale recovery, admit Q if possible, and resume P. Record acknowledged versions and durable contents. Also force replacement after the last ownership check before rename, and between release check and unlink. No success through missed hooks, unjoined children, empty stderr, timeout or missing refusal. Explain the unexplained W03 exit with child status, signal, stderr and last completed barrier.
2. Pick a design with a clear serialization point for every writer including recovery. Comparing the newly linked inode to the temporary inode addresses only one window. A stale observer must never displace or remove a live successor. Prefer OS-enforced exclusion with lifetime tied to the writer on supported hosts. If safe automated recovery cannot be justified, fail closed on abandoned ownership, document manual offline recovery and mark automatic recovery PARTIAL. No lock breaking by age. Explain unsupported platforms and enforce the boundary.
3. Use deterministic competing processes for initialization, equal-version CAS in both orders, killed owner, two simultaneous recoverers, unknown owner, allocation and delivery racing a credit. Assert exactly one acknowledgement from N, explicit loser reason, version N+1 containing the winner, fresh retry preserving both at N+2. Verify no lost unrelated fields, duplicate IDs or foreign lock removal. For a redesigned lock, adapt barriers to the corresponding decision points and demonstrate a failing control with exclusion disabled. Run the old regression separately against its original target.
4. Keep W12 credit-before-adoption recovery, op 60 and 64 exact negative controls and real reruns. Assert actual invocation before comparing replies. The existing 2→3→4→4 trace demonstrates explicit retry. Do not call it atomic. Leave the single-save redesign for a separate task unless writer exclusion is fully demonstrated.

### B — check what wallet authors actually receive

5. Select the BRC-155 clauses applicable to unsee, prune and deep resurrection from the pinned text. Separate derived local policy. Trace each to the pure transition, law/proof if applicable, compiled fixture, bridge opcode (60/63/64), public JS method, documented C call and wallet effect. Build one shared corpus with independent clause-derived expected bytes or decoded fields, typed errors and unchanged-state assertions. Include positive, duplicate, wrong target or unrelated entry, malformed input, and absent funding or failed ingestion where applicable. Execute via compiled Bend and both public interfaces. Change one expected field per operation and prove each runner rejects that exact case. Agreement alone can hide a shared bug.
6. Retain a machine-readable delta keyed by existing requirement ID under conformance/core-wave-14/. Include pin, source lines, original assessment, evidence tier per surface, exact command, test IDs, actual outcome, tested source revision and input/artifact hashes. Record host assumptions, missing surfaces and unresolved conflicts. Validate uniqueness, IDs against the inventory, hashes and evidence paths. Demonstrate stale-input rejection. Report only this cohort's reviewed/eligible and passing/tested counts per surface. Never infer a verdict from closing a bead. Run planning/brc-formalization/scripts/validate.py and compare exact baseline errors (15 at coordinator intake). Keep unrelated drift visible. Do not overwrite historic judgments to silence validation.

### Acceptance

Ship a retained patch against the ordered W13 series, clean-apply check, bounded one-command replay, register and report in conformance/core-wave-14/. Prove it on a fresh archive. Include all eight W13 suites on the repaired snapshot, full offline sibling test scope and the following independent checks on the same verified build, with no --skip-c.

~~~bash
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label native -- python3 -B conformance/core-wave-11/native_replay.py "$d/build" "$d/manifest.json"
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-10/demo.py --esm "$d/build/js/esm" --manifest "$d/manifest.json"
~~~

These native checks passed at coordinator intake. They do not exercise the new store. Report installed, patched, native and field results separately. Commit scoped files locally, identify tested revision separately from report commit, append factual evidence to the relevant bead and leave broader obligations open. Deliver the writer repair even if the export cohort is partial.

## Prompt B — send separately after submission

Freeze your submission. No repairs, status edits or cherry-picked reruns. Reproduce from a clean archive. Which two operations could still acknowledge the same version? Show the decisive schedule, ownership lifetime and exact point after which no stale actor can replace, write or unlink. Show what fails if exclusion is disabled. Give child exits, durable versions, writer identities and all anomalies including intermittent ones. Distinguish controlled exit from power loss. What happens if recovery itself dies?

For each claimed BRC-155 requirement, show the independent expected result, actual Bend/C/JS results, exact failing mutant IDs and wallet adoption. Which claims rely on host facts? Which checks still pass if a bridge call disappears? Which evidence would be automatically invalidated by changing one source file? Show the stale-input test. Report exact remaining validator errors, all omitted lanes and the first unmet criterion for each partial row. Separate installed code from patches, explicit retry from atomicity and exercised platforms from assumptions. Retract every unsupported claim.
