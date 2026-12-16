# Sweep 11 — Integrate receipt discovery into a working wallet

## Prompt A · paste at kickoff

> Read AGENTS.md, this file (planning/brc-reviews/EMBER-SWEEP-11.md), the sibling's applicable contributor instructions and the W10 report with its coordinator correction. Execute I01–I08. Our preceding demo showed the new Bend operations in standalone callers. It did not establish that WalletRuntime uses them. Your primary deliverable is one ordinary wallet workflow that depends on a real generated Bend decision, persists the correct result across a process restart, and detects an intentionally wrong decision. Start by reproducing the baseline. Ship a reviewable implementation, not patch proposals in Markdown. Keep one serialized heavy queue, commit tested slices locally and tell me as soon as the wallet path works. Run offline with synthetic inputs only. No verify.ps1 by any route, --verdict, push, live keys, remote services or broadcast. Reserve time for an independent replay and the post-submission audit below.

## Coordinator's scope decision

**Start offline wallet integration now.** Use the JS reference wallet first. Preserve public C/JS parity as a regression check. A native GUI, BRC-38 portable export, BRC-39 sealing, PeerPay, CHIRP, HTTP 402 and general BUMP proofs are separate work. Do not make those features prerequisites for a receipt trial or infer they are complete. Keep the original T01–T32 register and unresolved Beads intact.

Base inspected at BendBSV 5ed6cb2 and sibling 0c2ba70. Refresh both SHAs and status at intake. W10 changed the consumer and pure Bend. Its sibling checkout was untouched. In the sibling start at src/runtime/wallet_reconciler.mjs (inbound scan, tracked/seen checks, prune and deepScan) and src/runtime/wallet_runtime.mjs (internalizeDeposit, prior output, metadata save). The new receipt APIs are in adapters/consumer/wallet.mjs and wallet.d.ts. Verify semantics in pkgs/protocols/receive_discovery.bend and the pinned BRC-155/29 clauses before wiring. Use bsv-av1e.35 and cite the applicable requirement IDs from planning/brc-formalization.

**Two different claims.** A wallet regression suite passing on a new core is compatibility evidence. A new operation is integrated only if a normal wallet action reaches it and its result changes the outcome under a controlled comparison. An offline peer or fixture never establishes mainnet behavior. W10's S09 spend example and T17 state example ran independently. The JS example simulated a withheld save by recomputing a candidate. Exercise a genuine failed storage operation and reload in this sweep.

## Coordinator reproduction before kickoff

The clean 5ed6cb2 build produced a working C/JS demo. Its original JS mutant printed a failure without invoking receiveDecide. That result was withdrawn. The repaired control runs the same cases and changes only the expected decision. Use the updated demo. It also checks the exact expected cursor and seen outpoint, and runs C on verified staged builds unless explicitly skipped.

The original sibling 0c2ba70 tests fail before reaching the desired scenarios. test_reconciler.mjs:502 submits the parent as its own spending draft. test_recoverable_flow.mjs:408 expects invalid-format instead of the specific address-network-mismatch error already checked by test_address_bend.mjs. The retained planning/brc-reviews/sweep11-wallet-fixtures.patch changes only those tests. It constructs a child spending parent output 0 and preserves rejection of the old draft. Both suites passed with these fixture corrections against the clean Sweep 10 build. The sibling itself remains unchanged. Carry these fixes into the reviewed wallet change separately from new implementation work. Do not double-apply the patch after it lands. Report the unmodified failures even if the corrected run passes.

## Deliverables and assignment

Coordinator owns the runtime transaction boundary, shared edits, heavy job queue, staging and final checks. If delegating, assign one worker the independent input/expected-state cases, one the isolated store and restart tests, and one a read-only review of protocol-to-runtime mapping. Keep one author for each production file. First land the vertical slice. Do not distribute unrelated backlog. If a worker stops, inspect its diff, run its first missing test and resume. No redoing reports.

| ID | Outcome | Acceptance |
|---|---|---|
| I01 | Establish the clean baseline and pinned code paths. | Record both SHAs, build manifest, resolved package hashes, pre-existing dirty files and current call sites. Reproduce the W10 demo and the two sibling suites below. Preserve initial failures. |
| I02 | Choose the smallest valid production boundary. | Prefer receivePrune (63) and receiveDeepResurrect (64) on the existing scanner. Trace RCV1 initialization, index correspondence, metadata, ownership checks, stale and funded inputs, and held state. Pin one normal and one counterexample path. If projection loses information, fix the pure boundary first. |
| I03 | Land real wallet code. | Invoke the public @bendbsv/core/wallet API in the runtime/reconciler reached from the normal wallet entrypoint. Bend decides the transition. The host supplies scan evidence, clock and storage. No second implementation or silently taking the old path after an error. Keep accounts, balances, unspent outputs and tombstones consistent. Handle pre-existing stores explicitly. |
| I04 | Bind state changes to persistence. | Exercise stale funded/unfunded, absent or incomplete scan, successful late deposit, failed internalization and duplicate. Inject a failed save and competing version. Persist cursor/receipt, wallet state and metadata atomically where coupled. Reload in a separate process. Demonstrate no premature seen flag, no lost credit and no double credit on retry. Unsee alone cannot debit a balance. |
| I05 | Prove dependency on Bend. | From the same wallet entrypoint, instrument the real call in a test-only seam. Record operation, count and hashes of nonsecret inputs and result. Change just one returned decision to an alternative valid result in a disposable test process. The expected wallet assertion must fail on the exact ID. Disabling or bypassing the call must also fail. Run the unmodified path again. Do not fake a FAIL line or mutate production code to pass. |
| I06 | Demonstrate recovery and spend offline. | Extend test/test_recoverable_flow.mjs and test/test_reconciler.mjs as appropriate. Show deposit → persist → second process → late rediscovery → duplicate → verified local spend. Derive exact expected values from this scenario. Capture balance, output ID, fee and change. Do not paste S09 numbers unless actually using those inputs. No live broadcast. |
| I07 | Regression and limited expansion. | Run previous wallet checks, new positive and altered runs, targeted S08/S09/S12/S13 and W10 C/JS parity on the same build. Then consider 61–62 only where the source supplies a stable ID, ordered generation and cursor. Never fabricate cursors from scan order. Keep op 65 force recovery separate from ordinary startup. Record unavailable inputs. |
| I08 | Hand over a reproducible implementation. | Provide a single replay command after bounded setup, a human-readable synthetic transcript and machine-readable results. Include two SHAs or a tested sibling patch digest, input/output hashes, test IDs, exact commands, exit codes, actual host obligations, remaining failures and smallest next reproducer. Update Beads only for evidenced scope. |

### Checkout and evidence rules

- Use an isolated snapshot of the sibling's committed source and a newly built local core. Never read personal stores, replace the user's installed package or edit a live profile. If the user has authorized sibling edits and the assigned workspace permits sibling implementation, land reviewed source and test changes in that repo with explicit file staging. Otherwise deliver a retained git-compatible patch in conformance/core-wave-11, apply it to a **second fresh** snapshot of the exact sibling SHA, run it and label the result tested patch only. Do not claim a sibling commit from an isolated copy. No changes to the sibling checkout without authorization.
- Use only public exports in the wallet. Keep network, clock, indexer, proof source and atomic persistence as host inputs. Use deterministic public fixtures and no secrets in logs. A passing mock verifier is insufficient. Separate durable adoption, SPV acceptance and spend authorization. Reserve/sign changes from W10 T07–10 lack new distinguishing tests. Require substituted input, altered fee and post-sign replay checks before any spend-readiness recommendation.
- Use 120 s probe only for known cheap diagnostics. All builds, tests and unknown computations get 600 s job from the start. Use run_bounded.py for direct Python/Node workloads and standard guards for conformance/proofs, all defaults. One heavy job across workers. No raw generators, unbounded data or override flags. Record 123/124/125 and stop that attempt. One smaller diagnostic with a stated hypothesis. Continue independent work. Use explicit staging and commit tested source slices locally. Follow AGENTS.md module checks, proof prefix, ledger, evidence and fixture rules on Bend changes.
- A marker plus nonzero exit is a failure. Validate exact ID sets, expected outcomes and state. Negative controls must traverse the same path with one changed input or expectation. Refuse partial logs, duplicated IDs and unrelated failures. Keep scratch output separate from retained executable checks. Report per capability as shipped in core, called by wallet, tested offline or observed live. Keep contract, vectors, quantified proof and kernel distinct.

## Fast replay from a clean checkout

In WSL from the core root. Stage once into a new directory and reuse that exact package. Record the printed directory in the register. The compatibility checker reads only committed sibling files. A pending diff or an isolated patch needs its own integration run. It rejects mismatched artifacts, missing JS files and changed tracked consumer inputs. Only use a trusted local build manifest.

```bash
set -eu
bash scripts/agent_job.sh doctor
mkdir -p .scratch
work=$(mktemp -d .scratch/wallet11.XXXXXXXX)
echo "$work"
bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out "$work/build" > "$work/build.json"
# At 0c2ba70 the unmodified test failure is expected. Save the report and inspect both exact failures.
rc=0
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label wallet-original -- python3 -B scripts/check_wallet_snapshot.py "$work/build" "$work/build.json" > "$work/original.json" || rc=$?
echo "Original exit $rc"
# Apply only for the original sibling revision, in a temporary copy.
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label wallet-compat -- python3 -B scripts/check_wallet_snapshot.py "$work/build" "$work/build.json" --fixture-patch
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label receive-demo -- python3 -B conformance/core-wave-10/demo.py --esm "$work/build/js/esm" --manifest "$work/build.json"
```

Inspect both report exit and captured stdout. For focused iteration add `--test reconciler` or `--test recoverable_flow` after the two arguments to check_wallet_snapshot.py. Keep the source revision, staged artifacts and wallet snapshot identical through comparison. The broad JS regression command is also available in the sibling package.json. Do not use a stale node_modules installation. Timebox a cold build separately from tests.

## Prompt B · paste immediately after submission

> Stop editing. Audit your own submission as a skeptical maintainer. Read the original I01–I08 requirements, actual git diffs in both repositories and original command outputs. Assume every summary claim is unverified until you can point to evidence. Do not amend, regenerate expected values, update Beads or quietly repair anything during this audit. Re-run the fastest decisive tests against the submitted artifacts in disposable directories. Report missing evidence honestly. No live activity, verify.ps1, --verdict or push.
>
> 1. Give the base, tested and final SHAs for both repositories. Show dirty, untracked and staged files. If only a patch exists, give its hash, the exact application base, and proof it ran on a fresh copy. Which tests used a different or dirty source revision?
> 2. Make eight rows, one per I01–I08, with VERIFIED, PARTIAL, BLOCKED or NOT RUN. Include path and symbol, first unmet criterion, exact command, observed exit, decisive ID and evidence location. Count no partial row as complete. Distinguish code you inherited from code you delivered.
> 3. Trace one user action from the public WalletRuntime entrypoint to the generated export, Bend function and persisted bytes. Which decision still happens in the host? Show exactly where changing the Bend result changed the wallet outcome. Which claimed operation could be removed without breaking your tests?
> 4. Re-run one positive and one decisive negative from the same clean build. Show that the control actually invoked production code, differed in one way and failed only on the intended ID. Inspect controls for unconditional FAIL output, wrong exit handling, mock-only paths, stale artifacts, empty sets and omitted stages. Name every skipped lane.
> 5. Show a failed write, stale writer, fresh-process reload and successful retry with exact balances and cursor/receipt state before and after. Which values came from a fixture, indexer stub or host attestation? What was observed by a real independent wallet or network, if anything?
> 6. Identify the strongest counterexample to your own completion claim. Rank remaining risks. For each incomplete item state why work stopped, when you knew, what you tried, whether the blocker was quota, environment, reasoning, missing inputs or implementation, and give the smallest next command or failing test. Explicitly retract any overstated claim.
> 7. End with separate verdicts for offline integration, disposable read-only field observation, and live spending. State exactly what I can run in under five minutes with the existing artifacts. Never infer mainnet readiness from simulated peers. No score based on commits, law count or fixture volume.

### Coordinator acceptance

Compare the self-audit to the actual diff and independently replay one success and its adverse case. A repeated assertion is not independent evidence. Keep the sweep partial if the runtime can ignore the new decision, the restart reuses process memory, the sample changes expected data to match output, or the patch cannot be applied. A truthful blocker is acceptable. An unexplained pass is not. Field observation is a separate user decision after offline acceptance.
