# Sweep 17 — BRC-155 recovery from real lookup inputs through durable wallet state

## Prompt A — implementation lead

Start from 5cd9093 or a checked descendant. Finish one coherent offline recovery path. The coordinator reproduced a blind spot at 5cd9093. There is also a clause mismatch to adjudicate before accepting wallet integration. Read AGENTS.md, W16 REPORT and REGISTER, bd show bsv-av1e.35, the entire pinned ReferenceRepos/BRCs/wallet/0155.md and planning/brc-formalization/reviews/0155.json. Verify the pin against planning/brc-coverage.json. Record both HEADs and dirty paths. Every worker runs this from /mnt/e/bendbsv in WSL and records a rule applied.

~~~bash
bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'
~~~

Use scripts/agent_job.sh job with the default bounded runners, 600s outer job fence, one heavy job at a time. No verify.ps1, --verdict, installs, network, live wallets, real funds or push. Stage fresh sibling 0c2ba70 archives via conformance/core-wave-15/A/stage.py with --with-0006, then apply the W16 B force patch. Keep sibling untouched. Verify build and manifest inputs. Redirect every receipt to a fresh directory. Rebuild when consumer inputs change.

Parallelize only if workers are available. A owns the oracle and integration tests, B owns Bend and consumer behaviour, C owns the disposable wallet patch. Lead owns shared files, serialized proof and build work, Beads and commits. If sequential, reproduce A, settle B's contract, repair C, finish A. Put new harnesses and evidence in conformance/core-wave-17/. Preserve the old failures.

### A — independently identify the addresses scanned

1. Reproduce the W16 test unchanged at baseline and after replacing the unique indexed call in staged src/runtime/wallet_runtime.mjs from scanAndAbsorb({ address: derived.address, deriv: derived.deriv }) to scanAndAbsorb({ address: 'wrong-address', deriv: derived.deriv }). Coordinator observed exit 0 and W16_B_GAP_WALLET_OK in BOTH runs. The mock in B/w16_b_gap_scan_wallet.mjs uses progress.at(-1) instead of the actual lookup argument.
2. Inspect the actual indexer adapter contract for address versus script hash. Build fixed, independently checked synthetic derivation vectors keyed by the actual lookup input. Never select a response from callbacks, call count or the value under test. Compare ordered lookups, role, index and unique derived destinations. Validate progress separately, including before each lookup and throwing callbacks. Require exact failures for constant destination, index swap and receive/change confusion. Preserve the real rerun.
3. Include a valid offline proof-backed deposit, a hint lacking proof, an unrelated output and a duplicate. Show exactly which entries were recovered and which outputs were credited. Keep discovery hint semantics separate from SPV credit. Verify restart, discover and next allocation against independent expected values.

### B — pinned semantics through pure Bend and exports

Read lines 65–77 and 91–107. Line 71 distinguishes explicit N (all 0..N-1) from absent counter (only funded addresses). W16's wallet fixture supplies hits 0,2,5 but requires active entries 0,1,2,3,4,5. Compare with gap_scan in pkgs/protocols/receive_discovery.bend, recover_full, library.bend, ops 59/65 and registry invariants. Determine whether the wallet advertises BRC-155 recovery or a separate local extension. Document the exact distinction between scan history, derivation bookkeeping, allocation frontier and recovered discovery entries.

Build one distinguishing corpus. Include absent vs explicit zero, sparse 0/2/5 with gap 3 stopping after 8, explicit 6 with the same hits, none funded, forced recovery, and the next unused index. Preserve sparse identities without renumbering or reusing an index. Label any frontier choice unsupported by the text as policy. Check representation, roundtrip and allocation on sparse state before changing a fixture. Implement missing deterministic logic in pure Bend first. If only a full-range operation is exposed, demonstrate the gap and expose a proper Bend decision through the library and public C/JS as needed. Do not pass zero for absent or treat op 65 full-range tests as fallback coverage. Use incremental or bounded scanning without materializing arbitrary counters. Follow all AGENTS.md law, proof, ledger, graph and fixture requirements. Verify exact mutants independently on each applicable surface.

### C — wallet adoption and interrupted restore

Consume B's decision in the staged wallet. Keep IO, clocks, callbacks and trusted proof inputs in the host. Demonstrate that changing or disabling the exported decision changes or refuses adoption. Inspect both role commits and scanAndAbsorb. Inject failure after receive scanning and before change completion, plus a conflicting allocation during force. Compare snapshot, counters, entries, derivation records, seen marks and credits at each boundary. A forced rebuild must not silently discard an allocation committed during its scan. Distinguish idempotent external effects from private discovery state. Repair supported-path defects, preserving W15 single-save and W14 exclusion behaviour. Exercise cases with and without existing metadata, and prove retry without duplicate credit. Deliver an ordered patch on the W16 series and verify a fresh archive.

### Lead acceptance

Retain one bounded replay, separate case IDs and per-surface receipts with fixed denominators, report and register. Validate the new cohort independently of its results. Reject a missing case and a wrong lookup before result selection. Recheck W16 strict controls, all affected staged suites, full offline sibling npm scope and native callers on the verified build. Check the Windows inventory validator against the recorded 15 errors. No false equivalence between a suite marker and case evidence. State actual supported scope, remaining gaps, commands, tested SHAs and artifact hashes. Commit scoped files locally and append evidence to bsv-av1e.35 without closing wider work. Run Prompt B before returning.

## Prompt B — audit, repair and reverify

Save the initial submission SHA. Remain in context, reproduce each decisive claim independently, then repair every achievable omission within scope. Do not stop after describing the problem.

- Change indexed scan destinations while preserving progress. Does the original test pass and the new one fail on the exact intended ID? Which proof-backed deposit survives if the mock never reads progress?
- Show the actual persisted indices for absent versus explicit 6, the next allocation, and which state is visible after restart. Compare directly to line 71. Does downstream validation or allocation assume contiguous entries? Can a bad bridge reply be ignored while the test stays green?
- Fail the second role and race a fresh allocation against force. Which durable writes survive? Show actual version tables, expected host effects, retry and duplicate behaviour.
- Remove a receipt and insert a wrong expectation before selection. Can either increase the score or shrink the denominator? Check for guessed claims, inherited results and untested host duties.

For each defect retain before evidence, fix the cause, rerun the unchanged failing test and neighbours. Repeat until only concrete blockers remain. No weakening controls or hiding unsupported paths. Commit corrections separately, rerun on a clean staged archive, update the report and Bead note, and return original/final revisions, exact outcomes, blockers and both statuses. Only the final evidence snapshot is frozen.
