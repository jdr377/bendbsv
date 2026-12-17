# Sweep 16 — trustworthy results and wallet recovery

## Prompt A — implementation lead

Start at 8fdd612 or a checked descendant. Your responsibility includes repair after self-audit. Preserve a reproducible before/after trail. Read Prompt B now and run it again when asked.

Read AGENTS.md, the W15 contract, report, register, actual driver code, pinned ReferenceRepos/BRCs/wallet/0155.md and planning/brc-formalization/reviews/0155.json. Verify the hash against planning/brc-coverage.json. Record both HEADs and statuses and read bd show bsv-av1e.35. Each worker runs this in WSL from /mnt/e/bendbsv and records a relevant rule.

~~~bash
bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'
~~~

Use the 600s job wrapper with standard bounded runners, defaults unchanged, one heavy process at a time. No verify.ps1, --verdict, pushes, installs, live data, funds or network. Use disposable archives of sibling 0c2ba70 with W15 A/stage.py and patches through 0006. Do not alter the sibling. Keep prior reproductions available. The W15 replay writes tracked receipts, so redirect those outputs into a fresh run directory before replaying. Verify build inputs and use absolute workers. No blind regeneration of evidence.

Three lanes may work concurrently in separate conformance/core-wave-16/{A,B,C}/ directories. Lead owns integration, shared edits, Beads and local commits. If delegation fails, execute A first, then B then C. Finish and validate each working slice. Keep handoffs small. Only the lead edits shared Bend files and runs affected AGENTS.md gates.

### A — prevent false success in evidence collection

Coordinator reproduction on 8fdd612 used a disposable B/receipts.jsonl and redirected only file paths in integration_c_check.py. Original returns EVIDENCE_OK entries=2 receipts=36. Change actual.state.next_index to string "999" on w15-b-b-alloc-existing-bend BEFORE selection. The adapter drops the disagreement, reports 35 and exits 0 with INTEGRATION_C_OK. Existing negative control changes a receipt AFTER selection. Keep both controls.

1. Retain this exact failing baseline. Derive expected IDs from the pinned cohort, corpus and explicit surface applicability before opening results. Never derive the denominator from passing rows. W15 has 14 cases, 12 applicable to pure Bend and 14 each to JS and C. Account for all 40, including each malformed public-boundary case with its independently specified error. Require the exact case/surface set and unchanged denominator under failures.
2. Correct the active validation and integration paths in place. Pass the requested manifest explicitly end to end. Remove the hardcoded .scratch path, retain input hashes and verify them against actual inputs. Bind receipts to tested source, manifest and runner. Separate historical structure checks from strict execution. In strict mode any missing, unexpected, failed, duplicate, stale or mismatched receipt prevents success and yields a nonzero exit with an exact reason. No substring match that accepts UNKNOWN as success. Recompute per-requirement and surface counts. Preserve unknown and inapplicable as distinct.
3. Retain controls for wrong actual before selection, removed first/last row, all receipts removed, entire requirement absent, typed-error mismatch, swapped surfaces, wrong manifest and copied prior-run data. Run the prior 15 tests. Demonstrate a clean-checkout replay without tracked writes. Print counts even on errors. Reuse W15's original sources via a disposable archive for historical reproduction.

### B — BRC-155 R013 recovery beyond the known counter

Map line 71 and related callback and trust clauses through pure Bend, library, op 65 and the staged wallet. Identify the current implementation before writing code. Derive exact examples for counter supplied, zero supplied, counter absent, invalid input and nonempty state. Test discovery of funded indices separated by misses, resetting the consecutive-empty count, stopping exactly at gapLimit and excluding unfunded entries in fallback. Full-range recovery must retain empty entries. Verify next allocation, subsequent discover, duplicate credit, force/refusal and warning/progress behaviour. Use small deterministic synthetic data. Distinguish pin requirements from local choices.

Implement missing deterministic rules in pure Bend first, with appropriate proof/ledger, compiled fixtures and C/JS public tests. Keep indexer, SPV inputs, callbacks and persistence at the host boundary. Never simulate fallback by passing zero as an absent counter. Keep unsupported limits explicit. Deliver any wallet integration as a focused disposable patch and prove it reaches the actual exported decision via a failing negative control. If new ABI work is necessary, agree on dispatch with the lead before editing. Do not broaden into a live wallet release.

### C — challenge the 0006 wallet candidate

Use the unchanged staged W15 series. This lane owns tests, not overlapping runtime edits. Execute the missing sequence of crash before publication, restart with no hint, original hint redelivery and duplicate. Record version, balance, outpoint count, status, seen, counter and range at each step. Require zero credit without evidence and exactly one credit after verified redelivery. Contrast with the pre-0006 durable-credit retry. Test mutation by reference of returned snapshots and supplied state, separately from filesystem aliasing. Test sibling store access through symlink and hardlink names on disposable data and record path/inode effects. Check mixed writer generations separately. Distinguish diverging stores after rename from a lost committed update. Propose and have lead land a scoped repair for any supported-path defect. Keep unsupported deployment assumptions explicit. Process death cannot establish power-loss safety.

### Lead acceptance

Deliver one bounded replay command, exact negative controls, cohort delta, REPORT.md and REGISTER.md. Include actual runnable commands and all dependencies. Verify no tracked evidence changed on replay. Run repaired W15 integration and the affected wallet, native and C/JS checks on the same verified artifacts. Run the Windows inventory validator and compare against the 15 known baseline errors. Separate historical baseline, current execution, patched wallet, installed wallet and field evidence. Commit locally with explicit paths. Append factual evidence to bsv-av1e.35 without closing broader work. Record first unmet criteria and run Prompt B.

## Prompt B — audit, repair and reverify

Stay in this session and use your implementation context. Save the submitted SHA and baseline results first. Preserve that revision as the comparison point. You are authorized and expected to fix achievable omissions and defects within Prompt A's scope, in follow-up local commits. Do not stop at a list of findings.

1. Audit the submission as a skeptical maintainer. Read each acceptance criterion against code, commands, raw results and exact test IDs. Reproduce the most consequential claim from a fresh disposable archive. Identify work described as complete that was only reasoned about, inherited, skipped or tested indirectly.
2. Challenge the evidence before any filtering. Inject next_index=999 into the existing allocation receipt. Remove a whole requirement. Does either still pass or shrink the denominator? Show exits, reasons and counts. Inspect all success markers and hardcoded paths. Check absent-counter recovery, a missed hint after an uncommitted credit and a duplicate after restart. Which tests would still pass if the Bend call vanished?
3. For each missed achievable item, retain a failing regression or concrete before-state, repair the cause, run the same test unchanged, then rerun affected neighbours. Fix incomplete controls, stale reports, unsupported claims and missing receipts too. Complete omitted in-scope work even if the original summary called it a limitation. Never weaken an expectation, drop a case or change a denominator to pass.
4. Repeat the review on the repaired candidate until no achievable in-scope failure remains. Respect the original resource and safety boundaries. On a real blocker, preserve the reproducer, exact failure, attempted alternatives and smallest remaining decision. Continue independent work. Do not turn this into an unbounded retry loop.
5. Rebuild if inputs changed. Replay the final integrated candidate from clean sources, including negative controls. Commit corrections separately and update the register and Bead note to supersede earlier overclaims. Return original and final SHAs, tested artifact hashes, before → fix → after evidence, remaining blockers, and clean status in both repositories. State which results are self-audited. Only the final evidence snapshot is frozen.
