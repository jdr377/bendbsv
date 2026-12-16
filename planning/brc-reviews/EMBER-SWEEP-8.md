# Ember Sweep 8 — Make the checks reliable and ship receive and recovery operations

## Paste into the coordinator

> Read AGENTS.md and planning/brc-reviews/EMBER-SWEEP-8.md. Execute S01–S18, starting with the doctor and a resume register. Delegate disjoint implementation and test work in small batches. You own the only heavy job queue, shared files, integration, Beads and local commits. Prioritize S01–S05, then S06–S13. Continue independent work past a blocked package. Use bash scripts/agent_job.sh for every probe and job. Never run verify.ps1 directly or indirectly, --verdict or a push. Give me the final tested SHAs, failures and precise remaining obligations.

## Start here

Wave 7 ended at `4d230fe`. Read `conformance/core-wave-7/{REPORT,REGISTER}.md`, the relevant P directories and the matching Wave 6 track. Check current HEAD, status and actual bead notes in each relevant repo. Keep unrelated changes intact. Record both base SHAs. Work from the BendBSV root. The BendBSV checkout owns the work. Use an isolated disposable downstream install for integration. Leave the sibling checkout and its installed packages alone.

From PowerShell run `wsl.exe -e bash scripts/agent_job.sh doctor`. Inside WSL use the commands below. Each invocation sets its own PATH. A bare WSL prompt may still have no node. The doctor checks resolution and Node → Python spawning. Check the pinned Bend toolchain separately per AGENTS.md.

```bash
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh probe -- python3 -B scripts/test_agent_deadline.py
bash scripts/agent_job.sh probe -- python3 -B conformance/core-wave-6/F/check_f.py --self-test
bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py
```

On this WSL account Linux Node 22.23.5 and npm live under `~/.local/share/bendbsv/node-v22.23.5-linux-x64/bin`. There is a local `python` link to Python 3 there for the spend JS checkers. Other machines can supply Linux Node 22, npm and Python 3 under both names on PATH. Reference Linux x64 nodejs.org archive `node-v22.23.5-linux-x64.tar.xz` SHA-256 `cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8`. If missing, report the exact failed tool once and continue independent tasks. No package installations, global aliases, Windows node.exe, Bun substitution or edits to user profiles.

### Work limits for every worker

- Use `bash scripts/agent_job.sh probe -- COMMAND ...` for short diagnostics (120 s) and `bash scripts/agent_job.sh job -- COMMAND ...` for one bounded Linux build, test, proof prefix or suite (600 s total). Keep scripts/run_bounded.py and the normal proof and conformance guards inside, all defaults unchanged. No timeout/RSS/memory overrides. Never launch Windows children under this fence. No unbounded background work. Keep the parent alive through exit. Redirect logs to distinct ignored scratch paths and preserve the actual exit code.
- One heavy command at a time across the team. No parallel proof normalization. At 123 record RESOURCE_LIMIT, 124 TIMEBOXED, 125 leaked descendants, 127 missing command, 130/143 interrupted. Save the command, last completed case and log. No unchanged retry. Allow one narrower diagnostic with a stated hypothesis. Split by independent case or prefix, never by weakening the obligation. If still blocked, move on. Never use the deadline for git commits, Beads writes or durable wallet state.
- One coordinator and up to three available workers. First batch assigns one worker S02–03, one S04–05, one S06–07. Coordinator does S01 and owns execution. Then reassign to receive, recovery and evidence as boundaries clear. Workers submit scoped diffs and exact test invocations. No simultaneous edits of bridge dispatch, headers, exports, LAWS/PROOF, ledgers or shared fixtures. Coordinator lands shared changes one slice at a time. If quota interrupts, resume the first unfinished acceptance check from the register.
- Maintain `conformance/core-wave-8/REGISTER.md` as you go. Each row needs owner, bead, requirement IDs from planning/brc-formalization, pin path/hash and clause, current status, affected paths, acceptance check, commit and next step. Verify actual pin bytes against planning/brc-coverage.json. Read the clause before coding. Preserve MUST/SHOULD/MAY and distinguish local policy. Evidence follows pinned text → pure pkgs → law/proof or compiled case → real consumer → independent caller. No host reimplementation, guessed protocol decisions, synthetic pass receipts or new public ABI numbers without collision checks.

### Baseline and first regression

A clean WSL run on `4d230fe61c0e8e0d149b026cc5d1d8144c8a5495` reached all A–L tracks (1,693 scenarios). F self-test rejected both altered expectations. **Wave 3 execution-only exited 1.** Its three summary failures all trace to **W3-J09-12**. The 143 GREEN register entries describe stored status. Live J09 passed 12/13. J03 passed 17/17 and retains the sole permitted SPEC_CONFLICT status. Preserve that exception exactly.

The evidence validator exited 1 on 163 bindings across three targets. S04 should partition review by target. 139 point to `conformance/fixtures/interface100/fixtures.jsonl`, 22 to `conformance/fixtures/batch-v-main/verify/fixtures.jsonl` and two to `bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp`. Check historical fixture IDs individually even when only unrelated rows changed. Recheck the law's actual premises and conclusion against both citations.

S01 owns the J09 fix before S15. Reproduce from root in WSL. Use the emitted JSON artifact path for ARTIFACT.

```bash
J=conformance/core-sweep-3/J
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact "$J/j_runner.bend"
# Set ARTIFACT from the returned plan before running the driver.
bash scripts/agent_job.sh job -- node "$J/j_driver.mjs" "${ARTIFACT:?set artifact first}" "$J/W3-J09.jsonl"
```

Trace `atomic-inner-trailing` in J/generate_fixtures.py, BRC-95 and the inner BEEF parser through J/j_runner.bend and current typed error mapping. Both outcomes reject the extra zero byte. The expected `Fail:Inner/Trailing` and observed `Fail:Trailing` disagree on error attribution. Determine whether the pin specifies this distinction and whether the public API or later conformance cases constrain it. Cite the decision. Fix the responsible layer, including generator and generated fixture together if the expectation was stale. Never just accept either string. Require 13/13, the neighboring bad-format case, a valid Atomic case and an altered-expectation failure on the intended ID. If unresolved, record a focused blocker and continue.

## Priority 0 — make failures trustworthy

| ID | Deliverable | Acceptance |
|---|---|---|
| S01 | Record doctor, deadline controls, F controls and current evidence baseline. Check the Wave 3 baseline below before scheduling repeats. | Capture first failing command, runtime and exit code. Identify missing tools separately from test failures. No full historical rerun per worker. |
| S02 | Fix conformance/check_core_wave6.py track H (bsv-h1wa.10). Follow H/README.md and driver.mjs. Prepare http402_wave6_runner.bend via scripts/conformance.py once per input hash. Invoke Linux Node with that artifact and each actual H fixture file. | Enumerate H01–H06 and account for each expected case ID exactly once. Reject missing/stale artifact, omitted file and a changed expected field on the right ID. A Python parse error on JS never counts as a negative control. |
| S03 | Separate structural validation, self-test, compiled Bend execution and consumer parity in Wave 6 receipts and Wave 7 summaries. B/E validate, F self-test, C --no-cjs and D Bend-only have limited scope. | Require clean matching revision, content identity, explicit scope, exact success marker, complete ID set and correct exit. Reject substring “ok” in failure text, empty output, stale receipt, one package copied across six, duplicate ID and partial execution. Run checker self-tests. Preserve supported CLI modes and show all independent failures with nonzero aggregate exit. |
| S04 | Triage scripts/check_capability_evidence.py by unique stale target and revision. Compare historical cited bytes with current implementation, statements, proofs and fixture IDs. | Group identical references. Distinguish formatting/relocation from changed semantics or missing evidence. Save a reproducible table with source commits and affected capabilities. Never mass-refresh hashes to green. |
| S05 | Repair verified bindings in planning/capability-evidence.json in reviewed batches, prioritizing wallet, transaction, proof and recovery references. | Re-run affected checks before crediting changed behaviour. Run evidence validator and its self-test when the baseline passes. Report exact remaining delta with owners. A stale baseline cannot authorize new stale refs. |

## Priority 1 — two production paths

Treat Wave 7 proposals as leads. Recheck HEAD before editing. S06–09 share bsv-av1e.35. S10–13 share bsv-av1e.37. Keep downstream policy out of protocol code. Never use real keys, network calls, live storage or mainnet.

| ID | Deliverable | Acceptance |
|---|---|---|
| S06 | Read Wave 6 G, BRC-155 and BRC-29. Trace the production receive state and expose the missing pure transitions through library.bend. | Compiled trace checks initial state, failed ingestion, retry, successful ingest, duplicate and reorg rollback. Assert exact state and credit after every step. Pin the non-Base64 UTF-8 example and wrong peer. |
| S07 | Add the minimum OP_WALLET_RECEIVE_* dispatch in adapters/consumer/wallet_bridge.bend and relevant public ABI, C header, JS types and wrappers. | Bind identity, transaction, outpoint and prior state. Cross-check exact result bytes and typed errors for a valid call, truncated field, wrong context and trailing input. Keep storage external. |
| S08 | Use independent C and JS callers with a disposable store and real generated consumer artifacts. | Simulate failed save before adopt, restart from last durable bytes, retry, duplicate delivery after restart and reorg/reapply. Both callers agree with Bend. Prove the test detects a premature seen marker and a wrong balance via separate altered expectations. |
| S09 | Run G receive → spend using only public outputs. Publish one runnable usage example and state exactly what the host must persist atomically. | Verify expected spendable output and no double credit in this trace. Record any concurrency, durable storage or production wallet gaps separately. |
| S10 | Recheck BRC-140/157 and P13-P14/NOTES.md §P13.5–6 against current recovery and HD modules. Add missing library exposure and check public v2 callers. | Reuse real compiled recovery fixtures. Pin threshold boundary, invalid/duplicate shares, inconsistent sets, entropy widths and tag checks where specified. Document host entropy and normalization duties. |
| S11 | Wire split, reconstruct, entropy recovery and seed derivation through adapters/consumer/bridge.bend. OP_HD 7–11 are proposals. | Confirm no opcode/status collision, exact field order, width, byte order and rejection of malformed lengths. Preserve subop 6. No secrets in logs, receipts or command lines. |
| S12 | Implement matching C entrypoints, JS exports and declarations. Regenerate into disposable output and test both callers with deterministic public test inputs. | Use independently pinned expected bytes, threshold permutations, one fewer share, corrupted share and incorrect tag. Check exact typed outcome and absence of usable secret output on failure. Avoid assuming arbitrary corruption is detectable. |
| S13 | Demonstrate offline split → discard original state → reconstruct → recover → derive one pinned public identity through each public consumer. | Compare with independent expected identity and reject an altered identity. Include host contract and example. Keep BRC-39 encrypted backup, BRC-225 transport and sibling native UI claims separate. |

## Priority 2 — bounded follow-through

| ID | Deliverable | Acceptance |
|---|---|---|
| S14 | bsv-av1e.33. Recheck Wave 6 E odd-tail proposals against BRC-74. Land tractable structural obligations and compiled malformed-tree controls. | One prefix per job. For E05 record minimal stuck goal, assumptions and last reduction if induction remains open. Never replace a general theorem with samples. |
| S15 | bsv-av1e.34. Check the BRC-62 V1 serializer and its boundary with BRC-95/96 against F. Implement the smallest missing pure codec slice with exact bytes. | Distinguish canonical encoding from accepted decoding. Compare independent V1 bytes, roundtrip and truncated cases. Preserve J03 as SPEC_CONFLICT. Do not infer V1 coverage from a V2 self-test. |
| S16 | bsv-j64p.266. Use P09-P12 oracles to test the BRC-38 document and integrity bytes in pure Bend. Add a counting KDF test seam for BRC-39 header rejection if feasible. | Cover reordered fields, escaped text, non-ASCII keys and tampering. State JCS domain limits. Invalid headers must not dispatch a KDF. No improvised Argon2id, NFC approximation, dependency selection or sealer claim. |
| S17 | Rebuild consumer artifacts once from the integrated source. Resolve the P08 stale dependency question in an isolated copy of the sibling at recorded SHA using the fresh package. | Verify resolved package path/hash before test_address_bend and run_all.mjs. Re-run C and JS receive/recovery callers and frame regression. Record any unavailable offline dependencies. Never use cached installed core as proof of fresh integration. |
| S18 | Reconcile results, evidence and Beads on clean commits. | Run the final checks below. Close only complete bead scopes with exact commit and test evidence. Append remaining obligations to open beads. Avoid repeating the Wave 7 C/D closures. |

## Landing rules

1. A real mismatch needs a failing pinned case first, then an in-place Bend fix and a passing rerun. Each positive suite needs a negative control failing on the intended ID and field. A crash, missing dependency or timeout cannot satisfy it. Structural and host-only evidence stay labelled. Full-width crypto and long transcripts belong in compiled fixtures.
2. Follow AGENTS.md on every Bend commit. Run changed module checks, affected proof prefixes and affected suites with controls through the launcher. Serialize LAWS.bend and PROOF.bend edits. Give every law change a ledger row, update citations and run the evidence checker. Preserve v2 compatibility and proof obligations. Hold an unverified slice separately and continue unrelated work. Never weaken checks to unlock a commit.
3. Keep retained tests outside scratch. Use explicit staging, review cached diff and whitespace, commit locally per verified slice. Keep test receipts outside tracked files until the tested source revision is clean. Record exact SHAs and input hashes. If a later commit changes executable inputs, rerun affected checks. Report-only commits identify their tested parent.
4. Re-run changed runner self-tests, validators, graph audit, affected real suites and consumers, then once on a clean integrated tree run `bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave3.py --execution-only`. Require the runner's final success and exact exception set. If timeboxed, retain partial evidence and mark the combined gate incomplete. Keep per-lane results independent.
5. Deliver `conformance/core-wave-8/REPORT.md` and the register. State which APIs a new wallet can call, which host duties remain, which requirements still fail, and a single next command for each blocked lane. Include exact exit codes, contract/vector/general-proof/kernel distinctions, law changes by disposition, bead decisions and clean status. No kernel claim. Only the user runs the full gate.
