# Sweep 12 — Finish the wallet's BRC-155 receive transaction

## Prompt A · paste at kickoff

> Read AGENTS.md and planning/brc-reviews/EMBER-SWEEP-12.md. Execute R01–R08. Sweep 11 delivered a tested integration patch for two receive operations. Your first task is to demonstrate the exact failure window between internalization and receipt adoption, then make interrupted scans recoverable with the correct atomicity. Prove that a funded deep scan actually depends on Bend. Deliver runnable wallet code and independent evidence for each claim. Do not substitute more planning for implementation. Report the first reproduction and the first passing repair. Reserve time for clean replay. Commit verified slices locally. No verify.ps1, --verdict, push, live wallet access, funding, network calls or broadcast.

## Coordinator review

BendBSV submission bbe922f, clean consumer build 1824326, sibling 0c2ba70. Read the existing W11 report and patch in conformance/core-wave-11. Recheck HEAD and both statuses. The runtime changes exist in wallet-receive-bridge.patch, applied after planning/brc-reviews/sweep11-wallet-fixtures.patch. **The actual sibling checkout does not yet ship them.** Preserve provenance. With the current core-only workspace, implement a retained follow-on patch against that exact staged sibling and provide an automated fresh application test. If separately authorized to land in the sibling, commit there and record both SHAs. Keep all existing user installs and profiles untouched.

- Accept offline prune and deep-resurrect execution through the wallet. I04 is partial. The patch calls _internalizeReceiveHint before _commitReceiveReceipts and commits per deep-scan target. A recovery retry showing one credit does not demonstrate unchanged discovery state on a failed mutation.
- I05 is verified for prune only. The submitted mutant, bypass and disabled paths throw on i04-prune-retires-stale before reaching deepScan. A logged op 64 proves invocation, not dependence on its result. The focused positive scan is empty, while the higher-level test covers funding.
- The W11 native failures were invocation errors. host.c requires absolute worker paths. The original receipts contain relative paths. Recompiled S08 and S13 from the same build each failed the first check with relative paths and passed with absolute ones, matching the JS receipt and recovery identity respectively. Keep those controls. No worker-path policy change. This does not cover native wallet integration.
- I07 remains partial. Do not infer all BRC-155 coverage from ops 63/64. 61–62 need an actual stable ordered delivery source. 65 requires explicit recovery. Neither blocks this slice. No live validation or kernel claim.

## Work allocation

Coordinator owns production integration, public dispatch, Beads, shared files and one heavy job queue. Worker A writes R02–03 fault tests. Worker B writes R04 independent oracles and controls. Worker C checks the store contract and implements R05 tests. Coordinator implements R06, integrates tests as they arrive and runs R07–08. If no workers, execute serially. Preserve failing reproducers and exact first failing IDs before editing production.

| ID | Task | Acceptance |
|---|---|---|
| R01 | Verify intake and contracts. | Read bd show bsv-av1e.35 and pinned ReferenceRepos/BRCs/wallet/0155.md lines 59–105 with SHA-256 verified against planning/brc-coverage.json. Map R009/010/015–020 to code and observed tests. Run the baseline below. Record both patch digests, build revision and source status. |
| R02 | Crash after durable credit and before receipt commit. | Use a real synthetic SPV-valid late deposit and disk-backed wallet. Stop a disposable child at a deterministic barrier after the first durable write. Reopen the same store in a second process. Compare wallet outputs, balance, seen set, status, counter and version before, at interruption, after retry and after duplicate. No forged success, no waiting for arbitrary sleeps. |
| R03 | Establish the unit of atomicity. | Two pruned addresses, first funded, second scan fails. Separately fail final save, pause mid-save and read snapshot/counter/deepScanRange, mutate by-reference store values and repeat after restart. Compare state against pinned lines 93–95. Reconcile per-address error behavior with operation-level atomicity and defensive callbacks. Do not assume every external idempotent internalize effect can roll back. |
| R04 | Independently exercise op 64. | Start with a pre-pruned funded entry. Leave op 63 real throughout. Call real 64 before mutating only the selected entry in a valid decoded reply. Show real activation, deliberate wrong result, bypass and disabled outcomes on exact deep-specific IDs, plus unaltered rerun. Check no unrelated flag changed, no host fallback and no fake FAIL. Include unfunded, failed ingestion and already-credited retry. Preserve op 63 controls. |
| R05 | Exercise independent writers and stale evidence. | Coordinate two processes over the actual shared store with a barrier. Race allocation and prune versus a fresh deposit. On conflict, reload and revalidate entry identity, freshness and funding before retiring an entry. Assert no collision, lost metadata or lost credit. If only one durable writer is supported, enforce and test that alternative explicitly. Report unsupported cross-device guarantees. |
| R06 | Land the smallest correct transition. | Prefer one versioned candidate containing locally coupled wallet and discovery state, a single durable save and adoption after success. If internalize is separate, state exactly what survives, prove the discovery-state contract and durable retry behavior and disclose any remaining gap. No partial registry adoption, premature success event, duplicate credit, silent loss, or weakening of ownership/SPV gates. Keep rules in Bend and storage at the host. |
| R07 | Funded and reorg coverage. | Add compiled Bend prune/deep fixtures with matched flags, invalid counts, funded/unfunded and failed/durable ingestion. Trace reorg unsee through the wallet. Where the host still reproduces the supported transition, route it through op 60 with a distinguishing control. Prove balance is unchanged by unsee alone. Redelivery is reverified and credited at most once. Keep any unintegrated op explicit. |
| R08 | Clean replay and disposition. | Include all new checks in a retained single-command runner. Apply patches in order to another clean sibling snapshot. Run real wallet tests, projection, crash and two-process checks, native path regression, S09 and W10 demo. Run affected G/H checks with actual scope. Record clean SHAs, command exits, expected and observed IDs, hashes and remaining blockers. Reconcile Bead clauses individually. No closure from a green wrapper. |

## Fast checks

From core root in WSL. The reviewed cached build on this machine is .scratch/wallet11/run.WjEcuSc6. Reuse only while trusted, present and verified against unchanged consumer inputs. Otherwise create a fresh build separately. Commands below use matching build.json and manifest.json. Reuse the staged core for wallet-only changes.

```bash
set -eu
bash scripts/agent_job.sh doctor
w=.scratch/wallet11/run.WjEcuSc6
# If a fresh build is needed, set w to a new disposable directory first:
# w=$(mktemp -d .scratch/s12.XXXXXXXX)
# bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out "$w/build" > "$w/build.json"
# tail -1 "$w/build.json" > "$w/manifest.json"
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label focused -- python3 -B scripts/check_wallet_snapshot.py "$w/build" "$w/manifest.json" --fixture-patch --integration-patch --test receive_bridge
bash conformance/core-wave-11/replay.sh "$w/build" "$w/build.json"
```

The baseline replay is insufficient for new work until the R08 runner applies and verifies the R06 implementation as well. The focused mode also accepts receive_projection. Check the actual caller and hash the staged files. Keep private key and store data out of reports. Only disposable synthetic inputs. No real user wallet data. Keep original failed receipts.

Use scripts/agent_job.sh job (600 seconds from first attempt) for all computational work. Probe (120 seconds) only for known cheap diagnostics. Put standalone generation and test commands under scripts/run_bounded.py as well. Preserve standard conformance and proof guards. No overrides, concurrent normalization, unbounded lists or detached work. Log exit 123 resource limit, 124 timebox or 125 leaked child, and stop that job. Allow one narrower diagnostic with a changed hypothesis. Follow AGENTS.md for Bend edits, affected proof groups, compiled fixtures and changed law/evidence procedures. Do not rerun the whole corpus for a wallet-only change.

## Prompt B · paste immediately after submission

> Stop edits and audit your submission against R01–R08. Do not repair, recommit, change Beads or regenerate expectations. Give each row VERIFIED, PARTIAL, BLOCKED or NOT RUN with the first unmet criterion, exact source and test paths, input revision, exit and decisive ID. Identify all inherited code, changes present only in patches and any wallet checkout actually modified. Compare the committed diff to the claims.
>
> From a fresh disposable snapshot replay the cheapest funded success and the negative control targeting op 64 alone. Prove that execution reached 64 before failing and that op 63 remained real. Show the actual changed decision, exact failed assertion, unexpected failures and rerun. Which test still passes with the entire call removed? A call count alone is insufficient.
>
> Show the durable state table for the crash between credit and adoption, second-address scan failure, failed final save, mid-save reader and conflicting writer. Which process committed which version? What exactly changed before the error? What recovered without another network hint? Distinguish a replay-safe external credit from atomic discovery state. Name any case simulated only by throwing before a write or using one in-process writer.
>
> Show the exact worker paths and build fingerprints for native runs. Prove negative controls failed for the intended reason. Name every skipped, timed-out, stale, inherited or unexecuted case. Explain the strongest counterexample to each broad claim. State why each shortfall remains and give the smallest next command. Retract unsupported claims. End with separate verdicts for the patched offline wallet, installed sibling, read-only field observation and live spending. No live activity or full gate.
