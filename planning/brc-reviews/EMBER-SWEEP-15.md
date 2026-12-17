# Sweep 15 — parallel BRC-155 implementation and evidence

## Prompt A — send to the lead

Delegate A, B and C concurrently to three workers. The lead owns integration, not a fourth feature. Start from ae16363 or a checked descendant. Record both HEADs and dirty paths. Read AGENTS.md, planning/brc-reviews/EMBER-SWEEP-14.md, conformance/core-wave-14/{REPORT,REGISTER}.md, bd show bsv-av1e.35, the complete pinned ReferenceRepos/BRCs/wallet/0155.md and planning/brc-formalization/reviews/0155.json. Verify the pin against planning/brc-coverage.json. Every worker runs this in WSL from /mnt/e/bendbsv and reports a relevant Bend rule before implementation.

~~~bash
bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'
~~~

Use disposable archives of clean sibling 0c2ba70 with W14 ordered series and verified core package via the W14 replay staging logic. Never edit the sibling. Do not run verify.ps1 or --verdict, push, access live wallets or use network, funds or real keys. No installations. One heavy process at a time, coordinated by lead. Use bash scripts/agent_job.sh job -- with the standard bounded runners, 600s outer fence, no limit overrides. Probes are 120s diagnostics only. Report exact failures. A timeout is never a negative control.

Workers write under conformance/core-wave-15/{A,B,C}/ respectively. Use separate temporary directories and immutable inputs. No worker touches the Git index, Beads, past waves, global inventory or shared law files. Lead owns commits, shared integration, any necessary shared edits and AGENTS.md checks. Before coding agree on stable case IDs, requirement IDs, source paths and a JSONL execution record with lane, case, requirement, surface, expected, actual, exit, tested revision and input hashes. Each worker supplies a command, positive run, exact negative control and a first unmet criterion.

### A — wallet discovery atomicity, sole owner of the new wallet patch

Reproduce the W12 2→3→4→4 trace on W14. Read lines 91–105, distinguish discovery state from external idempotent internalization. Trace seen, everFunded, status, counter and spendable outputs at every durable write. Determine whether an intermediate version publishes discovery state on failure. Do not mislabel a particular transaction count as a protocol MUST.

Implement private candidate plus durable save before adoption for the funded late-deposit path. Aim for a single CAS when both effects are local to one store. Preserve SPV and ownership checks, deduplication, conflict reload/revalidation and unrelated writes. Never keep SQLite exclusion across network waits. Exercise second-address failure, rejected final save, gated reader, process exit before publication, restart without a new network hint where evidence is durable, duplicate delivery and concurrent allocation. If no credit was committed, test redelivery with the original hint. Record actual versions and results for each. Force a premature publication in a test copy and require failure on the correct ID. Preserve the historical W12 test separately if its second-write barrier becomes unreachable. Keep W14 exclusion and killed-owner controls. State alias, mixed-generation and power-loss limits. Deliver patch 0006 and tests against W14, no installed changes.

### B — independent Bend and public export checks

Own R007 allocation and R013 recovery, including public operations 59 and 65. Verify dispatch and exact supported subdomains before constructing cases. Reuse W14 runner patterns in B. Derive expected fields from the pin independently of generated code. Use small synthetic states. Cover empty and existing counters, repeated allocation, metadata preservation, invalid encodings, zero and nonzero recovery ranges including unfunded addresses, refusal without force and forced rebuild. Separate host gap scanning, progress, derivation and chain facts from pure transition inputs. Avoid huge ranges. Label implementation limits and local policy. Mark absent surfaces explicitly.

Run the same expectations through compiled Bend, public JS and an independent C caller with absolute workers. Compare decoded results, typed failures and state preservation. Mutate one expected field per operation per applicable lane and require exact failing IDs. For a real mismatch provide the smallest failing example and a scoped fix for lead integration with required proof and fixture checks. Preserve historical controls. Do not port missing Bend decisions into host code.

### C — executable evidence integrity

Build a reusable validator and tests under C without modifying historical W14 hashes. Baseline command is python -B conformance/core-wave-14/validate_delta.py. On disposable copies of W14 export-delta.json the coordinator observed DELTA_OK for all three independent substitutions below. Require the new checker to reject each for the intended reason.

- tested_source_revision.build = forty zeroes
- append invented-missing-case to entries[0].test_ids
- replace tested_source_revision.core with the first root commit of HEAD

Validate against independently recorded build manifest, applicable tracked source hashes and actual run receipts. Distinguish build, tested source and report revisions. Permit unrelated report commits. Check a dirty source edit, a missing case, wrong requirement mapping, cross-lane swap, duplicate receipt, stale patch, mismatched expected/actual, failed subprocess and inflated counts. An existing commit alone proves no correspondence. Recompute denominators and keep host duties, unsupported cases, stale evidence and unexecuted wallet cases visible. Never promote suite markers to per-case results. Provide a migration example for W14 with absent receipts marked unknown. Develop with synthetic receipts, then validate the lead's actual replay. Keep historic inventory untouched.

### Lead — join and verify

Stage once per test in disposable directories. Replay W13 historical failure separately. Run W14 exclusion, eight wallet suites and full offline sibling test scope on A's candidate. Run W14 export_check.py and B on a single verified build. If consumer inputs change rebuild before accepting results. Reuse W14 native S08/S13 and W10 C/JS commands without --skip-c. Run C on actual outputs and independently alter one receipt. Check the Windows inventory validator against the exact 15 known errors. Keep any other drift explicit.

Deliver conformance/core-wave-15/replay, REPORT.md, REGISTER.md and a machine-readable cohort delta. Separate the patched wallet, installed wallet, pure transitions, compiled consumers and host obligations. Claim no project-wide percentage. Report exact tested hashes and local commits. Append a factual note to bsv-av1e.35. Keep it open while broader criteria remain. If A stalls, integrate verified B and C independently.

## Prompt B — send after submission

Freeze the submitted revisions. No repairs or Bead changes. Repeat on a clean archive. Show the first observable durable write before failure, the exact reader snapshot, retry evidence and any state still published prematurely. What happens when no hint survives? Demonstrate that your regression actually reaches its barrier. Which guarantees depend on single-path cooperating writers?

Show one independent allocation and one recovery expectation from the pin through Bend, C and JS. Which host actions remain absent? Name each mutant, child exit and exact failing ID. Which advertised wallet cases ran individually?

Run the three coordinator substitutions and a dirty consumer-input mutation against the new validator. Could a valid but unrelated build, copied marker or absent receipt increase the score? Show denominators before and after removing a receipt. Report every skipped check, unexplained failure, stale result, remaining limitation and first unmet acceptance criterion. Distinguish self-audit from independent review.
