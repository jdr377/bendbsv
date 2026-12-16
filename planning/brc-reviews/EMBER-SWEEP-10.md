# Ember Sweep 10 — Land the pending Bend implementations and exercise the public ABI

## Paste into the coordinator

> Read AGENTS.md and planning/brc-reviews/EMBER-SWEEP-10.md. Execute T01–T32. This is an implementation sweep. Use the existing Wave 9 findings, fixtures and proposed patches as inputs. Delegate actual disjoint edits, land and test small slices continuously, and complete integration and Bead reconciliation even if one lane stalls. Start with T01–02, then prioritize the first callable receive demo (T14–17), T03–06 and T07–10. Keep the machine protected, including all Python and Node generators. One coordinator controls the shared ABI and serial heavy queue. Commit locally. Never run verify.ps1 directly or indirectly, --verdict, a push, network calls or live wallet operations. Leave the sibling checkout untouched.

## Coordinator update after the pre-Sweep 10 user gate

**Finish a callable slice before expanding scope.** W9 registered 36 PARTIAL implementation rows. The four VERIFIED rows were intake, build/sibling tests, gate receipts and reporting. A successful legacy build did not exercise the proposed new API. Keep T01–T32 as the backlog. Use the following order across all three assignment tables.

### Deliver the first demo early

1. After T01–02 give worker A T14–17 (primary delivery), B T03–06 and C T07–10. Limit each worker to one active change at a time. Coordinator immediately lands the receive bridge edits as each focused test becomes available. Hold other bridge work until the demo is runnable or a specific reproducible block is registered. Next start T11–13 then T21–23, T18–20 and T24–29 as capacity permits. Always finish T30–32. If a slice stalls, move to the next independent dependency. No report-only handoff while an authorized implementation step remains.
2. At the first working receive operation ship a single command **from a clean checkout** such as `bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-10/demo.py`. Implement and test that entrypoint. It must run against a fresh compiled package, or verify an explicitly supplied artifact manifest against current inputs. If building plus demonstrating would exceed 600 s, supply a separate bounded setup command. Use a new temporary store each run. No pre-existing user data or sibling installation.
3. Extend the W8 S09 receive_spend_example.mjs scenario using public APIs only. Print a concise human-readable transcript showing amount, available/pending balance, duplicate outcome and reason, process restart, recovered state, spend and final verification. Start with its 7,000 → 4,000 satoshi offline vector. Exercise at least one **new** receive decision, withhold a save, retry, and show no second credit. Reopen the store in another process. Match public C and JS state and include an altered expectation that fails on the correct step. No private keys, seeds, signatures or raw wallet blobs in the transcript.
4. Run it from an independent host. In a disposable copy of the sibling wallet, install only the local artifact, verify its hash and invoke the new operation via the real wallet runtime where possible. If integration requires host edits, keep them as a tested, reviewable example patch in BendBSV against the recorded sibling SHA. Do not edit the original sibling or call the demo a shipped wallet feature. Distinguish a mock store, a real offline wallet process and live network evidence.
5. Put the exact setup and replay commands, expected transcript and observed output at the top of REPORT.md. Report the first demo to the user when it works, then one update per integrated capability with the operation, evidence and unresolved blocker. Explicitly label live field validation **NOT RUN**. Provide a separate proposed field trial with prerequisites, read-only first observation, independent confirmation, stop criteria and expected evidence. No network access, broadcasts, real keys, monetary transfers or live store access by agents.

### How to prevent another hidden regression

Pre-sweep repair commit `ecc3638` is separate from the implementation sweep. The user's full KeepGoing gate at 3b3753c exposed three failing stages. Keep the following targeted tests in the impact map. Targeted reruns passed modules and proof groups 56/57/58/139, identity 46 ordered cases and control, 1,901 receipts-runner cases plus controls and transport, overlay transitions, ordinal provenance and capability evidence. The full gate still belongs to the user.

**Replay the previous public consumer baseline now** from WSL on this host. This uses the cached build from 42dd584, not a Sweep 10 build. Verify wallet.mjs, consumer.mjs and consumer_core.mjs against W9 REPORT.md first. If missing, use a fresh build and record its identity instead. The command uses a temporary disposable test store. The bounded JSON stdout.head contains the transcript. Expect replay refusal, pending 7000, fee 500, verified payment 2500, final pending 4000 and RESULT ok. Substitute mutant-balance for normal to require exit 1 on s09-03-credit.

```bash
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label offline-demo -- node conformance/core-wave-8/S09/receive_spend_example.mjs .scratch/consumer-wave9-final/js/esm "$(mktemp -d)" normal
```

- **Proof extraction.** A standalone helper was bundled under the preceding proof in group 56 and unavailable to group 57. Put helper definitions in imported *_proofs.bend modules. Before landing, run the quick scan below. Investigate any unmatched definition and check the calling prefix plus adjacent affected groups. Confirm generated groups import their helper. Never move a law just to force packing. Do not benchmark standalone LAWS/PROOF.
- **Cross-suite changes.** When changing a parser, error projection, type or policy, search for the previous value, constructor and fixture ID in transitive callers and unrelated suites. Follow both generated outputs and their source generators. Atomic BEEF trailing bytes reached both private funding and document finalization. Distinguish typed inner errors from raw parse errors. BRC-117 requires a signed 20-byte destination. The old signed short destination is a negative. BRC-31 and BRC-52 require explicit revocation evidence. Test a matching unspent observation, spent observation, wrong outpoint and serial-only policy.
- **Reproduction.** Gate progress JSONL identifies a failed stage but may omit the first failing ID. Run the child directly and capture the bounded JSON stdout/stderr, exit and signal. A marker alone is insufficient. For receipts, direct module execution checks only the rows. The whole parent also exercises altered expectations, downstream modules and share transport. Its first failed child can mask other failures. Check all later children after a fix.
- **Speed.** Run just the relevant module first, with its exact entry from check_receipts_and_positions.mjs. Example below uses legacy_auth. Substitute private_overlays, overlay_sessions or certificates with the corresponding module path. For identity use conformance/identity_markets_real_runner.bend and conformance/identity_markets_real_driver.mjs with the identity-markets-real JSONL. Verify the complete ordered ID list and altered names-opns-binding-valid control. Rebuild on changed imports. Recheck affected capability hashes after semantic review. No blanket hash refresh.
- On this machine a disposable Linux-native source snapshot avoids repeated slow WSL /mnt/e file traversal. If used, copy the exact tested revision and necessary edits, verify hashes, retain the same pinned compiler and repo guards, log the actual path, and identify any difference from the checkout. No parallel normalizers or unbounded copies. Run integrated checks from the final clean revision.

```bash
# From WSL root. No output is expected from the scan. Investigate any match.
bash scripts/agent_job.sh probe -- awk '/^def / && $2 !~ /^Laws[.]/ {print NR, $2; bad=1} END {exit bad}' PROOF.bend
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_plan_wallet_brc100_permissions_
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact pkgs/protocols/legacy_auth.bend
# Set ARTIFACT to the artifact path in the returned plan.
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t10-legacy -- node conformance/check_receipts_and_positions.mjs legacy_auth "${ARTIFACT:?set prepared artifact}"
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t10-receipts -- node conformance/check_receipts_and_positions.mjs
```


## Where Wave 9 stopped

Start from current HEAD. Baseline reviewed at `b2b9e0c`, sibling `0c2ba70`. Read `conformance/core-wave-9/REPORT.md` and REGISTER.md. Paths abbreviated W9 below are relative to conformance/core-wave-9. Wave 9 changed production Bend in library.bend, pkgs/protocols/brc38_document.bend and pkgs/wallet/actions100.bend. Its consumer diff was in bendbsv.h. The proposed dispatchers in Markdown are still proposals. Existing caller tests did not exercise those new operations. The Wave 6 F receipt only certified a self-test.

Use current bd show descriptions and acceptance criteria. Each assignment must map to the actual pinned document bytes via planning/brc-coverage.json, section/lines, strength, exceptions and applicable planning/brc-formalization requirement IDs. Preserve the historical inventory. Capture real baseline mismatches before fixes. Test the specific production entry, not only the oracle. A proposed patch, generated vector, typecheck or another findings document alone earns no implementation credit. If already implemented, prove it through the distinguishing public path and skip redundant edits.

## Start safely

From repo root in Linux/WSL. From PowerShell prefix each invocation with `wsl.exe -e`.

```bash
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh probe -- python3 -B scripts/test_agent_deadline.py
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t01-control -- python3 -B -c 'print("bounded-ok")'
```

**One wall clock and one resource guard are both needed.** Wave 9 recorded a raw Python worker materializing over 2^32 entries (~16 GB RSS). A deadline alone cannot prevent it.

- Use probe only for known cheap diagnostics. Use job (600 s from first attempt) for all compilation, proofs, validators, data generation, tests and other potentially expensive work. Retain run_bounded.py, proof_groups.py and conformance.py defaults. No timeout, memory, RSS or swap overrides. For standalone Python/Node/Bend tools without a built-in resource guard use the T01 pattern above. The bounded tool returns a JSON report. Check exit, child status and actual captured marker. For large results write structured outputs to separate disposable files and check complete ID sets. Never accept truncated output as complete evidence.
- Review allocation bounds before execution. Arithmetic edge cases use tiny scalar helpers for n−1/n/n+1, never allocate a list, file, string, buffer, iterable traversal or repeat count proportional to a protocol maximum. Bound Cartesian products before expanding. Stream bounded cases and cap input sizes before constructing payloads. No host Python experiments, raw REPL generators or Windows children. The default RSS watchdog is a backstop, not a target.
- Only coordinator launches heavy jobs, one at a time. A worker sends its actual diff, focused command and expected signal back to that queue. Workers may do lightweight file inspection and edit their owned files. Never run two normalizers. Keep Linux supervisor alive to exit. No detached jobs or killing by name. Record 123 resource stop, 124 timebox, 125 leaked descendant, 127 command missing and interruptions separately. Stop a failed job, preserve logs and last case. One smaller diagnostic with a changed hypothesis, then move on. Never timebox durable writes, commits or Beads updates.
- Check modules and affected proof prefixes and rerun affected compiled suites with altered controls on every Bend-changing commit per AGENTS.md. Use grouped proof checks instead of repeating the monolithic corpus attempts. Keep production pure, library v2 stable, common aliases aligned and mixed line endings intact. Quantified laws require actual proofs and explicit domains. Update ledger, citations, fingerprints and validator per AGENTS.md. Full-width crypto stays in compiled fixtures. No evidence refresh without checking the underlying content.

## Coordination

Create conformance/core-wave-10/REGISTER.md from the tables. For each ID track owner, bead, pinned requirement, scope, exact paths, status, evidence, tested SHA, commit and remaining check. Keep receipts for a clean revision in scratch until tests finish. Retain executable checks in the repo. Explicit staging only. Check cached diff and whitespace. No arbitrary reset or cleanup of user work.

Follow the coordinator update above for scheduling. Coordinator alone edits the shared public files, proof pair, ledger, coverage and cross-module imports. Workers deliver actual modules and focused tests plus small integration diffs for immediate landing. Build once per integrated source revision. Never advertise an unimplemented ID.

### Shared integration contract

| ID | Deliverable | Acceptance |
|---|---|---|
| T01 | Record base and sibling status, validate guards, establish safe executable test pattern. | Run doctor, deadline tests and bounded control above. Also use a deliberate small nonzero exit and confirm propagation. Inspect generators for maximum-sized allocations. Run no stress allocation. |
| T02 | Resolve the **actual proposal collision** before any bridge changes. Coordinate one operation registry plus a retained consistency test. | Check protocol.h, Bend dispatch, worker allowlists, host.c, JS, types and manifests. Preserve existing IDs. Provisional assignments below. A duplicate operation and a mismatched dispatch constant must each fail the check. |

W9 consumer/N21-N23-FINDINGS.md proposes 61–65. W9 peerpay/proposed-consumer-patch.md separately proposes 61–63. Do not paste both. Reserve **61–65** for delivery decide/finish and receipt prune/deep-resurrect/recover in the order confirmed by the receive proposal. Use **66 Pay Ident, 67 CHIRP URI, 68 Wallet Document**. W9 http402/FINDINGS.md proposes **31 HTTP402**. Confirm all are free and reachable on current HEAD, including numeric ranges, before committing. If a slot is reserved choose a free one and update every producer, consumer and test together. Never renumber an existing public operation. Separate operation numbers, suboperations and typed status codes. No advertising unimplemented IDs.

For each new op require a production path from generated public C and JS APIs to the same pure Bend decision. Include a small independent caller in each language, exact positive bytes or structured fields, negative typed outcome, truncation, extra bytes, invalid subop and C output capacity where applicable. Assert no usable output on failure. Include one altered expectation on the intended ID per family. Host code marshals and persists only. No duplicated protocol rules in JS/C.

## T03–13 — actual safety and wire behavior

| ID | Deliverable | Acceptance |
|---|---|---|
| T03 | bsv-av1e.34. Replace the F self-test-only evidence gap. Run W6 F core, cli and retained separately. | Bind track F execution receipts to real IDs, controls, command, input hashes and tested revision. Keep self-test distinct. Missing stage, stale stage and shortened ID set must fail full execution credit. Preserve other track scope. |
| T04 | Same bead. Implement W9 wire/N30-N33-FINDINGS.md count fits and subject-domain checks after reviewing actual serializer entrypoints. | Test V1, V2, Atomic, typed callers and 31/32/33-byte identifiers, last/equal-count BUMP index, malformed records and symbolic count overflow. Preserve reachable AtomicError.Trailing per N30.3. Keep J09 attribution and W3-J03 unchanged. |
| T05 | Same bead. Land txidonly_roundtrip_iff and the tractable wire inverse components. | Cite precise accepted domain. Distinguish encode/decode from decode/re-encode of noncanonical bytes. Prove actual helpers under needed hypotheses. Record which general V1/V2 cases remain. |
| T06 | Same bead. Exercise CLI graph V1 and checked encoding through the public consumer. | Reuse existing graph and Atomic fixtures, include wrong subject and missing ancestor plus exact serialized bytes. Re-run T03 on final source. Decide closure against all acceptance clauses. |
| T07 | bsv-j64p.265. Close the reservation half of W9 spend/N02-N07-FINDINGS.md N04. | Bind reserved outpoints to the parsed transaction actually committed by the reserve/sign path. Avoid a second caller-selected transaction or unrelated hash. Same-value substitution, altered vout, duplicate, omission and extra input must not proceed. Test this independently of the Wave 9 createAction fix. |
| T08 | Same bead. Bind fee and destination facts to the same draft and signed envelope. | Changed reported fee with fixed bytes, changed bytes with fixed report, unknown fee, cap boundary, present versus absent stricter recipient and change substitution. Document trust for prior-output amounts. Prove the tractable present-cap invariant or record an exact unresolved theorem. |
| T09 | Same bead. Wire BRC-214 profile handling into affected production routes per N06. | Derive rule from pinned profile, distinguish supported case, unsupported profile, reserved protocol and valid neighbor. Exercise approval granted/denied and missing asset facts. Preserve existing BRC-213 engine restrictions. No blanket denial. |
| T10 | Same bead. Resolve post-sign replay and rollback ownership per N07. | Drive reserve → durable adoption → authorize → sign → restart → repeat and rollback. Check nonce, expiry, failure-before-adoption and signed terminal state. If single use depends on external serialization, model the explicit host handshake and demonstrate with a disposable store. No autonomous deployment claim. |
| T11 | bsv-j64p.266. Reproduce all eleven W9 BRC-38 differences. Retain an adjudication table by exact case ID. | Run fields/fixtures.jsonl and export/wave9_driver_rows.jsonl via W9 brc38/driver.mjs with freshly prepared brc38_runner.bend. Confirm input counts on HEAD. Record observed and expected fields, cited clause, precedence, chosen layer and linked regression. No blanket expectation refresh. |
| T12 | Same bead. Resolve seven field discrepancies. | §5.4 omission of absent source values does not automatically make every required field optional. Read §5.3 and §7 row requirements together. Test absent, explicit null, wrong shape and valid history/notify/syncMap. For user.userId distinguish required rejection from local BadDocument/WrongType precedence. Fix source oracle and generated cases together where justified. |
| T13 | Same bead. Resolve four export discrepancies. | Distinguish source selection (§6), output canonical ordering (§8), integrity (§9) and import (§10). Test missing and unequal transaction/output userId separately. certificateFields is owner-filtered under §6.2 even when §9 has no equivalent minimum edge. Test sort versus strict acceptance separately. Preserve unresolved ambiguities explicitly, never accept both errors indiscriminately. |

## T14–23 — independent wallets can call the results

| ID | Deliverable | Acceptance |
|---|---|---|
| T14 | bsv-av1e.35. Run N21 distinguishing BRC-29 rows against interface100 and real internalization. | Use W9 consumer/brc29_utf8_oracle.py outputs and independent expected keys. Vary prefix and suffix separately including UTF-8 and non-Base64. Compare payment acceptance and wrong peer. Retain actual compiled cases. |
| T15 | Same bead. Implement delivery decide/finish through consumer operations using existing library transitions. | Cross-check W9 delivery oracle, failed ingestion → retry, duplicate delivery after restart, failed durable write and mismatched event. Separate discovery-source state from receipt state. |
| T16 | Same bead. Implement prune, deep-resurrect and recover via existing Bend decisions. | Test snapshot holes, pruning edge, overlapping range and reorg. Exercise deep-scan range calculation and explicitly identify scanner host port. Preserve 57–60 semantics. |
| T17 | Same bead. Deliver one runnable receive integration example and recheck closure. | A C and JS disposable store each replays allocate → ingest → save/adopt → restart → prune → recover → replay → spend. Compare exact balances, metadata, no double credit, stale write refusal and unsee semantics. State CAS/fsync and proof-monitor obligations. |
| T18 | bsv-j64p.268. Integrate the PeerPay and DID production path after verifying library reachability. | Apply W9 peerpay findings selectively. Key validation must reach the actual curve check. Valid, invalid prefix, x out of field, non-point and malformed identifier. Add missing public entry and ABI. |
| T19 | Same bead. Integrate CHIRP and recheck grant, identifier, MIME and HMAC controls. | Route W9 vectors by actual capability. Run key parsing through reachable paths and execute existing BRC-117/232/56 lanes. Never count independent oracle success as a Bend result. Account for every ID and scope unsupported cases. |
| T20 | Same bead. Bind public identity operations to C/JS parity and evidence. | Re-run the actual B checker in executable mode supported on HEAD. Document per-clause disposition for 125/202/370/167/117/232/56. Keep full-width points in fixtures. Confirm fresh external caller and exact remaining Bead acceptance. |
| T21 | bsv-j64p.266. Implement §6 export selection per W9 brc38/export/FINDINGS.md N17–18. | Pure selection over supplied source with two users. Exact singleton selection, owned rows, linked map tables, proof requests by txid, referenced proofs via both paths, sharing/deduplication, unrelated global exclusion. Detect missing supplied dependencies. A validator alone cannot establish completeness. |
| T22 | Same bead. Implement §10 import plan and public library entrypoints after T11–13/T21. | Preserve IDs where permitted, statuses, tombstones, operational settings and all relationships. Test export → plan → disposable atomic apply → export. Inject late corruption and save failure. No partial adoption or implicit activation. |
| T23 | Same bead. Implement Wallet Document consumer using T02 allocation. | C/JS exercise validate, canonical, typed validation and supported plan operations. Verify exact bytes on nontrivial synthetic data and rejection on foreign-owner mutation. Preserve BRC-39 supplied-key distinction. No Argon2id/NFC/sealing claim or improvised dependency. |

## T24–29 — execute the remaining fixtures and proof work

| ID | Deliverable | Acceptance |
|---|---|---|
| T24 | bsv-av1e.37. Convert W9 recovery/n24_vectors.jsonl into real OP_HD tests. | Split, surplus, malformed, mixed, duplicate and integrity cases. Route helper-only vectors to compiled Bend and explain local caps. Assert no usable secret on typed failures. No real wallet keys in logs. |
| T25 | Same bead. Execute recovery/n25_vectors.jsonl and retained direct negatives in C/JS. | 15/18/21-word import → split → reconstruct → exact mnemonic and independently derived identity. Leading zeros, known width and fallback. Verify negative control. Leave sibling native endpoint scope explicit. |
| T26 | bsv-h1wa.10. Integrate W9 http402/FINDINGS.md staged pure decisions. | Test all stage vectors against Bend. Cover bound challenge/time and actual request, sender, destination, underpayment, overpayment, absent detached signature in base profile, replay, missing chain evidence and failed persistence. Preserve opaque BRC-120 scope. |
| T27 | Same bead. Integrate HTTP402 public dispatch and tests. | Run W9 proposed C and JS cases against actual build after checking operation/status collision. Run H01–06 and altered controls. Demonstrate preflight, verified and settled states with injected host facts. Update planning/requirements/http402.md and relevant evidence. No live payment. |
| T28 | bsv-av1e.33. Land BUMP duplicate/order rejection at true domain. | Compare E checker enumeration against actual E07 and new E08 witnesses. Wire omitted cases once. Prove OPEN-A where tractable and execute neighboring valid shapes. Require altered control fail on exact ID. |
| T29 | Same bead. Land E05 prerequisites and incremental proof progress. | Reuse U64 comparison reflexivity, list equality or hash-shape congruence. Check each affected prefix. Record the exact remaining quantified goal, JSON scope and BUMP consumer boundary. Never substitute a concrete witness for an induction. |

## Close-out

| ID | Deliverable | Acceptance |
|---|---|---|
| T30 | Build from clean integrated source into a fresh scratch target. | Hash generated artifacts, verify new operation manifest and actual dispatch. Run public C/JS tests for every shipped operation, Wave 8 S08/S09/S12/S13 regressions and isolated sibling test_address_bend and run_all against the hash-verified local package. No modifications to installed sibling dependencies or sibling worktree. |
| T31 | Controlled regression run on one clean source SHA. | Graph and evidence validators with controls, changed runners, Wave 6 A–H with explicit F execution and aggregate, Wave 3 execution-only. Preserve exact status exception W3-J03. Record missing lanes independently and continue past failures. No full user gate. |
| T32 | Reconcile all eight parents and publish REPORT.md plus REGISTER.md under conformance/core-wave-10. | Re-read bd show and compare each acceptance item to actual results. Close only satisfied scopes. For partial parents add new evidence once and exact missing checks. No duplicate general notes or invented approvals. Verify status and both repos. |

### Command anchors

Run separately via the queue. Use one F stage per job, substituting cli then retained for core. Reuse valid stage receipts for the same source if T03 enables it. Run A through H individually before aggregation. The example target for build must be unused. Rebuild after changes to consumer inputs. Keep reports tied to the actual tested source SHA.

```bash
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage core
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-9/brc38/brc38_runner.bend
# Set ARTIFACT to the artifact path from that JSON plan. Repeat with export/wave9_driver_rows.jsonl.
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t11-fields -- node conformance/core-wave-9/brc38/driver.mjs "${ARTIFACT:?set prepared artifact}" conformance/core-wave-9/brc38/fields/fixtures.jsonl
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_
bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out .scratch/consumer-sweep10
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t31 -- python3 -B scripts/audit_library_graph.py
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t31 -- python3 -B scripts/check_capability_evidence.py
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t31 -- python3 -B scripts/check_capability_evidence.py --self-test
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --self-test
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track A
# Repeat for B through H.
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --aggregate-only
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave3.py --execution-only
```

Separate **proposed**, **implemented in Bend**, **compiled and exercised**, **available through public C/JS**, and **used by a wallet** for each capability. Include exact failure IDs, host inputs and trust boundaries, proof obligations and ledger dispositions, resource events, timestamps, command exits and one next command per blocked lane. Report contract, vectors, general proof and kernel separately. No kernel credit. Report-only commits identify their tested parent. The user owns the full verification gate.
