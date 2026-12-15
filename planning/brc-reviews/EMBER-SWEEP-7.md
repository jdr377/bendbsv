# Ember wave 7 · Finish Wave 6, then prove wallet recovery by restoring one

## Paste this into the coordinating agent

> Read AGENTS.md, planning/brc-reviews/EMBER-SWEEP-7.md and the referenced Wave 6 contracts. Execute both parts of Wave 7, including integration and final evidence. Begin with the time limits and take ownership of the two known pending law files without discarding them. Delegate isolated batches where available. Start recovery work in parallel with Wave 6 integration. Preserve progress after each bounded slice. Never run verify.ps1 directly, indirectly, via a build or through an agent. Only the user runs it. Never run --verdict or push. No real wallet data, network, broadcast, user secrets or unbounded jobs. Do not stop the entire wave for one blocked package.

**Scope:** eight unfinished Wave 6 Beads, three additional recovery and transport Beads, and a deterministic offline export → import → rebuild → recover demonstration. There are 16 packages below. A package is an assignment with multiple acceptance criteria. Finish the named obligations. Do not chase a fixture count.

## Mandatory work limits

Read this before starting any compiler, build, proof, test, generator or diagnostic. Apply it to every worker. A tool returning a session ID or a polling timeout does **not** stop its child.

- Use [agent_deadline.py](../../scripts/agent_deadline.py) **inside Linux/WSL** as the outer supervisor. `probe` stops at 120 seconds and `job` at 600 seconds wall time. These are per invocations, including setup and children. Start a separate invocation per small work unit. Use a foreground command with no background processes. The outer supervisor leaves the repository's own memory, swap, stack and time safeguards in place. Never pass overrides for those limits.
- Use `probe` for an unfamiliar single closed theorem or reduction. Use `job` for a changed module, one proof prefix, one artifact, one suite or a small track. Do not put an entire sweep in a shell loop behind a single watchdog. A script that spawns multiple steps needs a bounded per-step interface or a small enough chunk. Do not chain multiple watchdogs to extend a single computation.
- For Linux work on Windows start WSL first, then the supervisor, then the command. Use the pinned distro and tools. Never assume terminating wsl.exe on Windows ends a WSL process. The helper supervises Linux descendants including detached sessions. It does not own Windows processes, remote jobs or unrelated services. Never launch Windows executables through that supervisor. Keep its parent alive until it reports the exit status. Do not use a pipe to head, Select-Object or tee that loses the true exit status.
- For genuinely Windows-native tests use an executor with a verified whole-process-tree deadline of at most ten minutes, with no WSL children. If unavailable, isolate compilation in WSL first, use an equivalent bounded Linux command if supported, or mark the native check BLOCKED. Never substitute Bun for required Node without evidence. Do not trust a foreground wait timeout that leaves work running. No unattended exceptions.
- At exit 124 record **TIMEBOXED**, not a failed theorem. At 123 record resource guard, at 125 investigate leftover descendants, and at 130/143 record interruption. An actual nonzero tool result, wrong IDs or a missing marker fails the check. Preserve its log. Stop the affected job. No repeated attempts against unchanged inputs. One smaller diagnostic is allowed only with a new hypothesis and a recorded change in scope. Otherwise move to an independent package. Never kill by process name.
- Do not run two proof normalizers concurrently. Never use the watchdog for git commits, Beads updates or operations on non-disposable data. A deadline can interrupt writes, so isolate scratch artifacts and discard incomplete reports. One coordinator owns the expensive job queue, including compilation. Use other workers for clause mapping, fixtures, local code and review. Do not allow an idle agent to poll forever. Use the scheduled time limit, collect the exit code and advance the register. No resource-limit or approval bypasses.

### Example commands from the checkout root in WSL

```bash
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
python3 -B scripts/test_agent_deadline.py
python3 -B scripts/agent_deadline.py job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6b_
python3 -B scripts/agent_deadline.py job -- python3 -B scripts/run_bounded.py --label w7-module -- bend pkgs/protocols/recovery.bend --check-only
python3 -B scripts/agent_deadline.py job -- python3 -B conformance/check_core_wave3.py --validate
```

Run the proof command **only after P01–P02**. A prefix runs its containing groups, so an unrelated expensive neighbour can stall it. For an isolated hypothesis, use the same run_bounded invocation with `probe` and a disposable, inspected single-theorem file instead of the module. The supervisor is a time fence, not a replacement for run_bounded. Capture each exit code immediately and check the tool's actual success marker or report. An outer shell timeout must leave enough time for cleanup. A full run by the user remains independent of this agent-only policy.

## Starting state and ownership

At intake the implementation baseline was BendBSV `3df4648` and sibling `0c2ba70`. Use the current HEAD containing this handoff. Verify both statuses. Main has **seven candidate B laws** in LAWS.bend and corresponding proofs in PROOF.bend, uncommitted at handoff. The original diff was 45 and 21 added lines respectively. Inspect the actual diff first. At intake git diff --check flagged CRLF trailing whitespace in added lines. Normalize only the changed lines before staging those candidates and verify that all unrelated bytes are preserved. Preserve any unrelated changes. No reset, clean, blanket stash, broad add or bulk worktree removal. Existing w6-a through w6-h and sibling worktrees may contain useful work. Check status and ancestry. Do not reuse dirty directories or remove them. New workers branch from the coordinator’s recorded revision. Workers do not share an index.

Record one row per package in `conformance/core-wave-7/` with ID, owner, starting SHA, dependencies, precise pin hash and lines, audit IDs, frozen expectations, production symbol, test invocation, current verdict, elapsed time, last completed commit and next independent action. Keep separate worker files. Distinguish PASS, RED, TIMEBOXED, BLOCKED, HOST_ONLY and SPEC_CONFLICT. Never carry a pass from an earlier tree without a matching dependency fingerprint. Preserve the independent tests and report which cases already existed.

**Worker prompt:** Own only the assigned package(s) from EMBER-SWEEP-7.md. Apply both deadline modes exactly. Freeze the disputed boundary before changing production code. No edit to shared law files, ledgers, library exports, common manifests or another worker's files. Return proposed shared changes to the integrator. Commit only your scoped files locally. After a stopped job, record the command, evidence and limitation and proceed to the next independent item. No delegation, push, verify.ps1 or --verdict.

Suggested lanes: coordinator P01–P03, runner owner P04, exposure owners P05–P08, recovery owners P09–P14, integration owners P15–P16. Limit parallelism to actual worktree and compute capacity. Assign paths, not just labels. Only one writer per bridge, wallet runtime or shared codec.

## Part I · Finish the prior work without repeating it

Use [Wave 6](EMBER-SWEEP-6.md) for the 48 original acceptance packages. Confirm existing commits on the combined tree. Do not regenerate working code wholesale. Use [the gate procedure](CORE-GATES.md), [law ledger](../LEGACY-LAW-SCOPE.md) and the [audit](../brc-formalization/REQUIREMENTS.jsonl).

### P01 · Coordinator decision on expensive closed examples

**Approved disposition: MOVE-TO-FIXTURE** under AGENTS.md §3.3–3.4, subject to exact parity and gate reachability below. These four items are closed examples that now traverse full curve decompression. They are not quantified invariants. Do not replace the curve check with prefix validation, change the decoder, use a toy key or substitute a weaker result. Do not rerun their old reductions.

| Closed law suffix after bsv_plan_cat_ | Diagnostic evidence | Candidate retained fixture |
|---|---|---|
| pay_identifiers_peerpay_canonical | Wave 6 120 s cutoff | pay-identifiers / peerpay-canonical |
| pay_identifiers_peerpay_zero_unspecified | Wave 6 120 s cutoff | pay-identifiers / peerpay-sats-zero |
| identity_discovery_did_key_ok | Wave 6 120 s cutoff | identity-discovery / brc202-did-key-generator-ok |
| inscriptions_grant_case_b_fixture | Independent rerun, matching statement, exit 124 at 120.4 s | inscriptions / insc-grant-case-b-ok |

1. Extract the exact arguments and expected outputs from the original statements before editing. Verify the typed input, caller and result in each retained compiled runner. Decode the DID fixture's hex argument before comparison. Check that each suite is in the normal verification path by source inspection only.
2. **The current grant case is insufficient on its own.** [grant_result_tag](../../conformance/inscriptions_contract_runner.bend) accepts Done with any returned value. The law requires Done of the exact Grant. Compare every field of the returned value to an independently fixed expected grant. Include a one-field mismatch control that would still produce Done. Require failure for that specific mismatch. Do not confuse matching the tag with matching the payload.
3. Run the affected compiled suites independently with the stock harness, exact IDs, input hashes and altered expectation controls. Only after equivalent or stronger coverage is executed, migrate each eligible closed statement and its paired proof. If any parity check fails, leave that pair intact and report it. Keep every quantified obligation intact. Do not reintroduce the 11 discarded full-curve candidates.
4. Write a separate ledger row for every move with precise fixture and runner links. Replace affected capability references with honest evidence scope. Recompute only changed fingerprints. Do not let a vector promote a general guarantee. Use ALLOW_LAW_UPGRADE=1 only for the reviewed law commit in accordance with AGENTS.md.

### P02 · Reconcile pending B work and group 70

Review the seven uncommitted `bsv_w6b_` cases (three CHIRP, two destination length, two BRC-56). Check their pin and strength, ledger, proof pairing and cost. Verify the relevant namespaces separately, including `bsv_plan_cat_pay_identifiers_`, `bsv_plan_cat_identity_discovery_`, `bsv_plan_cat_inscriptions_` and `bsv_w6b_`. Group numbers shift. Select by prefix and inspect the regenerated group mapping. Run the B track checker and retained neighbouring regressions. No new unbounded bisection. Commit the scoped changes with the user's pending work preserved. If a candidate is still too expensive, retain the issue and exact witness. A cutoff is not grounds for removing a genuine theorem.

### P03 · Integrate outstanding proofs

Compare actual HEAD against the proposals in [C](../../conformance/core-wave-6/C/proposed_laws.md), [D](../../conformance/core-wave-6/D/integrator_notes.md), [E](../../conformance/core-wave-6/E/NOTES.md), G and [H](../../conformance/core-wave-6/H/proposed-docs.md). Land tractable, independently justified structural laws and module helpers. Use existing A/F corrections. Do not duplicate them. Keep radix induction and E05 odd-tail/merge goals explicitly open if unresolved. For w3-i12-15 compare the pinned domain, old expected rejection, new exact U64 JSON output and parse-back result. Permit a corrected expectation only when input and both outcomes are independently documented. Include neighbouring carry, max and malformed cases.

### P04 · Deliver the missing Wave 6 runner

Build `conformance/check_core_wave6.py` with --validate, --self-test, --track A through H, individual package selection and aggregate execution. Register all 48 original packages explicitly. Start from A/check_wave6_a.py, B/check_wave6_b.py, C/check.py, D/check.py, E/check.py, F/check_f.py, G/check.py and H/README.md plus H/driver.mjs. Inspect each actual argument contract. Do not treat checkers that only validate source tables as compiled tests.

Support resumable, bounded batches. Split preparation, execution and aggregation. Use parent deadlines per child job, exact stage results and stale-input rejection. An aggregate command must be able to validate a complete set of matching receipts without relaunching a monolithic run. Bind source, pin, oracle, compiler and artifact digests, command, clean revision and per-case output. Include self-tests for changed expected bytes, stale receipt, killed compiler, unchanged IDs with different inputs, missing suite, duplicate ID, altered state, wrong exit, missing marker, timeout 124 and omitted negative control. Never treat a prior failure or incomplete receipt set as success. Keep strict J03 conflict semantics.

### P05 · Production exposure for B/C/D

Verify the public module graph and the actual public entry points. Expose B's corrected parsers, the BRC-12 frame codec and BRC-16 address conversion on the intended library surface. Add C's missing production consumer operation with C declarations, JS and TypeScript types, checked lengths, exact versus stream consumption and explicit errors. Reuse D's existing bridge subops. Track-local parity alone does not count. Build a caller outside the implementation runner, use the generated archive and JS output, and compare raw bytes, malformed neighbours and typed failures. Do not fork protocol logic into adapters.

### P06 · Actual receipt state transitions

Finish G05 library and consumer exposure for [BRC-155](../../ReferenceRepos/BRCs/wallet/0155.md). Use real adoption, unsee, allocation, pruning, recovery and retry transitions. Run the existing synthetic receive → spend corpus through the production interfaces, including failed save, failed ingestion, retry, reorg, wrong peer and a real non-Base64 BRC-29 text example. No double credit, invented metadata or synthetic success on missing dependencies.

### P07 · Signer and payment integration review

Independently audit A's new event nonce and method binding, absence of approval provider, freeze between authorization and signing, replay after grant replacement, partial destination-cap coverage and unavailable durable state. Distinguish the independent offline caller from deployment. Recheck F's V1/Atomic and exact serialization boundaries and H's raw-time versus Base64(time), replay/freshness and base BRC-166 signature rules. Preserve original failures. Recheck G and H consumers against real typed inputs. Do not enable unattended signing or live payments.

### P08 · Combined builds, evidence and intermediate checkpoint

Integrate the candidate laws and run capability evidence, review queue and library graph validation. Remap shifted links with exact symbol checks. Build the production consumers once per merged dependency revision, in bounded steps. Use a fresh isolated sibling installation to rerun test_address_bend, run_all.mjs, history, outputs and native consumers. Determine whether the old stale-core failure survives a fresh install. Keep the user's install untouched. Record what passed, what remains unsupported and what still requires a real caller. Make a clean integration checkpoint before judging the new recovery work.

## Part II · Recovery and portability

Three additional Beads: `bsv-j64p.266`, `bsv-av1e.37`, `bsv-h1wa.6`. Read live Bead descriptions, [pinned hashes](../brc-coverage.json) and [the earlier recovery checks](recovery/check.py). Confirm current implementation before opening new work. Never conflate a wallet data export with a backup of private keys. The pinned documents define different artifacts with different recovery guarantees.

### P09 · bsv-j64p.266 · BRC-38 canonical document

Read [BRC-38 §§1–5 and 7](../../ReferenceRepos/BRCs/outpoints/0038.md) and [outpoint_metadata.bend](../../pkgs/protocols/outpoint_metadata.bend). Trace every required top-level field and row type. Build a minimal synthetic valid document and a richer interconnected document using independent expected UTF-8 bytes. Define the accepted domain, JCS ordering, escaping, duplicate-key rejection, exact value encodings and unknown-field policy from the pin. Exercise ordinary and non-ASCII key ordering, malformed Unicode, whitespace, large amounts and binary text. Preserve exact integers and avoid floating-point round trips. A sorted dictionary from one host is insufficient evidence of canonicalization. Use existing pure primitives where possible. Give unsupported domains an explicit error.

### P10 · bsv-j64p.266 · Export closure and import integrity

Read §§6 and 8–11. Implement deterministic ordering and cross-row relationship checks. Independently challenge missing dependencies, duplicate identities, inconsistent foreign references, excluded secrets, order changes and equivalent source permutations. Confirm that a rejected import leaves prior state unchanged. Compare canonical bytes after export → import → export. Separate a complete portable document from partial metadata synchronization. Capture exactly which wallet data is recoverable and where additional key material is needed. Avoid test-only mappers that sidestep the production schema.

### P11 · bsv-j64p.266 · BRC-39 password and header contract

Read [BRC-39 §§3–6, 9 and 11](../../ReferenceRepos/BRCs/outpoints/0039.md), particularly BRC-0039-R005/R006. Encode NFC followed by UTF-8 only. Check canonically equivalent passwords, non-equivalent whitespace, case preservation and invalid Unicode. Validate the full binary header and all KDF bounds before expensive allocation. Test each reserved field, byte order, exact length, truncation, unsupported version and contradictory KDF settings. Include a counting test dependency showing malformed headers never invoke the KDF. Validate costs with tiny header-only cases. Do not run expensive primitives at a claimed hostile cost.

Use the real pinned Argon2id and AES-256-GCM profiles for positive evidence. Reuse reviewed implementations or explicit, audited dependency ports. Distinguish deterministic cryptographic operations from host entropy and storage. Do not invent crypto, truncate a nonce for a convenient API, substitute a weaker KDF or call a missing backend available. If an operation is supplied by a port, test the port boundary and its real implementation separately and state what Bend actually verifies. Leave pure-language coverage open where the protocol is still implemented elsewhere.

### P12 · bsv-j64p.266 · BRC-39 authenticated round trip

Use §§7–8 and 14. First replay the published test vectors independently. Feed P09/P10 canonical bytes through the real export and import paths. Supply independent 32-byte salt and nonce only from the entropy interface. Deterministic test inputs are fixtures only. Check exact header bytes, ciphertext and tag, wrong password, changed salt, tampered ciphertext, tag corruption and malformed authenticated plaintext. A failed import must not expose partial plaintext or mutate the destination store. Distinguish authentication failure from unavailable support. Use one bounded operation per expensive vector. Do not run memory-hard work in parallel. No KDF or full AES reduction in laws.

### P13 · bsv-av1e.37 · Threshold shares and mnemonic recovery

Read [BRC-140](../../ReferenceRepos/BRCs/key-derivation/0140.md), [BRC-157](../../ReferenceRepos/BRCs/key-derivation/0157.md) and [recovery.bend](../../pkgs/protocols/recovery.bend). Reuse the implemented split/reconstruct and recover functions. Expose missing public library and generated C/JS operations. Exercise a small complete threshold matrix including reordered subsets, repeated indices, insufficient shares, incompatible sets, malformed encoding and wrong length. Do not promise tamper detection beyond what the format authenticates. Compare reconstructed entropy, mnemonic checksum, profile and root identity against independent vectors. Include published shorter-import rules. Test external callers in both languages and the sibling native recovery path where supported. Do not log secret bytes or persist recoverable material in tracked files beyond published or synthetic test vectors.

### P14 · bsv-h1wa.6 · BRC-225 TKQR1

Read [BRC-225](../../ReferenceRepos/BRCs/peer-to-peer/0225.md) and [airgap.bend](../../pkgs/protocols/airgap.bend). Reproduce the reported embedded-zero bug before repair. Distinguish canonical token values 10, 100, 101 and 110 from leading-zero cases. Exercise exact grammar, lowercase tag, case changes, empty payload, chunk alphabet and padding rules, ordering, repeated identical and conflicting chunks, inconsistent totals, mixed sets, corrupted payload and tag mismatch. Drive the actual collector through partial → reordered → complete. Use bounded synthetic inputs for frame counts, tiny chunks and declared-size refusals. Require every legal emitted frame to parse. Compare reassembled bytes with the pinned vectors and both consumers where exposed. A tag is not an authentication guarantee.

### P15 · Independent restore demonstration

Run an offline integration trace using a newly built consumer and a fresh temporary wallet store. Prepare synthetic source records and explicit independent test key material. Capture public identity, known derived public keys, canonical metadata, action references and selected balances before the export. Export BRC-38, wrap it as BRC-39, and reconstruct the identity separately using the supported share/mnemonic profile. Optionally transport an encrypted artifact through P14 only if its size and profile are supported. Do not label that composition a new standard.

Start a fresh process with an empty destination store and no source-store access. Import from the artifacts, compare only state promised by the relevant pins, and prove continuity using a public-key comparison and a synthetic offline signing challenge where available. No broadcast. Repeat with an incomplete share set, wrong password and corrupted file against a pre-populated disposable destination. Require unchanged destination state on every rejection. Document application secrets or external state the pinned formats do not carry. Do not report a full restore if any critical leg is mocked, skipped or copied directly from the source.

### P16 · Final evidence and closure

- Retain a focused Wave 7 command with per-package selection, input-bound receipts, failure-path tests and a summary that fails on missing execution. Combine P04 receipts with the new evidence. Reuse if and only if code, dependencies, pins, expected data and toolchain still match. Break long suites into independently selectable lanes with one invocation per deadline. Keep meaningful integration negatives and accepted-oracle review independent.
- Recheck the Wave 3 execution-only baseline on the final clean revision. If the monolithic command exceeds 600 s, do not rerun it unchanged. Use existing track selectors and baseline checks separately, record exact scopes, and keep combined status incomplete unless the complete evidence is demonstrated. Preserve the pinned J03 ambiguity and strict mode. Do not classify host-only guarantees as proved in Bend.
- Complete the [Wave 6 integration checklist](EMBER-SWEEP-6.md) including capability evidence, library graph, queue, proof prefixes, affected native/ESM fixtures, negative controls, C/JS parity and isolated wallet evidence. Maintain ledger rows and the law-change summary. Every Bend-changing commit follows AGENTS.md. Do not use a proof pass count as progress.
- Reconcile these eight still-in-progress Beads individually: `bsv-j64p.265`, `bsv-j64p.268`, `bsv-av1e.29`, `bsv-av1e.30`, `bsv-av1e.33`, `bsv-av1e.34`, `bsv-av1e.35`, `bsv-h1wa.10`. Include the three additional Beads. Read acceptance text and compare it with actual delivery. Close completed items with exact commit, tests and residual assumptions. Record open subrequirements rather than closing an entire umbrella prematurely. Avoid bulk ticket changes. Separate duplicate audit bookkeeping from implementation closures.
- Update the Wave 6 outcome and write a single resumable Wave 7 report. Include base and tested SHAs, clean/dirty status, package disposition, commands, wall times, exit codes, retained controls, each TIMEBOXED unit, what was preserved and the precise next action. Highlight mismatches between pure contracts and consumers. Give the actual number of Beads closed. Leave the full gate, kernel checks and pushing to the user.
