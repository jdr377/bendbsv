# Ember wave 3 · Bend decisions, state and independent evidence

## Launch prompt

> Read AGENTS.md and planning/brc-reviews/EMBER-SWEEP-3.md. Own the entire third wave, including intake, tracks A–L, targeted repairs and integration I1–I4. Complete all independent work even if one track stalls. Use isolated worktrees and delegate in batches within available resources. If workers are unavailable, continue serially. Commit locally, preserve unrelated files and report the tested revision. Never run verify.ps1 directly, indirectly or through another agent. Only the user runs it. Never run --verdict or push. Keep work inside BendBSV. No live wallet, private user data, network, mainnet or changes to sibling repositories.

The prior combined revision is `1b243a9`. Start from the current revision containing this document. Wave two passed 240 rows on 239 distinct inputs. Of those rows 176 checked request validation. This wave targets **144 decisions or properties**, with a planning budget of **16 independently meaningful scenarios per card** (about 2,304 new scenarios), plus integration and bounded repairs. Review depth and behaviour take precedence over filling a quota. The 282 retained rows and 91 coin reservation checks are regression controls and earn no new coverage.

## Coordinator intake

1. Record HEAD, branch, status and toolchain. Check that the prior runner, five pilot files, 30 sweep-two files and coin checker are present. Run these commands serially once on the base. Keep the logs outside version control. Isolate a baseline failure before attributing it to a worker.
   ```sh
   python -B conformance/check_core_sweeps.py --self-test-failure-paths
   python -B conformance/check_core_sweeps.py
   python -B conformance/check_coin_reservations.py
   ```
2. Read [the gate procedure](CORE-GATES.md), [prior integration notes](../../conformance/core-sweep-2/README.md) and [the audit roadmap](../brc-formalization/FORMALIZATION-ROADMAP.md). Use [coverage pins](../brc-coverage.json) and [requirement records](../brc-formalization/reviews/) to locate source text. Verify raw file hashes before using it. A local review, SDK, driver or previous verdict can be wrong. Use the pinned document for authority.
3. Create `conformance/core-sweep-3/` with separate directories A through L. Set up I1 before dispatch. Use one worktree per active batch and one writer per directory. Do not use the shared checkout index concurrently. Assign **12 cards in one track** per worker. For smaller batches split at 06, give each half its own files, and appoint one track integrator. Keep unassigned work queued. Start A–D first, then E–H, then I–L as slots free up. Give G priority for repair planning as soon as its baseline is reproducible. Do not wait for unrelated tracks.
4. Limit simultaneous work by available CPU and RAM. Parallelize source reading, case design and small scripts. Use one compilation and proof queue. Prepare an entry once per dependency revision and share the immutable artifact read-only only for matching sources. Never run concurrent proof normalizers. Use repository resource defaults. No timeout, RSS or memory overrides. Do not run the full gate. Do not install packages, fetch new specifications, mine unbounded chains or run unbounded fuzzers.
5. Use existing Beads and IDs. Look up live status before claiming work. Preserve closed historical audit beads. Track decisions by stable IDs `W3-A01` through `W3-L12`. Record progress in the track's own register, so a resumed worker can skip already integrated work. Reuse one follow-up per confirmed root cause. Never create hundreds of tickets for individual cases.

## Worker prompt

> Own track A only (coordinator substitutes the assigned letter). Read the global rules, your twelve numbered decisions and the schema supplied by I1. For each card trace the exact pinned clause to the real pure Bend entry, freeze an independent expectation and run compiled tests. Your first commit is the contract and case inputs. Your second is execution evidence and any thin test adapter. Never repair your own oracle to fit the output. Preserve contradictions and continue other cards. Never edit shared files, another track, accepted fixtures, the production implementation, LAWS.bend, PROOF.bend or Beads in this role. Report any proposed repair separately. Do not spawn agents. Only the user runs verify.ps1. Never run --verdict or push.

### What constitutes a completed card

- Cite the exact pin path, hash, section, lines, normative force, conditions and full audit IDs. The track references below are starting points. If an obligation has no suitable audit ID, document the omission and its source without inventing an existing ID. Distinguish protocol requirements, local policy, math and interoperability choices. Do not promote a MAY, SHOULD, illustrative example, historical spec or host assumption to a MUST.
- Name the production Bend symbol and its caller. Demonstrate the path actually reached. Check the public decision as well as any isolated helper whenever available. Test wrappers may convert inputs, invoke pure functions and serialize results. No policy decisions, expected values or fallback calculations in the invocation path. No fixtures dispatching on case ID inside Bend. No rerouting via a wallet, C/JS consumer, verifier CLI or mock implementation of the rule.
- Freeze inputs and expected outcomes **before** inspecting execution output. Prefer pinned exact bytes, independent reconstruction, hand-computed tiny examples, or an explicit invariant across two executions. Bind every relational test to a known-valid positive anchor. Require successful decoding or derivation before comparing results. Two errors agreeing, two empty values or a no-op are not success.
- For each card design up to 16 useful scenarios first. Cover a valid control, nearest forbidden neighbour, equality at boundaries, error precedence where specified and a single-variable counterexample. For stateful decisions capture pre-state, request, actual response, events, reservations, balances, ledger and post-state as applicable. Include at least one trace with three or more transitions per stateful card if possible. One trace counts once. Keep altered expectations, seed checks, repeat executions, alternative encodings of identical typed inputs and old fixtures out of new totals.
- Finite small domains should be exhausted and reported at their actual size. Use meaningful cross-products such as level × peer × privilege or target × proof placement. Do not pad with renamed strings, random keys, identical failures or clones of previous sweeps. For expensive crypto use a small representative set and report the reduced bound. Check numeric thresholds with small synthetic inputs. Never allocate a payload of the size claimed by an untrusted length prefix. Use bounded deterministic offline data and existing synthetic keys only.
- Use one positive and one rejecting control per applicable card. In scratch, change one expected output byte, diagnostic, state field or decision and demand a mismatch on exactly that ID and field. For all-positive properties mutate the relation or known witness. A crash, missing input, killed process, skipped row or generic nonzero exit is not evidence. For an observed RED keep the oracle intact and demonstrate the control on an independently passing neighbour.
- When a check cannot be made because a type elides information, show two distinct required outcomes that collapse to the same representable input. Record the actual missing field or missing entry point. Do not invent a host decision or fabricate a passing fixture. Host persistence, locking, trusted chain data, clock, entropy and authenticated origin remain explicit inputs or assumptions.
- Write a compact reusable scenario generator or JSONL per track. Prefer small source recipes plus exact reviewed witnesses over thousands of copied transaction blobs. Use Python standard library or repository tooling, no network. Make regeneration deterministic. The coordinator must be able to run the track from a fresh checkout without worker scratch files.

## Card catalogue

Each numbered item is a separate contract. Where two cards touch the same clause, measure a different consequence or entry point and cross-link shared witnesses. Read every cited document at its local pinned revision.

### A · BRC-42 independent derivation

Start with [42](../../ReferenceRepos/BRCs/key-derivation/0042.md) R003–R013 and R019–R020, [derivation driver](../../conformance/brc43_derive_driver.mjs), [Bend boundary](../../pkgs/crypto/brc43_contract.bend) and [offline reference arithmetic](payment-receipt-spend/check.py). Validate independent arithmetic against all ten published bytes before generating additional anchors. Never log secret material.

01. Sender-side child public SEC from independent expected points.
02. Recipient-side child private scalar from independent expected bytes.
03. Bilateral equality with sender and recipient in distinct roles, checking each side against the anchor.
04. Swapped roles with independently recomputed target, including asymmetric pairs.
05. Self derivation and target selection against explicit self peer.
06. Anyone defined by the public counterparty convention in BRC-43, including target selection.
07. Literal invoice UTF-8 versus treating Base64-looking text as decoded bytes.
08. Leading, embedded and trailing invoice byte changes with exact derived bytes.
09. Scalar input length, zero, one, order minus one, order and greater than order.
10. Compressed point length, prefix, invalid x and non-curve point rejection.
11. Big-endian tweak interpretation and leading-zero preservation using small fixed witnesses.
12. Additive wrap and zero-result handling at the arithmetic helper. Never search for an improbable HMAC preimage. Label mathematical and local invalid-result policy separately.

### B · BRC-43 invoice identity through real constructors

Use [43](../../ReferenceRepos/BRCs/key-derivation/0043.md) R001, R007–R021 and BRC-100 R028. The existing derivation driver's `mkInv43` constructs typed fields directly and maps unexpected levels to Level2. It cannot certify normalization or out-of-range rejection. Invoke real constructors first.

01. Exact three-part invoice bytes and separators.
02. Levels 0, 1 and 2 change the encoded invoice and corresponding independently anchored result.
03. Reject invalid security levels through the raw application boundary before conversion.
04. Name case aliases produce identical normalized bytes, grant identity and child key.
05. Leading and trailing whitespace aliases, distinguishing specified whitespace from local policy.
06. Internal spaces, disallowed symbols and double spaces after normalization.
07. Minimum and maximum normalized name length with a raw overlong padded alias.
08. Exact special linkage prefix versus near-prefix at 400, 401, 430 and 431 characters.
09. Forbidden trailing word versus embedded word and ordinary suffix.
10. Key ID case, leading or trailing spaces and hyphens remain byte-exact.
11. Composed and decomposed Unicode and multi-byte boundary values through invoice construction.
12. Distinct tuples with deceptively similar rendered text, preserving key delimiters and peer selection. No universal collision claim.

### C · BRC-44 and BRC-213 application restrictions

Use [44](../../ReferenceRepos/BRCs/key-derivation/0044.md), [213](../../ReferenceRepos/BRCs/wallet/0213.md) R018/R055 and BRC-100 R028–R036. Reuse [coin checker](../../conformance/check_coin_reservations.py) and interface seeds as controls. Classify policy decision and operation outcome separately. An authorized scope can still yield a refused operation.

01. Reserved admin prefix after normalization versus embedded string.
02. Exact payment protocol private signing at all levels.
03. Payment protocol encrypt and decrypt with valid payloads and aliases.
04. Payment protocol HMAC creation and verification across peer kinds.
05. Permitted payment public derivation with correct public output.
06. Permitted public signature verification with valid and altered signatures.
07. Counterparty root linkage remains refused with an otherwise matching host reply. Record the BRC-100/44 tension explicitly.
08. Specific linkage exact payment name versus ordinary suffix, checking the host branch reached.
09. Privilege and secondary keys cannot override reserved application restrictions.
10. Coin key and payment namespaces across matching grants and absent, wrong and valid-shaped host replies.
11. Unreserved near neighbours reach the correct normal operation with working inputs. Include the Litecoin naming exception.
12. Compare direct engine, policy and host entry points on the same authorized request. Check no effects on refusal and separate legitimate internal payment use from application requests.

### D · BRC-73/116 authorization

Read [73](../../ReferenceRepos/BRCs/wallet/0073.md) R006–R018, [116](../../ReferenceRepos/BRCs/wallet/0116.md) R001–R023 and R038, [wallet policy](../../pkgs/wallet/permissions.bend). Test the real policy result. Never infer consent from a caller-supplied authorized result.

01. Level 0 normal access versus independent reserved rules.
02. Level 1 grant reusable across peers for the same origin and protocol.
03. Level 2 peer specificity including self, anyone and explicit keys.
04. Origin isolation with coexisting grants and changing caller.
05. Expiry just before, at and after the documented boundary, including the specified sentinel if any.
06. Revocation after a prior successful operation and a later new grant.
07. Missing permission with seek absent, true and false, including method-specific defaults.
08. Explicit refusal versus absent decision and recorded approval events.
09. PACT complete, partial and revoked membership with a fixed required set.
10. PACT peer and origin isolation when unrelated grants coexist.
11. Bucket separation between protocol, basket, labels and certificate fields.
12. Duplicate and reordered grants, mismatched scopes and evidence of unintended privilege escalation. Label any unspecified precedence.

### E · BRC-100 transaction creation and signing

Use [100](../../ReferenceRepos/BRCs/wallet/0100.md) R018–R023 and [actions100](../../pkgs/wallet/actions100.bend). BRC-1 is historical. Start from the interface lifecycle fixtures and actual action state. Compare decoded transaction fields and reference bytes, not just success tags.

01. Requested payment script versus altered draft script.
02. Requested satoshis versus altered draft value.
03. Missing, duplicated and reordered requested outputs, accounting for permitted change and ordering options.
04. Explicit input outpoint versus substituted draft input.
05. Supplied previous transaction versus actual parent and output index.
06. Unlocking script provided versus declared length and mutually exclusive fields.
07. One-step creation with returned transaction and matching txid.
08. Two-step creation with signAndProcess disabled. Feed only the returned reference and documented signer inputs to signing.
09. Altered, unknown, aborted and consumed references.
10. Partial or invalid unlocking updates, failure followed by valid retry.
11. Abort releases only its own reservation, including repeated abort and sign-after-abort.
12. noSend, delayed broadcast and returnTXIDOnly option combinations. Assert outgoing effects, required fields and state.

### F · BRC-100 output ownership and history

Use R024–R027, [queries](../../pkgs/wallet/queries100.bend), [actions](../../pkgs/wallet/actions100.bend), [history checker](wallet_history_check.py) and pinned 46, 65, 111, 112, 114, 153, 164. Test returned rows and state in Bend. Do not run consumer tests as a substitute.

01. listActions omitted limit returns the actual default page, with a longer history.
02. listOutputs default limit and continuation with offset.
03. Positive and negative output offsets with stable order and tied data where defined.
04. Any versus all label filters and total before pagination.
05. Tag filters with no, partial and complete matches.
06. Identity tag case matching versus ordinary tag exactness.
07. Time-range lower inclusion, upper exclusion and unknown timestamp.
08. Time filters composed with ordinary labels before pagination.
09. Synthetic reference labels, replacement of forged data and includeLabels false.
10. Balance basket underlying permission, reserved targets and spent outputs.
11. Relinquish an existing output without spending it, followed by repeated relinquishment.
12. Wrong basket, wrong outpoint or denied caller leaves association and ledger intact.

### G · Spend authorization, BRC-73/116 and BRC-181

Read [181](../../ReferenceRepos/BRCs/wallet/0181.md) §§3, 5–7, especially **BRC-0181-R019 lines 397–422**, [spend policy](../../pkgs/protocols/spend_policy.bend), [wallet permissions](../../pkgs/wallet/permissions.bend) and the spend-policy contract runner. Separate BRC-181's agent policy from the general BRC-100 allowance. Never impose agent-policy rules on all payments.

01. Authorized origin and payee versus a differing origin or substituted payee.
02. Per-payment equality, one below and one above the permitted amount.
03. Cumulative allowance across multiple actions and independent origins.
04. Expiry, frozen ledger and superseded grant before spending.
05. A builder explicitly incapable of reporting fees versus one tracking fees but returning unknown.
06. Non-integer and negative fee rejection, including precedence over cap checks.
07. Fee equals, exceeds or falls below max_fee with an otherwise allowed payout.
08. Period cap passes without the fee but fails when it is added.
09. Lifetime budget passes without the fee but fails when it is added.
10. Simultaneous violations select the documented first error.
11. Amount plus fee and ledger addition across U32 carry and U64 overflow, with no wrap or partial debit.
12. Rejected post-build request releases its reservation, does not debit or sign and can retry. Successful completion charges once. Express locks and durability only as host obligations.

For G05–G12 first inspect the current signed policy, builder result, ledger and actual pre-sign entry. A pre-build function satisfying its own contract is not evidence of a post-build violation. If the latter is absent, classify the missing path accurately. Minimal witness: one allowed payout, identical pre-build state, two builder results on opposite sides of the cap. Prove whether the exported pure decision can distinguish them. Do not fabricate an authorized result for an unreachable path.

### H · BRC-29 payment and BRC-155 ingestion

Use [29](../../ReferenceRepos/BRCs/payments/0029.md), [155](../../ReferenceRepos/BRCs/wallet/0155.md), BRC-100 R025, [delivery transitions](../../pkgs/protocols/receive_discovery.bend), and the offline vector helpers in [receipt and spend](payment-receipt-spend/check.py). Keep discovery hints separate from verified credits.

01. Prefix and suffix preservation through the exact BRC-29 invoice.
02. Sender public derivation versus recipient private derivation and expected locking script.
03. Wrong sender, wrong recipient, altered suffix or unrelated lock.
04. Matching output index versus missing output, adjacent output or duplicated requested index.
05. Valid payment internalization records the intended outpoint and amount once.
06. Replay of the identical payment and a different output of the same transaction.
07. Internalization failure followed by retry and success, checking seen-state at every step.
08. Duplicate delivery before and after completion, distinguishing idempotency assumptions.
09. Reorg unsee followed by rediscovery, isolating the affected index and outpoint.
10. Malformed hint or hint without supporting transaction proof creates no verified credit.
11. Failure to save versus successful adoption of a candidate state. Identify the exact host boundary.
12. Restart from committed state, partial scan failure and independent subsequent delivery. Exclude any unsupported persistence claims.

### I · BRC-74 BUMP structure and operations

Use [74](../../ReferenceRepos/BRCs/transactions/0074.md) R002–R025, [wire](../../pkgs/merkle/bump_wire.bend), [validation](../../pkgs/merkle/bump_validate.bend) and [operations](../../pkgs/merkle/bump_ops.bend). Use tiny independently computed Merkle trees and exact byte order. Distinguish wire parsing, semantic validity and trust.

01. Encoded block height across CompactSize transitions, including truncation.
02. Tree height, level counts, incomplete levels and trailing data under the exact-stream API.
03. Leaf offset encoding, representability and out-of-range placement.
04. Flags 00, 01, 02 and unsupported or combined bits with exact payload consumption.
05. Hash lengths, wire byte order and expected target identity.
06. Even and odd width, left and right sibling ordering and duplication semantics.
07. Missing required sibling, duplicate offset and conflicting hash at an offset.
08. Root calculation for each marked target in a shared proof.
09. Merge compatible witnesses in both orders, verifying roots and complete target sets.
10. Reject incompatible heights, roots or conflicting path content under the applicable rules.
11. Extract or trim selected targets, preserving their proofs and rejecting unknown targets.
12. Canonical binary round-trip and equivalent witness forms. Record any local canonicalization choices.

### J · BRC-62/95/96 transaction packages

Use [62](../../ReferenceRepos/BRCs/transactions/0062.md), [95](../../ReferenceRepos/BRCs/transactions/0095.md), [96](../../ReferenceRepos/BRCs/transactions/0096.md), [package helpers](transaction-packages/check.py), [BEEF validation](../../pkgs/transactions/beef_validate.bend) and [Atomic BEEF](../../pkgs/transactions/atomic_beef.bend). Pin BEEF v2 prose/table differences separately, including any interoperability choice. Never silently resolve a conflict from SDK behaviour.

01. Version, framing and count boundaries in v1 and v2.
02. v1 proof presence field and valid versus invalid BUMP index.
03. v2 record formats, unsupported flags and truncated records.
04. Transaction byte consumption and exact-stream trailing data.
05. Dependency order, missing parent and a valid shared ancestor.
06. Duplicate records and conflicting spends of the same outpoint.
07. Parent exists but vout is out of range or refers to a different output.
08. TXID-only records with matching, absent and mismatched external knowledge.
09. Atomic prefix, 32-byte subject, embedded version and malformed boundaries.
10. Missing, altered or unrelated subject versus a valid ancestor closure.
11. Valid proof for the wrong transaction or a mismatched proof index.
12. An extra unrelated record accepted by a general package versus Atomic restrictions. Compare the same graph under both APIs.

### K · Proof-to-header binding and chain trust

Use pinned BRC-10/11 as applicable, BRC-74 and BRC-67 R005/R009–R011. Start at [Merkle reference helpers](merkle_proofs_check.py), [TSC](../../pkgs/merkle/tsc_wire.bend), [SPV](../../pkgs/merkle/spv.bend) and [package verification](../../pkgs/merkle/spv_package.bend). Use small synthetic header sets. Never claim a synthetic chain establishes real chain trust.

01. Proof txid versus expected txid and raw-transaction identity.
02. Proof-carried height versus conflicting caller height during conversion.
03. Right root at the wrong height and wrong root at the right height.
04. Correct root and height but absent or untrusted anchor.
05. Hash target versus header or root target, respecting which formats supply a height.
06. Broken parent linkage in an otherwise matching view.
07. Same-height competing headers with explicit canonical selection.
08. Insufficient versus exact confirmation depth for the chosen policy.
09. Multiple proved transactions sharing an anchor and one differing anchor.
10. Required header height collection with repeated and unsorted proofs.
11. Reorg replaces a formerly sufficient anchor, then a replacement proof is supplied.
12. End-to-end package with intact transaction bytes but one altered proof, header or chain context.

### L · BRC-67 payment verification and receipt binding

Use [67](../../ReferenceRepos/BRCs/transactions/0067.md), [payment verification helpers](payment-verification/check.py), [package driver](../../conformance/spv_package_driver.mjs) and the actual `verify_payment` and `verify_receipt` boundaries. BRC-9 describes older envelopes. Record any legacy comparison separately. Separate merchant terms and local fees from protocol rules.

01. Valid offline signed payment with exact expected destination and amount.
02. Matching value to a different script and matching script with insufficient value.
03. Exact output index versus the correct payment at another index.
04. Multiple outputs and change must not satisfy the wrong receipt terms.
05. Positive, zero and negative input-minus-output difference against the specific BRC-67 rule.
06. Parent amount or script altered after signing, keeping the requested payment fixed.
07. Valid signature, changed signed preimage and corrupted signature under the same policy.
08. Final versus non-final sequence and height-based locktime boundaries.
09. Time-based locktime around the defined threshold with a supplied clock.
10. All parents mined versus one unmined parent requiring recursive verification.
11. Failure in one branch of a multi-input payment, with the other branch valid.
12. A valid package that fails merchant receipt terms versus a valid receipt. Ensure the two decisions are observable separately.

## Targeted repair stage · do this during the wave

The coordinator owns acceptance. Hand a reproducible RED to a **different** implementation worker after reviewing the exact pinned text, red commit and smallest witness. Start with G05–G12, then any authorization, key identity, signing, receipt or proof-binding error. Resolve up to **six independent pure Bend root causes** in this wave, one active writer per module. No defect quota. Do not wait until all 144 cards finish. Do not turn this into another broad audit.

> Repair only the assigned root cause in the real pure Bend call path. Your accepted failing inputs and harness are frozen. Reproduce failure on the supplied base, fix in place, cover all relevant callers, rerun the exact contract and neighbouring controls. Preserve the library.bend v2 public API. Return the focused diff, baseline failure, passing run, remaining assumptions and proposed law and proof changes to the integrator. Never change expected results, work around the error in JS, add a parallel checked wrapper or relax a law. Do not touch shared proof files or run the full gate.

If G's post-build check is genuinely missing, prioritize implementing the representable pure decision and its real enforcing caller together. Model fee knowledge explicitly, preserve signed policy binding, use checked U64 operations, enforce the five ordered checks and prevent signing on refusal. No silent zero for an unknown tracked fee. Do not insert a fake fee field into a signed wire format or declare an unused helper a fix. If a public compatibility decision, unrepresented host transition or genuine spec conflict blocks completion, retain the executable witness and state exactly what decision is needed. Continue other repairs.

For every Bend change follow AGENTS.md. The integrator alone serializes LAWS.bend, PROOF.bend and the scope ledger, updates affected capability evidence and review links, runs module checks, every affected proof namespace and compiled suites with negative controls, and records the exact outputs before committing. Use Linux/WSL and pinned Bend 2.0.41. Keep full-width crypto in fixtures. Quantify useful invariants such as no debit on a rejected transition. State assumptions and test the classification premise. Never claim kernel qualification. Run `python -B scripts/check_capability_evidence.py` and the review queue validator after relevant updates. Do not edit the immutable baseline to hide failures.

## Integration deliverables

### I1 · Shared contract and intake

Before dispatch, commit a minimal schema and one working example for a track register under `conformance/core-sweep-3/`. Use stable card IDs, named scenario IDs, full requirement IDs, clause hashes and lines, domain, preconditions, evidence kind, pure symbol, invocation route, independently fixed expectation or relation, fixture or generator path, tested bounds, and explicit out-of-scope assumptions. Keep observed outcomes separate from expected inputs. Store each track's progress in its own file. Maintain an explicit list of all 144 expected cards. Workers must not edit that list. Provide a dry validation command and one runnable example. The example counts only once.

### I2 · Retained execution

Add `conformance/check_core_wave3.py` with `--validate`, `--track A` through `--track L`, `--self-test` and a default combined run. Keep [the existing runner](../../conformance/check_core_sweeps.py) and coin checker intact. The default command runs the retained baselines once and every registered wave-three track serially. A selective run reports its limited scope. Everything runs from a fresh checkout without worker logs or pre-existing scratch data.

Use the existing compiler harness, e.g. `python -B scripts/conformance.py --prepare-artifact pkgs/wallet/interface100.bend` followed by `node conformance/interface100_driver.mjs <artifact> <fixture.jsonl>`. Parse the complete returned JSON. Reuse applicable repository drivers for derivation, SPV and action paths. Use dedicated thin drivers only for missing observations. Read [prior runner](../../conformance/check_core_sweeps.py) for process and output checks. Use bounded native runners for unsuitable ESM workloads. Run just the affected suites, never shell out to the full verification script.

Require exact expected IDs, no duplicate or unexpected rows, valid diagnostics and effects, terminal markers and process status. Compare canonicalized **full semantic inputs** including policy, host, chain, method and ordered prior state against all tracks and baselines. Separate reused witnesses from genuinely new decisions. Do not use just fixture ID or transaction bytes. Record a distinct input and a distinct property count. No pass from a previous revision by default.

### I3 · Negative controls and staleness

Check in deterministic self-tests on temporary copies. Each must fail for the intended reason: removed card, missing row, repeated ID, changed expected bytes, altered state, changed clause pin, swapped method, stale artifact or dependency receipt, premature zero exit, truncated output, unexpected skip and a crash masquerading as denial. Test that a real RED remains discoverable when the rest passes. Never mutate the worktree's accepted files during these tests.

Write a machine-readable run receipt outside the tracked tree with tested commit, dirty state, pin and oracle hashes, actual source/dependency fingerprints, toolchain identity, commands, per-card status, scenario counts, failures and resource stops. Invalidate reuse on mismatch. If a sound dependency fingerprint is unavailable, rerun. Reports must distinguish GREEN, RED, BLOCKED, STALE, HOST_ONLY and SPEC_CONFLICT. No missing or unresolved obligation may be reported as green. Exit nonzero on failed, stale or incomplete executable coverage. A documented genuine host-only obligation can be reported separately with no executable credit.

### I4 · Integration and handoff

Review diffs independently of authors. Merge the frozen cases, targeted repairs and retained runner in separate local commits. Preserve confirmed red regressions and their baseline reproduction even when fixed. For unresolved cases retain an explicit failing check or an incomplete status with a reproducer. Never make the combined command pass by silently skipping work. Maintain `conformance/core-sweep-3/README.md` with the card map, running instructions, bounded domains and outstanding decisions. Link the relevant existing Beads and record the tested revision there. Do not close unrelated grouped work.

Run final checks on the combined commit, including runner validation, self-tests, combined execution and `git diff --check`. Report both initial and final SHA, working tree status, actual track and card totals, **new distinct inputs**, finite-domain reductions, reused cases, observed RED → GREEN fixes, remaining RED/BLOCKED items, exact commands, proof scope, controls and limitations. Include one command to resume each incomplete track. Distinguish an executable fixture from a general proof, and both from kernel or downstream assurance. Do not push. Leave verify.ps1 entirely to the user.
