# Ember wave 5 · Close the signing and history gaps

## Launch prompt

> Read AGENTS.md, planning/brc-reviews/CORE-GATES.md and this file. Execute W5-01 through W5-07 and integration. Reproduce the checked-in frozen-ledger RED first. Fix the real pure Bend decisions before wiring a wallet. Continue independent tasks when one is blocked. Commit locally, preserve unrelated work and report the tested SHA for each repository. No network, real wallet data, live transactions or push. Never run verify.ps1 directly, indirectly or through another agent. Only the user runs it. Never run --verdict.

Baseline `bd63f28`. The [Wave 4 report](../../conformance/core-sweep-3/README.md) establishes bounded results. The new tests below challenge their scope. Keep the historic G12 and F09 fixtures as regression controls. No case quota.

**Ownership.** Assign one writer for spend_policy.bend (01–04), a second for history (05–06), and an independent reviewer for frozen contracts, the J03 evidence and runner checks (07). Use isolated worktrees. The integrator alone edits shared laws, proofs, ledger, evidence and library exports. Only begin host integration when the relevant Bend decision passes its independent contracts. If autonomous wallet functionality is absent, do not introduce a new unattended signer or network service.

## W5-01 · P0 · An in-flight freeze must stop signing

**Confirmed RED**, BRC-0181-R030, [§9 line 646](../../ReferenceRepos/BRCs/wallet/0181.md#L646). Run from the repository root:

```sh
node conformance/check_spend_freeze.mjs
```

The [probe](../../conformance/check_spend_freeze.mjs) compiles the actual Bend module. With the same pending sequence and digest, the live and frozen inputs both returned SignPermitted on the baseline. A one-byte change to the presented digest correctly returned ChangedTransactionRefused. This is a pure decision counterexample with a supplied snapshot. It does not show that a deployed wallet signed or broadcast anything.

[signing_authorization](../../pkgs/protocols/spend_policy.bend#L2797) ignores the ledger state when it looks up the reservation. Check freeze before permission to sign. Use the distinct local refusal `SignFrozen` expected by the probe, with a stable diagnostic. The pin requires refusal, not this constructor spelling. Preserve existing valid unfrozen paths. Keep settlement available so a refused operation can release its own reservation correctly.

- Add a trace using an actual successful reserve, freeze the resulting snapshot, attempt signing, then roll back. Check no signing effect, no second debit and exact rollback. Include changed digest, missing sequence and settled neighbours. Do not allow an automatic unfreeze.
- Prove for arbitrary entries, sequence and digest that the frozen ledger cannot yield signing permission. Quantify the ledger fields directly if matching on an abstract record prevents reduction. Retain the executable test separately and add it to the combined checks after repair.
- The probe uses synthetic ledger fields to isolate the selector. Do not make it green by rejecting malformed inputs before the unfrozen positive control can pass.

## W5-02 · P0 · Bind all policy limits to one verified envelope

At [reserve_autonomous_spend](../../pkgs/protocols/spend_policy.bend#L2757) a separate PolicyRecord accompanies the envelope. [The post-build wrapper](../../pkgs/protocols/spend_policy.bend#L1570) reads max_fee from the envelope but accepts the rest separately. [The G12 runner](../../conformance/core-sweep-3/G/runner_W3-G12.bend#L168) uses a synthetic max-fee-only envelope. Those cases exercise arithmetic. They do not establish that the signed policy governs every limit.

Review [BRC-181 §§3–5](../../ReferenceRepos/BRCs/wallet/0181.md#L175) and use its complete signed examples. Compare a restrictive signed limit with a conflicting, more permissive supplied record. Repeat for expiry, per-transaction, period, total budget and destination constraints. Confirm or disprove the mismatch with an executable witness before repair. Inspect [envelope_policy_record](../../pkgs/protocols/spend_policy.bend#L2426) for field coverage. Derive authority from the verified input or reject disagreement. A missing required field cannot silently become an unlimited policy. Preserve the v2 API and signed bytes. Keep synthetic envelope construction in test support only where possible. Never replace signature verification with a success Boolean in the public path.

## W5-03 · P0 · Bind the decision to the actual draft and current authority

Trace [the library examples](../../library.bend#L253) to the production entry. Examples pin signatures only. A comparison between two supplied digest lists cannot show that a payout, input set, fee and transaction correspond. Test a mismatched destination, changed value, substituted input, mismatched digest length, changed draft after reservation, revoked binding and superseded policy. Identify the exact unsigned draft commitment and distinguish it from the signed transaction ID. Derive facts from the same transaction and verified previous outputs where representable. State every trust assumption for supplied builder reports.

Require a single path from current verified authority to reservation to approval of the same draft. Stale or unavailable durable state must not be represented as an empty first install. Use [§9](../../ReferenceRepos/BRCs/wallet/0181.md#L612) for supersession and single-ledger rules. A host remains responsible for atomic access, authentic state, time and exclusive coin holding. If no production caller exists, keep that integration gap open. Do not label library reachability as deployment.

## W5-04 · P1 · Prove settlement is isolated under overlap

Review [§6](../../ReferenceRepos/BRCs/wallet/0181.md#L542). Test simultaneous pending entries with shared and distinct destinations, out-of-order rollback, reusing held inputs, windows expiring before settlement, and rollback after another entry commits. Compare every counter and surviving reservation against a small independent event ledger. Include two equal timestamps with different sequences, settled replay and restart. Check whether a pruned window can block lifetime re-credit or remove another spend's contribution. Treat these as hypotheses until reproduced. Preserve monotonic sequence identity and fail closed on overflow. Record snapshot guarantees separately from actual host durability.

## W5-05 · P1 · Carry references through the consumer bridge

[BRC-153 lines 35–58](../../ReferenceRepos/BRCs/wallet/0153.md#L35) and [BRC-100](../../ReferenceRepos/BRCs/wallet/0100.md) govern the returned labels. The [engine](../../pkgs/wallet/interface100.bend#L4731) refuses an incomplete labels-requested page. The [consumer bridge](../../adapters/consumer/wallet_bridge.bend#L1987) constructs metadata with no reference and [queries rows directly](../../adapters/consumer/wallet_bridge.bend#L2043). [The JS binding](../../adapters/consumer/wallet.mjs#L754) currently has no includeLabels argument. There is no reason to assume the engine error reaches this path.

Trace the actual ABI first. Preserve legacy selection-only modes. For callers requesting projected action history, transport original reference bytes and the labels request explicitly. Use a shared pure Bend rule for projection and missing-reference failure. Test generated C and JS against identical rows. Require exactly one lowercase reference label, removal of forged duplicates, stable page totals, failure for a missing reference on the selected page, no error for an unselected incomplete row and no exposure when labels are disabled. Add malformed framing and byte-length controls. Preserve existing clients and version any incompatible encoding.

## W5-06 · P1 · Test an independently built wallet across restart

Read the sibling wallet's contributor instructions first. Inspect `src/runtime/wallet_runtime.mjs` at storeAction, selectActions and projectAction. The baseline JS projection appends a label only if referenceHex is present. Trace where references originate for unsigned, finalized and internalized actions. Preserve exact bytes and stable identity across status changes. Never fabricate a reference from a txid or ordinary label. Keep storage and transport in the host, with protocol decisions in Bend.

Use an isolated synthetic offline store and freshly built artifacts. Create a deferred action, persist, close, reopen, list with labels, recover the reference and use it for signing or aborting that exact action in separate tests. Exercise a missing legacy reference, mixed pages and label-disabled requests. Confirm no real broadcast. Where the facade or storage cannot represent a case, document the missing route explicitly. Never edit a user's existing wallet or enable unattended signing.

## W5-07 · Preserve J03 and separate execution from coverage

Keep [BRC-96 lines 58–60](../../ReferenceRepos/BRCs/transactions/0096.md#L58) and [the existing interpretation](0096.md) intact. Format 01 remains index-first for this interoperability profile. Do not repin, try alternate parses opportunistically or make SPEC_CONFLICT green. Re-adjudicate only with reviewed new normative evidence. No upstream submission or other external action.

Keep strict combined mode nonzero for outstanding dispositions. Add a machine-readable executable summary requiring every expected ID, exact output, controls, fresh input hashes and a clean tested revision. A separate execution-only mode may pass when all executed contracts pass and the only remaining disposition is the explicitly pinned J03 conflict. It must identify that exception, fail on any other incomplete result and never suppress a J03 driver failure. Test missing and changed inputs, stale receipts, an extra conflict and a failing J03 row. Keep all new tests discoverable from the retained command.

## Integration

1. Freeze independent expectations before repairing a decision. Preserve RED evidence and separate test and fix commits. Link existing Beads by root cause. Avoid blanket fingerprint refreshes. Audit every accepted expectation change independently.
2. Follow AGENTS.md for changed module checks, serialized proof groups, affected compiled fixtures and negative controls. Use default resource bounds and pinned WSL tooling. Update the law ledger, capability evidence and review links. No full-width crypto in laws.
3. Run the freeze probe, structural validation, runner self-tests, affected tracks and retained combined suite. Check the exact failing IDs and dispositions rather than accepting exit 1 generically. Rerun the evidence validator, review queue checker, library graph audit and git diff checks. Report host and ABI tests separately.
4. Record base and tested commits, remaining REDs, trusted inputs and open decisions. No kernel, deployment, wallet or production assurance beyond actual evidence. Leave verify.ps1 to the user.


## Wave 5 outcome (2026-12-16)

Base `a5ec115` (frozen probe reproduced RED first: frozen ledger
returned SignPermitted). BendBSV commits: spend test/fix
`a96d76b`/`ecd5ba6`, runner `df8c902`, integrator laws/library
`7b8ad49`, consumer bridge `79956f6`/`3845fff`/`e638bfa`, plus this
record. Sibling repo `bendbsv-wallet` (`codex/native-wallet-recovery`):
`af6d376` (RED test), `f1eccc0` (missing-reference projection fix),
`c14247e` (seeded-reference expectations in `test_brc100_outputs.mjs`).

- W5-01: SignFrozen before lookup; actual-reserve freeze trace;
  quantified frozen law. Settlement while frozen preserved.
- W5-02: envelope-derived record+max_fee binding in
  `decide_spend_post_build_envelope` (incomplete/mismatch refuse,
  ledger unchanged); dest_caps min projection; G12 historical
  expectations byte-identical under full-envelope migration.
- W5-03: `reserve_draft_spend` single production entry (draft-derived
  facts, DurableRevision authority gate, 32-byte unsigned-draft
  commitment; signed txid never presented to the signing gate).
  No production caller in-tree; integration gap stays open.
- W5-04: input-reuse refusal in the shared core; overlap checker vs an
  independent S5/S6 model incl. pruned-window underflow (fail-closed,
  host reconciliation duty recorded).
- W5-05: op-50 includeLabels transports reference bytes; shared
  queries100 projection; status 42 whole-result; JS+C parity tests;
  legacy modes byte-identical.
- W5-06: sibling `projectAction` fails closed on missing reference
  under includeLabels; isolated-store restart sign/abort tests, zero
  broadcasts. Pre-existing `run_all.mjs` stale-core failure unchanged.
- W5-07: J03 SPEC_CONFLICT retained (BRC-96:58 vs 59-60); strict mode
  nonzero for it; `--execution-only` passes only with that sole pinned
  exception on a clean tested revision and writes the machine-readable
  execution summary. Freeze probe+trace wired into full runs.

Law-change summary: added 10 (frozen signing quantified; envelope
mismatch/incomplete; short presented/reserve commitment; input already
reserved; authority relation x4), corrected 0, strengthened 0, moved
0, retired 0. Ledger rows in `LEGACY-LAW-SCOPE.md` (ember-wave5).
Evidence: module checks, affected proof groups, G/F tracks, consumer
JS+C parity, sibling suites, capability-evidence and review-queue
validators - all check/vector level only. No kernel verdict, no
`verify.ps1` (user gate), no push in either repository.
