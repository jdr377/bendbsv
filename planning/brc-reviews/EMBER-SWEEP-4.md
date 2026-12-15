# Wave 3 decisions and wave 4 implementation handoff

Reviewed baseline `114a8b8` on 16 December 2026. [Wave 3 report and reproduction commands](../../conformance/core-sweep-3/README.md). These are engineering decisions for the next revision. They do not change the historical fixtures, card status or proof claims.

## Launch prompt

> Read AGENTS.md, planning/brc-reviews/CORE-GATES.md and this document. Complete the six decisions below and the integration checks. Prioritize a real enforcing Bend path for G12 and G04. Assign one owner for both G cards, one for F09 and E06, and one for J03, K08 and evidence reporting. Use separate worktrees, keep shared files and proof checks under a single integrator, and continue independent work if one path is blocked. Freeze failing examples before fixes. Commit locally. Never run verify.ps1 directly or indirectly, --verdict, or push. Only the user runs the full gate. No wallet edits, network or real funds.

Success is a demonstrated change in a reachable pure Bend decision, or an honestly bounded interpretation supported by executed examples. No case quota. Do not rewrite history to manufacture a passing build.

## 1 · W3-G12 · Enforce fees before signing and settle by identity

**Decision.** Ownership is split. The pure library owns fee classification consequences, arithmetic, authorization, reservation and settlement. The host supplies the builder report, exclusive access, monotonic time, durable storage and external outcomes. BRC-181 applies to autonomous spending under this profile. Do not impose its policy on unrelated BRC-100 operations.

At the reviewed revision, [decide_spend_post_build](../../pkgs/protocols/spend_policy.bend) has callers in the G test runners. No production Bend caller was found. A working helper alone cannot establish that signing enforces its decision. Preserve G05–G11 as helper evidence.

- Trace the actual profile entry and every route from draft construction to permission to sign. Bind the policy, payout, exact transaction, reserved inputs and fee report to the same operation. A changed draft must be reassessed. An existing pre-build allowance is insufficient.
- Apply [BRC-181 §5.3](../../ReferenceRepos/BRCs/wallet/0181.md#L397) in order. Distinguish a declared no-fee-report capability from unknown or malformed data returned by a tracking builder. Never map unknown to zero. Preserve checked arithmetic and exact error precedence. Keep the signed maximum fee bound to the authenticated policy. Reject before signing and release provisional inputs without debiting on refusal.
- Model [§6](../../ReferenceRepos/BRCs/wallet/0181.md#L542) as a pure transition with a monotonic sequence, reservation identity and explicit effects. After allowance, apply the debit once. Commit keeps the debit. Rollback removes only that reservation's contributions, including affected windows and destination history. Repeat settlement is inert. Preserve shared destinations still represented by other reservations.
- **Required witnesses** include identical payouts with fees at and above the cap, unknown versus unsupported reporting, period and total overflow, retry after rejection, two reservations with the same timestamp, reverse-order rollback and commit, double settlement, restart from a committed snapshot, and a changed transaction before signing. Observe the proposed signing effect and ledger, not only a verdict string.
- If there is no autonomous production entry, implement the pure lifecycle in the responsible module and demonstrate an actual library-facing route within v2 compatibility. Keep integration explicitly blocked where a genuine production dependency remains. Do not call a test-only route enforcement.

## 2 · W3-G04 · Supersession requires supplied durable history

**Decision.** Bend compares verified policies and computes a proposed state transition. The host owns authentic persistence, atomic adoption and restart recovery. A Boolean claiming that the incoming policy is current discards the very comparison that needs testing.

Follow [BRC-181 §9](../../ReferenceRepos/BRCs/wallet/0181.md#L612). Key the current record by account and origin token. Compare integer issued_at first, then canonical lowercase hexadecimal nonce bytes lexicographically. Only strictly newer valid policies may supersede. Reject replay, stale revisions and invalid signatures. Enforce one ledger per accepted envelope. Distinguish first installation, restart of an existing accepted record, and supersession. Do not treat unavailable storage as an empty history.

Test equal timestamps with smaller, equal and greater nonce, newer timestamp with smaller nonce, independent accounts and origins, failed persistence, reload followed by replay, frozen and expired policies, and duplicate ledger creation. Prove a small ordering or rejection invariant where tractable. A simulated restart proves behaviour with the supplied snapshot only. End-to-end durability remains unqualified.

## 3 · W3-F09 · Use the existing reference-bearing history representation

**Decision.** Use [ActionHistoryMeta](../../pkgs/wallet/queries100.bend#L171) with the original stable reference bytes for BRC-153-capable history. Preserve the legacy representation for its documented domain. Do not invent a reference from a txid, label, empty buffer or fresh entropy. No new BRC-100 response field.

[BRC-153 lines 35–58](../../ReferenceRepos/BRCs/wallet/0153.md#L35) requires exactly one wallet-authored reference label on each returned action when labels are requested. The [existing projection](../../pkgs/wallet/interface100.bend#L4554) receives no reference for legacy rows. Even a metadata row may carry None. The existence of the richer constructor alone does not establish complete history.

Trace the creation, storage contract and list projection. For this extension, require a supplied stable reference or signal the missing dependency at the boundary without claiming conformance for incomplete results. Do not drop rows or silently change totals. Test legacy and metadata rows, missing reference, two distinct references on otherwise identical rows, forged and repeated labels, labels disabled, status change, reload, and recovery of the exact reference accepted by signAction or abortAction. Separate the pure projection result from external storage and consumer support.

## 4 · W3-E06 · Resolve the ambiguous object form explicitly

**Decision.** Reject simultaneous unlockingScript and unlockingScriptLength at the BRC-100 application boundary as a **local interoperability policy**. Keep the existing negative expectations. Do not describe this as an explicit JSON MUST in the pin.

[Lines 668–681](../../ReferenceRepos/BRCs/wallet/0100.md#L668) assign length to later provision and use it to determine signable behaviour. [The object type](../../ReferenceRepos/BRCs/wallet/0100.md#L699) makes both fields optional. [Wire rows 1686–1687](../../ReferenceRepos/BRCs/wallet/0100.md#L1686) specify mutually exclusive encodings. Refusing the ambiguous object avoids losing the caller's signing intent on serialization. Record the local compatibility change for callers currently supplying consistent duplicates.

Inspect [action_input_checked](../../pkgs/wallet/interface100.bend#L2083) and callers. Accept a valid script alone or a valid future length alone. Reject neither, both equal, both inconsistent, and invalid lengths. Preserve protocol-specific empty-script cases. Check multi-input requests, serialized sentinels and the actual immediate versus deferred create result. Include refusal with no state mutation. If an accepted historical test conflicts, document its original purpose and obtain independent review before changing it. Add an exclusivity law explicitly labelled local policy.

## 5 · W3-J03 · Select a deterministic BEEF v2 interpretation

**Decision.** Keep format 01 as `01 || CompactSize(bumpIndex) || rawTx`, following the field order in [BRC-96 rows 59–60](../../ReferenceRepos/BRCs/transactions/0096.md#L59). Row 58 describes the reverse order. Retain that contradiction and [the existing interoperability evidence](0096.md). Do not implement a second speculative parse or claim the upstream ambiguity is solved.

Test paired encodings of the same transaction, exact bytes consumed, index boundaries, truncation, invalid record tags and canonical reserialization. Report how each byte stream actually parses. Do not assert that every reversed stream is invalid, since some byte sequences may have another valid interpretation. Keep an executable profile verdict separate from the source conflict. A changed pin requires re-adjudication.

## 6 · W3-K08 · Separate merchant confirmation policy from proof validity

**Decision.** The caller selects any minimum confirmation threshold and supplies an authenticated canonical chain view. Do not infer a universal confirmation count from [BRC-67](../../ReferenceRepos/BRCs/transactions/0067.md). The current verifier checks supplied evidence. It cannot attest to a threshold it never received.

Retain same-root/wrong-height, missing anchor and competing-branch checks. If an application policy is already represented, test its explicit threshold on the selected branch. Otherwise keep HOST_ONLY and document the exact missing input. An optional pure comparison can use checked inclusive depth only after canonical membership and height ordering are established. Label it local policy. Test tip inclusion, one short, exact depth, future height and reorg. Do not claim external chain trust.

## Acceptance and reporting

- Keep the existing strict combined command and baseline evidence. [The runner](../../conformance/check_core_wave3.py) currently records a failure for every non-GREEN status. Report the executable verdict separately from coverage disposition. An expected conflict or host boundary may have passing executable witnesses and remains visible in the strict result. Never satisfy it by changing a status literal alone.
- For each repair record the base failure, original fixture ID, source clause, selected interpretation, entry and caller, pre/post state, changed paths, law scope, test commands and local commit. Keep historical red inputs. Use independent controls for the expected failure reason. Do not substitute a new harness for a failing production route.
- Review the privileged-permission change from `8e6da9b` independently. Show the gate blocks use of a standing grant, then supply separately valid fresh approval and check whether the protected operation is still correctly restricted. A denial in an earlier layer cannot establish that a downstream guard ran. Preserve distinct admission and operation outcomes. Revisit the unlanded D12 proof with a stated premise and a compiled test of that premise.
- For every Bend change follow AGENTS.md. Use the pinned Linux/WSL toolchain, module checks, relevant proof prefixes and affected compiled suites with negative controls. Serialize proof work and use default resource bounds. Record each law change in the ledger, refresh evidence and validate review links. Reuse existing Beads by root cause. Preserve unrelated files.
- Run the commands below on the combined revision and report actual results. Keep outstanding requirements visible even if a narrower profile passes. Do not run verify.ps1 or --verdict.

```sh
python -B conformance/check_core_wave3.py --validate
python -B conformance/check_core_wave3.py --self-test
python -B conformance/check_core_wave3.py --track G
python -B conformance/check_core_wave3.py --track F
python -B conformance/check_core_wave3.py --track E
python -B conformance/check_core_wave3.py --track J
python -B conformance/check_core_wave3.py --track K
python -B conformance/check_core_wave3.py
python -B scripts/check_capability_evidence.py
python -B scripts/brc_review_queue.py
git diff --check
```
