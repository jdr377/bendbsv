# Bend core conformance gates

The [requirement inventory](../brc-formalization/REQUIREMENTS.jsonl) is a dated assessment. Keep the original counterexamples reproducible. Use requirement IDs to join a repair to its baseline. A missing current result means unknown. A passing check applies only to its named obligations, entry point and assumptions.

## Work order

Prioritize shared decisions where a wrong answer propagates to many callers. Assign one decision per task, even when several BRCs refer to it. Use existing Beads and list the covered IDs in their notes.

| Order | Pure Bend boundary | Minimum independent challenges |
|---|---|---|
| 1 | BRC-42/43 derivation, BRC-44 restrictions, BRC-100/73/116 authorization | Pinned key bytes and invoice identity, level/name/key/peer separation, alias handling, wrong origin, no grant, valid grant on a reserved operation, no state change on refusal |
| 2 | BRC-1/100 action lifecycle and BRC-29/155 receipt | Change one output, fee or input after approval. Sign from the returned draft. Retry after failed internalization and show one credit after successful replay. |
| 3 | BRC-9/67/74 inclusion and BRC-62/95/96 packages | Same root at a different height, missing dependencies, unrelated transactions, duplicate or conflicting proof data, exact wire round trips |
| 4 | BRC-38/39 recovery | Known external recovery bytes, Unicode equivalence, wrong credentials, export then restore the same identity |

Keep later profiles queued unless they expose a flaw in a shared decision. The first example below uses a coin profile to test application authorization. It does not implement coin payments.

## One acceptance contract per decision

1. **Reviewer** pins the text hash, lines, normative strength, scope, typed inputs, output and effects. Record a conflict or an interpretation explicitly. Resolve ambiguity once before dispatching workers. Use external vectors or independently calculated expectations. Never copy an implementation result into the expected field.
2. **Reviewer** commits the acceptance cases independently. Reproduce the failing decision on the baseline. Include a permitted neighbour to catch blanket rejection, a forbidden neighbour to catch blanket permission, and a deliberately wrong expectation to check the harness. Check the exact diagnostic and post-state. Document which premise the proof assumes and test the code producing that premise.
3. **Worker** claims the existing bead, records the base revision, IDs and files, and works in an isolated worktree. Change the pure module and local proof helpers. Provide proposed law and proof text to the integrator. Do not edit the accepted oracle, driver, spec pins, audit verdicts or shared registries. If the contract is wrong, submit the smallest conflicting example for review.
4. **Integrator** owns shared files and runs one proof normalizer at a time. Check the diff against the approved oracle revision, including its input templates and harness. Merge competing changes to a shared dispatcher serially. Apply the repository law ledger and evidence procedure. Rerun the combined checks on the merge result. Reject missing cases, skips, resource kills, stale hashes and changed expectations as acceptance evidence.
5. **Record** the tested commit, pin, requirement IDs, oracle revision, compiler version, commands, outcomes, proof scope and remaining assumptions in the bead. Retain the check in version control. Require a fresh run for the merge revision. Never inherit a pass from another revision by default. Keep kernel, C, JS and wallet evidence separate. Close a grouped bead only when every assigned obligation is accounted for.

## First contract · bsv-j64p.265 · BRC-100 application request dispatch

[BRC-213 §2](../../ReferenceRepos/BRCs/wallet/0213.md#L92) and [§7.1](../../ReferenceRepos/BRCs/wallet/0213.md#L215) require refusal even with a matching application grant. The chain table at line 71 names Litecoin differently from the general recommendation. The [checker](../../conformance/check_coin_reservations.py) binds BRC-0213-R018 and BRC-0213-R055 to those exact audit anchors and the pinned hash.

Run from the repository root with Python 3.10+ and the pinned Bend toolchain.

```sh
python -B conformance/check_coin_reservations.py
python -B planning/brc-reviews/0100-check.py
python -B scripts/check_capability_evidence.py
python -B scripts/brc_review_queue.py
```

Run the following in Linux or WSL, serially, in addition to the full affected interface100 fixture suite.

```sh
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
bend pkgs/wallet/interface100.bend --check-only
python3 scripts/proof_groups.py --check-prefix bsv_core_brc213_ --check-prefix bsv_av1e_brc44_ --check-prefix bsv_plan_wallet_brc100_engine_ --check-prefix bsv_av1e_brc100_
```

- **Classification** uses [BRC-43 normalization and the request variants](../../pkgs/wallet/interface100.bend#L4935). The checker exercises eight named protocols across eight methods, primary-key recipes, privileged aliases and nearby unreserved names through compiled Bend. Root linkage has no protocol field and already has a separate unconditional BRC-44 denial. The neighbouring linkage cases must reach the missing-host response.
- **Consequence** uses the [law](../../LAWS.bend#L17019) and [proof](../../PROOF.bend#L12012). Assuming classification is true, authorized dispatch returns a specific refusal with original action state and empty events for any host and context. The compiled driver also checks the spending ledger. The grant decision and operation response are distinct.
- **Limits** include classifier completeness beyond the tested inputs, future chain bindings, BRC-214 profile isolation, consumer reachability and host identity. This standalone gate compiles Bend to ESM. It does not certify generated wallet adapters. Later, replay the same decisions through both ABIs and check the host supplies authentic inputs and cannot bypass the decision.
