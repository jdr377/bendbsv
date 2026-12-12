# Does Bend satisfy this BRC?

**[Find any BRC in the review queue](QUEUE.md)** · [BRC-100 wallet](0100.md) · [BRC-42 key derivation](0042.md) · [BRC-43 invoice identity](0043.md)

Search the queue for a BRC number. Each title opens the pinned text. Read it before looking at the review. The **Trace** link opens the recorded scope, assumptions and direct links to the laws, proofs and fixtures cited by the capability inventory. For example, compare the [recorded BRC-42 evidence](evidence-0001-0050.md#brc-42) with the [BRC-42 assessment](0042.md). The assessment also looks for missing requirements and relevant evidence outside the inventory. **Unreviewed** means the independent judgment is outstanding.

## First review cycle

Baseline on 12 December 2026 at BendBSV `25fe912e166729a89cf7931c95bfa462fbd1276c`, wallet `1b6d6ab` and [BRCs at 99ee33e](https://github.com/bsv-blockchain/BRCs/tree/99ee33ea5980313a5c2b01a02a1e42569d981fd6). Exact local file hashes are in the [pin manifest](../brc-coverage.json). Each page is a partial review. The cited sources and fixtures were inspected. No new Bend, kernel or consumer run is claimed by these pages.

| Review | Current judgment | First unresolved question |
|---|---|---|
| [100](0100.md) | Typed creation and signing repaired in tested cases. History and default limits checked in the typed engine. | Can independent clients complete the same lifecycle across a restart? |
| [42](0042.md) | Construction aligns in the inspected paths. Containment and general agreement remain open. | What guarantees that both parties obtain the same child public key and only a protected signer sees the private key? |
| [43](0043.md) | Policy and derivation share normalization. Key ID vectors pass in C and JS. | Do all hosts authenticate the origin and enforce the permission decision before derivation? |

## How to judge a clause

| Judgment | Evidence needed |
|---|---|
| Aligned in scope | Name the supported domain, entry point and evidence. State any excluded cases. |
| Partial | Identify the missing requirement, domain or consumer. |
| Contradiction | Give a distinguishing input or reachable branch and compare the specified and implemented outcomes. |
| Insufficient evidence | Identify which implication or cross-layer equivalence remains unestablished. |
| Host obligation | Identify the actor, data and trust boundary. Check that the interface can enforce or convey the obligation. |
| Ambiguous | Record both readings, the local choice and interoperability evidence. |
| Unreviewed | No fresh judgment. A passing test or a closed repair issue cannot promote this status. |

Keep **contract**, **executed vectors**, **quantified proof** and **kernel verdict** separate. A closed law covers its stated input. A theorem about handling a rejected request starts after rejection. It cannot establish that all forbidden requests reach that branch. The [evidence checker](../../scripts/check_capability_evidence.py) validates references and scope. Completeness against the English text requires independent review.

### How to extend a review

1. Read the pinned document independently. List each actor, operation, domain, MUST, SHOULD, MAY, default, exception, interaction and required failure effect. Mark historical and advisory passages. Keep any stricter local policy separate. Consult [earlier spot checks](../brc-spot-checks/SUMMARY.md) afterwards.
2. Write the expected relation before reading the implementation. Include a valid witness, a near miss and a case in which the rule does not apply. Check quantifiers, units, inclusivity, ordering, multiplicity, duplicates and whether an exception removes an obligation or prohibits an action.
3. Trace the reachable entry point through validation, permission, execution, result and state commit. Compare the exact law's assumptions and conclusion with the requirement. Open the paired proof. Record a missing law explicitly. A proof of rejection alone permits an implementation that rejects every input.
4. Follow the [build inputs](../../adapters/consumer/build.py#L119), both bridges, host wrappers and an independent wallet. Compare bytes, errors, state and events with independent expectations. C and JS can share a bug. Check caller-visible behavior using only public results.
5. Record a dated finding, source revisions, requirement, code, paired law and proof, fixture, observations, C and JS paths, host assumptions and an open issue for each gap. Reassess when a pin, relevant source, law, adapter or dependency changes. Keep prior judgments attributable to their revision in Git.
6. Only mark a whole BRC conforming when every normative obligation has a disposition, all mandatory behavior in the claimed domain is established, deviations from SHOULD are explained and the downstream claims are supported. State the domain and any conditions on the host.

Use the following row for new pages named with a four-digit number. The queue generator picks up a new page as a review in progress. Pair each linked law and proof on the same line in matching order.

| Pinned clause and strength | Required behavior and exceptions | Bend path | Law and proof scope | Fixture and result | C / JS / wallet | Judgment and next check |
|---|---|---|---|---|---|---|
| Section and lines | Valid and invalid cases | Entry through commit | Exact links, premises or gap | Independent oracle and negative case | Reachable surface or host duty | Verdict, bounds and Bead |

## Priorities and ownership

Epic `bsv-av1e` tracks review work. Start with the first three standards in order. The [full queue](QUEUE.md) assigns each active standard to one review task. Priority reflects effects on funds, keys, recovery and shared dependencies. Incoming document links are an approximate measure of reuse. They order the remaining work after the named groups. Deferred rows retain the catalogue disposition.

| Order | Review group | Beads |
|---|---|---|
| P0 01–03 | Wallet interface, bilateral derivation, invoice identity | `bsv-av1e.1`–`.3` |
| P0 04–06 | Namespace restrictions, transaction and Script primitives, payment verification and BEEF | `bsv-av1e.10`–`.12` |
| P0 07–09 | Receipt and spending, permissions, backup and recovery | `bsv-av1e.13`–`.15` |
| P0 10 | Independent C and JS payment lifecycle | `bsv-av1e.16` |
| P1 11–14 | Signatures and encryption, proof formats, wallet history, identity | `bsv-av1e.17`–`.20` |
| P2 15–16 | Asset custody, then remaining active standards | `bsv-av1e.21`–`.22` |

The first repair tasks cover draft integrity, create/sign responses, UTF-8, permission identity, signer boundaries and history fields (`bsv-av1e.4`–`.9`). Keep repairs distinct from the subsequent independent assessment.

### Cross-wallet acceptance test

Use synthetic funds and deterministic inputs. Have a C client create and sign, then a JS client verify the requested script and amount, import, restart and spend. Reverse the roles. Restore into fresh storage and check spendability again. Compare independent expected bytes, emitted events, balance, reservations and durable derivation metadata. Repeat with a changed recipient, short amount, wrong height, denied grant and failed storage commit. Confirm that rejected operations leave the previous state intact and that a valid retry succeeds exactly once.

### Resource bounds and maintenance

Start with inspection and small counterexamples. Use structural proofs for general invariants and compiled fixtures for full-width curves, signatures, KDFs and long wire transcripts. For a Bend change follow [AGENTS.md](../../AGENTS.md), including module checks, affected proof prefixes, compiled negative controls, the [law ledger](../LEGACY-LAW-SCOPE.md) and updated evidence. Use the default watchdog limits and one proof normalizer at a time. Leave resource-limited cases open. Record kernel qualification separately.

Reading these pages needs no local reference checkout. Running `python scripts/brc_review_queue.py` from the repository root requires the pinned documents in `ReferenceRepos/BRCs`. The script checks their hashes allowing LF/CRLF checkout differences, regenerates the expected queue and evidence pages in memory, and checks the review citations. It checks line bounds, fixture identifiers and matching law/proof names. It cannot detect a change in meaning at the same source location.

Use `python scripts/brc_review_queue.py --write` to refresh `QUEUE.md` and the generated `evidence-*.md` files after updating the inventory or adding a review. Keep human judgments in the numbered review pages. Run `python scripts/check_capability_evidence.py` separately for the underlying evidence bindings. Neither check establishes semantic completeness.
