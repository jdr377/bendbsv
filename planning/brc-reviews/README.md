# Does Bend satisfy this BRC?

**[Find any BRC in the review queue](QUEUE.md)** · [BRC-100 wallet](0100.md) · [BRC-42 key derivation](0042.md) · [BRC-43 invoice identity](0043.md)

Search the queue for a BRC number. Each title opens the pinned text. Read it before looking at the review. The **Trace** link opens the recorded scope, assumptions and direct links to the laws, proofs and fixtures cited by the capability inventory. For example, compare the [recorded BRC-42 evidence](evidence-0001-0050.md#brc-42) with the [BRC-42 assessment](0042.md). The assessment also looks for missing requirements and relevant evidence outside the inventory. **Unreviewed** means the independent judgment is outstanding.

To implement a document, follow [Implement BRC-N end-to-end](../../AGENTS.md#implement-brc-n-end-to-end). For strategic ordering across the three dependency spines (Spine A: keys/crypto/auth, Spine B: transactions/BUMP/BEEF/SPV, Spine C: payments/baskets/BRC-100 convergence), see [CORE-ASSURANCE.md](../CORE-ASSURANCE.md#natural-dependency-pathways-three-spines). The [BRC-42 review](0042.md) and its [one-command replay](../../conformance/brc42/replay.sh) show how to connect a clause, an independent answer, a production caller and a wallet outcome. Adapt the checks to the document.

## First review cycle (historical)

Baseline on 12 December 2026 at BendBSV `25fe912e166729a89cf7931c95bfa462fbd1276c`, wallet `1b6d6ab` and [BRCs at 99ee33e](https://github.com/bsv-blockchain/BRCs/tree/99ee33ea5980313a5c2b01a02a1e42569d981fd6). Exact local file hashes are in the [pin manifest](../brc-coverage.json). The table records the initial inspection. See the dated reassessments on each page for later runs.

| Review | Initial judgment | First unresolved question |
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

### Choosing distinguishing cases

Ask **which plausible bug would pass today's checks?** Derive the answer from the pin by hand, an independent calculation or a published example with provenance. Never capture the implementation's output as its own expected answer. Combine the rows below as needed. These are test designs, not additional BRC requirements.

| Kind of rule | What to demonstrate | What could pass a weaker check? |
|---|---|---|
| Bilateral derivation or signing | Keep published answers. Supply matching parties, verify the projected public key independently and use it to verify a real signature. Vary one party or invoice byte. | BRC-42's published examples each give only one secret. Two one-sided successes cannot show agreement on a shared input. |
| Wire format or parser | Compare exact bytes from an independent encoding. Check length, order, bounds, padding and truncation. Distinguish complete frames from cursor reads with a suffix. Exercise raw input past convenience helpers. | An encoder and decoder can share the same wrong byte order. A JS helper can hide a permissive Bend decoder. |
| Proof or authorization | Hold the evidence valid and change the fact it must bind, such as height, origin, recipient or amount. Check the resulting decision and effects. | Checking only a matching root or an approval flag can authorize the wrong request. |
| Stateful operation | Feed the returned result to the next public call. Observe the actual committed state before and after failure, restart, retry and duplicate delivery where applicable. | A successful create response can be unusable for signing. A seen mark can suppress a failed credit. |
| Host fact or interaction | Supply valid, missing, stale and contradictory facts. Observe the real caller's ordering, refusal or disclosure at the relevant boundary. | A mocked progress event can name the right address while the lookup queries the wrong one. |
| Advisory text | Extract any embedded rules first. Explain why the remaining text has no executable effect. | Treating a title as an API requirement would invent a token protocol for BRC-20. |

Changing an expected byte tests the comparator. Changing a production rule tests the law or fixture. Changing a bridge reply tests whether the caller uses it. State which check failed and what it establishes. For paired operations, exercise each party with only the inputs that party receives.

### How to extend a review

1. After reading the pin, reconcile the [requirement records](../brc-formalization/README.md#evidence-maintenance). Preserve IDs when splitting compound rules. Check units, quantifiers, ordering, multiplicity, defaults and exceptions. Explain any disagreement with past judgments.
2. In the numbered page, connect each requirement to the reachable code, exact theorem and proof or gap, case IDs, surface results and host duties. Name the public call a developer should use, what it returns and what the next call needs. Group rows sharing the same evidence. Keep one replay command and a short receipt with pin, tested source, build and consumer revisions. Distinguish a later evidence-only commit.
3. Update affected JSON verdicts and their human summaries from fresh evidence. Recheck the [build inputs](../../adapters/consumer/build.py), transitive dependencies and actual callers when reusing a result. Keep bindings to named symbols or executable cases. The validators below check references. A changed body or stale artifact needs reassessment.
4. Claim document-wide conformance only when every obligation has a disposition, all applicable mandatory behavior is established, SHOULD deviations are explained and the consumer claims are supported. List unsupported options and assumptions. For unfinished work, link the outstanding requirement IDs and first unmet check to the responsible Bead.

Use the following row for new pages named with a four-digit number. The queue generator picks up a new page as a review in progress. Pair each linked law and proof on the same line in matching order.

| Pinned clause and strength | Required behavior and exceptions | Bend path | Law and proof scope | Fixture and result | C / JS / wallet | Judgment and next check |
|---|---|---|---|---|---|---|
| Section and lines | Valid and invalid cases | Entry through commit | Exact links, premises or gap | Independent oracle and negative case | Reachable surface or host duty | Verdict, bounds and Bead |

## Original review assignments

The [full queue](QUEUE.md) indexes the original audit under `bsv-av1e`. For current priorities and holds see [CORE-ASSURANCE.md](../CORE-ASSURANCE.md). A direct assignment starts with the named BRC.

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

Use `python -B scripts/brc_review_queue.py --write` to refresh `QUEUE.md` and the generated `evidence-*.md` files after updating the inventory or adding a review. Keep human judgments in the numbered review pages. Check the changed records from the repository root.

```sh
python -B planning/brc-formalization/scripts/validate.py
python -B scripts/brc_review_queue.py
python -B scripts/check_capability_evidence.py
```
