# Ember wave 6 · Eight Beads from pinned clauses to wallet-facing decisions

## Launch prompt

> Read AGENTS.md, planning/brc-reviews/CORE-GATES.md and this document. Coordinate all eight named Beads A–H and integration I1–I4. Start from current HEAD and record the exact revisions. Reproduce each claim before changing code. Run independent workers in isolated worktrees, serialize shared files and expensive verification, commit locally, and keep going on independent items if one is blocked. Never run scripts/verify.ps1 directly, indirectly, via a build target or via another agent. Only the user runs the full gate. Never run --verdict, push, use real wallet data or send real transactions. Report actual closures, open subrequirements and tested commits.

This is a repair wave. Deliver **eight Bead dispositions, 48 acceptance packages and a retained focused runner**. No case quota. Each numbered item below is a package with positive, negative and nearest-boundary evidence, or an explicit absence or specification conflict. A card passing a helper test alone cannot close its parent.

## Intake and assignment

- The Wave 5 baseline is BendBSV `f7d5f45` and sibling wallet `c14247e`. Start from the later revision containing this handoff and preserve the coordinator's CLI fixture and gate changes. Verify actual HEAD and worktree status in both repositories. Read the sibling guidelines before touching it. No changes to the verification orchestrator in this assignment.
- Read each live `bd show <id>` including scope, dependencies, notes and acceptance criteria. Claim only assigned open work. The [formalization inventory](../brc-formalization/REQUIREMENTS.jsonl) is a historical snapshot. Reuse the exact requirement IDs. Verify the local file hash against [coverage pins](../brc-coverage.json). Read the actual clauses before treating a historic report as an error. Preserve MUST, SHOULD, MAY, local policy and interoperability decisions separately.
- Assign one owner per track. Begin A, B, C and D as slots allow. Start E, F, G and H as capacity frees. Use one writer for each shared module, including interface100.bend, shared codecs and wallet adapters. Claim specific paths before editing. Workers may supply local proof helpers. One integrator owns shared LAWS.bend, PROOF.bend, the scope ledger, library exports, common manifests and evidence. Merge sequentially and rerun on the combined revision.
- Run `python -B conformance/check_core_wave3.py --validate` and `--self-test` first. Establish the actual base with `python -B conformance/check_core_wave3.py --execution-only` on a clean revision. Preserve strict J03 conflict reporting and the exact existing BRC-96 pin. A check failing because a worktree is dirty is not a protocol outcome.
- Review lightweight candidates first, then write frozen acceptance inputs in `conformance/core-wave-6/<track>/`. Use the existing fixture drivers where possible. Prefer a small independent standard-library generator with fixed witnesses to a large blob of duplicated data. Commit the disputed case before repairing its implementation. No tuning the expected answer to Bend output.

## Worker prompt

> Own track A and its named Bead only (substitute the assigned letter). Execute its six packages. First trace every clause to a reachable pure Bend symbol, its caller, and the test currently exercising it. Reproduce suspected contradictions on the recorded base with synthetic offline inputs. Preserve an independently justified oracle and an altered-expectation control. Repair confirmed defects in place in Bend. Then demonstrate parity on specified consumers. Keep the public v2 surface compatible. Do not touch other agents' work, shared proof registries or the verification orchestrator. Never run verify.ps1 or --verdict. Do not delegate further or push. Return local commits, relevant exact commands, failures before and after, remaining assumptions and a suggested Bead disposition.

### A · bsv-j64p.265 · Authorization and actual enforcement

Read BRC-0116-R038, BRC-0181-R019/R025/R030, BRC-0213-R018/R055 and BRC-0214-R014/R018. Review [Wave 5 decisions](EMBER-SWEEP-5.md), [spend policy](../../pkgs/protocols/spend_policy.bend) and [wallet permissions](../../pkgs/wallet/permissions.bend). Several historical findings already have repairs. Confirm each independently.

1. Demonstrate the current reference wallet behaviour for absent approval provider, explicit approval, refusal, provider error and no-seek. Use a protected operation. Preserve permitted public operations. A missing provider must not invent user consent. Keep the decision in Bend and the authenticated event source in the host.
2. Bind a privileged request to a fresh decision for the same caller, method, peer and scope. Show stale or unrelated events cannot authorize it. Separately test the downstream namespace refusal once approval genuinely passes.
3. Trace reserve_draft_spend, all standalone reserve helpers and signing authorization. Show the exact policy, current revision, draft commitment, previous outputs and builder report used. Compare altered payout, change, input and fee with unchanged approval. Determine whether the signed envelope's destination-specific caps survive projection, including two destinations with unequal caps.
4. Test active freeze, revocation, supersession, clock expiry and missing durable state between reservation and signing. Verify that a denied attempt has no signing effect and that its own held inputs remain releasable under the specified settlement contract. Include overlap and pending-window pruning.
5. Run the retained coin checks and demonstrate BRC-214 cross-profile isolation at the actual dispatch path. Document uncovered paths separately. A standing-grant denial alone cannot prove the downstream guard ran.
6. Locate a real caller for the autonomous profile. If absent, demonstrate a production-facing pure library entry with an independent offline caller using deterministic storage and clock inputs. Record the absent deployment as an explicit gap. Do not add an unattended signing service or enable live broadcast.

### B · bsv-j64p.268 · Compressed keys, identifiers and HMAC

Partition by parser if necessary. These are separate obligations on one Bead. Do not close it after the first parser passes.

1. BRC-0125-R007 PeerPay and BRC-0202-R007 DID. Test the actual decoders with valid compressed keys and well-shaped invalid curve points. Separate string grammar from curve membership and require the latter where the clause calls for a real key.
2. BRC-0370-R014 grant keys. Test both parities, invalid lengths and prefixes, x outside the field, non-residue and malformed nested grant values. Exercise the eventual verifier, not just a prefix helper.
3. BRC-0167-R003 CHIRP identifiers. Reconstruct the pinned encoding and decoding requirements. Test invalid alphabet, valid-alphabet wrong decoded size, leading zeros and specified integrity checks. Avoid adding a checksum rule absent from the pin.
4. BRC-0117-R004 exact destination size. Test 19, 20, 21 and empty byte strings at the parser and actual consuming path. BRC-0232-R007 MIME accounting. Exercise empty, exact and over-limit values across multiple components. Verify bounded consumption on a small malicious length declaration.
5. [BRC-56](../../ReferenceRepos/BRCs/wallet/0056.md) R009. Independently reproduce minimal shared-key encoding and all published HMAC bytes. Include a leading-zero witness and distinguish HMAC key length from the 32-byte output. Retain BRC-2 encryption controls so its own normalization is unchanged.
6. Reuse the canonical Bend curve and encoding primitives. Trace each repaired parser to a public entry or document the missing exposure. Test that authenticated failures cannot be treated as a successful empty or fallback value. Record all seven requirement dispositions.

### C · bsv-av1e.29 · BRC-12 transaction frame

Read [the frame header and payload](../../ReferenceRepos/BRCs/transactions/0012.md#L47) and [prior review](0012.md). Keep plain raw transaction decoding intact.

1. Independently construct a frame from a known valid transaction. Pin every byte offset, magic, protocol version, frame version and reserved byte. Distinguish the multicast format.
2. Decode the 44-byte header with bounded checks. Truncate at each field boundary. Include wrong magic, version and reserved byte.
3. Bind the declared big-endian payload length to actual remaining bytes. Reject impossible counts without allocating the claimed length. Distinguish stream and exact-input semantics.
4. Recompute the transaction ID in internal byte order. Test changed payload, reversed hash and a valid unrelated raw transaction.
5. Add canonical encode and decode round trips. Prove a small header or length invariant and put complete transactions in compiled fixtures.
6. Expose the same checked operation to independent native C and JS callers using normal consumer conventions. Compare bytes, error classes and leftover consumption. Keep legacy raw decoding tests green.

### D · bsv-av1e.30 · BRC-16 P2PKH and Base58Check

Read [BRC-16](../../ReferenceRepos/BRCs/scripts/0016.md) and [review](0016.md).

1. Implement or confirm pure Bend encoding of a 20-byte public-key hash with pinned mainnet and testnet versions and checked checksum. Use independent known-address examples.
2. Decode leading zeros, all-zero hash, incorrect version, excluded characters, wrong decoded length and checksum mutation. Bound input before expensive work.
3. Verify canonical P2PKH script creation and extraction, rejecting near-miss templates and truncations. Distinguish script payload and network metadata.
4. Compose address → script → address with explicit network. Do not recover a network from script bytes alone. Require precise rejection for mismatched requested network.
5. Add a structural round-trip or byte-preservation proof under explicit premises and compiled digest/Base58Check fixtures. Test C and JS against identical bytes.
6. Trace sibling JS and native address conversion. Adopt the checked interface for existing supported paths where compatible, leaving display and storage to the host. Exercise offline address creation and payment construction with no broadcast.

### E · bsv-av1e.33 · BRC-74 checked BUMP encoding and algebra

Read [BRC-74](../../ReferenceRepos/BRCs/transactions/0074.md), [review](0074.md) and track I. Preserve the previous U64 carry and extraction repairs.

1. Establish which public paths accept typed trees versus arbitrary bytes. Enforce the documented order and validity before serialization. Keep internal trusted helpers clearly scoped.
2. Test offsets and block heights around U32 carry and CompactSize transitions. Do not narrow a U64 or round through JS Number. Reject unrepresentable values explicitly.
3. Implement the required JSON round trip or document a precisely bounded unsupported domain. Test byte order, flags, missing members, duplicate offsets, malformed hashes and exact number handling.
4. Pair tiny independent odd-width trees with duplicate-last and missing-sibling variants. Check the root for every target and preserve the difference between a computed root and a trusted chain anchor.
5. Attempt quantified odd-tail correctness and compatible merge idempotence over the real supporting functions. State canonicality and compatibility premises. Where an induction step stalls, report the exact stuck goal and preserve the original obligation.
6. Exercise checked encoding and decoding through the public library and existing consumer paths. Require the same target set and roots after merge, trim, conversion and reparse. Track any remaining public exposure gaps.

### F · bsv-av1e.34 · BEEF and Atomic BEEF

Use [62](../../ReferenceRepos/BRCs/transactions/0062.md), [95](../../ReferenceRepos/BRCs/transactions/0095.md), [96](../../ReferenceRepos/BRCs/transactions/0096.md) and [package evidence](transaction-packages/check.py).

1. Reproduce or disprove the historical V1 graph-mode CLI dispatch gap in cli/verify_core.bend using a genuine v1 package. Dispatch by version with explicit rejection of unknown versions. Retain valid V2 and Atomic controls.
2. Check the actual V2 serializer rejects wrong txid widths, invalid record variants and out-of-range proof indices before returning bytes. Repeat on typed inputs that bypass wire parsing.
3. Check Atomic subject width, subject membership, dependency closure and trailing bytes with exact diagnostics. Preserve valid general packages containing unrelated records where permitted.
4. Test terminal-record preservation with one and several records, mixed proof presence, and CompactSize index 252/253. Keep J03 index-first encoding and the reverse-order counterexample intact.
5. Establish a meaningful round-trip or preservation theorem for a bounded structural component, with full-width examples in compiled tests. Test graph validation against malformed, forward and missing dependencies.
6. Rebuild the CLI core independently with the bounded repository harness. Run the retained CLI driver against that fresh artifact, checking exact IDs including certificate cases. Do not invoke the verification orchestrator. Compare existing C and JS package boundaries to Bend.

### G · bsv-av1e.35 · Receiving money and retry safety

Use [29](../../ReferenceRepos/BRCs/payments/0029.md), [155](../../ReferenceRepos/BRCs/wallet/0155.md), [receipts](payment-receipt-spend/check.py) and [discovery](../../pkgs/protocols/receive_discovery.bend).

1. Compare permitted derivation prefix and suffix inputs across the pins, interface100, actions100, C and JS. Resolve a BRC-100 type restriction separately from a BRC-29 transformation. Never silently change the bytes used to derive funds.
2. Exercise arbitrary permitted UTF-8, literal Base64-looking text, padding, case, composed and decomposed Unicode, and malformed bytes. Pin sender script and recipient ownership independently.
3. Trace the real discovery decision through successful and failed internalization. Include failed retry, repeated completion and one payment with two distinct valid output indices.
4. Check candidate state, failed save, adoption, supplied snapshot restart, unsee, reorg and rediscovery. State explicitly which atomicity guarantees require the storage host.
5. Expose the pure state transitions in the public library and intended consumer surfaces where missing. Use an independent caller driving state, not a host reimplementation of seen-state logic.
6. Run a synthetic receive-to-spend trace across Bend and both consumers. Show one credit, correct output ownership and no spend after an unverified hint. No live network, funds or broadcast.

### H · bsv-h1wa.10 · HTTP payment contracts

Read [121](../../ReferenceRepos/BRCs/payments/0121.md), [166](../../ReferenceRepos/BRCs/payments/0166.md), BRC-120 and pkgs/protocols/http402.bend. Reconcile overlapping obligations under bsv-j64p.267 without closing unrelated children.

1. Reconstruct the exact raw time bytes and the specified Base64 derivation suffix independently. Use values that distinguish raw, encoded, padded, double-encoded and altered time.
2. Bind typed payer and recipient identities, amount, invoice components and expected output script. Mutate one dimension at a time while keeping the transaction internally valid.
3. Verify one valid base BRC-166 payload without importing optional detached receipt requirements. Test any optional signature profile separately and refuse altered signatures where required.
4. Distinguish malformed package, untrusted chain context, wrong intended payment, valid payment and duplicate handling. Reuse reviewed SPV validators.
5. Reconcile BRC-120 header-shape evidence with actual verification. Never claim payment acceptance from parsing a header. Update affected documentation and evidence references.
6. Execute one offline request → challenge → payment → verification transcript per supported profile, including a wrong-recipient negative control and an independently altered expectation. No HTTP requests or live transactions.

## Integration

**I1 · Reproducibility.** Add `conformance/check_core_wave6.py` with per-track selection, structural validation, self-tests and an aggregate run. Register explicit package IDs A01–H06 and cite exact pins, status, tested scope, input fingerprints, production symbols and expected effects. Missing rows, stale evidence, duplicate IDs, renamed substitutes, empty suites and driver crashes must fail. Verify a mutated output or state field is rejected for the intended reason in every track. Record artifacts, dependency fingerprints and tested SHA separately from the frozen oracle. Do not depend on scratch logs or a previously installed core.

**I2 · Proofs and builds.** Follow AGENTS.md exactly. Use pinned Linux/WSL tools, default resource limits and one proof normalizer at a time. Check changed Bend modules, affected proof namespaces, compiled fixtures, negative controls and public library reachability. Track every law change in the ledger. Validate capability evidence and the review queue. Build consumer artifacts once per final dependency revision. Recheck the sibling wallet against the newly built core in an isolated installation. Reproduce the prior stale-core run_all.mjs failure separately from any new regression. Never change an expected result to accommodate stale artifacts.

**I3 · Beads and rate measurement.** Create a track-to-Bead table with original scope, named tests, remaining gaps, accepted commits and actual closure state. Do not close a Bead for a partial delivery. Reconcile the apparent 32 still-open audit duplicates under bsv-j64p against closed assessment records. Confirm exact requirement scope, references and absence of unique work before marking a duplicate. Preserve a link to its canonical assessment and any open implementation follow-up. Avoid bulk status changes. Report bookkeeping separately from completed implementation. Record starting and ending non-epic counts, new issues, reopened issues, completed repairs, blocked items and wall time. This is the input for a reliable forecast.

**I4 · Final integration.** Run each changed suite and negative control, combined wave-six checks, the previous retained runner in execution-only mode on a clean commit, the fresh CLI acceptance suite, and both repositories' relevant offline tests. Report J03 separately. Keep old coverage intact. Verify git status and diff checks. Preserve any unresolved failures with minimal reproducers, exact commands and next actions. Never represent a standalone test, proof-group preflight or synthetic host as kernel qualification, full verification or deployed wallet behaviour. Stop without pushing or running verify.ps1.


## Outcome (Wave 7 integration, 2026-12-16)

Wave 6 integration completed in Wave 7 (see ../core-wave-7/REPORT.md): pending B laws landed, four expensive closed laws moved to fixtures with executed parity, C frame laws + OP_TX_FRAME=30 consumer op landed, library exposure caps 37/38/39/1009/1010/1011 added, `conformance/check_core_wave6.py` delivered. Open subrequirements (E05 induction, radix, BRC-155 consumer ops, BRC-38/39 production codec/Argon2id) remain tracked on their Beads. Wave-3 execution-only baseline: combined INCOMPLETE on this host (no Node in WSL; G/I pure-Bend lanes PASS, J03 SPEC_CONFLICT preserved).
