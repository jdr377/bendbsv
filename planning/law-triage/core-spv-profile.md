# SPV fee and locktime profiles

Decision bead bsv-plan-core-spv-fee-profile. Reviewed repository
cd40ac93fb0e83c359327742b30678d1d1fbe566 and BRC corpus
99ee33ea5980313a5c2b01a02a1e42569d981fd6.

## Requirements and observed behavior

| Requirement | Current implementation | Finding |
| --- | --- | --- |
| BRC-9 Specification steps 7 and 13. Inputs cover outputs, and the transaction meets the selected fee model. | validate_standard.conservation rejects input totals below output totals. verify_unmined.values then compares the U64 fee against the caller's inclusive minimum. | Equality is valid for the conservation step. Whether a zero fee is sufficient depends on the selected model. The absolute satoshi floor alone provides no rate calculation. |
| BRC-67 Verification Steps 1–3 and Check Fees. For the received subject transaction, check every input's Script, resolve legitimate input ancestry, and require input value strictly above output value. | Unmined records route through verify_unmined, including the same inclusive fee floor. The CLI defaults that floor to zero, accepts explicit zero, and has a single success contract for both claimed profiles. | Zero fee passes the fee branch. A later failure may still reject the transaction. No general BRC-67 receipt claim follows from a generic package success. |
| BRC-9 Specification steps 8–9. Match the invoice locktime and enforce the future-locktime sequence restriction, with the stated payment-channel exception. BRC-67 Verification Step 4. Match the expected locktime and every input sequence. | check_finality returns success for locktime zero or all sequences max. Otherwise it requires a supplied cutoff and accepts strictly below it, using height below 500000000 and median time past at or above 500000000. | Absolute finality and matching caller payment terms are distinct. A final transaction can have the wrong locktime or input sequence. Neither invoice validation nor relative sequence locks are established by this check. |
| BRC-9 Status Note and Specification steps 1–6 and 12. | Current flows use BEEF/Atomic BEEF with caller-trusted anchors and no BRC-8/mAPI processing. Package success does not compare requested invoice outputs. | Describe the bounded modern package path and its chain-adapter assumptions. Invoice output matching and legacy checks remain outside this operation. |

Sources: [BRC-9](../../ReferenceRepos/BRCs/transactions/0009.md#specification),
[BRC-67](../../ReferenceRepos/BRCs/transactions/0067.md#verification-steps),
[value validation](../../pkgs/transactions/validate.bend#L343),
[fee and finality implementation](../../pkgs/merkle/spv_package.bend#L245).

## Public caller matrix

| Caller | Path and current guarantee |
| --- | --- |
| Library v2, generic BEEF V1/V2 and Atomic BEEF | verify_beef_spv projects V1 to V2, and verify_atomic_spv checks subject closure and returns the explicit Atomic subject. Plain BEEF returns the last verified raw record's txid. Both verify the anchored graph and use the caller's package fee and finality policy for each unmined record. Mined records enter the source prefix with fee contribution zero and skip spend replay. FullSpvVerified carries aggregate unmined fees. That sum cannot establish subject fee positivity. |
| CLI spv-spend, default Atomic mode or explicit BEEF mode | verify.mjs parses the policy and verify_core.bend makes a PackagePolicy for those same paths. An absent/null fee field and explicit zero both give zero. The optional finality JSON supplies cutoff values. The spending transaction supplies the observed fields, so the caller cannot independently state terms in the current schema. The CLI README currently describes the operation as full BRC-9/67. |
| Library v2 direct verify_unmined | Checks absolute finality, value arithmetic, minimum fee and every Script using supplied resolved outputs. It has no chain view and cannot alone establish provenance or receipt terms. |
| BRC-100 createAction and signAction | Library Interface100 passes its trusted WalletEngineContext policy. createAction verifies supplied input BEEF as a source package, or proceeds with resolved sources when BEEF is absent. signAction applies unlocking scripts and sequences and calls verify_unmined on the local draft. Neither call establishes a received counterparty payment profile. |
| BRC-100 internalizeAction | Library Interface100 passes the same caller policy to verify_atomic_spv before remittance output checks and state updates. The pinned BRC-100 §10 Payment Internalization requires BRC-67 for received payments. The existing request and context have no independently supplied payment terms and the zero-floor policy can reach this path. The mined subject inclusion path has the same fee/Script evidence limit as the generic library path. |

Sources: [library descriptors](../../library.bend#L125),
[CLI contract](../../cli/README.md#operation-spv-spend),
[CLI dispatch](../../cli/verify.mjs#L402),
[compiled CLI route](../../cli/verify_core.bend#L481),
[BRC-100 transaction verification](../../ReferenceRepos/BRCs/wallet/0100.md#6-transaction-verification-with-brc-67-and-brc-62),
[BRC-100 payment internalization](../../ReferenceRepos/BRCs/wallet/0100.md#10-payment-internalization-with-brc-29),
[wallet actions](../../pkgs/wallet/actions100.bend#L1104),
[engine context dispatch](../../pkgs/wallet/interface100.bend#L4013).

## Implementation decision

Use one follow-up, bsv-spv-receipt-profile, for the SPV receipt contract.
Keep the existing caller-policy primitive and v2 type/signature contracts.
Enforce receipt checks at the explicitly documented receipt boundary,
using the same package validation and checked per-record values. Treat
the requested minimum fee as a separate per-unmined-record policy.

1. For the CLI spv-spend operation, default to the BRC-67 receipt profile.
   Provide an explicit generic package profile for callers using the
   existing bounded conservation/finality policy. A generic result stays
   scoped to package verification. Describe BRC-9 as a source of scoped
   checks and record invoice/output and chain-policy prerequisites.
2. In the receipt profile, bind the fee and terms to the exact received
   subject. Use the explicit Atomic subject or the final raw BEEF record
   already returned as the subject. Require its independently checked fee
   to be positive and the package to satisfy the caller's existing fee
   floor. Keep Script and graph checks for unmined ancestors under the
   existing package policy. A positive ancestor fee must never substitute
   for a zero or unknown subject fee. A mined subject that only has
   inclusion evidence cannot yield a checked receipt result. Report a
   typed missing-context/dependency outcome there, and preserve the
   generic anchored-package success under its own scope.
3. Compare serialized subject locktime and every input sequence in order
   with caller-supplied terms. The no-terms profile uses locktime zero plus
   UINT_MAX sequences, the BRC-67 defaults. Support nondefault terms via
   an additive, validated payment_terms input to the CLI. For an explicit
   sequence list, its length must match exactly. Pay particular attention
   to locktime zero or an all-final sequence list: absolute finality
   still cannot authorize a mismatch. A matched active locktime still
   needs the existing authenticated cutoff and strict comparison. Trust
   for both the terms and cutoff belongs to the caller. Leave relative
   sequence-lock enforcement and the BRC-9 payment-channel exception out
   of the receipt claim.
4. Align the BRC-100 received-payment claim with evidence in the same
   follow-up. For internalizeAction using the existing request, enforce
   the default receipt terms and positive subject fee on unmined
   payments before updating state. Document the externally supplied
   authorization boundary for nondefault payment terms. Preserve a
   separately scoped confirmed-payment path when the BRC-100 adapter
   relies on checked inclusion. Its current PackageResult and adapter
   response carry no independent subject fee or Script replay evidence.
   BRC-100 full receipt approval for mined or nondefault terms remains
   open until the adapter can demonstrate the missing checks. Keep that
   explicit in the existing release and C/JS consumer design checklist.
   Funding packages and local draft signing stay caller-policy driven.

The worker's existing bsv-plan-core-spv-evidence-boundary bead can be
completed first. It should cite the checks that actually execute today,
remove any suggestion that absolute finality validates invoice terms,
and leave behavior changes to the receipt task. AGENTS.md §6 controls
claims where cli/README.md:199 or library.bend:125/138 use broader words.

## Verification and fixture acceptance

An independent Python parser decoded five retained signed packages and
verified subject hashes, satoshi totals, locktime and every subject
sequence. The BEEF and Atomic V1/V2 multi-hop lanes each pay 300 then
200 satoshis. spv-single-signed-beef pays exactly one satoshi. All five
subjects use locktime zero and UINT_MAX sequences. An independent
arithmetic check covered zero, one, floor equality, below floor and
overspend. The absolute-finality check covered seven cases including
missing context, height equality, MTP equality and the 500000000 split.
These are source and fixture observations for this planning bead.

Retain the existing native/ESM package and CLI positives and typed
negatives. Add independently authored, valid Script cases for a zero-fee
subject under both scopes, one satoshi, positive ancestor with zero
subject fee, below-caller-floor and a mined subject with inclusion
evidence only. For payment terms, add matching defaults, matching
explicit nondefault terms, wrong locktime, wrong later input sequence,
wrong number of sequences and active locktime at and below the cutoff
with and without context. Hold accounting and Script behavior fixed
when changing the target property. Include unmined wallet internalize
positive and negative runs that verify no state mutation on rejection.
An altered expected result must fail the retained gate.

The two retained finality laws establish cutoff equality rejection and
the all-final-sequences bypass. The quantified Script-terminal law
establishes result translation only. None attests to payment terms.
The current compiled package positives and fee-underflow case and the
CLI fee-floor rejection do not exercise zero-fee receipt rejection.
This assessment adds or modifies no laws. New behavior and its verified
evidence belong to the implementation bead.

[Package fixtures](../../conformance/fixtures/spv-package/fixtures.jsonl)
[CLI fixtures](../../conformance/fixtures/batch-v-main/verify/fixtures.jsonl)

## Post-review triage update (2026-12-07)

- **`bsv_plan_spv_receipt_mined_confirmed_allowed` — STRENGTHENED / KEEP (BRC-100 confirmed-inclusion scope, explicitly separated from BRC-67 `ReceiptVerified`):** Previously `check_receipt_subject.mined(True{}, ...)` returned `Done{ReceiptVerified{txid, U64{0,0}, total}}`, reusing the strict BRC-67 receipt constructor without running `check_payment_terms` or positive-fee verification. `ReceiptResult` now carries a distinct `ConfirmedInclusionVerified{txid, total_fee}` constructor for the opt-in `allow_mined=True` path; `verify_beef_receipt` and `verify_atomic_receipt` pass `allow_mined=False`, and both `cli/verify_core.bend` and `adapters/consumer/bridge.bend` fail closed (`MinedSubjectMissingSpendEvidence`) if `ConfirmedInclusionVerified` ever reaches a strict receipt boundary.
