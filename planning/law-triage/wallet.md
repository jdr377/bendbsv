# Wallet law assessment

This assessment for `bsv-plan-law-assess-wallet` is pinned to
`814b37107f745cb0dadcfe7ea60c3ba8f3912ed6` and BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. All 134 wallet laws
from the [original inventory](inventory.json) are in scope. Another
118 laws landed before the assessed revision. The [per-law ledger](wallet.jsonl)
records 167 fixed invocations and 85 quantified statements with their
proof dependencies and evidence bindings.

| Disposition | Rows | First apply batch |
|---|---:|---:|
| KEEP | 215 | 0 |
| RETIRE | 32 | 32 |
| CORRECT | 5 | 3 |

## First apply batch

`bsv-plan-law-apply-wallet` is the only new implementation task. It owns
the exact list in the reviewed backlog and can land independent sections
as verified commits.

- **Retire the quarantined evidence.** Thirty-one laws describe the old
  action-state, basket, chooser, or Nat projection models. Some BRC-100
  and BRC-46 claims still cite these. Bind shipped behavior to checked
  request validation, real action execution and exact wide-basket results.
  The HMAC-length law is a 32nd retirement. Current fixtures exercise
  the exact seed and the keyed outcome under two distinct secrets.
  [Old action model](../../LAWS.bend#L1136)
  [Checked action fixtures](../../conformance/fixtures/actions100/fixtures.jsonl)
  [Wide basket fixtures](../../conformance/fixtures/wallet-amounts/fixtures.jsonl)
- **Bind the exact coin-selection domains.** The named seed, stream and
  tie-break laws compare lengths only. Their replacements compare every
  ASCII byte against the pinned BRC-221 literals. Update the old stream
  assumption to record the bounded 33- and 65-byte and over-budget lanes.
  The one-shot `stream_read` limit and the caller-bounded
  `stream_read_bounded` path are separate API constraints.
  [BRC-221 construction](../../ReferenceRepos/BRCs/wallet/0221.md#43-the-pseudo-random-source)
  [Current coin-search fixtures](../../conformance/fixtures/coin-search/contract_fixtures.jsonl)
- **Cite results that establish the claim.** The BRC-112 balance citation
  named `answer_balance_match_spendable` depends only on its response
  exposing no output rows. Keep that compositional lemma. Use the
  quantified balance-invariance law and exact mixed, no-eligible-row and
  overflow cases for value evidence. The BRC-100 invalid-request
  branch law is relevant to the request gate. Use actual valid and
  tampered verification cases for its BRC-3 signature citation.
  [Balance predicate](../../pkgs/wallet/queries100.bend#L314)
  [Balance invariance](../../LAWS.bend#L8622)
  [Engine fixtures](../../conformance/fixtures/interface100/fixtures.jsonl)

## Deferred corrections and coverage gaps

- **Funding result.** Two change/dust laws apply a sufficiency predicate
  that checks value conservation and a fee floor. It does not inspect
  the returned change. The exact proposals preserve the original
  invocation and compare input total, output total, fee, and change.
  The current compiled fixtures also assert estimated signed size.
  At 1,000 sat/kB the worked change case gives 774 sat change and a
  226 sat fee. The dust case gives zero change and a 700 sat fee.
  Assign the two corrections together with the next matching funding-evidence
  task. Keep R13 input order and `bsv-plan-proof-coins` separate as
  canonicalization obligations.
  [Draft and funding fields](../../pkgs/wallet/tx_builder.bend#L32)
  [Compiled change and dust cases](../../conformance/fixtures/coin-search/contract_fixtures.jsonl)
- **Permission enforcement at the host boundary.** The pure engine
  receives an existing `WalletDecision`. It consumes that decision
  for query methods. Action and crypto dispatch rely on their trusted
  caller for permission evaluation, and the engine fixtures do not
  establish an app-facing authorization gate. For an application-facing
  C/JS integration, test that the adapter binds authentication, request,
  spend authorization and outcome together. BRC-116 requires per-originator
  monthly limits. The pure ledger has originator and amount fields, so
  the adapter also owns period selection and persistence. Review this
  alongside private-key containment and the existing C ABI and release
  work. The pure transition proofs should continue to state their supplied
  data assumptions.
  [Engine dispatch](../../pkgs/wallet/interface100.bend#L4013)
  [BRC-116 Originator](../../ReferenceRepos/BRCs/wallet/0116.md#31-originator)
  [BRC-116 Monthly Tracking](../../ReferenceRepos/BRCs/wallet/0116.md#monthly-tracking)
- **Basket mutation names.** The result-returning helpers reject invalid
  names explicitly. The original wallet-returning functions can still
  return an unchanged wallet, and an old law pins that behavior.
  Keep the latter out of checked BRC-46 mutation claims. Resolve
  whether the v2 consumer API includes the old return type before
  consolidating the entry points. That decision is outside this
  assessment’s write set.
  [Original and checked insertion](../../pkgs/wallet/amounts.bend#L560)
- **Exact amounts at the adapter.** BRC-112 exact eligibility and
  aggregation are checked on the pure U64 result. The C/JS delivery
  boundary still has to define which balances it can represent, use
  BRC-112’s specified numeric profile for enabled module balances, and
  fail explicitly when a selected interface cannot represent a result.
  The current engine rejects module balance queries.
  [BRC-112 representation](../../ReferenceRepos/BRCs/wallet/0112.md#module-balance-representation)

The first batch addresses immediately actionable evidence, while the
ledger preserves deferred work and proof obligations. No production
wallet behavior, canonical law, or compiled fixture changed during
this assessment.

## Verification

Validated the pinned statements, proof locations, original inventory,
new names and dependency graph. Independent checks confirmed the three
BRC-221 domains, two integer fee boundaries, and the two change/dust
fixture results.
