# Wallet query semantics — requirements ledger

Bead: `bsv-plan-wallet-queries` (Batch IX, main lane), updated by
`bsv-plan-wallet-brc100-queries` (Wave 2 continuation). Contract module:
`pkgs/wallet/queries100.bend` (BRC-100 shapes via `interface100.bend`; BRC-46 basket
types; checked amounts via `pkgs/primitives/u64.bend`).

Pinned BRC revision: `ReferenceRepos/BRCs` @ `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

Fixture suite: `conformance/fixtures/wallet-queries/contract_fixtures.jsonl` (22 lanes:
16 original + 6 mixed spendable/non-spendable and overflow lanes;
runner `conformance/wallet_queries_contract_runner.bend`) — runs under the
interpreter backend in `scripts/verify.ps1` (`wallet-queries contract`). Native emission
deterministically stack-overflows on this host; never relabeled.

**Coverage statement.** Exact coverage for BRC-100 listOutputs/listActions query
semantics over caller-supplied rows, plus the BRC-112 balance extension. **No query
proves a record remains unspent on chain**; every quantity is exact caller-side U64.
**Contract coverage is not whole-BRC conformance.**

## BRC-100 — query semantics (listOutputs / listActions)

| Clause | Assignment | Notes |
|---|---|---|
| Permission is checked before any row/total leaves the boundary | IMPLEMENTED | `query_100_outputs`/`query_100_actions` take the host decision (`PermitAuthorized` required); denied ⇒ `QueryDenied`/`QueryDeniedA` carrying reason, zero rows, zeroed totals. |
| Basket filter (exact, BRC-46) | IMPLEMENTED | Byte-exact compare; absent = no filter. |
| Tag filter absent vs empty list | IMPLEMENTED | Absent = no filter; `Some{Nil{}}` matches nothing; `tag_list_match` with `TagAny`/`TagAll`. |
| Time window filter (inclusive bounds) | IMPLEMENTED | `min_time`/`max_time` inclusive, U64 compares, no Nat conversion; row must sit inside both. |
| Duplicate identity (outpoint) | IMPLEMENTED | First-wins dedup by (txid, index) for outputs (`outpoint_dup`). |
| Label filter for actions with TagAny/TagAll | IMPLEMENTED | `labels_match`; empty list ⇒ zero rows. |
| Deterministic pagination (offset/limit) | IMPLEMENTED | `paginate_outputs/actions`; rows before offset skipped, first `limit` kept; total = full filtered count (Nat), not page size. |
| BRC-100 response shapes / JSON encode | DEPENDENCY | Records are typed; wire emission is the interface100 boundary (bsv-plan-wallet-methods). BEEF inclusion is a caller property; no BEEF is synthesized. |
| `includeLabels`, `include`, `includeEntireTransactions` etc. optional fields | ADAPTER | Caller-side resolution; this module covers basket/label/time/identity/pagination only; documented as bounded scope. |
| `BRC CLAUSE`: Ordinary `listOutputs` returns only spendable outputs (`ReferenceRepos/BRCs/wallet/0100.md` @ `99ee33ea`, lines 920–922, 957–958, 1987–1990, 2009–2016; MUST) | IMPLEMENTED + PROVED | `output_filter_match` checks `row_spendable_of(row)` first and excludes any `OutputRow` with `spendable == False{}` before deduplication and U64 summation. Quantified proofs: `bsv_plan_wallet_brc100_queries_list_outputs_only_spendable`, `bsv_plan_wallet_brc100_queries_query_100_outputs_ignores_nonspendable`. Fixtures: `qb-list-mixed-spendable-only`, `qb-list-all-nonspendable-empty`, `qb-list-unspendable-no-dedup-shadow`. BRC-99 module inventory views (`spendable:false`) remain out of scope / unsupported at this boundary. |
| listActions status filter | IMPLEMENTED | Optional `Maybe<&2, Methods.ActionStatus>` bound compared via closed-equality on the pinned 8 variants. |
| listActions includeLabels/includeInputs | ADAPTER | Caller-side resolution of inclusion; no inclusion-semantics evaluation here. |
| row → storage adapter | ADAPTER | No storage here; callers must supply rows themselves. |

## BRC-112 — balance basket queries

| Clause | Assignment | Notes |
|---|---|---|
| `balance ` prefix lower-case + single space | IMPLEMENTED | `balance_prefix() == [98,97,108,97,110,99,101,32]` ("balance "); prefix case-sensitive, single space pinned by the grammar check. |
| Returns no outputs; totalOutputs := sum of matching outputs | IMPLEMENTED | `query_balance` strips prefix, re-filters rows by target basket, returns `BalanceOk{satoshis}` with **zero rows**; the sum is exact U64 with carry reporting; > 2^32 accepted (law `balance_gt_32bit_exact`, fixture `qb-balance-sum-32bit-boundary` = 4,500,000,000). |
| Permission enforced for the TARGET basket | IMPLEMENTED / ASSUMPTION | The host decision owes the target basket: callers pass the decision **for the target basket**, not for the literal `balance <target>` string (avoids re-parsing inside the gate). Assumption recorded; the module never fabricates one. |
| `p <module> balance <basket>` — never allowed | IMPLEMENTED | `balance p …` target starting with `p ` → `QueryError{"module balance unsupported"}`; fixture `qb-balance-module-reject`. |
| `BRC CLAUSE`: Tag/filter/spendability rules apply to BRC-112 balance identically to ordinary `listOutputs` (`ReferenceRepos/BRCs/wallet/0112.md` @ `99ee33ea`, lines 25–31, 63–65; MUST) | IMPLEMENTED + PROVED | `query_balance_go` routes through `select_outputs` with the same `output_filter_match` (including `spendable == True{}` filtering, outpoint dedup, and checked `U64.add` overflow detection). Quantified proofs: `bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable`, `bsv_plan_wallet_brc100_queries_query_100_outputs_ignores_nonspendable`. Boundary laws: `bsv_plan_wallet_brc100_queries_balance_overflow_checked`, `bsv_plan_wallet_brc100_queries_nonspendable_max_no_overflow`. Fixtures: `qb-balance-mixed-32bit-exact`, `qb-balance-all-nonspendable-zero`, `qb-balance-spendable-overflow-reject`. |
| Module (`p <module>`) balance profiles | AMBIGUITY / GAP | The BRC allows modules to implement their own profile; this boundary **rejects** rather than guessing a module semantics; recorded as unsupported (fail closed). |
| Sum overflow handling | IMPLEMENTED | U64 carry detection; overflow → `QueryError{"balance overflow"}`, never a wrap or saturation. |
| Exact JSON/VarInt serialization of totalOutputs | DEPENDENCY | Wire serialisation belongs to the interface100 boundary; this module returns raw U64. |

## Laws

Existing closed vectors (retained; all 6 use `spendable = True{}` and remain valid):
`bsv_plan_wallet_queries_authorized_list_savings`,
`bsv_plan_wallet_queries_empty_tag_filter_ok`,
`bsv_plan_wallet_queries_balance_gt_32bit_exact`,
`bsv_plan_wallet_queries_duplicate_identity_deduped`,
`bsv_plan_wallet_queries_module_balance_reject`,
`bsv_plan_wallet_queries_unauthorized_denial`.

Quantified spendability exclusion theorems and checked-amount boundary laws
(`bsv-plan-wallet-brc100-queries`, prefix `bsv_plan_wallet_brc100_queries_`):
- `bsv_plan_wallet_brc100_queries_list_outputs_only_spendable` (universal over `ListOutputsQuery` × `+List<OutputRow>`: every returned row satisfies `spendable == True{}`)
- `bsv_plan_wallet_brc100_queries_query_100_outputs_ignores_nonspendable` (universal over `ListOutputsQuery` × `+List<OutputRow>`: both ordinary `listOutputs` and BRC-112 `balance` outcomes equal evaluating on `filter_spendable(rows)`)
- `bsv_plan_wallet_brc100_queries_select_outputs_all_spendable`, `bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable`, and supporting structural induction lemmas
- `bsv_plan_wallet_brc100_queries_balance_overflow_checked` and `bsv_plan_wallet_brc100_queries_nonspendable_max_no_overflow` (checked U64 overflow boundaries)

## Remaining assumptions (explicit)

1. Rows are caller-supplied; caches prove nothing about chain state — BRC-100 requires a wallet host, this module provides the pure filter/total logic only.
2. Inclusive bounds on the time filter are a policy choice pinned for testability (inclusive on both ends); any boundary-side reinterpretation is the caller's duty.
3. Outpoint identity is (txid bytes, index); equal spendable input rows reaching the boundary are duplicates by definition at this boundary. Non-spendable rows are filtered out before deduplication and checked U64 summation (`LOCAL POLICY`).
4. Permission decisions are host-computed (`bsv-plan-wallet-permissions`); this module never grants. A denied decision returns the exact same outcome type with zero rows and zero totals.
5. Balance queries never enumerate rows for output (they return `BalanceOk` with no rows) — even if the target basket cascades to another filter set.
6. Ordinary `listOutputs` and BRC-112 balance queries filter strictly to `spendable == True{}`; BRC-99 module inventory views (`spendable:false`) are not implemented at this boundary. `tagQueryMode` is `TagAny`/`TagAll` only; `labelQueryMode` analogous; no other modes exist at this boundary.
