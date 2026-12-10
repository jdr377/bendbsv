# BRC-112: Balance Baskets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0112.md` (81 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `227ba5494026f0b60ac3bdfac5e55eef7f2e309de2d73466e4b6a34a4da6f8df`)
- **Normative dependencies read:** BRC-100 `listOutputs` (extended),
  BRC-46 (basket naming/normalization), BRC-98/99 (P-scheme forms).
- **Bend modules reviewed:** `pkgs/wallet/queries100.bend`
  (`query_balance :826`, `query_with_basket :833` — verified),
  `pkgs/wallet/interface100.bend` (`exec_list_outputs :3967` — verified),
  contract grammar in `pkgs/protocols/baskets.bend` (not public).
  Public capability code 26 (`library.bend:152`, kernel 0).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded for ordinary balances — strongest of P-family; module numeric profile not delivered**).

## 1. What the BRC requires

Backwards-compatible `listOutputs` extension: `balance <target>` ⇒ no
outputs, `totalOutputs` = sum of **all** matching outputs, permissions/
normal rules apply, `limit`/`offset` ignored (25–31). `balance p
<module> <basket>` **never** allowed (39); `p <module> balance <basket>`
module-discretion else reject unsupported (40–42). Module profile MUST
emit finite nonnegative JSON **number**, exact ≤2⁵³, ≥2⁶⁴ (incl.
rounding) is error, explicit errors never wrapped/saturated balances
(46–71). Lowercase `balance ` + single space, target conform/accessible
(75–77).

## 2. Bend implementation map

Two implementations: contract grammar (`baskets.bend`: `query_kind`,
`balance_target` rejects empty/p-targets, `sum_balance` — not in
`library.bend`) and public path below.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Ordinary balance sum, no outputs, limit/offset ignored | `Queries100.query_100_outputs :859-862` → `query_balance :826` (verified); `Interface100.exec_list_outputs :3967` (verified) maps `BalanceOk`→`ListOutputsResult{sats,None,Nil}`; reachable in engine + consumer bridge | Permission checked first (`perm` caller-supplied, `:852-857`) |
| Sum over **all** matching | **Diverges:** spendable-only + outpoint-dedup (`queries100.bend:28-32,574-582,693-698`) | Documented local policy, not spec-literal (28) |
| Exactness/overflow | Exact U64 sum, overflow rejected (checked), zero when none eligible | No JSON-number/2⁵³/2⁶⁴ rounding semantics — adapter duty |
| `balance p …` never allowed | Public path: module form ⇒ `"module balance unsupported"` (`:833-838`); also `basket_in` rejects all `p ` names | At Queries100 layer alone the form silently becomes ordinary listing — only public basket gate fails it closed |
| Module profile (46–71) | **Not delivered:** fail-closed rejection, no profile emission/evaluation | Correctly closed, but rejection ≠ profile |
| Target validation | **Weak:** `strip_balance` blind 8-byte drop (`:343-344`) — `balance ` (empty) / `balance  x` silently `BalanceOk{0}`; no BRC-46 normalization (byte-exact match) | Contradicts 75–77 error requirement |

## 3. Correctness argument

Ordinary-balance arithmetic is sound: permission-first, checked-U64
exact sum over selected rows, overflow error (never wrapped), empty ⇒ 0,
no outputs/limit/offset leakage. Two spec-literal deviations bound the
claim: spendable-only/dedup selection vs "all matching outputs", and
blind prefix-strip accepting malformed targets as zero balances instead
of errors. Module-balance semantics (the spec's numeric-profile core)
are absent-by-rejection.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed query/outcome pipeline, public engine wiring | No module-profile types |
| Vectors | `qb-balance-*` lanes + engine fixture `…brc112-balance-spendable-only` expecting `outputs:1200:[]` | Encodes local spendable-only policy in expected output |
| General proof | Closed exact/overflow/module-reject laws (`LAWS.bend:7488-7493,7698-7702`); quantified laws prove spendability invariance, not sum correctness (`:7663-7696`) | No quantified sum theorem |
| Kernel | `kernel=0` (`library.bend:152`); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `112/cl-112-balance` ("exact U64 sum over
spendable matching rows… reject overflow, reject module balance",
`delivered-bounded`; assumption: numeric limits + module balances host
boundary, module fails closed) accurately describes shipped behavior —
including the spendable-only narrowing the spec text doesn't make.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Spendable-only vs all-matching** (§2) — label as local policy wherever clause cited.
2. **Malformed targets silently zero** (`balance `, double-space) instead of errors.
3. **Module numeric profile absent** (2⁵³/2⁶⁴/rounding/resource limits adapter-side).
4. No BRC-46 normalization on target matching (byte-exact).
5. Host: JSON number conversion, module implementations, row provenance/spendability determination.

## 6. Verdict

**Delivered-bounded for ordinary balances** — strongest of the five
P-extensions (publicly reachable, permission-gated, exact U64).
**Module-balance numeric profile not delivered** — fail-closed rejection
is not the `:46-53` profile. Quote with spendable-only narrowing stated.

## 7. Suggested follow-ups (separate tasks, not done here)

- Validate balance target (nonempty/single-space/no-p) with typed errors instead of blind strip.
- Decide/record spendable-only vs all-matching as explicit ledger policy.
