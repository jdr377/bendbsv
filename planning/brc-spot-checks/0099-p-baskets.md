# BRC-99: P Baskets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0099.md` (59 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `6a309a919cbf746931e31065cb340cc4f4213e050eb11564a2bb28f9ad80e30a`)
- **Normative dependencies read:** BRC-46 (amended — baskets, see 0046
  doc), BRC-123 (pinned basket registry Bend imports — not 99 text),
  BRC-98 (sibling, doc 0098; shared engine traced there).
- **Bend modules reviewed:** `pkgs/protocols/modules.bend`
  (`parse_extension :427`, `registry_lookup :547` — verified),
  `pkgs/wallet/permissions.bend`, `pkgs/wallet/amounts.bend`,
  `pkgs/wallet/interface100.bend`, `pkgs/protocols/asset_permissions.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: registry boundary delivered-bounded; supported-module operation unreachable publicly**).

## 1. What the BRC requires

Reservation spec amending BRC-46: wallets *must reject* basket IDs
beginning `p ` (15); scheme IDs space-free, form `p <scheme> <rest>`
(21–22); *must reject* unless scheme explicitly supported, space after
scheme ID (47–49); future rules could constrain locking scripts, asset
amounts, counterparties (38–41).

## 2. Bend implementation map

Shared parser/registry as in 0098 doc (`modules.bend:311-313,439-440,550-572`;
Basket grammar `[a-z0-9]{2,30}` imported from BRC-123, not 99 text).

| 99 clause | Bend disposition | Notes |
|---|---|---|
| Reject `p ` baskets (15) | `Amounts.valid_brc46_name` rejects **all** `p ` baskets (`amounts.bend:260-271`; checked insert fails, unchecked silently no-ops); `Interface100.basket_in` rejects all `p ` case-insensitively (`interface100.bend:1186-1187`) | Public `listOutputs` can never carry a `p ` basket |
| Reject unless supported (47–49) | Registry-aware allow at `permissions.bend:818-826,861-871`, then ordinary exact `BasketToken` grant required (`:552-560,611-612`) | **Contradiction (as 98):** registered passes decision layer, rejected at name/public layers |
| Scheme rules (script/amount/counterparty) | **Absent:** registration is whole decision; categories informational only | No asset/script/amount evaluation |
| Concrete scheme | `asset_permissions.bend:13-28` implements `p 1sat <scope>` (BRC-165), itself registry-checked — outside library public path | Proves scheme pattern usable internally only |

## 3. Correctness argument

Fail-closed core sound (unknown schemes reject; reserved prefix never
silently treated as ordinary at name layer — including case-insensitive
public rejection, stronger than 98's byte layer). Allow path internally
inconsistent exactly as 0098: registry-allow at decision layer cannot
survive to execution because basket-name validation rejects registered
schemes too. No rule evaluation exists to justify an allow beyond
registration + generic basket grant.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Shared typed parse/registry/decision pipeline | No scheme-rule types |
| Vectors | `basket-ok-registered-color`, unknown/prefix-collision rejects (`modules/contract_fixtures.jsonl:9-21`) | Record predicates; oracle = spec text |
| General proof | Closed registry/distinct/reserved laws (`LAWS.bend:4520-4522,5997-6003,7457-7467`) | No quantified authorization theorem |
| Kernel | `kernel=0` (`library.bend:149`); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `99/cl-99-registry` (`delivered-bounded`;
assumption: categories informational, no action semantics) accurate for
boundary; public unreachability (§2) undisclosed.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Supported-module operation unreachable via Amounts/Interface100** (main finding).
2. **No scheme-rule evaluation** (scripts/amounts/counterparties unchecked).
3. Single-letter scheme ban `[a-z0-9]{2,30}` from BRC-123, not 99 — label provenance in ledger.
4. Host: registry supply, grants, storage routing to real baskets, module execution.
5. Silent-noop unchecked-insert path (§2) — caller-convention hazard.

## 6. Verdict

**Partial.** Registry boundary + fail-closed rejection delivered-bounded;
supported-module basket *operation* unreachable via public name layers.
Accurate only under boundary reading. Same cross-cutting pattern as
98/111/112/114: sound boundary, delegation semantics adapter-side.

## 7. Suggested follow-ups (separate tasks, not done here)

- Align Amounts/Interface100 basket validation with registry layer (allow registered), or scope clause to reject-only public policy.
- Record BRC-123 grammar provenance explicitly.
