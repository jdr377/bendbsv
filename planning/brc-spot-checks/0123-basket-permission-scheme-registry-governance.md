# BRC-123: Basket Permission Scheme Registry and Governance — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0123.md` (156 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `f44d5d1fc91c765f7965706411d82173616fe42962631db7101f3ec4ae2e1ff4`)
- **Normative dependencies read:** BRC-99 (validation restated),
  BRC-116 (`app` reservation supplements originator control, 116),
  BRC-46/100 naming (unchanged, 16,143).
- **Bend modules reviewed:** `pkgs/protocols/modules.bend`
  (`registry_lookup :547`, `pinned_basket_registry :571` — verified),
  `pkgs/protocols/baskets.bend`, wallet consumer in `permissions.bend`.
  Folded into cap code 23 (`library.bend:149`), no dedicated descriptor.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded registry constants+grammar+lookup accurately claimed; governance/routing absent; public-reachability split**).

## 1. What the BRC requires

Registry/taxonomy/registration/reservations (11–14); no BRC-100 naming
changes (16,143); BasketMap descriptions don't register schemes (20).
Partition: `default`/`admin *` system-reserved, `balance *` virtual,
`p <scheme> *` permission schemes (this spec), `* basket` prohibited,
rest unreserved `[a-z0-9 ]` (46–52); spec governs permission zone only
(54). Taxonomy informational — category doesn't change validation;
normative = lookup in `permissionModules` → route/reject per BRC-99
(58). Categories Asset/Infrastructure/Reserved MAY promote (60–74).
Registration by defining BRC + §4 row (78); Scheme ID MUST `[a-z0-9]+`
min2 max30 no-spaces unique (82–88); defining BRC MUST include "Basket
Namespace" section (92–98); registered when merged, §4 SHOULD update
same PR (102). §4 rows (106–114): color Cat1 BRC-207; 1sat Cat1
BRC-165; bntft/bntnft Cat1 draft 255; iptft/iptnft Cat1 draft 253; app
Reserved future. Validation SHOULD: extract → lookup → route/reject
(120–125). Consolidated table informational (131–139). No-module wallets
MUST keep rejecting all `p ` baskets (147).

## 2. Bend implementation map

| Requirement | Bend disposition (`modules.bend`) | Notes |
|---|---|---|
| Grammar §3.1 | `basket_scheme_ok :311-313` `[a-z0-9]{2,30}`; `parse_extension :427`, `parse_basket_id :439` | Uniqueness caller-list property, unchecked |
| Categories §2 | `SchemeCategory :449-452`; Reserved⇒`Reserved{}` else `Registered{}` (`:499-504`) | Informational ✓ (consumer rejects Reserved) |
| Lookup §5 | `registry_lookup :547` (verified): ns+exact bytes+bytes_ok; first match wins | Unknown⇒`UnknownScheme{}` |
| §4 pinned rows | `pinned_basket_registry :571` (verified): color/1sat/bntft/bntnft/iptft/iptnft/app-reserved in spec order (`:550-572`) | Draft-BRC rows shipped as constants — stale-pin risk (ledger) |
| Governance/registration (§3.2/3.3), remote sync | **Absent:** ports `ModuleUnavailable` (`:585-589`) | Host duties |
| Routing to module execution (§5) | **Absent:** lookup only; wallet consumer exact lookup (`permissions.bend:770-781`) | "Route" unreachable |
| §6 consolidated reservations | Not enforced here (live in Amounts/Interface100/baskets.bend) | |
| Public reachability | Registered schemes pass modules+wallet decision but Amounts/Interface100 reject **all** `p ` construction | 98/99 pattern (§5) |

`baskets.bend` (112 grammar) never consumes pinned registry — separate path.

## 3. Correctness argument

Grammar, namespace isolation (protocol/basket/label distinct), §4
constant fidelity, and fail-closed unknown/reserved handling match
pinned text and are lane/law-pinned. Governance is correctly out of
scope (pure supplied-data lookup, clause assumption). The routing half
of §5 has no execution counterpart publicly reachable (§2 last row).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed registry/categories/lookup | No governance/routing types |
| Vectors | 13 lanes: color/1sat/app-reserved/unknown/collisions/grammar/first-match (`modules/...:9-21`), BRC-123-section oracles; wallet lanes | Supplied-registry predicates |
| General proof | Closed laws (`LAWS.bend:5984-6015` "no universal claims"); quantified byte-eq only (`:6026-6053`) | No quantified lookup theorem |
| Kernel | `kernel=0` (`library.bend:149`); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `123/…` ("namespaces strictly distinct; §4 rows
ship", `delivered-bounded`; assumption governance out of boundary)
accurate. First-match-wins duplicate semantics pinned by fixture `:21`
(spec uniqueness MUST is caller duty).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Governance/registration absent** (§3.2/3.3 GAP/ADAPTER, ledger).
2. **Routing unreachable publicly** (98/99 contradiction, §2).
3. Global uniqueness unenforced (first-match shadowing).
4. Draft-BRC pinned rows may stale-rot; refresh duty on registry updates.
5. Host: remote registry sync, module execution, §6 reservation enforcement composition.

## 6. Verdict

**Delivered-bounded registry constants + grammar + supplied lookup,
accurately claimed; governance/registration/routing absent by design.**
Disclose public-reachability split (registered ⇒ still unconstructible)
in clause, as for 98/99. §4/grammar/namespace isolation conform.

## 7. Suggested follow-ups (separate tasks, not done here)

- Disclose reachability split in clause 123; track draft-BRC rows (255/253) for pin refresh.
- Enforce uniqueness in registry construction helper if supplied-list trust is insufficient.
