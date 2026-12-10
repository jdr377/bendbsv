# BRC-165: P1Sat Permission Scheme for Basket `1sat` — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0165.md` (267 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `08d03ccfacf4bf3f262aeaaac97d60033738c686f3b417ce55c90ed183c11343`)
- **Normative dependencies read:** BRC-99/116 (scheme routing), BRC-147
  (storage basket plain `1sat`, doc 0147), BRC-164 (id tags, doc 0164),
  BRC-123 registry row `1sat` Cat1.
- **Bend modules reviewed:** `pkgs/protocols/asset_permissions.bend`
  (`decide_perm :527`, `parse_view_basket :488`, `parse_spend_label :416`
  — verified), registry in `modules.bend:553-572`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: internal fail-closed decision core only; parsers unwired, probe absent, public path unreachable (98/99 pattern)**).

## 1. What the BRC requires

Scheme `1sat` under BRC-99/116; storage plain `1sat`; view
`p 1sat <scope>` values in tags; spend `p 1sat input id <key>` bare
BRC-164 key; pay/auto-pay grants MUST NOT count as item access (8–12).
Basket form scope required `[a-z0-9 ]` (31); wallet MUST route+enforce
(32), MUST reject unsupported (46). Probe `[0,"p 1sat probe"]` L0
(42,50–60), SHOULD pass-through (67), grants nothing (72). Storage MUST
`1sat`, routing-only permissions; on `p 1sat…` parse scope (reject
missing/unknown), axis tag unless `all`, normalize target `1sat`, view
grant before return, axis mandatory filter (76–84). Closed scopes
`all|collection|app|creator|id` (92–98); bare MUST reject (102), extra
tokens reject (103), unknown fail-closed (104), non-all ≥1 axis tag
(105), `all` none (106), `id` allowed without inventory/all grant limited
to requested ids (108). Normalization 1–7 (132–140); tagQueryMode any
MUST NOT drop axis (172). Spend: row MUST carry `id:<key>`; label key
nonempty/no-spaces/no-`id:` (176–190); wallet MUST route, resolve in
`1sat`, per-action approval (payment MUST NOT satisfy), authorize only
approved, later signing MUST NOT expand (204–211).

## 2. Bend implementation map

Header boundary (`asset_permissions.bend:7-38`): supplied approval never
inferred, registry via Modulos, no dispatch/storage/UI.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Scope/basket grammar | Scopes (`:102-108`), `parse_view_basket :488` (verified) whole-remainder→extra tokens unknown; `parse_spend_label :416` (verified) drops prefix **without nonempty/space/id: checks** | Parsers **dead w.r.t. decision**: runner constructs typed requests, never parses strings |
| Decision core | `decide_perm :527` (verified) scheme→scope→mismatch→selector→event (`:463-528`); event byte-exact action+scope+ordered values; `None`⇒Denied all scopes incl `id` | Stricter than 108 auto-allow for `id` |
| Signed approval (real layer) | ECDSA over **invented digest** `sha256(action‖scope‖values‖txid‖vout_le)` + outpoint/key gates (`:553-580`); forged⇒denied | Binds digest+outpoint, not spec prompt approval |
| Probe | **Absent** (no handler; ledger GAP `:48`) | |
| Storage normalize/query/grant/resolve | **Absent** (ports `:313-323`; ledger ADAPTER/GAP) | Routing semantics host-side |
| Public reachability | **Unreachable:** Amounts/Interface100/Brc43 reject all `p ` construction (98/99 pattern) | Registered passes decision lane only |
| Registry | `registry_1sat` pinned (`modules.bend:553-572`) ✓; unknown denied (`:520-525`) | |

## 3. Correctness argument

Typed-input decision logic is fail-closed and coherent (registry gate,
closed scopes, axis-selector byte-matching, approval-required denies).
End-to-end correctness fails at wiring: string parsers never feed
decision in fixtures or public path, probe missing, `id` auto-allow
stricter, spend-label key validation incomplete, and public basket
construction rejects the scheme outright — so no `p 1sat` operation can complete.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed PermRequest/ApprovalEvent + gates | No storage/query types |
| Vectors | 10 contract lanes (independent oracle) via typed requests; real approved/forged/bad-outpoint lanes (Node oracle) — runner hardcodes ActionView, **no spend lane**, parsers unexercised | Decision predicates |
| General proof | 4 closed laws + availability closed; quantified gate-false only (`LAWS.bend:15399-15409` ∀req/ev/dig/pub/sig/reg gate(False)→denied); no quantified positive | Citation stale: capabilities cites 1 fixture+1 law, `validated:false` despite real lanes |
| Kernel | Not re-run here | Inspection-level verdict only |

Repo cross-check: clause `165/…` (`delivered-bounded`) + stale capabilities
binding (§4). Header claim storage-plain-`1sat` matches 147 fence.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wiring absent** (main finding, §2): parsers→decision composition, probe, normalization, query execution, grant persistence/prompt, held-output resolution.
2. **Public unreachable** (98/99/123 pattern applies in full).
3. Stricter-than-spec: `id` requires event (vs 108 allow); spend parser lacks key checks (§2).
4. Invented approval digest (§2) — label local, never spec prompt binding.
5. Host: wallet routing, prompts, storage queries, per-action approval UI.

## 6. Verdict

**Partial — internal fail-closed decision boundary only; not BRC-165
conformant end-to-end.** Scope/selector/approval-match core sound on
typed inputs; parsers unwired, probe absent, public operation unreachable,
storage/query duties adapter-side.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire parse_view_basket/parse_spend_label into decision entry + string-fed lanes; add probe handler.
- Refresh capabilities binding (validated/quantified law + real lanes); disclose reachability split.
