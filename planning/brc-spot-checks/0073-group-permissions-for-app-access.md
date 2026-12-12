# BRC-73: Group Permissions for App Access — Spot Check

> Historical review. The [December 12 implementation follow-up](../evidence/brc-p1-bend.md) records the revised behavior, tests and remaining limits.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0073.md`
  (194 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `133312e8e41161f047fcf2e5e360a984247d8bbc851f88e524a498b64003aff1`), repeated 110, 194.)
- **Normative dependencies read:** BRC-116 (persistence/inclusion rules
  BRC-73 incorporates: token model :54–55, grouped-prompt conditions
  :769–776, inclusion :782–785, revocation :954–962), BRC-184 ProtoMap
  (distinct — metadata never grants), BRC-98/99/111 modules registry.
- **Bend modules reviewed:** `pkgs/protocols/permissions.bend`
  (decision boundary), `pkgs/wallet/permissions.bend` (wallet boundary).
  Neither contains a `GroupPermissions` type, manifest envelope, or any
  `description` field (grep-verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**decision boundary only;
  manifest/grouping/persistence absent by design**).

## 1. What the BRC requires

Apps SHOULD serve manifest at `https://{originator}/manifest.json`
(localhost http MAY for dev) (25–33). Namespace `metanet.groupPermissions`
canonical, `babbage.groupPermissions` deprecated-but-recognized (37–45).
Object may contain `description`, `protocolPermissions[]`
(`protocolID [level,name]`, counterparty required at L2 / MAY omit L1,
description), `spendingAuthorization{amount monthly sats, description}`
(duration deprecated), `basketAccess[]`, `certificateAccess[]`
(type/fields/verifier/description) (49–103). Privileged-key usage is
**never** grouped (57). Wallets interpret via BRC-116 lifecycle (194):
grouped prompt only if enabled+manifest present+request included+some
permission ungranted; inclusion = protocol exact (L2 counterparty exact,
L1 by protocol, privileged never), basket exact name, certificate
type+verifier+**exact field-set equality**, spending declared⇒any
amount; grants persist as on-chain PushDrop tokens in admin baskets;
revocation spends token; manifest alone never creates a grant.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Manifest fetch/namespace/JSON | **Absent:** `manifest_fetch_availability = PermissionUnavailable` (`protocols/permissions.bend:535-536`); header "no manifest fetch, no JSON parsing" (`:10-12`) | Host duties (assumption-owned) |
| Declaration envelope + descriptions | **No such types:** `AskInput` has no manifest/groupPermissions/description/privileged fields (`:200-201`, verified via research); wallet `OperationScope` likewise | Prompt text cannot be rendered from Bend records |
| Privileged exclusion (S2) | **Unrepresentable:** no privileged flag in decision inputs; BRC-100 arg types carry it but `decide_wallet_perm` never consults (`wallet/permissions.bend:1002-1010`) | Host must route one-off itself |
| Protocol scope matching | Protocols lane: exact level+name+counterparty always (`:299-304`) — **stricter than spec for L1** (counterparty always compared). Wallet lane: L2 counterparty gated, L1 protocol-only, L0 open (`:542-605`) — matches BRC-43/BRC-116 | Inter-module L1 discrepancy (§5.2) |
| Basket exact name | Both lanes exact byte equality (`protocols :235-240`; `wallet :552-557`) | Implemented |
| Certificate scope | Subset rule (`fields ⊆ granted`) both lanes (`protocols :249-285`; `wallet :562-579`); legacy fieldless token can't authorize field requests | Token-lookup subset ≠ BRC-116 grouped-inclusion exact-set-equality (no inclusion check exists) |
| Spending amount | Protocols lane: **exact equality match** (`:287-292`) — below-cap requests *don't match* (broken vs monthly-cap semantics, ledger-admitted). Wallet lane: cumulative `prior+requested ≤ authorized` checked-U64 (`wallet/permissions.bend:511-530`) | Split semantics; calendar-month reset absent everywhere (supplied ledger list; DSAP expiry-0 forcing absent) |
| Grouped prompt bundling | **Absent:** no bundle type; protocols `decide_pact` returns `PromptNeeded{"grouped"}` for any non-protocol fallthrough regardless of manifest (`:420-425`); wallet returns undifferentiated prompt-required (`:954-955`) | Reason-string label only; fixture oracle claims manifest condition runner cannot test (no manifest in inputs) |
| Persistence/renewal/revocation | Validity logic only: expiry (0=never, expired⇒prompt), revoked-bool supplied + enforced in matching (`wallet :296-297, 620-638`) | No PushDrop token creation, revocation-by-spend, admin-basket persistence, cache invalidation — all host. `ApprovalEvent.nonce` defined, never read |
| PACT interaction | Supplied-set gating implemented (`protocols :393-459`) | Decision over supplied data only |

ProtoMap (`features.bend`, BRC-184) and `modules.bend` extension registry
play no granting role (capability text: metadata never grants) — wallet
uses modules registry only to recognize `p <scheme>` extensions.

## 3. Correctness argument

Supplied-data decision correctness is real: exact scope matching
(protocol/basket/cert-subset/spending in wallet lane), originator
binding, expiry/revocation visibility, admin-reserved denial, PACT/
whitelist/prompt routing — pinned by 30 lanes + closed/quantified laws.
But the decision inputs are host-asserted records: nothing proves a
token came from a manifest, that grouping was offered, that privileged
ops were kept one-off, or that revocation happened on-chain. Correctness
is therefore conditional on host composition the library cannot check.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed token/request records + three-way outcomes (granted/denied/prompt) | No manifest/description/privileged representation |
| Vectors | 30 lanes: granted (admin/token/whitelist/policy-off/basket/pact), denied (admin/prefix/pact), prompts, cert field subsets, expiry/originator, ports-unavailable (`fixtures/permissions:1-30`) | Runner-held inline inputs (`args: []`) — decision table only, no manifest parsing |
| General proof | Closed decision laws + cert field-scope laws (`LAWS.bend:6055-6657`); quantified exactness (strict-prefix byte equality) + wallet fresh-event-origin law (`:6096-6124, 7259-7263`) | No law for grouping/inclusion/persistence (no such code) |
| Kernel | Reflexivity proofs; quantified wallet proof exists; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `73/cl-73-shape` is `delivered-bounded`
("typed supplied records… three distinct outcomes"; assumption: JSON
envelope host concern, fingerprints not evaluated). Accurate — it claims
shape+decisions, not grouped permissions end-to-end.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Manifest/grouping absent** (main gap): fetch, namespace selection,
   JSON parse, descriptions, grouped-prompt inclusion rules (exact-set
   cert equality, spending-declared, privileged exclusion), selective
   subset approval, concurrency — all host.
2. **Inter-module semantic splits:** L1 counterparty (protocols always
   compares vs wallet level-gated); spending (protocols exact-equality
   broken-vs-cap vs wallet cumulative-correct-but-no-month-reset).
3. **Privileged exclusion unrepresentable** in decision inputs.
4. **Persistence mechanics absent:** token creation/renewal-by-chain-state,
   revocation-by-spend, ephemeral grants, cache invalidation — host;
   `nonce` on approval events never checked.
5. **Grouped label is cosmetic:** protocols `"grouped"` fires without any
   manifest condition; wallet lane lacks distinction entirely.
6. ProtoMap/modules registries correctly grant nothing — ensure no host
   wiring mistakes registry presence for permission.

## 6. Verdict

**Delivered-bounded supplied-data decision boundary, accurately claimed;
NOT a grouped-permissions (manifest) implementation.** Exact scope
matching, originator binding, expiry, admin denial, and PACT routing are
implemented and lane/law-pinned. The `metanet.groupPermissions`
envelope itself, descriptions, grouped bundling/inclusion, privileged
exclusion, and on-chain persistence are absent by design (host), per
the clause's own assumption. The protocols-lane spending exact-match
behavior should be treated as a defect relative to monthly-cap semantics.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix protocols-lane spending match to cap semantics (or deprecate lane).
- Align L1 counterparty handling across the two modules.
- Host guidance: privileged ops must bypass grouped flow entirely —
  Bend inputs cannot enforce this today.
