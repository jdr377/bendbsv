# BRC-100: Unified Wallet-to-Application Interface — Spot Check

> Historical review. The [December 12 implementation follow-up](../evidence/brc-p1-bend.md) records the revised behavior, tests and remaining limits.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0100.md` (2,721 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `103d315771e1469af17681c137e0a96d4b0a2206fceb8d90044064c7ec1d39b6`)
- **Normative dependencies read:** BRC-42/43/44/45/46/67/62/2/3/52/29/69
  foundational set (41–49) — each spot-checked in its home doc.
- **Bend modules reviewed:** `pkgs/wallet/interface100.bend`
  (`validate_request :3035`, `execute_engine :4055`,
  `exec_get_public_key :3468`, `exec_create_action :3794` — verified),
  `method_types.bend`, `actions100.bend`, `queries100.bend`,
  `permissions.bend`, `adapters/consumer/wallet_bridge.bend`.
  Public caps 16 (`library.bend:142`) + 1008 (`:170`), kernel 0.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded, not conforming: 28-method schema + 13-method pure engine; JSON/ABI/permissions/auth/15 methods missing**).

## 1. What the BRC requires

Backwards-compat contract, unsupported extensions fail explicitly
(27–37). Foundational crypto (BRC-42 derivation, BRC-43 levels, BRC-44
admin, BRC-46 baskets, BRC-62/67 SPV, BRC-2, BRC-3, BRC-52, BRC-29,
BRC-69/72) — note HMAC key = ECDH X as **minimal-length BE** (41).
Uniform errors `{status:"error",code,description,context?}` (303–310),
param-error codes (323–331), truthy/falsy defaults, satoshi/UTF-8 limits
(274–299). Namespace rules: protocol 5–400 (430 linkage), basket 5–400,
no `p `/`admin` (341–374). 28 operations: tx (create/sign/abort/
internalize/listActions/listOutputs/relinquishOutput, ABI §§1662–2034),
pubkey/linkage (3), crypto (encrypt/decrypt/HMAC×2/sign×2), certs/
discovery (6), status/network (6). ABI wire: 1B call code + 1B
originator-len + FQDN originator + params; 1B error response; codes
1–28; VarInt frames (1560–1656). Permissions: `originator?` on every
sensitive op; `seekPermission` default-true error-if-false (814,1165);
discovery default false; `privileged+privilegedReason` (337,989–993).

## 2. Bend implementation map

| Layer | Bend disposition (`file:line`) | Notes |
|---|---|---|
| Schema/validation (28 methods) | **Real:** 28 `Method` constructors (`method_types.bend:9-37`), records (`interface100.bend:195-433`), `Request/Response :464-524`, `validate_request :3035` (verified) + `validate_response :3198`, `call_code :560-617` pins 1–28 | Validation never applies defaults (`:55-56`) by design |
| Pure execution (13/28) | **Real:** `execute_engine :4055` (verified) → crypto 7 (`exec_get_public_key :3468`, encrypt/decrypt BRC-2, HMAC×2, sign/verify ECDSA — verifiers error-not-false matching TS), actions 4 (create→SPV inputBEEF+reservations, sign→Script/SigOps/SPV, abort→release, internalize→atomic BRC-67 + BRC-29/46), queries 2 (spendable-only real) | Host supplies `WalletEngineContext :3287-3298` (priv, IV, state, chain_view, policy, draft, rows, perm_decision); broadcast/persistence are emitted events only |
| Unavailable (15/28) | Catch-all `RespUnsupported` (`:4043-4044`): relinquishOutput, both linkage reveals, all 6 cert/discovery, isAuthenticated, waitForAuthentication, getHeight, getHeaderForHeight, getNetwork, getVersion | Legacy `host_call` unsupported for everything |
| JSON/TS surface | **Absent in Bend:** JS driver converts JSON→constructors (`interface100_driver.mjs:8-10`); API is algebraic `Request`, not objects/`window.CWI` | |
| ABI wire codec | **Absent** (header admits `:94-95`): only call-code numbers pinned; no originator/VarInt/error-frame serializer. Consumer bridge is a *different* ABI (opcodes 32–41, no interface100 import) | |
| Permissions | **Disconnected:** `permissions.bend:1002 decide_wallet_perm` standalone over host assertions; `execute_engine` never calls it. No originator in `Request`/context; `seekPermission/privileged` validated as shapes, ignored (`_` matches in exec fns) → level/originator gating + error-if-false cannot fire | Only precomputed `perm_decision` gates 2 list queries |
| createAction fidelity | Requires **prebuilt** draft context (`:3797-3800`); ignores description/inputs/outputs/lockTime/version/labels + most flags; returns all-`None`, no tx construction/`signableTransaction`; sign returns txid-only `tx:None` | Execution ≠ spec construction |

Stale header (`interface100.bend:60-106,693-697`) claims all-28 unsupported —
superseded by engine for 13; header not updated.

## 3. Correctness argument

Delivered core is sound where implemented: schema validation is total
over records, crypto ops are real BRC-2/3/42 compositions, action
lifecycle SPV/Script-verifies inputs and tracks reservations, queries
enforce spendable-only selection. Conformance fails at the interface
boundary the spec defines: no JSON, no ABI bytes, no originator →
permissions/auth cannot be enforced, 15 methods unimplemented, and
several exec defaults diverge (next section). "Validation + 13-method
engine" is exactly the recorded clause — honest, but not the BRC.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed 28-method schemas + closed errors | No JSON/ABI representation |
| Vectors | 154-row interface suite (84 validate-req, 40 resp, 15 engine, roundtrips) + 35-row actions suite (compiled runner, hex args); oracle driver does conversion/comparison only | Host-driver conversion, no wire bytes |
| General proof | Quantified: two-pending reject, internalize-SPV-fail reject, query-nonspendable-ignore, permissions originator family (`LAWS.bend:7259-7696,11710-11922`); closed single-inputs elsewhere | Quantified pockets, not whole-interface theorem |
| Kernel | Caps kernel 0 (`library.bend:142,170`); no `--verdict` record found; not re-run here | Inspection-level verdict only |

Repo cross-check: sole clause `100/unwi-validation` (`delivered-bounded`;
assumptions: host supplies auth/permissions, nondefault terms open,
"full host-to-BRC matrix not claimed") is accurate. `fully_conformant`
not claimed anywhere (`library.bend:98-104`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Interface surface absent** (main finding): JSON parsing, ABI codec, originator, auth state.
2. **Permissions unwired:** seekPermission/privileged ignored; permissions module disconnected (§2).
3. **15/28 unsupported.**
4. **Exec-default divergences:** list limit default **10000 ≠ spec 10** (`:3974,4004` vs `0100.md:812`); `include*` flags ignored, BEEF always `None`, negative-offset collapsed; engine-chosen counterparty defaults (Self mostly, Anyone createSignature) where TS leaves optional-unstated; **HMAC key fixed 32B BE ≠ spec minimal-length BE** (41) — diverges on leading-zero X.
5. Host: chain anchor/policy, rows/state, priv/IV (caller 32B), auth, storage, broadcast, cert trust/revocation/discovery, height/header/network.
6. Stale interface header (§2).

## 6. Verdict

**Bounded — not conforming as a BRC-100 wallet-to-application interface.**
Genuinely delivered: complete schema/validation, pure engine executing
13 methods (real crypto, SPV-verified lifecycle, gated queries) with
fixtures + quantified laws — exactly the recorded clause. Missing for
conformance: JSON/TS surface, ABI codec, originator/permission
enforcement, authentication, 15 executions. Repo record does not claim
otherwise; do not cite schema validation as interface conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Wire permissions.decide into execute_engine (originator + seekPermission error-if-false).
- Fix list limit default to 10; minimal-BE HMAC key; refresh stale header.
- If full interface required: JSON ingress + ABI codec as adapter/driver layer with byte vectors.
