# BRC-98: P Protocols — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0098.md` (58 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bf7cbf08d105e2203318bc80289465e3e40cba16f0b935d432f28a9a7de15c2f`)
- **Normative dependencies read:** BRC-43 (amended — protocol IDs),
  BRC-99/111/112/114 (sibling P-schemes, shared engine §2).
- **Bend modules reviewed:** `pkgs/protocols/modules.bend`
  (`parse_extension :427`, `registry_lookup :547` — verified),
  `pkgs/wallet/permissions.bend`, `pkgs/crypto/brc43_contract.bend`.
  `Modulos` linked transitively via Permissions into public graph but
  never aliased; no dedicated 98 descriptor (`library.bend:149` code 23).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: fail-closed core real; supported-scheme path unreachable publicly, no scheme rules evaluated**).

## 1. What the BRC requires

Reservation/extension spec amending BRC-43: wallets *must* reject
protocol IDs beginning `p ` regardless of security level (15); future
scheme IDs cannot contain spaces, form `p <scheme> <rest>` (21–22);
wallets *must reject* unless they "explicitly support the scheme ID"
(48–50); recognised schemes' own rules could define permitted
protocols/key IDs, conditions, counterparty requirements (38–42).

## 2. Bend implementation map (shared P-engine, traced once for 98/99/111)

Parser/grammar in `modules.bend`: `parse_extension :427` (verified),
Protocol grammar `[a-z0-9]{1,30}` (`:308-309`), payload nonempty.
Registry is supplied-input only (`registry_lookup :547`, verified),
remote ports `ModuleUnavailable`. Wallet gate in `permissions.bend`:
own registry lookup (`:770-787`), unknown-extension dispatch checked
*before* level-0 open in `decide_wallet_step2` (`:976-985`).

| 98 clause | Bend disposition | Notes |
|---|---|---|
| Reject `p ` (15) | Brc43 name layer rejects **all** `p ` names (`brc43_contract.bend:182`), wired publicly via `Interface100.protocol_name_wire` | Fail-closed core, publicly reachable |
| Reject unless explicitly supported (48–50) | Byte layer allows *registered* schemes (`permissions.bend:808-816,856-859`) with no grant at level 0 (`:981-983`) | **Contradiction:** registered scheme passes wallet decision but can never construct `ProtocolName`/pass Interface100 — supported path unreachable publicly |
| Scheme rules (38–42) | **Absent:** no dispatch; registration is the whole decision | Metadata beyond (ns, scheme) unverified (clause assumption) |
| Grammar | Invented `[a-z0-9]{1,30}` (`modules.bend:306-309`) | Spec forbids only spaces: uppercase/dash/31-char schemes rejected wrongly vs spec |
| Case | Uppercase `P ` bypasses byte-exact Permissions gate (`modules.bend:240-245`); Brc43 normalization catches it | Layer-divergent |
| Raw bypass | `derive_child_bytes` explicitly bypasses namespace gate (`brc43_contract.bend:480-483`) | Wallet-internal intended path (cf 0044 doc) |

## 3. Correctness argument

Fail-closed direction is sound: unknown/reserved schemes reject at
every layer, and the wallet gate orders extension checks before open
level-0 authorization. The allow direction is unsound-as-integrated:
two layers with opposite policies (reject-all vs registry-allow) mean
the spec's "explicitly supported" acceptance can never complete through
the public path, and no scheme-rule evaluation exists to authorize
within a scheme. Grammar invention additionally rejects registrable
scheme IDs the spec permits.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed parse/registry/decision pipeline | No scheme-rule types |
| Vectors | `protocol-ok-registered…rej-*` lanes, oracle = BRC-98 text (`modules/contract_fixtures.jsonl:1-8`) | Record-level predicates |
| General proof | Closed parse/reserved laws; quantified only byte-equality + Bool-conditional step-2 branch (`LAWS.bend:2420,6010-6053,7413-7421`) | No quantified registry-authorization theorem |
| Kernel | `kernel=0` bound (`library.bend:149`); reflexivity proofs exist, no verdict record; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `98/cl-98-prefix` (`delivered-bounded`,
assumption: supplied registry, metadata unverified) matches byte-layer
behavior; "non-admin originators" wording has no WP-engine counterpart.
Public reachability split (§2) undisclosed in clause.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Supported-scheme path unreachable publicly** (main finding, §2).
2. **No scheme-rule evaluation** anywhere.
3. **Invented grammar** rejects spec-permitted IDs; uppercase bypass at one layer.
4. Host: registry supply/provisioning, module implementations, grants beyond level-0.

## 6. Verdict

**Partial.** Fail-closed rejection core is real and publicly reachable;
"explicitly supported scheme" behavior is not reachable through the
public name/engine path and no module rules are ever evaluated.
`delivered-bounded` accurate only for the registry-boundary reading.

## 7. Suggested follow-ups (separate tasks, not done here)

- Unify layers: let registered schemes construct ProtocolName (or document reject-all as the public policy and scope clause accordingly).
- Align grammar with spec (no-space rule) or record `[a-z0-9]{1,30}` as labelled local policy in ledger.
