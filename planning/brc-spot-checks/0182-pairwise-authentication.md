# BRC-182: Pairwise Authentication — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0182.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `f4afa28b72686bff54462de16272487a46306bcbac976e9c6efbc8b03db4a068`)
- **Normative dependencies read:** BRC-42 derivation, BRC-100 method
  surface (§2 flag), BRC-103 handshake (§4 reuse — distinct module).
- **Bend modules reviewed:** pairwise section of
  `pkgs/protocols/auth.bend` (`pairwise_flags_ok :1019`,
  `pairwise_invoice :1070`, `derive_pairwise_key :1333` — verified).
  Not auth_real (103) nor legacy_auth (31) — fences §5.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded PASS invoice/flags/derivation vectors; wallet behaviour (TOFU/prompt/plumbing) absent; derivation evidence uncited + stale header**).

## 1. What the BRC requires

§1 Pairwise key = BRC-42 child, counterparty `self`, invoice
`2-admin pairwise-<site key> <version>` (70–80); cp must be self not site
key or site unmasks identities (81–86); wallet MUST refuse `admin*` app
requests every level (87–91); versions MAY mint fresh (92–93); MUST NOT
store pairwise key, re-derive every use (94). §2 `pairwise` flag on
getPublicKey/encrypt/decrypt/HMAC×2/sign×2/internalize outputs (98–104);
first pairwise:true MUST be getPublicKey cp=site key, TOFU record
(domain,site key) (108–111); changed site key MUST NOT silently replace
nor proceed w/o approval (112–114); same key new domain SHOULD warn
(115–117). §2.2 `pairwise+identityKey` MUST reject, `pairwise+privileged`
MUST reject (124–125); MUST NOT answer pairwise with identity key
(128–131). §3 Identity disclosure prompted unless pre-approved; auto-
approval MUST NOT silence unapproved (159–160,209–211). §4 BRC-103
messages unchanged, identityKey carries pairwise; verifier MUST check
site response identityKey == recorded site key (215–233). §5 Payments:
session mode, every call pairwise:true; sender derives from pairwise,
reports pairwise sender; receiver checks output pays pairwise-derived,
remembers site key; spending two-step BRC-42 (247–311). §6 Certs:
encrypted-to-pairwise MAY; presenting BRC-52 certs needs identity
disclosure (340–352). Vectors §10; "Implementations: None yet" (454–456).

## 2. Bend implementation map

| Requirement | Bend disposition (`auth.bend`) | Notes |
|---|---|---|
| Flags reject (§2.2) | `pairwise_flags_ok :1019` (verified) rejects both combos (`:1019-1034`) | Exact |
| Invoice (§1) | `pairwise_invoice :1070` (verified) builds `2-admin pairwise-<hex> <ver>`; site 33B shape + version ≥1/no-leading-zero (≤10-digit local cap) (`:1045-1071`) | Local cap label |
| TOFU binding shape | `pairwise_binding_ok` domain printable 1..253 + site shape (`:1073-1091`) | **Shape only:** no persistent record/compare/warn |
| Derivation (§1, real) | `derive_pairwise_key :1333` (verified) BRC-42 child priv cp=master/self (`:1331`), priv/pub/invoice out; availability Available (`:1116-1117`); two-step payment pub/priv (`:1358-1375`, proto `3241645161d8`) | §10 vectors fixture-proven (uncited) |
| Wallet plumbing/prompts/admin-refusal/session mode/handshake integration/payment marking | **Absent:** no BRC-100 flag plumbing, TOFU store, domain trust, §4 site-key recording in generic verify (`:1377-1389` doesn't enforce pairwise typing) | Behaviour host-side |
| Stale header | `:86-87` still "deriving is port" vs `:1116,1333` + ledger | Fix text |

## 3. Correctness argument

Derivation correctness is real: self-counterparty child via BRC-42 limb,
two-step payment derivation, §10 published priv/pub/payment hex
reproduced by independent Node oracle. Invoice/flags predicates exact.
Wallet-level MUSTs (TOFU persistence/change-approval, admin refusal at
boundary, no-store enforcement, session carrying, §4 recorded-key check)
are unrepresentable assertions over supplied records — no-store is
convention (derive fn takes master each call, nothing prevents caching).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed flags/invoice/binding + derivation entries | No wallet/session types |
| Vectors | Contract invoice/flags/TOFU lanes; **stronger uncited:** compiled suite reproducing §10 hex (priv/pub/payment) via Node oracle (`verified_auth.mjs:55-168`) | Derivation lanes not in clause evidence list |
| General proof | Closed invoice/flags/port laws (`LAWS.bend:5357-5414` "no universal claim"); no law pins derive outputs or self-cp quantified | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `182/…` ("validates invoices, flags, TOFU
bindings", `delivered-bounded`; assumption TOFU storage+HTTP host)
accurate but understates/omits derivation evidence. Bind §10 lanes.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet behaviour absent** (main bound, §2): flag plumbing, TOFU store/change/warn, admin refusal, prompts, session mode, §4 integration, payment marking/memory, pairwise cert decrypt.
2. Local version ≤10-digit cap (§2).
3. Fences: auth_real (103) + legacy_auth (31) evidence ≠ 182.
4. Stale header (§2).

## 6. Verdict

**Bounded PASS for invoice/flags/TOFU-shape plus §10 derivation/payment
vectors (fixture tier); BRC-182 conformance NOT delivered.** Clause
honestly bounded but understates compiled derivation evidence. Cite
tiers separately; fix header + citations.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite verified §10 lanes under clause 182; add derive-output laws.
- Refresh stale header derivation-port text.
