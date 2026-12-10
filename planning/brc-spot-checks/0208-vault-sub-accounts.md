# BRC-208: Vault Sub-Accounts — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0208.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `34b6924553118a63315a635c4b4fa0ebad74104c878da27ead62997ad713a9f8`)
- **Normative dependencies read:** BRC-157 entropy profiles (`m/0'/n'`),
  BRC-42 self-child derivation, BRC-154 backup vaults (distinct section
  in same module — fence §5), BRC-44 admin namespace.
- **Bend modules reviewed:** `pkgs/protocols/vaults.bend`
  (`reserved_request_refused :504`, `self_linkage_refused :507` —
  verified; discriminant `:497-502` per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**two refusal predicates + discriminant only; derivation/allocation/recovery absent; capability evidence materially mismatched (2 of 3 items cross-BRC), no 208 law**).

## 1. What the BRC requires

Two derivations only: entropy masters BRC-157 profile `m/0'/n'` (9,51–58);
root-key masters account0 root unchanged, n≥1 BRC-42 child
`[2,"account"]` keyID `account-n` cp self (10,62–71). Each vault exactly
one derivation; wallet MUST record and MUST NOT change it (41). Reserved:
(1) refuse app requests protocol normalized (lowercase/strip ws) ==
`account` covering getPublicKey/sign/encrypt/decrypt/HMAC/linkage
(82–85); (2) refuse revealCounterparty/SpecificLinkage when cp own
identity/self any protocol (85); (3) immediate no prompt (86). Sequential
allocation never reassigned (92); names MUST NOT affect derivation (94).
Recovery master alone suffices; discovery MUST NOT stop before 5
consecutive unused, MUST NOT treat unanswerable as unused (98–105);
unknown-derivation restore 4 ordered MUST cases incl MUST NOT guess
(111–118). Vectors both derivations (120–147).

## 2. Bend implementation map

Module lists 154/188/208/249/250 (`vaults.bend:3`); 154 section separate
(`:174-201`), tables separate (`vaults.md:33` vs `:74`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Derivation discriminant | `DerivationKind{Profile,SelfChild}` (`:497-502`) | Type only; recording/non-change enforcement GAP (ledger `:78`) |
| Reserved `account` refusal | `reserved_request_refused :504` (verified) exact `s_eq(protocol,"account")` | **No BRC-43 normalization:** `"ACCOUNT"`/`" account "` pass (ledger `:79` caller-side) |
| Self-linkage refusal | `self_linkage_refused :507` (verified) method strings vs caller Bool cp-is-self (`:507-514`) | Own-identity comparison caller-folded (`:80`) |
| Derivation arithmetic (157 profile / 42 self-child) | **Absent:** DEPENDENCY, vectors "none republished" (ledger `:83-85`) | Core missing |
| Allocation/discovery/recovery/disambiguation | **Absent GAP** (ledger `:82-85`) | State machine host-side |
| Immediate-no-prompt policy | ADAPTER (ledger `:81`) | Wallet gate absent |

## 3. Correctness argument

Exact-string predicates are correct for already-normalized inputs with
caller-supplied self-Bool. Spec obligations that make them safe —
normalization before compare, own-key determination, derivation
immutability recording, sequential allocation, recovery probing rules —
are all caller/host assertions; Bend predicates alone accept mispelled
reserved names and any derivation switching.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Discriminant + 2 predicates | No derivation/allocation types |
| Vectors | **One** lane `vault-self-linkage-refused` (spec-oracle §Reserved) via runner `:165-166`; **no lane** for reserved_request_refused or discriminant | Thinnest possible coverage |
| General proof | **No 208 law exists** (vault block covers 188/249/154 only) | Zero proof tier |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check (**material binding defect**): clause `208/…`
(`delivered-bounded`; assumption derivation arithmetic crypto territory)
cites `vault-release-request-ok` (BRC-249 oracle) + 188 core-width law —
2 of 3 items cross-BRC. Rebind to the single 208 lane; add reserved-name lanes.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Derivation/allocation/recovery absent** (main finding, §2).
2. Normalization + self-determination caller duties (§2) — spec MUSTs at boundary.
3. Host: wallet vault registry, discovery scanning, derivation recording enforcement, refusal wiring pre-prompt.
4. Fence: BRC-154 backup-service section same file — distinct code/tables, never merge evidence.

## 6. Verdict

**Delivered-bounded as two refusal predicates + discriminant only. Not
whole-BRC conformance:** no derivation arithmetic, allocation, recovery/
disambiguation, normalization, or 208 law; capability evidence binding
materially mismatched. Fix citations before citing.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 208 to self-linkage lane; add reserved-name (incl normalized variants) lanes + laws.
- Implement derivation helpers (157 profile path exists in hd substrate; 42 self-child) with published vectors.
