# BRC-228: Unlinkable Payments under the Identity Paradigm — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0228.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `127a5cc30c80943177807a60d40e9e9a9e64c1dbebfb8cc5afb27be01fd52517`)
- **Normative dependencies read:** BRC-29 remittance (doc 0029),
  BRC-42 derivation, BRC-150 fence (same module name trap §5).
- **Bend modules reviewed:** `pkgs/protocols/private_remittance.bend`
  (ephemeral checks `:232-312`, recipient path `:353-483` per research;
  header `:14-48` with stale NOT-section).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL delivered-bounded: recipient verification real; ephemeral lifecycle + sender profile host-side; stale ports/header**).

## 1. What the BRC requires

Sender fresh ephemeral/payment, BRC-42 beneficiary derivation as if E
sender identity, E in senderIdentityKey, inputs/change real identity
(8–10). e MUST CSPRNG independent, MUST NOT deterministic from identity/
reusable (32); E 33B compressed 66 lowerhex 02/03 (33). E only cp stand-in
beneficiary (34); e discarded/payment-local reuse forbidden (35); long-term
MUST NOT remittance (37). Invoice proto `[2,"3241645161d8"]`, keyID
`"<prefix> <suffix>"` one space, cp beneficiary; ECDH(e,beneficiary) send /
ECDH(beneficiaryPriv,E) receive (43–53). Beneficiary obtain key, ephemeral+
prefix, unique suffix/output, BRC-42 with e, P2PKH (57–61). Inputs signed
normal BRC-100 real identity; change MUST NOT ephemeral sender (67–69);
stable indices SHOULD randomizeOutputs=false (77). Remittance BRC-29
paymentRemittance ephemeral E senderIdentityKey (81–91). Recipient validate
exactly 29 recompute child from E+own+invoice match P2PKH BEEF/SPV internalize
(115–117). Pseudonymous not anonymous distinct payments distinct keys graph
unlinkability not claimed (121–129).

## 2. Bend implementation map

Header scope remittance+signer separation synthetic records (`:14-35`);
stale NOT text (`:37-48`) superseded by real section (ports `:120-127`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Ephemeral shape/separation | 66-char lower compressed check (`:246-260`); remitted≠long-term reject (`:239-293`) | Shape + distinctness |
| Invoice context | Level2 proto 3241645161d8, single-space two-half keyID, cp shape (`:232-312`) | Exact |
| Recipient derivation | P2PKH construct (`:353-354`); BRC-42 derive L2 proto/keyID/cp (`:356-382`) | Real (as if E sender ✓) |
| SPV/output check | Atomic BEEF SPV + exact P2PKH/min-sats (`:440-463`); separation before derivation (`:471-483`) | Recipient path complete-ish |
| Ephemeral generation/lifecycle | **Absent:** keygen port Unavailable (`:120-121`); CSPRNG/no-deterministic/no-reuse host duties | Sender core missing |
| Sender-side derivation/inputs/change/internalize | Absent host (generic 100/29 paths unwired to ephemeral lifecycle) | Wallet profile missing |
| Ports/header | Verify/sign Available (`:123-127`) vs header NOT + clause assumptions stale signing-unavailable | Refresh texts |

## 3. Correctness argument

Recipient equalities hold: remitted E (distinct from long-term) as BRC-42
cp stand-in derives expected child ⇒ P2PKH script match under Atomic SPV
with amount floor — exactly 29-validation with ephemeral substitution.
Unlinkability itself (fresh independent e per payment, discard discipline,
no identity leakage in metadata/change) is lifecycle property Bend cannot
prove from records; distinctness check only prevents trivial identity reuse.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed remittance/context + gates | No ephemeral lifecycle types |
| Vectors | Contract lanes ok/bad-eph/uppercase/wrong-signer/context/spacing + Node-oracle real lanes valid derivation + separation/SPV | Recorded, not re-run here |
| General proof | Closed remittance/context/keyID laws (`LAWS.bend:8716-8745`) + quantified separation-failure branch ∀inputs (`:15440-15453`); no e2e unlinkability theorem (impossible pure-side) | Branch pocket |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `228/…` ("ephemeral replacement, prefix/suffix
binding, long-term exclusion", `delivered-bounded`; assumptions signing
port-unavailable + unlinkability host — stale vs Available ports, ledger
wiring note `:120-127`). Refresh assumption/header.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Sender lifecycle absent** (main bound, §2): CSPRNG ephemeral gen, independent/no-reuse/discard, beneficiary discovery, sender derivation, real-wallet input/change handling, internalizeAction, overlay resolution, amount UX, graph-correlation resistance host duties (ledger `:37-69`).
2. Stale texts (§2).
3. Fence: module name ≠ BRC-150 provenance (different remittance object, doc 0150).

## 6. Verdict

**PARTIAL, delivered-bounded.** Record shape, invoice context, signer
separation, BRC-42 recipient derivation, P2PKH matching, Atomic SPV lanes
implemented; ephemeral lifecycle + full sender/real-wallet profile adapter
responsibilities. Do not claim anonymity/graph unlinkability from boundary.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh stale header/assumptions (verify/sign now Available); bind quantified separation law under clause 228.
- Implement ephemeral generation port (CSPRNG adapter) + sender-side composition lane.
