# BRC-181: Wallet-Enforced Autonomous-Agent Spend Policy — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/wallet/0181.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `2ce8fe996f542d9fac090c3fdcf5b0f2176914d89dfae4e9f05222b08e307d0e`)
- **Normative dependencies read:** BRC-179 capability gate (MUST run
  first, neither substitutes, 102–106 — gate absent doc 0179), BRC-177
  expiry adjacency (same module, doc 0177).
- **Bend modules reviewed:** agent-policy section of
  `pkgs/protocols/spend_policy.bend` (pipeline `:994-1354`, envelope
  verifier `:718-926` per research). Not public graph beyond module.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE with strong contract core: signed-policy verification + ordered pipeline real over supplied state; wallet engine (ledger/fees/bearer/broadcast) absent**).

## 1. What the BRC requires

BRC-179 gate MUST first, neither substitutes (102–106); wallet MUST
enforce, agent never trusted (173,654); isolated capped agent account
(165–169). Signed PolicyRecord exact fields type
`brc-181/agent-policy/1` bounds (185–212); >1024 allowlist/>256KiB/>1024
outputs MUST reject (214); canonical `p2pkh:`/`script:` dests (218–233);
OP_RETURN 0 sats (235–237); canonical JSON + `[0,2^53-1]` (243–255);
envelope incl strict DER (278–287); unsigned MUST NOT widen (297–302),
delegation signed (304–324). Bearer MUST NOT use Origin (328),
constant-time resolution (335), binding enforcement (336–340). Ordered
10-check pipeline first-failure-wins normative reasons (344–376);
ESCALATE MUST NOT spend, re-enter check1 (370–374); post-build fee
re-check 5 checks (397–422). Atomic ledger one lock
check→select→reserve→debit (544–550), seq rollback (568–573), durability
+ monotonic clock (564–566); fail-closed noSend/sendWith/delayed denial,
freeze re-check, broadcast uncertainty (579–588); chain-seeded budget
(592); one-envelope-one-ledger + durable (issued_at,nonce) supersession
(614–650).

## 2. Bend implementation map

Header: canonical dests + pipeline over supplied ledger/policy/origin;
no broadcast/persistence/clock/UI (`spend_policy.bend:33-48`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Destinations/output facts | Hex-first/base64 normalize, `p2pkh:`/`script:` canonicalize, OP_RETURN zero, ≤1024 outputs pre-decode (`:172-277`) | Exact |
| Signed envelope verify | 24-field schema, type/nonce, pinned-issuer+sig-issuer equality, account/origin binding, delegation authority, ASCII canon + 256KiB, strict DER ECDSA SHA256, alg check (`:718-926`); caller supplies pinned issuer/binding/account (`:926`) | **Real crypto core** |
| Pipeline (reduced record) | Record caps/min/escalates/breakers only — **no allowlist/max_fee/origin fields** (`:994-1001`); order frozen→expiry→origin→per-tx→allowlist(counts)→dest-caps-min→period→rate→budget→breakers (`:1156-1354`); zero-window guards | Order correct, record narrowed (ledger GAPs allowlist-counts `:126`, fee `:124`) |
| Bearer auth | **Absent:** no bearer/Origin handling (grep only caller-binding comment) | AuthN host-side |
| Atomic ledger/durability/clock/rollback | **Absent:** supplied counters only; fee re-check GAP; noSend/sendWith/delayed autonomous denial absent (177 parser hits unrelated) | Engine host-side |
| BRC-179 pre-gate | Absent (179 gate itself absent, doc 0179) | Composition double-gap |

## 3. Correctness argument

Decision core is sound supplied-data logic: first-failure-wins ordering
matches spec table, checked U64 magnitudes, envelope binding (issuer/
account/origin/delegation) cryptographically enforced, canonicalization
before hash. Wallet-enforcement properties (atomicity, durability,
monotonic time, fee truth post-build, bearer binding, broadcast
uncertainty) are assumptions on supplied state — pipeline verdicts
prove policy arithmetic, not spend safety end-to-end.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed policy/ledger/request + envelope verifier | No ledger-store/bearer types |
| Vectors | Cited period-cap-exact; **uncited stronger:** published Vectors A/B canonical+digest+signature match spec (`envelope_vectors.json` vs 688,704) | Bind under clause |
| General proof | Closed pipeline/window laws (`LAWS.bend:6176-6210,6661-6667` "closed vectors"); no quantified pipeline law | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `181/cl-181-pipeline` ("ordered first-failure table
over supplied data … verdicts ALLOW_AUTO\|ESCALATE\|REJECT verbatim reasons",
`delivered-bounded`; assumptions supplied origin/counters/caps, host JSON,
ledger/fees out) accurate exemplary scoping.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet engine absent** (main bound, §2): bearer resolution, atomic durable ledger + rollback + monotonic clock, fee re-check, autonomous-path noSend/sendWith/delayed denials, broadcast uncertainty, chain seeding, signing presentation, durable supersession.
2. Record narrowing (§2): allowlist as counts, missing max_fee/origin in PolicyRecord — GAPs open.
3. Host: token registry, wallet custody, TX build/broadcast, UI escalation.

## 6. Verdict

**FENCE (strong contract core, not a wallet engine).** Signed-policy
verification + decision pipeline genuinely implemented over supplied
state; enforcement system parts host/GAP. `fully_conformant:false` correct.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind envelope Vectors A/B under clause 181; widen PolicyRecord (allowlist/max_fee/origin) or scope clause to reduced record.
- Implement fee re-check + bearer binding in wallet adapter layer.
