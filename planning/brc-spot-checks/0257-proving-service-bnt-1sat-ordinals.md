# BRC-257: Proving Service for Bitcoin Native Tokens and 1Sat Ordinals — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0257.md` (182 lines; service
  not trusted, wallets check themselves, 9–11; keys unpinned/no program yet, 137,164–166)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `30d9ae0d5b3b5aca2f276e95af470f4f761499d2a1b5206a5a566dc4659497c5`)
- **Normative dependencies read:** BRC-252 step program (doc 0252 —
  verification port shared), BRC-22/24/87/88 interfaces, BRC-253 IPT audit.
- **Bend modules reviewed:** lookup slice of
  `pkgs/protocols/live_services.bend` (`proof_service_ok :1623` — verified;
  context/claim `:1793-1963` per research). No prover/topic-manager exists.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded lookup-boundary only; no proving service implemented — mirroring spec's own unpinned-key status**).

## 1. What the BRC requires

Overlay node making step proofs (252 §4) serving by txid; service not
trusted wallets self-check (9–11); MAY prove 1Sat (own names/claim/program
§9, "No step program built yet") (13); MAY audit IPT ("No step program
defined yet") (15); interfaces 22/24/87/88 (17). Names tm_bnt_step +
ls_bnt_step via SHIP/SLAP wallet findings via SLAP (39). Submitting wallet
T /submit X-Topics["tm_bnt_step"] BEEF T+spends; TM admits reading BNT
255§1 admission≠validity; SHOULD submit broadcasts repeat=one (43–45).
Proving only when (1) parents proved/deploy (2) miners accepted T; parents
first/unknown answer; MAY batch oldest-first; only 252-registered types
leave service (49–58). Lookup /lookup ls_bnt_step {txids[]} all-needed one
request MAY cap; output-list ≤1/txid lowest-index BNT beef tx(+path mined)
context=type-len‖type‖proof; proven/admitted-empty/no-entry meanings; SHOULD
24 octet-stream (62–76). Retention SHOULD until spenders mined (80); MAY
charge/limit/select (84); wallet MUST check each proof 252§4, SHOULD >1
service fallback history never required prove (88–95). IPT MAY tm/ls_ipt_audit
audit per 253§11 walk; lookup {asset} context fail(checked)/clean(word)/none;
wallet MUST NOT refuse transfer solely no-audit (99–111). 1Sat MAY
tm/ls_1sat_step admits exactly-1 outputs §§2–5 flow lowest-index entry (115);
claim txid32‖count u16LE‖link* link vout32LE‖origin-txid32‖origin-vout32LE
ascending self-origin starts (117–124); program 159 transfer commits VK+claims
fails not guesses no scripts (126); accepting step needs verified 1sat-step-1
proof + committed claim link + held 1sat + mined/accepted (128–135); registers
1sat-step-1 SP1/Groth16 BN254 until key pinned "no proof skips walk" (137).
Impl: BNT VK not pinned no checkable proof; no 1Sat program/service yet (164–166).

## 2. Bend implementation map

Section header (`live_services:1619-1624`) lookup names only.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Service names | `proof_service_ok :1623` (verified) exactly ls_bnt_step/ls_ipt_audit/ls_1sat_step; type bind ls_bnt→bnt-step-1 ls_1sat→1sat-step-1 (`:1899-1901`) | Lookup side only |
| Context envelope | `proof_answer` u8len‖type‖proof empty=Admitted (`:1793-1800`) | Grammar ✓ |
| Lookup verify | `verify_step_lookup` BRC-24 SPV package, reject unexpected/duplicate txids (`:1925-1963`); returns StepPending/StepProofBytes w/ explicit "cannot use as verified origin evidence" warning (`:1877-1881`) | SPV-boundary, not proof |
| 1Sat claim grammar | `bnt_claim_ok` 32B txid+u16LE count+count×40 links ascending no trailing (`:1854-1865`); self-origin uncheckable noted | Grammar exact |
| Topic managers tm_*/submit admission/proving/batch/retention/charging | **Absent:** tm names ledger-only DEPENDENCY (`live-services.md:171,197,201`); no handler/prover | Service missing |
| SP1/Groth16 verification | **Explicitly unsupported:** port LiveUnsupported "keys unpinned" (`:1611-1613`) — mirrors spec status | Proof acceptance GAP wallet-side (ledger `:208-209`) |
| IPT audit walk | Absent (names only) | §8 host/other work |

## 3. Correctness argument

Lookup-boundary equalities hold: service/type binding, context framing,
claim link grammar (count×40 exact, ascending, no trailing), SPV package
verification with duplicate/unexpected rejection. Proof acceptance
(252§4 pinned-vk verification + claim binding + held/mined conditions)
is unimplementable until keys freeze — Bend correctly refuses to
construct verified-origin evidence from StepProofBytes.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed service/context/claim records | No prover types |
| Vectors | Lookup/answer lanes §4 oracle + compiled synthetic step envelopes (SPV oracle headers, 18 cases + 2 controls; interpreter 103/103 recorded native failure honest) | Recorded, not re-run here |
| General proof | Exactly **one narrow quantified law** duplicate-reject ∀context/service (`LAWS.bend:8408-8412`); claim/answer/port laws closed (`:8230-8251`); no claim-validity/SP1 ∀ | Pocket tier |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-play: clause `257/…` ("claim grammar/ordering/counts/lengths +
proof batch answer grammar bounded by resolver", `delivered-bounded`;
assumptions SPV+envelope recognition, keys unpinned + origin walk required)
accurate. `validated:true` reflects fixture tier, not proof verification.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Proving service absent** (main finding, §2): names/advertising, /submit admission, sequencer, batching, retention, charging, wallet submission/multi-service policy ADAPTER/DEPENDENCY (ledger `:171-177,194-196`).
2. **Step program unsupported** (§§2): SP1 keys unpinned in spec itself — no checkable proof can exist yet; acceptance GAP.
3. Host: overlay hosting, SPV headers, wallet proof checking (252 verifier port shared).

## 6. Verdict

**Bounded lookup-boundary conformance only:** service-name check, context
envelope parsing, 1Sat claim grammar, SPV-verified BEEF lookup with
duplicate/unexpected rejection, honestly-unsupported proof port. No proving
service implemented — consistent with spec's own "no checkable proof until
pinned". Not whole-BRC conformant.

## 7. Suggested follow-ups (separate tasks, not done here)

- When SP1 keys pin: implement 252§4 verifier composition (shared with 0252 follow-up).
- Bind duplicate-reject quantified law explicitly under clause 257 (already sole quantified).
