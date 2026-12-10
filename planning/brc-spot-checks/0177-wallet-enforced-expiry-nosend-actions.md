# BRC-177: Wallet-Enforced Expiry for `noSend` Actions — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0177.md` (427+ lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `1e5eabd6c589efd81754f87e3f2a6212849687b4748a9aa8aa7b239b0f9bcfa2`)
- **Normative dependencies read:** BRC-100 noSend/sendWith plumbing
  (doc 0100), BRC-46 default basket (prefunding home).
- **Bend modules reviewed:** `pkgs/protocols/spend_policy.bend`
  (`parse_nosend_label :991`, `verify_prefunding_evidence :1480`,
  `verify_lifecycle_statement :1726` — verified); generic noSend in
  `interface100.bend`/`actions100.bend` (no expiry, §2).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded parse+decide only, accurately claimed; wallet-enforced lifecycle machinery adapter-side; two beyond-clause verifiers unclaimed**).

## 1. What the BRC requires

Labels exact `p nosend expiry seconds|timestamp|blockheight <v>` /
`never`, optional `p nosend batch` ≤once (31–39); canonical unsigned
decimal no sign/leading-zero, duration>0 (49); exactly one expiry/root,
dup/unknown/malformed fail pre-funding, unsupported module MUST reject
(51–53); distributed wallet establish support pre-funding (55).
Protected: `noSend:true`, MUST NOT returnTXIDOnly/sendWith (61–66).
Prefunding: size dedicated funding tx in internal `default`, broadcast+
acceptance, anchor sole auto input, normally no auto change, exclusive
reserve, include funding in BEEF, anchor sig commits full set (SIGHASH_ALL
normally), fail pre-release if acceptance unestablished (72–93).
Batches budget/DAG/inheritance/atomic persistence/sendWith-closure/
per-member tracking/retry-identical-bytes (103–173). Activation:
expiry on durable commit pre-return; persist label/anchor/absolute
deadline/released-state first; seconds adds to activation (restart MUST
NOT restart); timestamp/height strictly future; finite immutable
(184–192). `never`: no deadline/reclaim, reject unsupported pre-funding
never substitute finite, release permanently debits, MUST NOT reclaim
any reason (196–209). signAction inherit, retain noSend, reject sendWith,
reject at/after deadline or after reclaim begun, record release durably
pre-return (224–234). Pre-expiry no broadcast w/o authorized sendWith,
monitor, acceptance cancels reclaim root-only (240–247). Expiry reclaim:
reconcile in-flight, reject signing, status-check, unsigned return
anchor, else broadcast reclaim retry till proven/superseded (251–267).
Abort released-finite starts reclaim; released-never abort MUST error;
child abort ≠ silent ancestor reclaim (275–283); lifecycle survives
restart/backup/sync (289–294); portable statement compact-JSON exact
order, domain `BRC177-LIFECYCLE-V1\n` SHA256 once BRC-42/43
`[2,"p nosend lifecycle"]` key1 cp anyone carrier, own-roots only,
verify/forward, `brc177-nosend=2` (312–369).

## 2. Bend implementation map

Module header: labels+decision over supplied time/height, equality
fail-closed; no broadcast/persistence/clock/UI (`spend_policy.bend:27-47`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Label parse | `parse_nosend_label :991` (verified): modes seconds/timestamp/blockheight/never-exact (`:976-989`), canonical 1..**18** digits leading-zero rule (`:463-528` — header says 1..20, code/clause 18), duration>0 (`:649-657`) | Batch form **absent** (no batch dispatch); exactly-one-over-list unenforced (single-label parser) |
| Expiry decision | `ExpiryRecord{mode,activated,now,observed_height}` all supplied (`:536-600`); seconds checked-add overflow⇒Expired; timestamp/height `u64_ge` at-deadline expired; never always Active | Fail-closed equality ✓ |
| Prefunding evidence (beyond clause) | `verify_prefunding_evidence :1480` (verified): supplied package under supplied view/policy — anchor at lock ≥min sats, subject match (`:1365-1485`) | Checks evidence only; creates/broadcasts/reserves nothing |
| Lifecycle statement verify (beyond clause) | `verify_lifecycle_statement :1726` (verified): canonical rebuild, domain (`:1673`), BRC-42 child lifecycle (`:1681`), root-hash + spends-anchor (`:1645-1702`) | Verification only; **no issuance fn**; adapter supplies carrier+signer (`:1724`) |
| Wallet enforcement (create/sign/abort gates, deadlines, reclaim, never-debit, persistence/monitoring) | **Absent:** interface100 forwards noSend Bool + sendWith only, labels discarded (`:3802-3823`); actions100 validates mutual exclusion, emits events, tracks txids — no clock/deadline/reclaim (`:491-862`); abort merely clears reservations (**wrong for released-177 roots if wired ungated**, 275–283) | Core machinery adapter-side |
| Batch subsystem | Absent entirely | §§103–173 host duties |

## 3. Correctness argument

Parse+decide arithmetic is sound fail-closed (canonical decimal,
overflow→Expired, at-deadline boundary both modes, never=Active).
Beyond-clause verifiers correctly recompute prefunding/lifecycle
evidence under supplied trust. Wallet-enforced lifecycle semantics —
the spec's title claim — have no execution path: no clock reads, no
durable records, no deadline gates in create/sign, no reclaim
construction; `now`/height are caller assertions.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed label/record/evidence/statement + closed errors | No lifecycle-state/persistence types |
| Vectors | Cited: `nosend-seconds-ok` only. Runner covers all modes + malformed family. Beyond-clause lanes: lifecycle (OpenSSL-signed vectors) + prefunding (PoW-anchored vectors) as registered controls — **neither cited by 177 clause** | Stronger lanes unbound |
| General proof | Closed label/boundary laws (`LAWS.bend:6176-6226` incl at-deadline boundary); no quantified 177 law; **no laws for prefunding/lifecycle verifiers** | Gate pins only |
| Kernel | PROOF wrappers for 2 laws; recorded aggregate only, no per-law verdict; not re-run here | Inspection-level verdict only |

Repo cross-check: sole clause `177/cl-177-seconds` ("labels parse canonical
(expected 1..18 digits) + decision vs supplied time/height", `delivered-bounded`;
assumption caller clock, BEEF/SPV/reclaim at consuming boundary) accurate.
Header digit-range inconsistency (20 vs code 18) — fix text.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Enforcement machinery absent** (main finding, §2): prefunding creation/broadcast/reservation, durable lifecycle+monitoring+restart, sign deadline gate, reclaim broadcast/retry, batch graphs, never-debit accounting, statement issuance.
2. **Evidence under-citation:** bind prefunding/lifecycle lanes + add laws; fix header digits.
3. Host clocks: manipulation-resistant time + best-chain height, reorg non-reactivation (218).
4. Hazard: generic abort clearing reservations must be gated before any 177 wiring.

## 6. Verdict

**Delivered-bounded for label parsing + fail-closed expiry decision only —
accurately claimed, far from full wallet-enforced expiry.** Prefunding/
lifecycle verification exist beyond clause but unclaimed/lawless. Cite
clause tier exactly; never as lifecycle enforcement conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite prefunding/lifecycle lanes under 177 (new clauses) + laws; fix header digit range.
- Gate abort for released roots before wiring expiry into actions100.
