# BRC-195: Private Overlay Data and Recoverable Paid Lookup — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0195.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b1d36a26a49e989e82fc4f0bfc701566ac51711d6748fd95750311c0a452a01f`.
  Funding code credited **here**, not BRC-81 — separation in 0081 doc.)
- **Normative dependencies read:** BRC-81 (claim boundary contrast),
  BRC-105 challenge forms, BRC-29 derivation, BRC-95 Atomic SPV.
- **Bend modules reviewed:** `pkgs/protocols/private_overlays.bend`
  (records/state machines + `verify_paid_lookup_funding` — verified via
  0081 re-verification + entries `:1274` in prior review).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded, strongest of batch: real funding verifier + state machines; stores/policy/ledger/internalization host-side**).

## 1. What the BRC requires

§1 Trusted RequestContext; payload MUST NOT set authenticated/paid/
recipient; private bytes never copy to public GASP/logs; separate
publication/acquisition stores (13–17). §2 Publish shape ≤1MiB, bind
asset/output+publisher authority; ready requires durable+admission+
lookup binding, staged intent otherwise; crash ⇒pending never fabricated
ready (21–38). §3 Acquire caller=recipient, frozen body/acquisitionId,
seller freezes listing/price/terms/key/recovery pre-challenge (44–57);
no paid fan-out (42). §4 Funding BRC-105 challenge,
recoveryUntil≥payableUntil+86400, prefix durably bound pre-send,
wrong/reused ≠new challenge (61–75); valid payment delivered before
recoveryUntil MUST accept even post-payable (77); quoted→funding-pending→
funded→delivery-pending→delivered (79). §5 result only when delivered,
wrong buyer=not-found, recovery uncharged/no second purchase (83–101).
§6 no atomic fair exchange promise (105–107). §7 publication digests/
transitions (125–129); BRC-29 derivation, scan ALL outputs, exactly-one
exact sats, **global uniqueness** funding outpoint (131); replay only
original acquisition (133); validate→reserve→wallet→reconcile→deliver,
internalizeOnce/getInternalization (135); status-binding (137); deadline
precedence (139); bounds (141).

## 2. Bend implementation map

Header (`:16-61`): acquire/challenge/wallet-op/acquired/publication
transitions; trusted context/storage/clock/HTTP host. Digest header
stale for wallet-funding only (recomputed `:1224-1240`, cf 0081 doc).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Records/state machines | `acquire_request_ok:374`, `challenge_ok:482` (+recovery `:409-435`), `wallet_funding_operation_ok:548`, `acquired_ok:803`, `publication_transition_ok:875`, `publish_request_ok:969`, `publication_result_ok:1031`, `funding_transition_ok:1080-1093` | Shape/transition core |
| Funding verifier (§7) | `verify_paid_lookup_funding:1274`: shape→buyer/quote/chain/`now<recovery` binding→op-ID digest recompute→seller-key/BRC-29 derivation→strict Atomic SPV→scan-all exactly-one→exact amount/index (`:1138-1275`) | **Real bounded verifier**; stops pre release-policy/reservation (`:1272-1273` comment) |
| Global uniqueness/replay ledger | **Absent:** stateless verifier, FundingContext has no ledger (`:1113-1114`) — same outpoint reusable across acquisitions undetected in pure fn | §131 second half host duty |
| Acceptance policy evaluation | Opaque carried policy, never evaluated in verifier | Host step |
| Stores/context/clock/internalizeOnce journal/HTTP | Typed unavailable ports; header `:56-61` | Runtime absent |
| Quote-time clocks | Only recovery boundary enforced; payable-time + Offer maxima host-supplied (0081 doc) | Partial clock coverage |

## 3. Correctness argument

Funding chain equalities hold: authenticated buyer=quote=operation,
chain (network+genesis) equality, strict recovery boundary, op-ID
preimage recomputation, seller-key correspondence, BRC-29→P2PKH script,
Atomic subject binding, exactly-one-match at exact sats/index (duplicate
fails regardless amount — quantified law). Composition beyond verdict
(reserve→internalize→reconcile→deliver, acceptance policy, uniqueness
ledger) is explicitly sequenced host work; verifier correctly refuses
to claim it.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed records/transitions + closed errors | No store/ledger types |
| Vectors | 68 contract cases + **29 independent-wire funding lanes** (Node-built PoW/BEEF, Python-oracle BRC-29 keys scalar 7/13, independent op-ID, controls exact-output/duplicate-mixed/op-id-mutated) — prior doc noted stale "23 cases" ledger para vs 29 actual | Recorded, not re-run here |
| General proof | Closed shape/transition laws (`LAWS.bend:7945-8014`) + **2 quantified funding laws**: duplicate-reject ∀output/index/match (`:7984-7989`), wrong-op-ID ∀seller/key/op/view/policy (`:7991-7998`) | No full-composition quantified law |
| Kernel | `kernel_refs:0` but `quantified:true` recorded; corpus generic only; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `195/cl-195-paid-lookup` (`delivered-bounded`;
assumption settlement ADAPTER) accurate. Ledger stale paragraphs noted
in 0081 doc (23-vs-29, digest-scope assumption) still owed fixes.

## 5. Gaps, divergences, and adapter-delegated parts

1. **System runtime absent** (main bound, §2): trusted-context factory, both stores, clocks/deadline pinning, acceptance/release policy, uniqueness+replay ledger, internalizeOnce journal, HTTP/BRC-105 transport, protected delivery.
2. Stateless verifier caveat: cross-acquisition replay undetectable pure-side — composition must add ledger.
3. Header digest sentence stale for funding (§2).

## 6. Verdict

**PASS-bounded, strongest of the four.** `verify_paid_lookup_funding`
is a real bounded verifier (29 independent-wire lanes + 2 quantified
gate laws) correctly credited to BRC-195; full §§1–7 system OPEN pending
stores, acceptance policy, uniqueness ledger, wallet internalization.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh ledger stale paras (29 lanes, digest scope) per 0081 follow-ups.
- Add quantified full-verifier composition law if budget allows.
