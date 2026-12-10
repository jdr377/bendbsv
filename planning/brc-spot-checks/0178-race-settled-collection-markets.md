# BRC-178: Race-Settled Collection Markets for Overlay Lookups and Message Boxes — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/overlays/0178.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `5a3bc46dcf37c4979b275f93b506d9c21aa7ec5335592efdb6a6633b39ec34b4`)
- **Normative dependencies read:** BRC-29 derivation (284–292), BRC-77
  signed records (verifier substrate), BRC-183 race-market relationship.
- **Bend modules reviewed:** market section of
  `pkgs/protocols/overlay_sessions.bend`
  (`verify_market_attestation :3613`, `verify_market_delivery :3644`
  — verified; sqrt absence search-verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE (delivered-bounded): signed single-host binding real; race-settlement market itself (sqrt split/canonicalization/transport) absent**).

## 1. What the BRC requires

Client-judged race top-K sqrt split, threshold t distinct hosts same
hash; sender MAY pre-fund (7); MUST NOT penalize proximity/warm caches
(35). Every query/attestation/collect authenticated (91–94); host MUST
NOT settle queryId twice (98). Canonical payload MUST (106–115); client
MUST confirm outpoints resolve in BEEF (113). `queryId=SHA256(canonical
JSON)` host MUST recompute ignore client-supplied (140); threshold/topK/
ranking ≤64 (142). Attestation fields+preimage (154–171); ranking by
arrival, MUST NOT pay winner<t (177–183), MUST NOT subtract RTT (183);
defaults t=3 K=5 raceMs=400 floor=1000, K≥t unless t=1 (190–193).
Sqrt weights binary64, S summed rank order, `(R*weight(i))/S`, floor only
payout, remainder rank1 (216–234); examples (238–272). BRC-29 prefix/
suffix derivation (284–292); MUST only pay winning-hash attesters (294);
host MUST accept ≥ remainder-free share (300). Delivery preimage (321–327);
client MUST hash entire payload check length (331). Grants store/release
recipient (359), meet floor (363), expired stop advertising (365–367);
eligibility (373–375); `/economic/*` routes (436–455); SLAP signed/
versioned/replaceable (424–428).

## 2. Bend implementation map

Header typed boundary, sqrt explicitly NOT (`overlay_sessions.bend:34-44`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Query/attestation/delivery/grant records+bounds | Classes (`:373-395` K≥t unless t=1, floor≥1, 1..64), MarketQuery (`:1381-1449` params fixed BRC-33 msgbox fields, expires opaque, raceMs unbounded), attestation preimage (`:1455-1519`), delivery (`:1525-1581`), grant/params/collect (`:1666-1848`) | Shapes; canonical encoders GAP (ledger `:154-200`) |
| Ranking/threshold | `race_ranking` arrival order winning-hash filter (`:1604-1613`); distinct/threshold (`:1650-1660`) | Judgment logic partial |
| **Sqrt payout** | **Absent:** `sqrt` grep hits only NOT comment (`:43`) | Economic core missing |
| Real verification | `verify_market_attestation :3613` (verified) BRC-77; `verify_market_delivery :3644` (verified) full-hash+size; lookup-delivery ordering/supplement gate (`:3668-3708`); collect derivation (`:3810-3817`) | Single-host binding real |
| Canonical queryId/payload | **Absent:** queryId opaque carried, no canonical JSON encoder | Host MUST recompute (140) unenforced |
| Routes/trackers/timing/winner/payout construction/grant store | Host duties (ledger `:185,197-251`) | Market runtime absent |

## 3. Correctness argument

Per-host cryptographic binding is sound: attestation/delivery signatures
over preimages, full-payload hash+length, supplement ordering, collect
derivation binding, arrival-order ranking + threshold distinctness.
Market-level invariants (sqrt conservation incl remainder-to-rank1,
double-settle prevention, canonical queryId recomputation, floor
enforcement in payout construction) have no code — a "verified delivery"
proves one host's payload, not race settlement correctness.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed market records + verifiers | No payout/race-state types |
| Vectors | Cited delivery-ok; requirements record 28 authenticated-session cases citing published 0178 vectors | Recorded, not re-run here |
| General proof | Closed delivery laws (`LAWS.bend:8021-8050` "no universal claim") + 2 narrow quantified (supplement-mismatch, duplicate payout gates `LAWS:8113-8123`) | Gate pockets only |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `178/cl-178-market-race` ("query→attraction-count
ranking, winner/close window, deterministic order claim", `delivered-bounded`;
assumption quoting/settlement/broadcast host-dependent) accurate —
"deterministic order claim" must be read as ranking-preservation, not
settlement conformance.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Market absent** (main finding, §2): binary64 sqrt split, canonicalization/queryId, HTTP routes, SLAP trackers, arrival timing, winner selection, grant unlock/storage/expiry, payout/broadcast.
2. Params fixed to BRC-33 fields + unbounded raceMs (§2) — local narrowing.
3. Host: client judging, payout wallet, overlay transport.

## 6. Verdict

**FENCE (delivered-bounded, not full).** Signed attestation/delivery/
collect-payment binding for a single ranked host is real; race-settlement
market itself (sqrt split, canonicalization, transport) not implemented.
`fully_conformant:false` correct.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement sqrt payout with spec examples as vectors; canonical queryId encoder.
- Scope clause wording to binding/ranking (avoid "race" settlement implication).
