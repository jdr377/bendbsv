# BRC-221: Deterministic, Order-Independent Coin Selection for Privacy Wallets — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0221.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `2dec339935ab2d0c78a144fa216f0243b3c7abfccec71c8fb98a2ff28ada2ee7`)
- **Normative dependencies read:** HMAC-SHA256 streams (substrate),
  BRC-100 TxBuilder integration (R13 path).
- **Bend modules reviewed:** `pkgs/wallet/coin_select_v1.bend`
  (`ser_outpoint :71` — verified), `pkgs/wallet/coin_random.bend`
  (`choose_with_budget :1297` — verified), builder in `tx_builder.bend`.
  Public cap (`library.bend:56-57,156`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL-STRONG delivered-bounded: construction + quantified invariance pockets real; secret/candidate provenance host-side, capability quantified flag stale**).

## 1. What the BRC requires

Selection pure function(C,w,R), permutation-invariant (85–88); MUST NOT
use position/enumerator/clock/local-random/hash-iteration (88); grouping
pure(C) (89). w keys PRNG ≥256-bit entropy, coin-selection-specific,
unrelated sign/encrypt/auth, wallet-lifetime stable (90). Repeated
outpoints reject/set-reduce never twice (91); builders serialize selected
fixed outpoint order (92). Canonical txid-internal‖vout-LE 36B display
reversed pre-serialize (102–104). Groups sort least-member, members
canonical order (108–110). Stream HMAC(K,DST_stream‖LE64(i)); randint least
width 256^w≥span BE mod fixed consumption; downward Fisher–Yates (116–120).
Seed K=HMAC(w,DST_seed‖B concat canonical) (124–130). Search singles
sufficient, one shuffled perm across max(0,min(100,(m−1)*10+1)) attempts,
first sufficient prefixes, insufficient report, stable value-ordered
strip_unneeded (136–140). Subsets canonical R9, ties least
HMAC(K,DST_tiebreak‖subset) R10 (142–149). Conformance multiple permutations
not one order (155–160).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Canonical identity/groups | `ser_outpoint :71` (verified) txid+LE vout (`coin_select_v1:65-72`); Cand record (`:166`); dup/conflict errors (`:172-177`); group key first sorted member (`:434-444`), groups sorted (`:502-507`), top canonicalize (`:587-608`) | Set semantics ✓ |
| PRNG stream/seed | DSTs (`coin_random:67-71`), span width (`:115-116`), K (`:176-197`), HMAC blocks (`:182-186`), w length/byte/txid checks (`:199-205`) | Construction exact |
| Search/objective/tiebreak | Placement docs (`:506-541`), objective (group-count,value) (`:1091-1115`), R10 tiebreak (`:1120-1139`), canonical subset iter (`:1155-1169`), attempts (`:1243-1248`), `choose_with_budget :1297` (verified) | ✓ |
| Builder integration R13 | TxBuilder imports both (`tx_builder:7-12`), calls Coins.choose (`:366`), canonicalizes (`:343`) | Wired path exists |
| Secret lifecycle | **Caller duty:** derivation/entropy/stability/separation from signing keys unprovable in Bend (length/byte checks only) | §90 host-side |
| Candidate acquisition/group provenance | Host/enumerator duties; objective/change/fee/dust outside core (29) | Candidate trust external |
| Adjacent traps | actions100 (lifecycle) / amounts (BRC-46 legacy adapter `:43-46`) are **not** selector | Never credit |

## 3. Correctness argument

Permutation-invariance is the spec's theorem and Bend proves pockets:
quantified adjacent-swap laws for sorting/canonicalization/seed/choose
under uniqueness premise (`LAWS:14565-14619` + PROOF wrappers) — adjacent
transpositions generate full symmetric group, so pocket composes
heuristically, though no single ∀permutations theorem stated. Construction
equalities (canonical serialization, HMAC seed/stream, least-width randint,
Fisher–Yates, strip_unneeded stable order, R9/R10) each pinned by
published-vector lanes incl reversed/shifted orders.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed Cand/Selection + public cap | No secret-lifecycle types |
| Vectors | Spec/reversed/shifted 6-cand lanes §§4.2/5/7; published targets/second-secret tiebreak/insufficient/secret-failures; Python-HMAC multi-block; R13 spec vector | Recorded, not re-run here |
| General proof | Many closed canonical/stream/search laws (`LAWS:8458-8474,9234-9295`) + quantified adjacent-swap invariance family (`:14565-14619`, PROOF `:10712-10727`) | **Capability quantified:false stale** — law exists uncited in flag |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clauses grouping/stream-seed/read-bound/selection all
`delivered-bounded` accurate; refresh quantified flag + bind invariance laws.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Secret/candidate provenance host-side** (main bound, §2): w derivation/entropy/stability/separation, candidate acquisition/validation, group-key provenance.
2. One-shot stream profile bounded 32B, broader API separate (clause assumption `:7474-7475`) — name profile in claims.
3. Objective/change/fee/dust policy outside core (29) — wallet duties.

## 6. Verdict

**PARTIAL-STRONG, delivered-bounded.** Pinned construction, published
vectors, canonical grouping, keyed stream/tie-break, TxBuilder R13 path,
quantified permutation-invariance pockets are real. Not fully conformant;
secret/candidate/group provenance host responsibility. Fix quantified flag.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh capability quantified flag + bind swap-invariance laws under 221 clauses.
- State full-permutation composition argument explicitly in ledger (adjacent swaps generate Sₙ under uniqueness).
