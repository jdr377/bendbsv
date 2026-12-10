# BRC-81: Private Overlays with P2PKH Transactions — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0081.md`
  (16 lines / 1595 bytes, exploratory note; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `1c5c5eb6e15b56a15bb4de8af52394d209da33e12c067b53d443027d61a8bc0f`)
- **Load-bearing separation:** the pinned text contains **no**
  funding-verification duties, topic ACL, or MUSTs. The strong
  funding-verification code in the same module implements **BRC-195 §7**
  (paid lookup funding) — credited there, not here. Conflating them
  misstates both.
- **Normative dependencies read:** BRC-195 §7 (funding rule the module
  also implements), BRC-183 (declaration strings, same module).
- **Bend modules reviewed:** `pkgs/protocols/private_overlays.bend`
  (BRC-81 shape boundary + BRC-195 funding section, header `:16-61`).
  Not in public `library.bend` graph.
- **Review date / mode:** 2026-12-09; inspection only (claim record and
  funding entry re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**shape-only PASS by necessity;
  capability clause text overbroad vs its cited evidence**).

## 1. What the BRC requires

Use Case #1 — Network Access Secrets (entire normative content):
transaction pays P2PKH address with final pubkey = recipient key +
hash(off-chain data d), lifting/hash function **never named**;
user reveals pubkey at submission and d to overlay node to identify
recipient (lines 11–16). No ACL, admission policy, funding verification,
SPV/BEEF duty, or key-equation definition exists in the text (ledger
agrees: "exploratory note; normative content is the one worked example",
`private-overlays.md:49,58`).

## 2. Bend implementation map

**BRC-81 proper** (`private_overlays.bend:25-34` header admits shape-only):
`NetworkAccessClaim{d,h,recipient_pubkey,final_pubkey}` (`:223-226`) —
**no tx/outpoint field**, so no link to any P2PKH output can be checked.
Validation: `h` exactly 32B (`:252`); keys 33B 02/03 shape only
(`:168-177,253-254`); `d` discarded by pattern match (`:251`) — **h is
never bound to d**, equation never checked (comment `:243-249`).
Claim verification is a typed unavailable port
(`claim_verify_availability`, `:916-919`, verified).

**BRC-195 funding (same module, not BRC-81):**
`verify_paid_lookup_funding` (`:1274`, verified) — buyer/quote/chain/
recovery binding, operation-ID digest recomputation, seller-key match,
BRC-29 derivation → P2PKH script, strict Atomic SPV, scan-all-outputs
exactly-one-match at exact amount/index (duplicate fails regardless of
amount). Strong bounded implementation with 29 independent-wire lanes
and 2 quantified laws — credited to BRC-195's future spot-check, not here.

## 3. Correctness argument

For BRC-81 proper, only record grammar is claimable: 32-byte h, SEC-1
shaped keys, typed errors. Hash binding, key addition, on-curve/outpoint
linkage, and identification are all absent — necessarily so, since the
spec never pins hash function or lifting; inventing either would be
non-conformant invention. The ledger correctly refuses.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed claim record + closed errors | No tx/outpoint representation |
| Vectors | BRC-81 lanes: claim-ok (shapes only), bad-hash, bad-key-prefix, short-final-key, `port-claim-verify → unavailable` (`contract_fixtures.jsonl:1-4,65`; synthetic non-point keys) | Runner literals are non-points — curve paths unexercised (by design) |
| General proof | Closed: claim ok/reject-hash (`LAWS.bend:7929-7934`) | Single-input pins |
| Kernel | Reflexivity proofs; ledger records native stack-overflow + `kernel_checked=0` (not re-run here) | Inspection-level verdict only |

Repo cross-check (**clause overbroad**): `81/cl-81-admission` text claims
"secret hash binding" + "expiration/recovery vs payable ordering" —
neither exercised by its two cited items (`claim-ok` fixture + claim law):
h is never bound to d in code, and expiry ordering is BRC-195 machinery
covered elsewhere uncited here. Status `delivered-bounded` with host-duty
assumption is defensible only narrowed to "claim grammar + key-shape".

## 5. Gaps, divergences, and adapter-delegated parts

1. **Equation unverified by design** (main bound): hash(d), key addition,
   on-curve, output linkage all ports/host — spec underdetermines them.
2. **Host overlay duties:** trusted context, stores, ACLs (BRC-183 module
   validates audit strings only), replication, clocks — typed unavailable.
3. **Clause text overbroad** (§4): narrow wording or cite BRC-195 lanes.
4. **Stale ledger paragraphs:** "23 cases" vs actual 29 funding lanes;
   digest-recomputation assumption stale vs code (only funding digest recomputed; others opaque by design).
5. BRC-195 funding completeness items (acceptance policy evaluation,
   cross-acquisition uniqueness/replay ledger, internalization commit,
   quote-time clocks) are host duties — see that BRC's future doc; not BRC-81 gaps.

## 6. Verdict

**PASS-bounded (shape grammar), by necessity.** The 16-line spec can
support only a typed claim record with 32-byte h and SEC-1 key-shape
checks, equation explicitly ported out — exactly what code, ledger, and
fixtures deliver. Stronger verification would require inventing the
unpinned hash/lifting. BRC-195 funding verification in the same module
is strong bounded work credited to BRC-195. One documentation defect:
clause `81/cl-81-admission` text overclaims binding/expiry evidence it
does not cite — narrow the wording or bind the BRC-195 lanes.

## 7. Suggested follow-ups (separate tasks, not done here)

- Narrow clause 81 text to claim grammar; refresh stale ledger paragraphs (29 cases, digest scope).
- When BRC-195 is spot-checked, credit the funding lanes/laws there.
