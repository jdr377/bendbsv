# BRC-226: Miner-Enforced Resale-Royalty Covenant Tokens (OP_PUSH_TX) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0226.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `c8069700cf9b227b402215bf1376e4b478b54303c4c3003ffb8c95096e863093`)
- **Normative dependencies read:** BRC-21 PushTX (doc 0021 substrate),
  BRC-215 deadline covenants (adjacent primitives — fence §5),
  BRC-162 token carrier (genesisRef identity).
- **Bend modules reviewed:** royalty record in
  `pkgs/protocols/token_markets.bend` (`royalty_listing_valid` per research
  `:112-127`). No covenant module exists.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT conformant as miner-enforced covenant: only listing shape validator with invented bps record; covenant core absent**).

## 1. What the BRC requires

Covenant recreates token output0 + forces fixed royalty outputs; omission/
reorder/underpay/redirect invalidates spend (8). Layout out0 self-replica,
fixed payouts, spender change; terms immutable mint propagate unchanged (34).
OP_PUSH_TX pushes BIP-143/FORKID preimage, proves HASH256(pushed)=actual
via fixed public (a,k) ECDSA/OP_CHECKSIG, inspects hashOutputs (40–43).
Version MUST >1; sighash MUST commit full ordered outputs (45). PushDrop
prefix `[P,version,recordType,genesisRef32,ownerPubKey33,profile…]`;
genesisRef constant identity, ownerPubKey only changing field (49–57).
Quine reconstructs out0 from scriptCode substituting only owner key into
`prefix‖newOwner‖suffix` (61). Enforcement `HASH256(out0‖fixed‖change)==
hashOutputs`; payouts fixed-value P2PKH immutable addresses (65). Single-
payee purchase verbatim return, buyer replica, fixed publisher fee, fixed
holder fee HASH160(ownerPubKey), buyer change; transfer/burn holder-auth
(69–75). Multi-payee out1..N feeSats→P2PKH(creator), genesis-bound SHOULD,
percentages UI-only covenant fixed sats (79–87). Genuineness immutable terms
+ genesisRef + one BUMP Merkle proof header, no lineage walk (91). Wallet MUST
construct forced layout, validate genesis terms + single proof, SHOULD display
payouts, MAY add buyer funding (95–100).

## 2. Bend implementation map

Claimed locus lumped token-markets (`token_markets.bend:9-10`, fence 0079 doc).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Royalty record | `RoyaltyListing{listing_id,asset_id,royalty_rate_bps,beneficiary_hash}` (`:112-118`); `royalty_listing_valid` 32B hashes + nonempty asset + bps<10001 (`:120-127`); samples 500ok/10001rej (`:290-294`) | **Invented bps record:** spec enforces fixed sats, percentages UI-only (79–87) |
| PushDrop covenant record/quine | **Absent:** no genesisRef/ownerPubKey fields, no substitution reconstruction | Core missing |
| OP_PUSH_TX enforcement | **Absent here:** adjacent 215 primitives only (FORKID preimage `:264-288` covenants.bend) — deadline templates, not royalty quine/forced outputs | Never credit 215 |
| Payout outputs/hashOutputs forced layout | Absent: no payout construction/checks | Miner enforcement missing |
| Genesis terms + BUMP genuineness | Absent | Validation host-side |
| Wallet construction/display/funding | Absent | Host duties |

## 3. Correctness argument

Shape predicate (hash widths, rate bound) is internally consistent.
Miner-enforcement equalities (quine replica byte-equality, hashOutputs
conjunction over ordered outputs, fixed payout amounts/addresses) have
no code: bps≤10000 is neither necessary (212 is ? spec has no bps) nor
sufficient (any bps record passes with no covenant behind it).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed listing record | No covenant/script types |
| Vectors | Boolean sample batch rows only (runner checks names) — **no lanes** for omission/reorder/underpay/redirect/quine/genesis/BUMP | Zero covenant evidence |
| General proof | 2 closed sample laws 500ok/10001rej (`LAWS.bend:10652-10656`) | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `226/…` ("validate royalty terms reject malformed",
`delivered-bounded`; assumption covenant enforcement/broadcast host adapters)
accurate only as listing-shape claim — title-level covenant reading overclaims.
Fixtures cited: none.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Covenant absent** (main finding, §2): PushDrop record, genesisRef, quine, hashOutputs check, fixed-sats payouts, fee split selectors, genesis matching, single-proof verification, wallet construction/display.
2. **Bps invention** (§2) — percentages are UI-only per spec; record misrepresents enforcement unit.
3. Host: mint/genesis commitment, script construction/execution by miners, funding/signing/broadcast, genesis fetch/BUMP SPV.
4. Fence: BRC-215 templates ≠ royalty enforcement (deadline ≠ resale).

## 6. Verdict

**Not conformant as BRC-226 miner-enforced covenant token.** Evidence
supports only bounded royalty-listing shape check. Do not credit 215
templates or sample laws as resale-royalty enforcement.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement quine + forced-layout verifier on PushTX substrate (215 preimage primitives reusable) with omission/reorder/underpay lanes; replace bps record with fixed-sats terms.
