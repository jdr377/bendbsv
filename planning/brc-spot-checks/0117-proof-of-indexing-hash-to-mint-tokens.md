# BRC-117: Proof-of-Indexing Hash-to-Mint Tokens — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0117.md` (537 lines; body
  repeatedly says "BRC-116" at 32,45,166 despite BRC-117 title)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `ae6b939e9092138ff60565a1f36b91d8c89bb951f666e89c0a1beeb3e42f024e`)
- **Normative dependencies read:** BSV-21 deploy+mint (43–47), BRC-113/115
  siblings sharing `proof_tokens.bend`.
- **Bend modules reviewed:** `pkgs/protocols/proof_tokens.bend` §117
  (`indexing_mint_claim_valid :132`, `verify_indexing_attestation :231`
  — verified). Not in public `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT a BRC-117 implementation: shape + invented attestation only; protocol absent, six spec questions open**).

## 1. What the BRC requires

BSV-21 `deploy+mint`, supply in one sCrypt contract UTXO, token ID =
genesis outpoint (43–47). Mutable supply/mintCount; immutable
lim/difficulty/halvingInterval/max (51–67). `mint(dest,nonce,
workCommitment)`: commitment 32B, nonce nonempty, dest 20B (69–87).
Challenge `prevTxId‖workCommitment‖dest‖nonce`, verify
`SHA256(SHA256(challenge))` meets difficulty (89–99). Halving
`amount=lim/2^(mintCount/halvingInterval)`, supply/count updates
(101–105,140–162). Outputs continuation+P2PKH+change,
`SHA256(SHA256(outputs))==hashOutputs` (107–112,474–480). Difficulty
representation **unresolved**: Option A leading-zero bytes vs B integer
target (114–138); recommended params (424–436). Work commitment Merkle
over work items sorted by id, leaf `SHA256(id‖type‖data‖timestamp)`,
odd duplicate (195–233). L1 proves PoW+commitment only; honesty L2
gossip (186–193,247–336). Six open questions (500–512).

## 2. Bend implementation map

117 section is only `proof_tokens.bend:120-138` (shared 113/115/117 module).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Claim shape | `IndexingMintClaim{work_commitment,dest,nonce,claimed_pow_ok}` (`:124-130`); `indexing_mint_claim_valid :132` (verified) = 32B commitment + nonempty dest/nonce + **caller Bool** | `dest` size unchecked (sample `dest=[1,2,3]` `:253` vs spec 20B) |
| PoW challenge/difficulty | **Absent:** no prevTxId, no double-SHA256, no difficulty/threshold | Headline mechanism missing |
| Halving/supply/mintCount/outputs | **Absent** | No sCrypt/BSV surface anywhere in file |
| Work-item Merkle construction | **Absent** | Commitment opaque |
| Attestation (invented) | `verify_indexing_attestation :231` (verified): real ECDSA over `SHA256(work‖dest‖nonce)` (`:214-229`), **discards `claimed_pow_ok`** | Single-SHA different preimage; spec defines no such signed payload (announcement sig 279 undefined bytes) |
| L2 gossip/reputation/challenges | Absent (adapter per ledger `proof-tokens.md:26-27`) | By spec design L2 — but L1 also absent |

## 3. Correctness argument

Shape predicate is internally consistent, and attestation ECDSA is real
crypto — over an invented digest that ignores the PoW flag it purports
to attest. Nothing checks challenge binding, difficulty, halving
arithmetic, or output hash enforcement, so a "valid" claim is consistent
with zero work performed. Ledger correctly classifies PoW/attestation
as DEPENDENCY/ADAPTER; code goes further only by inventing the digest.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed claim record | No contract/work/output types |
| Vectors | `pt-indexing-attest-valid/forged` (independent Node oracle signs invented digest; both `pow_ok=1`, forged flips sig byte); older shape lanes sample/Bool only | No PoW/difficulty/halving vector exists (spec params unresolved) |
| General proof | 2 closed `{==}` laws (`LAWS.bend:10588-10592`) | Single-input pins; outside public graph per triage |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `117/…` ("validate indexing claims and signed
attestations", `delivered-bounded`; assumption indexer crawling host)
accurate only for narrower shape+invented-attestation contract —
"hash-to-mint" protocol itself unclaimed in code though named in title.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Protocol absent** (main finding): sCrypt state, PoW, halving, outputs, work Merkle, L2 — all outside Bend.
2. **Invented attestation digest** diverges from spec challenge; dest width unchecked.
3. Six spec questions open (difficulty format etc.) block any faithful implementation choice.
4. Host: contract deployment, work collection, indexer crawling, gossip/reputation, broadcast.

## 6. Verdict

**Not a BRC-117 implementation.** Bounded shape-check + invented ECDSA
attestation (ignoring PoW flag) only; hash-to-mint protocol, halving,
work-commitment construction, L2 verification unimplemented. Status
accurate only under narrowed clause reading. Do not cite attestation
lanes as PoW evidence.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rename clause scope to shape+attestation explicitly; enforce dest length if claim retained.
- Revisit only if spec resolves difficulty format and protocol implementation is scoped.
