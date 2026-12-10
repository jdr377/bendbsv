# BRC-213: Native UTXO-Chain Coins in a BRC-100 Wallet — Spot Check (No-Claim Fence)

- **BRC text:** `ReferenceRepos/BRCs/wallet/0213.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `04d57f9fd28574dd37706400c4bb67caf18013a6b9170ca367c285776d03bdec`)
- **Normative dependencies read:** BRC-214 profile table (doc 0214 —
  213's ids live there), BRC-256 swaps (asset-id adjacency trap §2).
- **Bend modules reviewed:** profile IDs in
  `pkgs/protocols/wallet_assets.bend` (explicit non-enforcement `:29-34`
  per research). Wallet search `sendCoins|getCoinAddress|listCoins`:
  **no matches** (verified by research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** classified (**NO-CLAIM for BRC-213 wallet behavior; only `coin:<chain>` profile-id coherence delivered under 214's table**).

## 1. What the BRC requires

Binding fully fixed before supporting chain; table PoW/retarget/D
(6/6/3/20)/scripts/addresses/signing for ltc/bch/btc/doge (58–73);
hash/PoW rules (75–81). Coin key BRC-42 child reserved protocol — wallet
MUST refuse app derivation/signing under it (89–94). Recording only when
raw tx hashes to txid, non-coinbase, script byte-equal; amount from bytes
(98–106). Spendable only burial proof depth D on own header chain
(110–129); proof format + 6 checks + buried/missing/failed (133–166);
header-chain checkpoint/forward/most-work/persistence (172–181).
Balances never added to BSV (185–190). Payment validate→plan→sign→
record-before-broadcast→keep-alive/rebroadcast; never re-spend inputs
(194–203). Pay-by-identity reserved protocol, signed receiving record
coin:<chain>, sender refuse-unless-supported, sealed BRC-78 notice,
recipient storage (209–249). Methods getCoinAddress/listCoins/sendCoins
COIN_* errors refusals pre-consent (257–318); same scope/budget fiat as
createAction (322–331).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Profile IDs | `coin:ltc/bch/btc/doge` byte IDs (`wallet_assets:140-150,287-293`), payment scope (`:251-264`) | Registration coherence only (214 table) |
| Header chains/retarget (scrypt/AuxPoW/ASERT/DigiShield), burial proofs | **Absent:** no machinery in pkgs/wallet or coins paths (search-verified) | Core missing |
| Coin-key derivation + reserved refusal | Absent | Binding MUSTs unenforced |
| Recording/sign/record/broadcast lifecycle, keep-alive | Absent (explicit non-scope `wallet_assets:29-34`) | Wallet actions absent: closed Request set has no coin methods (`interface100:464-492`) |
| Identity receiving record/sealed notice | Absent DEPENDENCY (ledger `:57-62`) | Pay-by-identity missing |
| Trap | offline_swaps accepts coin ids as BRC-256 swap assets (`:693-694`) — swap ≠ coin wallet | Never credit |

## 3. Correctness argument

Nothing to verify beyond string-ID table coherence (exact-match parse,
scope classification — credited under 214). Every safety invariant
(burial depth before spendable, reserved-key refusal, record-before-
broadcast ordering, balance separation) is host/dependency duty with
zero Bend predicates.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Profile-id constants (214 table slice) | No coin types |
| Vectors | Single coin-ltc-ok lane (profile acceptance) | ID shape only |
| General proof | Cited law is 1sat profile law (wrong-BRC for coins) | No coin law |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: capability title itself says "(profile bindings only)",
clause scope/binding-coherence, assumption burial host-enforced.
`fully_conformant:false` correct. Keep NO-CLAIM for wallet behavior.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Everything substantive absent** (main finding, §2): per-chain header/retarget engines, burial SPV, derivation/refusal, recording, payments, identity receipts, consent pricing — all host/dependency (ledger `:57-62`).
2. Host: chain node adapters (headers), wallet methods implementation separate from BRC-100 core.

## 6. Verdict

**NO-CLAIM for BRC-213.** Only `coin:<chain>` profile-id coherence
delivered-bounded (as part of BRC-214 table); no native-coin wallet
behavior implemented. Fence doc (this one) — cite 214 for IDs, never
213 for coin custody/spending.

## 7. Suggested follow-ups (separate tasks, not done here)

- If native coins required: per-chain header engines + burial verifier as dependency beads before wallet methods.
