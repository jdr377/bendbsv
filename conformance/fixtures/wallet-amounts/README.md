# Wallet-amounts fixtures (bsv-plan-wallet-amounts)

26-lane corpus for the WideCandidate/WideBasket/WideWallet path in
`pkgs/wallet/amounts.bend`, executed by `conformance/wallet_amounts_driver.mjs`
via `scripts/verify.ps1` step [11/11] (ESM artifact compiled fresh from the
bend-2.0.40 toolchain on every gate run), 26 lanes, all executed and passing.

- `fixtures.jsonl` -- 26 lanes (committed)
- `generate_wallet_amounts_fixtures.py` -- deterministic regeneration driver

## Lanes by group

| Group | Lanes | What is exercised |
|---|---|---|
| wide value totals | 8 | empty balance; hi-limb counts 2^32; multi-basket sum; sum crossing the 2^32 limb boundary; u64-max overflow; hi-limb overflow (max-1mid + max); implied-hi carry-in with distinct max records; duplicate record counted once |
| conflict rejection | 2 | same outpoint with different satoshis across baskets -> ConflictingOutpoint; same outpoint with different script_pubkey -> ConflictingOutpoint (never silently picked) |
| insert/remove/move | 6 | insert into absent basket on a nonempty wallet keeps both baskets; balance after insert is 30; invalid name is a no-op wallet; move conserves the balance; move from an absent source fails MoveSourceMissing; remove drops exactly the record; new basket name is normalized |
| BRC-46 name boundary | 4 | whole leading/trailing whitespace runs consumed (spaces, tab, newline); internal runs kept verbatim; ASCII lowercasing; reserved `p ` prefix rejected; all-whitespace name invalid |
| legacy adapter | 2 | legacy satoshis 4294967295 (2^32-1) converts exactly; 4294967296 (2^32) rejects with None |

## Pinned contracts

- `wide_balance` is the total oracle: dedup identical outpoints before
  summing, reject conflicting outpoints before summing, checked two-word
  arithmetic on every public total.
- `insert_output` never drops a basket or the candidate: an absent name after
  a full scan of a nonempty wallet appends a new basket to the end.
- `move_output` is the only cross-basket relocation and it conserves the
  checked total exactly once.
- `normalize_brc46_name` is trim-free of whole runs at both edges only;
  internal runs survive verbatim.

## Regeneration

```
python conformance/fixtures/wallet-amounts/generate_wallet_amounts_fixtures.py
```

No randomness; all candidates and wallets are hand-pinned. Every expected
class was verified by running the actual artifact (see
`planning/evidence/wallet-amounts-coverage.md`).

## Honest limits

- The legacy toy path (`baskets.bend`, `coin_select.bend`) is untouched and
  still covered by `bsv_baskets_*` laws; the compatibility adapters are
  bounded to < 2^32 satoshis and say so in their docs.
- The `admin ...` internal basket reserved by wallet-toolbox for permission
  tokens is out of scope; this module rejects only the BRC-99 `p ` prefix,
  which is what BRC-46 pins.
