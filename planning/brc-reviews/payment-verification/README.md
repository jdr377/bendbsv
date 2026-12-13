# Independent checks for payment verification (BRC-9, BRC-67, BRC-74)

These offline checks independently construct one synthetic BRC-29 payment (pure Python stdlib secp256k1/RFC-6979 BIP-143 signing, BRC-42/43 derivation, a 2-leaf BRC-74 BUMP, and a 2-block PoW header chain at heights 1000 and 1001), then mutate one fact at a time while keeping inclusion valid for payment-output mismatches:

1. Accepted payment (`5000` sats to the derived BRC-29 P2PKH script, `500`-sat fee, anchored header chain).
2. Short payment (`4999` sats to the same BRC-29 script, valid signature/BUMP/anchor).
3. Substituted script (`5000` sats to a different P2PKH script, valid signature/BUMP/anchor).
4. Incorrect root (one flipped bit in the BUMP sibling hash).
5. Correct root paired with wrong height absent from the view (`1002`).
6. Correct root paired with wrong height in the view (`1001`, whose header carries a different root).
7. Untrusted chain (trusted anchor omitted).
8. Wrong anchor (trusted anchor ID mismatched).
9. Header-chain fork choice (`keep-current` on equal work, `reorg` on strictly greater work).

Run from the repository root on Linux or WSL against a built C/JS consumer prefix:

```sh
python3 -B planning/brc-reviews/payment-verification/check.py /path/to/core-build node
```

Passing `--emit-fixtures` prints the corresponding `brc9-payment` JSONL lines for `conformance/fixtures/spv-package/fixtures.jsonl`. For a Windows Node installation under WSL, pass the absolute WSL path to `node.exe`. No network access, real keys, or full verification gate is invoked.

On 13 December 2026, against a fresh WSL2 build of `adapters/consumer/build.py` (`.scratch/av1e-11-consumer`), all 15 C and JS assertions passed with exact C/JS parity (`PAYMENT_VERIFICATION_PARITY_OK`), `conformance/consumer-artifacts/verify.py` passed (`C/JS 22/22, 4/4 accounting controls rejected`), all 59 fixtures in `conformance/fixtures/spv-package/fixtures.jsonl` passed with an altered-expectation negative control rejected, and the `bsv_av1e_spv_payment_` and `bsv_plan_spv_` proof groups passed (`group_137`, `group_15`, `group_112`, `group_124`). Offline CLI checks (`cli/verify.mjs`) were run against freshly emitted `verify_core.mjs` on the same synthetic vectors and confirmed that `op="bump"` currently accepts an insufficient-PoW header (`bsv-av1e.32`). No `--verdict` kernel run or `scripts/verify.ps1` full gate run is claimed here.
