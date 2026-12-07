# BRC-100 Action Lifecycle Conformance Fixtures (`bsv-plan-wallet-brc100-actions`)

Compiled real-Script and real-SPV lifecycle fixtures for `pkgs/wallet/actions100.bend`
against pinned BRC specifications (`ReferenceRepos/BRCs` @ `99ee33ea5980313a5c2b01a02a1e42569d981fd6`):
- `wallet/0100.md` (`createAction`, `signAction`, `abortAction`, `internalizeAction`, `noSend`, `sendWith`)
- `payments/0029.md` (BRC-29 P2PKH payment derivation)
- `wallet/0046.md` (BRC-46 output baskets)

| File | Content |
|---|---|
| `generate_fixtures.py` | Independent Python stdlib oracle generating secp256k1/RFC 6979 low-S signatures, BIP-143 sighashes, P2PKH scripts, BRC-62/95/96 BEEF & Atomic BEEF, BRC-74 BUMP + PoW headers, and BRC-42/43/29 child pubkeys |
| `fixtures.jsonl` | 31 positive and negative compiled lifecycle fixtures covering `inputBEEF` SPV, reservation exclusivity, abort release, real BIP-143 P2PKH signing & post-state updates, 2-hop `noSend` + `sendWith` chains, BRC-29 `forSelf` internalization, and BRC-46 basket insertion |
| `actions100_batch.txt` | Pipe-delimited batch input matching `scripts/conformance.py` framing for `conformance/actions100_runner.bend` |

## Verification

```bash
python scripts/conformance.py \
  --fixtures conformance/fixtures/actions100/fixtures.jsonl \
  --runner conformance/actions100_runner.bend
```

## Notes

- Pure state model: network broadcast and persistence are emitted as explicit `AdapterEvent` values (`Broadcast`, `NoSend`, `SendWith`, `StoreInternalized`), never IO.
- No caller-supplied `beef_ok` or `sig_ok` booleans are accepted. `create_action` verifies `inputBEEF` via `SpvPackage.verify_beef_spv`, `sign_action` verifies unlocking scripts/values/fees via `SpvPackage.verify_unmined` (`Interpreter`/`SigOps`), and `internalize_action` verifies Atomic BEEF end-to-end via `SpvPackage.verify_atomic_spv` before BRC-29 and BRC-46 checks.
- Chain header trust enters only through the caller-supplied `Spv.ChainView` trusted anchor (`Spv.NoAnchor{}` is rejected with `InvalidBeef/UntrustedAnchor`).
