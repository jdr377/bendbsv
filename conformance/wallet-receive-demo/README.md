# Offline wallet receive demo

The demo creates two in-memory BRC-100 wallet engine contexts with the public fixture keys used by the existing wallet conformance suite. Each wallet obtains its identity through `getPublicKey`. The sender derives the recipient's BRC-29 child key with `forSelf: false`. The recipient uses the sender's identity and `forSelf: true` with the same payment prefix and output suffix. Both paths produce the same compressed public key.

The shared Bend code builds the P2PKH locking script. The runner displays the script's key hash as a testnet Base58Check address. The address is for inspection only. **The fixture private keys are public. Do not fund the address on any network.**

## Run

From the repository root in Ubuntu with Bend 2.0.40, Clang 18 and Node 22:

```sh
python3 conformance/wallet-receive-demo/run.py
```

For WSL and Windows Node, add `--wsl-node /absolute/path/to/node.exe`. The runner compiles the same source into a native C executable and an ESM module. It checks both outputs byte-for-byte against the existing independent Python secp256k1 and P2PKH oracle. The wrong-suffix control returns a different key. [Independent wallet fixtures](../fixtures/interface100/generate_engine_fixtures.py)

## Verified result

`bsv-haf7` ran against Bend 2.0.40 and Clang 18.1.3 in Ubuntu 24.04 WSL2, and against Windows Node 22.23.5. The Bend typecheck and `run.py` exited 0. ESM emission took 7.337 s, C emission 25.619 s, and Clang compilation 45.591 s. Peak compiler group RSS was 4,820,816 KiB with zero group swap. C execution took 0.008 s and the Node run took 0.707 s.

Both returned the payment key `03499df9e48ae48fe0bd3b4c7e25a011c25166fbcee60c55efffb648957b2a4781` and script `76a914f9f32450d58bcae48d0ca4a0bbf0875df0f307e488ac`. The separately compiled `interface100_driver.mjs` suite passed 154/154 unique cases. That includes the matching signed Atomic BEEF receipt and the wrong-suffix and untrusted-anchor rejections. Law changes are zero across all disposition classes. [Receipt fixtures](../fixtures/interface100/fixtures.jsonl)

## Toward a funded wallet

The next offline exercise is to run one continuous wallet lifecycle through external C and JavaScript callers. Give the sender a synthetic funded output, construct and sign a BRC-100 action, pass Atomic BEEF and the exact remittance to the recipient, then check the resulting balance and spend the received output. Include rejection of altered remittance and invalid signatures. BRC-29 payment handoff includes the sender identity and per-output derivation metadata alongside the transaction. [Pinned BRC-29](../../ReferenceRepos/BRCs/payments/0029.md)

A live run needs fresh, recoverable keys, authenticated chain inputs, persistent wallet state and an authorization boundary for key use and spending. The demo exercises the shared Bend engine from compiled C and ESM. The installed consumer package currently exposes transaction inspection and receipt verification. [Wallet host findings](../../planning/law-triage/wallet.md), [Consumer delivery](../../planning/CONSUMER-ARTIFACTS.md)
