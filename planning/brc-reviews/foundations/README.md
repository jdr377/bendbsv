# Independent checks for transaction foundations

These checks use the public C and JS APIs of an **existing** core build. The Python driver checks the five source pins, produces synthetic bytes and expected hashes, and compiles only a small C client in a temporary directory. The JS client can also check the reference wallet's address conversion. No broadcasting, profile access, proof normalization or new core build is involved.

From the project root on Linux or WSL, pass the build directory containing `c/` and `js/`, the Node executable and optionally the wallet checkout. Use a wallet with its core dependency installed.

```sh
python3 -B planning/brc-reviews/foundations/check.py /path/to/core-build node /path/to/bendbsv-wallet
```

Run with assertions enabled. For a Windows Node installation under WSL use the absolute WSL path to `node.exe`. Linux needs Clang and the built workers. Python checks the printed BRC-16 addresses using Base58 and SHA-256. The transaction digest calculation uses the stored public key and signature in `checksig-forkid-all-valid` without signing anything. Signature verification still relies on the consumers. Matching C and JS alone would not rule out a shared Bend bug.

On 13 December 2026, both clients and the wallet checks passed using the existing `.scratch/signer8` build from the BRC-42 repair and wallet `91f4e08`. The tests exercised [raw transaction payloads](../0012.md), [Script representations](../0014.md), [P2PKH](../0016.md), [input references](../0036.md) and [namespace boundaries](../0044.md). The raw entry points treated the sample frame as an overlong payload and the ASM entry points rejected SASM. Neither operation claims to expose the missing format.

The linked law and proof bodies and other retained fixtures were inspected at source level. No new proof-group, full verification or kernel result is claimed. These observations are bounded by the examples and host assumptions recorded on each page.
