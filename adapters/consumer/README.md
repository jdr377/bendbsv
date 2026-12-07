# C and JavaScript consumer preview

The preview exposes raw transaction inspection (BRC-12) and strict receipt verification (BRC-67). Both consumers call the same Bend checks. The receipt operation accepts BEEF or Atomic BEEF with caller-supplied chain trust, Script policy, finality context and payment terms. It returns the checked subject ID and fee.

## Build and exercise it

From the repository root in an x86-64 Ubuntu 24.04 shell with Bend 2.0.40, Clang 18 and Node 22:

```sh
python3 adapters/consumer/build.py --out .scratch/consumer-preview
python3 conformance/consumer-artifacts/verify.py \
  --c-prefix .scratch/consumer-preview/c \
  --js-prefix .scratch/consumer-preview/js
```

The output directory must be fresh or empty. The gate copies both packages and independent applications into a temporary directory outside the checkout, compiles the C caller against the installed header and archive, imports the package index through Node, and prints the exact outcomes. For a WSL development run with Windows Node, pass `--wsl-node` with the absolute WSL path to `node.exe`, for example `/mnt/f/nvm4w/nodejs/node.exe`. The standalone JavaScript preview contains the `consumer` export.

On Windows, `scripts/build.ps1 -Out <fresh-directory> -ConsumerArtifacts` builds the modular v2 index with the additive `consumer` export and installs the C package under `native/`. It runs the external gate against that index and records the result, fixture evidence and index hash in `build-report.json`. The complete trace is in `consumer-gate.log`. Both adapter build and gate honor `BSV_WSL_DISTRO` when set (defaulting to the system default WSL distribution).

## Call the packages

The C install contains `include/bendbsv.h`, `lib/libbendbsv.a`, and `libexec/bendbsv-worker`. Link the archive into your C99 application and pass the trusted absolute path to the matching worker. The C entry points return a typed status and write the result on success. Keep borrowed input stable and separate from result storage. The caller must permit the adapter to wait for its own children. With a process-wide child handler, leave those children for the thread that spawned them.

```c
#include <bendbsv.h>

bendbsv_status inspect(const char *worker, const uint8_t *wire, size_t size,
                       bendbsv_result *result) {
    return bendbsv_inspect_raw_tx(worker, wire, size, result);
}
```

Import `consumer` from the installed JavaScript `index.mjs`. The result contains a status, and on success a `Uint8Array` transaction ID in internal byte order and an eight-byte little-endian amount. The receipt result uses the field `subjectFeeLE`.

```js
import { consumer } from './index.mjs';

export function inspect(wire) {
  const result = consumer.inspectRawTx(wire);
  if (result.status !== 'ok') return result;
  const amount = new DataView(result.amountLE.buffer).getBigUint64(0, true);
  return { txid: result.txid, amount };
}
```

`verifyReceipt(wire, options)` takes:

| Field | Value |
| --- | --- |
| `mode` | `'beef'` or `'atomic'` |
| `baseHeight`, `minimumFee` | Unsigned 64-bit `bigint` |
| `anchor` | `{ height, id }` with a `bigint` height and a 32-byte internal-order ID, or `null` |
| `headers` | Array of 80-byte `Uint8Array` headers |
| `flags`, `scriptWork` | Script flags from `consumer.scriptFlags` combined with bitwise OR, and a nonnegative integer work budget per Script |
| `finality` | `{ height, medianTimePast }` as unsigned 64-bit `bigint` values, or `null` |
| `terms` | Optional `{ locktime, sequences }`. Locktime and sequences are unsigned 32-bit numbers. Omission uses locktime zero and all-final sequences. |

The preview caps raw inputs and receipts at 8,192 bytes each, headers at 128, exact sequences at 1,024, and Script work per program at 4,096. Each C call uses a fresh child and a five-second monotonic deadline. The child reserves 8 GiB of virtual address space for the Bend CPU corpus. JavaScript runs synchronously with checked byte and Script work limits. The gate checks a raw transaction of exactly 8,192 bytes. The initial JS probe returned a runtime failure on a 16,064-byte raw transaction under the default Node stack.

Raw inspection establishes wire structure. The receipt caller supplies its authenticated anchor, header view, finality context, and payment terms. The verifier checks the exact unmined subject and its fee within that context. The adapter exposes two read-only operations. [Delivery design and acceptance](../../planning/CONSUMER-ARTIFACTS.md)
