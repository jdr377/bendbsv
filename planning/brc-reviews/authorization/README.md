# Consumer Authorization-Gate Harness (`bsv-av1e.14`)

Independent offline C and JS consumer checks for BRC-73, BRC-98, BRC-99, and
BRC-116 (`bsv-av1e.14`).

Verifies identical C (`libbendbsv.a`) and JS (`wallet.mjs`) results across the
9 consumer authorization-gate checks:
- `listOutputs` and `listActions` enforce host-supplied permission decisions
  (`authorized` succeeds; `prompt-required` and `denied` reject with
  `permission-denied` and leak zero rows).
- `brc43Derive` allows public BRC-29 derivation, refuses private BRC-29
  derivation (`permission-denied`, BRC-44), and executes non-BRC-29 private
  derivation directly (confirming host gating is mandatory on low-level C/JS
  crypto primitives).

## Run

```bash
python3 planning/brc-reviews/authorization/check.py <consumer-artifacts-dir> [node-bin]
```
