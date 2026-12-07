# Conformance fixtures (bsv-plan-fixture-runner)

Deterministic, pinned fixture schema (`fixtures.jsonl`, one JSON object per
line) for the Bend conformance runner in `conformance/run.bend`. The Bend side
never parses JSON: `scripts/conformance.py` translates each fixture into a
pipe-delimited batch line

```
<id>|<capability>|<input_hex>|<expected.kind>|<expected.value>
```

and feeds them to the compiled runner. JSON stays on the host side; the Bend
binary only sees ASCII batch lines.

## Schema

| field | meaning |
|---|---|
| `id` | fixture name (unique, stable) |
| `capability` | `sha256` · `tx-parse` · `tx-txid` |
| `input_hex` | input bytes as lowercase hex (may be empty) |
| `expected.kind` | `hex` (compare computed hex with `expected.value`) or `error` (the capability must report failure) |
| `expected.value` | expected value, or `-` for `error` kind |
| `source.name` / `source.revision` / `source.oracle` | provenance: what the input is, where it came from, and the independent oracle that produced the expectation |

## Negative fixtures

Each capability has at least one negative case: `tx-parse` rejects a truncated
transaction (`tx-malformed-truncated`). SHA-256 is total — no input makes it
fail — so the negative demonstration is the comparison path itself:
`scripts/conformance.py --self-test` mutates one expected digest and shows the
runner reports `FAIL` and exits nonzero. A fixture can never "pass" by
being unsupported: the runner's verdicts are `PASS`/`FAIL` only, and the host
asserts every fixture id is reported exactly once.

## Capability verdicts

- `sha256` → computed hex digest of the input bytes compared to `expected.value`
- `tx-parse` → input parsed with `TBytes.deserialize`; `error` kind passes iff
  parsing fails
- `tx-txid` → input parsed, reserialized with `TBytes.serialize`, hashed with
  `Hash.hash256`, and the resulting 32-byte digest's hex compared to
  `expected.value` (wire order — the displayed txid is the reverse)

`tx-txid` on an unparseable input is a failure. Unsupported capabilities are
reported as failures, never as passes.
