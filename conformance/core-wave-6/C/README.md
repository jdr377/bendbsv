# Wave 6 Track C · BRC-12 transaction frame (bsv-av1e.29, base 6b079ca)

Trace (clause → reachable Bend symbol → caller → current test), recorded before
implementation:

| Clause | Bend symbol | Caller | Test at base |
|---|---|---|---|
| BRC-12 payload order, LE widths, CompactSize, TXID = dSHA256(payload) | `Tx.deserialize_checked`, `Tx.serialize`, `Tx.txid` in `pkgs/transactions/tx_bytes.bend` | consumer bridge op 1 (`inspectRawTx` / `bendbsv_inspect_raw_tx`), multicast payload boundary | wire fixtures, raw-decoder ESM suite, laws for roundtrip/soundness |
| BRC-12 44-byte frame: magic `E3E1F3E8`, proto `02BF` informational, frame ver `01`, reserved `00`, internal TXID, BE payload length | **absent at base** — no frame codec existed; feeding a frame to `inspectRawTx` returned `too-long` (foundations review, planning/brc-reviews/0012.md) | none | none |
| Multicast frames (BRC-124/128/142/149) are a different header (92B / 66B, FrameVer 0x02/0x08/0x09) | `McData.parse_data_frame` etc. in `pkgs/protocols/multicast_data.bend` | multicast contract runner | multicast_data fixtures |

## Implementation (pure, `pkgs/transactions/tx_frame.bend`)

- `decode_frame_header` — sequential bounded header reads: magic (checked),
  protocol version (read, **not** validated), frame version (must be 1),
  reserved (must be 0), TXID (32), BE payload length (resource-capped at
  16 MiB, a labelled local policy matching `multicast_data.bend`).
- `decode_frame_stream` — consumes exactly `44 + declared` bytes, returns the
  leftover suffix untouched.
- `decode_frame_exact` — same, but any leftover is `TrailingBytes`.
- `encode_frame(tx)` / `encode_frame_raw(payload)` — canonical emission
  (proto `0x02BF`, ver `01`, reserved `00`, internal TXID, BE length).
  Raw encoding first validates the payload with `Tx.deserialize_checked`.
- Errors are one sum type `TxFrameError` distinguishing Invalid
  (`BadByte`, `BadMagic`, `BadFrameVersion`, `BadReserved`,
  `TruncatedHeader`, `TruncatedPayload`, `TrailingBytes`, `TxidMismatch`,
  `BadPayload{wire}`) from ResourceLimit (`ResourceLimitExceeded`).
  Check precedence: header fields in order → resource cap → payload slice
  (bounded by actual remaining bytes, never by converting the declared
  count to a Nat/allocation) → exact-mode leftover → TXID recompute over the
  payload slice in internal order → payload syntax via the existing
  `Tx.deserialize_checked` (kept intact, syntax-only; the stricter
  `valid_transaction` shape policy stays a separate layer).

## Tests (this directory)

`gen_vectors.py` builds every expectation independently (hashlib
double-SHA256 + a small Python raw-tx parser); `vectors.json` /
`fixtures.jsonl` are frozen (74 cases). `check.py` recomputes the oracle,
runs an altered-expectation control, then:

- `frame_contract_runner.bend` via `scripts/conformance.py` (native + ESM),
- JS caller `consumer.mjs` over an ESM-compiled `frame_driver.bend`,
- native C caller `worker.c` over Bend-emitted C (consumer `worker.c`
  pattern), comparing status bytes, payloads and leftover consumption,
- `--legacy` optionally reruns the retained wire suite.

Per-card: C01 construction/offsets/multicast distinction (incl. alternate
proto versions accepted), C02 header truncations at every field boundary +
magic/version/reserved rejects, C03 declared-length binding in exact and
stream modes + resource-cap boundary (16 MiB / 16 MiB+1 / 0xFFFFFFFF),
C04 internal-order TXID binding (reversed, cross-tx, flipped-payload and
recomputed neighbours), C05 canonical encode/decode round-trips and
payload-layer rejects, C06 JS/C parity + legacy raw controls.

## Integrator notes

- Proposed laws: `proposed_laws.md` (not added to `LAWS.bend` here).
- Proposed production consumer op (for `adapters/consumer/bridge.bend` +
  `host.c`/`bendbsv.h`/`consumer.mjs`, deliberately **not** done track-locally):
  next free op number after 29, modes as in `frame_driver.bend`, status codes
  42=bad-magic, 43=bad-frame-version, 44=bad-reserved, 45=txid-mismatch,
  46=header-truncated vs payload-truncated split of code 3/8 as documented in
  `frame_driver.bend` (1–11 are track-local only; do not renumber the shared
  0–41 table). `library.bend` re-export of `tx_frame.bend` is also left to the
  integrator.
- Remaining gaps: no production C/JS consumer op yet; `encode_frame` on a
  typed tx assumes the documented well-formedness premise in `tx_bytes.bend`
  (serialize emits malformed records as-is); frame layer does not apply
  `valid_transaction` shape policy by design.
