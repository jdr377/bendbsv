# `verify` -- offline verification command (v2)

Offline verification over the checked Bend library (`library.bend` v2). No
network access, no credentials, no publishing, no wallet access. Verification
results are computed from the caller-supplied evidence; a request never states
a desired verdict, and the command never reports "PASS" or "FAIL" against one.

## Invocation

```
# NDJSON on stdin, one JSON object per line, one result per request on stdout
node cli/verify.mjs [--core <artifact.mjs>] --stdin

# one file: a single JSON object, a JSON array of objects, or NDJSON lines
node cli/verify.mjs [--core <artifact.mjs>] <request.json>

node cli/verify.mjs --help
```

`--core` selects the emitted Bend artifact that performs the verification
work (produced by the build harness; see `cli/verify_core.bend`). Without
`--core`, the path from the environment variable `BSV_VERIFY_CORE` is used;
if neither is given, the default is
`<repoRoot>/.scratch/verify-cli-build/esm/verify_core.mjs`. The build stage
of `scripts/verify.ps1` emits exactly there. Pass `--core` explicitly to use
a different artifact. A missing or failing artifact exits with code 4.

stdout carries only result JSON lines; stdin is never echoed and results are
never written to stderr. stderr carries diagnostics (one line per malformed
request and on IO/backend failure).

## Exit codes

| code | meaning |
|------|---------|
| 0 | every request produced a protocol verdict (including `outcome=invalid`) |
| 1 | at least one request was malformed (or the input held no requests) |
| 2 | usage error (bad or conflicting flags) |
| 3 | IO failure (request file unreadable) |
| 4 | backend failure (core artifact missing/unloadable/threw) |

`invalid` is data, not a process failure: a request that reports a check
failure does not make the command fail. Requests that cannot be verified
(malformed, expected-verdict-leaking, backend faults) are non-success exits.

## Request schema

One JSON object per request. Every request requires `op`:
`"tx"` | `"txid"` | `"tx-frame"` | `"bump"` | `"beef"` | `"script"` | `"spv-spend"` | `"message"` | `"certificate"` | `"bsv21-packet"` | `"auth-transcript"`,
and may carry an optional string `id` which is echoed. The keys `want`,
`expected`, `expected_outcome` and `expectation` are rejected outright: a
public verification request never names a desired verdict.

### Common field vocabulary

| field | meaning |
|-------|---------|
| `tx_hex`, `frame_hex`, `bump_hex`, `atomic_hex`, `beef_hex`, `unlock_hex`, `lock_hex`, `envelope_hex`, `message_hex`, `certificate_hex` | hex-encoded bytes, even length |
| `txid_hex`, `recipient_priv_hex`, `type_hex`, `serial_hex`, `revocation_txid_hex` | exactly 32-byte hex |
| `subject_hex`, `certifier_hex` | exactly 33-byte compressed SEC public key hex |
| `version_le_hex`, `locktime_le_hex` | exactly 4-byte little-endian hex |
| `source_satoshis_le_hex`, `satoshis_le_hex`, `minimum_tx_fee_le_hex` | exactly 8-byte little-endian hex |
| `sequence`, `vout`, `input_index`, `revocation_vout` | integer 0..4294967295 |
| `flags` | integer 0..4294967295; `bit0=fork_id, bit1=chronicle, bit2=nullfail, bit3=require_low_s, bit4=null_dummy, bit5=ignore_chronicle` |
| `u_fuel`, `l_fuel`, `budget` | non-negative safe integer, engine instruction budget |
| `view` | SPV evidence object (below) |
| `known` | `"none"` or `{"txids_hex": ["<32-byte hex>", ...]}`; omitted = `"none"` |
| `mode` | `tx-frame`: `"exact"` (default) \| `"stream"`; `beef`: `"atomic"` (default) \| `"graph"`; `spv-spend`: `"atomic"` (default) \| `"beef"`; `message`: `"signed"` (default) \| `"encrypted"` |

### View (BUMP / BEEF / SPV-Spend evidence)

```json
{
  "anchor": { "height_le_hex": "<8-byte hex>", "id_hex": "<32-byte hex>" } | null,
  "base_le_hex": "<8-byte hex>",
  "headers_hex": ["<80-byte hex>", ...]
}
```

`anchor=null` never produces a trusted anchor: the verifier reports
`missing-context` (`untrusted-anchor`) rather than binding. A caller must
explicitly supply anchor coordinates it is willing to trust; heights, PoW, and
the anchor header id are checked against the headers on every call.

### Operation: `tx`

```json
{"id": "req-1", "op": "tx", "tx_hex": "0100..."}
```

Checked syntax validation of a raw transaction via `TxBytes.deserialize_checked`
(rejects truncated inputs, trailing bytes, non-minimal CompactSize, and invalid
byte widths). `outcome=parsed` means the bytes are well-formed; it does **not**
establish spend or chain validity.

### Operation: `txid`

```json
{"id": "req-2", "op": "txid", "tx_hex": "0100..."}
```

Validates the raw transaction with `TxBytes.deserialize_checked` and computes
the double-SHA256 transaction id. Result `detail` carries the computed id hex;
`outcome=valid` or `invalid` (`tx-parse`).

### Operation: `tx-frame`

```json
{"id": "req-2b", "op": "tx-frame", "mode": "exact", "frame_hex": "e3e1f3e802bf0100..."}
```

Validates a BRC-12 44-byte v1 wire frame via `TxFrame.decode_frame_exact`
(`mode: "exact"`, default) or `TxFrame.decode_frame_stream` (`mode: "stream"`).
Enforces network magic `0xE3E1F3E8`, frame version `0x01`, reserved byte
`0x00`, informational big-endian protocol version, internal-order header TXID
matching `double-SHA256(payload)`, big-endian payload length (with local 16 MiB
cap -> `outcome=resource-limit`, `detail="rejected:resource-limit"`), and
checked raw transaction payload decoding. On success: `outcome=valid`,
`scope="tx-frame"`, `detail` carries the verified internal-order TXID hex.

### Operation: `bump`

```json
{
  "id": "req-3",
  "op": "bump",
  "bump_hex": "fde803...",
  "view": {
    "anchor": {"height_le_hex": "e803000000000000", "id_hex": "6d3c7e..."},
    "base_le_hex": "e803000000000000",
    "headers_hex": ["010000..."]
  }
}
```

Verifies an inclusion proof and declared header PoW (`Spv.spv_verify_pow`) under
the caller-supplied view (`scope: spv`), reporting specific `SpvError` detail
tags (`RootMismatch`, `UnknownHeight`, `AnchorMismatch`, `BrokenLink`,
`InsufficientWork`, `MalformedHeader`, `Truncated`, `Trailing`, `Bump`).

### Operation: `beef`

```json
{
  "id": "req-4",
  "op": "beef",
  "mode": "atomic",
  "atomic_hex": "01010101...",
  "view": { "...": "..." },
  "known": "none"
}
```

`mode` defaults to `"atomic"` (BRC-95, `scope: atomic-beef`); `"mode": "graph"`
verifies raw BEEF V2 via `beef_hex` (`scope: beef-graph`). Verifies graph
structure, double-spend conflicts, header PoW, and Merkle inclusion under
`view`. Does not execute Script spends (use `spv-spend` for full spend
verification).

### Operation: `script`

```json
{
  "id": "req-5",
  "op": "script",
  "unlock_hex": "4830...",
  "lock_hex": "76a914...ac",
  "context": {
    "flags": 17,
    "u_fuel": 100,
    "l_fuel": 100,
    "inputs": [
      {"txid_hex": "1111...1111", "vout": 0, "sequence": 4294967295},
      {"txid_hex": "2222...2222", "vout": 1, "sequence": 4294967295}
    ],
    "input_index": 1,
    "source_satoshis_le_hex": "a086010000000000",
    "version_le_hex": "02000000",
    "locktime_le_hex": "00000000",
    "outputs": [
      {"satoshis_le_hex": "50c3000000000000", "script_hex": "76a914...88ac"}
    ]
  }
}
```

Runs the unlocking and locking scripts under the supplied execution context
(`scope: script`). `context.inputs` accepts the full multi-input array
`[{txid_hex, vout, sequence}, ...]` for multi-input `SIGHASH_ALL`/`FORKID`/
Chronicle OTDA verification (`input_index` must be in range). For backwards
compatibility with single-input requests, omitting `context.inputs` and
providing `txid_hex`, `vout`, `sequence` directly builds a 1-element input
list. Omitting `context` returns `missing-context`.

### Operation: `spv-spend`

```json
{
  "id": "req-6",
  "op": "spv-spend",
  "mode": "beef",
  "profile": "brc67-receipt",
  "beef_hex": "0200beef...",
  "view": {
    "anchor": {"height_le_hex": "e803000000000000", "id_hex": "8559f9..."},
    "base_le_hex": "e803000000000000",
    "headers_hex": ["010000..."]
  },
  "policy": {
    "flags": 29,
    "budget": 200,
    "minimum_tx_fee_le_hex": "0100000000000000",
    "finality": null
  },
  "payment_terms": {
    "locktime": 0,
    "sequences": [4294967295, 4294967295]
  }
}
```

Bounded SPV + Script spend verification over `mode: "atomic"` (default,
`atomic_hex`) or `mode: "beef"` (`beef_hex`, V1 or V2 BEEF). Verifies the
caller-supplied anchored header view, per-header declared PoW, Merkle proofs,
topological ancestry, value conservation, caller `minimum_tx_fee` floor,
absolute finality, and every unmined input's unlocking/locking Script
execution. No `known` txid agreement substitutes for raw parent outputs.

Three explicit profiles are supported via `profile`:

- **`"brc67-receipt"` (default, `scope: spv-spend`):** Calls
  `SpvPackage.verify_atomic_receipt` / `SpvPackage.verify_beef_receipt`.
  In addition to package verification, binds the exact received subject
  (explicit Atomic subject or final raw BEEF record) to:
  1. strictly positive subject fee (`inputs > outputs` on the subject itself;
     positive ancestor fees never cover a zero subject fee, and a mined
     inclusion-only subject without spend replay returns `missing-context` /
     `mined-subject-missing-spend-evidence`);
  2. exact subject `locktime` and ordered input `sequences` matching
     `payment_terms` (omitting `payment_terms` selects BRC-67 defaults:
     `locktime: 0` and all input sequences `4294967295`; an explicit
     `sequences` array must match the subject's exact input count). Absolute
     finality (`locktime == 0` or all `UINT_MAX` sequences) never authorizes a
     `payment_terms` mismatch, and a matched active locktime still requires
     authenticated `policy.finality` strictly above `locktime`.
- **`"brc9-payment"` (`scope: spv-payment`):** Calls
  `SpvPackage.verify_atomic_payment` / `SpvPackage.verify_beef_payment`.
  Enforces all `"brc67-receipt"` rules plus caller-supplied `expected_outputs`
  (`[{"satoshis_le_hex": "...", "script_hex": "..."}, ...]`), consuming each
  matched output once so duplicate expectations never double-count one output.
  Returns `EmptyPaymentExpectation`, `PaymentScriptMismatch`, or
  `PaymentAmountShort` on expectation failures.
- **`"generic-package"` (`scope: spv-package`):** Calls
  `SpvPackage.verify_atomic_spv` / `SpvPackage.verify_beef_spv` under the
  caller's bounded conservation (`inputs >= outputs`) + `minimum_tx_fee` floor
  and absolute finality policy (scoped to package verification, not strict
  BRC-67 receipt approval). `payment_terms` and `expected_outputs` are rejected
  under this profile.

Host-adapter and protocol boundaries: network difficulty schedule, cumulative
work, best-chain selection, authenticated finality clocks, fee-rate models,
relative sequence locks, payment-channel exceptions, and legacy BRC-8/mAPI
checks remain outside this pure verifier.

- `valid`: `detail` is the verified subject txid hex (`scope` is `spv-spend`
  for `brc67-receipt`, `spv-payment` for `brc9-payment`, or `spv-package` for
  `generic-package`).
- `missing-context`: `untrusted-anchor`, `missing-finality-context`, or
  `mined-subject-missing-spend-evidence`.
- `missing-dependency`: `MissingParentOutput`.
- `resource-limit`: `work-budget-exhausted`.
- `invalid`: typed package/receipt/payment/SPV/script error tag (`WireFailure`,
  `AtomicFailure`, `RootMismatch`, `UnknownHeight`, `AnchorMismatch`,
  `BrokenLink`, `InsufficientWork`, `InsufficientInputValue`, `FeeBelowPolicy`,
  `SubjectFeeNotPositive`, `PaymentTermsLocktimeMismatch`,
  `PaymentTermsSequenceMismatch`, `PaymentTermsSequenceCountMismatch`,
  `EmptyPaymentExpectation`, `PaymentScriptMismatch`, `PaymentAmountShort`,
  `NonFinal`, `Signature`, `FalseFinalTop`, etc.).

### Operation: `message`

```json
{
  "id": "req-7",
  "op": "message",
  "mode": "signed",
  "envelope_hex": "42423301...",
  "message_hex": "68656c6c6f",
  "recipient_priv_hex": "0000...0002"
}
```

Offline BRC-77 (`mode: "signed"`, default) and BRC-78 (`mode: "encrypted"`)
message verification via `Messages` (`scope: message`):

- **Signed (BRC-77):** parses the signed envelope and authenticates `message_hex`
  using BRC-42 key derivation and ECDSA/DER verification. Anyone-verifiable
  envelopes (`verifier = 0x00`) require no `recipient_priv_hex`. Designated-
  verifier envelopes require `recipient_priv_hex` (otherwise `missing-context`
  / `missing-recipient-key`). On success: `outcome=valid`,
  `detail="brc77-authenticated"`.
- **Encrypted (BRC-78):** parses the encrypted envelope (accepting both SDK
  `42421033` and BRC `10334242` version words) and decrypts/authenticates with
  `recipient_priv_hex` via BRC-42 ECDH + AES-256-GCM (omitting
  `recipient_priv_hex` yields `missing-context` / `missing-recipient-key`). On
  success: `outcome=valid`, `detail` is the verified plaintext hex.

### Operation: `certificate`

```json
{
  "id": "req-8",
  "op": "certificate",
  "certificate_hex": "010203...",
  "policy": {
    "trusted_certifiers_hex": ["02bb58..."],
    "revocation_outpoints": [{"txid_hex": "000001...", "vout": 7, "status": "unspent"}],
    "allow_disabled_types_hex": []
  }
}
```

Offline BRC-52 certificate verification via `Certificates` (`scope: certificate`).
Accepts either raw BRC-52 binary wire (`certificate_hex`) or a structured
`certificate` object (`type_hex`, `serial_hex`, `subject_hex`, `certifier_hex`,
`revocation_txid_hex`, `revocation_vout`, `fields: [{name_hex, value_hex}]`,
`signature_hex`).

- Verifies the certificate preimage and anyone-counterparty BRC-42/ECDSA
  signature first (`SigInvalid` / `InvalidCertificate` -> `outcome=invalid`).
- Supply the certifier allowlist and current revocation observations from an authenticated chain or revocation source. Observation txids use the same 32-byte order as the certificate's signed `revocation_txid_hex`. Verification matches the txid and unsigned 32-bit output index together.
- The exact `unspent` observation and an allowed certifier yield `valid`. An exact `spent` observation yields `invalid` with detail `revoked`, including when another entry reports the same outpoint unspent. `unknown`, missing evidence or evidence for a different outpoint yields `missing-context` with detail `unknown-revocation-outpoint` for an allowed certifier.
- The all-zero txid and output index zero use the explicit `allow_disabled_types_hex` list. Include the 32-byte certificate type only when local policy accepts that type without UTXO revocation. Without an allowance the result is `missing-context` with detail `missing-disabled-revocation-policy`.
- The legacy `revoked_serials_hex` field is accepted for parsing existing requests. It cannot establish revocation status. A valid signature with no policy still yields `missing-context` with detail `sig-valid-no-trust-policy`.

### Operation: `bsv21-packet`

```json
{
  "id": "req-9",
  "op": "bsv21-packet",
  "packet_hex": "16a7beef...",
  "view": { "...": "..." },
  "subject_txid_hex": null,
  "subject_vout": null,
  "known": "none",
  "policy": { "require_spv": true, "budget": 1024 }
}
```

Offline BRC-161/176 BSV-21 / 1Color supplied validity-proof verification via
`Bsv21Validate.verify_bsv21_packet` (`scope: bsv21`). Accepts Subject BEEF
(`0x5709beef`), Outpoint BEEF (`0x16a7beef`), and Bare BEEF V1/V2 (with
optional `subject_txid_hex` / `subject_vout` hint), explicitly rejects Atomic
BEEF (`AtomicBeefForbidden`), enforces checked U64 token conservation and
authority continuity, and never trusts bare indexer claims.

- `valid`: `detail` is `<token_txid_hex>_<vout>:<amt_lo>_<amt_hi>`.
- `missing-context`: `untrusted-anchor`.
- `missing-dependency`: `MissingAncestry`.
- `resource-limit`: `ResourceLimit`.
- `invalid`: typed error tag (`AtomicBeefForbidden`, `ConservationViolation`,
  `MissingAuthority`, `BadEnvelope`, etc.).

### Operation: `auth-transcript`

```json
{
  "id": "req-10",
  "op": "auth-transcript",
  "version_hex": "302e31",
  "local_priv_hex": "2222...2222",
  "session": {
    "session_nonce_hex": "0202...0202",
    "peer_nonce_hex": "0101...0101",
    "peer_identity_key_hex": "034f...a1",
    "last_update_le_hex": "e803000000000000",
    "used_message_nonces_hex": []
  },
  "time": {
    "now_le_hex": "ed03000000000000",
    "session_ttl_le_hex": "5802000000000000",
    "max_clock_skew_le_hex": "1e00000000000000"
  },
  "message": {
    "identity_key_hex": "034f...a1",
    "nonce_hex": "0303...0303",
    "your_nonce_hex": "0202...0202",
    "signature_hex": "3045..."
  },
  "request": {
    "request_id_hex": "0404...0404",
    "method_hex": "504f5354",
    "path_hex": "2f706179",
    "query_hex": null,
    "headers": [],
    "body_hex": "7b22616d6f756e74223a313030307d"
  }
}
```

Offline BRC-103/104 authenticated HTTP request transcript verification via
`AuthReal.verify_http_request` (`scope: auth`). Reconstructs the exact BRC-104
HTTP request preimage from `request`, enforces explicit `session` replay state
and `time` policy (`now`, `session_ttl`, `max_clock_skew`), and verifies the
real BRC-43/ECDSA signature.

- `valid`: `detail` is the authenticated peer identity public key hex.
- `missing-context`: `missing-local-key` (when `local_priv_hex` is omitted/`null`)
  or `missing-time-policy` (when `time` is omitted/`null`).
- `resource-limit`: `ResourceLimit`.
- `invalid`: typed error tag (`InvalidSignature`, `IdentityMismatch`,
  `ReplayedNonce`, `SessionExpired`, `ClockViolation`, `SessionNotFound`, etc.).

## Result schema

One line per request, in input order:

```json
{"id": "req-1", "operation": "tx", "outcome": "parsed", "scope": "syntax", "detail": ""}
```

| field | values |
|-------|--------|
| `id` | the request's `id` (string) or `null` |
| `operation` | the request's `op` (string) or `null` |
| `outcome` | `parsed` \| `valid` \| `invalid` \| `unsupported` \| `missing-context` \| `missing-dependency` \| `resource-limit` \| `error` |
| `scope` | `syntax` \| `txid` \| `tx-frame` \| `spv` \| `atomic-beef` \| `beef-graph` \| `script` \| `spv-spend` \| `spv-package` \| `spv-payment` \| `message` \| `certificate` \| `bsv21` \| `auth` \| `null` (only for `error`) |
| `detail` | short machine tag or computed hex; never a desired verdict |

## Trust boundaries

- Parsed bytes are never trusted as checked evidence; a request that parses
  is `parsed`, a stronger result needs explicit caller context.
- Missing context never becomes trusted context and never becomes `valid`.
- An anchor is trusted only when the caller names it in `view.anchor` and
  the headers bind to it (height + id, PoW, linkage, Merkle root).
- Certificate `valid` requires a recognized certifier and a matching trusted outpoint observation or approved disabled-sentinel policy. The caller authenticates and refreshes those observations before verification.
- A malformed request never reaches the verifier and never produces a verdict.
