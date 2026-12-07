# BRC-77/78 message fixtures

This directory holds TWO retained suites. Do not conflate them.

## Envelope codec (bsv-plan-messages-real)

Published BRC example envelopes are parsed and re-serialized byte-for-byte by
`pkgs/protocols/messages_real.bend`. Expected data is the published BRC text
itself (no host crypto oracle). The BRC-42/BRC-78/ECDSA backends ARE wired
(bsv-plan-messages-real, Batch V): signature verification and ECDH +
AES-256-GCM key agreement run for real. Anyone-verifiable signatures use the
publicly known scalar 1 for the ECDH (SDK semantics). Designated verification
requires the verifier private key and fails with `WrongRecipient` on a
mismatch (SDK wrong-recipient semantics).

| file | content |
|---|---|
| `fixtures.jsonl` | 18 lanes: parse + roundtrip for the two published BRC-77 envelopes and the BRC-78 envelope, SDK-produced signed envelopes (rewired auth lanes), typed rejections |
| `messages_batch.txt` | pipe-delimited input for `conformance/messages_runner.bend` |

Wired-backend changes vs Batch IV (honest list):

- `auth-true` lanes now verify the SDK-produced envelopes over the pinned
  interop message through the real ECDSA backend (was: boolean caller-asserted
  verification, removed).
- `auth-gate` lanes now assert the real backend's errors (`WrongRecipient`
  for designated envelopes, `BadSignature` for anyone over the empty message).
- `decrypt-gate` now asserts `WrongRecipient`.
- Fresh encryptions emit the SDK version word (`42421033`); parse accepts
  both BRC-text (`10334242`) and SDK words and retains the read word, so the
  published BRC example roundtrips byte-exactly. The version-word
  discrepancy remains an integration decision (see the interop README).

Verification:
```
python3 scripts/conformance.py \
  --fixtures conformance/fixtures/messages/fixtures.jsonl \
  --runner conformance/messages_runner.bend \
  --report .scratch/messages.report.json
python3 scripts/conformance.py \
  --fixtures conformance/fixtures/batch-v-worker/messages-interop/fixtures.jsonl \
  --runner conformance/messages_runner.bend \
  --report .scratch/interop.report.json
```
SDK→Bend and Bend→SDK interop evidence: `conformance/fixtures/batch-v-worker/messages-interop/`
(19 lanes through the shared harness + `conformance/messages_sdk_driver.mjs`, 6/6).

Requirements ledger: `planning/requirements/messages.md` (clause-level
coverage; typed ports; recorded ambiguities A1–A3 and gaps G2–G7).

## Contract boundary (bsv-plan-cat-messages)

Transcript contexts, invoice builders, keyed-content commitment derivations,
payee clause and PIKE record validation for the four boundary forms in
`pkgs/protocols/messages.bend`. No envelope framing lives in this suite.

| file | content |
|---|---|
| `contract_fixtures.jsonl` | 50 lanes covering BRC-77/78 transcript binding and invoice builders, BRC-369 derivations, segment IV and payee shares, and PIKE record shapes |
| `generate_contract_fixtures.py` | self-contained regeneration; embeds the published 694-byte RFC 8785 descriptor and asserts its SHA-256 equals the published content id |

The `payees-total-original-published-handles` case passes the original two
handles and their 9300 and 700 basis-point shares to `payees_total_share_ok`.
The runner decodes the ASCII handle bytes from the fixture. The separate
share-only cases check allocation totals and reject the modular-wrap pair
4294967295 and 10001. The IV cases include the first eight-byte counter
outside U32 and the maximum U64 counter. Legacy four-byte fixture indices
are widened by the runner before it calls the same function.

The Batch V retained suite stage in `scripts/verify.ps1` runs this suite with
the native backend. Reproduce that stage's check with this command.
```
python3 scripts/conformance.py \
  --fixtures conformance/fixtures/messages/contract_fixtures.jsonl \
  --runner conformance/messages_contract_runner.bend \
  --backend native \
  --report .scratch/messages_contract.report.json
```

Requirements ledger: `planning/requirements/messages.md` (clause-level
coverage; typed ports; recorded ambiguities A1–A3 and gaps G2–G7).

