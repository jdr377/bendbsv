# Legacy application action boundaries — requirements ledger

Bead: `bsv-plan-cat-actions` (Batch VIII, main lane). Contract module:
`pkgs/protocols/actions.bend`. Fixture suite: `conformance/fixtures/actions/contract_fixtures.jsonl`
(10 lanes; runner `conformance/actions_contract_runner.bend`) — **10/10 PASS under the
interpreter backend** (rc=0). Native deterministically fails on this host ("the machine stack
overflowed"); disclosed, NOT relabeled.

**Coverage statement.** Exact clause-level coverage for BRC-1 (Transaction Creation, historical),
BRC-4 (Input Redemption, historical) and BRC-50 (Received Payments, historical). **Contract coverage
is not whole-BRC conformance.** Every normative statement is assigned to exactly one of:

- **IMPLEMENTED** — checked by the boundary and/or cited fixtures/laws.
- **DEPENDENCY** — a named module owns the backing.
- **ADAPTER** — an external operation; typed port, never a Boolean.
- **GAP** — known unimplemented gap; recorded with reason.
- **AMBIGUITY** — underspecified; resolution chosen and recorded.

## BRC-1 — Transaction Creation (historical; BRC-100 createAction current)

| Clause | Assignment | Notes |
|---|---|---|
| Request carries `description` and `outputs` (both required) | IMPLEMENTED | `CreateRequest{description, outputs}`; description ≥ 1 byte, outputs ≥ 1 row; fixtures `actions-create-empty-description`, `actions-create-no-outputs`. |
| Output Objects carry `script` (hex) and `satoshis` (positive int) | IMPLEMENTED | `CreateOutput{locking_script, satoshis}`; script non-empty, satoshis ≥ 1 (U64); fixture `actions-create-zero-satoshis`. |
| Response is BRC-8 envelope + txid | GAP / DEPENDENCY | Envelope construction is `bsv-plan-ef-wire`/`bsv-plan-tx-values` family (available); this boundary never builds a transaction; no signing/broadcast is performed. |
| `txid` included in returned envelope | GAP / DEPENDENCY | The historical response binding is a builder concern; out of this boundary. |
| Wallet verifies input proofs before signing | DEPENDENCY | Proof/MAGIC validation is tx_envelopes/beef/spv lanes (done); out of scope here. |
| mAPI positive endorsements required unless `proof` | DEPENDENCY / GAP | mapiResponses/+points are not validated here; out of scope. |
| Errors: empty required fields, zero satoshis | IMPLEMENTED | Typed error outcomes (`create-error:*`). |

## BRC-4 — Input Redemption

| Clause | Assignment | Notes |
|---|---|---|
| `inputs` extension field with per-subject `outputsToRedeem` | IMPLEMENTED (shape) | `RedeemRequest{subject, description, bindings}`; `RedeemBinding{txid(32), out_index, unlocking_script, spending_description}`. |
| `index` denotes which output to redeem; must be in range | IMPLEMENTED | `lt_nat(U32.to_nat(out_index), outputs_count)`; fixture `actions-redeem-binding-index-out-of-range`. |
| `txid` is 32 bytes | IMPLEMENTED | `eq_nat(bytes_len(txid), 32n)`; fixture `actions-redeem-binding-txid-length`. |
| `unlockingScript` non-empty | IMPLEMENTED | `at_least_n(1n, ...)`; binding_valid. |
| Duplicate (txid, index) bindings | IMPLEMENTED | `has_duplicate` over supplied list; fixture `actions-redeem-duplicate-binding`. |
| Extended BRC-8 input envelopes (each redemption's proof) | DEPENDENCY | Envelope validity is the tx_envelopes lane's job; this boundary treats them opaque. |
| `spendingDescription` human-readable | AMBIGUITY | Strings are caller text; carried uninterpreted. |
| Errors: empty fields, duplicates, out-of-range | IMPLEMENTED | Distinct typed outcomes. |

## BRC-50 — Submitting Received Payments

| Clause | Assignment | Notes |
|---|---|---|
| `protocol` (e.g. `3241645161d8`) required | IMPLEMENTED | Non-empty bytes-only; no slug normalization is performed (caller responsibility). |
| `transaction` (BRC-8 envelope with BRC-29 Outputs Extension) required | IMPLEMENTED (opaque) | `TxEnvelopes.EverettEnvelope` carries the envelope record, used opaquely; validity is the tx_envelopes lane (done) — never rechecked here. |
| `senderIdentityKey` 33-byte compressed pubkey required | IMPLEMENTED | `eq_nat(bytes_len(k), 33n)`; fixture `actions-internalize-sender-identity-key-length`. |
| `derivationPrefix` required | IMPLEMENTED | Non-empty bytes. |
| `note` human-readable required | IMPLEMENTED | Non-empty bytes. |
| `amount` (optional) — supplied amount vs processed amount | ADAPTER / GAP | Amount comparison is runtime state (the processed transaction's value) — the host decides; this boundary never sees the processing result. U64 type, never Nat. |
| Payment acknowledgment + error path | ADAPTER | HTTP/substrate integration is a host duty; no transport is implemented. |
| One transaction per request | IMPLEMENTED (structural) | Records carry exactly one envelope. |
| `descriptor`/`note` length bounds | GAP / ADAPTER | Protocol-specific bounds belong to the consuming module; unpinned here. |
| Action requires SPV proof acceptance | ADAPTER | Not checked; `internalize_verify_availability()` = `ActionUnavailable{}`. |

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_actions_create_ok`,
`bsv_plan_cat_actions_create_zero_satoshis_reject`,
`bsv_plan_cat_actions_redeem_duplicate_reject`,
`bsv_plan_cat_actions_internalize_key_reject`
(`{==}` reflexivity proofs; isolated `group_59` ALL PROOFS CHECK).

## Remaining assumptions (explicit)

1. Binding comparisons (txid, index) are byte-exact; case normalization and hash-source binding are caller-side concerns.
2. `outputs_count` for redemption comes from the caller (the subject's declared output count at this boundary); the subject's raw tx is not decoded here.
3. Description/note/protocol strings are raw bytes; no text canonicalization is performed.
4. A single envelope is always `InternalizeRequest`'s payload; multi-output-splitting submissions are out of scope.
5. `amount` is never checked against the envelope (opaque); the caller is expected to compare at the payment-application layer.
6. No spend proposal is built; this module never selects inputs or broadcasts.
7. `envelope` is `TxEnvelopes.EverettEnvelope` from the earlier batch (BRC-8 shape); its validity is a separate boundary's job.

## Wallet input evidence

The BRC-1, BRC-4 and BRC-50 request decisions check the octet domain of action descriptions, transaction identifiers, scripts and payment submission metadata. Redemption compares the 32-bit output index against a checked output count. The local `byte_boundaries.mjs` vectors exercise octets 255 and 256, malformed metadata and the maximum 32-bit index against a one-output subject. The BRC-8 envelope validator is a separate dependency. Broadcast, SPV acceptance, wallet writes and prompts use `ActionPortAvailability`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.
