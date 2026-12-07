# Transaction object boundaries — requirements ledger

Bead: `bsv-plan-cat-tx-envelopes` (Batch VI, main lane). Contract module:
`pkgs/protocols/tx_envelopes.bend`. Fixture suite:
`conformance/fixtures/tx-envelopes/contract_fixtures.jsonl` (29 lanes; generated
by `generate_contract_fixtures.py`; executed through `scripts/conformance.py`
with `conformance/tx_envelopes_contract_runner.bend` — **29/29 PASS, both
backends recorded**: native (compiler_seconds=14.3, run 0.32s, RSS≈10 MiB, rc=0)
and interpreter (run 5.7s, rc=0)).

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-8 (Everett-style Transaction Envelopes) and BRC-13 (TXO Transaction Object)
as far as the named contract boundary goes. **Contract coverage is not
whole-BRC conformance.** Every normative statement below is assigned to
exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/tx_envelopes.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, signing, verification). Modeled as a typed port in the module;
  never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-8 §Specification — field by field

| Clause | Assignment | Notes |
|---|---|---|
| `rawTx` required; present at root and every node | IMPLEMENTED | Nonempty bytes; deserialized via `TBytes.deserialize_checked` (`tx_envelopes.bend: node_ok_raw`); fixtures `env-rej-raw-tx`. |
| `proof` (optional) SPV proof attachment | IMPLEMENTED (presence only) | Checked fields: root 32 bytes, txid 32 bytes (`env-rej-spv-hash`). Everything else BRC-10 belongs to the adapter (below). |
| `inputs` (required unless `proof` is provided) | IMPLEMENTED | Rule enforced at **every** level: `proof_or_inputs_ok`; fixtures `env-rej-missing-proof-inputs`, `env-rej-missing-proof-inputs-nested`. |
| `mapiResponses` (optional): signed mAPI responses | IMPLEMENTED (shape only) | Carrier record exists; only the txid 32-byte bound is checked (`env-rej-mapi-hash`). mAPI *semantics* (signed acks, evaluation) is ADAPTER, below. |
| `headers` (optional): array of 80-byte block headers | IMPLEMENTED | Every entry must be exactly 80 bytes (`env-ok-headers`, `env-rej-header-length`). |
| `pruned: true` deduplication indicator | IMPLEMENTED | The same raw-transaction substance (rawTx bytes) appearing more than once in the tree requires `pruned=true` at the root, else `DuplicateTreeReferenceWithoutPruned{}`; fixtures `env-pruned-duplicate-ok`, `env-rej-duplicate-no-pruned`. |
| SPV proof semantics (BRC-10 fields: root vs merkle walk, index, target) | DEPENDENCY / ADAPTER | Graph/BEEF work owns acceptance (`bsv-plan-beef-*`); presence here is never verification. SPV verification port is typed `EnvelopeUnavailable{}`. |
| mAPI response semantics (signed acks, evaluation) | ADAPTER | Signed `mapiResponses` are carried opaque; verification is a host duty; not parsed. |
| "mapi … if included, it should be omitted if proof is given" | AMBIGUITY | The BRC text says "may be required … it should be omitted if proof is given" without stating any validation rule. Resolution: accepted-and-carried, documented here; no rejection invented. |
| mAPI may be *required* by higher layers (BRC-29) | AMBIGUITY / ADAPTER duty | Higher-layer policy, out of this boundary. |
| Tree recursions (unconfirmed-tx chains ending in a proof) | IMPLEMENTED (shape) | The proof-or-inputs rule applies recursively; trees validated by a single fuel-free recursive walk (`tx_envelopes.bend: walk`). |
| Canonical JSON field order, key encodings, hex convention for `rawTx` | GAP | JSON is never parsed in this module (byte-oriented records); envelope semantics independent of field order. |
| `mapiResponses` empty array vs absent | AMBIGUITY | Both carried; no distinction drawn (either is legal). |
| `pruned` semantics for *rpc-bytes-identical* vs *txid-identical* duplicates | GAP | Equality is over raw-transaction substance bytes, not txids. Two byte-distinct envelopes with the same txid are NOT deduplicated here (txid computation is GAP, below). |
| txid computation (double-SHA256) for tree dedup | GAP | Deliberately not computed; dedup keys are raw-tx substances. The pinned corpus never relied on txid dedup. |

## BRC-13 §Specification — field by field

### Level 1: transaction

| Clause | Assignment | Notes |
|---|---|---|
| `tx.h` (transaction hash) present; 64-hex shape | IMPLEMENTED | Exactly 32 bytes after hex decode at the runner boundary; empty `h` rejects (`txo-rej-tx-hash`). |
| `tx.r` (raw transaction) present; deserializes | IMPLEMENTED | Same checked parser as BRC-8 (`txo-rej-raw`, `txo-ok-minimal`). |
| `blk` (block): `i` block index, `h` block hash, `t` block time | IMPLEMENTED (structure) | `blk` optional; when present, `h` must be exactly 32 bytes (`txo-rej-blk-hash`); `i` and `t` as checked two-word `U64.U64`. i's range is unlimited (no cap in the BRC). |
| `coinbase` array | GAP | Carried as a byte list; contents never validated (the BRC does not specify its element type beyond "[COINBASE]"); documented gap. |

### Level 2: script

| Clause | Assignment | Notes |
|---|---|---|
| Each entry's `i` equals its array position | IMPLEMENTED | Both arrays (`txo-rej-in-index`, `txo-rej-out-index`). |
| Push data keys `b0`, `b1`, … (base64 push bytes) | IMPLEMENTED (shape) | Per-kind index strict increase; duplicates/out-of-order reject (`txo-rej-in-push-order`, `txo-rej-out-push-order`). Value contents not base64-validated (adapter). |
| `lb0`, `lb1`, … large base64 (>512 bytes) | IMPLEMENTED (shape) | Same rule as b-keys. The >512-byte condition itself is GAP (no length measured in this module). |
| `s0`, `s1`, … UTF-8 search strings | IMPLEMENTED (shape) | Same rule. contents not validated. |
| `ls0`, `ls1`, … large search strings | IMPLEMENTED (shape) | Same rule. |
| `str` (full string representation) | GAP | Carried; no validation. |
| `op` (JSON object with single key `op`; e.g. `{"op": 106}`) | GAP | Carried as typed `Maybe<U32>` opcode; the JSON object wrapper is never parsed or checked (JSON is GAP, above). |
| `e` presence on scripts | IMPLEMENTED | Every in/out entry requires an edge of the right direction (`txo-rej-in-edge`, `txo-rej-out-edge-index`); content checked per clause below. |

### Level 3: graphs (`e` edge)

| Clause | Assignment | Notes |
|---|---|---|
| Outgoing edge `v` (satoshis) | IMPLEMENTED | Checked two-word `U64.U64`; never a Nat (`txo-ok-max-u64`). |
| Outgoing edge `i` == the entry's output index | IMPLEMENTED | (`txo-rej-out-edge-index`; accepted lane `txo-ok-out-edge`). |
| Outgoing edge `a` (receiver address, if parseable) | GAP | Carried as opaque string; address parseability not checked (no pinned profile in this bead). |
| Incoming edge `h` (hash of the transaction holding the previous output) | IMPLEMENTED (length) | Exactly 32 bytes (`txo-rej-in-edge`); content not resolved (GAP below). |
| Incoming edge `i` (index of the previous output within its transaction) | IMPLEMENTED (shape) | Carried; `i` is a Nat by the runner. No local counterparty knowledge exists in this boundary to bound it (GAP). |
| Incoming edge `a` (sender address) | GAP | Carried as opaque string; not checked. |
| Cross-node consistency of `e` links (this output was spent by input X of tx Y) | GAP | Cross-transaction consistency belongs to the BEEF/SPV acceptance path (`bsv-plan-beef-*`); this boundary never asserts it. |
| Address parsing/validation (BRC-11/others) | GAP | No BRC-11 (or similar) profile in this boundary. |

### Implementation steps (BRC-13 §Implementation)

| Step | Assignment |
|---|---|
| 1. Deserialize raw transaction into input/output scripts | IMPLEMENTED (reuses `tx_bytes.bend`/`tx.bend` checked deserializers; rawTx parse is checked). |
| 2. Parse scripts into push fields per the b/lb/s/ls rules | IMPLEMENTED (shape) — see Level 2. String values are *not* decoded here; decoding (base64/utf8) is a caller/adapter step (fields carried as String bytes verbatim). |
| 3. Build the JSON object structure | ADAPTER | Host duty; port `txo_construct_availability()` = `EnvelopeUnavailable{}`. Never performed by this module. |
| 4. Document/query filters | ADAPTER | Filter queries execute host-side; port `txo_filter_availability()` = `EnvelopeUnavailable{}`. |

## Ports (host-executed operations; typed Unavailable, never booleans)

- `spv_proof_verify_availability()` — `EnvelopeUnavailable{}`
- `beef_acceptance_availability()` — `EnvelopeUnavailable{}`
- `mapi_evaluate_availability()` — `EnvelopeUnavailable{}`
- `txo_construct_availability()` — `EnvelopeUnavailable{}`
- `txo_filter_availability()` — `EnvelopeUnavailable{}`

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_tx_envelopes_proof_or_inputs_none`,
`bsv_plan_cat_tx_envelopes_proof_or_inputs_proof`,
`bsv_plan_cat_tx_envelopes_hash_wrong_len`,
`bsv_plan_cat_tx_envelopes_hash_right_len`,
`bsv_plan_cat_tx_envelopes_pushes_increasing`,
`bsv_plan_cat_tx_envelopes_pushes_decrease`,
`bsv_plan_cat_tx_envelopes_edge_out_ok`,
`bsv_plan_cat_tx_envelopes_edge_out_bad`,
`bsv_plan_cat_tx_envelopes_spv_port_unavailable`
(`{==}` reflexivity proofs in PROOF.bend).

## Remaining assumptions (explicit)

1. The pinned raw transaction used in fixtures (`TX_A`, 53 bytes: version 1, zero inputs,
   one 100-satoshi output, locktime 0) is a *synthetic minimal corpus member*; it deserializes
   through `tx_bytes.bend` and is not a mainnet transaction.
2. Tree dedup keys are raw-transaction substance bytes. txid-level dedup is GAP (txid
   computation is not in this boundary).
3. SPV proof *presence* ≠ verification. mapi response *shape* ≠ valid ack. Garbage-in —
   garbage-out is explicitly not honored; only named fields are checked.
4. The BRC-8/13 texts do not specify encodings for the JSON field order or the base64
   alphabets involved; this module never parses JSON or base64 payloads, so those remain
   GAP by construction.
5. Freshness, revocation, confirmation status, and inclusion proofs are all caller
   responsibilities; this module never infers them from an attachment.


## Verified checks & byte-domain hardening (`bsv-plan-protocol-p2p-wire`)

- Added `Validated.bytes_ok` enforcement across `header_ok`, `proof_attachment_ok`, `mapi_response_ok`, `tx_l1_hash_ok`, `blk_hash_ok`, and `edge_in_ok` so untrusted non-byte words (`>= 256`) fail closed in both BRC-8 and BRC-13 boundaries.
- Added real checked cryptographic and ancestry verification reusing `TBytes.deserialize_checked`, `TBytes.txid`, `Spv.parse_header`, `Spv.check_header_pow`, `BumpWire`, and `BumpValidate.validate_bump`:
  - `verify_everett_envelope`: validates BRC-8 structure, parses 80-byte headers (with optional real PoW check), binds every `SpvProofAttachment.txid` and `MapiResponseAttachment.txid` to the independently computed `TBytes.txid(rawTx)`, verifies `SpvProofAttachment.root` against supplied headers or validated BUMPs (checking height + root + marked txid), and verifies every unproved node's transaction inputs are covered by parent `EverettInput` transactions.
  - `verify_txo`: validates BRC-13 TXO structure and binds `tx.h == TBytes.txid(tx.r)`, input prevout hashes/indices (`e.h`, `e.i`), and output satoshi amounts (`e.v`) against the real deserialized transaction.
- Compiled verification suite: `conformance/fixtures/tx-envelopes/verified_tx_envelopes.mjs` (15 cases, 4 altered controls) registered in `conformance/check_receipts_and_positions.mjs`.
- Quantified law added: `bsv_plan_cat_tx_envelopes_header_rejects_nonbyte`.
- Genuine host/adapter ports unchanged (`EnvelopeUnavailable{}`): live chain-trust SPV anchor selection (`spv_proof_verify_availability`), mAPI callback verification, BEEF acceptance policy, and host TXO construction/filtering.
