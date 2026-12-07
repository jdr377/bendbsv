# PCW-1 operation boundaries — requirements ledger

Bead: `bsv-plan-cat-pcw` (Batch IX, main lane). Contract module: `pkgs/protocols/pcw.bend`.
Fixture suite: `conformance/fixtures/pcw/contract_fixtures.jsonl` (20 lanes; runner
`conformance/pcw_contract_runner.bend`) — **20/20 PASS under the interpreter backend**
(native emission stack-overflows on this host; never relabeled).

**Coverage statement.** Exact coverage for the PCW-1 message-frame surface of BRC-109:
the operation selector, records and required-field validation. **Contract coverage is not
whole-BRC conformance.** Normative clauses below are assigned to exactly one of:
**IMPLEMENTED** / **DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## PCW-1 — operation selector, records, error shapes

| Clause | Assignment | Notes |
|---|---|---|
| §14 frames: operation selector over `policy`, `invoice`, `note-meta`, `receipt`, `log-event` | IMPLEMENTED | `parse_operation` (closed set; unknown → `PcwUnknownOperation{}`); `pcw_op_str` pins wire tags exactly. |
| §14.1 policy frame required fields (pk_anchor, vmin, vmax, feerate_floor, expiry, sig) | IMPLEMENTED | `PolicyRecord`; anchor exactly 33 bytes, prefix 0x02/0x03 (SEC1 compressed); bounds relations complete. |
| §14.1 vmin/vmax (≥1, ≥vmin), feerate_floor ≥1 | IMPLEMENTED | `v64_two_gu` is the ≥1 compare on U64; vmax ≥ vmin via `u64_ge`; lanes pin each rejection. |
| §14.2 invoice frame required fields (invoice_number, terms, unit, total, policy_hash, sig; expiry optional) | IMPLEMENTED | `InvoiceRecord`; policy_hash exactly 32 bytes (SHA-256 output), total ≥ 1, number/unit nonempty, sig nonempty. |
| §14.3 NoteMeta frame required fields (i, addr, amount, invoice_hash, txid) | IMPLEMENTED | `NoteMetaRecord`; index as U32 (32-bit bound enforced by construction); addr_payload 21 bytes (version 0x00 + 20-byte h160); amount ≥ 1; hashes 32 bytes. |
| §10.8/10.9 receipt proof shapes (invoice_hash, merkle_root, leaves_count, sig?) | IMPLEMENTED (shape) | `ReceiptRecord`; both hashes exactly 32 bytes; count bounds are caller-state (not validated for >0 here — AMBIGUITY recorded). |
| §11 log-event record (event_type, note_id, prev_hash, timestamp, sig) | IMPLEMENTED (shape) | `LogEventRecord`; prev_hash exactly 32 bytes, note_id exactly 32 bytes (LE32(i)+tag is out of scope — see GAP), sig nonempty, event_type nonempty. |
| §11 reservation bookkeeping for the "inputs reserved" transition | GAP / DEPENDENCY | Reservation state is the wallet host's; out of scope here. |
| §6 + §9 note derivation & bounded splitting | DEPENDENCY | Deterministic splitting/derivation lives with the ECDH/secp256k1 boundary; not implemented here (fingerprint, keys, sums). |
| §3.3/§14.5 cross-check procedure (fingerprint recompute, policy-verify-then-invoice-verify) | ADAPTER | Verification of the invoice chain is an host procedure; never performed here. |
| §14 op selection refuses anything but the five named frames (fail closed) | IMPLEMENTED | `UnknownOperation` → `PcwUnknownOperation{"unknown operation"}`; the fixture pins `pcw-unknown-operation`. |
| §14 dispatch consumes the full operation+record pair (record travels with the op) | IMPLEMENTED | Dispatch requires the matching record present; absent → `PcwMalformed{…required…}` per family (lane `pcw-missing-policy-record`). |
| BRC-100 execution port (operation delegates to wallet port) | ADAPTER | `pcw_execution_availability()` port — Unavailable; no op executes at this boundary. |
| §14.5 ECDSA verification of signed frames | ADAPTER | `signature_verify_availability()` port — Unavailable; never performed here. |
| §1 note independence + §7 disjoint input sets | ADAPTER / GAP | Input-overlap checks are wallet-host duties; out of scope. |
| §13 exact byte canonicalization of the canonical JSON preimage | ADAPTER | JCS-ish canonical JSON neither re-emitted nor re-verified here. |
| §10.5 rebroadcast/cancel/reissue transitions | ADAPTER / GAP | Receipt/log state-machine transitions are the wallet host's; see ledger GAP. Note: §11 state machine itself is NOT modeled as an enum — recorded as GAP. |
| §10.4 accounting roots / §10.5 denominations | GAP | Out of scope. |

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_pcw_policy_dispatch`, `bsv_plan_cat_pcw_unknown_op_reject`,
`bsv_plan_cat_pcw_policy_bad_anchor_reject`, `bsv_plan_cat_pcw_invoice_zero_total_reject`
(`{==}` reflexivity; isolated `group_65` ALL PROOFS CHECK).

## Remaining assumptions (explicit)

1. NoteMeta `addr_payload` is checked structurally (21 bytes = version 0x00 + 20-byte hash); the payload is **not** checked byte-wise for version prefix — recorded as GAP with reason (this boundary does not verify P2PKH payload semantics).
2. ECDSA/ECDH verification of every signature field is an adapter duty; the module never verifies — a well-formed-but-forged frame passes the shape checks.
3. `cash-pk` anchor prefix checking covers 0x02/0x03 only (compressed SEC1 public keys); uncompressed anchors are rejected by construction — consistent with BRC-109 §14.1's "compressed" requirement.
4. `leaf_count` in the receipt record is `U32`; the 2 ³² bound is by type construction; values > 2³² notes per invoice are outside this boundary's accounting; recorded.
5. The `sig` fields are required nonempty byte lists; no signature syntax (DER) check is performed — signature parsing is an adapter concern.
6. Identity keys and payer/payee roles stay off-chain; nothing here observes on-chain state.


## Real Crypto Wiring Update (`bsv-plan-proto-payments-swaps-real`, 2026-12-02)

- **Wired in place:**
  - Switched `signature_verify_availability()` to `PcwPortAvailable{}` (retaining `pcw_execution_availability()` as `PcwPortUnavailable{}`).
  - Implemented `verify_signed_policy`, `verify_signed_invoice`, and `verify_signed_log_event` enforcing `Common.bytes_ok`, `Common.sec_compressed_ok`, and real `Common.verify_der_ecdsa` over canonical SHA-256 record digests.
  - Implemented `verify_channel_state_update` enforcing strict sequence monotonicity (`prev_seq < next_seq`), non-decreasing locktime, overflow-checked `Common.u64_add_checked` balance conservation, real `Hash.sha256` HTLC preimage commitment verification, and dual counterparty `Common.verify_der_ecdsa` signatures.
- **Evidence:**
  - Vectors: 20/20 retained contract fixtures (`conformance/fixtures/pcw/contract_fixtures.jsonl`) + 8 real-crypto ESM fixtures (`pcw-policy-sig-{valid,forged}`, `pcw-invoice-sig-valid`, `pcw-channel-state-{valid,wrong-preimage,seq-regression,u64-overflow,forged-b-sig}`) in `conformance/fixtures/payments-swaps-real/fixtures.jsonl` (40/40 PASS, altered-expectation exit 1).
  - Laws: added `bsv_plan_proto_pay_swaps_pcw_{sig_verify_available,channel_htlc_mismatch_rejected}`.
