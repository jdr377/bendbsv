# Offline 1Color payments and atomic-swap transcripts — requirements ledger

Bead: `bsv-plan-cat-offline-swaps` (Batch XII, worker lane). Contract module:
`pkgs/protocols/offline_swaps.bend`. Fixture suite:
`conformance/fixtures/offline-swaps/contract_fixtures.jsonl` (70 lanes; generated
by `generate_contract_fixtures.py`; executed through
`conformance/offline_swaps_contract_runner.bend`).

**Execution evidence (honest, backend-by-backend).**

- Module `bend pkgs/protocols/offline_swaps.bend --check-only`: ALL PROOFS CHECK.
- Runner `bend conformance/offline_swaps_contract_runner.bend --check-only`: ALL PROOFS CHECK.
- **Interpreter, direct command**
  `bend conformance/offline_swaps_contract_runner.bend conformance/fixtures/offline-swaps/contract_fixtures.txt`:
  **70 × PASS, `RESULT ok`, exit code 0** (retained as `.scratch/os_fixtures3.log`).
- **Interpreter via `scripts/conformance.py`** (pinned `run_bounded.py --mem-mb 12288`):
  **RC=0, 70 × PASS** (11.3 s, peak RSS 447,728 KB ≈ 437 MB, toolchain bend 2.0.40).
- **Native backend:** **RC=0, 70 × PASS** (`scripts/conformance.py --backend native`;
  compiler_seconds 16.0, run_seconds 6.4, peak RSS ≈ 10 MB, bend 2.0.40 + clang;
  compile_exit_code 0). This is not the universal native outcome on this host — the
  relay, identity-discovery and names suites overflow the machine stack on native
  expansion here; this module's closure happens to expand cleanly. Relay evidence
  stands as recorded in `planning/requirements/relay.md`.
- `bend PROOF.bend` on this tree at bead landing time: covers the laws committed by
  this bead (42 `bsv_plan_cat_offline_swaps_*`, `{==}`), the relay laws (22), the
  identity-discovery laws (33) and the names laws (25) — the batch policy is one
  full gate per 5-bead batch; see the batch landing report for the transcript.
  The `--verdict` kernel gate is advisory and was not run.

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-175 (1Color Offline Peer-to-Peer Payments) and BRC-256 (Cross-Chain Atomic
Swaps Between Wallets) **as far as the named boundary goes**. **Contract coverage
is not whole-BRC conformance.** Every normative statement below is assigned to
exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/offline_swaps.bend` and/or cited fixtures/laws.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage, clock,
  UI, signing, verification, index access).
- **PORT** — a named typed-Unavailable port in the module (never a boolean).
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with the resolution chosen.
- **GAP** — known unimplemented gap; recorded with its reason.

Parsing any of these records never proves authentication, liveness, burial, an
offer's availability, a lock's validity, a script's success, or settlement.
Signatures are checked for presence/width/alphabet only; verification never happens here.

## BRC-175 — 1Color Offline Peer-to-Peer Payments

### §Admission attestation — message

| Clause | Assignment | Notes |
|---|---|---|
| Message form `1color-admit:v1:<topic>:<txid>:<outputs>`; `topic` = `tm_color_<assetId>`; assetId canonical `<64 lowercase hex>_<decimal vout>`; txid 64 lowercase hex display order | IMPLEMENTED (parsed triple) | `brc175_attestation_message_decision(topic, txid, outputs_csv)` validates the three decoded fields. The message STRING itself is not assembled or hashed here; the host adapter splits it (it is the overlay's signed payload, and canonical emission is the overlay's concern). Lanes `brc175-attestation-ok`, `brc175-attestation-wrong-topic-reject`, `brc175-attestation-bad-asset-topic-reject`; laws `..._attestation_message_ok`, `..._attestation_message_reject_topic`. |
| `outputs` — decimal indices, no leading zeroes, unique, ascending, comma-joined, MUST NOT be empty | IMPLEMENTED | `brc175_outputs_decision` — strictly ascending, canonical (leading-zero rejected, `00` rejected), nonempty, ≤64 entries (documented caller work bound). Lanes `brc175-outputs-*`; laws `..._outputs_ok`, `..._outputs_reject_unsorted`, `..._outputs_reject_empty`, `..._outputs_reject_double_zero`. The empty-list hole (`""` used to be accepted) and the final-entry canonicality hole (trailing `01` used to pass) were found by fixture runs and fixed; both are pinned by laws. |
| Signature verification of the attestation | PORT | `attestation_signature_availability() -> OfflineSwapUnavailable{}`. Presence/lowercase-hex/≤1024 decoded bytes only (`signature_bytes_ok`). |
| Topic is exactly `tm_color_` + canonical assetId | IMPLEMENTED | `brc175_attestation_message_decision` checks the `tm_color_` prefix then the assetId grammar (64 lowercase hex + `_` + canonical decimal vout, ≤75 chars total). Wrong prefix → `rejected:topic`; bad assetId → `rejected:asset-id`. |

### §Payment bundle — encoding

| Clause | Assignment | Notes |
|---|---|---|
| `u8 version = 0x01` | IMPLEMENTED | `brc175_bundle_decision` checks version == 1 → `rejected:version` (lane `brc175-bundle-version-reject`; law `..._bundle_reject_version`). |
| 33-byte compressed secp256k1 `senderKey` | IMPLEMENTED | Byte list; parity 0x02/0x03, exactly 33 bytes (lane `brc175-bundle-bad-key-reject`; law `..._bundle_reject_key`... via record checks; `identity_key_hex_ok` mirrors for hex strings). Point-on-curve is NOT checked. |
| `VarInt outputIndex` | IMPLEMENTED (typed, unchecked) | The typed-record boundary carries `output_index: U32` and threads it through the record; no constraint is defined for it by BRC-175 beyond being a valid vout, and the CompactSize codec is not implemented (see GAP below). Disclosed. |
| `str derivationPrefix`, `str derivationSuffix` — BRC-207 remittance rules: nonempty strict UTF-8 without whitespace; protocol name fits BRC-43's 280-character bound | IMPLEMENTED (except the 280-char bound) | `remittance_ok` — nonempty, ≤1024 bytes (documented work bound), printable non-whitespace (space and all control bytes rejected). Lanes `brc175-bundle-remittance-whitespace-reject`; the 280-character bound on the derived protocol name is NOT checked (the derivation is a port; see PORT `per_swap_key_derivation_availability`). |
| `str assetId` | IMPLEMENTED | `asset_id_ok` — canonical `<64 lowercase hex>_<decimal vout, no leading zeros>`. Lane `brc175-bundle-bad-asset-reject`. |
| `bytes transaction` — BRC-233 Subject BEEF | IMPLEMENTED (presence/bounds only) | Nonempty, ≥4 bytes, ≤16 MiB total (documented caller work bound). Lane `brc175-bundle-empty-transaction-reject`. The BEEF itself is NOT parsed, NOT validated, and MUST NOT be re-encoded as BRC-95 Atomic BEEF — that is adapter/port territory. |
| `str note` | IMPLEMENTED | Display-only; empty means absent; printable ASCII including space (the whitespace ban applies to remittance strings, not the note — an earlier over-ban was found via the `"hello payee"` fixture and fixed); ≤4096 bytes work bound. |
| **Encoding section — CompactSize VarInts, minimal form, strict UTF-8 `str` framing, decoder MUST reject trailing bytes** | **GAP** | **The CompactSize binary codec of the payment bundle is NOT implemented.** The boundary validates a typed-record reconstruction of the bundle (version, keys, remittance strings, assetId, submissions, attestations, note, transaction bytes) — the structural rules of the encoding, not its byte framing. A non-minimal VarInt is therefore not rejected *here*; decoding the binary envelope is a separate primitive (the repo has `pkgs/primitives/compactsize.bend` for the wallet side; wiring this boundary to them is deliberately out of scope for this bead and recorded as the gap). The `BadCanonicalVarint{}` and `BadTrailingBytes{}` error tags are declared but unreachable from this boundary; they belong to the codec's own bead when one exists. |

### §Payment bundle — structural rules

| Rule | Assignment | Notes |
|---|---|---|
| `senderKey` and each `signerKey` MUST be valid compressed secp256k1 points | IMPLEMENTED (shape only) | Parity + length only; point-on-curve NOT checked (port territory). |
| `assetId` MUST be canonical | IMPLEMENTED | See above. |
| Submission txids MUST be unique | IMPLEMENTED | `bundle_subs_report3` via `subs_unique_go` (lane `brc175-bundle-dup-submission-reject`; law `..._bundle_reject_dup_submission`). |
| Attestations MUST be unique by `(txid, signerKey)`; several signers MAY attest one transaction | IMPLEMENTED | `attestation_eq` compares `(txid, signer_key)`; wired into the bundle decision (`bundle_atts_report` — added during integration; the scratch assembly had walked but not-unfolded uniqueness and it was added before the fixture run). |
| No txid in both submissions and attestations | IMPLEMENTED | `subs_cross_go`; lane `brc175-bundle-cross-listed-reject`; law `..._bundle_reject_cross_listed`. |
| Attestation outputs MUST be ascending and unique, nonempty | IMPLEMENTED | `output_list_ok` — strictly ascending, 1..64 entries; per-attestation, inside `att_valid`. The binary 4-byte-big-endian output-word encoding used on the wire is decoded by the runner (`be4_words`); empty or misaligned output lists are rejected. |
| A bundle that breaks any rule fails as `decode_failed` | IMPLEMENTED (mapping) | Every structural violation maps to `OfflineSwapsError` tags rendered `rejected:*`; the bundle-family failures are `rejected:bundle` / `rejected:submissions` / `rejected:attestation` / `rejected:asset-id`, matching the `decode_failed` role. |
| Empty `nSubmissions` / empty `nAttestations` are structurally legal | IMPLEMENTED | Zero entries accepted; the walk-back anchor check (which in practice needs at least one attestation or a self-verified deploy anchor) is payee behavior — NOT this boundary (see payee acceptance below). Lane `brc175-bundle-no-attestations-ok`. |
| `note` display-only, no requirements | IMPLEMENTED | As above. |
| "The resulting protocol name MUST fit BRC-43's 280-character bound" | AMBIGUITY/GAP | Not checked (derivation is a port; see above). |

### §Walk-back / §Payee acceptance — NOT this boundary

| Clause | Assignment | Notes |
|---|---|---|
| The walk-back (`mustSubmit` construction, rules A/B/K, anchored/attested/refused) | GAP | Not implemented. It requires validated BEEF sources, script validation and attestation signature verification — chain and crypto. The typed ports `beef_verification_availability`, `script_evaluation_availability`, `attestation_signature_availability`, `unspent_check_availability`, `settlement_availability` exist; the walk itself is host logic over them. |
| Payee acceptance steps 1–10 (decode → output → ownership → scripts → Bitcoin evidence → token rules → settlement) and the credited/held/declined outcomes | GAP | Not implemented. Step 8 (session context) is the only acceptance fragment this boundary implements, as `brc175_session_context_decision` (below). |
| `decode_failed` for a bundle that breaks the structural rules | IMPLEMENTED | See structural rules above. |
| Held-payment caps, `limit_exceeded` semantics | GAP | Not implemented. |

### §bundle session context (payee acceptance, step 8)

| Clause | Assignment | Notes |
|---|---|---|
| The payer's output is for `assetId` + the session's `prefix`/`suffix`; an empty session amount means the payer chooses; otherwise amount equals the session amount | IMPLEMENTED | `brc175_session_context_decision` — assetId canonical + exact match of (assetId, prefix, suffix); amount equality when the session amount is nonempty; an empty session amount accepts any amount. Lanes `brc175-session-*`; laws `..._session_context_ok`, `..._session_context_reject_mismatch`. Mismatch → `rejected:message`. The key-derivation half of step 3 (counterparty senderKey, forSelf true, getPublicKey, HASH160 compare) is a port — this boundary checks the session strings only. |
| Amount is a positive integer in base units; no float anywhere | IMPLEMENTED | Decimal strings throughout; exact decimal-string arithmetic (no unary magnitudes, no floats). |

## BRC-256 — Cross-Chain Atomic Swaps Between Wallets

### §1 Offers

| Clause | Assignment | Notes |
|---|---|---|
| Record shape: `v: 1` | IMPLEMENTED | `brc256_offer_decision` — `String.eq(v, "1")` else `rejected:version`. |
| `give` and `get` are different assets | IMPLEMENTED | `offer_distinct` — `rejected:asset` (lane `brc256-offer-same-asset-reject`). |
| `give`/`get` ∈ {`bsv`, `ltc`, `bch`, `btc`, `doge`} (BRC-213 chain ids + bsv) | IMPLEMENTED | `asset_known_ok` — unknown ids rejected (lane `brc256-offer-unknown-asset-reject`). |
| `price.give` / `price.get` are positive decimal strings | IMPLEMENTED | `dec_positive_ok` (canonical, nonzero, decimal strings). |
| `minGet ≤ maxGet`, both positive | IMPLEMENTED | `dec_positive_ok` + `dec_le(minGet, maxGet)` else `rejected:price` (lane `brc256-offer-bounds-inverted-reject`). |
| `createdAt`/`expiresAt` are Unix ms; offer stands for at most 24 hours | IMPLEMENTED | `dec_positive_ok` both; `expiresAt ≥ createdAt`; `expiresAt − createdAt ≤ 86_400_000` via exact `dec_sub_small` (no Nat). Lanes `brc256-offer-window-too-long-reject`, `brc256-offer-expires-before-create-reject`. |
| `createdAt` at most 5 minutes after the time | IMPLEMENTED | `created_not_future` — `createdAt ≤ now + 300_000`, `rejected:times` (lane `brc256-offer-created-in-future-reject`). |
| Checking rule 2 — **the time is before `expiresAt`** | IMPLEMENTED | `dec_lt(now_ms, expires_at)` folded into the window gate; lane `brc256-offer-expired-reject`; law `..._offer_reject_window` (window boundary) covers the window half. |
| Checking rule 5 — signature verifies against the maker's derived public key | PORT | `offer_signature_availability()`. The offer's `sig` field (the signed DER signature, hex) is NOT part of this boundary record — the boundary validates the unsigned payload. DER shape is not validated; verification is a port. |
| Checking rule 1 — "https URL for messagebox" | IMPLEMENTED | `https_url_ok` — `https://` prefix, no control bytes, nonempty host, ≤2048 bytes (documented work bound). `messagebox` optional (empty = absent, accepted). Lane `brc256-offer-messagebox-http-reject`. |
| `nonce` — 32 random bytes, hex (64 chars) | IMPLEMENTED | `nonce_ok` — exactly 64 lowercase hex. Lane `brc256-offer-nonce-garbage-reject`. |
| "A take pays `pay` of `get`… `pay ≥ minGet`… together at most `maxGet`" | IMPLEMENTED (take side) | See take record. |
| Cancel message — SHA-256 of `"handcash swap offer cancel v1\n" + nonce` | IMPLEMENTED (construction) | `brc256_cancel_message` — exact protocol string; the signature is a port. |
| Fill report — SHA-256 of `"handcash swap offer filled v1\n" + nonce + "\n" + filled`; host MUST accept only with valid signature and `filled ≤ maxGet`; storage is advice | IMPLEMENTED (construction) / ADAPTER | `brc256_fill_report_message` — exact protocol string. The `filled ≤ maxGet` check is the HOST's rule (offer book); the take record enforces `pay + filled ≤ maxGet` against the CALLER-SUPPLIED `filled` (the maker's own records stay outside this boundary). |
| Offer remains valid to a backdated take (`takenAt` binds) | ADAPTER | Maker-side policy; the take record carries `takenAt` and keys its time checks off it. |
| Taker's wallet MUST ask the user to confirm before sending a take | ADAPTER | UI duty; nothing cryptographic enforced by the record. |
| Maker check §4 rule 7 — **the taker receives more than one claim on `give` costs (`nothing-left`)** | IMPLEMENTED | **Added during integration review.** `brc256.take_nothing_left`: `dec_lt(claim_cost_give, receive)` — strict "exceeds". `claim_cost_give` is the host-injected cost of one claim on the give chain (same pattern as `claim_cost`). Failure → `rejected:nothing-left` (law/fixture `brc256-take-nothing-left-reject`). |

### §3 Keys and the secret — ports

| Clause | Assignment | Notes |
|---|---|---|
| BRC-42 child derivation for per-swap keys; `makerPub` derivation | PORT | `per_swap_key_derivation_availability()`. The take boundary checks only key SHAPE (33-byte compressed, parity) on `takerPub`/`makerPub`/`taker`/`maker`. |
| Secret = SHA-256 of the 32-byte private key under `[2, "swap secret"]`, key ID swap id | PORT | `swap_secret_availability()`. The `secret` message field is shape-checked: exactly 64 lowercase hex (the 32-byte preimage; a swap id is 16 bytes/32 hex — the secret decision uses the 32-byte rule, not the swap-id rule; an earlier confusion was fixed and pinned by `..._secret_ok`). |
| SHA-256 of the secret (the `hash` field) | IMPLEMENTED (shape) | `sha256_hex_ok` — 64 lowercase hex. Hashing itself is a port. |
| Reserved protocols `[2, "swap order"]`, `[2, "swap secret"]`, `[2, "swap settle"]` — application MUST NOT derive/sign under them | ADAPTER | Wallet policy; no technical check exists at this layer. |

### §4 Terms and the take

| Clause | Assignment | Notes |
|---|---|---|
| Record shape: `v: 2` | IMPLEMENTED | `String.eq(v, "2")` else `rejected:version`. |
| `swapId` — 16 random bytes, hex (32 chars) | IMPLEMENTED | `swap_id_hex_ok` — exactly 32 lowercase hex. |
| Taker ≠ maker; both compressed identity keys | IMPLEMENTED | `identity_key_hex_ok` both + `String.eq` inequality → `rejected:key` (lane `brc256-take-same-party-reject`). |
| `pay ≥ minGet`; `pay + filled ≤ maxGet` (all takes together at most maxGet) | IMPLEMENTED | `dec_positive_ok(pay)`; `dec_le(minGet, pay)`; `dec_le(dec_add_str(pay, filled), maxGet)` — exact decimal strings → `rejected:price`. Lanes `brc256-take-below-min-reject`, `brc256-take-fill-overflow-reject`. `filled` is caller-supplied (the maker's own records are the truth — outside this boundary; ADAPTER). |
| `receive` is `floor(pay × price.give / price.get)` | IMPLEMENTED (exact) | **No division anywhere.** Proven by cross-multiplication: `receive × price.get ≤ pay × price.give < (receive + 1) × price.get`, exact for arbitrary magnitudes (schoolbook multiplication on LSB-first digit lists with physical carry — the decimal core; `dec_sub_small`/`dec_mul`/`dec_add_str`). Lanes `brc256-take-ok`, `brc256-take-wrong-receive-reject`; law `..._receive_exact_floor`. Note: `receive` is before any fee on the maker leg — fee handling does not touch it here. The receive formula uses the OFFER's price carried in the take's parameter block (the offer is embedded in the terms per the spec's `"offer": {"…": "the signed offer, unchanged"}`). |
| §8 fee on the take — leg rule (`taker` iff `offer.get == "bsv"`, else `maker`); amount exactly `floor(a × 50 / 10000)`, `a` = `pay` (taker leg) or `receive` (maker leg); **no fee when the computed fee is less than 10 × one claim on the fee leg's chain** | IMPLEMENTED | `brc256_fee_ok` — full §8: (1) fee absent ⇔ both fields absent ⇔ `dec_mul(a, "50") < dec_mul(claim_cost, "100_000")` (exact); (2) fee present ⇔ leg matches rule (1) AND amount exactly `floor(a × 50 / 10000)` (cross-multiplied, no division) AND the computed fee is at least 10 × claim cost (a present fee below threshold is rejected — an earlier gap allowed it; fixed and pinned by `..._take_reject_uneconomic_fee`). Lanes `brc256-take-fee-taker-ok`, `brc256-take-fee-wrong-leg-reject`, `brc256-take-fee-wrong-amount-reject`, `brc256-take-fee-uneconomic-reject`, `brc256-take-fee-amount-without-leg-reject`. A fee record with an amount but no leg is rejected; a leg with no amount is rejected. Law `..._fee_exact_half_percent`. |
| `takenAt` at most 5 minutes after the caller's clock | IMPLEMENTED | `taken_at_ok` — `takenAt ≤ now + 300_000` → `rejected:times`. |
| `t1 = floor(takenAt/1000) + 259200` (72 h, Unix seconds) and `t2 = floor(takenAt/1000) + 172800` (48 h) | IMPLEMENTED (exact) | `t_from_ok` — cross-multiplied: `(t − offset) × 1000 ≤ takenAt < (t − offset + 1) × 1000`, with `dec_sub_small` for the offset. Both checks → `rejected:times` (lane `brc256-take-time-wrong-reject`; law `..._take_reject_wrong_times`). `t1 > t2` holds by construction (offsets 259_200 > 172_800). |
| §4 rule 6 — `makerPub` is the maker's own per-swap key for this swap and taker | PORT | Shape-checked only; the derivation (BRC-42, key ID = swap id? — no, = nonce of the offer per the spec's §3: key ID the swap id, counterparty the taker) — `per_swap_key_derivation_availability`. Not implemented. |
| §4 rule 7 — nothing-left | IMPLEMENTED | See §1 table (take record carries it). |
| §4 rule 5 — the maker's clock is before the maker leg's funding deadline (§5) | GAP | Funding deadlines (1 h taker leg, 3 h maker leg from `takenAt`; maker may refuse a take whose funding deadline passed) are clock-and-chain facts; not implemented. Disclosed. |
| §4 rule 2 — taker is not the maker; §4 rule 1 — terms shaped; §4 rule 3 — pay in bounds; §4 rule 4 — fee exactly §8; §4 rule 3b — receive exact | IMPLEMENTED | See above. Rule 2's offer-level checks (offer valid at `takenAt`, offer is the maker's own) are the offer decision's job; compose `brc256_offer_decision` at the call site. The offer signature at `takenAt` is a port. |
| §4 rule 8/9 — offer-unknown, offer-cancelled, `maxGet − filled ≥ pay`, insufficient (maker can fund), `offer-filled` | ADAPTER/PORT | The maker's own records decide what is left of an offer; this boundary sees only caller-supplied `filled` and enforces the arithmetic half (`pay + filled ≤ maxGet`). The records themselves are a host concern. |
| "A take repeating a swap id the maker already holds is ignored" | ADAPTER | Idempotency is host state; no check here. |
| §4 decline reasons (the documented set) — `malformed`, `offer`, `own-offer`, `out-of-bounds`, `wrong-receive`, `wrong-fee`, `stale`, `wrong-times`, `wrong-key`, `nothing-left`, `sender`, `offer-unknown`, `offer-cancelled`, `offer-filled`, `insufficient` | IMPLEMENTED (shape + vocabulary) | `brc256_decline_decision` — `swapId` shape + reason from the documented set (`decline_reason_ok`) → else `rejected:message` (lane `brc256-decline-reason-reject`; law `..._decline_reject_unknown_reason`). The mapping from a failed *take* check to its decline reason is host logic; the take boundary returns typed `rejected:*` tags, not decline reasons. |

### §5 Funding / burial / signing — not implemented

Lock scripts (P2WSH/P2SH/raw BSV with `nLockTime`-preimage refund), the two funding
deadlines, burial depth rules, BIP143/`FORKID` signing, the 3-hour-after-`takenAt`
refusal window, and the BSV self-proving refund search: **not implemented** — all
chain, script and signature work; ports only (`htlc_script_availability`,
`settlement_availability`, `burial_check_availability`, `per_swap_key_derivation_availability`).

### §6 Messages

| Clause | Assignment | Notes |
|---|---|---|
| `accept` (`swapId`, `makerPub`) | IMPLEMENTED (shape) | `brc256_accept_decision` — swapId shape + compressed-key shape → `rejected:key` (lane `brc256-accept-key-reject`). |
| `decline` (`swapId`, `reason`) | IMPLEMENTED (shape) | See §4 table. |
| `funded` (`swapId`, `leg`, `txid`, `main`, `fee?`, `beef?`) | IMPLEMENTED (shape, core fields) | `brc256_funded_decision` — `leg ∈ {taker, maker}`; txid 64 lowercase hex; `main` a canonical U32 decimal (output index may be zero — a `dec_positive_ok` mis-check there was fixed). The `fee?` and `beef?` optional fields are NOT modeled (the BEEF is a port family; `beef_verification_availability`, `unspent_check_availability`). Lanes `brc256-funded-*`; law `..._funded_ok`. |
| `secret` (`swapId`, `secret`) | IMPLEMENTED (shape) | See §3. |
| `abort` (`swapId`, `reason`) | IMPLEMENTED (shape) | `brc256_abort_decision` — swapId shape; `reason` is display text sealed in the message; the spec constrains no charset or length, so this boundary admits printable ASCII (including space) ≤1024 bytes (empty allowed). An earlier over-ban (no-whitespace, remittance-style) was found via the fixture and relaxed; the control-byte rejection lane pins the remaining rule. Lane `brc256-abort-reason-control-reject`. |
| A message whose `swapId` names no swap the wallet holds, or whose content contradicts swap state, is ignored | ADAPTER | Swap-state lookup is host behavior. |
| Messages sealed with BRC-78 through a BRC-33 message box; store-and-forward | ADAPTER / PORT | `messagebox_delivery_availability()`. Encryption/delivery not implemented here. |
| Messages are convenience, never settlement | NOTED | Neither settlement nor its timing is implemented (see §5). |

### §7 Outcomes

| Clause | Assignment | Notes |
|---|---|---|
| Outcome vocabulary: `swapped`, `refunded`, `declined`, `expired`, `missed` | IMPLEMENTED (vocabulary) | `brc256_outcome_decision` — exactly the five documented values, else `rejected:message` (lane `brc256-outcome-reject-unknown`... `brc256-outcome-reject`). |
| Watchtower tickets, rebroadcast until the lock is spent, void-on-secretless-spend, restore templates in recovery data | GAP | Not implemented; the watchtower is host infrastructure (a port, `watchtower_availability`). |
| Settlement runner, swap machines, next-step automation | GAP | Not implemented; `settlement_availability` port only. |

### §8 Service fee — fully covered above (take record), plus:

| Clause | Assignment | Notes |
|---|---|---|
| Fee key is fixed by this version (no `fee.pub` field yet — spec's open question 1) | IMPLEMENTED (n/a) | No field exists; nothing to validate. |
| Fee output is a second lock output on the fee leg, claimable by the fee key, same hash/lock time | GAP | Output construction is chain work (see §5). |
| Both wallets MUST agree on the fee key before the take | ADAPTER | Process rule; no technical check exists here. |
| Fee claimer (informative) | GAP | Not implemented; `fee_claimer_availability()` port. |

### §10 / open questions / Implementations

All open questions (fee key in terms, adaptor signatures), the implementation
list (HandCash wallet modules, BRC-CLOUD services), and §11 version-1-terms
documentation are out of scope for this boundary bead.

## Ports (host-executed operations; typed Unavailable, never booleans)

`offer_signature_availability`, `cancel_signature_availability`,
`fill_report_signature_availability`, `per_swap_key_derivation_availability`,
`swap_secret_availability`, `burial_check_availability`, `htlc_script_availability`,
`settlement_availability`, `watchtower_availability`, `fee_claimer_availability`,
`messagebox_delivery_availability`, `secret_extraction_availability`,
`attestation_signature_availability`, `beef_verification_availability`,
`script_evaluation_availability`, `unspent_check_availability`,
`map_stamp_availability` — each returns `OfflineSwapUnavailable{}`;
`offline_swap_port_str` renders `"unavailable"`.

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_offline_swaps_outputs_ok`,
`bsv_plan_cat_offline_swaps_outputs_reject_unsorted`,
`bsv_plan_cat_offline_swaps_outputs_reject_empty`,
`bsv_plan_cat_offline_swaps_outputs_reject_double_zero`,
`bsv_plan_cat_offline_swaps_attestation_message_ok`,
`bsv_plan_cat_offline_swaps_attestation_message_reject_txid`,
`bsv_plan_cat_offline_swaps_attestation_message_reject_topic`,
`bsv_plan_cat_offline_swaps_attestation_message_reject_outputs`,
`bsv_plan_cat_offline_swaps_attestation_record_ok`,
`bsv_plan_cat_offline_swaps_attestation_record_reject_signature`,
`bsv_plan_cat_offline_swaps_attestation_record_reject_key`,
`bsv_plan_cat_offline_swaps_attestation_record_reject_outputs`,
`bsv_plan_cat_offline_swaps_bundle_ok`,
`bsv_plan_cat_offline_swaps_bundle_reject_version`,
`bsv_plan_cat_offline_swaps_bundle_reject_cross_listed`,
`bsv_plan_cat_offline_swaps_bundle_reject_dup_submission`,
`bsv_plan_cat_offline_swaps_bundle_reject_empty_transaction`,
`bsv_plan_cat_offline_swaps_bundle_reject_asset_id`,
`bsv_plan_cat_offline_swaps_session_context_ok`,
`bsv_plan_cat_offline_swaps_session_context_reject_mismatch`,
`bsv_plan_cat_offline_swaps_offer_ok`,
`bsv_plan_cat_offline_swaps_offer_reject_same_asset`,
`bsv_plan_cat_offline_swaps_offer_reject_bounds_inverted`,
`bsv_plan_cat_offline_swaps_offer_reject_window`,
`bsv_plan_cat_offline_swaps_offer_reject_created_future`,
`bsv_plan_cat_offline_swaps_take_ok`,
`bsv_plan_cat_offline_swaps_take_fee_taker_ok`,
`bsv_plan_cat_offline_swaps_take_reject_wrong_receive`,
`bsv_plan_cat_offline_swaps_take_reject_uneconomic_fee`,
`bsv_plan_cat_offline_swaps_take_reject_wrong_times`,
`bsv_plan_cat_offline_swaps_take_reject_nothing_left`,
`bsv_plan_cat_offline_swaps_funded_ok`,
`bsv_plan_cat_offline_swaps_funded_reject_leg`,
`bsv_plan_cat_offline_swaps_decline_ok`,
`bsv_plan_cat_offline_swaps_decline_reject_unknown_reason`,
`bsv_plan_cat_offline_swaps_outcome_ok`,
`bsv_plan_cat_offline_swaps_outcome_reject_unknown`,
`bsv_plan_cat_offline_swaps_secret_ok`,
`bsv_plan_cat_offline_swaps_cancel_message_ok`,
`bsv_plan_cat_offline_swaps_fill_report_message_ok`,
`bsv_plan_cat_offline_swaps_receive_exact_floor`,
`bsv_plan_cat_offline_swaps_fee_exact_half_percent`
(`{==}` reflexivity proofs in PROOF.bend; 42 laws).

## Ambiguities and resolutions (explicit)

1. **The 1color-admit message is a parsed triple here, not an assembled string.**
   The overlay that signs it owns canonical emission; this boundary validates the
   `(topic, txid, outputs)` the host hands over and the outputs grammar of both the
   message and the attestation record.
2. **Attestation signature width ≤1024 bytes is a work bound, not a DER grammar.**
   Presence + lowercase hex + ≤1024 decoded bytes; the common DER 72/73-byte sizes
   are covered, but no strict DER parse happens here (verification is a port).
3. **Fee-present-but-uneconomic is wrong-fee, both directions now.** §8 license:
   "There is no fee when that is less than 10 times the cost of one claim on the
   fee leg's chain." Both the absent-fee and present-fee branches of the take
   decision enforce it; `..._take_reject_uneconomic_fee` and
   `..._take_reject_fee_amount_without_leg` pin it.
4. **`abort`'s `reason` has no spec charset.** Remittance-style rules were wrongly
   applied; relaxed to printable ASCII (incl. space) ≤1024 bytes; control bytes rejected.
5. **`output` indices may be zero** (funded `main`). An earlier `dec_positive_ok`
   rejected vout 0; fixed to canonical U32.
6. **`note` allows spaces** (display text; the whitespace ban is for remittance
   strings). `hello payee` passes.
7. **Minting time is hard-coded host input, never read here.** `now_ms` is injected
   by the caller in offer/take/session decisions; the boundary never reads a clock.
8. **`filled` is caller-supplied.** The spec's "maker's own records decide" is
   preserved as a host duty; only the arithmetic (`pay + filled ≤ maxGet`) is checked,
   by exact decimal strings.
9. **The `transaction` bound is 16 MiB** (work bound; BRC-233 does not pin one).
   Note bytes, while a "valid Subject BEEF" claim belongs to the BEEF family, not here.
10. **`outputIndex` (bundle) is carried unvalidated.** Any U32 is a legal vout;
    nothing is defined for it by BRC-175 at this layer; the binary CompactSize
    encoding itself is the disclosed GAP above.
11. **Attestation `outputs` cross the pipe as 4-byte big-endian words** in the
    runner's binary decoding for the bundle lane (documented runner-side encoding);
    in fixture files as hex-of-bytes. Empty or misaligned output lists are rejected.
12. **`fee_leg` empty with a nonempty amount (or vice versa) is rejected.** Both
    fields absent is the only null shape.
13. **A cancel/fill-report message with newlines cannot be an expected value in
    pipe-delimited fixtures** (the harness framing forbids `|`/`\n` in values);
    the two message lanes encode expected values as hex (`hexvalue` kind), decoded
    by the runner before comparison — exact byte equality, nothing weakened.
14. **t1 > t2 is by construction** (offsets 259_200 > 172_800 on the same `takenAt`);
    the checks are independent exact floor derivations, not a t1>t2 comparison.

## Dispatch hazards and discoveries (recorded, not excused)

- **ARM-ORDER / mutual recursion discipline of Bend 2.0.40** forced the take chain
  to be written as right-nested monotone decision builders
  (`take_version → take_swap_id → … → take_pubs`) with every decision a parameter.
- **Decimal subtraction bug (found by fixture runs, then proven by probes).**
  `dec_sub.go` pushed a phantom seed digit into every difference, appending a spurious
  trailing zero (all differences were 10×; `864000000`, `18000001000` observed vs
  `86400000`, `1800000100` correct). Fixed in place (first-column flag; no phantom
  push); the window and `t1`/`t2` checks now pass exactly. `dec_mul` was verified
  independently (`980000×100000000 == 3500000×28000000 == 98000000000000`).
- **Final-entry canonicality hole (outputs list).** The last comma-free entry of the
  outputs list skipped the canonical check; `"0,01"` passed. Fixed in
  `outputs_final`/`outputs_single`; lanes/laws reject `"0,00"` and `"0,01"`.
- **`dec_no_leading_zero` accepted all-zero strings of any width.** Fixed to the
  single-zero rule (`"0"` canonical, `"00…"` not).
- **Secret width confusion.** `brc256_secret_decision` applied the 16-byte swapId
  width to the 32-byte secret; fixed to the 32-byte rule.
- **Offer `expiresAt > now` (checking rule 2) was missing**; added to the window
  gate (`dec_lt(now_ms, expires_at)`); lane `brc256-offer-expired-reject` pins it.
- **nothing-left (§4 rule 7) was not implemented at all**; added
  `brc256.take_nothing_left` with host-injected give-chain claim cost; lane/law
  `..._nothing_left` pin it.
- **Synthesized vs cited constants.** cited constants: `c3*32` (genesis txid), `b2*32`
  (submission txid), `a1*32_0` (assetId), sender/payee/attester keys, price pair
  `28000000`/`100000000`, fee `17500`, `takenAt=1800000100000` with `t1=1800259300`,
  `t2=1800172900`, message domain strings, `handcash swap offer cancel/filled v1`.
  Synthesized: `TAKER_KEY="02a1b2c3…"`, `DEPLOY_SHA`, `NONCE`, `SECRET`, `SWAP_ID`,
  `SIG_HEX`, `claim_cost ∈ {1000, 10000, 3500, 5000, 980000, 10000}` (host-injected
  claim costs). Synthesized values never collide with derived ones (asserted by the
  take math itself).
- **The earlier `.txt` fixture file contained raw newlines in expected values**,
  corrupting pipe framing; switched to `hexvalue` kinds (see Ambiguity 13).
- **`bend PROOF.bend --check-only` exceeds 10 minutes on this host** and is not the
  cheap half of the batch policy; the cheap half is module `--check-only` (≈15 s)
  plus targeted probes, which is what this bead used.

### Follow-up items

None open. The `brc256-offer-expired-reject` lane (offer rule 2) was added and
re-verified in this same pass (70 lanes). The CompactSize bundle codec remains
the disclosed GAP in the bundle section — that is a scope decision for its own
bead, not a silently missing check.

## Remaining assumptions

1. Validators prove shape only; authentication, freshness, burial, availability,
   custody and settlement belong to the host behind the ports.
2. The host adapter hands typed strings/byte lists; nothing here parses JSON, BEEF,
   or scripts; no encoding is invented (the CompactSize codec remains the disclosed GAP).
3. Work bounds are caller work bounds (outputs ≤64, outputs/word lists ≤64, ≤1024-byte
   signatures, ≤4096-byte notes, ≤1024-byte reasons/remittance strings, ≤16 MiB
   transactions, ≤2048-byte URLs); fixture lanes exercise small sizes only.
4. The take record's `filled` is a claim supplied by the caller; the boundary checks
   arithmetic, not the claim's truth (the spec puts the records on the maker side).
5. `takenAt`/`createdAt`/`now_ms` are host clocks; the boundary never reads a clock.
6. Point-on-curve is not checked for any asserted key (parity + width only).
7. A `{==}` law pins a closed vector; it does not quantify over inputs (that is what
   the full `bend PROOF.bend` batch gate is for — one per 5 beads, run on the staged
   tree; `--verdict` advisory, not run).
8. 70 fixture lanes, 42 closed-vector laws; no universal claims.


## Real Crypto Wiring Update (`bsv-plan-proto-payments-swaps-real`, 2026-12-02)

- **Wired in place:**
  - Switched the 8 pure crypto/verification ports (`attestation_signature_availability`, `beef_verification_availability`, `cancel_signature_availability`, `fill_report_signature_availability`, `htlc_script_availability`, `offer_signature_availability`, `per_swap_key_derivation_availability`, `script_evaluation_availability`) to `OfflineSwapAvailable{}` (retaining external network/chain/entropy ports as `OfflineSwapUnavailable{}`).
  - Implemented `verify_brc175_attestation_signature` (`Common.verify_der_ecdsa` over canonical `1color-admit:v1:<topic>:<txid>:<outputs>`), `verify_brc175_bundle_beef` (`SpvPackage.verify_beef_spv`), `verify_brc256_htlc_preimage` (dual `Hash.sha256` + `Hash.hash160` with `Common.bytes_ok`/`hash32_ok`/`hash20_ok`), `verify_brc256_signed_message` (`Common.verify_der_ecdsa`), and `verify_brc256_timelock_conservation` (`500000000 <= t2 < t1` + overflow-checked `Common.u64_add_checked`).
- **Evidence:**
  - Vectors: 8 real-crypto ESM fixtures (`swaps-brc175-{attest-valid,attest-forged,beef-valid}`, `swaps-brc256-{htlc-valid,htlc-wrong-preimage,cancel-sig-valid,timelock-valid,timelock-u64-overflow}`) in `conformance/fixtures/payments-swaps-real/fixtures.jsonl` (40/40 PASS, altered-expectation exit 1).
  - Laws: added `bsv_plan_proto_pay_swaps_swaps_{htlc_available,timelock_overflow_rejected}`.
