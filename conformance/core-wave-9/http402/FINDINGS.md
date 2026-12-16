# Sweep 9 · worker-h · N34–N36 findings (bsv-h1wa.10)

Worker-h, repository `E:\bendbsv` (WSL `/mnt/e/bendbsv`). Base at the start of
this package: `620992d` ("Sweep9 N04 follow-up: …", parent chain includes the
Sweep 9 baseline `313a37e`). No commit made. Every file produced by this worker
is under `conformance/core-wave-9/http402/`.

Other workers share the tree and HEAD advanced while this package ran (now
`0258acd`). The files cited here are unchanged across that span except an
unrelated comment addition in `adapters/consumer/bendbsv.h`; `http402.bend` is
still the Wave-6 revision `3383c5a`.

**What was executed here (cheap Python only, no heavy queue):**

| Command | Exit |
|---|---|
| `python -B conformance/core-wave-9/http402/oracle/w6h_oracle_readonly.py` | 0 (`PASS` H01 12, H02 14, H03 7, H04 10, H05 5, H06 5; `RESULT ok`) |
| `python -B conformance/core-wave-9/http402/oracle/http402_stage_oracle.py --emit` | 0 (30 vectors written) |
| `python -B conformance/core-wave-9/http402/oracle/http402_stage_oracle.py --check` | 0 (`RESULT ok`) |
| SHA-256 recomputation of BRC-120/121/166 (`ReferenceRepos/BRCs/payments/`) | 0 (all three equal the pins) |

**What was NOT executed:** no `bend`, no proof group, no fixture suite, no
build, no Node, no `agent_job.sh` job, no `verify.ps1`, no `--verdict`, no
network or live HTTP. All Bend statements below are **UNRUN**; the coordinator
owns the heavy queue. The H fixtures were last genuinely Node-executed in
Wave 8 (track H lane PASS on clean tree `3675e62`, receipt
`.scratch/core-wave6-receipts/H.json` per `conformance/core-wave-8/REPORT.md:46`);
this package does not re-execute them.

## Pin verification

Recomputed over `ReferenceRepos/BRCs/payments/*.md` and compared with
`planning/brc-coverage.json` (`standards[]`, entries 120/121/166):

| BRC | Path | SHA-256 (recomputed = pinned) |
|---|---|---|
| 120 | `ReferenceRepos/BRCs/payments/0120.md` | `fd8b7e009f5c58eb95795d80a991c8b09449b4fed0e224ceac2efe6aea045493` |
| 121 | `ReferenceRepos/BRCs/payments/0121.md` | `da3ef88472137d6e66ed5f5262857b964ea43b4a43a5202e690b4c43d817038f` |
| 166 | `ReferenceRepos/BRCs/payments/0166.md` | `3f575c28bd2bc71ba943a3f6d7f3f795bab5ecf40f570e1e25f2877f8b81c386` |

The frozen x402 v1.0 specification (`spec/x402.md`, merkleworks-x402-spec) is
**not** in this checkout (`ReferenceRepos/**/*x402*` has no match). BRC-120 is a
designation only: §1/§3/§5 make full x402 v1.0 the sole conformance target, so
nothing in this repository can claim BRC-120 compliance.

---

# N34 · Align requirements ledger and cl-120/121 with live Bend

**Requirement (EMBER-SWEEP-9.md:93).** "Align planning/requirements/http402.md
and cl-120/121 with live Bend, preserving opaque header shape scope; check raw
versus encoded time, sender/server mismatch and BRC-166 base payload without
detached signature; keep optional extensions separate; confirm real H01–06
execution via Node and exact IDs."

**Pins.** BRC-121 `da3ef884…` §1 (headers, lines 30–42), §3 steps 4–5
(66–67), §4 (71–83), §5 steps 1–7 (85–101); BRC-166 `3f575c28…` §2 (51–87),
§5.1 (138–177), §5.2 (179–198), §5.3 (200–255), §5.5 (274–305), §5.6 (307–350),
§9.1 (496–512), §9.4 (525–527); BRC-120 `fd8b7e00…` §1/§3/§5 (23–68).

**Verdict: the live code is correct for the three named checks; the ledger and
capability evidence are stale (pre-fix).** `planning/requirements/http402.md`
and `planning/capability-evidence.json` still describe the Wave-5 state that
`pkgs/protocols/http402.bend` left in commit `3383c5a` ("W6-H fix: bind BRC-121
base64(time) derivation and key identities; base BRC-166 verifier without
detached signature"). No source edit is needed for N34; the proposed patches
below are documentation-only.

## N34.1 Raw versus encoded time

- **Pin:** BRC-121 §3 step 5 (line 67): base64-encode the time value and derive
  with invoice `2-3241645161d8-<nonce> <base64(time)>`; §5 step 4 (line 95):
  remittance `derivationSuffix` = base64-encoded from the raw `x-bsv-time`.
- **Current code path:** `pkgs/protocols/http402.bend:815-821`
  (`simple402_time_suffix` = `Common.b64_encode` of the UTF-8 bytes of the
  decimal string), consumed at `:884-895` (`suffix` → `vout_hi`). The paid
  shape gate still requires decimal time (`:612-617`), so only the decimal
  string can reach the encoder.
- **Verdict: IMPLEMENTED (verifier side), docs stale.**
  `planning/requirements/http402.md:48` still says "freshness is not (clock
  adapter)" and assigns the whole row to ADAPTER; `:52` still says "checks
  field shapes only".
- **Distinguishing cases (frozen H01):** `h01-simple-valid-b64time`
  (`ok:000004b0`), `h01-simple-rawtime-derived-reject`,
  `h01-simple-doubleb64-derived-reject`, `h01-simple-unpadded-derived-reject`,
  `h01-simple-altered-time-reject` (all `err:Invalid:BRC-29 output script or
  satoshi threshold mismatch`), plus the seven `h01-suffix-len*` rows.
- **Proposed patch:** see N34.6 items 1–3.

## N34.2 Sender/server mismatch

- **Pin:** BRC-121 §1 (lines 36–39: `x-bsv-server` = server identity pubkey,
  `x-bsv-sender` = client identity pubkey); §5 step 4 (94–96).
- **Current code path:** `http402.bend:846-866` (`server_bound` derives
  `server_priv` → pub and compares with `x-bsv-server`; `sender_bound` compares
  `sender_pub` with `x-bsv-sender`), composed at `:919-923` and `:925-933`.
  Preflight `is_identity_key_hex` (`:398`) only checks 66 hex chars and prefix
  02/03 (`pkgs/protocols/pay_identifiers.bend:1027-1028, 549-554`); the
  curve/identity binding is the verifier's.
- **Verdict: IMPLEMENTED.**
- **Distinguishing cases (frozen H02):** `h02-simple-wrong-sender-pubarg`,
  `h02-simple-wrong-sender-hex` (`err:Invalid:simple402 sender key does not
  match x-bsv-sender`), `h02-simple-wrong-server-privarg`,
  `h02-simple-wrong-server-hex` (`err:Invalid:simple402 server key does not
  match x-bsv-server`).
- **Gap:** the preflight identity check is charset/prefix only, not on-curve;
  that is a shape scope, not a binding gap, because the verifier compares the
  full compressed point.

## N34.3 BRC-166 base payload without a detached signature

- **Pin:** BRC-166 §5.5 (274–305): `PaymentPayload` is
  `{x402Version, accepted, payload{lockingScriptHex, rawtx}}`, with no payer
  identity and no detached signature; §5.6 step 6 (329–332) sums outputs to
  `lockingScriptHex`, rejects underpay, accepts overpay; §9.4 (525–527) "No
  payer identity"; §9.1 (496–512) the signed receipt is an optional origin
  extension.
- **Current code path:** `http402.bend:993-997` `verify_p2pkh402_payment`
  (requirements decision + byte domain → `:974-980` exact parse, checked U64
  sum, ≥ amount, overpay accepted). The optional local signed profile is
  `:999-1026` (`verify_p2pkh402_signed_payment`, DER over `sha256d(rawtx)`),
  composed *after* the base and deliberately separate.
- **Verdict: IMPLEMENTED (base), docs stale.**
  `planning/requirements/http402.md:80,87` still cite the shape `tx_paid_sum`
  path as the output-sum evidence; `:124-127` (assumption 7) still frames the
  signed gate as the real verifier; `:138` presents
  `verify_p2pkh402_signed_payment` as the BRC-166 wiring.
- **Distinguishing cases (frozen H03):** `h03-p166-base-overpay-nosig`
  (`ok:000009c4`), `h03-p166-base-exact-nosig` (`ok:000007d0`) pass with no
  detached-signature inputs; `h03-p166-signed-valid` /
  `h03-p166-signed-altered` / `h03-p166-signed-empty-refused` exercise the
  separate optional profile; `h03-p166-shape-script-mismatch` /
  `h03-p166-shape-ok` exercise the preflight placement/case rule.

## N34.4 Keep optional extensions separate

- **Pin:** BRC-166 §5.3 `perCallSats`/`submitUrl` (246–251), §9.1 optional
  receipt (508–512); BRC-121 §6 client caching (103–105).
- **Current code path:** `P2pkhExtra` carries `submit_url: Maybe<&2, String>`
  (`http402.bend:96-97`) and ignores it; `perCallSats` is not modelled;
  `verify_p2pkh402_signed_payment` is a labelled local profile (`:999-1002`
  comment); x402 remains a separate opaque shape profile (`:79-86`).
- **Verdict: IMPLEMENTED (separation preserved).** No optional field feeds a
  settlement grant.

## N34.5 H01–H06 Node execution and exact IDs

The H runner artifact is prepared once and the driver runs per fixture file
(commands from `conformance/core-wave-8/S02-S03/NOTES.md:143-151`; coordinator
runs Node):

```bash
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-6/H/http402_wave6_runner.bend
# ARTIFACT=<artifact path printed in the JSON plan>
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H01.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H02.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H03.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H04.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H05.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H06.jsonl
# expect 12/14/7/10/5/5 PASS lines and final RESULT ok, exit 0 each
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track H   # prepare-once + receipts + altered control
```

Exact IDs (53; SHA-256 of each frozen file below is recomputed here):

| File | n | IDs |
|---|---|---|
| `W6-H01.jsonl` `bcd60f3b…` | 12 | `h01-suffix-len12-171950000000`, `h01-suffix-len13-1719500000000`, `h01-suffix-len14-17195000000000`, `h01-suffix-len1-1`, `h01-suffix-len2-12`, `h01-suffix-len3-123`, `h01-suffix-len4-1234`, `h01-simple-valid-b64time`, `h01-simple-rawtime-derived-reject`, `h01-simple-doubleb64-derived-reject`, `h01-simple-unpadded-derived-reject`, `h01-simple-altered-time-reject` |
| `W6-H02.jsonl` `86388a88…` | 14 | `h02-simple-wrong-sender-pubarg`, `h02-simple-wrong-sender-hex`, `h02-simple-wrong-server-privarg`, `h02-simple-wrong-server-hex`, `h02-simple-underpaid-sats`, `h02-simple-wrong-vout`, `h02-simple-wrong-recipient-tx`, `h02-p166-amount-mutated-underpay`, `h02-p166-script-mutated`, `h02-p166-invoice-empty`, `h02-p166-req-valid`, `h02-p166-req-wrong-scheme`, `h02-p166-req-wrong-network`, `h02-p166-req-wrong-kind` |
| `W6-H03.jsonl` `5d96e273…` | 7 | `h03-p166-base-overpay-nosig`, `h03-p166-base-exact-nosig`, `h03-p166-signed-valid`, `h03-p166-signed-altered`, `h03-p166-signed-empty-refused`, `h03-p166-shape-script-mismatch`, `h03-p166-shape-ok` |
| `W6-H04.jsonl` `e61813c5…` | 10 | `h04-simple-malformed-package`, `h04-simple-malformed-beef-transport`, `h04-simple-untrusted-anchor`, `h04-simple-fresh-boundary`, `h04-simple-stale`, `h04-simple-future`, `h04-simple-replay-ismerge`, `h04-p166-malformed-truncated`, `h04-p166-malformed-trailing`, `h04-p166-wrong-destination` |
| `W6-H05.jsonl` `5ab287a7…` | 5 | `h05-x402-shape-unverified`, `h05-x402-shape-verified-echo`, `h05-x402-wrong-profile`, `h05-x402-empty-challenge`, `h05-x402-empty-proof` |
| `W6-H06.jsonl` `be34f992…` | 5 | `h06-simple-challenge-shape`, `h06-simple-transcript-valid`, `h06-simple-wrong-recipient`, `h06-p166-transcript-valid`, `h06-p166-wrong-recipient` |

**Independent check run here:** `w6h_oracle_readonly.py` re-derives every one
of the 53 expectations from the frozen oracle (secp256k1, BRC-42/29,
Atomic BEEF, legacy sighash, DER) and compares the six files row by row: exit
0, `RESULT ok`. This proves the frozen expectations are reproducible from the
independent oracle and the pin semantics; it does not substitute for the Node
execution of the compiled Bend artifact (not run here).

## N34.6 Exact proposed documentation patches

Do **not** edit pins or historical snapshots. Apply to the live files, then
`python scripts/check_capability_evidence.py`.

### 1. `planning/requirements/http402.md`

Replace the x402 designated-headers row (currently line 33):

```
| Designated headers `X402-Challenge` / `X402-Proof` | LOCAL SHAPE ONLY | `X402Challenge{challenge: String}`, `X402Proof{proof: String}` are opaque strings; only non-empty presence is checked. The frozen x402 v1.0 `spec/x402.md` is absent from this repository, so no proof, request binding, RFC 8785 or nonce-UTXO check exists here. Shape acceptance is never payment acceptance (BRC-120 §1/§3/§5). Lanes `x402-challenge-ok`/`x402-challenge-missing`, `x402-proof-ok`/`x402-proof-missing`, `x402-settlement-*`. |
```

Replace the §3.6 settlement row (currently line 38):

```
| §3.6 Settlement-gated execution (protected op only after settlement) | LOCAL SHAPE ONLY | `x402_settlement_decision` echoes a caller-supplied `EvidenceVerified` tag when the evidence profile matches. It verifies no proof, binds no request, honours no nonce UTXO and executes nothing; no BRC-120 §3/§5 compliance is claimed. `x402-settlement-grant`/`-missing`/`-wrong-profile` are shape lanes (`W6-H05` appends `:local-shape-only-not-acceptance`). |
```

Replace the BRC-121 §3 client row note (currently line 48):

```
| §3 client: derivation prefix (BRC-29), time ms as decimal string, base64(time) as suffix, BRC-42 derivation `2-3241645161d8-<nonce> <base64(time)>` | ADAPTER (client) + IMPLEMENTED (verifier side) | Client construction is external. The verifier derives with `simple402_time_suffix` = canonical base64(ascii(time)) (`pkgs/protocols/http402.bend:815-821`) and binds `server_priv`→`x-bsv-server`, `sender_pub`→`x-bsv-sender` (`:846-866`); raw, unpadded and double-encoded suffix payments reject (`W6-H01`). Freshness is checked against host `now_ms` (`:823-844`). |
```

Replace the BRC-121 §5 validation-order row (currently line 52):

```
| §5 server validation order: headers present → time freshness ±30 s → decode BEEF → internalizeAction → isMerge false → 200; else 402 | IMPLEMENTED (pure core) + ADAPTER (wallet/HTTP) | `verify_simple402_payment` (`http402.bend:935-942`) enforces, in order: header shapes; server/sender key binding; ±30 s freshness against host `now_ms`; host `isMerge` refusal; base64/U64 decode; Atomic BEEF SPV via `SpvPackage.verify_atomic_spv`; exact derived P2PKH script and ≥ `x-bsv-sats` at `x-bsv-vout`. `internalizeAction`, broadcast, HTTP status/body/CORS and the authenticity of `now_ms`/`isMerge`/ChainView remain ADAPTER duties. |
```

Replace the replay row (currently line 54):

```
| §5 replay: `isMerge` true → replay → 402 | IMPLEMENTED (host input) + ADAPTER (wallet) | The verifier refuses `is_merge = True{}` before decoding (`http402.bend:909-917`; `W6-H04 h04-simple-replay-ismerge`). Producing the wallet's `isMerge` result is the host wallet adapter's duty. |
```

Replace the BRC-166 §5.5 output-sum row (currently line 80):

```
| §5.5 payload: one or more outputs paying `lockingScriptHex`, summing to ≥ `amount` | IMPLEMENTED | Real base verifier `verify_p2pkh402_payment(req, rawtx)` (`http402.bend:993-997`): exact `TxBytes.deserialize_checked` parse (trailing bytes reject), checked-U64 sum over outputs whose script equals `extra.lockingScriptHex`, ≥ `amount`, overpay accepted (`:960-980`). The prefix-tolerant `tx_paid_sum` check remains only the preflight shape (`:628-629`). |
```

Replace the either-placement row (currently line 81):

```
| §5.5 `accepted.lockingScriptHex` may come from `payload` or `accepted.extra`, compared case-insensitively | IMPLEMENTED (preflight) | `p2pkh_payment_decision` compares `payload.lockingScriptHex` with `accepted.extra.lockingScriptHex` case-insensitively (`http402.bend:666-671`); the base verifier takes the script from `accepted.extra` and does not re-check payload placement. Divergence → `rejected:locking-script-mismatch`. |
```

Replace the BRC-166 §5.6 step 6 row (currently line 87):

```
| §5.6 step 6: sum outputs paying lockingScriptHex; less than amount → `insufficient_funds`; overpayment accepted | IMPLEMENTED | `verify_p2pkh402_payment` checked-U64 sum (`http402.bend:944-980`); zero-to-script and partial-underpay are distinguished, overpay accepted by `u64_le`. |
```

Replace assumptions 4, 5, 7 and 9 (currently lines 116–131):

```
4. BRC-121 `x-bsv-beef` is base64-decoded and its Atomic BEEF content is SPV-validated by the reviewed `SpvPackage.verify_atomic_spv` (`http402.bend:868-882`) against a host-supplied `Spv.ChainView` and `PackagePolicy`; chain trust anchors remain host inputs. The preflight checks canonical base64 with a non-empty payload only.
5. BRC-121 timestamp freshness (±30 s) is checked in pure Bend against host-supplied `now_ms` (`simple402_time_fresh`, `http402.bend:823-844`); the clock itself is the host's.
7. BRC-166 base verification `verify_p2pkh402_payment` performs the real checked-U64 output sum and accepts overpayment; it requires no detached signature and no payer identity (BRC-166 §5.5/§9.4). `SettlementEvidence` grants remain caller-supplied tags for the shape gate, never proof of settlement. The optional local signed profile (`verify_p2pkh402_signed_payment`) is separate and is not the §9.1 origin receipt.
9. The 30-second freshness window is enforced (`http402.bend:823-844`); the x402Version constants are enforced in the BRC-166 challenge/payment decisions (`u64_eq_two`, `:345-348`). RFC 3339 `expiresAt` is shape-checked only; expiry at settlement is the origin adapter's duty.
```

Replace the "Real Crypto Wiring Update" bullets 1–3 (currently lines 137–139) with:

```
- **Wired in place:** `verify_simple402_payment` validates the BRC-121 headers, binds `server_priv` to `x-bsv-server` and `sender_pub` to `x-bsv-sender`, derives the BRC-29 payment pubkey with `for_self = True{}` and suffix `base64(ascii(x-bsv-time))` (never the raw decimal string), enforces ±30 s freshness against host `now_ms` and refuses host `isMerge = true`, verifies PoW-anchored `SpvPackage.verify_atomic_spv`, and checks the exact P2PKH output script + satoshis at `vout` (bsv-h1wa.10).
- **Base BRC-166 verifier:** `verify_p2pkh402_payment` parses `payload.rawtx` exactly (`TxBytes.deserialize_checked`), sums outputs paying `accepted.extra.lockingScriptHex` with checked U64 addition, requires ≥ `amount`, and accepts overpayment. It needs no detached signature and no payer identity. `verify_p2pkh402_signed_payment` is retained only as a separate OPTIONAL LOCAL profile (base + DER ECDSA over `sha256d(rawtx)`), not as BRC-166 base evidence and not as the §9.1 origin signed receipt.
- **Retained external port:** `payment_execute_availability()` is `Http402Unavailable{}`; broadcast/internalizeAction/settlement remain host adapters.
```

### 2. `planning/capability-evidence.json`

By JSON path (line numbers shift after the first edit):

- `120.clauses[id=cl-120-x402-challenge].clause` → replace with: `"BRC-120 (x402) header boundary: `X402-Challenge` and `X402-Proof` are opaque non-empty strings supplied to the shape decision; EvidenceX402 remains a distinct evidence profile from simple and P2PKH 402. LOCAL SHAPE EVIDENCE ONLY: the frozen x402 v1.0 spec is absent and no proof, request binding, RFC 8785 or nonce-UTXO verification exists in-tree; shape decisions are never payment acceptance or BRC-120 conformance."`
- Same clause `assumptions` → replace both with:
  `"All frozen-spec verification (request binding, RFC 8785, nonce UTXO, proof checks) is absent by explicit non-scope; the delivered boundary is header shape plus a caller-supplied evidence-tag echo."`
  `"Payment execution stays behind typed unavailable ports."`
- Same clause `evidence` → append `{"type":"fixture","id":"h05-x402-shape-verified-echo","file":"conformance/core-wave-6/H/W6-H05.jsonl","kind":"vector","scope":"vector","file_sha256":"5ab287a71a72ff5afd3be0a0abef621e7f2634dfe49cac5073316717dbde325e"}`.
- `121.clauses[id=cl-121-simple402].clause` → replace `x-bsv-amount` with `x-bsv-sats` and replace "server certificate and payment nonce bound to the same server key" with "server_priv derives `x-bsv-server` and sender_pub equals `x-bsv-sender`, with derivation suffix base64(ascii(x-bsv-time))".
- Same clause `assumptions` → replace both with:
  `"BEEF Atomic content is SPV-validated by the reviewed package validator against a host-supplied trusted chain view; HTTP transport, the wallet internalizeAction call and the clock are host duties whose outputs (ChainView, now_ms, isMerge) are typed inputs."`
  `"The evidence-profile distinction is enforced by distinct types; a record tagged for one profile never settles another."`
- Same clause `evidence` → append (each with the listed `file_sha256`):
  `W6-H01` `h01-simple-valid-b64time` `bcd60f3baa340758c748a6bec13e514335a561445bdeb3e41b438d1178c548dd`;
  `W6-H02` `h02-simple-wrong-server-hex` and `h02-simple-wrong-sender-hex` `86388a88de46146fd77f53ee162462b10ccd2cb57828c694e4dcce32751dd114`;
  `W6-H04` `h04-simple-fresh-boundary`, `h04-simple-stale`, `h04-simple-replay-ismerge`, `h04-simple-untrusted-anchor` `e61813c5d56913551cfa175279c21eaf26d673e6d3bb4b737f9231713c9ce0db`.
- `166.clauses[id=cl-166-p2pkh-required].clause` → replace "`assets` extra dictionary" with "`extra` with chain/unit/invoiceId/lockingScriptHex/expiresAt/payloadFormat.kind=p2pkh-rawtx"; replace "`bsv:mainnet` network" with "`bsv:mainnet|bsv:testnet`"; append "Base verification takes the wire payload (`{lockingScriptHex, rawtx}`) and requires no detached signature or payer identity; overpay accepted, underpay rejected."
- Same clause `assumptions` → replace both with:
  `"Base payload carries no detached signature (BRC-166 §5.5); input-signing and broadcast validity are network arbitration. A Bend-local optional signed profile exists separately and is not base evidence or the §9.1 origin receipt."`
  `"Raw transaction script checks are only the summed-amount property, not execution semantics; expiry, invoice resolution, resource match, broadcast and settlement are origin adapters."`
- Same clause `evidence` → append `{"type":"fixture","id":"h03-p166-base-overpay-nosig","file":"conformance/core-wave-6/H/W6-H03.jsonl","kind":"vector","scope":"vector","file_sha256":"5d96e273f5f13a8c49130cda5b6623eca5822d51c3f70b9a62cd9b72f678927c"}` (and optionally `h03-p166-base-exact-nosig` with the same hash).

### 3. Other stale rows (record only; no patch text required)

- `planning/brc-formalization/reviews/0121.md` §Overall and rows R010/R011/R012 are pre-fix (revision `61f4305`); R011's suffix inversion and unbound-key findings were fixed in `3383c5a`. The review is a historical snapshot and must not be rewritten (same rule as pins).
- `planning/capability-evidence.json` BRC-120 title "X402 Payment Required Challenge" can still be skimmed as a delivery claim; the clause text patch above is the bounded wording.

## N34.7 Remaining gaps

- No Node/Bend re-execution in this package (coordinator-owned). The H lane receipt on `3675e62` predates the current HEAD (see the header note), although `http402.bend` and the H fixtures have not changed since `3383c5a`/`64b82b8`; a clean-tree rerun is required before citing the lane on the final revision.
- The RFC 3339 `expiresAt` is only shape-checked (see N35).
- `x-bsv-server`/`x-bsv-sender` preflight remains prefix/charset-only (shape scope).

---

# N35 · Bind challenge, destination, amount, paid request and settlement evidence

**Requirement (EMBER-SWEEP-9.md:94).** "Bind challenge, destination, amount,
paid request and settlement evidence in pure decisions. Underpay, overpay,
wrong destination, stale time, swapped request, replay and missing chain
evidence. Distinguish preflight, verified and durably settled. Use
deterministic host clock and chain inputs. No live HTTP."

**Pins.** BRC-121 §4–§5 (71–101); BRC-166 §5.5–§5.7 (274–387), §8 (468–489),
§9.1–§9.5 (496–532).

**Verdict: PARTIAL. Challenge/destination/amount/chain are really bound;
paid-request identity and durable settlement are gaps.**

## N35.1 Current bindings (code path per case)

| Case | Current code path | Verdict |
|---|---|---|
| Challenge ↔ amount (121) | `http402.bend:938-942` takes `sats_s` and `srv` from `Simple402Challenge`; `:884-895` uses them as `min_sats` and expected identity | BOUND |
| Challenge ↔ destination (121) | `:882` derives the BRC-29 script from `server_priv + sender_pub + nonce + base64(time)`; `private_remittance.bend:434-444` matches the exact output at `vout` | BOUND |
| Paid request ↔ destination (121) | `:884-889` (`nonce`, `time`), `:891-898` (`vout` low word, high word MUST be 0) | BOUND |
| Key identity ↔ headers (121) | `:846-866`, `:919-923` | BOUND |
| Stale time (121) | `:823-844` (|now−time| ≤ 30000), composed at `:919-921` | BOUND (host `now_ms`) |
| Replay (121) | `:909-917` host `isMerge` → refuse | BOUND as a host fact |
| Missing chain evidence | `:868-877` maps SPV failures; `NoAnchor` → `Common.UntrustedAnchor` (`W6-H04 h04-simple-untrusted-anchor`); malformed package distinguished | BOUND (host `ChainView`/`PackagePolicy`) |
| Underpay (121) | `private_remittance.bend:428-432` (`u64_le(min_sats, sats)`) | REJECTED |
| Overpay (121) | same `u64_le` (≥) | ACCEPTED |
| Wrong destination (121) | `:882` derived script; `private_remittance.bend:423-426` | REJECTED |
| Underpay (166) | `http402.bend:960-980` checked sum + `u64_le` | REJECTED with two distinct messages |
| Overpay (166) | `:966-972` | ACCEPTED |
| Wrong destination (166) | `:944-955` exact script equality | REJECTED |
| Swapped paid request | **none** — `Simple402Paid` has no request field (`:92-93`); BRC-121 §4 identical-request is only an adapter note (`planning/requirements/http402.md:51`) | **GAP** |
| Challenge ↔ `accepted` (166) | `verify_p2pkh402_payment` checks the supplied requirements are self-consistent and pays them (`:993-997`); no binding to the origin's issued offer/invoice | **GAP** |
| Expiry (166) | `:448-453` checks RFC 3339 shape only; no clock comparison | **GAP** |
| Durable settlement | `SettlementEvidence` is a caller tag (`:284-321`); `payment_execute_availability` is unavailable (`:180-183`); no save/retry/merge state | **GAP** |
| Preflight vs verified vs settled | preflight: shape decisions `:383-405`, `:597-617`, `:720-804`; verified: `:935-942`, `:993-997`; settled: **no stage exists** | **GAP** |

Note: the existing `x402_settlement_decision` / `simple402_settlement_decision` /
`p2pkh_settlement_decision` are **shape echoes** over a caller-supplied
`EvidenceVerified` tag; they are not settlement evidence and must not be read as
the "settled" stage.

## N35.2 Exact proposed pure patch (additive, `pkgs/protocols/http402.bend`)

UNRUN: the coordinator compiles it. It composes the existing verifier; it does
not weaken or wrap it.

```bend
# ==============================================================================
# Settlement staging (Sweep 9 N35, bsv-h1wa.10): bind challenge, destination,
# amount, paid request and settlement evidence; distinguish preflight,
# verified and durably settled. Host inputs: deterministic clock, chain view,
# wallet result and durable-store result. No HTTP here.
# ==============================================================================

type Http402RequestBytes is Data:
  Http402RequestBytes{method: +List<U32>, url: +List<U32>, body: +List<U32>}

# BRC-121 §4 / BRC-166 §5.5: the paid retry repeats method, URL and body.
# Headers are adapter-normalized (the paid request adds payment headers).
def http402_request_bound(+a: Http402RequestBytes, +b: Http402RequestBytes) -> Bool:
  match a b:
    case Http402RequestBytes{ma, ua, ba} Http402RequestBytes{mb, ub, bb}:
      andb(Common.bytes_eq(ma, mb), andb(Common.bytes_eq(ua, ub), Common.bytes_eq(ba, bb)))

def p2pkh_extra_of(+r: P2pkhRequirements) -> P2pkhExtra:
  match r:
    case P2pkhRequirements{_, _, _, _, _, _, extra}:
      extra

def p2pkh_invoice_of(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, invoice_id, _, _, _, _}:
      invoice_id

def p2pkh_expires_of(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, _, _, expires_at, _, _}:
      expires_at

def p2pkh_kind_of(+e: P2pkhExtra) -> String:
  match e:
    case P2pkhExtra{_, _, _, _, _, payload_format_kind, _}:
      payload_format_kind

def pay_to_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, _, _, _, pay_to, _, _}:
      pay_to

def asset_of(+r: P2pkhRequirements) -> String:
  match r:
    case P2pkhRequirements{_, _, _, asset, _, _, _}:
      asset

# BRC-166 §5.5: the payload's `accepted` must be the offer the origin issued
# for this invoice, not a self-consistent cheaper one. Optional/advisory
# fields (maxTimeoutSeconds, submitUrl, perCallSats) are excluded.
def p2pkh_offer_bound(+issued: P2pkhRequirements, +accepted: P2pkhRequirements) -> Bool:
  andb(String.eq(scheme_of(issued), scheme_of(accepted)),
   andb(String.eq(network_of(issued), network_of(accepted)),
    andb(String.eq(amount_of(issued), amount_of(accepted)),
     andb(String.eq(asset_of(issued), asset_of(accepted)),
      andb(String.eq(pay_to_of(issued), pay_to_of(accepted)),
       andb(String.eq(p2pkh_invoice_of(p2pkh_extra_of(issued)), p2pkh_invoice_of(p2pkh_extra_of(accepted))),
        andb(bytes_eq_ci(extra_locking_script(p2pkh_extra_of(issued)), extra_locking_script(p2pkh_extra_of(accepted))),
         andb(String.eq(p2pkh_expires_of(p2pkh_extra_of(issued)), p2pkh_expires_of(p2pkh_extra_of(accepted))),
          String.eq(p2pkh_kind_of(p2pkh_extra_of(issued)), p2pkh_kind_of(p2pkh_extra_of(accepted)))))))))))

# BRC-166 §5.3/§5.6 step 5: expiry decides acceptance of NEW payment;
# expires_at_ms is the host's epoch-ms parse of the pinned RFC 3339 string.
def p2pkh_not_expired(+now_ms: U64.U64, +expires_at_ms: U64.U64) -> Bool:
  match U64.cmp_u64(now_ms, expires_at_ms):
    case LT{}:
      True{}
    case _:
      False{}

type Http402Wallet is Data:
  Http402WalletRejected{}
  Http402WalletAccepted{is_merge: Bool}

type Http402Durable is Data:
  Http402SaveFailed{}
  Http402SavedNew{}
  Http402SavedSettled{txid: +List<U32>}

type Http402Broadcast is Data:
  Http402BroadcastRejected{}
  Http402BroadcastUnavailable{}
  Http402BroadcastAccepted{}

type Http402Stage is Data:
  Http402Refused{reason: String}
  Http402Preflight{decision: String}
  Http402Verified{paid_sats: U64.U64}
  Http402Settled{paid_sats: U64.U64, served_from_record: Bool}

# BRC-121: stateless by pin. isMerge replay always refuses (§5 step 5);
# a lost response is not made idempotent by this module (that is the pin's
# design; BRC-121 §7 tells the client not to auto-retry).
def simple402_settle_stage(preflight: String, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    chain_present: Bool, +now_ms: U64.U64, +time: String,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    wallet: Maybe<Http402Wallet>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match String.eq(preflight, "accepted"):
    case False{}: Http402Refused{preflight}
    case True{}:
      match http402_request_bound(orig, paid_req) chain_present (simple402_time_fresh(now_ms, time)):
        case False{} _ _: Http402Refused{"request-mismatch"}
        case _ False{} _: Http402Refused{"missing-chain-evidence"}
        case _ _ False{}: Http402Refused{"stale-time"}
        case True{} True{} True{}:
          match verification:
            case None{}: Http402Preflight{"accepted"}
            case Some{Fail{_}}: Http402Refused{"verification-failed"}
            case Some{Done{paid}}:
              match wallet:
                case None{}: Http402Verified{paid}
                case Some{Http402WalletRejected{}}: Http402Refused{"wallet-rejected"}
                case Some{Http402WalletAccepted{is_merge}}:
                  match is_merge:
                    case True{}: Http402Refused{"replay"}
                    case False{}:
                      match durable:
                        case None{}: Http402Verified{paid}
                        case Some{Http402SaveFailed{}}: Http402Verified{paid}
                        case Some{Http402SavedNew{}}: Http402Settled{paid, False{}}
                        case Some{Http402SavedSettled{_}}: Http402Settled{paid, True{}}

# BRC-166: idempotent settled-invoice re-serve (§5.6 step 4) runs before
# expiry; a failed save or unreachable broadcaster leaves the request Verified
# (retryable), never Settled. The resource is not served before settlement.
def p2pkh_settle_stage(preflight: String, offer_bound: Bool, +orig: Http402RequestBytes, +paid_req: Http402RequestBytes,
    +now_ms: U64.U64, +expires_at_ms: U64.U64,
    verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    broadcast: Maybe<Http402Broadcast>, durable: Maybe<Http402Durable>) -> Http402Stage:
  match String.eq(preflight, "accepted"):
    case False{}: Http402Refused{preflight}
    case True{}:
      match offer_bound (http402_request_bound(orig, paid_req)):
        case False{} _: Http402Refused{"offer-mismatch"}
        case _ False{}: Http402Refused{"request-mismatch"}
        case True{} True{}:
          match durable:
            case Some{Http402SavedSettled{_}}:
              match verification:
                case Some{Done{paid}}: Http402Settled{paid, True{}}
                case _: Http402Refused{"record-without-payment"}
            case _:
              match p2pkh_not_expired(now_ms, expires_at_ms):
                case False{}: Http402Refused{"invoice-expired"}
                case True{}:
                  match verification:
                    case None{}: Http402Preflight{"accepted"}
                    case Some{Fail{_}}: Http402Refused{"verification-failed"}
                    case Some{Done{paid}}:
                      match broadcast:
                        case None{}: Http402Verified{paid}
                        case Some{Http402BroadcastRejected{}}: Http402Refused{"broadcast-rejected"}
                        case Some{Http402BroadcastUnavailable{}}: Http402Verified{paid}
                        case Some{Http402BroadcastAccepted{}}:
                          match durable:
                            case Some{Http402SavedNew{}}: Http402Settled{paid, False{}}
                            case Some{Http402SavedSettled{_}}: Http402Settled{paid, True{}}
                            case _: Http402Verified{paid}
```

Host contract for the patch (documented, not trusted blindly): `now_ms` is
the authenticated server clock; `expires_at_ms` is parsed from the pinned
`extra.expiresAt` by the JSON adapter; `ChainView`/`PackagePolicy` are
authenticated chain inputs; `isMerge`, `broadcast` and `durable` are the
wallet/store outcomes. The pure decision never invents any of them.
`request_bound`, freshness and expiry are **computed inside** the stage from
the supplied request bytes and clocks; `chain_present` (chain evidence
availability) and `offer_bound` (`p2pkh_offer_bound(issued, accepted)`) are
composition inputs, not verification outcomes.

## N35.3 Independent oracle and vectors

- `oracle/http402_stage_oracle.py` models exactly the tables above in Python
  (freshness from two clocks, single-output BRC-121 amount, checked-U64
  BRC-166 sum, offer/request binding, stage transitions). It derives
  underpay/overpay/wrong-destination/stale/swapped/replay/missing-evidence and
  the three stages from inputs rather than asserting outcomes.
- `vectors/http402_stage_vectors.jsonl` holds 30 derived rows; `--check`
  recomputes and compares (exit 0 here).
- `oracle/w6h_oracle_readonly.py` independently re-derives the frozen H
  expectations, including the ±30 000 ms boundary, `isMerge`, and the exact
  BRC-166 underpay/overpay/wrong-script cases (exit 0 here).

## N35.4 Remaining gaps

- The proposed stage functions are not compiled or proved; they are a
  design patch.
- Durable state is modelled as a typed host outcome; the actual atomic
  save/CAS, retry and merge policy is the host's, and no production store
  exists in this repository.
- RFC 3339 → epoch ms is a host parse (no pure parser exists in-tree).
- No quantified law yet covers the stage transitions; proposed laws would
  belong in `LAWS.bend` after integration.

---

# N36 · Export the supported 402 decisions via production C/JS entrypoints

**Requirement (EMBER-SWEEP-9.md:95).** "Export the supported 402 decisions via
production C/JS entrypoints. Compare caller outcomes and state after retry,
merge and failed save. No marking paid before successful settlement. Document
external custody and trust inputs. Reconcile overlap with bsv-j64p.267 without
closing unrelated scope. Consumer build is coordinator-owned: prepare exact
patches/test text, do not run it."

**Pins.** BRC-121 §5 (85–101) and BRC-166 §5.6–§5.7 (307–387) for the
retry/merge/settled state; BRC-120 §3 (38–51) for the shape-only x402 boundary.

**Verdict: GAP (no production 402 entrypoint exists).** Exact patches and test
text are prepared below; nothing was built or run.

## N36.1 Current state

- `pkgs/protocols/http402.bend` is not imported by `library.bend` (grep: no
  match) and not by `adapters/consumer/bridge.bend` (`bridge.bend:1-38`).
- The consumer worker dispatches opcodes 1–30 only
  (`adapters/consumer/protocol.h:7-69,130-132`,
  `adapters/consumer/capabilities.json:65`). Opcode `31` is the free slot
  between the consumer range and `OP_BRC43 = 32`.
- No JS/C 402 wrapper exists (`adapters/consumer/consumer.mjs:50-77`,
  `adapters/consumer/consumer.d.ts:186-194`; `http402` grep over
  `adapters/` has no match). `planning/brc-formalization/reviews/0121.md:65,69`
  recorded the same absence before the Wave-6 verifier fixes; export remains
  absent.

## N36.2 Proposed opcode contract (`OP_HTTP402 = 31`)

One op with a 1-byte sub-op as the first field. All strings are UTF-8 bytes.
Integer words are little-endian. Status byte + payload is the existing bridge
ABI (`ok_bytes` / `[code]`).

| Sub-op | Name | Fields after the sub-op byte | Success payload |
|---|---|---|---|
| `0` | simple preflight | `sats, server_hex, beef_b64, sender_hex, nonce, time, vout` (7 byte strings) | ASCII decision (`accepted` or first `rejected:*`) |
| `1` | simple verify | `server_priv(32), sender_pub, sats, server_hex, beef_b64, sender_hex, nonce, time, vout, now_ms(8), is_merge(1), meta(5), base_value(8), anchor_value(8), anchor_id(32), min_fee(8), final_height(8), final_mtp(8), headers…` | `paid_sats(8)` |
| `2` | p2pkh verify | `scheme, network, amount, asset, pay_to, max_timeout(8), chain, unit, invoice, script_hex, expires, kind, has_submit(1), submit_url, rawtx` (16 fields) | `paid_sats(8)` |
| `3` | settle | `profile(1), preflight, orig_method, orig_url, orig_body, paid_method, paid_url, paid_body, now_ms(8), time, expires_at_ms(8), chain_present(1), offer_bound(1), verification(1), paid(8), wallet(1), wallet_merge(1), durable(1), durable_txid, broadcast(1)` (21 fields) | stage wire (below) |

`meta` for sub-op 1 is `[has_anchor, has_finality, flags, budget_lo, budget_hi]`
(the same view/policy inputs as `op_verify_payment`, `bridge.bend:334-349`).

Stage wire for sub-op 3: `0 ++ reason` (refused), `1 ++ decision` (preflight),
`2 ++ paid(8)` (verified), `3 ++ paid(8) ++ served(1)` (settled). A caller can
therefore never mistake preflight for verified or verified for settled.

`verification`: `0` absent, `1` done, `2` failed. `wallet`: `0` absent,
`1` accepted, `2` rejected. `durable`: `0` absent, `1` save-failed, `2`
saved-new, `3` saved-settled (then `durable_txid` is 32 bytes, otherwise
empty). `broadcast`: `0` absent, `1` accepted, `2` rejected, `3` unavailable.
`profile`: `0` simple402, `1` p2pkh402.

## N36.3 Exact proposed patches (UNRUN; coordinator applies, builds and tests)

### a. `adapters/consumer/protocol.h`

```c
     OP_TX_FRAME = 30,
+    OP_HTTP402 = 31,
     OP_BRC43 = 32,
```

```c
 static inline int valid_op(uint8_t op) {
-    return op >= RAW && op <= OP_TX_FRAME;
+    return op >= RAW && op <= OP_HTTP402;
 }
```

```c
+    if (op == OP_HTTP402)
+        return code == BENDBSV_UNSUPPORTED || code == BENDBSV_INVALID_RECEIPT
+            || code == BENDBSV_UNTRUSTED_ANCHOR || code == BENDBSV_MISSING_DEPENDENCY
+            || code == BENDBSV_RESOURCE_LIMIT;
```
(insert before the final `return 0;` in `domain_status`, `protocol.h:138-225`;
`BENDBSV_OK`/`BENDBSV_BAD_ARGUMENT`/`BENDBSV_RESOURCE_LIMIT` are already
allowed by the leading generic clause.)

### b. `adapters/consumer/worker.c` `valid_count` (`:16-59`)

```c
+        case OP_HTTP402: return count >= 8 && count <= 19 + BENDBSV_MAX_HEADERS;
```
(8 = preflight minimum; 19 + headers = simple-verify maximum. Per-sub-op shape
is enforced in the bridge and returns `[1]`.)

### c. `adapters/consumer/bridge.bend`

Add the import near the protocol imports:

```bend
import ../../pkgs/protocols/http402.bend as Http402
```

Add the following definitions (complete text; helper names are new and do not
collide with existing bridge names):

```bend
# ---- OP 31: HTTP 402 decisions (Sweep 9 N36, bsv-h1wa.10) ----

def string_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}: []
    case SCon{Chr{h}, +t}: h <> string_bytes(t)

def byte_u32(+bs: +List<U32>) -> U32:
  match bs:
    case [b]: b
    case _: 255

def byte_bool(+bs: +List<U32>) -> Bool:
  match bs:
    case [b]: Bool.not(U32.is_eq(b, 0))
    case _: False{}

def http402_diag(+e: Common.Diagnostic) -> +List<U32>:
  match e:
    case Common.Invalid{_}: [9]
    case Common.Unsupported{_}: [7]
    case Common.MissingDependency{_}: [16]
    case Common.UntrustedAnchor{_}: [10]
    case Common.ResourceLimit{_}: [17]

def http402_verify_reply(r: Result<&2, &2, Common.Diagnostic, U64.U64>) -> +List<U32>:
  match r:
    case Done{paid}: ok_bytes(U64.to_le_bytes(paid))
    case Fail{e}: http402_diag(e)

def op_http402.simple_preflight(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [sats, server, beef, sender, nonce, time, vout]:
      +d = Http402.accepts_decision.keep(
        Http402.simple402_challenge_decision(Http402.Simple402Challenge{bytes_to_string(sats), bytes_to_string(server)}),
        Http402.simple402_paid_decision(Http402.Simple402Paid{bytes_to_string(beef), bytes_to_string(sender), bytes_to_string(nonce), bytes_to_string(time), bytes_to_string(vout)}))
      ok_bytes(string_bytes(d))
    case _: [1]

def op_http402.simple_verify(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case server_priv <> sender_pub <> sats <> server_hex <> beef <> sender_hex <> nonce <> time <> vout <> now <> merge <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> headers:
      match meta base anchor fee height mtp:
        case [has_anchor, has_finality, flags, budget_lo, budget_hi] Some{base_value} Some{anchor_value} Some{min_fee} Some{final_height} Some{final_mtp}:
          budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
          view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_value, anchor_value, anchor_id, headers)
          policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
          http402_verify_reply(Http402.verify_simple402_payment(
            server_priv, sender_pub,
            Http402.Simple402Challenge{bytes_to_string(sats), bytes_to_string(server_hex)},
            Http402.Simple402Paid{bytes_to_string(beef), bytes_to_string(sender_hex), bytes_to_string(nonce), bytes_to_string(time), bytes_to_string(vout)},
            U64.from_le_bytes(now), byte_bool(merge), view, policy))
        case _ _ _ _ _ _: [1]
    case _: [1]

def http402_submit(has_submit: +List<U32>, +url: +List<U32>) -> Maybe<&2, String>:
  match has_submit:
    case [1]: Some{bytes_to_string(url)}
    case _: None{}

def op_http402.p2pkh_verify(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [scheme, network, amount, asset, pay_to, max_timeout, chain, unit, invoice, script_hex, expires, kind, has_submit, submit_url, rawtx]:
      +extra = Http402.P2pkhExtra{bytes_to_string(chain), bytes_to_string(unit), bytes_to_string(invoice),
        bytes_to_string(script_hex), bytes_to_string(expires), bytes_to_string(kind), http402_submit(has_submit, submit_url)}
      http402_verify_reply(Http402.verify_p2pkh402_payment(
        Http402.P2pkhRequirements{bytes_to_string(scheme), bytes_to_string(network), bytes_to_string(amount),
          bytes_to_string(asset), bytes_to_string(pay_to), U64.from_le_bytes(max_timeout), extra},
        rawtx))
    case _: [1]

def http402_wallet(+tag: +List<U32>, +merge: +List<U32>) -> Maybe<Http402.Http402Wallet>:
  match tag:
    case [1]: Some{Http402.Http402WalletAccepted{byte_bool(merge)}}
    case [2]: Some{Http402.Http402WalletRejected{}}
    case _: None{}

def http402_durable(+tag: +List<U32>, +txid: +List<U32>) -> Maybe<Http402.Http402Durable>:
  match tag:
    case [1]: Some{Http402.Http402SaveFailed{}}
    case [2]: Some{Http402.Http402SavedNew{}}
    case [3]: Some{Http402.Http402SavedSettled{txid}}
    case _: None{}

def http402_broadcast(+tag: +List<U32>) -> Maybe<Http402.Http402Broadcast>:
  match tag:
    case [1]: Some{Http402.Http402BroadcastAccepted{}}
    case [2]: Some{Http402.Http402BroadcastRejected{}}
    case [3]: Some{Http402.Http402BroadcastUnavailable{}}
    case _: None{}

def http402_verification(+tag: +List<U32>, +paid: +List<U32>) -> Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>:
  match tag:
    case [1]: Some{Done{U64.from_le_bytes(paid)}}
    case [2]: Some{Fail{Common.Invalid{"http402 verification failed"}}}
    case _: None{}

def http402_flag_byte(b: Bool) -> U32:
  match b:
    case True{}: 1
    case False{}: 0

def http402_stage_wire(+s: Http402.Http402Stage) -> +List<U32>:
  match s:
    case Http402.Http402Refused{reason}: 0 <> string_bytes(reason)
    case Http402.Http402Preflight{decision}: 1 <> string_bytes(decision)
    case Http402.Http402Verified{paid}: 2 <> U64.to_le_bytes(paid)
    case Http402.Http402Settled{paid, served_from_record}:
      3 <> List.append(&2, U32, U64.to_le_bytes(paid), [http402_flag_byte(served_from_record)])

def http402_request(+method: +List<U32>, +url: +List<U32>, +body: +List<U32>) -> Http402.Http402RequestBytes:
  Http402.Http402RequestBytes{method, url, body}

def op_http402.settle.pick(+profile: +List<U32>, preflight: String,
    +orig: Http402.Http402RequestBytes, +paid_req: Http402.Http402RequestBytes,
    +now: U64.U64, +time: String, +expires: U64.U64, chain_present: Bool, offer_bound: Bool,
    +verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    +wallet: Maybe<Http402.Http402Wallet>, +durable: Maybe<Http402.Http402Durable>,
    +broadcast: Maybe<Http402.Http402Broadcast>) -> +List<U32>:
  match profile:
    case [1]:
      http402_stage_wire(Http402.p2pkh_settle_stage(preflight, offer_bound, orig, paid_req, now, expires, verification, broadcast, durable))
    case _:
      http402_stage_wire(Http402.simple402_settle_stage(preflight, orig, paid_req, chain_present, now, time, verification, wallet, durable))

def op_http402.settle(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [profile, preflight, om, ou, ob, pm, pu, pb, now, time, expires, chain, offer, verification, paid, wallet, merge, durable, durable_txid, broadcast]:
      op_http402.settle.pick(profile, bytes_to_string(preflight),
        http402_request(om, ou, ob), http402_request(pm, pu, pb),
        U64.from_le_bytes(now), bytes_to_string(time), U64.from_le_bytes(expires),
        byte_bool(chain), byte_bool(offer),
        http402_verification(verification, paid), http402_wallet(wallet, merge),
        http402_durable(durable, durable_txid), http402_broadcast(broadcast))
    case _: [1]

def op_http402.pick(sub: U32, +args: +List<+List<U32>>) -> +List<U32>:
  match sub:
    case 0: op_http402.simple_preflight(args)
    case 1: op_http402.simple_verify(args)
    case 2: op_http402.p2pkh_verify(args)
    case 3: op_http402.settle(args)
    case _: [7]

def op_http402(+args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case sub <> rest: op_http402.pick(byte_u32(sub), rest)
    case _: [1]
```

Dispatch patch (`bridge.bend:2212-2226`):

```bend
+def dispatch_op.tail(+op: U32, args: +List<+List<U32>>) -> +List<U32>:
+  match U32.is_eq(op, 31):
+    case True{}: op_http402(args)
+    case False{}: dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
+
 def dispatch_op.extra(+op: U32, args: +List<+List<U32>>, mainnet: Bool, inputs: Bool, source_outputs: Bool, payment: Bool) -> +List<U32>:
   match mainnet inputs source_outputs payment:
     ...
     case _ _ _ _:
-      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
+      dispatch_op.tail(op, args)
```

### d. `adapters/consumer/bendbsv.h` + `host.c`

Public declarations (append to `bendbsv.h`; each also gets a
`bendbsv_session_*` twin next to the existing session declarations):

```c
typedef struct {
    const uint8_t *sats; size_t sats_len;
    const uint8_t *server_hex; size_t server_hex_len;
    const uint8_t *beef_b64; size_t beef_b64_len;
    const uint8_t *sender_hex; size_t sender_hex_len;
    const uint8_t *nonce; size_t nonce_len;
    const uint8_t *time; size_t time_len;
    const uint8_t *vout; size_t vout_len;
} bendbsv_http402_simple_headers;

bendbsv_status bendbsv_http402_simple_preflight(const char *worker,
    const bendbsv_http402_simple_headers *headers,
    uint8_t *out, size_t out_cap, size_t *out_len);

typedef struct {
    const uint8_t *server_priv;             /* 32 bytes */
    const uint8_t *sender_pub; size_t sender_pub_len;
    bendbsv_http402_simple_headers headers;
    uint64_t now_ms;
    uint8_t is_merge;
} bendbsv_http402_simple_verify;

bendbsv_status bendbsv_http402_verify_simple(const char *worker,
    const bendbsv_http402_simple_verify *request, const bendbsv_spv_options *spv,
    uint64_t *paid_sats);

typedef struct {
    const uint8_t *scheme; size_t scheme_len;
    const uint8_t *network; size_t network_len;
    const uint8_t *amount; size_t amount_len;
    const uint8_t *asset; size_t asset_len;
    const uint8_t *pay_to; size_t pay_to_len;
    uint64_t max_timeout_seconds;
    const uint8_t *chain; size_t chain_len;
    const uint8_t *unit; size_t unit_len;
    const uint8_t *invoice_id; size_t invoice_id_len;
    const uint8_t *locking_script_hex; size_t locking_script_hex_len;
    const uint8_t *expires_at; size_t expires_at_len;
    const uint8_t *payload_format_kind; size_t payload_format_kind_len;
    const uint8_t *submit_url; size_t submit_url_len;   /* NULL = absent */
    const uint8_t *rawtx; size_t rawtx_len;
} bendbsv_http402_p2pkh_request;

bendbsv_status bendbsv_http402_verify_p2pkh(const char *worker,
    const bendbsv_http402_p2pkh_request *request, uint64_t *paid_sats);

typedef struct {
    uint8_t profile;                  /* 0 simple402, 1 p2pkh402 */
    const uint8_t *preflight; size_t preflight_len;
    const uint8_t *orig_method; size_t orig_method_len;
    const uint8_t *orig_url; size_t orig_url_len;
    const uint8_t *orig_body; size_t orig_body_len;
    const uint8_t *paid_method; size_t paid_method_len;
    const uint8_t *paid_url; size_t paid_url_len;
    const uint8_t *paid_body; size_t paid_body_len;
    uint64_t now_ms;
    const uint8_t *time_header; size_t time_header_len;  /* simple402 only */
    uint64_t expires_at_ms;                             /* p2pkh402 only */
    uint8_t chain_present, offer_bound;
    uint8_t verification;             /* 0 absent, 1 done, 2 failed */
    uint64_t paid_sats;
    uint8_t wallet;                   /* 0 absent, 1 accepted, 2 rejected */
    uint8_t wallet_is_merge;
    uint8_t durable;                  /* 0 absent, 1 save-failed, 2 saved-new, 3 saved-settled */
    const uint8_t *durable_txid;       /* 32 when durable == 3 */
    uint8_t broadcast;                /* 0 absent, 1 accepted, 2 rejected, 3 unavailable */
} bendbsv_http402_settle_request;

bendbsv_status bendbsv_http402_settle(const char *worker,
    const bendbsv_http402_settle_request *request,
    uint8_t *out, size_t out_cap, size_t *out_len);
```

`host.c` marshalling pattern, using the existing `execute_raw` /
`execute_result` and `impl_verify_payment` (`host.c:605-654`) as the template:

- preflight: `field fields[8] = {{sub0,1}, {sats,…}, …}`; `execute_raw(t, OP_HTTP402, fields, 8, (size_t)-1, out, cap, out_len)`.
- p2pkh verify: 16 fields; on success read 8-byte `paid_sats` through `execute_raw(..., 8, buf, 8, &got)`.
- settle: 15 fields; variable payload via `execute_raw(..., (size_t)-1, ...)`.
- simple verify: `bendbsv_spv_options` maps to the same chain fields as
  `impl_verify_spv` (`host.c` SPV marshalling), plus the 10 HTTP fields and
  `now_ms`/`is_merge`.

Validation rules per entrypoint: all pointers non-NULL when their length is
non-zero (`valid_buf`), `server_priv` exactly 32, `sender_pub` 33 (compressed),
`durable_txid` exactly 32 iff `durable == 3`, enum bytes in range, header count
≤ `BENDBSV_MAX_HEADERS`, and byte lengths ≤ `BENDBSV_MAX_DATA_BYTES` for
strings / `BENDBSV_MAX_RECEIPT_BYTES` for `rawtx`/BEEF.

### e. `adapters/consumer/consumer.mjs` + `consumer.d.ts`

```js
const OP_HTTP402 = 31;
```
(add after `OP_TX_FRAME = 30`, `consumer.mjs:77`; extend
`domainStatusAllowed` with the same status set as `protocol.h`.)

```js
const httpFields = (request) => {
  const keys = ['sats', 'serverHex', 'beefB64', 'senderHex', 'nonce', 'time', 'vout'];
  if (!request || typeof request !== 'object' || keys.some((k) => typeof request[k] !== 'string')) return null;
  return keys.map((k) => utf8Enc.encode(request[k]));
};

export function http402SimplePreflight(request) {
  const fields = httpFields(request);
  if (fields === null) return failed(1);
  const r = callBridge(OP_HTTP402, [Uint8Array.of(0), ...fields]);
  if (!r.ok) return r.res;
  const decision = decodeUtf8(r.payload);
  return decision === null ? runtimeFailed() : { status: 'ok', decision };
}

export function http402VerifySimple(request, spv) {
  /* validates serverPriv(32), senderPub(33), the seven header strings,
     nowMs bigint, isMerge boolean and the SpvOptions subset exactly as
     verifySpv does (consumer.mjs:304-327); builds meta
     [hasAnchor, hasFinality, flags, scriptWork & 0xffff, scriptWork >>> 16]
     and the chain fields in the N36.2 order. */
}

export function http402VerifyP2pkh(request) { /* 16 fields, returns {status:'ok', paidSats} */ }
export function http402Settle(request) { /* returns {status:'ok', stage:'refused'|'preflight'|'verified'|'settled', reason?, paidSats?, servedFromRecord?} */ }
```

`consumer.d.ts` declarations mirror the runtime types:

```ts
export type Http402Stage =
  | { status: 'ok'; stage: 'refused'; reason: string }
  | { status: 'ok'; stage: 'preflight'; decision: string }
  | { status: 'ok'; stage: 'verified'; paidSats: bigint }
  | { status: 'ok'; stage: 'settled'; paidSats: bigint; servedFromRecord: boolean };

export interface Http402SimpleHeaders { sats: string; serverHex: string; beefB64: string; senderHex: string; nonce: string; time: string; vout: string }
export interface Http402SimpleVerify { serverPriv: Uint8Array; senderPub: Uint8Array; headers: Http402SimpleHeaders; nowMs: bigint; isMerge: boolean }
export interface Http402P2pkhRequest { scheme: string; network: string; amount: string; asset: string; payTo: string; maxTimeoutSeconds: bigint; chain: string; unit: string; invoiceId: string; lockingScriptHex: string; expiresAt: string; payloadFormatKind: string; submitUrl?: string | null; rawtx: Uint8Array }
export interface Http402SettleRequest { profile: 'simple402' | 'p2pkh402'; preflight: string; requestBound: boolean; chainPresent: boolean; fresh: boolean; offerBound: boolean; expired: boolean; verification: 'absent' | 'done' | 'failed'; paidSats: bigint; wallet: 'absent' | 'accepted' | 'rejected'; walletIsMerge: boolean; durable: 'absent' | 'save-failed' | 'saved-new' | 'saved-settled'; durableTxid: Uint8Array; broadcast: 'absent' | 'accepted' | 'rejected' | 'unavailable' }

export declare function http402SimplePreflight(request: Http402SimpleHeaders): ConsumerResult<{ decision: string }>;
export declare function http402VerifySimple(request: Http402SimpleVerify, spv: SpvOptions): ConsumerResult<{ paidSats: bigint }>;
export declare function http402VerifyP2pkh(request: Http402P2pkhRequest): ConsumerResult<{ paidSats: bigint }>;
export declare function http402Settle(request: Http402SettleRequest): Http402Stage | ConsumerFailure;
```

### f. `adapters/consumer/capabilities.json` + README

- `modules.consumer.opcodes`: append `31`.
- `modules.consumer.brcs`: append `"BRC-120", "BRC-121", "BRC-166"`.
- `modules.consumer.c_symbols`: append the four public names above.
- `exports.c_symbol_count`: do **not** hand-increment. The field counts the
  generated ABI (138 now; the list has 68 names), so the coordinator's
  capabilities generator must recompute it after the build.
- `adapters/consumer/README.md` Raw Tx & SPV table: add a row
  `| **HTTP 402** | \`http402SimplePreflight\`, \`http402VerifySimple\`, \`http402VerifyP2pkh\`, \`http402Settle\` | \`bendbsv_http402_*\` | BRC-120 (shape only), BRC-121, BRC-166 |`.
- `adapters/consumer/CAPABILITIES.md`: note that BRC-120 is local shape
  evidence only and that settlement state is a host-supplied input.

## N36.4 Proposed C/JS tests

Prepared text (not run; the consumer artifact and workers do not exist here):

- `proposed-tests/gen_consumer_vectors.py` — reproducible generator. Reads
  only frozen oracle-derived inputs (H02/H03/H04 rows, the N35 stage vectors)
  and writes both the JSON and the C header below. It never reads Bend output.
- `proposed-tests/http402_consumer_vectors.json` — shared vectors: 7
  preflight rows, 7 BRC-166 base rows (overpay, exact, underpay, truncated,
  trailing, wrong destination, altered-script control) and the 30 stage rows.
- `proposed-tests/http402_consumer_vectors.h` — the same vectors as static C
  structs for the C lane.
- `proposed-tests/http402_consumer_js.mjs` — imports a built `consumer.mjs`
  and asserts per vector: preflight decision, verify paid sats, and settle
  stage/reason/paid/served. The retry/merge/failed-save rows are explicit:
  `n35-simple-failed-save-retry` and `n35-p2pkh-failed-save-retry` must not be
  `settled`; `n35-simple-replay-ismerge` must be `refused:replay`;
  `n35-p2pkh-settled-record-expired-reserves` must be
  `settled:2500:from-record`.
- `proposed-tests/http402_consumer_c.c` — the same vectors through
  `libbendbsv` (`bendbsv_http402_*`); the JS and C lanes are compared on the
  same bytes.

Run shape once the coordinator has built the consumer (not executed here):

```bash
node conformance/core-wave-9/http402/proposed-tests/http402_consumer_js.mjs <built consumer.mjs> conformance/core-wave-9/http402/proposed-tests/http402_consumer_vectors.json
cc -O2 -I adapters/consumer -I conformance/core-wave-9/http402/proposed-tests conformance/core-wave-9/http402/proposed-tests/http402_consumer_c.c -L <built libdir> -lbendbsv -o <tmp>/http402_consumer_c
<tmp>/http402_consumer_c <worker>
```

## N36.5 External custody and trust inputs (documented)

| Input | Owner | Why it is trusted / what it can and cannot prove |
|---|---|---|
| `server_priv` (BRC-121 recipient identity key) | Host custody | Never logged; only its derived pubkey is compared to `x-bsv-server`. Custody of the key is not proved by this module. |
| `x-bsv-server`, `x-bsv-sender` headers | Server / payer | Bound to the priv/pub actually used, but header authorship is not proven; spend authority is arbitrated by BEEF SPV and the network. |
| `now_ms` | Host clock | Deterministic input to the ±30 s window; the clock's authenticity is the host's. |
| `isMerge` | Host wallet | Replay/duplicate fact from `internalizeAction`; the module only enforces its consequence. |
| `ChainView`, `PackagePolicy`, `TrustedAnchor` | Host chain adapter | Authenticated chain snapshot and policy; a `NoAnchor` view fails as `UntrustedAnchor`. |
| `PAYMENT-SIGNATURE` `accepted` / `rawtx` | Payer | Parsed and summed arithmetically; signatures are not verified by the base BRC-166 path and broadcast/network arbitration decides validity (§9.3). |
| `PAYMENT-RESPONSE`, HTTP status/body | Origin adapter | Never emitted by Bend. |
| Durable invoice store (`saved-new`/`saved-settled`/`save-failed`) | Host store | Must be atomic (CAS/fsync); the pure stage treats the result as evidence, it cannot prove durability itself. |
| `expires_at_ms`, invoice secrets, `payTo` address | Origin | Parsed by the JSON adapter; per-invoice address freshness is an origin obligation (BRC-166 §5.4). |

## N36.6 Overlap with bsv-j64p.267 (reconcile, do not close)

`bsv-j64p.267` bundles BRC-0121-R011 (base64(time) suffix) and BRC-0166-R013
(detached-signature gate) with unrelated subrequirements: BRC-0221 wallet
secret stability, BRC-0162-R004 deploy at vout≠0, BRC-0255-R016
`members_issued`, BRC-0065-R006 negative `listActions` offsets
(`conformance/core-wave-8/S18-BEADS-AUDIT.md:322-333`). N34/N35 evidence
speaks to R011/R013 only. Proposed reconciliation: a cross-reference note on
both beads; **no closure** of bsv-j64p.267 and no claim over the four unrelated
subrequirements.

## N36.7 Remaining gap

- The proposed op, C API and tests are text only: the consumer build, worker
  wiring and Node/C execution are coordinator-owned and not run here.
- `library.bend` still does not expose `http402.bend`; if the v2 public API is
  the intended surface, a separate capability descriptor is needed.
- Settlement durability, HTTP status mapping and wallet broadcast remain host
  adapters by design.

