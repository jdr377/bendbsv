# Wave 6 Track H — HTTP payment contracts (bsv-h1wa.10)

Base: `6b079ca77ad23d04415e5ced692ed78838dfd54a` (branch `w6-h`).
Pinned texts read read-only from `E:\bendbsv\ReferenceRepos\BRCs\payments\`
(worktree has no `ReferenceRepos/`); SHA-256 verified against
`planning/brc-coverage.json`: 0120 `fd8b7e00…`, 0121 `da3ef884…`, 0166 `3f575c28…`.

## Clause → symbol → caller → test trace (baseline)

| Clause | Bend symbol (baseline) | Caller | Finding |
|---|---|---|---|
| BRC-121 §3 steps 4–5, §5 step 4: suffix = base64(time), invoice `2-3241645161d8-<nonce> <base64(time)>` | `verify_simple402_payment.vout_hi` (`http402.bend:801-806`) passes raw `time` to `PrivRem.derive_brc29_payment_pubkey` | `conformance/payments_swaps_real_runner.bend:137` | **Bug (H01):** no `b64_encode` in path; fixture generator derives with raw `'1700000000'` |
| BRC-121 §1/§2 headers `x-bsv-server`, `x-bsv-sender` (compressed hex) | `verify_simple402_payment` gate (`:829`) checks shapes only (`is_identity_key_hex`, `hash32_ok`, `sec_compressed_ok`) | same runner | **Bug (H02):** server_priv↔server hex and sender_pub↔sender hex never bound |
| BRC-121 §5 step 2 freshness ±30 s | `simple402_paid_decision.time` decimal-only; verifier has no clock input | — | **Gap (H04):** stale/future replay not rejectable in pure Bend |
| BRC-121 §5 step 5 `isMerge` replay | no input | wallet adapter | **Gap (H04):** duplicate handling not representable |
| BRC-121 §5 steps 3–7 decode/SPV/internalize | `PrivRem.verify_atomic_p2pkh_output` → `SpvPackage.verify_atomic_spv` (reused, not reimplemented) | runner | SPV core real; errors collapse to one `Invalid` (H04 distinction added in fix) |
| BRC-166 §5.5 base payload `{lockingScriptHex, rawtx}`; §5.6 steps 1–8 | shape `p2pkh_payment_decision` + `tx_paid_sum` (wire-faithful); real verifier `verify_p2pkh402_signed_payment` (`:880`) demands off-wire `payer_pub` + DER over sha256d(rawtx) | runner `:150` | **Bug (H03):** presented as the real verifier, it rejects spec-conforming base payloads; the §9.1 signed receipt is an *optional origin* extension, not this payer sig |
| BRC-166 §5.6 step 6 sum ≥ amount, overpay accepted | `sum_matching_outputs` + checked U64 (real) | both | Correct core, retained |
| BRC-120 §3/§5 full frozen x402 v1.0; MUST NOT claim compliance from reduced profile | opaque strings + caller-supplied `EvidenceVerified` echo in `x402_settlement_decision` | shape lanes | **Classification (H05):** local shape evidence only, no x402 payment verification exists in-tree |

Overlapping parent `bsv-j64p.267` (read-only): its description bundles this
track's BRC-0121-R011 suffix and BRC-0166-R013 signature items with unrelated
children (BRC-0221 wallet secret, BRC-0162 deploy vout, BRC-0255 members_issued,
BRC-0065 negative offsets). Those are **not** closed or touched here.

## Frozen fixtures

`generate_fixtures.py` (stdlib Python oracle: secp256k1, BRC-42/29 for-self,
Atomic BEEF PoW package, legacy SIGHASH_ALL signed 166 rawtxs) writes
`W6-H01.jsonl` (suffix) … `W6-H06.jsonl` (transcripts), 53 lanes.
Runner: `http402_wave6_runner.bend`; driver: `driver.mjs` (thin adapter).

- H01 raw bytes of the decimal time string are base64-encoded by the verifier
  (`simple402_time_suffix`); lanes separate raw / canonical-padded / unpadded /
  double-encoded / altered-time derivations, all with internally valid txs.
- H02 one-dimension mutants (sender/server keys+headers, sats, vout, recipient
  tx; 166 amount/script/invoice/scheme/network/kind) with permitted neighbours.
- H03 base 166 payloads pass with no detached-signature inputs; the optional
  local signed profile is a separate entry point, altered/empty sig refuses.
- H04 malformed package vs untrusted anchor vs wrong payment vs stale/replay
  are distinguished by diagnostic kind+message.
- H05 x402 lanes append `:local-shape-only-not-acceptance`; even a
  caller-asserted verified tag is labelled shape echo, never acceptance.
- H06 offline transcripts per profile with wrong-recipient negative controls
  and a fresh key set.

## RED evidence on base `6b079ca` (before fix)

Existing retained runner, filtered to its http402 lanes: all PASS — including
`http402-simple-valid`, whose generator derives with the **raw** time suffix
(pre-fix convention), and `http402-p2pkh-valid`, which supplies the invented
detached signature. The same runner with oracle-correct inputs:

```
FAIL baseline-spec-conforming-b64time expected ok:000004b0, got err:Invalid   (exit 1)
FAIL baseline-p166-base-nosig        expected ok:000009c4, got err:Invalid   (exit 1)
```

The new Wave-6 runner also fails to compile on base
(`Http402.simple402_time_suffix` undefined), as expected before the fix.

Commands (from repo root):

```sh
python scripts/conformance.py --prepare-artifact conformance/payments_swaps_real_runner.bend
node conformance/payments_swaps_real_driver.mjs <artifact> .scratch/w6h/baseline-http402.jsonl
python scripts/conformance.py --prepare-artifact conformance/core-wave-6/H/http402_wave6_runner.bend
python -B conformance/core-wave-6/H/generate_fixtures.py
```

## After-fix record

Fix in `pkgs/protocols/http402.bend` (in place, no parallel wrappers):
`simple402_time_suffix` (canonical base64 of ascii time), server/sender key
binding via `Brc43Contract.pub_from_scalars`, `simple402_time_fresh` ±30 s
against host `now_ms`, host `isMerge` refusal, SPV error classification
(`UntrustedAnchor` vs malformed package vs wrong payment, single reviewed
`SpvPackage.verify_atomic_spv` call + `PrivRem` output matching), new base
`verify_p2pkh402_payment` (exact parse + checked sum, incl. zero-to-script
vs partial-underpay messages); `verify_p2pkh402_signed_payment` refactored
to compose base + optional local DER profile (`.gate` False behaviour kept
for the existing quantified law). Retained caller
`conformance/payments_swaps_real_runner.bend` updated (now_ms = header time,
is_merge=false) and its generator now derives with base64(time).

Commands and outcomes (bounded harness defaults, serialized):

```sh
python scripts/run_bounded.py -- bend pkgs/protocols/http402.bend --check-only            # ALL PROOFS CHECK
python scripts/run_bounded.py -- bend conformance/payments_swaps_real_runner.bend --check-only  # ALL PROOFS CHECK
python scripts/run_bounded.py -- bend conformance/core-wave-6/H/http402_wave6_runner.bend --check-only  # ALL PROOFS CHECK
python scripts/conformance.py --prepare-artifact conformance/core-wave-6/H/http402_wave6_runner.bend
node conformance/core-wave-6/H/driver.mjs <artifact> conformance/core-wave-6/H/W6-H01.jsonl  # 12 PASS RESULT ok
node conformance/core-wave-6/H/driver.mjs <artifact> conformance/core-wave-6/H/W6-H02.jsonl  # 14 PASS RESULT ok
node conformance/core-wave-6/H/driver.mjs <artifact> conformance/core-wave-6/H/W6-H03.jsonl  # 7 PASS RESULT ok
node conformance/core-wave-6/H/driver.mjs <artifact> conformance/core-wave-6/H/W6-H04.jsonl  # 10 PASS RESULT ok
node conformance/core-wave-6/H/driver.mjs <artifact> conformance/core-wave-6/H/W6-H05.jsonl  # 5 PASS RESULT ok
node conformance/core-wave-6/H/driver.mjs <artifact> conformance/core-wave-6/H/W6-H06.jsonl  # 5 PASS RESULT ok
node conformance/payments_swaps_real_driver.mjs <artifact2> conformance/fixtures/payments-swaps-real/fixtures.jsonl  # 40 PASS
```

Altered-expectation control: tampering `h01-simple-valid-b64time` to
`ok:deadbeef` in a scratch copy yields `FAIL … got ok:000004b0`, exit 1.

`python3 scripts/proof_groups.py --check-prefix bsv_plan_cat_http402_
--check-prefix bsv_plan_proto_pay_swaps_http402_` was attempted twice after
the fix; both times it stopped before running with
`FAILED: no VM proof slots free (cap 4; another proof worker holds them)`
(exit 3) because parallel track workers held the machine-wide slots — no
law in these namespaces changed statement, and `.gate` False behaviour was
preserved. Integrator must rerun on the merge revision.

Remaining gaps: HTTP transport/JSON, wallet internalize+broadcast and the
authenticity of host `now_ms`/`isMerge`/ChainView remain adapter duties;
BRC-166 invoice lifecycle/idempotency/expiry/broadcast taxonomy and the
§9.1 origin signed receipt remain host-side; BRC-120 frozen verification
remains absent (shape only). Proposed law/doc updates for the integrator:
`proposed-laws.txt`, `proposed-docs.md` in this directory.
