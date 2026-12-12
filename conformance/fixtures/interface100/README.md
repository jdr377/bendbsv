# Interface100 fixtures (bsv-plan-wallet-methods)

Retained BRC-100 method schema, validation and engine fixtures for
`pkgs/wallet/interface100.bend`, executed by `conformance/interface100_driver.mjs`
via `scripts/verify.ps1` step [9/9] (ESM artifact compiled fresh from the
bend-2.0.40 toolchain on every gate run).

- `fixtures.jsonl` contains the baseline validator lanes plus the generated engine lanes.
- `generate_interface100_fixtures.py` -- deterministic regeneration driver
- Coverage description and honest limits: `planning/evidence/interface100-coverage.md`

## Baseline lanes by group

| Group | Lanes | What is exercised |
|---|---|---|
| actions | 26 | createAction (valid input/output/BEEF/options, outpoint shape, unlockingScript XOR unlockingScriptLength consistency, dup/limit sendWith, response binding), signAction/abortAction (reference presence), listActions (limit bounds), internalizeAction (remittance cross-field rules, Atomic BEEF framing), result lanes (signable vs txid binding, false literals rejected) |
| outputs | 12 | listOutputs (basket 1..300 + "p " prefix rejection, limit 1..10000, newest-first offset sum), relinquishOutput, result lanes (U64 satoshi bound incl. exact 2.1e15 edge and 2.1e15+1 rejection) |
| crypto | 29 | getPublicKey (identityKey path vs derivation path, off-curve counterparty rejection), revealCounterparty/Specific (curve-checked pubkeys), encrypt/decrypt/createHmac/verifyHmac (keyID 1..800, HMAC exactly 32), createSignature/verifySignature (data XOR hashToDirectlySign/Verify, hash exactly 32, DER <= 72 bytes canonical), result lanes (off-curve pubkey, ISO timestamp, 32-byte HMAC) |
| certificates | 22 | acquireCertificate (direct vs issuance cross-field exclusivity, https-only certifierUrl, DER signature, keyring rules), listCertificates, proveCertificate (fieldsToReveal <= 100 unique, no dup), relinquishCertificate, discoverByIdentityKey/Attributes, error-object shape (RespError), result lanes |
| status | 17 | nullary methods (isAuthenticated/waitForAuthentication/getHeight/getNetwork/getVersion), getHeaderForHeight (height >= 1, header exactly 160 hex), result lanes (zero height rejected, version string grammar) |

Plus 5 cross-cutting lanes: `host_call` (all methods return RespUnsupported),
`capability_state` (all 28 methods report ValidationReady), `method_count`
(28), `call_code` (createAction=1, getVersion=28).

## Regeneration

```
python conformance/fixtures/interface100/generate_interface100_fixtures.py
python conformance/fixtures/interface100/generate_engine_fixtures.py
```

No randomness; pinned public keys and a verified canonical DER signature
(low-S) are embedded. The pins come from the script-engine corpus
(`conformance/fixtures/script-engine/pins.json`, `sig_forkid_all`, whose
trailing SIGHASH_ALL|FORKID byte is stripped here because DER has no trailing
byte).

## Validation behavior pinned by these fixtures

- Present-but-malformed optional fields reject (never silently defaulted).
- Domain values (counterparty points, WalletProtocol tuples) are re-validated
  at the record boundary even when the host constructs them directly.
- `fail:Invalid` is the only failure class asserted. `fail:Unsupported` does
  not exist on the request path (all requests validate or fail Invalid);
  `RespUnsupported` is exercised by the host lane.

## Honest limits

- `execute_engine` accepts a trusted per-call decision. `execute_with_policy`
  checks grants against validated arguments, including the actual signed draft.
  The driver runs these paths in the compiled Bend ESM artifact. The host
  authenticates the origin and persists results. Certificate proof generation
  and network operations remain unsupported by the pure dispatcher.
- The binary ABI codec is not implemented (see the coverage doc).
- Fixture values were produced by hand/pinned vectors, not by a fuzzer; the
  strictness direction is rejection, and every expected class was verified by
  running the actual artifact (see the coverage doc).
