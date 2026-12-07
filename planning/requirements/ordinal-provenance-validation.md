# Pure ordinal provenance validator coverage (Batch XIV)

This ledger describes ordinal_validate.bend. The first table records the
historical Batch XIV boundary before the checked runtime. The earlier catalog ledger is
[ordinal-provenance.md](ordinal-provenance.md).

| Pinned clause | Checked behavior and evidence | Open obligation |
|---|---|---|
| BRC-159, Specification: Outpoints, Token and Origin | origin_valid checks 32-element txid shape. Laws origin_ok/reject. | No satoshi-flow computation from ordered amounts. The singleton outpoint-index presence check imposes no constraint, and the offset is unused. |
| BRC-160, Specification: Envelope format and Valid 1Sat inscription | envelope_valid checks nonempty content type, content and signature fields. Laws envelope_ok/reject. | No byte parser or exact envelope grammar validation. |
| BRC-217, Scope and conformance and Message signatures and identity binding | issuer_auth_valid checks presence, 32-element content hash and a caller Boolean. provenance_valid conjoins three validators. Laws issuer_ok/reject and provenance_ok/reject. | No exact content/signature binding or authenticated issuer verdict. Ancestry is unavailable. The fields lack full byte-domain validation. Separate parsed, proven and authenticated outcomes remain open. |

BRC revision: 99ee33ea5980313a5c2b01a02a1e42569d981fd6.
The names above identify the historical Batch XIV fixture laws in the
[combined gate record](../evidence/batch-xiv-gate-combined-2026-11-23.md).
The [per-law ledger](../LEGACY-LAW-SCOPE.md) records their retirement and
links the checked outcomes used today.

## Wave 2 checked runtime (base a712f26)

| Acceptance item | Pinned clause | Bend entry point | Expected test | Status |
|---|---|---|---|---|
| Normalize a supplied outpoint | BRC-159, Outpoints | `outpoint_from_string` / `outpoint_text_eq` | `op-outpoint-text-underscore-ok`, `op-outpoint-text-dot-ok`, `op-outpoint-text-vout-overflow` | The retained closed laws pin equal normalized txid and vout for the two forms and reject overflow. |
| Locate a physical satoshi by ordered amounts | BRC-159, Sat ordering and transfer | `satoshi_forward_hop_checked` | `interval-*` | Checked U64 totals and half-open intervals. Rejects an invalid input index, out-of-range offset, overspend or overflow. |
| Follow one-satoshi outpoints on a supplied path | BRC-159, Token / Origin / Sat ordering and transfer | `trace_ordinal` | `path-transfer`, `path-chain-end`, `path-burn`, `path-wrong-prevout` | Binds each selected input to the supplied previous outpoint and resolves its source amount. Checks exact output index and offset for transfer and valid larger-output termination, payment as fee, and wrong-prevout rejection. Separate `interval-output-exceeds-input` covers invalid overspend. |
| Parse the inscription envelope | BRC-160, Envelope format | `Inscriptions.envelope_check` | `envelope-body-91`, `envelope-body-300` | Reuses the shared Script parser. Retains the content, parent and opaque fields. |
| Check one-satoshi mint and same-transaction parent spend | BRC-160, Valid 1Sat inscription / Parent | `verify_inscribed_output` | `auth-body-91`, `auth-body-300`, `parent-outpoint-missing` | Binds the author and parsed envelope to the selected mint output and checks the exact parent prevout when present. |
| Authenticate the issuer | BRC-217, §4–5 | `Inscriptions.verify_author`, invoked by `issuer_check` and `verify_inscribed_output` | `auth-brc217-case-a`, `auth-brc217-case-b`, `wrong-signed-range`, `wrong-author`, `changed-content` and the three scalar-boundary lanes | Checks the compact signature and binds the recovered SEC key to the pushed Base58Check address over the exact BSM signed range. |

The physical placement routine accepts offsets within any nonzero input. The
1Sat path follows only 1→1 spends. The caller supplies the initial outpoint
and externally validated transaction and prevout views. Independently
discovering the origin by a backward search is an open BRC-159 obligation.
Chain inclusion, Script validity and identity certificates require their
own validation.

The legacy `issuer_check_with_backend` always rejects. The distinct
`bsv_plan_ordinals_inscriptions_real_legacy_issuer_never_approves` law pins
that veto. The checked entry points supply the runtime evidence above.

Wave 2 fixtures live in
[`runtime_fixtures.jsonl`](../../conformance/fixtures/ordinal-provenance/runtime_fixtures.jsonl).
Regenerate them with
`python3 conformance/fixtures/ordinal-provenance/generate_contract_fixtures.py --runtime ReferenceRepos/BRCs/tokens/0217.md`
using `python-ecdsa` 0.19.2. The `bsv_plan_ordinals_inscriptions_real_*` laws
cover three scalar bounds, exact output placement, invalid index and offset,
overflow, fee burn, the legacy issuer veto and an empty body.

The historical Wave 2 native run passed all 24 lanes on Bend 2.0.40,
with a 46.87 s compile and a 2.77 s run. The law apply bead reran the
three retained suites and the exact-expectation controls.
[Current execution](../evidence/2026-11-28-law-apply-protocols-b.md) The retained gate runs it as `ordinal runtime`.
All 171 package type checks and the retained inscription (20/20) and
ordinal-provenance (32/32) interpreter suites passed.

The pinned TypeScript SDK at `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`
was also run against the seven matching script inputs through
`BSM.magicHash`, `Signature.fromCompact`, `Signature.RecoverPublicKey` and
`BSM.verify`. It agrees on the two published positives, three address
mismatches and two independently signed longer envelopes. The TypeScript
check applies the header's compression bit to SEC serialization before
HASH160/Base58Check address encoding. The BRC and independent fixture
generator supply the expectations.
