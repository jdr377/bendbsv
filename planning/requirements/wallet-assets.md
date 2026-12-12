# Wallet asset profiles — requirements ledger

The contract runner exercises the registered profile table, descriptor
and limit boundaries. The compiled boundary cases run the transaction and
receipt checks. Both consumer packages run the fixed-deploy transfer cases.

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-207 (1Color Wallet Module), BRC-209 (BRC-209 minimal-resource profile),
BRC-213 (Native UTXO-Chain Coins) and BRC-214 (Wallet asset profiles).
**Contract coverage is not whole-BRC conformance.** Every normative statement
below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/wallet_assets.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-214 — Wallet asset profiles (closed table)

| Clause | Assignment | Notes |
|---|---|---|
| §2 registered profile set `bsv`, `coin:ltc`, `coin:bch`, `coin:btc`, `coin:doge`, `1sat`, `bntft`, `bntnft`, `iptft`, `iptnft` | IMPLEMENTED | `parse_profile` matches bytes exactly over the closed ASCII set; `ProfileUnknown{}` otherwise; lanes `wa-profile-1sat-ok`..; law `bsv_plan_cat_wallet_assets_unknown_profile_reject`. |
| §1 profile fields (`id`, `spending scope`, BNT flag) | IMPLEMENTED | `CapabilityFields{id, scope, bnt}`; coherence with the registered table checked fieldwise (`capability_claims_match`); lanes `wa-capability-bnt-mismatch`, `wa-capability-scope-mismatch`. |
| §3 only coin profiles share the `payment` budget | IMPLEMENTED | `profile_scope`; `law bsv_plan_cat_wallet_assets_profile_1sat_ok` pins the per-action side. |
| BNT flag on `bntft`/`bntnft` | IMPLEMENTED | `profile_is_bnt`; mismatches rejected. |
| `listAssetProfiles` (read method) | ADAPTER | Read method is a host call; no listing implemented. |
| Custody/authenticity/move/view details per profile | DEPENDENCY / GAP | These are process commitments of the module; this boundary checks identity+coherence only, never whole-process validity. |
| Unregistered/unknown profiles are not valid asset profiles | IMPLEMENTED | Fail-closed; lane pins rejection. |
| Basket scope semantics (`per-action`) | DEPENDENCY | Per-action enforcement of spends is the BRC-144/BRC-165 schemes' job; recorded, not duplicated. |
| Marketplace/order semantics (BRC-254) | GAP | Not in scope of this bead. |

## BRC-209 minimal resource declaration and budgets

`validate_receipt_evidence` counts UTF-8 bytes before decoding a declaration.
It enforces 16 MiB for a supported minimal receipt and the aggregate of all
color receipts. Other receipts keep the 1000-byte ceiling. Appendix A.3
contains 1665 bytes. `decide_resource` checks lower-hex transaction bytes,
the deployment hash, output-zero role and the canonical singleton requirement
with version 1 and null params. See [supported shapes and host obligations](../evidence/brc-wallet-baselines.md).

## BRC-213 — Native UTXO-Chain Coins

| Clause | Assignment | Notes |
|---|---|---|
| Coin profile bindings `coin:ltc|bch|btc|doge` exist and are `payment` scope | IMPLEMENTED | All four profiles registered with `ScopePayment{}`; `wa-profile-coin-ltc-ok` lane pin. |
| Burial depth `D` per chain (6/6/3/20) | ADAPTER | Header-chain burial proofs are the host's job (`overlay_evidence_availability()` reports Unavailable here). |
| Receiving record identity binding (`coin:<chain>`) | DEPENDENCY | The signed receiving record flows through the identity lane; not rechecked here. |
| Coin key derivation (BRC-42) | DEPENDENCY | Derivation is the wallet backend's duty. |
| Base unit decimals (8) and bnt flag (false) | IMPLEMENTED (informational) | BNT flag pinned false for all coin profiles. |
| Dust/limits/payments compose with profile binding | ADAPTER | Out of this boundary's scope; recorded. |

## BRC-207 fixed deploy wallet projection

[The Bend module](../../pkgs/wallet/color207.bend) handles the reserved ISSUE
invoice, exact value basket, deploy custody and a single ordinary partial transfer.
The [consumer evidence](../evidence/brc-wallet-baselines.md) separates trusted
host inputs, supported Appendix A examples and outstanding profiles.

## Closed law scope

`bsv_plan_cat_wallet_assets_profile_1sat_ok` and
`bsv_plan_cat_wallet_assets_unknown_profile_reject` check the named table inputs.
`bsv_plan_cat_wallet_assets_209_declaration_ok` checks the singleton descriptor.
`bsv_plan_cat_wallet_assets_209_at_limit` and
`bsv_plan_cat_wallet_assets_209_over_limit_reject` check the two sides of
the 16 MiB budget. Declaration hashing and aggregate processing have compiled fixtures.

## Remaining assumptions (explicit)

1. The registered table (BRC-214 §2) is constant; unknown/unregistered profiles fail closed.
2. Profile fields are claims about registration, not verified facts about the running wallet (e.g. a `coin:ltc` entry never proves the wallet holds a Litecoin key); evidence is runtime state, not this module.
3. Strict JSON projection, subject and basket binding, and custody are host obligations for the BRC-209 declaration gate.
4. A declaration check establishes byte identity only. It cannot establish supply, ancestry, chain membership or admission.

## Wallet input evidence

[Compiled boundary checks](../../conformance/fixtures/wallet-assets/byte_boundaries.mjs)
exercise Appendix A.3, mutated declarations with recomputed hashes, cumulative
budgets and exact UTF-8 limits. BRC-214 retains its non-byte negative control.
