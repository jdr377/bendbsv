# Wallet permission decision — requirements ledger

Bead: `bsv-plan-wallet-permissions` (Batch IX, main lane), repaired in place by
`bsv-plan-wallet-brc100-permissions` (Wave 2 continuation). Contract module:
`pkgs/wallet/permissions.bend` (method shapes from `pkgs/wallet/interface100.bend`;
types reused from `pkgs/protocols/permissions.bend` and `pkgs/protocols/modules.bend`;
exact local byte equality and registry lookup enforced in place).
Pinned BRCs: `ReferenceRepos/BRCs` @ `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.
Fixture suite: `conformance/fixtures/wallet-permissions/contract_fixtures.jsonl` (31 lanes:
17 original + 14 originator-binding, multi-token extension, registry, and cumulative DSAP
allowance lanes; runner `conformance/wallet_permissions_contract_runner.bend`) — runs
under the interpreter backend in `scripts/verify.ps1` (`wallet-permissions contract`).
Native emission deterministically stack-overflows for this module on this host; never relabeled.

**Coverage statement.** Exact coverage for BRC-43 (security levels), BRC-73 (grouped permission
shape), BRC-98/99/111/123 (extension namespaces; only the basket registry is pinned), BRC-116
(grants, revocation), BRC-112 extensions on the operation side are out of scope here. **Contract
coverage is not whole-BRC or whole-access-control conformance.** Normative statements below are
assigned to exactly one of: **IMPLEMENTED** / **DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## BRC-43 — Security levels

| Clause | Assignment | Notes |
|---|---|---|
| Level 0 protocols are open (no perm check) | IMPLEMENTED | `wp-level0-open` → `authorized:security-level-0`. |
| Level 1 protocols: app-scoped, any counterparty | IMPLEMENTED | `wp-level1-grant`, `wp-level1-no-grant`. |
| Level 2 protocols: counterparty-specific | IMPLEMENTED | `wp-level2-counterparty-match-grant`, `wp-counterparty-mismatch` (CpSelf grant vs CpKey request refused). |
| Only levels 0, 1, 2 are accepted | IMPLEMENTED | Any other `protocol_id.level` → `denied:unsupported security level`. |
| Expiry of permission grants (re-authorization) | IMPLEMENTED | Grants carry `Nat` expiry; expired grant fails `token_live`. |

## BRC-116 — Group permissions / grant state

| Clause | Assignment | Notes |
|---|---|---|
| Allow/deny from canonical state (unspent, valid) | IMPLEMENTED (contract) | Grants supplied as input records; validity is tested (unexpired, unrevoked, originator match, scope). |
| Revocation MUST invalidate immediately | IMPLEMENTED | `wp-grant-revoked`: otherwise-perfect grant with `revoked=True` is refused; `PermitPromptRequired`. |
| `BRC CLAUSE`: Grant & approval-event binding to originator (`ReferenceRepos/BRCs/wallet/0116.md` @ `99ee33ea` §3.1 lines 66–67; MUST) | IMPLEMENTED + PROVED | Token originator and `ApprovalEvent.originator` must byte-equal (exact, non-prefix) the request originator. Quantified proofs: `bsv_plan_wallet_brc100_permissions_wrong_originator_event_ignored`, `bsv_plan_wallet_brc100_permissions_decide_ignores_other_originator_events`. Fixtures: `wp-origin-mismatch`, `wp-approval-event-origin-mismatch`, `wp-approval-event-deny-origin-mismatch`, `wp-originator-prefix-no-impersonation`. |
| `BRC CLAUSE`: Cumulative DSAP monthly spending allowance (`ReferenceRepos/BRCs/wallet/0116.md` @ `99ee33ea` §4.2 lines 542, 553; MUST) | IMPLEMENTED + PROVED | `SpendingToken{authorized}` checks `prior_spent + requested <= authorized` in checked `U64` (overflow fails closed); `apply_wallet_perm` appends authorized `SpendOp` amounts to `spent_ledger` per originator and preserves ledger on non-authorized decisions. Quantified proofs: `bsv_plan_wallet_brc100_permissions_decide_ignores_other_originator_spend`, `bsv_plan_wallet_brc100_permissions_spending_{prior_overflow,add_overflow,over_limit}_rejected`, `bsv_plan_wallet_brc100_permissions_apply_*`. Fixtures: `wp-dsap-cumulative-sequence`, `wp-dsap-other-originator-spend-isolated`, `wp-dsap-cumulative-overflow-reject`. |
| Level-2 counterparty binding per app+counterparty | IMPLEMENTED | `cp_gate_lvl2`: level-2 grant counterparty must `counterparty_eq` (exact bytes) the request counterparty. |
| Prompt events vs approval events are distinct | IMPLEMENTED | `PermitPromptRequired` is a request, never an authorization; `ApprovalEvent{originator, approved, op, nonce}` is the originator-bound authenticated response; `wp-approval-event-approve/deny` and `wp-approval-event-origin-mismatch` pin both. |
| PACT / counterparty trust evaluation | DEPENDENCY | Decision reuses BRC-116 types but does not evaluate PACT families; `bsv-plan-cat-permissions` owns that boundary. |
| Renewal flag/semantics (re-request after expiry) | GAP / AMBIGUITY | Renewal is a host prompt policy; this boundary treats every non-matching request as `prompt-required` identically. |
| On-chain token retrieval / cache invalidation | ADAPTER | Typed port unavailable by default (`prompt_settle_availability()` style ports); host supplies records. |
| `manifest.json` fetch + grouped manifest UI | ADAPTER | No UI/network here; grouped-manifest semantics remain with `bsv-plan-cat-permissions`. |

## BRC-73 / BRC-98 / BRC-99 / BRC-123 — extensions and registries

| Clause | Assignment | Notes |
|---|---|---|
| `metanet.groupPermissions` declaration shape | DEPENDENCY | Declaration shape lives with `bsv-plan-cat-permissions` (manifest handling); this boundary consumes the grant outcomes. |
| `BRC CLAUSE`: Basket extension `p <scheme> <payload>` preserves multi-token names and must name a registered scheme (`ReferenceRepos/BRCs/wallet/0099.md` @ `99ee33ea` lines 15, 22, 47–49; BRC-123 §3.1/§4; MUST) | IMPLEMENTED | Parsed with `Modulos.parse_basket_id` (`[a-z0-9]{2,30}` + space + non-empty payload, preserving spaces in payload); exact `registry_lookup_exact` in `BasketScheme{}`; `ReservedScheme` (`app`), prefix collisions (`colorx`), missing payloads (`p color`), and unknown schemes fail closed. Fixtures: `wp-basket-multi-token-registered-grant`, `wp-basket-multi-token-registered-no-grant`, `wp-basket-missing-payload-reject`, `wp-basket-reserved-app-reject`, `wp-basket-prefix-collision-reject`, `wp-basket-unknown-scheme`. |
| `BRC CLAUSE`: Protocol extension `p <scheme> <payload>` preserves multi-token names and consults supplied registry (`ReferenceRepos/BRCs/wallet/0098.md` @ `99ee33ea` lines 15, 22, 48–50; MUST) | IMPLEMENTED | Parsed with `Modulos.parse_protocol_id` (`[a-z0-9]{1,30}` + space + non-empty payload) and looked up via exact `registry_lookup_exact` in `ProtocolScheme{}` (namespace-isolated from `BasketScheme{}`). Unregistered `p ` protocols are rejected regardless of security level (including level 0). Fixtures: `wp-protocol-unknown-extension`, `wp-protocol-unregistered-wellformed-reject`, `wp-protocol-registered-multi-token-grant`, `wp-protocol-cross-namespace-reject`. |
| Unknown extension modules/schemes cannot authorize | IMPLEMENTED + PROVED | `bsv_plan_wallet_brc100_permissions_unknown_extension_always_rejected` proves `PermitUnknownExtension` precedes level-0, approval events, and grants. |
| Label extension `p <module> …` | ADAPTER / GAP | Labels are handled by the labels family (`bsv-plan-cat-labels`, `bsv-plan-cat-asset-permissions`); not duplicated here. |

## Method↔scope binding (interface100.bend)

| Clause | Assignment | Notes |
|---|---|---|
| Each method family binds exactly one permission scope | IMPLEMENTED | Crypto methods→CryptoOp, actions→SpendOp, ListOutputs/RelinquishOutput→BasketOp, certificate methods→CertificateOp, status methods→StatusOp (open). |
| Cross-family pairing rejected | IMPLEMENTED | `wp-method-op-mismatch` → `denied:method/op mismatch`. |
| Status methods carry no permission | IMPLEMENTED | `wp-status-no-grant` → `authorized:status-method` (open, independent of grants). |

## Laws

Existing closed vectors (updated in place for `WalletPermitInput.spent_ledger` and
originator-bound `ApprovalEvent`; `bsv_plan_wallet_permissions_approval_event_grant`
corrected per `LEGACY-LAW-SCOPE.md §4`):
`bsv_plan_wallet_permissions_level0_open`, `bsv_plan_wallet_permissions_unknown_basket_scheme_reject`,
`bsv_plan_wallet_permissions_origin_mismatch_reject`, `bsv_plan_wallet_permissions_revoked_grant_reject`,
`bsv_plan_wallet_permissions_approval_event_grant`, `bsv_plan_wallet_permissions_spend_over_grant_reject`,
`bsv_plan_wallet_permissions_method_op_mismatch_reject`.

Quantified originator-binding, DSAP allowance-accounting, extension-enforcement, and
multi-token grammar laws (`bsv-plan-wallet-brc100-permissions`, prefix `bsv_plan_wallet_brc100_permissions_`):
- Originator binding: `bsv_plan_wallet_brc100_permissions_wrong_originator_event_ignored`, `bsv_plan_wallet_brc100_permissions_decide_ignores_other_originator_events` (and induction lemmas)
- DSAP spend ledger isolation & accounting: `bsv_plan_wallet_brc100_permissions_ledger_ignores_other_originators`, `bsv_plan_wallet_brc100_permissions_decide_ignores_other_originator_spend`, `bsv_plan_wallet_brc100_permissions_spending_{prior_overflow,add_overflow,over_limit}_rejected`, `bsv_plan_wallet_brc100_permissions_apply_{denied,prompt,unknown_ext}_preserves_ledger`, `bsv_plan_wallet_brc100_permissions_apply_authorized_spend_records_entry`
- Extension registry precedence & multi-token boundaries: `bsv_plan_wallet_brc100_permissions_unknown_extension_always_rejected` plus 9 exact grammar/registry/prefix boundary laws.

## Remaining assumptions (explicit)

1. Grants are supplied post-lookup canonical state; cache coherence is the host's duty.
2. Approval events are authenticated by the host (e.g. `bsv-plan-wallet-methods` verifier); this boundary never derives one.
3. The SpendingToken authorization compare is `U64` wordwise; no satoshi-to-Nat conversion anywhere.
4. Basket registry is supplied (the pinned BRC-123 §4 registry is what the lanes test); a
   different registry yields different outcomes — by design.
5. Level-0 protocols skip grant checks entirely; a request with an ill-formed scheme prefix still fails the extension check first.
6. `wp-method-op-mismatch` covers the whole family table; the table is this module's documented choice — BRC-100 does not pin per-method permission mapping (recorded as AMBIGUITY, resolution: bind families).
