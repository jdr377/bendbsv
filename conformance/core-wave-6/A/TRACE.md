# Wave-6 Track A trace (bsv-j64p.265, base 6b079ca)

Every clause traced to a reachable pure Bend symbol, its caller, and the
test exercising it, before any code change. Sibling wallet base c14247e
(worktree E:\bendbsv-w6a-wallet, branch w6-a-wallet).

## A01 · BRC-0116-R038 implicit permission

| Clause | Bend symbol / caller | Existing test | Finding on base |
|---|---|---|---|
| Permissions never implicitly granted (0116 SS9.2) | Bend: `WP.decide_wallet_perm`/`decide_request` (pkgs/wallet/permissions.bend:1002,1081) via `Interface100.policy_decision` (interface100.bend:5275) in `execute_with_policy`; `WP.respect_seek` (permissions.bend:1036) for no-seek | wallet_permissions_contract_runner; interface100 fixtures engine-policy-* | Bend SATISFIED: no event+no grant -> PromptRequired; seek=false -> Denied (a01-absent/no-seek PASS on base). |
| Same, JS host | sibling `WalletRuntime` constructor (wallet_runtime.mjs:368) defaults `approval ?? { authorize: () => 'authorized' }`; `_requireApproval` (:472) trusts it; recipes pass `createApprovalPolicy` | sibling tests construct WalletRuntime without approval in many places | RED: absent provider authorizes a protected op (test_wave6_approval.mjs FAIL x2); provider throw leaks raw Error instead of permission-denied. |

Decision in Bend, authenticated event source in host: Bend consumes
ApprovalEvent records; the sibling host must only produce one from an
actual user decision. A missing provider produces none -> denied.

## A02 · Fresh decision bound to caller/method/peer/scope

| Binding | Base mechanism | Finding |
|---|---|---|
| caller (originator) | `find_event` matches `e_originator` byte-exact (permissions.bend:733) | SATISFIED (a02-wrong-originator PASS) |
| peer | counterparty inside CryptoOp, `op_eq` (permissions.bend:431-474) | SATISFIED (a02-wrong-peer PASS) |
| scope | exact `op_eq` on the whole OperationScope | SATISFIED |
| method | only method KIND checked (`method_op_kind_ok`; Encrypt/Decrypt/CreateSignature/GetPublicKey all CryptoKind) | RED: event for Encrypt authorizes GetPublicKey and CreateSignature (a02-wrong-method* FAIL) |
| fresh | `nonce` field present but never consulted; no consumed-nonce state (RequestPolicy comment assigns freshness to host) | RED in Bend type: empty-nonce event authorizes (a02-empty-nonce FAIL). Single-use consumption remains a host duty (no pure state input exists); Bend can at least require a non-empty nonce and method binding. |

Privileged path: `policy_decision` Privileged arm empties grants and
requires a fresh event (interface100.bend:5279-5280) - with method binding
added, a genuine privileged event passes and the downstream coin guard is
then exercised (A05).

## A03 · reserve_draft_spend / standalone helpers / signing authorization

Reachable pure symbols (pkgs/protocols/spend_policy.bend):
`reserve_draft_spend` (:3500, single production entry) ->
`reserve_autonomous_spend` (:3001, bound core) ->
`decide_spend_post_build_envelope` (:2600) ->
`envelope_policy_record` (:2564) + `envelope_max_fee` (:1470) ->
`decide_spend_post_build` (:1566, SS5.3 five checks) -> `decide_spend`
(:1382, SS5.2 checks 1-10). Authority gate:
`envelope_authority_relation` (:3308) over `envelope_revision_candidate`
(:3372) + host DurableRevision. Commitment: `draft_commitment` (:3019)
SHA-256 of draft_bytes, stored in Reservation.txid; inputs recorded from
the builder report; debit = payout + effective_fee exactly once in
`reserve_allocate` (:2867). Callers: library.bend examples (:253-280,
signature pins only), conformance drivers (check_spend_freeze_trace.mjs,
check_spend_overlap.mjs, core-sweep-3/G runners). No production caller
in-tree (A06).

Findings on base:
- Exact policy/current revision: envelope binding SATISFIED (W5-02,
  freeze_trace B lane; a03 altered payout/change PASS).
- Fee altered with unchanged approval: SATISFIED in isolation
  (KnownFee>max_fee rejects, debit once) - masked on base only by the
  dest_caps defect below firing earlier in check order.
- Destination caps: RED. SS5.2 check 6 (0181.md:362) is
  `total > min(caps of PRESENT dests carrying a dest_caps entry)`.
  Base projects dest_caps to a global min over ALL envelope rows
  (`envelope_policy_record`, dest_caps_min) and `decide_spend.dest_caps`
  applies that global min to every request. Two destinations with unequal
  caps (A=10, B=1000): paying B 500 (or B 1000, or uncapped allowlisted C
  500) is refused "over per-destination cap" on base. Fail-closed
  direction, but not the signed rule; caps do NOT survive projection
  per-destination. a03-destcaps-* FAIL on base.
- Altered input with unchanged draft: recorded inputs follow the builder
  report; outputs/draft correspondence is host-attested
  (spend_policy.bend:3257-3269). Pure Bend cannot re-derive inputs from
  draft_bytes without parsing the draft tx (out of scope for the typed
  output boundary). GAP recorded; test pins the documented boundary.

## A04 · Freeze/revocation/supersession/expiry/durable between reserve and sign

| Mechanism | Base | Finding |
|---|---|---|
| Active freeze | `signing_authorization.frozen_gate` first (W5-01, :3051) | SATISFIED: SignFrozen, frozen wins over expiry/supersession (a04-frozen PASS) |
| Clock expiry | reserve-time check 2 only; signing gate has no now/expiry inputs | RED: sign at now==expiry returns SignPermitted |
| Supersession | reserve-time authority gate only | RED: signing under a superseded candidate returns SignPermitted |
| Missing durable | reserve-time DurableRevisionUnavailable refuses | RED at signing: same SignPermitted |
| Denied attempt effect | signing is pure; rollback by seq re-credits own debit, inputs releasable (reserve again, seq not reused) | SATISFIED once denial exists (rollback cases) |
| Overlap / pruning | input-reuse refusal (W5-04); out-of-order rollback exact; pruned-below-debit rollback -> RollbackUnderflowRefused unchanged | SATISFIED (a04-overlap/pruned PASS on base) |

## A05 · Retained coin checks + BRC-214 cross-profile at actual dispatch

Actual dispatch: `execute_engine_with_host.gate` -> `.authorized` ->
`.admit` (interface100.bend:4997-5039) checks `reserved_coin_request`
(:4985: [2,wltc reserve], [2,<chain> coin], [2,<chain> coin payment] for
getPublicKey/encrypt/decrypt/hmac/sign/linkage) BEFORE exec_crypto_route.
Retained checker conformance/check_coin_reservations.py covers 8 names x
8 methods + recipe/privileged-alias + neighbours. New A05 cases prove the
guard runs downstream of a GENUINE approval (method-bound event, seek on,
privileged grants emptied): coin -> ERR_NOT_PERMITTED,
non-coin neighbour -> proceeds (unsupported without host key). All PASS
on base (SATISFIED) - a standing-grant denial alone is never used as
proof here.

Uncovered paths (documented, not claimed):
- Direct `exec_*` helpers (e.g. exec_create_signature, exec_crypto_with_key)
  are module-visible Bend defs; a caller invoking them directly bypasses
  `admit`. Production entries are execute_engine/execute_with_policy/
  execute_with_host; the consumer bridge does not dispatch BRC-100 crypto.
- createAction/signAction asset-input profile isolation (0214 R018
  createAction half): policy_scope for createAction is amount-only
  SpendOp (interface100.bend:5178-5182); coin-profile asset inputs are not
  modelled in this engine. No coin custody/move methods exist here, so
  cross-profile value movement via createAction inputs is outside the
  modelled surface - recorded as uncovered, not refuted.
- RevealCounterpartyKeyLinkage is refused unconditionally in admit
  (:5017-5018) regardless of profile.

## A06 · Autonomous profile caller

Search: reserve_draft_spend/reserve_autonomous_spend callers in-tree are
library.bend examples, spend_policy internal composition, and conformance
drivers/runners only. No consumer bridge, CLI, or sibling wallet caller
exists. GAP: absent deployment is recorded in cases.json. Substitute per
package text: conformance/core-wave-6/A/autonomous_caller.bend, a compiled
offline Bend caller driving reserve -> signing gate -> rollback with
deterministic durable/clock inputs. No unattended signing service (caller
only computes pure effects), no broadcast.

## Post-fix dispositions (W6-A fix commits)

- A01 SATISFIED: Bend neighbours already held; sibling default-deny +
  provider-error wrapping fixed (sibling 3491e24). Retained sibling
  suites pass with explicit local approval in test/demo hosts;
  run_all.mjs stale-core failure byte-identical on base.
- A02 SATISFIED in Bend type: ApprovalEvent now carries the exact method
  and a non-empty nonce is required (`find_event` matches originator +
  method + nonce-present + exact op incl. counterparty). Residual host
  duty, unchanged and explicit: nonce single-use consumption and prompt
  authenticity (Bend decides over supplied bytes).
- A03 SATISFIED for dest_caps: reserve core derives present-only min
  from the verified envelope (SS5.2 check 6); global projection retained
  for the supplied-record binding and direct
  decide_spend_post_build_envelope callers (tighten-only, documented).
  Altered payout/change/fee via derived facts SATISFIED. Altered input
  substitution remains a documented host-attestation gap (builder-report
  inputs vs draft_bytes correspondence is host-attested in this typed
  boundary; A03 therefore partial on that sub-point).
- A04 SATISFIED: signing gate re-checks frozen -> expiry -> durable
  authority (new signature); denied attempts are pure and rollback by
  seq releases inputs (re-reserve demonstrated). Overlap/pruning
  neighbours retained from W5-04.
- A05 SATISFIED at execute_engine_with_host.admit with genuine-approval
  downstream proof; uncovered paths above remain documented gaps.
- A06 PARTIAL by design: no production caller/deployed autonomous path
  exists; autonomous_caller.bend demonstrates the production-facing pure
  entry offline. Deployment gap stays open — the Bead must not close on
  A06, nor on the A03 input-attestation sub-point.

Integrator-owned follow-ups are listed in PROPOSED_LAWS.md (LAWS/PROOF
signature updates, library.bend signing-gate example, ledger rows).
