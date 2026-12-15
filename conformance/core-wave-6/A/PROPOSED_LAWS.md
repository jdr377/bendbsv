# Wave-6 Track A — proposed LAWS.bend / PROOF.bend / library.bend updates (integrator-owned)

Base 6b079ca. Pure Bend changes in pkgs/protocols/spend_policy.bend and
pkgs/wallet/permissions.bend (W6-A fix commits). This file is the exact
law-change proposal for the integrator; no shared registry file is edited
by Track A. Suggested ledger rows (LEGACY-LAW-SCOPE.md, ember-wave6):
corrected 3 signing laws + 1 frozen quantified law (signature), corrected
4 permissions laws (ApprovalEvent method field / fresh_event_go arity),
added signing-expired, signing-superseded, signing-unavailable,
destcaps-present-min, wrong-method-event, empty-nonce-event laws below.

## 1. library.bend example_spend_policy_signing_gate (line 280)

Pass a signing context that preserves the previous outcome
(SignUnknownReservation on the empty ledger): now=2000, expiry=0
(no expiry), candidate=Some(rev as in the authority laws below),
durable=DurableRevisionEmpty{} (first-install allows, then lookup misses).

## 2. Corrected laws (same names, new call signatures)

### bsv_plan_cat_spend_policy_frozen_signing_refused (quantified, LAWS:6279)

Add quantified params `for now: U64.U64`, `for expiry_epoch: U64.U64`,
`for candidate: Maybe<&2, Spd.PolicyRevision>`,
`for durable: Spd.DurableRevision` and call:

`Spd.signing_authorization(Spd.LifecycleLedger{Spd.LedgerState{True{}, reason, ps, st, aw, dsd, pnd, bc}, ns, entries}, seq, presented, now, expiry_epoch, candidate, durable)`

Expected unchanged: `"sign:frozen"`. Proof: frozen_gate matches frozen
before expiry/authority/lookup, same shape as the W5-01 proof.

### bsv_plan_cat_spend_policy_lifecycle_changed_txid_refused (LAWS:6254)

Append to the signing_authorization call:
`, U64.U64{2000, 0}, U64.U64{0, 0}, Some{Spd.PolicyRevision{[7, 0, 0, 0, 0, 0, 0], [97, 103, 101, 110, 116, 45, 97, 49], U64.U64{200, 0}, [97, 49], [9]}}, Spd.DurableRevisionEmpty{}}`
Expected unchanged: `"sign:changed-transaction-refused"`.

### bsv_plan_cat_spend_policy_signing_short_presented_refused (LAWS:6303)

Same appended context (now 2000, expiry 0, candidate above, durable empty).
Expected unchanged: `"sign:changed-transaction-refused"`.

### bsv_plan_wallet_permissions_approval_event_grant (LAWS:7338)

ApprovalEvent gains the method field; the event in this law is for
CreateAction (the request method), nonce [201] non-empty:

`WP.ApprovalEvent{[97, 112, 112], True{}, WP.SpendOp{U64.U64{1000, 0}}, MethodTypes.CreateAction{}, [201]}`

Expected unchanged: `"authorized:approval-event"`.

### bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp (LAWS:7357)

`fresh_event_origin` gains `+method: Methods.Method`:
add `for +method: MethodTypes.Method` and call
`WP.fresh_event_origin(e, orig_match, method, op)`.
(Verify the MethodTypes alias used at LAWS:7339; use the same alias.)

### bsv_plan_wallet_brc100_permissions_wrong_originator_event_ignored (LAWS:7363)

Event gains `ev_method`, call gains `req_method`:
add `for +ev_method: MethodTypes.Method` and `for +req_method: MethodTypes.Method`,
`WP.ApprovalEvent{ev_orig, approved, ev_op, ev_method, nonce}`,
`WP.fresh_event_go(..., req_orig, req_method, req_op)`.
Expected unchanged: imp_bool(...) == True{}.

### bsv_plan_wallet_brc100_permissions_find_event_step_ignores_other (LAWS:7372)

`fresh_event_hit` is replaced by `fresh_event_hit2(e, orig, method, op, hit)`
(no precomputed orig_match). Restate with `for +method: MethodTypes.Method`
and `find_event.go(t, orig, method, op, WP.fresh_event_hit2(e, orig, method, op, hit))`
on both sides. Proof needs the integrator's rework (the W5 proof used
fresh_event_hit's orig_match threading); statement scope is unchanged
(other-origin events are inert in the step).

### bsv_plan_wallet_brc100_permissions_find_event_go_ignores_other_originators (LAWS:7383)

Add `for +method: MethodTypes.Method`; both `find_event.go` calls gain it.
Expected unchanged.

## 3. New laws proposed (added)

### Signing-time expiry / supersession / unavailable durable (BRC-0181-R030, SS9)

Closed laws over `{led}` (pending seq 0, 32-byte commitment of 1s):

- expired: `...signing_authorization(Spd.LifecycleLedger{Spd.LedgerState{False{}, "m", U64.U64{100, 0}, U64.U64{100, 0}, U64.U64{1, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{1, 0}}, U64.U64{1, 0}, [Spd.Reservation{U64.U64{0, 0}, U64.U64{100, 0}, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], [], [[100]], Spd.Pending{}, U64.U64{2000, 0}, U64.U64{1, 0}}]}, U64.U64{0, 0}, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], U64.U64{3000, 0}, U64.U64{3000, 0}, Some{Spd.PolicyRevision{[7, 0, 0, 0, 0, 0, 0], [97, 103, 101, 110, 116, 45, 97, 49], U64.U64{200, 0}, [97, 49], [9]}}, Spd.DurableRevisionEmpty{})` == `"sign:policy-expired"`.
- superseded: now 2500, expiry 3000, candidate rev(200) vs
  `Spd.DurableRevisionCurrent{Spd.PolicyRevision{[7, 0, 0, 0, 0, 0, 0], [97], U64.U64{300, 0}, [98, 98], [9]}}`
  == `"sign:policy-superseded"`.
- unavailable: now 2500, expiry 3000, candidate as above,
  `Spd.DurableRevisionUnavailable{}` == `"sign:authority-unavailable"`.
- permitted neighbour: now 2500, expiry 3000, durable empty == `"sign:permitted"`.

Names: `bsv_plan_cat_spend_policy_signing_expired_refused`,
`..._signing_superseded_refused`, `..._signing_authority_unavailable_refused`,
`..._signing_current_permitted`.

### Present-only dest caps (BRC-181 SS5.2 check 6)

Closed law via the production entry: envelope_with_policy over a record
with dest_caps_min=10/has_dest_caps=True and dest_caps rows
A(p2pkh:111...)=10, B(p2pkh:222...)=1000; one output paying B 500
(script [118, 169, 20, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 136, 172]); reserve_draft_spend with NoFeeTracking,
DurableRevisionEmpty{}, origin [97] matching the envelope origin_token
used in envelope_with_policy, empty ledger == `"allow-auto:policy satisfied"`.
Name: `bsv_plan_cat_spend_policy_destcaps_present_min_allowed`.
Neighbour (existing destcap laws unchanged): total over present cap still
refuses `"reject:over per-destination cap"`.
Dest byte lists: A=[112, 50, 112, 107, 104, 58, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49, 49] B=[112, 50, 112, 107, 104, 58, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50].

### Method/nonce-bound approval events (BRC-0116 SS3.1/SS6.2, local W6-A02)

- Wrong method (closed): decide_wallet_perm for CreateAction/SpendOp
  with a single ApprovalEvent{[97,112,112], True{}, SpendOp{1000},
  MethodTypes.Encrypt{}, [201]} == `"prompt-required:no matching grant"`.
  Name: `bsv_plan_wallet_permissions_wrong_method_event_ignored`.
- Empty nonce (closed): same with MethodTypes.CreateAction{} and nonce []
  == `"prompt-required:no matching grant"`.
  Name: `bsv_plan_wallet_permissions_empty_nonce_event_ignored`.

## 4. Proof notes for PROOF.bend

- Frozen quantified: match frozen -> sign:frozen (new params opaque).
- Expired/superseded/unavailable closed: reflexivity after both gates
  reduce on the closed inputs (expiry 3000/2000 mismatch is concrete;
  relation reduces on concrete revisions).
- Wrong-method/empty-nonce closed: reflexivity via find_event -> None ->
  PromptRequired (no grants in the input).
- find_event_step law: restated with fresh_event_hit2; proof must redo
  the step argument for the recomputed originator match (integrator).

## 5. Addendum: mechanical method threading in further quantified laws

The step/find_event signature changes above also touch, with no statement
change beyond threading a new or +method: MethodTypes.Method parameter
through the calls (proofs adapt by the same threading):

- bsv_plan_wallet_brc100_permissions_find_event_ignores_other_originators (LAWS:7390)
- bsv_plan_wallet_brc100_permissions_step2_ignores_other_originator_events (LAWS:7396)
- bsv_plan_wallet_brc100_permissions_step1_ignores_other_originator_events (LAWS:7407)
- bsv_plan_wallet_brc100_permissions_step3_ignores_other_originator_spend (LAWS:7446)
- bsv_plan_wallet_brc100_permissions_step2_ignores_other_originator_spend (LAWS:7455)
- bsv_plan_wallet_brc100_permissions_step1_ignores_other_originator_spend (LAWS:7466)
- bsv_plan_wallet_brc100_permissions_unknown_extension_always_rejected (LAWS:7511)

Unaffected: laws quantifying only over +List<WP.ApprovalEvent> values
(e.g. LAWS:16694 invalid-policy law) — RequestPolicy shape is unchanged.
AP.ApprovalEvent (asset_permissions) is a distinct type, untouched.
