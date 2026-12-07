import Base
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./modules.bend as Modulos

# ==============================================================================
# BRC-165 — P1Sat asset permission scheme boundary (bsv-plan-cat-asset-permissions)
# References: ReferenceRepos/BRCs/tokens/0165.md (BRC-165 P1Sat)
#             ReferenceRepos/BRCs/wallet/0099.md (BRC-99 P Baskets)
#             ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#
# WHAT THIS MODULE IS
#   * The `p 1sat <scope>` basket view-scope grammar (all | collection | app |
#     creator | id), recognised exactly; unknown tokens fail closed.
#   * Closed (action, scope) pairs: View over `p 1sat <scope>` baskets, Spend over
#     `p 1sat input id <key>` labels. Storage is always the plain `1sat` basket;
#     the permission basket is only a routing name.
#   * Selector coherence: the axis tag prefix required by the scope (`collection:`
#     / `app:` / `creator:` / `id:`) is mandatory for non-`all` scopes and the
#     values are never part of the basket name. A supplied tag carrying a
#     MISMATCHED prefix for the scope is rejected.
#   * A supplied authenticated approval event (typed record) matches a request
#     only when action, scope and axis values coincide; approval is settled by
#     the supplied event, never inferred from tags, popularity, or presence of
#     a basket grant on a different axis.
#   * Scheme recognition uses the existing module registry boundary
#     (`Modulos.handle_basket_scheme` on the supplied registry; the pinned
#     BRC-123 §4 registry ships `1sat` registered).
#
# WHAT THIS MODULE IS NOT
#   * No inference from remote modules, no evaluation/dispatch of a `1sat` module
#     implementation, no UI prompt.
#   * No storage mutation, listing, or basket writes; query execution and prompt
#     UI are adapters below.
#   * No `1sat` chain rules, inscriptions, provenance or BSV-21 semantics.
#   * No payment/auto-pay authorization: item approval is supplied state only.
#   * No unlisted scope: future axes require BRC-165 revision, not silent accept.
# ==============================================================================

# --------------------------------------------------------------------------
# Boolean/Nat helpers
# --------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

def le_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat.go(p, q, acc)

def gt_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      False{}
    case 1n+p:
      match b:
        case 0n:
          True{}
        case 1n+q:
          gt_nat.go(p, q, acc)

type PermScope is Data:
  ScopeAll{}
  ScopeCollection{}
  ScopeApp{}
  ScopeCreator{}
  ScopeIdentity{}
  ScopeUnknown{}

type PermAction is Data:
  ActionView{}
  ActionSpend{}

type PermDecision is Data:
  Approved{reason: String}
  Denied{reason: String}

def token_all() -> +List<U32>:
  [97, 108, 108]

def token_collection() -> +List<U32>:
  [99, 111, 108, 108, 101, 99, 116, 105, 111, 110]

def token_app() -> +List<U32>:
  [97, 112, 112]

def token_creator() -> +List<U32>:
  [99, 114, 101, 97, 116, 111, 114]

def token_identity() -> +List<U32>:
  [105, 100]

def prefix_collection() -> +List<U32>:
  [99, 111, 108, 108, 101, 99, 116, 105, 111, 110, 58]

def prefix_app() -> +List<U32>:
  [97, 112, 112, 58]

def prefix_creator() -> +List<U32>:
  [99, 114, 101, 97, 116, 111, 114, 58]

def prefix_identity() -> +List<U32>:
  [105, 100, 58]

def drop_prefix.go(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_prefix.go(p, t)

def scheme_1sat_recognized.go(+h: Modulos.RegistryHit) -> Bool:
  match h:
    case Modulos.Registered{_}:
      True{}
    case _:
      False{}

def basket_p_1sat() -> +List<U32>:
  [112, 32, 49, 115, 97, 116, 32]

def label_p_1sat_input_id() -> +List<U32>:
  [112, 32, 49, 115, 97, 116, 32, 105, 110, 112, 117, 116, 32, 105, 100, 32]

# Valid view basket form: `p 1sat <scope>` where scope is the entire remainder
# (no extra tokens; unknown scope words rejected upstream)

type AssetPermissionPortAvailability is Data:
  AssetPermissionUnavailable{}
  AssetPermissionAvailable{}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_starts_with.go(+bs: +List<U32>, +pre: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      match pre:
        case Nil{}:
          acc
        case Con{_, _}:
          False{}
    case +bh <> bt:
      match pre:
        case Nil{}:
          acc
        case Con{+h, t}:
          bytes_starts_with.go(bt, t, andb(acc, U32.is_eq(bh, h)))

def is_axis_tag2(+tag: +List<U32>, is_collection: Bool, is_app: Bool, is_creator: Bool, is_identity: Bool) -> Bool:
  or_bool(is_collection, or_bool(is_app, or_bool(is_creator, is_identity)))

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def le_nat(a: Nat, b: Nat) -> Bool:
  le_nat.go(a, b, True{})

def gt_nat(a: Nat, b: Nat) -> Bool:
  gt_nat.go(a, b, False{})

# --------------------------------------------------------------------------
# Byte helpers
# --------------------------------------------------------------------------

def scope_name(+scope: PermScope) -> String:
  match scope:
    case ScopeAll{}:
      "all"
    case ScopeCollection{}:
      "collection"
    case ScopeApp{}:
      "app"
    case ScopeCreator{}:
      "creator"
    case ScopeIdentity{}:
      "id"
    case ScopeUnknown{}:
      "unknown"

def parse_scope.pick5(is_identity: Bool) -> PermScope:
  match is_identity:
    case True{}:
      ScopeIdentity{}
    case False{}:
      ScopeUnknown{}

def scope_requires_selector(+scope: PermScope) -> Bool:
  match scope:
    case ScopeAll{}:
      False{}
    case ScopeUnknown{}:
      False{}
    case _:
      True{}

# Tag prefixes (§Scope ceiling): exact, trailing colon; value rides behind it.

def scope_not_unknown(+scope: PermScope) -> Bool:
  match scope:
    case ScopeUnknown{}:
      False{}
    case _:
      True{}

def action_name(+action: PermAction) -> String:
  match action:
    case ActionView{}:
      "view"
    case ActionSpend{}:
      "spend"

type PermRequest is Data:
  PermRequest{action: PermAction, scope: PermScope, axis_tags: +List<+List<U32>>, axis_values: +List<+List<U32>>}

type ApprovalEvent is Data:
  ApprovalEvent{action: PermAction, scope: PermScope, values: +List<+List<U32>>, approved: Bool, nonce: +List<U32>}

def perm_decision_str(+d: PermDecision) -> String:
  match d:
    case Approved{reason}:
      "approved:" ++ reason
    case Denied{reason}:
      "denied:" ++ reason

# --------------------------------------------------------------------------
# Basket/label parsers (`p 1sat <scope>` and `p 1sat input id <key>`)
# --------------------------------------------------------------------------

def prefix_for(+scope: PermScope) -> +List<U32>:
  match scope:
    case ScopeCollection{}:
      prefix_collection()
    case ScopeApp{}:
      prefix_app()
    case ScopeCreator{}:
      prefix_creator()
    case ScopeIdentity{}:
      prefix_identity()
    case _:
      [999]

def drop_prefix(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  drop_prefix.go(n, xs)

# --------------------------------------------------------------------------
# Typed records: requests, approval events, decision
# --------------------------------------------------------------------------

def scheme_1sat_recognized(+registry: +List<Modulos.RegistryEntry>) -> Bool:
  scheme_1sat_recognized.go(Modulos.handle_basket_scheme(registry, [49, 115, 97, 116]))

# --------------------------------------------------------------------------
# Decision entrypoint (closed action/scope tags; fail-closed)
# --------------------------------------------------------------------------

def list_query_availability() -> AssetPermissionPortAvailability:
  AssetPermissionUnavailable{}

def prompt_settle_availability() -> AssetPermissionPortAvailability:
  AssetPermissionUnavailable{}

def event_verify_availability() -> AssetPermissionPortAvailability:
  AssetPermissionAvailable{}

def basket_write_availability() -> AssetPermissionPortAvailability:
  AssetPermissionUnavailable{}

def asset_permission_port_str(+p: AssetPermissionPortAvailability) -> String:
  match p:
    case AssetPermissionUnavailable{}:
      "unavailable"
    case AssetPermissionAvailable{}:
      "available"

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_starts_with(+bs: +List<U32>, +pre: +List<U32>) -> Bool:
  bytes_starts_with.go(bs, pre, True{})

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, List.length(&2, U32, bs))

# --------------------------------------------------------------------------
# Closed action and scope tags (BRC-165 §View, §Spend)
# --------------------------------------------------------------------------

def scope_eq(+a: PermScope, +b: PermScope) -> Bool:
  String.eq(scope_name(a), scope_name(b))

def parse_scope.pick4(is_creator: Bool, is_identity: Bool) -> PermScope:
  match is_creator:
    case True{}:
      ScopeCreator{}
    case False{}:
      parse_scope.pick5(is_identity)

def action_eq(+a: PermAction, +b: PermAction) -> Bool:
  String.eq(action_name(a), action_name(b))

def request_values(+request: PermRequest) -> +List<+List<U32>>:
  match request:
    case PermRequest{_, _, _, values}:
      values

def decide_perm.event2(+action: PermAction, +scope: PermScope, +request: PermRequest, +e: ApprovalEvent, ok: Bool) -> PermDecision:
  match ok:
    case True{}:
      Approved{"approval-supplied"}
    case False{}:
      Denied{"approval-mismatch"}

def parse_spend_label2(+bs: +List<U32>, at_prefix: Bool) -> +List<U32>:
  match at_prefix:
    case True{}:
      drop_prefix(16n, bs)
    case False{}:
      [999]

# --------------------------------------------------------------------------
# Host ports (prompt settlement, list query, event verification, basket write)
# --------------------------------------------------------------------------

def bytes_eq_list.go(+a: +List<+List<U32>>, +b: +List<+List<U32>>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case Con{_, _}:
          False{}
    case +ha <> ta:
      match b:
        case Nil{}:
          False{}
        case +hb <> tb:
          bytes_eq_list.go(ta, tb, andb(eq, bytes_eq(ha, hb)))

def is_axis_tag(+tag: +List<U32>) -> Bool:
  is_axis_tag2(tag, bytes_starts_with(tag, prefix_collection()), bytes_starts_with(tag, prefix_app()), bytes_starts_with(tag, prefix_creator()), bytes_starts_with(tag, prefix_identity()))

def tag_has_scope_prefix(+scope: PermScope, +tag: +List<U32>) -> Bool:
  bytes_starts_with(tag, prefix_for(scope))

def scopes_eq(+a: PermScope, +b: PermScope) -> Bool:
  scope_eq(a, b)

# --------------------------------------------------------------------------
# Tag grammar helpers (§Scope ceiling: values never in the basket name)
# --------------------------------------------------------------------------

def parse_scope.pick3(is_app: Bool, is_creator: Bool, is_identity: Bool) -> PermScope:
  match is_app:
    case True{}:
      ScopeApp{}
    case False{}:
      parse_scope.pick4(is_creator, is_identity)

def parse_spend_label(+bs: +List<U32>) -> +List<U32>:
  parse_spend_label2(bs, bytes_starts_with(bs, label_p_1sat_input_id()))

def bytes_eq_list(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> Bool:
  bytes_eq_list.go(a, b, True{})

def any_coherent.go(+scope: PermScope, +tags: +List<+List<U32>>, hit: Bool) -> Bool:
  match tags:
    case Nil{}:
      hit
    case +h <> t:
      any_coherent.go(scope, t, or_bool(hit, andb(tag_has_scope_prefix(scope, h), at_least_n(1n, drop_prefix(List.length(&2, U32, prefix_for(scope)), h)))))

def any_mismatched.go(+scope: PermScope, +tags: +List<+List<U32>>, seen: Bool) -> Bool:
  match tags:
    case Nil{}:
      seen
    case +h <> t:
      any_mismatched.go(scope, t, or_bool(seen, andb(is_axis_tag(h), notb(tag_has_scope_prefix(scope, h)))))

def parse_scope.pick2(is_collection: Bool, is_app: Bool, is_creator: Bool, is_identity: Bool) -> PermScope:
  match is_collection:
    case True{}:
      ScopeCollection{}
    case False{}:
      parse_scope.pick3(is_app, is_creator, is_identity)

def event_matches.go(+ea: PermAction, +es: PermScope, +ev: +List<+List<U32>>, approved: Bool, +ra: PermAction, +rs: PermScope, +rv: +List<+List<U32>>) -> Bool:
  andb(approved, andb(andb(action_eq(ea, ra), scope_eq(es, rs)), bytes_eq_list(ev, rv)))

def coherent_exists(+scope: PermScope, +tags: +List<+List<U32>>) -> Bool:
  any_coherent.go(scope, tags, False{})

def mismatch_seen(+scope: PermScope, +tags: +List<+List<U32>>) -> Bool:
  any_mismatched.go(scope, tags, False{})

def parse_scope.pick(+token: +List<U32>, is_all: Bool, is_collection: Bool, is_app: Bool, is_creator: Bool, is_identity: Bool) -> PermScope:
  match is_all:
    case True{}:
      ScopeAll{}
    case False{}:
      parse_scope.pick2(is_collection, is_app, is_creator, is_identity)

def event_matches(+event: ApprovalEvent, +action: PermAction, +scope: PermScope, +values: +List<+List<U32>>) -> Bool:
  match event:
    case ApprovalEvent{a, s, v, approved, _}:
      event_matches.go(a, s, v, approved, action, scope, values)

def parse_scope(+token: +List<U32>) -> PermScope:
  parse_scope.pick(token, bytes_eq(token, token_all()), bytes_eq(token, token_collection()), bytes_eq(token, token_app()), bytes_eq(token, token_creator()), bytes_eq(token, token_identity()))

def decide_perm.event(+request: PermRequest, +action: PermAction, +scope: PermScope, event: Maybe<&2, ApprovalEvent>) -> PermDecision:
  match event:
    case Some{+e}:
      decide_perm.event2(action, scope, request, e, event_matches(e, action, scope, request_values(request)))
    case None{}:
      Denied{"approval-missing"}

def parse_view_basket2(+bs: +List<U32>, at_prefix: Bool) -> PermScope:
  match at_prefix:
    case True{}:
      parse_scope(drop_prefix(7n, bs))
    case False{}:
      ScopeUnknown{}

def decide_perm.required2(+request: PermRequest, +action: PermAction, +scope: PermScope, +axis_tags: +List<+List<U32>>, +axis_values: +List<+List<U32>>, event: Maybe<&2, ApprovalEvent>, coherent: Bool) -> PermDecision:
  match coherent:
    case True{}:
      decide_perm.event(request, action, scope, event)
    case False{}:
      Denied{"missing-selector"}

def parse_view_basket(+bs: +List<U32>) -> PermScope:
  parse_view_basket2(bs, bytes_starts_with(bs, basket_p_1sat()))

def decide_perm.required(+request: PermRequest, +action: PermAction, +scope: PermScope, +axis_tags: +List<+List<U32>>, +axis_values: +List<+List<U32>>, event: Maybe<&2, ApprovalEvent>, requires: Bool) -> PermDecision:
  match requires:
    case False{}:
      decide_perm.event(request, action, scope, event)
    case True{}:
      decide_perm.required2(request, action, scope, axis_tags, axis_values, event, coherent_exists(scope, axis_tags))

def decide_perm.tag(+request: PermRequest, +action: PermAction, +scope: PermScope, +axis_tags: +List<+List<U32>>, +axis_values: +List<+List<U32>>, event: Maybe<&2, ApprovalEvent>, mismatched: Bool) -> PermDecision:
  match mismatched:
    case True{}:
      Denied{"mismatched-selector"}
    case False{}:
      decide_perm.required(request, action, scope, axis_tags, axis_values, event, scope_requires_selector(scope))

def decide_perm.scope3(+request: PermRequest, +action: PermAction, +scope: PermScope, +axis_tags: +List<+List<U32>>, +axis_values: +List<+List<U32>>, event: Maybe<&2, ApprovalEvent>, known: Bool) -> PermDecision:
  match known:
    case True{}:
      decide_perm.tag(request, action, scope, axis_tags, axis_values, event, mismatch_seen(scope, axis_tags))
    case False{}:
      Denied{"unknown-scope"}

def decide_perm.scope2(+request: PermRequest, +action: PermAction, +scope: PermScope, +axis_tags: +List<+List<U32>>, +axis_values: +List<+List<U32>>, event: Maybe<&2, ApprovalEvent>) -> PermDecision:
  decide_perm.scope3(request, action, scope, axis_tags, axis_values, event, scope_not_unknown(scope))

def decide_perm.scope(+request: PermRequest, event: Maybe<&2, ApprovalEvent>) -> PermDecision:
  match request:
    case PermRequest{action, scope, axis_tags, axis_values}:
      decide_perm.scope2(request, action, scope, axis_tags, axis_values, event)

def decide_perm.scheme(+request: PermRequest, +registry: +List<Modulos.RegistryEntry>, registered: Bool, event: Maybe<&2, ApprovalEvent>) -> PermDecision:
  match registered:
    case True{}:
      decide_perm.scope(request, event)
    case False{}:
      Denied{"unregistered-scheme"}

def decide_perm(+request: PermRequest, +event: Maybe<&2, ApprovalEvent>, +registry: +List<Modulos.RegistryEntry>) -> PermDecision:
  decide_perm.scheme(request, registry, scheme_1sat_recognized(registry), event)

# --------------------------------------------------------------------------
# Real Signed Approval Event & Asset Outpoint Binding
# (bsv-plan-proto-identity-markets-real)
# --------------------------------------------------------------------------

def all_bytes_lists_ok(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}: True{}
    case Con{h, t}: Common.bytes_ok(h) && all_bytes_lists_ok(t)

def flatten_bytes_lists(+xs: +List<+List<U32>>) -> +List<U32>:
  match xs:
    case Nil{}: Nil{}
    case Con{h, t}: List.append(&2, U32, h, flatten_bytes_lists(t))

def u32_le4(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]

def str_ascii_bytes(s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, t}: Con{c, str_ascii_bytes(t)}

def approval_event_digest(+action: PermAction, +scope: PermScope, +values: +List<+List<U32>>, +asset_txid: +List<U32>, +asset_vout: U32) -> +List<U32>:
  Hash.sha256(
    List.append(&2, U32, str_ascii_bytes(action_name(action)),
      List.append(&2, U32, str_ascii_bytes(scope_name(scope)),
        List.append(&2, U32, flatten_bytes_lists(values),
          List.append(&2, U32, asset_txid, u32_le4(asset_vout))))))

def verify_signed_approval_event.sig(rs: Result<&2, &2, Common.Diagnostic, Bool>, +request: PermRequest, +event: ApprovalEvent, +registry: +List<Modulos.RegistryEntry>) -> PermDecision:
  match rs:
    case Done{True{}}:
      decide_perm(request, Some{event}, registry)
    case _:
      Denied{"approval-signature-invalid"}

def verify_signed_approval_event.gate(ok: Bool, +request: PermRequest, +event: ApprovalEvent, +digest: +List<U32>, +approver_pub: +List<U32>, +sig_der: +List<U32>, +registry: +List<Modulos.RegistryEntry>) -> PermDecision:
  match ok:
    case False{}:
      Denied{"invalid-outpoint-or-key"}
    case True{}:
      verify_signed_approval_event.sig(Common.verify_der_ecdsa(digest, sig_der, approver_pub, False{}), request, event, registry)

def verify_signed_approval_event(+request: PermRequest, +event: ApprovalEvent, +approver_pub: +List<U32>, +event_sig_der: +List<U32>,
    +asset_txid: +List<U32>, +asset_vout: U32, +registry: +List<Modulos.RegistryEntry>) -> PermDecision:
  match request event:
    case PermRequest{+ra, +rs, +rtags, +rvals} ApprovalEvent{+ea, +es, +evals, +eapp, +eorig}:
      +ok = Common.outpoint_ok(asset_txid, asset_vout) && all_bytes_lists_ok(rtags) && all_bytes_lists_ok(rvals) && all_bytes_lists_ok(evals) && Common.bytes_ok(event_sig_der) && Common.sec_pubkey_ok(approver_pub)
      +dig = approval_event_digest(ea, es, evals, asset_txid, asset_vout)
      verify_signed_approval_event.gate(ok, PermRequest{ra, rs, rtags, rvals}, ApprovalEvent{ea, es, evals, eapp, eorig}, dig, approver_pub, event_sig_der, registry)
