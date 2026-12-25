import Base
import ../primitives/u64.bend as U64
import ../protocols/modules.bend as Modulos
import ../protocols/permissions.bend as Perms
import ./method_types.bend as Methods
import ./permissions.bend as WP

# ==============================================================================
# BRC-116 / BRC-73 U64-epoch projection, renewal & deterministic manifest routing
# (bsv-av1e.65: ReferenceRepos/BRCs/wallet/0116.md & 0073.md)
#
# Built directly over pkgs/wallet/permissions.bend (WP) and
# pkgs/protocols/permissions.bend (Perms) without growing existing module size.
# ==============================================================================

# Order-preserving projection of 64-bit UNIX epoch seconds onto now = 2n:
#   expiry == 0           -> 0n (never expires; valid for DSAP and non-DSAP)
#   0 < expiry < now      -> 1n (expired relative to now = 2n)
#   expiry >= now (> 0)   -> 2n (unexpired non-DSAP; invalid for DSAP since != 0)
def project_expiry_u64.cmp(c: Cmp) -> Nat:
  match c:
    case LT{}: 1n
    case _: 2n

def project_expiry_u64.nz(is_zero: Bool, +expiry: U64.U64, +now: U64.U64) -> Nat:
  match is_zero:
    case True{}: 0n
    case False{}: project_expiry_u64.cmp(U64.cmp_u64(expiry, now))

def project_expiry_u64(+expiry: U64.U64, +now: U64.U64) -> Nat:
  project_expiry_u64.nz(WP.u64_eq(expiry, WP.u64_zero()), expiry, now)

type WalletGrant64 is Data:
  WalletGrant64{originator: +List<U32>, expiry: U64.U64, scope: Perms.TokenScope, revoked: Bool}

def project_grant_u64(+g: WalletGrant64, +now: U64.U64) -> WP.WalletGrant:
  match g:
    case WalletGrant64{orig, exp, scope, rev}:
      WP.WalletGrant{Perms.Token{orig, project_expiry_u64(exp, now), scope}, rev}

def project_grants_u64(+gs: +List<WalletGrant64>, +now: U64.U64) -> +List<WP.WalletGrant>:
  match gs:
    case Nil{}: Nil{}
    case +g <> rest: Con{project_grant_u64(g, now), project_grants_u64(rest, now)}

# BRC-116 §4.1 / §5.6 / §9.2: explicit counterparties are 33-byte compressed
# secp256k1 public keys (prefix 0x02 or 0x03).
def is_compressed_pubkey.rem(rem: Nat, +key: +List<U32>) -> Bool:
  match rem key:
    case 0n Nil{}: True{}
    case 1n+p _ <> rest: is_compressed_pubkey.rem(p, rest)
    case _ _: False{}

def is_compressed_pubkey(+key: +List<U32>) -> Bool:
  match key:
    case Nil{}: False{}
    case +h <> rest:
      WP.andb(WP.or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3)), is_compressed_pubkey.rem(32n, rest))

def op_counterparty_valid(+op: WP.OperationScope) -> Bool:
  match op:
    case WP.CryptoOp{_, Perms.CpKey{key}}:
      is_compressed_pubkey(key)
    case _:
      True{}

# BRC-116 §4.4 / §6.3: grouped manifest certificate inclusion uses exact set
# equality (order-independent), strictly stronger than DCAP token lookup subset.
def fields_exact_set_eq(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> Bool:
  WP.andb(WP.fields_covered(a, b), WP.fields_covered(b, a))

# BRC-116 §7.3 / §7.7: detect whether an unrevoked matching token exists whose
# expiry is finite and strictly less than now (triggers renewal flow).
def grant_expired_match(+g: WP.WalletGrant, +op: WP.OperationScope, +now: Nat, +originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match g:
    case WP.WalletGrant{Perms.Token{+tok_orig, +exp, +scope}, rev}:
      match rev:
        case True{}: False{}
        case False{}:
          WP.andb(WP.bytes_eq(tok_orig, originator),
            WP.andb(Perms.token_expired(Perms.Token{tok_orig, exp, scope}, now),
              WP.scope_matches_scope(tok_orig, scope, op, prior_spent)))

def has_expired_matching_grant(+grants: +List<WP.WalletGrant>, +op: WP.OperationScope, +now: Nat, +originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match grants:
    case Nil{}: False{}
    case +g <> rest:
      WP.or_bool(grant_expired_match(g, op, now, originator, prior_spent),
        has_expired_matching_grant(rest, op, now, originator, prior_spent))

# BRC-73 / BRC-116 manifest declarations.
type ManifestProtocol is Data:
  ManifestProtocol{protocol_id: Perms.ProtocolId, counterparty: Maybe<&2, Perms.Counterparty>}

type ManifestCert is Data:
  ManifestCert{cert_type: +List<U32>, verifier: +List<U32>, fields: +List<+List<U32>>}

type ManifestPermissions is Data:
  ManifestPermissions{
    group_protocols: +List<ManifestProtocol>,
    group_baskets: +List<+List<U32>>,
    group_certs: +List<ManifestCert>,
    group_spending: Maybe<&2, U64.U64>,
    counterparty_protocols: +List<Perms.ProtocolId>
  }

type PromptRoute is Data:
  RouteNone{}
  RouteRenewal{}
  RoutePact{missing_protocols: +List<+List<U32>>}
  RoutePeerGrouped{missing_protocols: +List<+List<U32>>}
  RouteGrouped{}
  RouteIndividual{}

type Brc116Request is Data:
  Brc116Request{
    originator: +List<U32>,
    method: Methods.Method,
    op: WP.OperationScope,
    privileged: Bool,
    seek_permission: Maybe<&2, Bool>,
    is_admin: Bool,
    seeking_disabled: Bool,
    grouped_enabled: Bool,
    pact_enabled: Bool,
    grants: +List<WP.WalletGrant>,
    events: +List<WP.ApprovalEvent>,
    now: Nat,
    registry: +List<Modulos.RegistryEntry>,
    spent_ledger: +List<WP.OriginatorSpend>,
    whitelist: +List<Perms.WhitelistEntry>,
    manifest: Maybe<&2, ManifestPermissions>
  }

type Brc116Outcome is Data:
  Brc116Outcome{
    decision: WP.WalletDecision,
    route: PromptRoute,
    spent_ledger: +List<WP.OriginatorSpend>
  }

def manifest_pact_ids(m: Maybe<&2, ManifestPermissions>) -> +List<Perms.ProtocolId>:
  match m:
    case Some{ManifestPermissions{_, _, _, _, cp_protos}}: cp_protos
    case None{}: Nil{}

def missing_pact_protocols.step(is_l2: Bool, covered: Bool, +name: +List<U32>, rest: +List<+List<U32>>) -> +List<+List<U32>>:
  match is_l2 covered:
    case True{} False{}: Con{name, rest}
    case _ _: rest

def missing_pact_protocols(+ids: +List<Perms.ProtocolId>, +origin: +List<U32>, +peer: Perms.Counterparty, +tokens: +List<Perms.Token>, +now: Nat) -> +List<+List<U32>>:
  match ids:
    case Nil{}: Nil{}
    case +id <> tail:
      match id:
        case Perms.ProtocolId{+lvl, +name}:
          missing_pact_protocols.step(U32.is_eq(lvl, 2),
            Perms.has_token_fold(tokens, origin, Perms.ProtocolRequest{id, peer}, now),
            name, missing_pact_protocols(tail, origin, peer, tokens, now))

# BRC-116 §6.3 protocol inclusion: exact protocolID; Level 2 requires exact
# manifest counterparty; Level 1 ignores counterparty.
def manifest_proto_cp_ok(is_l2: Bool, +mcp: Maybe<&2, Perms.Counterparty>, +req_cp: Perms.Counterparty) -> Bool:
  match is_l2 mcp:
    case False{} _: True{}
    case True{} Some{cp}: WP.counterparty_eq(cp, req_cp)
    case True{} None{}: False{}

def manifest_proto_matches(+entry: ManifestProtocol, +req_id: Perms.ProtocolId, +req_cp: Perms.Counterparty) -> Bool:
  match entry:
    case ManifestProtocol{pid, mcp}:
      match req_id:
        case Perms.ProtocolId{+lvl, _}:
          WP.andb(WP.protocol_id_eq(pid, req_id), manifest_proto_cp_ok(U32.is_eq(lvl, 2), mcp, req_cp))

def any_manifest_proto(+entries: +List<ManifestProtocol>, +req_id: Perms.ProtocolId, +req_cp: Perms.Counterparty) -> Bool:
  match entries:
    case Nil{}: False{}
    case +h <> t:
      WP.or_bool(manifest_proto_matches(h, req_id, req_cp), any_manifest_proto(t, req_id, req_cp))

def any_manifest_basket(+bs: +List<+List<U32>>, +target: +List<U32>) -> Bool:
  match bs:
    case Nil{}: False{}
    case +h <> t:
      WP.or_bool(WP.bytes_eq(h, target), any_manifest_basket(t, target))

def manifest_cert_matches(+entry: ManifestCert, +ct: +List<U32>, +ver: +List<U32>, +fields: +List<+List<U32>>) -> Bool:
  match entry:
    case ManifestCert{mct, mver, mfields}:
      WP.andb(WP.andb(WP.bytes_eq(mct, ct), WP.bytes_eq(mver, ver)), fields_exact_set_eq(mfields, fields))

def any_manifest_cert(+entries: +List<ManifestCert>, +ct: +List<U32>, +ver: +List<U32>, +fields: +List<+List<U32>>) -> Bool:
  match entries:
    case Nil{}: False{}
    case +h <> t:
      WP.or_bool(manifest_cert_matches(h, ct, ver, fields), any_manifest_cert(t, ct, ver, fields))

def request_in_group_manifest(+m: ManifestPermissions, +op: WP.OperationScope) -> Bool:
  match m op:
    case ManifestPermissions{gp, _, _, _, _} WP.CryptoOp{pid, cp}:
      any_manifest_proto(gp, pid, cp)
    case ManifestPermissions{_, gb, _, _, _} WP.BasketOp{b}:
      any_manifest_basket(gb, b)
    case ManifestPermissions{_, _, gc, _, _} WP.CertificateOp{ct, ver, fs}:
      any_manifest_cert(gc, ct, ver, fs)
    case ManifestPermissions{_, _, _, Some{_}, _} WP.SpendOp{_}:
      True{}
    case _ _:
      False{}

# BRC-116 §6.4: ungranted Level 2 group protocols sharing the same counterparty.
def peer_grouped_missing.step(ok: Bool, +name: +List<U32>, rest: +List<+List<U32>>) -> +List<+List<U32>>:
  match ok:
    case True{}: Con{name, rest}
    case False{}: rest

def peer_grouped_missing(+entries: +List<ManifestProtocol>, +origin: +List<U32>, +peer: Perms.Counterparty, +tokens: +List<Perms.Token>, +now: Nat) -> +List<+List<U32>>:
  match entries:
    case Nil{}: Nil{}
    case +h <> t:
      match h:
        case ManifestProtocol{Perms.ProtocolId{+lvl, +name}, Some{+cp}}:
          want = WP.andb(WP.andb(U32.is_eq(lvl, 2), WP.counterparty_eq(cp, peer)),
            WP.notb(Perms.has_token_fold(tokens, origin, Perms.ProtocolRequest{Perms.ProtocolId{lvl, name}, peer}, now)))
          peer_grouped_missing.step(want, name, peer_grouped_missing(t, origin, peer, tokens, now))
        case _:
          peer_grouped_missing(t, origin, peer, tokens, now)

# BRC-116 §6.3 condition 4: at least one declared group permission is not yet granted.
def manifest_proto_ungranted.cp(mcp: Maybe<&2, Perms.Counterparty>) -> Perms.Counterparty:
  match mcp:
    case Some{cp}: cp
    case None{}: Perms.CpAnyone{}

def manifest_proto_ungranted(+entries: +List<ManifestProtocol>, +origin: +List<U32>, +tokens: +List<Perms.Token>, +now: Nat) -> Bool:
  match entries:
    case Nil{}: False{}
    case +h <> t:
      match h:
        case ManifestProtocol{Perms.ProtocolId{+lvl, +name}, mcp}:
          ungranted = WP.notb(Perms.has_token_fold(tokens, origin, Perms.ProtocolRequest{Perms.ProtocolId{lvl, name}, manifest_proto_ungranted.cp(mcp)}, now))
          WP.or_bool(ungranted, manifest_proto_ungranted(t, origin, tokens, now))

def manifest_basket_ungranted(+bs: +List<+List<U32>>, +origin: +List<U32>, +tokens: +List<Perms.Token>, +now: Nat) -> Bool:
  match bs:
    case Nil{}: False{}
    case +b <> t:
      WP.or_bool(WP.notb(Perms.has_token_fold(tokens, origin, Perms.BasketRequest{b}, now)),
        manifest_basket_ungranted(t, origin, tokens, now))

def manifest_cert_ungranted(+cs: +List<ManifestCert>, +origin: +List<U32>, +tokens: +List<Perms.Token>, +now: Nat) -> Bool:
  match cs:
    case Nil{}: False{}
    case ManifestCert{ct, ver, fs} <> t:
      WP.or_bool(WP.notb(Perms.has_token_fold(tokens, origin, Perms.CertificateRequest{ct, ver, fs}, now)),
        manifest_cert_ungranted(t, origin, tokens, now))

def manifest_spend_ungranted(+ms: Maybe<&2, U64.U64>, +origin: +List<U32>, +tokens: +List<Perms.Token>, +now: Nat) -> Bool:
  match ms:
    case None{}: False{}
    case Some{amt}:
      WP.notb(Perms.has_token_fold(tokens, origin, Perms.SpendingRequest{amt}, now))

def manifest_group_has_ungranted(+m: ManifestPermissions, +origin: +List<U32>, +tokens: +List<Perms.Token>, +now: Nat) -> Bool:
  match m:
    case ManifestPermissions{gp, gb, gc, gs, _}:
      WP.or_bool(manifest_proto_ungranted(gp, origin, tokens, now),
        WP.or_bool(manifest_basket_ungranted(gb, origin, tokens, now),
          WP.or_bool(manifest_cert_ungranted(gc, origin, tokens, now),
            manifest_spend_ungranted(gs, origin, tokens, now))))

def route_grouped_or_ind(in_group: Bool, has_missing: Bool) -> PromptRoute:
  match in_group has_missing:
    case True{} True{}: RouteGrouped{}
    case _ _: RouteIndividual{}

def route_peer_or_grouped.pick(+missing: +List<+List<U32>>, +m: ManifestPermissions, +origin: +List<U32>, +op: WP.OperationScope, +tokens: +List<Perms.Token>, +now: Nat) -> PromptRoute:
  match missing:
    case Nil{}: route_grouped_or_ind(request_in_group_manifest(m, op), manifest_group_has_ungranted(m, origin, tokens, now))
    case _: RoutePeerGrouped{missing}

def route_peer_or_grouped.chk(ok: Bool, +gp: +List<ManifestProtocol>, +peer: +List<U32>, +m: ManifestPermissions, +origin: +List<U32>, +op: WP.OperationScope, +tokens: +List<Perms.Token>, +now: Nat) -> PromptRoute:
  match ok:
    case True{}: route_peer_or_grouped.pick(peer_grouped_missing(gp, origin, Perms.CpKey{peer}, tokens, now), m, origin, op, tokens, now)
    case False{}: route_grouped_or_ind(request_in_group_manifest(m, op), manifest_group_has_ungranted(m, origin, tokens, now))

def route_peer_or_grouped(+m: ManifestPermissions, +origin: +List<U32>, +op: WP.OperationScope, +tokens: +List<Perms.Token>, +now: Nat) -> PromptRoute:
  match m op:
    case ManifestPermissions{+gp, _, _, _, _} WP.CryptoOp{Perms.ProtocolId{+lvl, +name}, Perms.CpKey{+peer}}:
      route_peer_or_grouped.chk(WP.andb(U32.is_eq(lvl, 2), any_manifest_proto(gp, Perms.ProtocolId{lvl, name}, Perms.CpKey{peer})), gp, peer, m, origin, op, tokens, now)
    case _ _:
      route_grouped_or_ind(request_in_group_manifest(m, op), manifest_group_has_ungranted(m, origin, tokens, now))

def route_pact_or_next.pick(+missing: +List<+List<U32>>, +m: ManifestPermissions, +origin: +List<U32>, +op: WP.OperationScope, +tokens: +List<Perms.Token>, +now: Nat) -> PromptRoute:
  match missing:
    case Nil{}: route_peer_or_grouped(m, origin, op, tokens, now)
    case _: RoutePact{missing}

def route_pact_or_next.chk(ok: Bool, +cp_protos: +List<Perms.ProtocolId>, +peer: +List<U32>, +m: ManifestPermissions, +origin: +List<U32>, +op: WP.OperationScope, +tokens: +List<Perms.Token>, +now: Nat) -> PromptRoute:
  match ok:
    case True{}: route_pact_or_next.pick(missing_pact_protocols(cp_protos, origin, Perms.CpKey{peer}, tokens, now), m, origin, op, tokens, now)
    case False{}: route_peer_or_grouped(m, origin, op, tokens, now)

def route_pact_or_next(pact_enabled: Bool, +m: ManifestPermissions, +origin: +List<U32>, +op: WP.OperationScope, +tokens: +List<Perms.Token>, +now: Nat) -> PromptRoute:
  match pact_enabled m op:
    case True{} ManifestPermissions{_, _, _, _, +cp_protos} WP.CryptoOp{Perms.ProtocolId{+lvl, +name}, Perms.CpKey{+peer}}:
      route_pact_or_next.chk(WP.andb(U32.is_eq(lvl, 2), Perms.pact_name_of(cp_protos, name)), cp_protos, peer, m, origin, op, tokens, now)
    case _ _ _:
      route_peer_or_grouped(m, origin, op, tokens, now)

def compute_prompt_route.manifest(grouped_enabled: Bool, pact_enabled: Bool, +origin: +List<U32>, +op: WP.OperationScope, +grants: +List<WP.WalletGrant>, +now: Nat, +manifest: Maybe<&2, ManifestPermissions>) -> PromptRoute:
  match grouped_enabled manifest:
    case True{} Some{m}:
      route_pact_or_next(pact_enabled, m, origin, op, WP.usable_tokens(grants), now)
    case _ _:
      RouteIndividual{}

def compute_prompt_route.exp(expired: Bool, grouped_enabled: Bool, pact_enabled: Bool, +origin: +List<U32>, +op: WP.OperationScope, +grants: +List<WP.WalletGrant>, +now: Nat, +manifest: Maybe<&2, ManifestPermissions>) -> PromptRoute:
  match expired:
    case True{}: RouteRenewal{}
    case False{}: compute_prompt_route.manifest(grouped_enabled, pact_enabled, origin, op, grants, now, manifest)

def compute_prompt_route(privileged: Bool, grouped_enabled: Bool, pact_enabled: Bool, +origin: +List<U32>, +op: WP.OperationScope, +grants: +List<WP.WalletGrant>, +now: Nat, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +manifest: Maybe<&2, ManifestPermissions>) -> PromptRoute:
  match privileged:
    case True{}: RouteIndividual{}
    case False{}:
      compute_prompt_route.exp(has_expired_matching_grant(grants, op, now, origin, prior_spent), grouped_enabled, pact_enabled, origin, op, grants, now, manifest)

def whitelist_matches_op(+wl: +List<Perms.WhitelistEntry>, +op: WP.OperationScope) -> Bool:
  match op:
    case WP.CryptoOp{Perms.ProtocolId{lvl, name}, Perms.CpKey{key}}:
      WP.andb(U32.is_eq(lvl, 2), Perms.whitelist_name_of(wl, Perms.CpKey{key}, name))
    case _:
      False{}

def evaluate_brc116.finish(+origin: +List<U32>, +op: WP.OperationScope, +ledger: +List<WP.OriginatorSpend>, +decision: WP.WalletDecision, +route: PromptRoute) -> Brc116Outcome:
  match decision:
    case WP.PermitAuthorized{reason}:
      Brc116Outcome{WP.PermitAuthorized{reason}, RouteNone{}, WP.record_authorized_spend(origin, op, ledger)}
    case other:
      Brc116Outcome{other, route, ledger}

def evaluate_brc116.post_seek(+origin: +List<U32>, +op: WP.OperationScope, privileged: Bool, grouped_enabled: Bool, pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +now: Nat, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +manifest: Maybe<&2, ManifestPermissions>, +decision: WP.WalletDecision) -> Brc116Outcome:
  match decision:
    case WP.PermitPromptRequired{reason}:
      evaluate_brc116.finish(origin, op, ledger, WP.PermitPromptRequired{reason},
        compute_prompt_route(privileged, grouped_enabled, pact_enabled, origin, op, grants, now, prior_spent, manifest))
    case other:
      evaluate_brc116.finish(origin, op, ledger, other, RouteNone{})

def evaluate_brc116.pact_gate(pact_enabled: Bool, privileged: Bool, +origin: +List<U32>, +op: WP.OperationScope, +grants: +List<WP.WalletGrant>, +now: Nat, +manifest: Maybe<&2, ManifestPermissions>, +decision: WP.WalletDecision) -> WP.WalletDecision:
  match pact_enabled privileged:
    case True{} False{}:
      WP.require_pact(decision, WP.missing_pact(origin, op, grants, now, manifest_pact_ids(manifest)))
    case _ _:
      decision

def evaluate_brc116.eff_grants(privileged: Bool, +grants: +List<WP.WalletGrant>) -> +List<WP.WalletGrant>:
  match privileged:
    case True{}: Nil{}
    case False{}: grants

def evaluate_brc116.s8(wl_hit: Bool, +origin: +List<U32>, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +now: Nat, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match wl_hit:
    case True{}: evaluate_brc116.finish(origin, op, ledger, WP.PermitAuthorized{"whitelisted"}, RouteNone{})
    case False{}:
      d0 = WP.decide_wallet_grants(eff_grants, origin, op, now, ledger, WP.PermitPromptRequired{"no matching grant"})
      d1 = evaluate_brc116.pact_gate(pact_enabled, privileged, origin, op, eff_grants, now, manifest, d0)
      evaluate_brc116.post_seek(origin, op, privileged, grouped_enabled, pact_enabled, grants, now, ledger, prior_spent, manifest, WP.respect_seek(d1, seek))

def evaluate_brc116.s7(seek_off: Bool, +origin: +List<U32>, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +now: Nat, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match seek_off:
    case True{}: evaluate_brc116.finish(origin, op, ledger, WP.PermitAuthorized{"seeking-disabled"}, RouteNone{})
    case False{}: evaluate_brc116.s8(WP.andb(WP.notb(privileged), whitelist_matches_op(whitelist, op)), origin, op, privileged, seek, grouped_enabled, pact_enabled, grants, eff_grants, now, ledger, prior_spent, manifest)

def evaluate_brc116.s6(ev: Maybe<&2, Bool>, +origin: +List<U32>, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +seeking_disabled: Bool, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +now: Nat, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match ev:
    case Some{False{}}: Brc116Outcome{WP.PermitDenied{"approval-denied"}, RouteNone{}, ledger}
    case Some{True{}}:
      d = evaluate_brc116.pact_gate(pact_enabled, privileged, origin, op, eff_grants, now, manifest, WP.PermitAuthorized{"approval-event"})
      evaluate_brc116.post_seek(origin, op, privileged, grouped_enabled, pact_enabled, grants, now, ledger, prior_spent, manifest, WP.respect_seek(d, seek))
    case None{}:
      evaluate_brc116.s7(WP.andb(seeking_disabled, WP.notb(privileged)), origin, op, privileged, seek, grouped_enabled, pact_enabled, grants, eff_grants, now, ledger, prior_spent, whitelist, manifest)

def evaluate_brc116.s5(is_l0: Bool, +origin: +List<U32>, +method: Methods.Method, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +seeking_disabled: Bool, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +events: +List<WP.ApprovalEvent>, +now: Nat, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match is_l0:
    case True{}: Brc116Outcome{WP.PermitAuthorized{"security-level-0"}, RouteNone{}, ledger}
    case False{}: evaluate_brc116.s6(WP.find_event(events, origin, method, op), origin, op, privileged, seek, seeking_disabled, grouped_enabled, pact_enabled, grants, eff_grants, now, ledger, prior_spent, whitelist, manifest)

def evaluate_brc116.s4(unk_ext: Bool, +origin: +List<U32>, +method: Methods.Method, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +seeking_disabled: Bool, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +events: +List<WP.ApprovalEvent>, +now: Nat, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match unk_ext:
    case True{}: Brc116Outcome{WP.PermitUnknownExtension{"unknown extension"}, RouteNone{}, ledger}
    case False{}: evaluate_brc116.s5(WP.level0_open(op), origin, method, op, privileged, seek, seeking_disabled, grouped_enabled, pact_enabled, grants, eff_grants, events, now, ledger, prior_spent, whitelist, manifest)

def evaluate_brc116.s3(reserved: Bool, +origin: +List<U32>, +method: Methods.Method, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +seeking_disabled: Bool, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +events: +List<WP.ApprovalEvent>, +now: Nat, +registry: +List<Modulos.RegistryEntry>, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match reserved:
    case True{}: Brc116Outcome{WP.PermitDenied{"reserved resource"}, RouteNone{}, ledger}
    case False{}: evaluate_brc116.s4(WP.unknown_extension(op, registry), origin, method, op, privileged, seek, seeking_disabled, grouped_enabled, pact_enabled, grants, eff_grants, events, now, ledger, prior_spent, whitelist, manifest)

def evaluate_brc116.s2(is_status: Bool, is_admin: Bool, +origin: +List<U32>, +method: Methods.Method, +op: WP.OperationScope, +privileged: Bool, +seek: Maybe<&2, Bool>, +seeking_disabled: Bool, +grouped_enabled: Bool, +pact_enabled: Bool, +grants: +List<WP.WalletGrant>, +eff_grants: +List<WP.WalletGrant>, +events: +List<WP.ApprovalEvent>, +now: Nat, +registry: +List<Modulos.RegistryEntry>, +ledger: +List<WP.OriginatorSpend>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  match is_status is_admin:
    case True{} _: Brc116Outcome{WP.PermitAuthorized{"status-method"}, RouteNone{}, ledger}
    case False{} True{}: evaluate_brc116.finish(origin, op, ledger, WP.PermitAuthorized{"admin-originator"}, RouteNone{})
    case False{} False{}: evaluate_brc116.s3(WP.resource_reserved(op), origin, method, op, privileged, seek, seeking_disabled, grouped_enabled, pact_enabled, grants, eff_grants, events, now, registry, ledger, prior_spent, whitelist, manifest)

def evaluate_brc116.s1(empty_orig: Bool, kind_ok: Bool, lvl_ok: Bool, cp_ok: Bool, +req: Brc116Request) -> Brc116Outcome:
  match empty_orig kind_ok lvl_ok cp_ok req:
    case True{} _ _ _ Brc116Request{_, _, _, _, _, _, _, _, _, _, _, _, _, ledger, _, _}:
      Brc116Outcome{WP.PermitDenied{"missing origin"}, RouteNone{}, ledger}
    case False{} False{} _ _ Brc116Request{_, _, _, _, _, _, _, _, _, _, _, _, _, ledger, _, _}:
      Brc116Outcome{WP.PermitDenied{"method/op mismatch"}, RouteNone{}, ledger}
    case False{} True{} False{} _ Brc116Request{_, _, _, _, _, _, _, _, _, _, _, _, _, ledger, _, _}:
      Brc116Outcome{WP.PermitDenied{"unsupported security level"}, RouteNone{}, ledger}
    case False{} True{} True{} False{} Brc116Request{_, _, _, _, _, _, _, _, _, _, _, _, _, ledger, _, _}:
      Brc116Outcome{WP.PermitDenied{"invalid counterparty"}, RouteNone{}, ledger}
    case False{} True{} True{} True{} Brc116Request{+origin, +method, +op, +privileged, +seek, +is_admin, +seeking_disabled, +grouped_enabled, +pact_enabled, +grants, +events, +now, +registry, +ledger, +whitelist, +manifest}:
      evaluate_brc116.s2(WP.status_method(method), is_admin, origin, method, op, privileged, seek, seeking_disabled, grouped_enabled, pact_enabled, grants, evaluate_brc116.eff_grants(privileged, grants), events, now, registry, ledger, WP.ledger_spent_sum(ledger, origin), whitelist, manifest)

def evaluate_brc116(+req: Brc116Request) -> Brc116Outcome:
  match req:
    case Brc116Request{+origin, +method, +op, _, _, _, _, _, _, _, _, _, _, _, _, _}:
      evaluate_brc116.s1(WP.bytes_eq(origin, []), WP.final_kind_check(method, op), WP.op_supported(op), op_counterparty_valid(op), req)

# 64-bit UNIX epoch wrapper for real C/JS/wallet callers (zero Peano overhead).
def evaluate_brc116_u64(+origin: +List<U32>, +method: Methods.Method, +op: WP.OperationScope, privileged: Bool, seek: Maybe<&2, Bool>, is_admin: Bool, seeking_disabled: Bool, grouped_enabled: Bool, pact_enabled: Bool, +grants64: +List<WalletGrant64>, +events: +List<WP.ApprovalEvent>, +now64: U64.U64, +registry: +List<Modulos.RegistryEntry>, +ledger: +List<WP.OriginatorSpend>, +whitelist: +List<Perms.WhitelistEntry>, +manifest: Maybe<&2, ManifestPermissions>) -> Brc116Outcome:
  evaluate_brc116(Brc116Request{
    origin, method, op, privileged, seek, is_admin, seeking_disabled, grouped_enabled, pact_enabled,
    project_grants_u64(grants64, now64), events, 2n, registry, ledger, whitelist, manifest
  })
