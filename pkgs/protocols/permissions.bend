import Base
import ./common.bend as Common
import ../primitives/u64.bend as U64

# ==============================================================================
# BRC-73 / BRC-116 permission decision boundary (bsv-plan-cat-permissions)
# References: ReferenceRepos/BRCs/wallet/0073.md (BRC-73 Group Permissions)
#             ReferenceRepos/BRCs/wallet/0116.md (BRC-116 normative spec)
#
# Model: deterministic eval over SUPPLIED data. No token store, no manifest
# fetch, no UI, no clock reads, no JSON parsing. The decision outcome is one of
# three distinct families: Granted{} | Denied{} | PromptNeeded{}.
# PACT (counterparty trust, Level 2 only) is supplied as counterparty_policy
# plus a supplied `pact_set` (the Level 2 protocols declared in the manifest's
# metanet.counterpartyPermissions). UI is an adapter duty; this boundary never
# calls it.
# ==============================================================================

# ---- boolean combinator helpers ---------------------------------------------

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

# ---- Nat comparisons (structural recursion, ordered match) -------------------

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

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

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

def le_nat(a: Nat, b: Nat) -> Bool:
  le_nat.go(a, b, True{})

def gt_nat(+a: Nat, +b: Nat) -> Bool:
  andb(notb(le_nat(a, b)), notb(eq_nat(a, b)))

# ---- byte list equality / prefix --------------------------------------------

def byte_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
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
          byte_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  byte_eq.go(a, b, True{})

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

# ---- U64 compare via Base Cmp -----------------------------------------------

def bytes_starts_with(+bs: +List<U32>, +pre: +List<U32>) -> Bool:
  bytes_starts_with.go(bs, pre, True{})

def u64_eq.chk(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

# ==============================================================================
# Types
# ==============================================================================

type ProtocolId is Data:
  ProtocolId{level: U32, name: +List<U32>}

type Counterparty is Data:
  CpSelf{}
  CpAnyone{}
  CpKey{key: +List<U32>}

def cp_eq.self_(+b: Counterparty) -> Bool:
  match b:
    case CpSelf{}:
      True{}
    case _:
      False{}

def cp_eq.anyone(+b: Counterparty) -> Bool:
  match b:
    case CpAnyone{}:
      True{}
    case _:
      False{}

def cp_eq.key(+key: +List<U32>, +b: Counterparty) -> Bool:
  match b:
    case CpKey{key2}:
      bytes_eq(key, key2)
    case _:
      False{}

def cp_eq(+a: Counterparty, +b: Counterparty) -> Bool:
  match a:
    case CpSelf{}:
      cp_eq.self_(b)
    case CpAnyone{}:
      cp_eq.anyone(b)
    case CpKey{+key}:
      cp_eq.key(key, b)

type RequestKind is Data:
  ProtocolRequest{protocol_id: ProtocolId, counterparty: Counterparty}
  BasketRequest{basket: +List<U32>}
  CertificateRequest{cert_type: +List<U32>, verifier: +List<U32>, fields: +List<+List<U32>>}
  SpendingRequest{satoshis: U64.U64}

type TokenScope is Data:
  ProtocolToken{level: U32, name: +List<U32>, counterparty: Counterparty}
  BasketToken{basket: +List<U32>}
  CertificateToken{cert_type: +List<U32>, verifier: +List<U32>}
  CertificateFieldsToken{cert_type: +List<U32>, verifier: +List<U32>, granted_fields: +List<+List<U32>>}
  SpendingToken{authorized_satoshis: U64.U64}

type Token is Data:
  Token{originator: +List<U32>, expiry: Nat, scope: TokenScope}

type CounterpartyPolicy is Data:
  AllowAny{}
  RequirePact{}
  PactDeny{}

type WhitelistEntry is Data:
  WhitelistEntry{counterparty: Counterparty, protocol_name: +List<U32>}

type Decision is Data:
  Granted{reason: String}
  Denied{reason: String}
  PromptNeeded{reason: String}

type AskInput is Data:
  AskInput{originator: +List<U32>, kind: RequestKind, counterparty_policy: CounterpartyPolicy, is_admin: Bool, seeking_disabled: Bool, tokens: +List<Token>, now: Nat, whitelist: +List<WhitelistEntry>, pact_set: +List<ProtocolId>}

# ==============================================================================
# Token scope matching, validity
# ==============================================================================

def fields_eq.go(+a: +List<+List<U32>>, +b: +List<+List<U32>>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +h <> t:
      match b:
        case Nil{}:
          False{}
        case +h2 <> t2:
          fields_eq.go(t, t2, andb(eq, bytes_eq(h, h2)))

def fields_eq(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> Bool:
  fields_eq.go(a, b, True{})

def protocol_level_eq(+id: ProtocolId, level: U32) -> Bool:
  match id:
    case ProtocolId{l, _}:
      U32.is_eq(l, level)

def protocol_name_of(+id: ProtocolId) -> +List<U32>:
  match id:
    case ProtocolId{_, n}:
      n

def scope_level_eq.basket(+kind: RequestKind, +basket: +List<U32>) -> Bool:
  match kind:
    case BasketRequest{req_basket}:
      bytes_eq(req_basket, basket)
    case _:
      False{}

def field_member(+target: +List<U32>, +granted: +List<+List<U32>>) -> Bool:
  match granted:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(bytes_eq(h, target), field_member(target, t))

def fields_covered.go(+granted: +List<+List<U32>>, +requested: +List<+List<U32>>, ok: Bool) -> Bool:
  match requested:
    case Nil{}:
      ok
    case +h <> t:
      fields_covered.go(granted, t, andb(ok, field_member(h, granted)))

def fields_covered(+granted: +List<+List<U32>>, +requested: +List<+List<U32>>) -> Bool:
  fields_covered.go(granted, requested, True{})

def has_fields(+fields: +List<+List<U32>>) -> Bool:
  match fields:
    case Nil{}:
      False{}
    case _:
      True{}

def scope_level_eq.certificate(+kind: RequestKind, +cert_type: +List<U32>, +verifier: +List<U32>) -> Bool:
  match kind:
    case CertificateRequest{c, v, fields}:
      andb(andb(bytes_eq(c, cert_type), bytes_eq(v, verifier)), notb(has_fields(fields)))
    case _:
      False{}

def fields_bytes_ok(+fields: +List<+List<U32>>) -> Bool:
  match fields:
    case Nil{}:
      True{}
    case +field <> rest:
      Common.bytes_ok(field) && fields_bytes_ok(rest)

def scope_level_eq.certificate_fields(+kind: RequestKind, +cert_type: +List<U32>, +verifier: +List<U32>, +granted_fields: +List<+List<U32>>) -> Bool:
  match kind:
    case CertificateRequest{c, v, fields}:
      andb(andb(bytes_eq(c, cert_type), bytes_eq(v, verifier)), andb(fields_bytes_ok(granted_fields), fields_covered(granted_fields, fields)))
    case _:
      False{}

# BRC-116 §4.2. In this stateless token matcher the amount must be the
# current month's cumulative total including the new request. The wallet
# engine adds the originator's prior spend with checked U64 arithmetic.
def within_allowance(cmp: Cmp) -> Bool:
  match cmp:
    case GT{}: False{}
    case _: True{}

def scope_level_eq.spending(+kind: RequestKind, monthly: U64.U64) -> Bool:
  match kind:
    case SpendingRequest{satoshis}:
      within_allowance(U64.cmp_u64(satoshis, monthly))
    case _:
      False{}

def name_eq(+id: ProtocolId, +name: +List<U32>) -> Bool:
  match id:
    case ProtocolId{_, n}:
      bytes_eq(n, name)

def scope_level_eq.protocol(+kind: RequestKind, +level: U32, +name: +List<U32>, +counterparty: Counterparty) -> Bool:
  match kind:
    case ProtocolRequest{protocol_id, req_crtp}:
      andb(andb(protocol_level_eq(protocol_id, level), name_eq(protocol_id, name)), (U32.is_eq(level, 1) || cp_eq(req_crtp, counterparty)))
    case _:
      False{}

def scope_level_eq(+scope: TokenScope, +kind: RequestKind) -> Bool:
  match scope:
    case ProtocolToken{level, name, counterparty}:
      scope_level_eq.protocol(kind, level, name, counterparty)
    case BasketToken{basket}:
      scope_level_eq.basket(kind, basket)
    case CertificateToken{cert_type, verifier}:
      scope_level_eq.certificate(kind, cert_type, verifier)
    case CertificateFieldsToken{cert_type, verifier, granted_fields}:
      scope_level_eq.certificate_fields(kind, cert_type, verifier, granted_fields)
    case SpendingToken{authorized_satoshis}:
      scope_level_eq.spending(kind, authorized_satoshis)

def token_expiry_of(+t: Token) -> Nat:
  match t:
    case Token{_, expiry, _}:
      expiry

def token_scope_of(+t: Token) -> TokenScope:
  match t:
    case Token{_, _, s}:
      s

def token_originator_of(+t: Token) -> +List<U32>:
  match t:
    case Token{originator, _, _}:
      originator

def token_expired.chk(+t: Token, +now: Nat, never: Bool) -> Bool:
  match never:
    case True{}:
      False{}
    case False{}:
      gt_nat(now, token_expiry_of(t))

def token_expired(+t: Token, +now: Nat) -> Bool:
  token_expired.chk(t, now, eq_nat(token_expiry_of(t), 0n))

def token_named(+t: Token, +originator: +List<U32>, +kind: RequestKind) -> Bool:
  andb(bytes_eq(token_originator_of(t), originator), scope_level_eq(token_scope_of(t), kind))

def token_valid(+t: Token, +now: Nat) -> Bool:
  match t:
    case Token{_, expiry, SpendingToken{_}}:
      eq_nat(expiry, 0n)
    case _:
      notb(token_expired(t, now))

# ==============================================================================
# Decision flow (ordered precedence)
# ==============================================================================

def has_token_fold(+nodes: +List<Token>, +originator: +List<U32>, +kind: RequestKind, +now: Nat) -> Bool:
  match nodes:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(andb(token_named(h, originator, kind), token_valid(h, now)), has_token_fold(t, originator, kind, now))

def whitelist_name_of(+entries: +List<WhitelistEntry>, +counterparty: Counterparty, +name: +List<U32>) -> Bool:
  match entries:
    case Nil{}:
      False{}
    case +h <> t:
      match h:
        case WhitelistEntry{cp, pn}:
          or_bool(andb(cp_eq(cp, counterparty), bytes_eq(pn, name)), whitelist_name_of(t, counterparty, name))

def pact_name_of(+pact_set: +List<ProtocolId>, +name: +List<U32>) -> Bool:
  match pact_set:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(protocol_level_eq(h, 2) && bytes_eq(protocol_name_of(h), name), pact_name_of(t, name))

# BRC-116 §5: the host supplies the applicable manifest protocol set.
# One Level 2 token cannot substitute for the remaining peer grants.
def pact_complete(ids: +List<ProtocolId>, +origin: +List<U32>, +peer: Counterparty, +tokens: +List<Token>, +now: Nat) -> Bool:
  match ids:
    case Nil{}: True{}
    case +id <> tail:
      (notb(protocol_level_eq(id, 2)) || has_token_fold(tokens, origin, ProtocolRequest{id, peer}, now)) && pact_complete(tail, origin, peer, tokens, now)

def pact_missing(origin: +List<U32>, kind: RequestKind, policy: CounterpartyPolicy, tokens: +List<Token>, now: Nat, +ids: +List<ProtocolId>) -> Bool:
  match kind policy:
    case ProtocolRequest{ProtocolId{level, name}, CpKey{peer}} RequirePact{}:
      U32.is_eq(level, 2) && pact_name_of(ids, name) && notb(pact_complete(ids, origin, CpKey{peer}, tokens, now))
    case _ _:
      False{}

def is_reserved_prefix(+bs: +List<U32>) -> Bool:
  bytes_starts_with(bs, [97, 100, 109, 105, 110]) || bytes_starts_with(bs, [112, 32])

def admin_reserved_protocol(+id: ProtocolId) -> Bool:
  match id:
    case ProtocolId{_, n}:
      bytes_starts_with(n, [97, 100, 109, 105, 110])

def admin_reserved_request(+kind: RequestKind) -> Bool:
  match kind:
    case ProtocolRequest{ProtocolId{_, n}, _}:
      is_reserved_prefix(n)
    case BasketRequest{+basket}:
      is_reserved_prefix(basket) || bytes_eq(basket, [100, 101, 102, 97, 117, 108, 116])
    case CertificateRequest{_, _, _}:
      False{}
    case SpendingRequest{_}:
      False{}

def decide_pact_protocol3b(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, in_set: Bool) -> Decision:
  match in_set:
    case True{}:
      PromptNeeded{"pact_needed"}
    case False{}:
      PromptNeeded{"individual"}

def decide_pact_protocol3a(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, +counterparty_policy: CounterpartyPolicy, in_set: Bool) -> Decision:
  match counterparty_policy:
    case RequirePact{}:
      decide_pact_protocol3b(originator, protocol_id, counterparty, in_set)
    case _:
      PromptNeeded{"individual"}

def decide_pact_protocol3(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, +counterparty_policy: CounterpartyPolicy, +pact_set: +List<ProtocolId>) -> Decision:
  decide_pact_protocol3a(originator, protocol_id, counterparty, counterparty_policy, pact_name_of(pact_set, protocol_name_of(protocol_id)))

def decide_pact_protocol2(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, +counterparty_policy: CounterpartyPolicy, +now: Nat, +pact_set: +List<ProtocolId>, level_one: Bool) -> Decision:
  match level_one:
    case True{}:
      PromptNeeded{"individual"}
    case False{}:
      decide_pact_protocol3(originator, protocol_id, counterparty, counterparty_policy, pact_set)

def decide_pact_protocol(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, +counterparty_policy: CounterpartyPolicy, +now: Nat, +pact_set: +List<ProtocolId>) -> Decision:
  match counterparty:
    case CpKey{_}:
      decide_pact_protocol2(originator, protocol_id, counterparty, counterparty_policy, now, pact_set, notb(protocol_level_eq(protocol_id, 2)))
    case _:
      PromptNeeded{"individual"}

def decide_pact(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  match kind:
    case ProtocolRequest{protocol_id, counterparty}:
      decide_pact_protocol(originator, protocol_id, counterparty, counterparty_policy, now, pact_set)
    case _:
      PromptNeeded{"grouped"}

def decide_whitelist_protocol2(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, +counterparty_policy: CounterpartyPolicy, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>, whitelisted: Bool) -> Decision:
  match whitelisted:
    case True{}:
      Granted{"whitelisted"}
    case False{}:
      decide_pact(originator, ProtocolRequest{protocol_id, counterparty}, counterparty_policy, now, whitelist, pact_set)

def is_explicit_key(+c: Counterparty) -> Bool:
  match c:
    case CpKey{_}:
      True{}
    case _:
      False{}

def decide_whitelist_protocol(+originator: +List<U32>, +protocol_id: ProtocolId, +counterparty: Counterparty, +counterparty_policy: CounterpartyPolicy, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  decide_whitelist_protocol2(originator, protocol_id, counterparty, counterparty_policy, now, whitelist, pact_set,
    is_explicit_key(counterparty) && protocol_level_eq(protocol_id, 2) && whitelist_name_of(whitelist, counterparty, protocol_name_of(protocol_id)))

def decide_whitelist(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  match kind:
    case ProtocolRequest{protocol_id, counterparty}:
      decide_whitelist_protocol(originator, protocol_id, counterparty, counterparty_policy, tokens, now, whitelist, pact_set)
    case _:
      decide_pact(originator, kind, counterparty_policy, now, whitelist, pact_set)

def decide_token2(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>, tokenized: Bool) -> Decision:
  match tokenized:
    case True{}:
      Granted{"token_matched"}
    case False{}:
      decide_whitelist(originator, kind, counterparty_policy, tokens, now, whitelist, pact_set)

def decide_token(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  +matched = has_token_fold(tokens, originator, kind, now)
  decide_token2(originator, kind, counterparty_policy, tokens, now, whitelist, pact_set, matched && notb(pact_missing(originator, kind, counterparty_policy, tokens, now, pact_set)))

def decide_pact_deny(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, +seeking_disabled: Bool, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  # BRC-116 §§4.1 and 5.3: peer policy applies to external Level 2
  # interactions only. It cannot veto an unrelated app-wide grant.
  match kind counterparty_policy:
    case ProtocolRequest{ProtocolId{0, _}, _} _:
      Granted{"security_level_0"}
    case ProtocolRequest{ProtocolId{2, _}, CpKey{_}} PactDeny{}:
      Denied{"counterparty_denied"}
    case _ _:
      decide_token(originator, kind, counterparty_policy, tokens, now, whitelist, pact_set)

def decide_seeking(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, seeking_disabled: Bool, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  match seeking_disabled:
    case True{}:
      Granted{"seeking_disabled"}
    case False{}:
      decide_pact_deny(originator, kind, counterparty_policy, seeking_disabled, tokens, now, whitelist, pact_set)

def decide_reserved2(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, seeking_disabled: Bool, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>, reserved: Bool) -> Decision:
  match reserved:
    case True{}:
      Denied{"admin_reserved"}
    case False{}:
      decide_seeking(originator, kind, counterparty_policy, seeking_disabled, tokens, now, whitelist, pact_set)

def decide_reserved(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, seeking_disabled: Bool, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  decide_reserved2(originator, kind, counterparty_policy, seeking_disabled, tokens, now, whitelist, pact_set, admin_reserved_request(kind))

def counterparty_bytes_ok(+counterparty: Counterparty) -> Bool:
  match counterparty:
    case CpKey{key}:
      Common.bytes_ok(key)
    case _:
      True{}

def request_bytes_ok(+kind: RequestKind) -> Bool:
  match kind:
    case ProtocolRequest{protocol_id, counterparty}:
      match protocol_id:
        case ProtocolId{level, name}:
          Common.bytes_ok(name) && counterparty_bytes_ok(counterparty)
    case BasketRequest{basket}:
      Common.bytes_ok(basket)
    case CertificateRequest{cert_type, verifier, fields}:
      Common.bytes_ok(cert_type) && Common.bytes_ok(verifier) && fields_bytes_ok(fields)
    case SpendingRequest{_}:
      True{}

def decide_admin.checked(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, valid: Bool, is_admin: Bool, seeking_disabled: Bool, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  match valid is_admin:
    case False{} _:
      Denied{"invalid_bytes"}
    case True{} True{}:
      Granted{"admin_originator"}
    case True{} False{}:
      decide_reserved(originator, kind, counterparty_policy, seeking_disabled, tokens, now, whitelist, pact_set)

def decide_admin(+originator: +List<U32>, +kind: RequestKind, +counterparty_policy: CounterpartyPolicy, is_admin: Bool, seeking_disabled: Bool, +tokens: +List<Token>, +now: Nat, +whitelist: +List<WhitelistEntry>, +pact_set: +List<ProtocolId>) -> Decision:
  decide_admin.checked(originator, kind, counterparty_policy, Common.bytes_ok(originator) && request_bytes_ok(kind), is_admin, seeking_disabled, tokens, now, whitelist, pact_set)

def decide(+ask: AskInput) -> Decision:
  match ask:
    case AskInput{originator, kind, counterparty_policy, is_admin, seeking_disabled, tokens, now, whitelist, pact_set}:
      decide_admin(originator, kind, counterparty_policy, is_admin, seeking_disabled, tokens, now, whitelist, pact_set)

def decision_str(+d: Decision) -> String:
  match d:
    case Granted{reason}:
      "granted:" ++ reason
    case Denied{reason}:
      "denied:" ++ reason
    case PromptNeeded{reason}:
      "prompt-needed:" ++ reason

# ==============================================================================
# Host ports (PACT mechanics, token store, manifest fetch, UI)
# ==============================================================================

type PermissionPortAvailability is Data:
  PermissionUnavailable{}
  PermissionAvailable{}

def admin_basket_availability() -> PermissionPortAvailability:
  PermissionUnavailable{}

def manifest_fetch_availability() -> PermissionPortAvailability:
  PermissionUnavailable{}

def pact_write_availability() -> PermissionPortAvailability:
  PermissionUnavailable{}

def prompt_availability() -> PermissionPortAvailability:
  PermissionUnavailable{}

def permission_port_str(+p: PermissionPortAvailability) -> String:
  match p:
    case PermissionUnavailable{}:
      "unavailable"
    case PermissionAvailable{}:
      "available"
