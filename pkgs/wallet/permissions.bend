import Base
import ../primitives/u64.bend as U64
import ../protocols/modules.bend as Modulos
import ../protocols/permissions.bend as Perms
import ./method_types.bend as Methods

# ==============================================================================
# BRC-100 method permissions (bsv-plan-wallet-permissions / bsv-plan-wallet-brc100-permissions)
# References: ReferenceRepos/BRCs/wallet/0100.md (BRC-100 wallet interface)
#             ReferenceRepos/BRCs/wallet/0116.md (BRC-116 wallet permissions & DSAP)
#             ReferenceRepos/BRCs/key-derivation/0043.md (BRC-43 security levels)
#             ReferenceRepos/BRCs/wallet/0073.md (BRC-73 grouped permissions)
#             ReferenceRepos/BRCs/wallet/0123.md (BRC-123 basket scheme registry)
#             ReferenceRepos/BRCs/wallet/0098.md, 0099.md, 0111.md (extension schemes)
#             ReferenceRepos/ts-stack/packages/sdk/src/wallet/KeyDeriver.ts
#
# WHAT THIS MODULE IS
#   * One pure wallet authorization decision and stateful DSAP spend accounting
#     transition over an EXPLICIT input: originator (app), requested method,
#     requested operation scope, grants (authenticated approval state supplied
#     by the host), originator-bound approval events (user actions), the clock,
#     the extension-scheme registry, and the cumulative monthly spend ledger.
#   * Security-level behavior follows BRC-43: level 0 protocols need no grant
#     (unless they use an unregistered/malformed `p ` extension per BRC-98);
#     level 1 protocols need an originator grant (counterparty not checked);
#     level 2 protocols need an originator+counterparty grant.
#   * Extension schemes named by a protocol name or basket `p <scheme> <payload>`
#     are parsed preserving multi-token payloads and recognized ONLY when the
#     exact scheme ID is Registered in the supplied registry for the matching
#     namespace (BRC-98 ProtocolScheme, BRC-99/123 BasketScheme). Reserved,
#     malformed, payload-less, or unknown schemes fail closed regardless of
#     security level.
#   * A prompt request (PermitPromptRequired) is NOT an authorization. Actual
#     user approval is a distinct typed record (ApprovalEvent) bound to the
#     originator and exact operation scope, supplied only by the host.
#   * Cumulative DSAP spending (BRC-116 §4.2): SpendingToken grants check
#     `prior_spent + requested <= authorized` using checked U64 arithmetic
#     (overflow fails closed, never wraps). `apply_wallet_perm` appends
#     authorized SpendOp amounts to the originator's spend ledger.
#   * Revocation is enforced: a revoked grant is never a match, regardless of
#     expiry or scope.
#   * The requested BRC-100 method is bound to the operation family it can
#     carry; cross-family pairs are rejected.
#
# WHAT THIS MODULE IS NOT
#   * Not a prompt UI, network client, or token-store reader. Grants and the
#     monthly spend ledger are supplied canonical state; caches are never
#     authoritative.
#   * No verification of approval-event authenticity or signatures; the host
#     asserts them. This boundary decides over the supplied bytes only.
# ==============================================================================

# --------------------------------------------------------------------------
# Small helpers (local; kept in dependency order)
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

def or_bool2(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def or_bool(+a: Bool, +b: Bool) -> Bool:
  or_bool2(a, b)

def imp_bool(+a: Bool, +b: Bool) -> Bool:
  or_bool2(notb(a), b)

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

# Exact byte-list equality (both lists must end together; never prefix-matches).
def bytes_eq_go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq_go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq_go(a, b, True{})

def field_in_list_go(+target: +List<U32>, +xs: +List<+List<U32>>, hit: Bool) -> Bool:
  match xs:
    case Nil{}:
      hit
    case +h <> t:
      field_in_list_go(target, t, or_bool2(hit, bytes_eq(target, h)))

def field_in_list(+target: +List<U32>, +xs: +List<+List<U32>>) -> Bool:
  field_in_list_go(target, xs, False{})

def fields_covered_go(+granted: +List<+List<U32>>, +requested: +List<+List<U32>>, ok: Bool) -> Bool:
  match requested:
    case Nil{}:
      ok
    case +h <> t:
      fields_covered_go(granted, t, andb(ok, field_in_list(h, granted)))

def fields_covered(+granted: +List<+List<U32>>, +requested: +List<+List<U32>>) -> Bool:
  fields_covered_go(granted, requested, True{})

def fields_eq_go(+a: +List<+List<U32>>, +b: +List<+List<U32>>, eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          fields_eq_go(xa, xb, andb(eq, bytes_eq(x, y)))

def fields_eq(+a: +List<+List<U32>>, +b: +List<+List<U32>>) -> Bool:
  fields_eq_go(a, b, True{})

# --------------------------------------------------------------------------

def u64_ge_go(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq_go(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_ge(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_ge_go(U64.cmp_u64(a, b))

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq_go(U64.cmp_u64(a, b))

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def u64_add_res(+acc: Result<&2, &2, U64.AmountError, U64.U64>, +amt: U64.U64) -> Result<&2, &2, U64.AmountError, U64.U64>:
  match acc:
    case Done{v}:
      U64.add(v, amt)
    case Fail{e}:
      Fail{e}

def is_112(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      U32.is_eq(h, 112)

def is_32(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      U32.is_eq(h, 32)

def starts_p_space_rest2(+rest: +List<U32>, at_space: Bool) -> Bool:
  match at_space:
    case True{}:
      True{}
    case False{}:
      False{}

def starts_p_space_rest(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +_ <> rest:
      starts_p_space_rest2(rest, is_32(rest))

def starts_p_space_inner(+bs: +List<U32>, at_p: Bool) -> Bool:
  match at_p:
    case True{}:
      starts_p_space_rest(bs)
    case False{}:
      False{}

def starts_p_space(+bs: +List<U32>) -> Bool:
  starts_p_space_inner(bs, is_112(bs))

def drop2(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +_ <> rest:
      match rest:
        case Nil{}:
          Nil{}
        case +_ <> rest2:
          rest2

def drop_p_space_inner(+bs: +List<U32>, at_prefix: Bool) -> +List<U32>:
  match at_prefix:
    case True{}:
      drop2(bs)
    case False{}:
      bs

def drop_p_space(+bs: +List<U32>) -> +List<U32>:
  drop_p_space_inner(bs, starts_p_space(bs))

def rev.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev.go(t, Con{h, acc})

# Collect leading bytes strictly before the first ASCII space (0x20),
# never appending the separating space to the extracted token.
def collect_until_space_step(+h: U32, is_space: Bool, +rest: +List<U32>) -> +List<U32>:
  match is_space:
    case True{}:
      Nil{}
    case False{}:
      Con{h, rest}

def collect_until_space(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +h <> t:
      collect_until_space_step(h, U32.is_eq(h, 32), collect_until_space(t))

def first_word(+bs: +List<U32>) -> +List<U32>:
  collect_until_space(bs)

# --------------------------------------------------------------------------
# Domain types
# --------------------------------------------------------------------------

type OperationScope is Data:
  CryptoOp{protocol_id: Perms.ProtocolId, counterparty: Perms.Counterparty}
  BasketOp{basket: +List<U32>}
  CertificateOp{cert_type: +List<U32>, verifier: +List<U32>, fields: +List<+List<U32>>}
  SpendOp{satoshis: U64.U64}
  StatusOp{}

type OpKind is Data:
  CryptoKind{}
  BasketKind{}
  CertificateKind{}
  SpendKind{}
  StatusKind{}

type WalletGrant is Data:
  WalletGrant{token: Perms.Token, revoked: Bool}

# BRC-100 / BRC-116 §3.1: every approval/denial event is bound to an
# originator. W6-A02: the event is also bound to the exact BRC-100 method
# it was decided for and must carry a non-empty nonce (the fresh decision
# token for this call); an event minted for another method, or with no
# nonce, is not a match. Single-use consumption of the nonce and prompt
# authenticity remain host duties (see RequestPolicy); this boundary
# decides over the supplied bytes only.
type ApprovalEvent is Data:
  ApprovalEvent{originator: +List<U32>, approved: Bool, op: OperationScope, method: Methods.Method, nonce: +List<U32>}

# BRC-116 §4.2: cumulative monthly DSAP spend ledger entry per originator.
type OriginatorSpend is Data:
  OriginatorSpend{originator: +List<U32>, satoshis: U64.U64}

type WalletDecision is Data:
  PermitAuthorized{reason: String}
  PermitDenied{reason: String}
  PermitPromptRequired{reason: String}
  PermitUnknownExtension{reason: String}

type WalletPermitInput is Data:
  WalletPermitInput{originator: +List<U32>, method: Methods.Method, op: OperationScope, grants: +List<WalletGrant>, events: +List<ApprovalEvent>, now: Nat, registry: +List<Modulos.RegistryEntry>, spent_ledger: +List<OriginatorSpend>}

type WalletPermitResult is Data:
  WalletPermitResult{decision: WalletDecision, spent_ledger: +List<OriginatorSpend>}

def result_decision(+r: WalletPermitResult) -> WalletDecision:
  match r:
    case WalletPermitResult{decision, _}:
      decision

def result_ledger(+r: WalletPermitResult) -> +List<OriginatorSpend>:
  match r:
    case WalletPermitResult{_, ledger}:
      ledger

def op_kind(+op: OperationScope) -> OpKind:
  match op:
    case CryptoOp{_, _}:
      CryptoKind{}
    case BasketOp{_}:
      BasketKind{}
    case CertificateOp{_, _, _}:
      CertificateKind{}
    case SpendOp{_}:
      SpendKind{}
    case StatusOp{}:
      StatusKind{}

def method_kind(+m: Methods.Method) -> OpKind:
  match m:
    case Methods.GetPublicKey{}:
      CryptoKind{}
    case Methods.RevealCounterpartyKeyLinkage{}:
      CryptoKind{}
    case Methods.RevealSpecificKeyLinkage{}:
      CryptoKind{}
    case Methods.Encrypt{}:
      CryptoKind{}
    case Methods.Decrypt{}:
      CryptoKind{}
    case Methods.CreateHmac{}:
      CryptoKind{}
    case Methods.VerifyHmac{}:
      CryptoKind{}
    case Methods.CreateSignature{}:
      CryptoKind{}
    case Methods.VerifySignature{}:
      CryptoKind{}
    case Methods.CreateAction{}:
      SpendKind{}
    case Methods.SignAction{}:
      SpendKind{}
    case Methods.AbortAction{}:
      SpendKind{}
    case Methods.ListActions{}:
      SpendKind{}
    case Methods.InternalizeAction{}:
      BasketKind{}
    case Methods.ListOutputs{}:
      BasketKind{}
    case Methods.RelinquishOutput{}:
      BasketKind{}
    case Methods.AcquireCertificate{}:
      CertificateKind{}
    case Methods.ListCertificates{}:
      CertificateKind{}
    case Methods.ProveCertificate{}:
      CertificateKind{}
    case Methods.RelinquishCertificate{}:
      CertificateKind{}
    case Methods.DiscoverByIdentityKey{}:
      CertificateKind{}
    case Methods.DiscoverByAttributes{}:
      CertificateKind{}
    case Methods.IsAuthenticated{}:
      StatusKind{}
    case Methods.WaitForAuthentication{}:
      StatusKind{}
    case Methods.GetHeight{}:
      StatusKind{}
    case Methods.GetHeaderForHeight{}:
      StatusKind{}
    case Methods.GetNetwork{}:
      StatusKind{}
    case Methods.GetVersion{}:
      StatusKind{}

# Bytewise exact operation-scope equality.

def protocol_id_eq(+a: Perms.ProtocolId, +b: Perms.ProtocolId) -> Bool:
  match a:
    case Perms.ProtocolId{l1, n1}:
      match b:
        case Perms.ProtocolId{l2, n2}:
          andb(U32.is_eq(l1, l2), bytes_eq(n1, n2))

def cp_eq_self(+b: Perms.Counterparty) -> Bool:
  match b:
    case Perms.CpSelf{}:
      True{}
    case _:
      False{}

def cp_eq_anyone(+b: Perms.Counterparty) -> Bool:
  match b:
    case Perms.CpAnyone{}:
      True{}
    case _:
      False{}

def cp_eq_key(+key: +List<U32>, +b: Perms.Counterparty) -> Bool:
  match b:
    case Perms.CpKey{key2}:
      bytes_eq(key, key2)
    case _:
      False{}

def counterparty_eq(+a: Perms.Counterparty, +b: Perms.Counterparty) -> Bool:
  match a:
    case Perms.CpSelf{}:
      cp_eq_self(b)
    case Perms.CpAnyone{}:
      cp_eq_anyone(b)
    case Perms.CpKey{+key}:
      cp_eq_key(key, b)

def op_eq_go(+a: OperationScope, +b: OperationScope, eq: Bool) -> Bool:
  match a:
    case CryptoOp{pa, ca}:
      match b:
        case CryptoOp{pb, cb}:
          andb(andb(protocol_id_eq(pa, pb), counterparty_eq(ca, cb)), eq)
        case _:
          False{}
    case BasketOp{ba}:
      match b:
        case BasketOp{bb}:
          andb(bytes_eq(ba, bb), eq)
        case _:
          False{}
    case CertificateOp{cta, cva, fa}:
      match b:
        case CertificateOp{ctb, cvb, fb}:
          andb(andb(andb(bytes_eq(cta, ctb), bytes_eq(cva, cvb)), fields_eq(fa, fb)), eq)
        case _:
          False{}
    case SpendOp{sa}:
      match b:
        case SpendOp{sb}:
          andb(u64_eq(sa, sb), eq)
        case _:
          False{}
    case StatusOp{}:
      match b:
        case StatusOp{}:
          eq
        case _:
          False{}

def op_eq(+a: OperationScope, +b: OperationScope) -> Bool:
  op_eq_go(a, b, True{})

# ==============================================================================
# Cumulative DSAP spend ledger (BRC-116 §4.2)
# ==============================================================================

def spend_entry_originator(+s: OriginatorSpend) -> +List<U32>:
  match s:
    case OriginatorSpend{orig, _}:
      orig

def spend_entry_satoshis(+s: OriginatorSpend) -> U64.U64:
  match s:
    case OriginatorSpend{_, sats}:
      sats

def filter_ledger_step(+h: OriginatorSpend, match_orig: Bool, +rest: +List<OriginatorSpend>) -> +List<OriginatorSpend>:
  match match_orig:
    case True{}:
      Con{h, rest}
    case False{}:
      rest

def filter_ledger_for_originator(+ledger: +List<OriginatorSpend>, +originator: +List<U32>) -> +List<OriginatorSpend>:
  match ledger:
    case Nil{}:
      Nil{}
    case +h <> t:
      filter_ledger_step(h, bytes_eq(spend_entry_originator(h), originator), filter_ledger_for_originator(t, originator))

def ledger_spent_step(+sats: U64.U64, match_orig: Bool, +rest_sum: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, U64.AmountError, U64.U64>:
  match match_orig:
    case True{}:
      u64_add_res(rest_sum, sats)
    case False{}:
      rest_sum

def ledger_spent_sum(+ledger: +List<OriginatorSpend>, +originator: +List<U32>) -> Result<&2, &2, U64.AmountError, U64.U64>:
  match ledger:
    case Nil{}:
      Done{u64_zero()}
    case +h <> t:
      ledger_spent_step(spend_entry_satoshis(h), bytes_eq(spend_entry_originator(h), originator), ledger_spent_sum(t, originator))

def spending_within_limit(+authorized: U64.U64, +new_total: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match new_total:
    case Done{total}:
      u64_ge(authorized, total)
    case Fail{_}:
      False{}

def spending_allowed_checked(+authorized: U64.U64, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>, +requested: U64.U64) -> Bool:
  match prior_spent:
    case Done{spent}:
      spending_within_limit(authorized, U64.add(spent, requested))
    case Fail{_}:
      False{}

# ==============================================================================
# Grant matching (BRC-43/BRC-116 scoping rules; exact byte comparison + DSAP)
# ==============================================================================

def token_live(+t: Perms.Token, now: Nat) -> Bool:
  Perms.token_valid(t, now)

def is_level_2(+level: U32) -> Bool:
  U32.is_eq(level, 2)

def cp_gate_lvl2_go(is_two: Bool, +tc: Perms.Counterparty, +counterparty: Perms.Counterparty) -> Bool:
  match is_two:
    case True{}:
      counterparty_eq(tc, counterparty)
    case False{}:
      True{}

def cp_gate_lvl2(level: U32, +tc: Perms.Counterparty, +counterparty: Perms.Counterparty) -> Bool:
  cp_gate_lvl2_go(is_level_2(level), tc, counterparty)

def basket_token_matches(+t: Perms.TokenScope, +basket: +List<U32>) -> Bool:
  match t:
    case Perms.BasketToken{b}:
      bytes_eq(b, basket)
    case _:
      False{}

def basket_scope_matches(+originator: +List<U32>, +scope: Perms.TokenScope, +basket: +List<U32>) -> Bool:
  basket_token_matches(scope, basket)

def no_requested_fields(+fields: +List<+List<U32>>) -> Bool:
  match fields:
    case Nil{}:
      True{}
    case _:
      False{}

def scope_cert_pick(+scope: Perms.TokenScope, +cert_type: +List<U32>, +verifier: +List<U32>, +fields: +List<+List<U32>>) -> Bool:
  match scope:
    case Perms.CertificateFieldsToken{ct, v, granted_fields}:
      andb(andb(bytes_eq(ct, cert_type), bytes_eq(v, verifier)), fields_covered(granted_fields, fields))
    case Perms.CertificateToken{ct, v}:
      andb(andb(bytes_eq(ct, cert_type), bytes_eq(v, verifier)), no_requested_fields(fields))
    case _:
      False{}

def certificate_scope_matches(+originator: +List<U32>, +scope: Perms.TokenScope, +cert_type: +List<U32>, +verifier: +List<U32>, +fields: +List<+List<U32>>) -> Bool:
  scope_cert_pick(scope, cert_type, verifier, fields)

def spending_scope_matches(+originator: +List<U32>, +scope: Perms.TokenScope, +satoshis: U64.U64, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match scope:
    case Perms.SpendingToken{authorized}:
      spending_allowed_checked(authorized, prior_spent, satoshis)
    case _:
      False{}

def protocol_token_matches(+t: Perms.TokenScope, +level: U32, +name: +List<U32>, +counterparty: Perms.Counterparty) -> Bool:
  match t:
    case Perms.ProtocolToken{l, n, tc}:
      andb(andb(U32.is_eq(l, level), bytes_eq(n, name)), cp_gate_lvl2(level, tc, counterparty))
    case _:
      False{}

def crypto_scope_matches_lvl(+originator: +List<U32>, +scope: Perms.TokenScope, level: U32, +name: +List<U32>, +counterparty: Perms.Counterparty, is_zero: Bool) -> Bool:
  match is_zero:
    case True{}:
      True{}
    case False{}:
      protocol_token_matches(scope, level, name, counterparty)

def crypto_scope_matches(+originator: +List<U32>, +scope: Perms.TokenScope, +protocol_id: Perms.ProtocolId, +counterparty: Perms.Counterparty) -> Bool:
  match protocol_id:
    case Perms.ProtocolId{level, name}:
      crypto_scope_matches_lvl(originator, scope, level, name, counterparty, U32.is_eq(level, 0))

def scope_matches_scope(+originator: +List<U32>, +scope: Perms.TokenScope, +op: OperationScope, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match op:
    case CryptoOp{protocol_id, counterparty}:
      crypto_scope_matches(originator, scope, protocol_id, counterparty)
    case BasketOp{basket}:
      basket_scope_matches(originator, scope, basket)
    case CertificateOp{cert_type, verifier, fields}:
      certificate_scope_matches(originator, scope, cert_type, verifier, fields)
    case SpendOp{satoshis}:
      spending_scope_matches(originator, scope, satoshis, prior_spent)
    case StatusOp{}:
      True{}

def grant_live(+g: WalletGrant, now: Nat) -> Bool:
  match g:
    case WalletGrant{token, revoked}:
      andb(notb(revoked), token_live(token, now))

def scope_matches_live2(+token_originator: +List<U32>, expiry: Nat, +scope: Perms.TokenScope, +op: OperationScope, now: Nat, +requesting_originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  andb(bytes_eq(token_originator, requesting_originator), andb(Perms.token_valid(Perms.Token{token_originator, expiry, scope}, now), scope_matches_scope(token_originator, scope, op, prior_spent)))

def scope_matches_live(+token: Perms.Token, +op: OperationScope, now: Nat, +requesting_originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match token:
    case Perms.Token{originator, expiry, scope}:
      scope_matches_live2(originator, expiry, scope, op, now, requesting_originator, prior_spent)

def scope_matches_go(+token: Perms.Token, revoked: Bool, +op: OperationScope, now: Nat, +requesting_originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match revoked:
    case True{}:
      False{}
    case False{}:
      scope_matches_live(token, op, now, requesting_originator, prior_spent)

def scope_matches(+g: WalletGrant, +op: OperationScope, now: Nat, +requesting_originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match g:
    case WalletGrant{token, revoked}:
      scope_matches_go(token, revoked, op, now, requesting_originator, prior_spent)

def any_grant_matches.go(+grants: +List<WalletGrant>, +op: OperationScope, +now: Nat, hit: Bool, +requesting_originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  match grants:
    case Nil{}:
      hit
    case +g <> t:
      any_grant_matches.go(t, op, now, or_bool(hit, scope_matches(g, op, now, requesting_originator, prior_spent)), requesting_originator, prior_spent)

def any_grant_matches(+grants: +List<WalletGrant>, +op: OperationScope, +now: Nat, +requesting_originator: +List<U32>, +prior_spent: Result<&2, &2, U64.AmountError, U64.U64>) -> Bool:
  any_grant_matches.go(grants, op, now, False{}, requesting_originator, prior_spent)

# ==============================================================================
# Approval events (originator-bound per BRC-100 / BRC-116 §3.1)
# ==============================================================================

def e_originator(+e: ApprovalEvent) -> +List<U32>:
  match e:
    case ApprovalEvent{originator, _, _, _, _}:
      originator

def e_approved(+e: ApprovalEvent) -> Bool:
  match e:
    case ApprovalEvent{_, approved, _, _, _}:
      approved

def e_op(+e: ApprovalEvent) -> OperationScope:
  match e:
    case ApprovalEvent{_, _, op, _, _}:
      op

def e_method(+e: ApprovalEvent) -> Methods.Method:
  match e:
    case ApprovalEvent{_, _, _, method, _}:
      method

def e_nonce(+e: ApprovalEvent) -> +List<U32>:
  match e:
    case ApprovalEvent{_, _, _, _, nonce}:
      nonce

def nonce_present(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _ <> _:
      True{}

def event_nonce_ok(+e: ApprovalEvent) -> Bool:
  nonce_present(e_nonce(e))

def method_index(+m: Methods.Method) -> U32:
  match m:
    case Methods.CreateAction{}: 0
    case Methods.SignAction{}: 1
    case Methods.AbortAction{}: 2
    case Methods.ListActions{}: 3
    case Methods.InternalizeAction{}: 4
    case Methods.ListOutputs{}: 5
    case Methods.RelinquishOutput{}: 6
    case Methods.GetPublicKey{}: 7
    case Methods.RevealCounterpartyKeyLinkage{}: 8
    case Methods.RevealSpecificKeyLinkage{}: 9
    case Methods.Encrypt{}: 10
    case Methods.Decrypt{}: 11
    case Methods.CreateHmac{}: 12
    case Methods.VerifyHmac{}: 13
    case Methods.CreateSignature{}: 14
    case Methods.VerifySignature{}: 15
    case Methods.AcquireCertificate{}: 16
    case Methods.ListCertificates{}: 17
    case Methods.ProveCertificate{}: 18
    case Methods.RelinquishCertificate{}: 19
    case Methods.DiscoverByIdentityKey{}: 20
    case Methods.DiscoverByAttributes{}: 21
    case Methods.IsAuthenticated{}: 22
    case Methods.WaitForAuthentication{}: 23
    case Methods.GetHeight{}: 24
    case Methods.GetHeaderForHeight{}: 25
    case Methods.GetNetwork{}: 26
    case Methods.GetVersion{}: 27

def method_eq(+a: Methods.Method, +b: Methods.Method) -> Bool:
  U32.is_eq(method_index(a), method_index(b))

def is_none_bool(+m: Maybe<&2, Bool>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def filter_events_step(+h: ApprovalEvent, match_orig: Bool, +rest: +List<ApprovalEvent>) -> +List<ApprovalEvent>:
  match match_orig:
    case True{}:
      Con{h, rest}
    case False{}:
      rest

def filter_events_for_originator(+events: +List<ApprovalEvent>, +originator: +List<U32>) -> +List<ApprovalEvent>:
  match events:
    case Nil{}:
      Nil{}
    case +h <> t:
      filter_events_step(h, bytes_eq(e_originator(h), originator), filter_events_for_originator(t, originator))

def fresh_event_pick(+e: ApprovalEvent, op_match: Bool) -> Maybe<&2, Bool>:
  match op_match:
    case True{}:
      Some{e_approved(e)}
    case False{}:
      None{}

def fresh_event_match4(+e: ApprovalEvent, +method: Methods.Method, +op: OperationScope) -> Maybe<&2, Bool>:
  fresh_event_pick(e, andb(andb(method_eq(e_method(e), method), event_nonce_ok(e)), op_eq(e_op(e), op)))

def fresh_event_origin(+e: ApprovalEvent, orig_match: Bool, +method: Methods.Method, +op: OperationScope) -> Maybe<&2, Bool>:
  match orig_match:
    case True{}:
      fresh_event_match4(e, method, op)
    case False{}:
      None{}

def fresh_event_go(+e: ApprovalEvent, +originator: +List<U32>, +method: Methods.Method, +op: OperationScope) -> Maybe<&2, Bool>:
  fresh_event_origin(e, bytes_eq(e_originator(e), originator), method, op)

def fresh_event_hit2(+e: ApprovalEvent, +originator: +List<U32>, +method: Methods.Method, +op: OperationScope, hit: Maybe<&2, Bool>) -> Maybe<&2, Bool>:
  match hit:
    case Some{v}:
      Some{v}
    case None{}:
      fresh_event_go(e, originator, method, op)

def fresh_event(+e: ApprovalEvent, +originator: +List<U32>, +method: Methods.Method, +op: OperationScope, hit: Maybe<&2, Bool>) -> Maybe<&2, Bool>:
  fresh_event_hit2(e, originator, method, op, hit)

def find_event.go(+events: +List<ApprovalEvent>, +originator: +List<U32>, +method: Methods.Method, +op: OperationScope, hit: Maybe<&2, Bool>) -> Maybe<&2, Bool>:
  match events:
    case Nil{}:
      hit
    case +e <> t:
      find_event.go(t, originator, method, op, fresh_event(e, originator, method, op, hit))

def find_event(+events: +List<ApprovalEvent>, +originator: +List<U32>, +method: Methods.Method, +op: OperationScope) -> Maybe<&2, Bool>:
  find_event.go(events, originator, method, op, None{})

# ==============================================================================
# Extension scheme recognition (BRC-98 / BRC-99 / BRC-123)
# Uses Modulos.parse_extension (preserving multi-token payloads) + exact
# namespace-isolated registry lookup.
# ==============================================================================

def registry_hit_registered(+h: Modulos.RegistryHit) -> Bool:
  match h:
    case Modulos.Registered{_}:
      True{}
    case _:
      False{}

def registry_lookup_pick3(eq_bytes: Bool, +category: Modulos.SchemeCategory) -> Maybe<&2, Modulos.RegistryHit>:
  match eq_bytes:
    case True{}:
      Some{Modulos.registered_for_category(category)}
    case False{}:
      None{}

def registry_lookup_pick2(is_same_ns: Bool, eq_bytes: Bool, +category: Modulos.SchemeCategory) -> Maybe<&2, Modulos.RegistryHit>:
  match is_same_ns:
    case False{}:
      None{}
    case True{}:
      registry_lookup_pick3(eq_bytes, category)

def registry_lookup_pick(+found: Maybe<&2, Modulos.RegistryHit>, is_same_ns: Bool, eq_bytes: Bool, +category: Modulos.SchemeCategory) -> Maybe<&2, Modulos.RegistryHit>:
  match found:
    case Some{hit}:
      Some{hit}
    case None{}:
      registry_lookup_pick2(is_same_ns, eq_bytes, category)

def registry_lookup_exact.go(+entries: +List<Modulos.RegistryEntry>, +namespace: Modulos.ExtensionNamespace, +scheme_id: +List<U32>, +found: Maybe<&2, Modulos.RegistryHit>) -> Modulos.RegistryHit:
  match entries:
    case Nil{}:
      Modulos.registry_lookup.hit(found)
    case +h <> t:
      match h:
        case Modulos.RegistryEntry{ns, sid, category}:
          registry_lookup_exact.go(t, namespace, scheme_id,
            registry_lookup_pick(found, Modulos.namespace_eq(namespace, ns), bytes_eq(sid, scheme_id), category))

def registry_lookup_exact(+entries: +List<Modulos.RegistryEntry>, +namespace: Modulos.ExtensionNamespace, +scheme_id: +List<U32>) -> Modulos.RegistryHit:
  registry_lookup_exact.go(entries, namespace, scheme_id, None{})

def registry_lookup_basket(+registry: +List<Modulos.RegistryEntry>, +scheme: +List<U32>) -> Bool:
  registry_hit_registered(registry_lookup_exact(registry, Modulos.BasketScheme{}, scheme))

def registry_lookup_protocol(+registry: +List<Modulos.RegistryEntry>, +scheme: +List<U32>) -> Bool:
  registry_hit_registered(registry_lookup_exact(registry, Modulos.ProtocolScheme{}, scheme))

def parsed_ext_registered(+registry: +List<Modulos.RegistryEntry>, +ns: Modulos.ExtensionNamespace, +parsed: Modulos.ExtensionResult) -> Bool:
  match parsed:
    case Modulos.ExtensionOk{ext}:
      match ext:
        case Modulos.ParsedExtension{_, scheme_id, _}:
          registry_hit_registered(registry_lookup_exact(registry, ns, scheme_id))
    case Modulos.ExtensionFail{_}:
      False{}

def extension_name_go(+bs: +List<U32>, is_ext: Bool) -> Maybe<&2, +List<U32>>:
  match is_ext:
    case True{}:
      Some{first_word(drop_p_space(bs))}
    case False{}:
      None{}

def extension_name_or_none(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  extension_name_go(bs, starts_p_space(bs))

def protocol_ext_ok_go(+registry: +List<Modulos.RegistryEntry>, +name: +List<U32>, is_ext: Bool) -> Bool:
  match is_ext:
    case True{}:
      parsed_ext_registered(registry, Modulos.ProtocolScheme{}, Modulos.parse_protocol_id(name))
    case False{}:
      True{}

def protocol_ext_ok(+registry: +List<Modulos.RegistryEntry>, +name: +List<U32>) -> Bool:
  protocol_ext_ok_go(registry, name, starts_p_space(name))

def basket_ext_ok_go(+registry: +List<Modulos.RegistryEntry>, +basket: +List<U32>, is_ext: Bool) -> Bool:
  match is_ext:
    case True{}:
      parsed_ext_registered(registry, Modulos.BasketScheme{}, Modulos.parse_basket_id(basket))
    case False{}:
      True{}

def basket_ext_ok(+registry: +List<Modulos.RegistryEntry>, +basket: +List<U32>) -> Bool:
  basket_ext_ok_go(registry, basket, starts_p_space(basket))

def unknown_ext_crypto_inner(ok: Bool) -> Bool:
  match ok:
    case True{}:
      False{}
    case False{}:
      True{}

def unknown_ext_basket_go(ok: Bool) -> Bool:
  match ok:
    case True{}:
      False{}
    case False{}:
      True{}

def unknown_ext_crypto_go(+registry: +List<Modulos.RegistryEntry>, +name: +List<U32>, is_ext: Bool) -> Bool:
  match is_ext:
    case True{}:
      unknown_ext_crypto_inner(protocol_ext_ok(registry, name))
    case False{}:
      False{}

def unknown_ext_basket_at(+registry: +List<Modulos.RegistryEntry>, +basket: +List<U32>, is_ext: Bool) -> Bool:
  match is_ext:
    case True{}:
      unknown_ext_basket_go(basket_ext_ok(registry, basket))
    case False{}:
      False{}

def unknown_ext_crypto(+registry: +List<Modulos.RegistryEntry>, +p: Perms.ProtocolId) -> Bool:
  match p:
    case Perms.ProtocolId{_, name}:
      unknown_ext_crypto_go(registry, name, starts_p_space(name))

def unknown_ext_basket(+registry: +List<Modulos.RegistryEntry>, +basket: +List<U32>) -> Bool:
  unknown_ext_basket_at(registry, basket, starts_p_space(basket))

def unknown_extension(+op: OperationScope, +registry: +List<Modulos.RegistryEntry>) -> Bool:
  match op:
    case BasketOp{basket}:
      unknown_ext_basket(registry, basket)
    case CryptoOp{protocol_id, _}:
      unknown_ext_crypto(registry, protocol_id)
    case _:
      False{}

# ==============================================================================
# Decision and stateful DSAP accounting entrypoints
# ==============================================================================

def perm_decision_str(+d: WalletDecision) -> String:
  match d:
    case PermitAuthorized{reason}:
      "authorized:" ++ reason
    case PermitDenied{reason}:
      "denied:" ++ reason
    case PermitPromptRequired{reason}:
      "prompt-required:" ++ reason
    case PermitUnknownExtension{reason}:
      "unknown-extension:" ++ reason

def level_ok_go(+level: U32) -> Bool:
  or_bool2(or_bool2(U32.is_eq(level, 0), U32.is_eq(level, 1)), U32.is_eq(level, 2))

def level_ok(+p: Perms.ProtocolId) -> Bool:
  match p:
    case Perms.ProtocolId{level, _}:
      level_ok_go(level)

def op_supported(+op: OperationScope) -> Bool:
  match op:
    case CryptoOp{protocol_id, _}:
      level_ok(protocol_id)
    case _:
      True{}

def kind_index(+k: OpKind) -> U32:
  match k:
    case CryptoKind{}:
      0
    case BasketKind{}:
      1
    case CertificateKind{}:
      2
    case SpendKind{}:
      3
    case StatusKind{}:
      4

def kind_ok_inner(a: U32, b: U32) -> Bool:
  U32.is_eq(a, b)

def kind_ok_go(+m: OpKind, +o: OpKind) -> Bool:
  kind_ok_inner(kind_index(m), kind_index(o))

def status_method(+m: Methods.Method) -> Bool:
  kind_ok_go(method_kind(m), StatusKind{})

def method_op_kind_ok(+m: Methods.Method, +op: OperationScope) -> Bool:
  kind_ok_go(method_kind(m), op_kind(op))

def final_kind_check(+method: Methods.Method, +op: OperationScope) -> Bool:
  method_op_kind_ok(method, op)

def level0_inner(+p: Perms.ProtocolId) -> Bool:
  match p:
    case Perms.ProtocolId{level, _}:
      U32.is_eq(level, 0)

def level0_go(+op: OperationScope) -> Bool:
  match op:
    case CryptoOp{protocol_id, _}:
      level0_inner(protocol_id)
    case _:
      False{}

def level0_open(+op: OperationScope) -> Bool:
  level0_go(op)

def decide_wallet_with_events(event_found: Maybe<&2, Bool>) -> WalletDecision:
  match event_found:
    case Some{approved}:
      match approved:
        case True{}:
          PermitAuthorized{"approval-event"}
        case False{}:
          PermitDenied{"approval-denied"}
    case None{}:
      PermitPromptRequired{"no matching grant"}

def decide_wallet_grants2(+grants: +List<WalletGrant>, +op: OperationScope, now: Nat, fallback: WalletDecision, any_grant: Bool) -> WalletDecision:
  match any_grant:
    case True{}:
      PermitAuthorized{"grant-matched"}
    case False{}:
      fallback

def decide_wallet_grants(+grants: +List<WalletGrant>, +originator: +List<U32>, +op: OperationScope, +now: Nat, +spent_ledger: +List<OriginatorSpend>, fallback: WalletDecision) -> WalletDecision:
  decide_wallet_grants2(grants, op, now, fallback, any_grant_matches(grants, op, now, originator, ledger_spent_sum(spent_ledger, originator)))

def decide_wallet_step3(+originator: +List<U32>, +method: Methods.Method, +op: OperationScope, +grants: +List<WalletGrant>, now: Nat, +spent_ledger: +List<OriginatorSpend>, with_events: WalletDecision) -> WalletDecision:
  match with_events:
    case PermitAuthorized{reason}:
      PermitAuthorized{reason}
    case PermitDenied{reason}:
      PermitDenied{reason}
    case _:
      decide_wallet_grants(grants, originator, op, now, spent_ledger, with_events)

def decide_wallet_step2(+originator: +List<U32>, +method: Methods.Method, +op: OperationScope, +grants: +List<WalletGrant>, +events: +List<ApprovalEvent>, now: Nat, +spent_ledger: +List<OriginatorSpend>, unknown_ext: Bool, level0: Bool) -> WalletDecision:
  match unknown_ext:
    case True{}:
      PermitUnknownExtension{"unknown extension"}
    case False{}:
      match level0:
        case True{}:
          PermitAuthorized{"security-level-0"}
        case False{}:
          decide_wallet_step3(originator, method, op, grants, now, spent_ledger, decide_wallet_with_events(find_event(events, originator, method, op)))

def decide_wallet_step1(+originator: +List<U32>, +method: Methods.Method, +op: OperationScope, +grants: +List<WalletGrant>, +events: +List<ApprovalEvent>, now: Nat, +spent_ledger: +List<OriginatorSpend>, kind_ok: Bool, level_ok: Bool, status_ok: Bool, level0: Bool, unknown_ext: Bool) -> WalletDecision:
  match kind_ok:
    case False{}:
      PermitDenied{"method/op mismatch"}
    case True{}:
      match level_ok:
        case False{}:
          PermitDenied{"unsupported security level"}
        case True{}:
          match status_ok:
            case True{}:
              PermitAuthorized{"status-method"}
            case False{}:
              decide_wallet_step2(originator, method, op, grants, events, now, spent_ledger, unknown_ext, level0)

def decide_wallet_perm(+input: WalletPermitInput) -> WalletDecision:
  match input:
    case WalletPermitInput{originator, method, op, grants, events, now, registry, spent_ledger}:
      decide_wallet_step1(originator, method, op, grants, events, now, spent_ledger,
        final_kind_check(method, op),
        op_supported(op),
        status_method(method),
        level0_open(op),
        unknown_extension(op, registry))

# Stateful DSAP allowance accounting step:
# Only an authorized SpendOp appends OriginatorSpend{originator, satoshis} to
# the cumulative ledger; denied/prompt/unknown-extension and non-spend ops
# leave the ledger unchanged.
def record_authorized_spend(+originator: +List<U32>, +op: OperationScope, +ledger: +List<OriginatorSpend>) -> +List<OriginatorSpend>:
  match op:
    case SpendOp{satoshis}:
      Con{OriginatorSpend{originator, satoshis}, ledger}
    case _:
      ledger

def apply_wallet_perm_step(+originator: +List<U32>, +op: OperationScope, +ledger: +List<OriginatorSpend>, +decision: WalletDecision) -> WalletPermitResult:
  match decision:
    case PermitAuthorized{reason}:
      WalletPermitResult{PermitAuthorized{reason}, record_authorized_spend(originator, op, ledger)}
    case PermitDenied{reason}:
      WalletPermitResult{PermitDenied{reason}, ledger}
    case PermitPromptRequired{reason}:
      WalletPermitResult{PermitPromptRequired{reason}, ledger}
    case PermitUnknownExtension{reason}:
      WalletPermitResult{PermitUnknownExtension{reason}, ledger}

# BRC-100 caller preference, distinct from a BRC-116 wallet policy
# disabling an entire permission category. It can suppress a prompt only.
def respect_seek(+decision: WalletDecision, seek: Maybe<&2, Bool>) -> WalletDecision:
  match decision seek:
    case PermitPromptRequired{_} Some{False{}}:
      PermitDenied{"permission required and seeking disabled"}
    case _ _:
      decision

# Host inputs for one authenticated call. Supply only fresh prompt outcomes
# for this call, the current calendar month's ledger, and the applicable
# manifest peer protocols. The host serializes commits with wallet state.
type RequestPolicy is Data:
  RequestPolicy{originator: +List<U32>, grants: +List<WalletGrant>, events: +List<ApprovalEvent>, now: Nat, registry: +List<Modulos.RegistryEntry>, spent_ledger: +List<OriginatorSpend>, pact_set: +List<Perms.ProtocolId>}

def usable_tokens(grants: +List<WalletGrant>) -> +List<Perms.Token>:
  match grants:
    case Nil{}: []
    case WalletGrant{t, False{}} <> tail: Con{t, usable_tokens(tail)}
    case _ <> tail: usable_tokens(tail)

def missing_pact(origin: +List<U32>, op: OperationScope, grants: +List<WalletGrant>, now: Nat, ids: +List<Perms.ProtocolId>) -> Bool:
  match op:
    case CryptoOp{id, cp}:
      Perms.pact_missing(origin, Perms.ProtocolRequest{id, cp}, Perms.RequirePact{}, usable_tokens(grants), now, ids)
    case _:
      False{}

def require_pact(+decision: WalletDecision, missing: Bool) -> WalletDecision:
  match decision missing:
    case PermitAuthorized{_} True{}: PermitPromptRequired{"pact_needed"}
    case PermitPromptRequired{_} True{}: PermitPromptRequired{"pact_needed"}
    case _ _: decision

def resource_reserved(op: OperationScope) -> Bool:
  match op:
    case BasketOp{+basket}:
      Perms.bytes_starts_with(basket, [97, 100, 109, 105, 110]) || bytes_eq(basket, [100, 101, 102, 97, 117, 108, 116])
    case CryptoOp{id, _}:
      Perms.admin_reserved_protocol(id)
    case _: False{}

def request_guard(invalid: Bool, decision: WalletDecision) -> WalletDecision:
  match invalid:
    case True{}: PermitDenied{"missing origin or reserved resource"}
    case False{}: decision

def decide_request(policy: RequestPolicy, method: Methods.Method, +op: OperationScope) -> WalletDecision:
  match policy:
    case RequestPolicy{+origin, +grants, events, +now, registry, ledger, ids}:
      request_guard(bytes_eq(origin, []) || resource_reserved(op),
        require_pact(decide_wallet_perm(WalletPermitInput{origin, method, op, grants, events, now, registry, ledger}), missing_pact(origin, op, grants, now, ids)))

def apply_wallet_perm(+input: WalletPermitInput) -> WalletPermitResult:
  match input:
    case WalletPermitInput{+originator, method, +op, grants, events, now, registry, +spent_ledger}:
      apply_wallet_perm_step(originator, op, spent_ledger,
        decide_wallet_perm(WalletPermitInput{originator, method, op, grants, events, now, registry, spent_ledger}))
