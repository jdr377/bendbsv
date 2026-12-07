# ==============================================================================
# BRC-206 (Wallet-Native Rabin Signatures) / BRC-229 (Wallet-Native Elliptic
# Curve Point Multiplication) - BRC-98 module request/result boundary.
# bsv-plan-cat-wallet-math
#
# Validates both module request types, verifies public Rabin transcripts and
# performs ECPM using a root supplied by the trusted wallet after authorization.
# Rabin private key generation and signing remain host ports.
# ==============================================================================

import Base
import ../crypto/brc43_contract.bend as Brc43
import ../crypto/brc42_limb.bend as Brc42Limb
import ../crypto/secp256k1_limb.bend as SecpLimb
import ../crypto/public_key.bend as Sec
import ../crypto/scalar256.bend as Scalar
import ../crypto/inverse256.bend as Inverse
import ../crypto/rabin.bend as Rabin
import ./modules.bend as Modules
import ./common.bend as Common

# --------------------------------------------------------------------------
# Small helpers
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

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def code_of(c: Char) -> U32:
  match c:
    case Chr{x}:
      x

def cmp_lt_or(acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      LT{}
    case r:
      r

def cmp_gt_or(acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      GT{}
    case r:
      r

def cmp_prefer(state: Cmp, c: Cmp) -> Cmp:
  match state:
    case EQ{}:
      c
    case r:
      r

def cmp_is_lt(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def rev_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_bytes.go(t, Con{h, acc})

type PermissionLabel is Data:
  Ordinary{}
  Privileged{}

def secp256k1_p() -> +List<U32>:
  # FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F
  [255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 254, 255, 255, 252, 47]

type Counterparty is Data:
  SelfPeer{}
  AnyonePeer{}
  KeyPeer{pubkey: +List<U32>}

type WalletMathPort is Data:
  WalletMathUnavailable{}
  WalletMathAvailable{}

def field_len_le(+n: U32) -> +List<U32>:
  [U32.and(n, 255), U32.and(U32.shrn(n, 8n), 255)]

type WalletMathError is Data:
  MethodMismatch{}
  BadOperation{}
  BadBits{}
  BadLogicalId{}
  BadKeyId{}
  BadPlaintext{}
  BadPointWidth{}
  BadPointPrefix{}
  BadPointXRange{}
  BadPointEncoding{}
  BadSecurityLevel{}
  BadCounterparty{}
  BadPrivilegedReason{}
  ReservedNamespace{}

type WalletMathOk is Data:
  RabinOk{}
  EcpmOk{}

def logical_leading_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      notb(U32.is_eq(h, 32))

def logical_trailing_go(+t: +List<U32>, +h: U32) -> Bool:
  match t:
    case Nil{}:
      notb(U32.is_eq(h, 32))
    case +h2 <> t2:
      logical_trailing_go(t2, h2)

def starts_bytes_go(+pref: +List<U32>, +s: String, ok: Bool) -> Bool:
  match pref:
    case Nil{}:
      ok
    case +p <> pt:
      match s:
        case SNil{}:
          False{}
        case SCon{c, rest}:
          match c:
            case Chr{x}:
              starts_bytes_go(pt, rest, andb(ok, U32.is_eq(x, p)))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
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
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def list_starts_with.go(+pref: +List<U32>, +xs: +List<U32>, ok: Bool) -> Bool:
  match pref:
    case Nil{}:
      ok
    case +p <> pt:
      match xs:
        case Nil{}:
          False{}
        case +x <> xt:
          list_starts_with.go(pt, xt, andb(ok, U32.is_eq(x, p)))

def logical_double_spaces_ok(+bs: +List<U32>, prev_space: Bool, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      +is_space = U32.is_eq(h, 32)
      +new_ok = andb(ok, notb(andb(is_space, prev_space)))
      logical_double_spaces_ok(t, is_space, new_ok)

def logical_char_ok(+x: U32) -> Bool:
  # 32 = space, 48..57 = 0..9, 97..122 = a..z
  or_bool(U32.is_eq(x, 32), or_bool(andb(U32.is_lt(47, x), U32.is_lt(x, 58)), andb(U32.is_lt(96, x), U32.is_lt(x, 123))))

def prefix_ok(+h: U32) -> Bool:
  or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def rabin_bits_ok(+b: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(b, 2048), U32.is_eq(b, 3072)), U32.is_eq(b, 4096))

def ecpm_operation_ok(+op: String) -> Bool:
  or_bool(String.eq(op, "apply"), String.eq(op, "remove"))

def rabin_operation_ok(+op: String) -> Bool:
  or_bool(String.eq(op, "key"), String.eq(op, "sign"))

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def string_bytes.go(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      acc
    case SCon{c, rest}:
      string_bytes.go(rest, List.append(&2, U32, acc, [code_of(c)]))

def bytes_cmp.go(+a: +List<U32>, +b: +List<U32>, acc: Cmp) -> Cmp:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          cmp_lt_or(acc)
    case +x <> xa:
      match b:
        case Nil{}:
          cmp_gt_or(acc)
        case +y <> xb:
          bytes_cmp.go(xa, xb, cmp_prefer(acc, U32.cmp(x, y)))

def rev_bytes(+bs: +List<U32>) -> +List<U32>:
  rev_bytes.go(bs, Nil{})

# --------------------------------------------------------------------------
# Logical protocol ID grammar (BRC-206 §Logical protocol ID,
# BRC-229 §Logical protocol ID)
#   charset: lowercase ASCII letters, digits, single spaces
#   no leading/trailing/repeated spaces, length 5..ceiling,
#   MUST NOT end with " protocol".
# --------------------------------------------------------------------------

def permission_gate(+privileged: Bool) -> PermissionLabel:
  match privileged:
    case True{}:
      Privileged{}
    case False{}:
      Ordinary{}

# --------------------------------------------------------------------------
# SEC-1 compressed point validation (BRC-229 §Point validation; the same
# canonical validation applies to BRC-206 counterparties).
#   Check the SEC prefix, byte domain, field bound and curve equation before use.
# --------------------------------------------------------------------------

type RabinRequest is Data:
  RabinReq{method: String, security_level: U32, operation: String, bits: U32, plaintext: +List<U32>, key_id: +List<U32>, counterparty: Counterparty, privileged: Bool, privileged_reason: Maybe<&2, +List<U32>>, logical_id: String}

type EcpmRequest is Data:
  EcpmReq{method: String, security_level: U32, operation: String, point: +List<U32>, key_id: +List<U32>, counterparty: Counterparty, privileged: Bool, privileged_reason: Maybe<&2, +List<U32>>, logical_id: String, identity_key: Bool, for_self: Bool}

def rabin_arithmetic_availability() -> WalletMathPort:
  # The wallet-side key and signing port is supplied by the host adapter.
  WalletMathUnavailable{}

def ecpm_arithmetic_availability() -> WalletMathPort:
  WalletMathAvailable{}

# The Rabin result envelope (BRC-206 §Result encoding): each field is a
# 2-byte little-endian length followed by that many value bytes. The value
# bytes are minimally encoded non-negative Bitcoin Script numbers, which the
# arithmetic backend produces; this module builds only the length prefix.

def field_le(+n: U32, +value: +List<U32>) -> +List<U32>:
  List.append(&2, U32, field_len_le(n), value)

# --------------------------------------------------------------------------
# Requests
# --------------------------------------------------------------------------

def logical_trailing_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      logical_trailing_go(t, h)

def starts_bytes(+s: String, +pref: +List<U32>) -> Bool:
  starts_bytes_go(pref, s, True{})

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def list_starts_with(+xs: +List<U32>, +pref: +List<U32>) -> Bool:
  list_starts_with.go(pref, xs, True{})

def logical_chars_ok(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      logical_chars_ok(t, andb(ok, logical_char_ok(h)))

def point_prefix_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      prefix_ok(h)

def at_least_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

def at_most_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def string_bytes(+s: String) -> +List<U32>:
  string_bytes.go(s, Nil{})

def bytes_cmp(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  bytes_cmp.go(a, b, EQ{})

def rabin_field_op(+r: RabinRequest) -> String:
  match r:
    case RabinReq{_, _, operation, _, _, _, _, _, _, _}:
      operation

def rabin_field_bits(+r: RabinRequest) -> U32:
  match r:
    case RabinReq{_, _, _, bits, _, _, _, _, _, _}:
      bits

def rabin_field_plaintext(+r: RabinRequest) -> +List<U32>:
  match r:
    case RabinReq{_, _, _, _, plaintext, _, _, _, _, _}:
      plaintext

def rabin_field_key(+r: RabinRequest) -> +List<U32>:
  match r:
    case RabinReq{_, _, _, _, _, key_id, _, _, _, _}:
      key_id

def rabin_field_counterparty(+r: RabinRequest) -> Counterparty:
  match r:
    case RabinReq{_, _, _, _, _, _, counterparty, _, _, _}:
      counterparty

def rabin_field_privileged(+r: RabinRequest) -> Bool:
  match r:
    case RabinReq{_, _, _, _, _, _, _, privileged, _, _}:
      privileged

def rabin_field_reason(+r: RabinRequest) -> Maybe<&2, +List<U32>>:
  match r:
    case RabinReq{_, _, _, _, _, _, _, _, privileged_reason, _}:
      privileged_reason

def rabin_field_logical(+r: RabinRequest) -> String:
  match r:
    case RabinReq{_, _, _, _, _, _, _, _, _, logical_id}:
      logical_id

def rabin_gate_permission(permission_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match permission_ok:
    case False{}:
      Fail{BadPrivilegedReason{}}
    case True{}:
      Done{RabinOk{}}

def rabin_field_method(+r: RabinRequest) -> String:
  match r:
    case RabinReq{method, _, _, _, _, _, _, _, _, _}:
      method

# --------------------------------------------------------------------------
# ECPM request validation
# --------------------------------------------------------------------------

def ecpm_field_method(+e: EcpmRequest) -> String:
  match e:
    case EcpmReq{method, _, _, _, _, _, _, _, _, _, _}:
      method

def ecpm_field_operation(+e: EcpmRequest) -> String:
  match e:
    case EcpmReq{_, _, operation, _, _, _, _, _, _, _, _}:
      operation

def ecpm_field_point(+e: EcpmRequest) -> +List<U32>:
  match e:
    case EcpmReq{_, _, _, point, _, _, _, _, _, _, _}:
      point

def ecpm_field_key(+e: EcpmRequest) -> +List<U32>:
  match e:
    case EcpmReq{_, _, _, _, key_id, _, _, _, _, _, _}:
      key_id

def ecpm_field_counterparty(+e: EcpmRequest) -> Counterparty:
  match e:
    case EcpmReq{_, _, _, _, _, counterparty, _, _, _, _, _}:
      counterparty

def ecpm_field_privileged(+e: EcpmRequest) -> Bool:
  match e:
    case EcpmReq{_, _, _, _, _, _, privileged, _, _, _, _}:
      privileged

def ecpm_field_reason(+e: EcpmRequest) -> Maybe<&2, +List<U32>>:
  match e:
    case EcpmReq{_, _, _, _, _, _, _, privileged_reason, _, _, _}:
      privileged_reason

def ecpm_field_logical(+e: EcpmRequest) -> String:
  match e:
    case EcpmReq{_, _, _, _, _, _, _, _, logical_id, _, _}:
      logical_id

def ecpm_field_identity_key(+e: EcpmRequest) -> Bool:
  match e:
    case EcpmReq{_, _, _, _, _, _, _, _, _, identity_key, _}:
      identity_key

def ecpm_field_for_self(+e: EcpmRequest) -> Bool:
  match e:
    case EcpmReq{_, _, _, _, _, _, _, _, _, _, for_self}:
      for_self

def ecpm_gate_permission(permission_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match permission_ok:
    case False{}:
      Fail{BadPrivilegedReason{}}
    case True{}:
      Done{EcpmOk{}}

def reserved_rabin_tag(+b: String) -> Bool:
  starts_bytes(b, [112, 32, 114, 97, 98, 105, 110])

def reserved_ecpm_tag(+b: String) -> Bool:
  starts_bytes(b, [112, 32, 101, 99, 112, 109])

def protocol_tail_check(+bs: +List<U32>) -> Bool:
  # reject when the last 9 bytes rev-start with " locotorp" (i.e. bs ends with " protocol")
  notb(list_starts_with(rev_bytes(bs), [108, 111, 99, 111, 116, 111, 114, 112, 32]))

def exactly_n(+t: Nat, +bs: +List<U32>) -> Bool:
  andb(at_least_n(t, bs), at_most_n(t, bs))

def key_id_ok.result(r: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def key_id_ok(bs: +List<U32>) -> Bool:
  key_id_ok.result(Common.key_id_or_invalid(bs))

# --------------------------------------------------------------------------
# Permission labels (BRC-206 §Privileged keys / BRC-229 §Privileged keys)
# The ordinary/privileged grants MUST NOT satisfy one another; a privileged
# request requires a BRC-100 description of 5 to 50 bytes.
# --------------------------------------------------------------------------

def privileged_reason_ok(+r: +List<U32>) -> Bool:
  at_least_n(5n, r) && at_most_n(50n, r) && Common.bytes_ok(r) && Common.utf8_validate(r)

def rabin_message_ok(r: Result<&2, &2, Rabin.VerifyError, U32>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def rabin_plaintext_gate(op_is_key: Bool, plaintext: +List<U32>) -> Bool:
  match op_is_key plaintext:
    case True{} Nil{}:
      True{}
    case True{} Con{_, _}:
      False{}
    case False{} _:
      rabin_message_ok(Rabin.message_length(plaintext))

def x_lt_p(+bs: +List<U32>) -> Bool:
  cmp_is_lt(bytes_cmp(bs, secp256k1_p()))

def reserved_math_tag_ok(+b: String) -> Bool:
  andb(notb(reserved_rabin_tag(b)), notb(reserved_ecpm_tag(b)))

# --------------------------------------------------------------------------
# BRC-206 / BRC-229 result: typed unavailable port for arithmetic
# --------------------------------------------------------------------------

def logical_id_ok(+s: String, max_len: Nat) -> Bool:
  +bs = string_bytes(s)
  andb(andb(andb(andb(andb(at_least_n(5n, bs), at_most_n(max_len, bs)), logical_chars_ok(bs, True{})), logical_leading_ok(bs)), logical_trailing_ok(bs)), andb(logical_double_spaces_ok(bs, False{}, True{}), protocol_tail_check(bs)))

def point_width_ok(+bs: +List<U32>) -> Bool:
  exactly_n(33n, bs)

def reason_is_ok(reason: Maybe<&2, +List<U32>>) -> Bool:
  match reason:
    case None{}:
      False{}
    case Some{r}:
      privileged_reason_ok(r)

def rabin_plaintext_ok(+op: String, +plaintext: +List<U32>) -> Bool:
  rabin_plaintext_gate(String.eq(op, "key"), plaintext)

# --------------------------------------------------------------------------
# Rabin request validation
# --------------------------------------------------------------------------

def point_x_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +_ <> t:
      andb(exactly_n(32n, t), x_lt_p(t))

# --------------------------------------------------------------------------
# Counterparty (BRC-206 §Counterparty validation / BRC-229 §Point validation)
#   self / anyone are valid; a supplied key needs the SEC-1 canonical check.
# --------------------------------------------------------------------------

def rabin_logical_id_ok(+s: String) -> Bool:
  # ceiling 272 (BRC-206 §Logical protocol ID)
  logical_id_ok(s, 272n)

def ecpm_logical_id_ok(+s: String) -> Bool:
  # ceiling 273 (BRC-229 §Logical protocol ID)
  logical_id_ok(s, 273n)

# --------------------------------------------------------------------------
# Key ID (BRC-206 §Logical protocol ID / BRC-100 key-ID limit, bytes not chars)
# --------------------------------------------------------------------------

def permission_label_ok(privileged: Bool, reason: Maybe<&2, +List<U32>>) -> Bool:
  match privileged:
    case False{}:
      True{}
    case True{}:
      reason_is_ok(reason)

def sec1_point_bytes_ok(+bs: +List<U32>) -> Bool:
  Common.bytes_ok(bs) && Common.sec_compressed_ok(bs)

def rabin_gate_counterparty(counterparty_right: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match counterparty_right:
    case False{}:
      Fail{BadCounterparty{}}
    case True{}:
      rabin_gate_permission(permission_label_ok(rabin_field_privileged(r), rabin_field_reason(r)), r)

def ecpm_gate_counterparty(counterparty_right: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match counterparty_right:
    case False{}:
      Fail{BadCounterparty{}}
    case True{}:
      ecpm_gate_permission(permission_label_ok(ecpm_field_privileged(e), ecpm_field_reason(e)), e)

def counterparty_ok(+c: Counterparty) -> Bool:
  match c:
    case SelfPeer{}:
      True{}
    case AnyonePeer{}:
      True{}
    case KeyPeer{pubkey}:
      sec1_point_bytes_ok(pubkey)

# --------------------------------------------------------------------------
# Reserved namespaces (BRC-206 §Baskets and labels / BRC-229 §Capability
# containment): baskets and labels beginning with "p rabin" or "p ecpm" are
# reserved; the wallet MUST NOT pass them through. The tag-prefix check is
# pure; the basket permission middleware is the caller's adapter duty.
# --------------------------------------------------------------------------

def rabin_gate_key(key_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match key_ok:
    case False{}:
      Fail{BadKeyId{}}
    case True{}:
      rabin_gate_counterparty(counterparty_ok(rabin_field_counterparty(r)), r)

def ecpm_gate_key(key_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match key_ok:
    case False{}:
      Fail{BadKeyId{}}
    case True{}:
      ecpm_gate_counterparty(counterparty_ok(ecpm_field_counterparty(e)), e)

def rabin_gate_logical(logical_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match logical_ok:
    case False{}:
      Fail{BadLogicalId{}}
    case True{}:
      rabin_gate_key(key_id_ok(rabin_field_key(r)), r)

def ecpm_gate_logical(logical_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match logical_ok:
    case False{}:
      Fail{BadLogicalId{}}
    case True{}:
      ecpm_gate_key(key_id_ok(ecpm_field_key(e)), e)

def rabin_gate_plaintext(plain_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match plain_ok:
    case False{}:
      Fail{BadPlaintext{}}
    case True{}:
      rabin_gate_logical(rabin_logical_id_ok(rabin_field_logical(r)), r)

def ecpm_gate_curve(valid: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match valid:
    case False{}: Fail{BadPointEncoding{}}
    case True{}: ecpm_gate_logical(ecpm_logical_id_ok(ecpm_field_logical(e)), e)

def ecpm_gate_point_x(x_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match x_ok:
    case False{}:
      Fail{BadPointXRange{}}
    case True{}:
      ecpm_gate_curve(sec1_point_bytes_ok(ecpm_field_point(e)), e)

def rabin_gate_bits(bits_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match bits_ok:
    case False{}:
      Fail{BadBits{}}
    case True{}:
      rabin_gate_plaintext(rabin_plaintext_ok(rabin_field_op(r), rabin_field_plaintext(r)), r)

def ecpm_gate_point_prefix(prefix_ok_r: Bool, x_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match prefix_ok_r:
    case False{}:
      Fail{BadPointPrefix{}}
    case True{}:
      ecpm_gate_point_x(x_ok, e)

def rabin_gate_operation(operation_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match operation_ok:
    case False{}:
      Fail{BadOperation{}}
    case True{}:
      rabin_gate_bits(rabin_bits_ok(rabin_field_bits(r)), r)

def ecpm_point_gate(width_ok: Bool, prefix_ok_r: Bool, x_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match width_ok:
    case False{}:
      Fail{BadPointWidth{}}
    case True{}:
      ecpm_gate_point_prefix(prefix_ok_r, x_ok, e)

def rabin_gate_method(method_ok: Bool, +r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match method_ok:
    case False{}:
      Fail{MethodMismatch{}}
    case True{}:
      rabin_gate_operation(rabin_operation_ok(rabin_field_op(r)), r)

def ecpm_gate_operation(operation_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match operation_ok:
    case False{}:
      Fail{BadOperation{}}
    case True{}:
      ecpm_point_gate(point_width_ok(ecpm_field_point(e)), point_prefix_ok(ecpm_field_point(e)), point_x_ok(ecpm_field_point(e)), e)

def rabin_request_ok(+r: RabinRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  rabin_gate_method(String.eq(rabin_field_method(r), "encrypt"), r)

# BRC-98 reserves lowercase "p " protocol names. This adapter recognizes
# the Rabin carrier and preserves standard-wallet routing for other names.
# An installed external signer receives a validated request from the host
# after the host has authorized it and associated the originator and prompt policy.
type RabinCarrierArgs is Data:
  RabinCarrierArgs{method: String, security_level: U32, plaintext: +List<U32>, key_id: +List<U32>, counterparty: Counterparty, privileged: Bool, privileged_reason: Maybe<&2, +List<U32>>}

type RabinRoute is Data:
  StandardWalletProtocol{}
  ForwardRabin{request: RabinRequest}

type RabinRouteError is Data:
  ReservedProtocol{}
  UnknownPermissionModule{}
  InvalidSecurityLevel{}
  InvalidRabinRequest{error: WalletMathError}
  SignerUnavailable{}

type RabinToken is Data:
  RabinToken{bytes: +List<U32>, rest: +List<U32>}

def carrier_token.cut(+payload: +List<U32>, at: Maybe<&2, Nat>) -> Maybe<RabinToken>:
  match at:
    case None{}:
      None{}
    case Some{+n}:
      Some{RabinToken{Modules.take_prefix(n, payload), Modules.drop_prefix(Nat.add(n, 1n), payload)}}

def carrier_token(+payload: +List<U32>) -> Maybe<RabinToken>:
  carrier_token.cut(payload, Modules.find_space(payload))

def carrier_text(bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case h <> rest:
      SCon{Chr{h}, carrier_text(rest)}

def carrier_width(token: +List<U32>) -> U32:
  match token:
    case [50, 48, 52, 56]:
      2048
    case [51, 48, 55, 50]:
      3072
    case [52, 48, 57, 54]:
      4096
    case _:
      0

def rabin_route.port(request: RabinRequest, signer: WalletMathPort) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match signer:
    case WalletMathUnavailable{}:
      Fail{SignerUnavailable{}}
    case WalletMathAvailable{}:
      Done{ForwardRabin{request}}

def rabin_route.checked(request: RabinRequest, signer: WalletMathPort, r: Result<&2, &2, WalletMathError, WalletMathOk>, security_ok: Bool) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match r security_ok:
    case Fail{e} _:
      Fail{InvalidRabinRequest{e}}
    case Done{_} False{}:
      Fail{InvalidSecurityLevel{}}
    case Done{_} True{}:
      rabin_route.port(request, signer)

def rabin_route.request(args: RabinCarrierArgs, op: +List<U32>, bits: U32, logical_id: +List<U32>, signer: WalletMathPort) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match args:
    case RabinCarrierArgs{method, +sec, plaintext, +key_id, counterparty, privileged, reason}:
      +request : RabinRequest = RabinReq{method, sec, carrier_text(op), bits, plaintext, key_id, counterparty, privileged, reason, carrier_text(logical_id)}
      rabin_route.checked(request, signer, rabin_request_ok(request), U32.is_le(sec, 2))

def rabin_route.width(args: RabinCarrierArgs, op: +List<U32>, signer: WalletMathPort, token: Maybe<RabinToken>) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match token:
    case None{}:
      Fail{ReservedProtocol{}}
    case Some{RabinToken{width, logical_id}}:
      rabin_route.request(args, op, carrier_width(width), logical_id, signer)

def rabin_route.op(args: RabinCarrierArgs, signer: WalletMathPort, token: Maybe<RabinToken>) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match token:
    case None{}:
      Fail{ReservedProtocol{}}
    case Some{RabinToken{op, rest}}:
      rabin_route.width(args, op, signer, carrier_token(rest))

def rabin_route.scheme(args: RabinCarrierArgs, signer: WalletMathPort, parsed: Modules.ExtensionResult) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match parsed:
    case Modules.ExtensionOk{Modules.ParsedExtension{_, [114, 97, 98, 105, 110], payload}}:
      rabin_route.op(args, signer, carrier_token(payload))
    case Modules.ExtensionOk{_}:
      Fail{UnknownPermissionModule{}}
    case Modules.ExtensionFail{_}:
      Fail{ReservedProtocol{}}

def carrier_name_fits(count: Nat, protocol: String) -> Bool:
  match count protocol:
    case _ SNil{}:
      True{}
    case 1n+n SCon{_, rest}:
      carrier_name_fits(n, rest)
    case _ _:
      False{}

def rabin_route.name(protocol: String, args: RabinCarrierArgs, signer: WalletMathPort, bounded: Bool) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match bounded:
    case False{}:
      Fail{ReservedProtocol{}}
    case True{}:
      rabin_route.scheme(args, signer, Modules.parse_protocol_id(string_bytes(protocol)))

def route_rabin(+protocol: String, args: RabinCarrierArgs, signer: WalletMathPort) -> Result<&2, &2, RabinRouteError, RabinRoute>:
  match protocol:
    case SCon{Chr{112}, SCon{Chr{32}, _}}:
      rabin_route.name(protocol, args, signer, carrier_name_fits(290n, protocol))
    case _:
      Done{StandardWalletProtocol{}}

def verify_rabin(key: Rabin.PublicKey, message: +List<U32>, signature: Rabin.PublicSig) -> Result<&2, &2, Rabin.VerifyError, Unit>:
  Rabin.verify(key, message, signature)

def verify_rabin_transcript.width(width: Maybe<Rabin.Width>, message: +List<U32>, key_result: +List<U32>, sign_result: +List<U32>) -> Result<&2, &2, Rabin.VerifyError, Unit>:
  match width:
    case None{}:
      Fail{Rabin.Invalid{Rabin.WrongModulusWidth{}}}
    case Some{w}:
      Rabin.verify_transcript(w, message, key_result, sign_result)

def verify_rabin_transcript(bits: U32, message: +List<U32>, key_result: +List<U32>, sign_result: +List<U32>) -> Result<&2, &2, Rabin.VerifyError, Unit>:
  verify_rabin_transcript.width(Rabin.width_from_bits(bits), message, key_result, sign_result)

def ecpm_gate_method(method_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match method_ok:
    case False{}:
      Fail{MethodMismatch{}}
    case True{}:
      ecpm_gate_operation(ecpm_operation_ok(ecpm_field_operation(e)), e)

def ecpm_gate_for_self(for_self_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match for_self_ok:
    case False{}:
      Fail{BadCounterparty{}}
    case True{}:
      ecpm_gate_method(String.eq(ecpm_field_method(e), "getPublicKey"), e)

def ecpm_gate_identity(identity_ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match identity_ok:
    case True{}:
      Fail{BadCounterparty{}}
    case False{}:
      ecpm_gate_for_self(notb(ecpm_field_for_self(e)), e)

def ecpm_request_ok.level(ok: Bool, +e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match ok:
    case False{}: Fail{BadSecurityLevel{}}
    case True{}: ecpm_gate_identity(ecpm_field_identity_key(e), e)

def ecpm_request_ok(+e: EcpmRequest) -> Result<&2, &2, WalletMathError, WalletMathOk>:
  match e:
    case EcpmReq{_, level, _, _, _, _, _, _, _, _, _}:
      ecpm_request_ok.level(U32.is_le(level, 2), e)

# The trusted host supplies the root authorized for this specific request.
# A missing root or a label mismatch fails before any private derivation.
type EcpmRoot is Data:
  NoAuthorizedRoot{}
  AuthorizedRoot{label: PermissionLabel, secret: +List<U32>}

def ecpm_peer(c: Counterparty) -> Brc43.Counterparty:
  match c:
    case SelfPeer{}: Brc43.Self{}
    case AnyonePeer{}: Brc43.Anyone{}
    case KeyPeer{key}: Brc43.Explicit{key}

def ecpm_multiply(scalar: Scalar.Scalar256, decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match decoded:
    case Fail{_}: Fail{Common.Invalid{"invalid ECPM input point"}}
    case Done{Sec.SecPubKey{x, y}}:
      bits = Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(scalar))
      Brc43.pub_from_normalized(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(bits, Brc42Limb.pub_point(x, y))))

def ecpm_inverse(r: Result<&2, &2, Inverse.InverseError, Scalar.Scalar256>, point: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{_}: Fail{Common.Invalid{"ECPM scalar has no inverse"}}
    case Done{s}: ecpm_multiply(s, Sec.decode_sec_pubkey(point))

def ecpm_scalar(m: Maybe<Scalar.Scalar256>, remove: Bool, point: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match m remove:
    case None{} _: Fail{Common.Invalid{"invalid ECPM scalar"}}
    case Some{s} False{}: ecpm_multiply(s, Sec.decode_sec_pubkey(point))
    case Some{s} True{}: ecpm_inverse(Inverse.inverse_n256(s), point)

def ecpm_child(r: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>, op: String, point: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{err}: Fail{err}
    case Done{Brc43.ChildPrivate{key}}: ecpm_scalar(Scalar.secret_from_bytes(key), String.eq(op, "remove"), point)
    case Done{_}: Fail{Common.Invalid{"private ECPM derivation unavailable"}}

def ecpm_with_root(root: +List<U32>, req: EcpmRequest) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match req:
    case EcpmReq{_, level, op, point, key, cp, _, _, logical, _, _}:
      # Request validation bounds level to 0..2 and logical to canonical ASCII.
      # The operation and point are intentionally absent from the BRC-43 invoice.
      invoice = List.concat(&2, U32, [[(48 + level : U32), 45], string_bytes("p ecpm " ++ logical), [45], key])
      ecpm_child(Brc43.derive_child_bytes(root, invoice, ecpm_peer(cp), Brc43.Private{}), op, point)

def ecpm_authorized(root: EcpmRoot, privileged: Bool, req: EcpmRequest) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match root privileged:
    case AuthorizedRoot{Ordinary{}, key} False{}: ecpm_with_root(key, req)
    case AuthorizedRoot{Privileged{}, key} True{}: ecpm_with_root(key, req)
    case _ _: Fail{Common.MissingDependency{"authorized ECPM root required"}}

def execute_ecpm.valid(r: Result<&2, &2, WalletMathError, WalletMathOk>, +req: EcpmRequest, root: EcpmRoot) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{_}: Fail{Common.Invalid{"invalid ECPM request"}}
    case Done{_}: ecpm_authorized(root, ecpm_field_privileged(req), req)

# BRC-229 Operation. The result is the compressed public point for the wallet response.
def execute_ecpm(+req: EcpmRequest, root: EcpmRoot) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  execute_ecpm.valid(ecpm_request_ok(req), req, root)
