# ==============================================================================
# BRC-44 (reserved protocol namespaces) / BRC-84 (Linked Key Derivation) /
# BRC-86 (BAD Privacy) - reserved key protocols and alternative derivation
# transcripts. bsv-plan-cat-key-protocols
#
# WHAT THIS MODULE IS
#   - BRC-44 reserved protocol namespaces (`admin*` everywhere; the BRC-29
#     payment namespace `3241645161d8` with the public-derivation/signature-
#     verification carve-out).
#   - BRC-84 linked-derivation request records: the exact transcript shape a
#     non-custodial wallet needs (master pubkey/key, counterparty pubkey,
#     invoice), with checked BRC-84 public and private derivation.
#   - BRC-86 BAD Privacy invoice framing (`2-BAD Privacy-<key> <nonce> <sig>
#     <keyID>`), its signed-data message shape and the `2-BAD Signature-`
#     verification invoice, with BRC-3 signature and child derivation checks.
#
# The BRC-86 caller supplies the expected nonce, sender, and derived child key.
# ==============================================================================

import Base
import ../crypto/brc43_contract.bend as Brc43
import ../primitives/hash.bend as Hash
import ../crypto/key_linkage.bend as Crypto
import ../crypto/brc42_limb.bend as Brc42
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/hmac.bend as Hmac
import common.bend as Common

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

def string_eq(+a: String, +b: String) -> Bool:
  String.eq(a, b)

def code_of(c: Char) -> U32:
  match c:
    case Chr{x}:
      x

type KeyProtocolsError is Data:
  AdminReserved{}
  Brc29Payment{}
  BadMasterPublicKey{}
  BadCounterpartyPublicKey{}
  BadMasterPrivateKey{}
  BadInvoice{}
  BadPrivacyParse{}
  BadPrivacyKeyField{}
  BadPrivacyNonceField{}
  BadPrivacySignatureField{}
  BadPrivacyKeyIdField{}

type KeyProtocolsOk is Data:
  KeyProtocolsOk{}

type KeyProtocolsPort is Data:
  ProtocolsUnavailable{}
  ProtocolsAvailable{}

type ProtocolMethod is Data:
  PublicDerivation{}
  SignatureVerify{}
  Sign{}
  Encrypt{}
  Decrypt{}
  Hmac{}
  Linkage{}
  RootLinkage{}

def brc29_namespace_ok(+p: String) -> Bool:
  Brc43.is_brc29_payment_namespace(Brc43.normalize_protocol_name(p))

# BRC-44: counterparty root-linkage disclosure has no protocol parameter and
# reveals derived keys across all namespaces including 3241645161d8.
def root_linkage_ok() -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  Fail{Brc29Payment{}}

def is_root_linkage(+m: ProtocolMethod) -> Bool:
  match m:
    case RootLinkage{}:
      True{}
    case _:
      False{}

type LinkedKeyRequest is Data:
  LinkedPub{master_pub: +List<U32>, counterparty: +List<U32>, invoice: String}
  LinkedPriv{master_priv: +List<U32>, master_pub: +List<U32>, counterparty: +List<U32>, invoice: String}

type BadPrivacyRequest is Data:
  BadPrivacy{key_hex: String, nonce_hex: String, sig_hex: String, key_id: String}

def split_on_space_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{32}, rest}:
      split_on_space_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_on_space_go(rest, acc ++ SCon{c, SNil{}}, fields)

def string_bytes_tail(+s: String, n: Nat) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{_, rest}:
      match n:
        case 0n:
          s
        case 1n+p:
          string_bytes_tail(rest, p)

def bad_signature_invoice(+nonce: String) -> String:
  "2-BAD Signature-" ++ nonce

def append_word(+acc: String, +h: String) -> String:
  match acc:
    case SNil{}:
      h
    case _:
      acc ++ SCon{Chr{32}, SNil{}} ++ h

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

def prefix_ok(+h: U32) -> Bool:
  or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def scalar_nonzero_go(+bs: +List<U32>, +acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +h <> rest:
      scalar_nonzero_go(rest, or_bool(acc, notb(U32.is_eq(h, 0))))

def hex_lower_char(+x: U32) -> Bool:
  # 48..57 ('0'-'9'), 97..102 ('a'-'f')
  or_bool(andb(U32.is_lt(47, x), U32.is_lt(x, 58)), andb(U32.is_lt(96, x), U32.is_lt(x, 103)))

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

def protocol_gate_brc29(brc29_reserved: Bool, method_private: Bool) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match brc29_reserved:
    case True{}:
      match method_private:
        case True{}:
          Fail{Brc29Payment{}}
        case False{}:
          # public derivation / signature verification carve-out (BRC-44)
          Done{KeyProtocolsOk{}}
    case False{}:
      Done{KeyProtocolsOk{}}

def linked_gate_invoice(invoice_ok: Bool) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match invoice_ok:
    case False{}:
      Fail{BadInvoice{}}
    case True{}:
      Done{KeyProtocolsOk{}}

def bad_privacy_gate_keyid(key_id_ok: Bool) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match key_id_ok:
    case False{}:
      Fail{BadPrivacyKeyIdField{}}
    case True{}:
      Done{KeyProtocolsOk{}}

def linked_derive_availability() -> KeyProtocolsPort:
  ProtocolsAvailable{}

def bad_privacy_verify_availability() -> KeyProtocolsPort:
  ProtocolsAvailable{}

# ==========================================================================
# BRC-44 reserved protocol namespaces
#   - Any protocol ID starting with `admin` is reserved regardless of level.
#   - The exact normalized protocol name `3241645161d8` (BRC-29 payment
#     namespace) rejects private-key operations at every level; public
#     derivation and signature verification remain available.
# ==========================================================================

def privacy_method_classify(+m: ProtocolMethod) -> Bool:
  match m:
    case PublicDerivation{}:
      False{}
    case SignatureVerify{}:
      False{}
    case Sign{}:
      True{}
    case Encrypt{}:
      True{}
    case Decrypt{}:
      True{}
    case Hmac{}:
      True{}
    case Linkage{}:
      True{}
    case RootLinkage{}:
      True{}

def bad_privacy_signature_message(+r: BadPrivacyRequest) -> String:
  match r:
    case BadPrivacy{key_hex, nonce_hex, _, key_id}:
      "BRC-86 BAD Privacy\n" ++ key_hex ++ "\n" ++ nonce_hex ++ "\n" ++ key_id

def build_record(+key: String, +nonce: String, +sig: String, +key_id: String) -> Maybe<&2, BadPrivacyRequest>:
  match key_id:
    case SNil{}:
      None{}
    case _:
      Some{BadPrivacy{key, nonce, sig, key_id}}

def split_on_space(+s: String) -> +List<String>:
  split_on_space_go(s, SNil{}, Nil{})

def join_spaces(+t: +List<String>, +acc: String) -> String:
  match t:
    case Nil{}:
      acc
    case +h <> t2:
      join_spaces(t2, append_word(acc, h))

def starts_bytes(+s: String, +pref: +List<U32>) -> Bool:
  starts_bytes_go(pref, s, True{})

def scalar_nonzero_ok(+bs: +List<U32>) -> Bool:
  scalar_nonzero_go(bs, False{})

def hex_lower_go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          hex_lower_go(rest, andb(ok, hex_lower_char(x)))

def at_least_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

def at_most_n(+t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def string_nonempty(+s: String) -> Bool:
  Nat.is_le(1n, string_len_bytes(s))

def hex_width_ok(+s: String, +target: Nat) -> Bool:
  andb(Nat.is_le(string_len_bytes(s), target), Nat.is_le(target, string_len_bytes(s)))

# --------------------------------------------------------------------------
# Errors and ports
# --------------------------------------------------------------------------

def string_bytes(+s: String) -> +List<U32>:
  string_bytes.go(s, Nil{})

def protocol_gate(admin_reserved: Bool, brc29_reserved: Bool, method_private: Bool) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match admin_reserved:
    case True{}:
      Fail{AdminReserved{}}
    case False{}:
      protocol_gate_brc29(brc29_reserved, method_private)

def protocol_gate_method(root_linkage: Bool, admin_reserved: Bool, brc29_reserved: Bool, method_private: Bool) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match root_linkage:
    case True{}:
      root_linkage_ok()
    case False{}:
      protocol_gate(admin_reserved, brc29_reserved, method_private)

def reserved_method_private(+m: ProtocolMethod) -> Bool:
  privacy_method_classify(m)

def parse_fields_join(+key: String, +nonce: String, +sig: String, +key_id_parts: +List<String>) -> Maybe<&2, BadPrivacyRequest>:
  build_record(key, nonce, sig, join_spaces(key_id_parts, SNil{}))

def admin_prefix_ok(+p: String) -> Bool:
  Brc43.is_admin_reserved_namespace(Brc43.normalize_protocol_name(p))

def hex_lower_ok(+s: String) -> Bool:
  hex_lower_go(s, True{})

def exactly_n(+t: Nat, +bs: +List<U32>) -> Bool:
  andb(at_least_n(t, bs), at_most_n(t, bs))

def bad_privacy_gate_sig(sig_ok: Bool, +key_id: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match sig_ok:
    case False{}:
      Fail{BadPrivacySignatureField{}}
    case True{}:
      bad_privacy_gate_keyid(string_nonempty(key_id))

def linked_gate_counterparty_g(counterparty_ok: Bool, +invoice: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match counterparty_ok:
    case False{}:
      Fail{BadCounterpartyPublicKey{}}
    case True{}:
      linked_gate_invoice(string_nonempty(invoice))

def starts_str(+s: String, +pref: String) -> Bool:
  starts_bytes(s, string_bytes(pref))

def parse_fields_third(+key: String, +nonce: String, +rest2: +List<String>) -> Maybe<&2, BadPrivacyRequest>:
  match rest2:
    case +sig <> key_id_parts:
      parse_fields_join(key, nonce, sig, key_id_parts)
    case Nil{}:
      None{}

def protocol_name_ok(+pn: Brc43.ProtocolName, +m: ProtocolMethod) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  +norm = Brc43.protocol_name_normalized(pn)
  protocol_gate_method(is_root_linkage(m), Brc43.is_admin_reserved_namespace(norm), Brc43.is_brc29_payment_namespace(norm), privacy_method_classify(m))

def protocol_ok(+p: String, +m: ProtocolMethod) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  +norm = Brc43.normalize_protocol_name(p)
  protocol_gate_method(is_root_linkage(m), Brc43.is_admin_reserved_namespace(norm), Brc43.is_brc29_payment_namespace(norm), privacy_method_classify(m))

def key_ok_check(+key_hex: String) -> Bool:
  andb(hex_width_ok(key_hex, 66n), hex_lower_ok(key_hex))

def sec1_pubkey_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      prefix_ok(h) && exactly_n(32n, t) && Common.bytes_ok(t)

def bad_privacy_gate_nonce(nonce_ok: Bool, +sig_hex: String, +key_id: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match nonce_ok:
    case False{}:
      Fail{BadPrivacyNonceField{}}
    case True{}:
      bad_privacy_gate_sig(andb(hex_lower_ok(sig_hex), string_nonempty(sig_hex)), key_id)

def parse_fields_second(+key: String, +rest: +List<String>) -> Maybe<&2, BadPrivacyRequest>:
  match rest:
    case +nonce <> rest2:
      parse_fields_third(key, nonce, rest2)
    case Nil{}:
      None{}

def linked_gate_counterparty(+counterparty: +List<U32>, +invoice: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  linked_gate_counterparty_g(sec1_pubkey_ok(counterparty), invoice)

def bad_privacy_gate(key_ok: Bool, +nonce_hex: String, +sig_hex: String, +key_id: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match key_ok:
    case False{}:
      Fail{BadPrivacyKeyField{}}
    case True{}:
      bad_privacy_gate_nonce(andb(hex_lower_ok(nonce_hex), string_nonempty(nonce_hex)), sig_hex, key_id)

def parse_fields_parts(fields: +List<String>) -> Maybe<&2, BadPrivacyRequest>:
  match fields:
    case +key <> rest:
      parse_fields_second(key, rest)
    case Nil{}:
      None{}

def linked_gate_master_step(master_ok: Bool, +counterparty: +List<U32>, +invoice: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match master_ok:
    case False{}:
      Fail{BadMasterPublicKey{}}
    case True{}:
      linked_gate_counterparty(counterparty, invoice)

def bad_privacy_request_ok(+r: BadPrivacyRequest) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match r:
    case BadPrivacy{key_hex, nonce_hex, sig_hex, key_id}:
      bad_privacy_gate(key_ok_check(key_hex), nonce_hex, sig_hex, key_id)

def parse_fields_split(fields: +List<String>) -> Maybe<&2, BadPrivacyRequest>:
  parse_fields_parts(fields)

def linked_gate_master_pub(+master_pub: +List<U32>, +counterparty: +List<U32>, +invoice: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  linked_gate_master_step(sec1_pubkey_ok(master_pub), counterparty, invoice)

def bad_privacy_handle_parse(+parse: Maybe<&2, BadPrivacyRequest>) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match parse:
    case None{}:
      Fail{BadPrivacyParse{}}
    case Some{r}:
      bad_privacy_request_ok(r)

def parse_fields(+tail: String) -> Maybe<&2, BadPrivacyRequest>:
  parse_fields_split(split_on_space(tail))

def linked_public_request_ok(+r: LinkedKeyRequest) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match r:
    case LinkedPub{master_pub, counterparty, invoice}:
      linked_gate_master_pub(master_pub, counterparty, invoice)
    case LinkedPriv{_, _, _, _}:
      Fail{BadMasterPrivateKey{}}

def linked_priv_gate_nonzero(priv_nonzero: Bool, +master_pub: +List<U32>, +counterparty: +List<U32>, +invoice: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match priv_nonzero:
    case False{}:
      Fail{BadMasterPrivateKey{}}
    case True{}:
      linked_gate_master_pub(master_pub, counterparty, invoice)

def bad_privacy_parse_gate(prefix_ok: Bool, +s: String) -> Maybe<&2, BadPrivacyRequest>:
  match prefix_ok:
    case False{}:
      None{}
    case True{}:
      parse_fields(string_bytes_tail(s, 14n))

def linked_priv_gate(priv_width_ok: Bool, +master_priv: +List<U32>, +master_pub: +List<U32>, +counterparty: +List<U32>, +invoice: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match priv_width_ok:
    case False{}:
      Fail{BadMasterPrivateKey{}}
    case True{}:
      linked_priv_gate_nonzero(scalar_nonzero_ok(master_priv), master_pub, counterparty, invoice)

def bad_privacy_parse(+s: String) -> Maybe<&2, BadPrivacyRequest>:
  bad_privacy_parse_gate(starts_str(s, "2-BAD Privacy-"), s)

def linked_private_request_ok(+r: LinkedKeyRequest) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  match r:
    case LinkedPriv{master_priv, master_pub, counterparty, invoice}:
      linked_priv_gate(exactly_n(32n, master_priv) && Common.bytes_ok(master_priv), master_priv, master_pub, counterparty, invoice)
    case LinkedPub{_, _, _}:
      Fail{BadMasterPrivateKey{}}

def bad_privacy_ok(+s: String) -> Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>:
  bad_privacy_handle_parse(bad_privacy_parse(s))

# BRC-84 derives its offset from the counterparty's compressed public key.
type LinkedDerivationError is Data:
  BadLinkedRequest{error: KeyProtocolsError}
  BadLinkedInvoice{}
  WrongMasterKey{}
  LinkedDerivationFailed{error: Crypto.KeyLinkError}
  InvalidChildKey{}

def linked_crypto_result(result: Result<&2, &2, Crypto.KeyLinkError, +List<U32>>) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match result:
    case Fail{err}: Fail{LinkedDerivationFailed{err}}
    case Done{bytes}: Done{bytes}

def linked_offset.point(decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, counterparty: +List<U32>, bytes: +List<U32>) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match decoded:
    case Fail{_}: Fail{BadLinkedRequest{BadCounterpartyPublicKey{}}}
    case Done{_}: Done{Hmac.hmac_sha256(counterparty, bytes)}

def linked_offset.hmac(invoice: Result<&2, &2, Common.Diagnostic, +List<U32>>, +counterparty: +List<U32>) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match invoice:
    case Fail{_}: Fail{BadLinkedInvoice{}}
    case Done{bytes}:
      linked_offset.point(Sec.decode_sec_pubkey(counterparty), counterparty, bytes)

def linked_offset(counterparty: +List<U32>, invoice: String) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  linked_offset.hmac(Common.utf8_encode(string_bytes(invoice)), counterparty)

def linked_public.offset(offset: Result<&2, &2, LinkedDerivationError, +List<U32>>, master: +List<U32>) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match offset:
    case Fail{err}: Fail{err}
    case Done{tweak}:
      linked_crypto_result(Crypto.derive_child_public_from_offset(tweak, master))

def linked_public.checked(checked: Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>, req: LinkedKeyRequest) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match checked:
    case Fail{err}: Fail{BadLinkedRequest{err}}
    case Done{_}:
      match req:
        case LinkedPub{master, counterparty, invoice}: linked_public.offset(linked_offset(counterparty, invoice), master)
        case _ : Fail{WrongMasterKey{}}

def derive_linked_public_key(+req: LinkedKeyRequest) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  linked_public.checked(linked_public_request_ok(req), req)

def linked_private.scalar(result: Result<&2, &2, Brc42.Brc42Error, +List<U32>>) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match result:
    case Fail{_}: Fail{InvalidChildKey{}}
    case Done{secret}: Done{secret}

def linked_private.offset(offset: Result<&2, &2, LinkedDerivationError, +List<U32>>, master_secret: +List<U32>) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match offset:
    case Fail{err}: Fail{err}
    case Done{bytes}: linked_private.scalar(Brc42.brc42_child_private.enc(Scalar.secret_from_bytes(master_secret), Scalar.digest_to_scalar(bytes)))

def linked_private.bound(ok: Bool, master_secret: +List<U32>, counterparty: +List<U32>, invoice: String) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match ok:
    case False{}: Fail{WrongMasterKey{}}
    case True{}: linked_private.offset(linked_offset(counterparty, invoice), master_secret)

def linked_private.key(actual: Result<&2, &2, Crypto.KeyLinkError, +List<U32>>, master: +List<U32>, master_secret: +List<U32>, counterparty: +List<U32>, invoice: String) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match actual:
    case Fail{err}: Fail{LinkedDerivationFailed{err}}
    case Done{key}: linked_private.bound(Common.bytes_eq(key, master), master_secret, counterparty, invoice)

def linked_private.checked(checked: Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>, req: LinkedKeyRequest) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  match checked:
    case Fail{err}: Fail{BadLinkedRequest{err}}
    case Done{_}:
      match req:
        case LinkedPriv{+secret, master, counterparty, invoice}: linked_private.key(Crypto.pub_of_priv(secret), master, secret, counterparty, invoice)
        case _ : Fail{WrongMasterKey{}}

def derive_linked_private_key(+req: LinkedKeyRequest) -> Result<&2, &2, LinkedDerivationError, +List<U32>>:
  linked_private.checked(linked_private_request_ok(req), req)

# BRC-86 verifies one invoice against the sender, nonce and child key that the
# caller expects for this operation. The caller owns the nonce lifecycle.
type BadPrivacyError is Data:
  InvalidPrivacyInvoice{error: KeyProtocolsError}
  NonCanonicalPrivacyInvoice{}
  UnexpectedPrivacyNonce{}
  UnexpectedPrivacySender{}
  InvalidPrivacySignature{}
  PrivacyDerivationFailed{error: Brc42.Brc42Error}
  UnexpectedPrivacyChild{}

type VerifiedBadPrivacy is Data:
  VerifiedBadPrivacy{sender: +List<U32>, child: +List<U32>, nonce: String, key_id: String}

def bad_privacy_child.match_key(matches: Bool, sender: +List<U32>, child: +List<U32>, nonce: String, key_id: String) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match matches:
    case False{}: Fail{UnexpectedPrivacyChild{}}
    case True{}: Done{VerifiedBadPrivacy{sender, child, nonce, key_id}}

def bad_privacy_child.derived(child: Result<&2, &2, Brc42.Brc42Error, +List<U32>>, sender: +List<U32>, +expected_child: +List<U32>, nonce: String, key_id: String) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match child:
    case Fail{err}: Fail{PrivacyDerivationFailed{err}}
    case Done{+key}: bad_privacy_child.match_key(Common.bytes_eq(key, expected_child), sender, key, nonce, key_id)

def bad_privacy_child.encoded(invoice: Result<&2, &2, Common.Diagnostic, +List<U32>>, +sender: +List<U32>, +expected_child: +List<U32>, nonce: String, key_id: String) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match invoice:
    case Fail{_}: Fail{NonCanonicalPrivacyInvoice{}}
    case Done{wire}:
      bad_privacy_child.derived(Brc42.brc42_child_public(Brc43.one_priv_bytes(), sender, wire), sender, expected_child, nonce, key_id)

def bad_privacy_check_signature(verified: Result<&2, &2, Common.Diagnostic, Bool>, invoice: String, sender: +List<U32>, child: +List<U32>, nonce: String, key_id: String) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match verified:
    case Done{True{}}:
      bad_privacy_child.encoded(Common.utf8_encode(string_bytes(invoice)), sender, child, nonce, key_id)
    case _:
      Fail{InvalidPrivacySignature{}}

def bad_privacy_signing_key(derived: Result<&2, &2, Brc42.Brc42Error, +List<U32>>, digest: +List<U32>, signature: +List<U32>, invoice: String, sender: +List<U32>, child: +List<U32>, nonce: String, key_id: String) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match derived:
    case Fail{err}: Fail{PrivacyDerivationFailed{err}}
    case Done{signing_key}:
      bad_privacy_check_signature(Common.verify_der_ecdsa(digest, signature, signing_key, False{}), invoice, sender, child, nonce, key_id)

def bad_privacy_signature_bytes(message: Result<&2, &2, Common.Diagnostic, +List<U32>>, signature: Result<&2, &2, Common.Diagnostic, +List<U32>>, invoice: String, +sender: +List<U32>, child: +List<U32>, +nonce: String, key_id: String) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match message signature:
    case Done{bytes} Done{der}:
      +verification_invoice = string_bytes(bad_signature_invoice(nonce))
      bad_privacy_signing_key(Brc42.brc42_child_public(Brc43.one_priv_bytes(), sender, verification_invoice), Hash.sha256(bytes), der, invoice, sender, child, nonce, key_id)
    case _ _: Fail{InvalidPrivacySignature{}}

def bad_privacy_sender.bound(matches: Bool, invoice: String, sender: +List<U32>, child: +List<U32>, +request: BadPrivacyRequest) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match matches:
    case False{}: Fail{UnexpectedPrivacySender{}}
    case True{}:
      match request:
        case BadPrivacy{_, nonce, signature, key_id}:
          bad_privacy_signature_bytes(Common.utf8_encode(string_bytes(bad_privacy_signature_message(request))), Common.hex_decode(signature), invoice, sender, child, nonce, key_id)

def bad_privacy_sender.decoded(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, invoice: String, +sender: +List<U32>, child: +List<U32>, request: BadPrivacyRequest) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match decoded:
    case Fail{_}: Fail{UnexpectedPrivacySender{}}
    case Done{key}: bad_privacy_sender.bound(Common.bytes_eq(key, sender), invoice, sender, child, request)

def bad_privacy_nonce(matches: Bool, invoice: String, sender: +List<U32>, child: +List<U32>, +request: BadPrivacyRequest) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match matches:
    case False{}: Fail{UnexpectedPrivacyNonce{}}
    case True{}:
      match request:
        case BadPrivacy{key, _, _, _}:
          bad_privacy_sender.decoded(Common.hex_decode(key), invoice, sender, child, request)

def bad_privacy_canonical(canonical: Bool, +invoice: String, sender: +List<U32>, expected_nonce: String, child: +List<U32>, +request: BadPrivacyRequest) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match canonical:
    case False{}: Fail{NonCanonicalPrivacyInvoice{}}
    case True{}:
      match request:
        case BadPrivacy{_, nonce, _, _}:
          bad_privacy_nonce(String.eq(nonce, expected_nonce), invoice, sender, child, request)

def bad_privacy_checked(shape: Result<&2, &2, KeyProtocolsError, KeyProtocolsOk>, +invoice: String, sender: +List<U32>, expected_nonce: String, child: +List<U32>, +request: BadPrivacyRequest) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match shape:
    case Fail{err}: Fail{InvalidPrivacyInvoice{err}}
    case Done{_}:
      match request:
        case BadPrivacy{key, nonce, signature, key_id}:
          +wire = String.concat(["2-BAD Privacy-", key, " ", nonce, " ", signature, " ", key_id])
          bad_privacy_canonical(String.eq(wire, invoice), invoice, sender, expected_nonce, child, request)

def bad_privacy_parsed(parsed: Maybe<&2, BadPrivacyRequest>, invoice: String, sender: +List<U32>, expected_nonce: String, child: +List<U32>) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  match parsed:
    case None{}: Fail{InvalidPrivacyInvoice{BadPrivacyParse{}}}
    case Some{+request}:
      bad_privacy_checked(bad_privacy_request_ok(request), invoice, sender, expected_nonce, child, request)

def verify_bad_privacy(+invoice: String, sender: +List<U32>, expected_nonce: String, child: +List<U32>) -> Result<&2, &2, BadPrivacyError, VerifiedBadPrivacy>:
  bad_privacy_parsed(bad_privacy_parse(invoice), invoice, sender, expected_nonce, child)
