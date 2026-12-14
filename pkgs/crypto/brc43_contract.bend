import Base
import ../protocols/common.bend as Common
import ./brc42_limb.bend as Brc42Limb
import ./secp256k1_limb.bend as SecpLimb
import ./public_key.bend as Sec
import ./scalar256.bend as Scalar
import ./inverse256.bend as Inverse
import ../primitives/fe256.bend as Fe256

# ==============================================================================
# BRC-43: Security Levels, Protocol IDs, Key IDs and Counterparties, exact
# validation and invoice construction (bsv-plan-brc43-real).
#
# Provenance (local text wins): ReferenceRepos/BRCs/key-derivation/0043.md,
# ReferenceRepos/BRCs/key-derivation/0044.md (BRC-44 reserved/prohibited
# namespaces), ReferenceRepos/BRCs/wallet/0100.md (BRC-100 "Restrictions on
# Protocol and Basket Namespaces" - in particular the `p ` prefix, BRC-98),
# ReferenceRepos/ts-stack/packages/sdk/src/wallet/KeyDeriver.ts
# (computeInvoiceNumber).
#
# Model:
#   SecurityLevel            separate type; only Level0/Level1/Level2 exist.
#   ProtocolName             ProtocolName{+normalized, bytes}: the NORMALIZED
#                            string (trim + lowercase) plus its UTF-8 bytes.
#                            Constructed only through make_protocol_name.
#   Common.KeyId             reused from pkgs/protocols/common.bend: strict
#                            UTF-8, 1..800 bytes measured in BYTES.
#   Counterparty             Self{} | Anyone{} | Explicit{sec}. The explicit
#                            constructor checks SEC encoding and secp256k1
#                            membership through the public-key codec.
#   Invoice43                the validated triple level+name+key; its exact
#                            wire bytes are invoice43_bytes.
#
# Normalization and checks (in evaluation order, deterministic):
#   1. remove boundary whitespace and lowercase before testing the alphabet.
#      The exact whitespace set is a wallet interoperability choice below.
#   2. protocol name may only contain a-z, 0-9 and single spaces (32).
#   3. no consecutive spaces.
#   4. UTF-8 bytes encode (strict WHATWG boundary from Common.utf8_encode;
#      names reaching here are ASCII so encoding cannot fail).
#   5. byte length 5..400; names starting with "specific linkage revelation "
#      (BRC-43 rule; BRC-72) may be up to 430 bytes.
#   6. must not end with " protocol".
#   7. must not start with "p " (BRC-98, per BRC-100).
#   8. must not start with "admin" (BRC-44, reserved internal namespace).
#   "3241645161d8" (the BRC-29 payment namespace) is NOT rejected at the
#   name level: BRC-44 restricts it operation-wise (no application
#   signing/encryption/HMAC/linkage) while public derivation stays ordinary.
#   is_brc29_payment_namespace exposes that predicate for the operation layer.
#
# Derivation availability:
#   derivation_availability() reports Available{} since bsv-plan-brc42-real
#   landed: the exact invoice bytes are wired to the real limb-backend
#   derivation through derive_child/derive_child_bytes (bsv-plan-brc43-derive).
#   The legacy toy BRC-42/BRC-43 modules hash the invoice down to a single
#   byte and MUST NOT be wired in here. Nothing in this module hashes an
#   invoice.
#
# Security level parsing:
#   parse_security_level accepts ONLY the single characters '0' (48), '1' (49)
#   and '2' (50) of the invoice string. Any other code point - including
#   '/' (47), NUL (0), '3' (51) and non-ASCII - is rejected by the guard
#   before any subtraction or Nat conversion happens (there is none).
#   The legacy parse path is not called.
# ==============================================================================

type SecurityLevel is Data:
  Level0{}
  Level1{}
  Level2{}

type ProtocolName is Data:
  ProtocolName{+normalized: String, bytes: +List<U32>}

type Invoice43 is Data:
  Invoice43{level: SecurityLevel, name: ProtocolName, key: Common.KeyId}

type Counterparty is Data:
  Self{}
  Anyone{}
  Explicit{sec: +List<U32>}

type DerivationAvailability is Data:
  Available{}
  Unsupported{}

def availability_tag(a: DerivationAvailability) -> U32:
  match a:
    case Available{}:
      1
    case Unsupported{}:
      2

def derivation_availability() -> DerivationAvailability:
  Available{}

# --------------------------------------------------------------------------
# Security level: single-character '0'/'1'/'2' with an explicit guard; no
# subtraction, no Nat conversion, no legacy level_of.
# --------------------------------------------------------------------------

def level_byte(level: SecurityLevel) -> U32:
  match level:
    case Level0{}:
      48
    case Level1{}:
      49
    case Level2{}:
      50

def security_level_pick(is0: Bool, is1: Bool, is2: Bool) -> Result<&2, &2, Common.Diagnostic, SecurityLevel>:
  match is0:
    case True{}:
      Done{Level0{}}
    case False{}:
      match is1:
        case True{}:
          Done{Level1{}}
        case False{}:
          match is2:
            case True{}:
              Done{Level2{}}
            case False{}:
              Fail{Common.Invalid{"security level must be one of '0', '1' or '2'"}}

def parse_security_level_code(+x: U32) -> Result<&2, &2, Common.Diagnostic, SecurityLevel>:
  security_level_pick(U32.is_eq(x, 48), U32.is_eq(x, 49), U32.is_eq(x, 50))

def parse_security_level(s: String) -> Result<&2, &2, Common.Diagnostic, SecurityLevel>:
  match s:
    case SCon{Chr{x}, SNil{}}:
      parse_security_level_code(x)
    case SNil{}:
      Fail{Common.Invalid{"security level is empty; expected '0', '1' or '2'"}}
    case _:
      Fail{Common.Invalid{"security level must be a single character ('0', '1' or '2')"}}

# --------------------------------------------------------------------------
# Code points -> UTF-8 bytes (strict WHATWG boundary; rejects surrogates and
# code points above U+10FFFF).
# --------------------------------------------------------------------------

def codepoints(s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> codepoints(t)

# --------------------------------------------------------------------------
# Protocol name checks (normalized: trim + lowercase before any check).
# --------------------------------------------------------------------------

def name_char_ok(+x: U32) -> Bool:
  ((U32.is_ge(x, 97) && U32.is_le(x, 122)) || (U32.is_ge(x, 48) && U32.is_le(x, 57)) || U32.is_eq(x, 32))

def name_charset_go(s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{x}, t}:
      (name_char_ok(x) && name_charset_go(t))

def name_no_double_spaces(s: String, prev_space: Bool) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{x}, t}:
      +is_sp = U32.is_eq(x, 32)
      +bad = (is_sp && prev_space)
      (Bool.not(bad) && name_no_double_spaces(t, is_sp))

def protocol_name_tail(+normalized: String, bytes: +List<U32>, trailing: Bool, p_prefix: Bool, admin_prefix: Bool) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  match trailing:
    case True{}:
      Fail{Common.Invalid{"protocol name must not end with ' protocol'"}}
    case False{}:
      match p_prefix:
        case True{}:
          Fail{Common.Invalid{"protocol name uses the reserved 'p ' prefix (BRC-98)"}}
        case False{}:
          match admin_prefix:
            case True{}:
              Fail{Common.Invalid{"protocol name uses the reserved 'admin' prefix (BRC-44)"}}
            case False{}:
              Done{ProtocolName{normalized, bytes}}

def protocol_name_length(+normalized: String, bytes: +List<U32>, len_ok: Bool, trailing: Bool, p_prefix: Bool, admin_prefix: Bool) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  match len_ok:
    case True{}:
      protocol_name_tail(normalized, bytes, trailing, p_prefix, admin_prefix)
    case False{}:
      Fail{Common.Invalid{"protocol name must be 5-400 UTF-8 bytes (430 for a leading 'specific linkage revelation ')"}}

def is_admin_reserved_namespace(+normalized: String) -> Bool:
  String.starts_with(normalized, "admin")

def protocol_name_bytes_done(+normalized: String, +bytes: +List<U32>, +bound: Nat) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  +trailing = String.ends_with(normalized, " protocol")
  +p_prefix = String.starts_with(normalized, "p ")
  +admin_prefix = is_admin_reserved_namespace(normalized)
  +len_ok = Common.byte_length_in(5n, bound, bytes)
  protocol_name_length(normalized, bytes, len_ok, trailing, p_prefix, admin_prefix)

def protocol_name_bytes_specific(+normalized: String, +bytes: +List<U32>, specific: Bool) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  match specific:
    case True{}:
      protocol_name_bytes_done(normalized, bytes, 430n)
    case False{}:
      protocol_name_bytes_done(normalized, bytes, 400n)

def protocol_name_encoded(+normalized: String, encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  match encoded:
    case Done{bytes}:
      protocol_name_bytes_specific(normalized, bytes, String.starts_with(normalized, "specific linkage revelation "))
    case Fail{d}:
      Fail{d}

def protocol_name_bytes_step(+normalized: String) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  protocol_name_encoded(normalized, Common.utf8_encode(codepoints(normalized)))

def protocol_name_go(+normalized: String, charset: Bool, spacing: Bool) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  match charset:
    case True{}:
      match spacing:
        case True{}:
          protocol_name_bytes_step(normalized)
        case False{}:
          Fail{Common.Invalid{"protocol name cannot contain consecutive spaces"}}
    case False{}:
      Fail{Common.Invalid{"protocol name may only contain lowercase letters, digits and single spaces"}}

# BRC-43 Rules specify trimming and lowercasing before validation. For
# whitespace use ECMAScript trim (the wallet string profile). Keep interior
# whitespace unchanged so only literal single ASCII spaces can pass.
def protocol_space(+x: U32) -> Bool:
  ((U32.is_ge(x, 9) && U32.is_le(x, 13)) || U32.is_eq(x, 32) || U32.is_eq(x, 160) ||
    U32.is_eq(x, 5760) || (U32.is_ge(x, 8192) && U32.is_le(x, 8202)) ||
    U32.is_eq(x, 8232) || U32.is_eq(x, 8233) || U32.is_eq(x, 8239) ||
    U32.is_eq(x, 8287) || U32.is_eq(x, 12288) || U32.is_eq(x, 65279))

def protocol_head_space(s: String) -> Bool:
  match s:
    case SNil{}: False{}
    case SCon{Chr{x}, _}: protocol_space(x)

def drop_protocol_space(s: String, space: Bool) -> String:
  match s space:
    case SCon{_, +tail} True{}: drop_protocol_space(tail, protocol_head_space(tail))
    case _ _: s

def protocol_letter(kelvin: Bool, x: U32) -> U32:
  match kelvin:
    case True{}: 107
    case False{}: x

# U+212A KELVIN SIGN lowercases to ASCII k. Other non-ASCII lowercase
# results retain non-ASCII characters and cannot pass the BRC-43 alphabet.
# Do not perform compatibility folding or apply this to Key IDs.
def protocol_letters(s: String) -> String:
  match s:
    case SNil{}: SNil{}
    case SCon{Chr{+x}, tail}: SCon{Chr{protocol_letter(U32.is_eq(x, 8490), x)}, protocol_letters(tail)}

def normalize_protocol_name(+raw: String) -> String:
  +reversed = String.reverse(drop_protocol_space(raw, protocol_head_space(raw)))
  trimmed = String.reverse(drop_protocol_space(reversed, protocol_head_space(reversed)))
  String.to_lower(protocol_letters(trimmed))

def make_protocol_name(+raw: String) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  +normalized = normalize_protocol_name(raw)
  +charset = name_charset_go(normalized)
  +spacing = name_no_double_spaces(normalized, False{})
  protocol_name_go(normalized, charset, spacing)

# --------------------------------------------------------------------------
# Key IDs: raw string used exactly as given; UTF-8 bytes 1..800 (BRC-43).
# Surrogate / > U+10FFFF code points are rejected at the encode boundary.
# --------------------------------------------------------------------------

# Decode transport bytes exactly once before treating them as Bend characters.
def from_points(xs: +List<U32>) -> String:
  match xs:
    case Nil{}: SNil{}
    case h <> t: SCon{Chr{h}, from_points(t)}

def protocol_decoded(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  match r:
    case Fail{d}: Fail{d}
    case Done{xs}: make_protocol_name(from_points(xs))

def protocol_utf8(name: +List<U32>) -> Result<&2, &2, Common.Diagnostic, ProtocolName>:
  protocol_decoded(Common.utf8_decode(name))

def make_key_id_encoded(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, Common.KeyId>:
  match encoded:
    case Done{bytes}:
      Common.key_id_or_invalid(bytes)
    case Fail{d}:
      Fail{d}

def make_key_id(+raw: String) -> Result<&2, &2, Common.Diagnostic, Common.KeyId>:
  make_key_id_encoded(Common.utf8_encode(codepoints(raw)))

# --------------------------------------------------------------------------
# BRC-29 payment namespace (BRC-44): operation-scoped restriction, exposed as
# a predicate for the wallet-methods layer. NOT a name-level rejection.
# --------------------------------------------------------------------------

def is_brc29_payment_namespace(+normalized: String) -> Bool:
  String.eq(normalized, "3241645161d8")

# --------------------------------------------------------------------------
# Counterparty: self / anyone / explicit curve point encoded as SEC bytes.
# --------------------------------------------------------------------------

def counterparty_explicit_go(+sec: +List<U32>, decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, Counterparty>:
  match decoded:
    case Done{_}:
      Done{Explicit{sec}}
    case Fail{Sec.BadLength{}}:
      Fail{Common.Invalid{"explicit counterparty must be canonical SEC bytes (33 or 65 bytes, all < 256)"}}
    case Fail{_}:
      Fail{Common.Invalid{"explicit counterparty must be a valid SEC-encoded point"}}

def make_explicit_counterparty(+sec: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Counterparty>:
  counterparty_explicit_go(sec, Sec.decode_sec_pubkey(sec))

# --------------------------------------------------------------------------
# Invoice construction: "<level>-<protocol>-<keyID>" as exact UTF-8 bytes.
# Level byte is the ASCII digit; components are not re-normalized here (they
# are already validated values).
# --------------------------------------------------------------------------

def protocol_name_bytes(name: ProtocolName) -> +List<U32>:
  match name:
    case ProtocolName{+normalized, bytes}:
      bytes

def key_id_bytes(key: Common.KeyId) -> +List<U32>:
  match key:
    case Common.KeyId{bytes}:
      bytes

def invoice43_go(level: SecurityLevel, name: ProtocolName, key: Common.KeyId) -> +List<U32>:
  +nb = protocol_name_bytes(name)
  +kb = key_id_bytes(key)
  List.append(&2, U32, List.append(&2, U32, [level_byte(level), 45], nb), List.append(&2, U32, [45], kb))

def invoice43_bytes(inv: Invoice43) -> +List<U32>:
  match inv:
    case Invoice43{level, name, key}:
      invoice43_go(level, name, key)

# ==============================================================================
# BRC-42 derivation wiring (bsv-plan-brc43-derive)
#
# Semantics (public derivation, private derivation agreement):
#   shared   = ECDH(masterPriv, counterpartyPub)  (shared curve point)
#   tweak    = HMAC-SHA256(compressed(shared), invoiceBytes) mod N
#   childPub = counterpartyPub + tweak * G        (sender side)
#   childPriv= (masterPriv + tweak) mod N         (recipient side)
#   for_self public key = childPriv * G           (local wallet's child)
# where invoiceBytes is the EXACT UTF-8 byte string of the invoice (opaque; no
# decoding, no normalization, no truncation; arbitrary bytes including
# non-ASCII are legal). The derivation runs on the limb backend (fe256) with
# full 256-bit scalars; no toy curve, no first-byte truncation, no Nat
# magnitudes. Private keys enter only through Scalar.secret_from_bytes
# (1 <= d < N or Fail) and the counterparty SEC bytes only through
# Sec.decode_sec_pubkey (shape and on-curve validation happens inside
# brc42_tweak as well).
#
# Boundary discipline:
#   * Public{} operations return the child PUBLIC KEY (DerivationResult
#     ChildPublic{sec}): wallet interfaces may emit it.
#   * Private{} operations return the child PRIVATE SCALAR
#     (DerivationResult ChildPrivate{scalar_bytes}): signer-internal ONLY.
#     A wallet interface must never emit this; it exists so the signer
#     boundary can complete a BRC-42 derivation without revealing the scalar.
#   * BRC-44 namespace decisions are explicit: the BRC-29 payment namespace
#     ("3241645161d8", BRC-44 for BRC-29 payment derivation) rejects
#     Private{} requests as Unsupported (not an error, not a silent refusal
#     with another outcome). Both public targets remain available. admin-* names never
#     reach this module (rejected at make_protocol_name).
#   * Self{} resolves the counterparty to this keyring's own public key
#     (priv * G); Anyone{} resolves to the canonical G (priv = 1); explicit
#     SEC bytes pass through (re-decoded by brc42_tweak regardless).
#   * Raw-bytes invoice path (derive_child_bytes) takes the invoice as an
#     opaque byte string with NO namespace gate (BKDS does not have a
#     protocol notion of its own); derive_child applies the gate.
# ==============================================================================

type DerivationOperation is Data:
  Public{}
  Private{}

def operation_tag(op: DerivationOperation) -> U32:
  match op:
    case Public{}:
      1
    case Private{}:
      2

type DerivationResult is Data:
  ChildPublic{sec: +List<U32>}
  ChildPrivate{scalar_bytes: +List<U32>}
  NotPermitted{why: String}

def derivation_result_kind(r: DerivationResult) -> U32:
  match r:
    case ChildPublic{sec}:
      1
    case ChildPrivate{scalar_bytes}:
      2
    case NotPermitted{why}:
      3

def counterparty_kind(c: Counterparty) -> U32:
  match c:
    case Self{}:
      1
    case Anyone{}:
      2
    case Explicit{sec}:
      3

# --- public key from scalar bytes (limb backend; the same path BRC-42 uses) ---
def pub_from_point(p: SecpLimb.Point) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match p:
    case SecpLimb.Infinity{}:
      Fail{Common.Invalid{"scalar multiple is the point at infinity; refusing to publish a key"}}
    case SecpLimb.Jacobian{x, y, z}:
      Done{Sec.encode_sec_pubkey(x, y)}

def pub_from_normalized(n: Result<&2, &2, Inverse.InverseError, SecpLimb.Point>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match n:
    case Fail{e}:
      Fail{Common.Invalid{"scalar multiple reached an internal error; refusing to publish a key"}}
    case Done{p}:
      pub_from_point(p)

def pub_from_scalar(+sx: Fe256.Fe256) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  pub_from_normalized(SecpLimb.affine_normalize(SecpLimb.ScalarMulBits(sx, SecpLimb.generator())))

def pub_from_scalars(m: Maybe<Scalar.Scalar256>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match m:
    case None{}:
      Fail{Common.Invalid{"private key must be a 32-byte scalar 1 <= d < n"}}
    case Some{+s}:
      pub_from_scalar(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(s)))

def one_priv_bytes() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

# --- counterparty SEC resolution (self / anyone / explicit) ---
def counterparty_sec_bytes(+priv: +List<U32>, c: Counterparty) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match c:
    case Self{}:
      pub_from_scalars(Scalar.secret_from_bytes(priv))
    case Anyone{}:
      pub_from_scalars(Scalar.secret_from_bytes(one_priv_bytes()))
    case Explicit{sec}:
      Done{sec}

# --- BRC-44 namespace gate (explicit decisions; never a default) ---
def protocol_name_normalized(name: ProtocolName) -> String:
  match name:
    case ProtocolName{+normalized, bytes}:
      normalized

def notb(b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def is_brc29_payment_protocol_name(+name: ProtocolName) -> Bool:
  is_brc29_payment_namespace(protocol_name_normalized(name))

def namespace_permits(+name: ProtocolName, +op: DerivationOperation) -> Bool:
  match op:
    case Public{}:
      True{}
    case Private{}:
      notb(is_brc29_payment_protocol_name(name))

# --- BRC-42 derivation through the real limb backend ---

def brc42_error_diag(e: Brc42Limb.Brc42Error) -> Common.Diagnostic:
  match e:
    case Brc42Limb.PrivateKeyInvalid{}:
      Common.Invalid{"private key must be a 32-byte scalar 1 <= d < n"}
    case Brc42Limb.PublicKeyInvalid{}:
      Common.Invalid{"counterparty public key must be a valid SEC-encoded point"}
    case Brc42Limb.BadInvoice{}:
      Common.Invalid{"invoice number bytes are out of range"}
    case Brc42Limb.Internal{}:
      Common.Invalid{"derivation failed internally; refusing to publish a key"}

def derive_child_public_from(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  match r:
    case Done{sec}:
      Done{ChildPublic{sec}}
    case Fail{e}:
      Fail{brc42_error_diag(e)}

def derive_child_private_from(r: Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  match r:
    case Done{bytes}:
      Done{ChildPrivate{bytes}}
    case Fail{e}:
      Fail{brc42_error_diag(e)}

def derive_child_public_go(+priv: +List<U32>, +pub_sec: +List<U32>, +inv_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  derive_child_public_from(Brc42Limb.brc42_child_public(priv, pub_sec, inv_bytes))

def derive_child_private_go(+priv: +List<U32>, +pub_sec: +List<U32>, +inv_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  derive_child_private_from(Brc42Limb.brc42_child_private(priv, pub_sec, inv_bytes))

def derive_child_bytes_applied(+priv: +List<U32>, +pub_sec: +List<U32>, +invoice: +List<U32>, op: DerivationOperation) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  match op:
    case Public{}:
      derive_child_public_go(priv, pub_sec, invoice)
    case Private{}:
      derive_child_private_go(priv, pub_sec, invoice)

def derive_child_bytes_from(sec: Result<&2, &2, Common.Diagnostic, +List<U32>>, +priv: +List<U32>, +invoice: +List<U32>, op: DerivationOperation) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  match sec:
    case Fail{d}:
      Fail{d}
    case Done{pub_sec}:
      derive_child_bytes_applied(priv, pub_sec, invoice, op)

# Raw-bytes invoice path (BKDS is invoice-agnostic). No namespace gate here;
# derive_child applies the BRC-44 gate for structured protocol requests.
def derive_child_bytes(+priv: +List<U32>, +invoice: +List<U32>, c: Counterparty, op: DerivationOperation) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  derive_child_bytes_from(counterparty_sec_bytes(priv, c), priv, invoice, op)

def derive_child_named(level: SecurityLevel, +name: ProtocolName, key: Common.KeyId, +priv: +List<U32>, counterparty: Counterparty, +op: DerivationOperation, permitted: Bool) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  match permitted:
    case False{}:
      Done{NotPermitted{"BRC-29 payment namespace: private-key derivation is wallet-internal; public derivation remains available"}}
    case True{}:
      derive_child_bytes(priv, invoice43_bytes(Invoice43{level, name, key}), counterparty, op)

# Structured BRC-43 request path: gate first, then derive from the exact
# invoice bytes.
def derive_child(+priv: +List<U32>, inv: Invoice43, counterparty: Counterparty, +op: DerivationOperation) -> Result<&2, &2, Common.Diagnostic, DerivationResult>:
  match inv:
    case Invoice43{level, +name, key}:
      derive_child_named(level, name, key, priv, counterparty, op, namespace_permits(name, op))


def derived_public_sec(r: Result<&2, &2, Common.Diagnostic, DerivationResult>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{ChildPublic{sec}}:
      Done{sec}
    case Done{ChildPrivate{child}}:
      pub_from_scalars(Scalar.secret_from_bytes(child))
    case Done{NotPermitted{why}}:
      Fail{Common.Invalid{why}}
    case Fail{d}:
      Fail{d}

# Both targets share the same invoice and counterparty ECDH input. The local
# target uses (priv + tweak) * G and only returns the encoded public point.
# The scalar operation is internal to BRC-42; BRC-44 permits both public targets.
def derive_public_key_with_target(+priv: +List<U32>, inv: Invoice43, counterparty: Counterparty, for_self: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match for_self:
    case False{}:
      derived_public_sec(derive_child(priv, inv, counterparty, Public{}))
    case True{}:
      derived_public_sec(derive_child_bytes(priv, invoice43_bytes(inv), counterparty, Private{}))

def secret_from_bytes(+bs: +List<U32>) -> Maybe<Scalar.Scalar256>:
  Scalar.secret_from_bytes(bs)
