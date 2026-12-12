import Base
import ./common.bend as Common
import ../primitives/u64.bend as U64

# ==============================================================================
# BRC-179 / BRC-184 / BRC-205 / BRC-212 — wallet feature surfaces
#           (bsv-plan-cat-features)
# References: ReferenceRepos/BRCs/wallet/0179.md (BRC-179 capability manifest)
#             ReferenceRepos/BRCs/wallet/0184.md (BRC-184 metadata registries)
#             ReferenceRepos/BRCs/wallet/0205.md (BRC-205 version strings)
#             ReferenceRepos/BRCs/wallet/0212.md (BRC-212 compact feature flags)
#
# WHAT THIS MODULE IS
#   * Validators for the BRC-179 capability id grammar/`product.surface.method`,
#     the eight-tier risk taxonomy, the default-exposure rule, and the
#     effective exposure of a Capability after the operator overlay.
#   * Validators for the BRC-205 version string base and attribute section
#     (bounds: base 7-30 bytes, total <= 2048 bytes, keys lowercase 1-64,
#     values unreserved or pct-encoded, `; ` separators; duplicate keys are
#     rejected; percent-encoded bytes never take part in comparisons here).
#   * Decoder for the BRC-212 `brc212` attribute: value grammar (1-256 chars
#     of the RFC 4648 base64url digit alphabet, little-endian six-bit digits),
#     flag set/unset for the assigned indexes 0..3 (BRC-207@rev4,
#     BRC-207-attested@rev1, BRC-175@rev2, BRC-177@rev2).
#   * Registry record shape for ProtoMap/BasketMap/CertMap lookup identities.
#
# WHAT THIS MODULE IS NOT
#   * No fingerprint computation/verification — typed UNAVAILABLE port.
#   * No signature verification of manifests/registry records — typed
#     UNAVAILABLE ports.
#   * Registry metadata must never feed permission/authorization decisions;
#     this module exposes only record validation, never policy.
#   * Percent-decoding never happens here; values are validated by shape only.
# ==============================================================================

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

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

def at_most_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def printable(+c: U32) -> Bool:
  andb(U32.is_ge(c, 32), U32.is_le(c, 126))

def is_digit(+c: U32) -> Bool:
  andb(U32.is_ge(c, 48), U32.is_le(c, 57))

def nth_byte(+bs: +List<U32>, n: Nat) -> U32:
  match bs:
    case Nil{}:
      0
    case +h <> t:
      match n:
        case 0n:
          h
        case 1n+p:
          nth_byte(t, p)

# ==============================================================================
# BRC-179 capability id + tier/exposure logic
# ==============================================================================

type CapabilityTier is Data:
  TierRead{}
  TierVerify{}
  TierOps{}
  TierCrypto{}
  TierIdentity{}
  TierNetwork{}
  TierSpend{}
  TierAdmin{}

def tier_name(+t: CapabilityTier) -> String:
  match t:
    case TierRead{}:
      "read"
    case TierVerify{}:
      "verify"
    case TierOps{}:
      "ops"
    case TierCrypto{}:
      "crypto"
    case TierIdentity{}:
      "identity"
    case TierNetwork{}:
      "network"
    case TierSpend{}:
      "spend"
    case TierAdmin{}:
      "admin"

def tier_all() -> +List<CapabilityTier>:
  [TierRead{}, TierVerify{}, TierOps{}, TierCrypto{}, TierIdentity{}, TierNetwork{}, TierSpend{}, TierAdmin{}]

# Default-exposure rule: only READ and VERIFY are on by default.

def tier_is_read_go(+n: String) -> Bool:
  or_bool(String.eq(n, "read"), String.eq(n, "verify"))

def tier_default_go(+t: CapabilityTier, rv: Bool) -> Bool:
  rv

type CapabilityRecord is Data:
  CapabilityRecord{product: +List<U32>, surface: +List<U32>, method: +List<U32>, tier: CapabilityTier, allow: Maybe<&2, Bool>}

def printable_ok_go(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      printable_ok_go(t, andb(ok, printable(h)))

def no_dot_go(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      no_dot_go(t, andb(ok, notb(U32.is_eq(h, 46))))

type CapabilityDecision is Data:
  CapabilityValid{}
  CapabilityMalformed{reason: String}

def capability_decision_str(+d: CapabilityDecision) -> String:
  match d:
    case CapabilityValid{}:
      "capability-valid"
    case CapabilityMalformed{reason}:
      "capability-malformed:" ++ reason

def all_min1(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>) -> Bool:
  andb(andb(at_least_n(1n, a), at_least_n(1n, b)), at_least_n(1n, c))

def decide_capability.dots(+product: +List<U32>, +surface: +List<U32>, +method: +List<U32>, no_dots: Bool) -> CapabilityDecision:
  match no_dots:
    case False{}:
      CapabilityMalformed{"id-has-interior-dot"}
    case True{}:
      CapabilityValid{}

# domain schema constant check (BRC-179 §2): the string byte-equal
# "bsv-capability-manifest/v1" is the only accepted manifest schema.

def domain_schema_bytes() -> +List<U32>:
  [98, 115, 118, 45, 99, 97, 112, 97, 98, 105, 108, 105, 116, 121, 45, 109, 97, 110, 105, 102, 101, 115, 116, 47, 118, 49]

def manifest_schema_ok(+bs: +List<U32>) -> Bool:
  bytes_eq(bs, domain_schema_bytes())

def manifest_schema_decided(+bs: +List<U32>, ok: Bool) -> String:
  match ok:
    case True{}:
      "schema-ok"
    case False{}:
      "schema-malformed"

def alnum(+c: U32) -> Bool:
  or_bool(or_bool(andb(U32.is_ge(c, 65), U32.is_le(c, 90)), andb(U32.is_ge(c, 97), U32.is_le(c, 122))), is_digit(c))

def tier_is_read(+t: CapabilityTier) -> Bool:
  tier_is_read_go(tier_name(t))

def printable_ok(+bs: +List<U32>) -> Bool:
  printable_ok_go(bs, True{})

def no_dot_component(+bs: +List<U32>) -> Bool:
  no_dot_go(bs, True{})

def all_printable3(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>) -> Bool:
  andb(andb(printable_ok(a), printable_ok(b)), printable_ok(c))

def decide_capability.size(+product: +List<U32>, +surface: +List<U32>, +method: +List<U32>, min1: Bool) -> CapabilityDecision:
  match min1:
    case False{}:
      CapabilityMalformed{"empty-component"}
    case True{}:
      decide_capability.dots(product, surface, method, andb(andb(no_dot_component(product), no_dot_component(surface)), no_dot_component(method)))

def manifest_schema_str(+bs: +List<U32>) -> String:
  manifest_schema_decided(bs, manifest_schema_ok(bs))

def is_read_or_verify(+t: CapabilityTier) -> Bool:
  tier_is_read(t)

def decide_capability.printable(+product: +List<U32>, +surface: +List<U32>, +method: +List<U32>, all_ok: Bool) -> CapabilityDecision:
  match all_ok:
    case False{}:
      CapabilityMalformed{"id-not-printable-ascii"}
    case True{}:
      decide_capability.size(product, surface, method, all_min1(product, surface, method))

def tier_default_enabled(+t: CapabilityTier) -> Bool:
  tier_default_go(t, is_read_or_verify(t))

def effective_enabled(+tier: CapabilityTier, +allow: Maybe<&2, Bool>) -> Bool:
  match allow:
    case Some{v}:
      v
    case None{}:
      tier_default_enabled(tier)

def decide_capability(+cap: CapabilityRecord) -> CapabilityDecision:
  match cap:
    case CapabilityRecord{product, surface, method, _, _}:
      decide_capability.printable(product, surface, method, all_printable3(product, surface, method))

# ==============================================================================
# BRC-205 — Extensible Wallet version string: structural validation
# ==============================================================================

type VersionStringCheck is Data:
  VersionOk{}
  VersionMalformed{reason: String}

def version_check_str(+c: VersionStringCheck) -> String:
  match c:
    case VersionOk{}:
      "version-ok"
    case VersionMalformed{reason}:
      "version-malformed:" ++ reason

def hex_upper(+c: U32) -> Bool:
  or_bool(is_digit(c), andb(U32.is_ge(c, 65), U32.is_le(c, 70)))

def unreserved(+c: U32) -> Bool:
  or_bool(or_bool(alnum(c), U32.is_eq(c, 45)), or_bool(or_bool(U32.is_eq(c, 46), U32.is_eq(c, 95)), U32.is_eq(c, 126)))

# pct-encoded shape machine: needed in {0, 2, 1}; 2 = awaiting hex 1, 1 = awaiting hex 2

def key_second(+h: U32) -> Bool:
  or_bool(is_digit(h), U32.is_eq(h, 45))

def pick_hyphen(is_hyphen: Bool, n: Nat, last: Nat) -> Nat:
  match is_hyphen:
    case True{}:
      n
    case False{}:
      last

def is_all_digits_go(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      is_all_digits_go(t, andb(ok, is_digit(h)))

def tail_ok4(+t: +List<U32>, first_is_zero: Bool) -> Bool:
  match first_is_zero:
    case True{}:
      eq_nat.go(bytes_len(t), 0n, True{})
    case False{}:
      True{}

def vendor_first_char(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> _:
      alnum(h)

def vendor_char(+c: U32) -> Bool:
  or_bool(or_bool(alnum(c), U32.is_eq(c, 46)), or_bool(U32.is_eq(c, 95), U32.is_eq(c, 45)))

def base_bounds(+bs: +List<U32>) -> Bool:
  andb(at_least_n(7n, bs), at_most_n(30n, bs))

def total_len_ok(+bs: +List<U32>) -> Bool:
  at_most_n(2048n, bs)

def base_ok2(+bs: +List<U32>, bounds_ok: Bool, +idx: Nat) -> Bool:
  match bounds_ok:
    case False{}:
      False{}
    case True{}:
      andb(notb(eq_nat.go(idx, 0n, True{})), notb(eq_nat.go(bytes_len(bs), idx, True{})))

def is_dup_key(+k: +List<U32>, +seen: +List<+List<U32>>) -> Bool:
  match seen:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(bytes_eq(h, k), is_dup_key(k, t))

# ==============================================================================
# BRC-212 — brc212 compact feature flags (flag set representation)
# ==============================================================================

type FlagDecision is Data:
  FlagSet{}
  FlagClear{}
  FlagInvalid{}

def flag_decision_str(+d: FlagDecision) -> String:
  match d:
    case FlagSet{}:
      "flag-set"
    case FlagClear{}:
      "flag-clear"
    case FlagInvalid{}:
      "flag-invalid"

def alphabet(+c: U32) -> Bool:
  or_bool(or_bool(or_bool(andb(U32.is_ge(c, 65), U32.is_le(c, 90)), andb(U32.is_ge(c, 97), U32.is_le(c, 122))), andb(U32.is_ge(c, 48), U32.is_le(c, 57))), or_bool(U32.is_eq(c, 45), U32.is_eq(c, 95)))

# RFC 4648 base64url index: A..Z -> 0..25, a..z -> 26..51, 0..9 -> 52..61, - -> 62, _ -> 63

def char_index_boundary2(+c: U32, is_dash: Bool, is_underscore: Bool) -> U32:
  match is_dash:
    case True{}:
      62
    case False{}:
      match is_underscore:
        case True{}:
          63
        case False{}:
          64

# bit helpers

def bit_mask(pos: Nat) -> U32:
  U32.shln(1, pos)

# flag set: flag I is in the digit at position floor(I/6), bit i = I mod 6

def flag_bit_check(digit: U32, +mask: U32) -> Bool:
  U32.is_eq(U32.and(digit, mask), mask)

def decide_flag3(+value: +List<U32>, idx: Nat, is_set: Bool) -> FlagDecision:
  match is_set:
    case True{}:
      FlagSet{}
    case False{}:
      FlagClear{}

# flag registry pinned implementation (BRC-212 §4)

def registry_flag_assigned(idx: Nat) -> Bool:
  le_nat(idx, 3n)

def registry_flag_name_select(i0: Bool, i1: Bool, i2: Bool, i3: Bool) -> String:
  match i0:
    case True{}:
      "brc207-color"
    case False{}:
      match i1:
        case True{}:
          "brc207-color-attested"
        case False{}:
          match i2:
            case True{}:
              "brc175-offline"
            case False{}:
              match i3:
                case True{}:
                  "brc177-nosend"
                case False{}:
                  "unassigned"

# ==============================================================================
# BRC-184 — ProtoMap/BasketMap/CertMap record shapes
# ==============================================================================

type RegistryKind is Data:
  ProtoMap{}
  BasketMap{}
  CertMap{}

type RegistryRecord is Data:
  RegistryRecord{kind: RegistryKind, identity: +List<U32>, publisher: +List<U32>}

def registry_kind_str(+k: RegistryKind) -> String:
  match k:
    case ProtoMap{}:
      "protomap"
    case BasketMap{}:
      "basketmap"
    case CertMap{}:
      "certmap"

type RegistryDecision is Data:
  RegistryValid{}
  RegistryMalformed{reason: String}

def registry_decision_str(+d: RegistryDecision) -> String:
  match d:
    case RegistryValid{}:
      "registry-ok"
    case RegistryMalformed{reason}:
      "registry-malformed:" ++ reason

def decide_registry.endpo(+kind: RegistryKind) -> RegistryDecision:
  match kind:
    case ProtoMap{}:
      RegistryValid{}
    case BasketMap{}:
      RegistryValid{}
    case CertMap{}:
      RegistryValid{}

# ==============================================================================
# Host ports (signature verification, registry lookup, fingerprint)
# ==============================================================================

type FeaturePortAvailability is Data:
  FeatureUnavailable{}
  FeatureAvailable{}

def unsigned_verify_availability() -> FeaturePortAvailability:
  FeatureUnavailable{}

def registry_lookup_availability() -> FeaturePortAvailability:
  FeatureUnavailable{}

def manifest_fingerprint_availability() -> FeaturePortAvailability:
  FeatureUnavailable{}

def feature_port_str(+p: FeaturePortAvailability) -> String:
  match p:
    case FeatureUnavailable{}:
      "unavailable"
    case FeatureAvailable{}:
      "available"

def key_chars_ok_go(+k: +List<U32>, ok: Bool) -> Bool:
  match k:
    case Nil{}:
      ok
    case +h <> t:
      key_chars_ok_go(t, andb(ok, or_bool(Common.in_u32(h, 97, 122), key_second(h))))

def last_hyphen_index.go(+bs: +List<U32>, +n: Nat, last: Nat) -> Nat:
  match bs:
    case Nil{}:
      last
    case +h <> t:
      last_hyphen_index.go(t, (n + 1n : Nat), pick_hyphen(U32.is_eq(h, 45), n, last))

def last_hyphen_index(+bs: +List<U32>) -> Nat:
  last_hyphen_index.go(bs, 0n, 0n)

def is_all_digits(+bs: +List<U32>) -> Bool:
  is_all_digits_go(bs, True{})

def tail_ok3(+p: +List<U32>) -> Bool:
  match p:
    case Nil{}:
      False{}
    case +h <> t:
      tail_ok4(t, U32.is_eq(h, 48))

def vendor_chars_ok_go(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      vendor_chars_ok_go(t, andb(ok, vendor_char(h)))

def base_ok(+bs: +List<U32>) -> Bool:
  base_ok2(bs, base_bounds(bs), last_hyphen_index(bs))

def decide_version_string_go2(base_ok: Bool) -> VersionStringCheck:
  match base_ok:
    case False{}:
      VersionMalformed{"base-shape"}
    case True{}:
      VersionOk{}

# one attribute: key "=" value; key lowercase; value unreserved/pct-encoded

def alphabet_ok_go(+v: +List<U32>, ok: Bool) -> Bool:
  match v:
    case Nil{}:
      ok
    case +h <> t:
      alphabet_ok_go(t, andb(ok, alphabet(h)))

def char_index_boundary(+c: U32) -> U32:
  char_index_boundary2(c, U32.is_eq(c, 45), U32.is_eq(c, 95))

def decide_registry.go(+kind: RegistryKind, identity_ok: Bool, publisher_ok: Bool) -> RegistryDecision:
  match identity_ok publisher_ok:
    case False{} _:
      RegistryMalformed{"empty identity"}
    case True{} False{}:
      RegistryMalformed{"empty publisher"}
    case True{} True{}:
      decide_registry.endpo(kind)

def key_chars_ok(+k: +List<U32>) -> Bool:
  match k:
    case Nil{}: False{}
    case h <> t: key_chars_ok_go(t, Common.in_u32(h, 97, 122))

def key_grammar(+k: +List<U32>) -> Bool:
  andb(andb(at_least_n(1n, k), at_most_n(64n, k)), key_chars_ok(k))

# scanning helpers

def tail_ok2(+p: +List<U32>) -> Bool:
  andb(at_least_n(1n, p), andb(is_all_digits(p), tail_ok3(p)))

def vendor_chars_ok(+bs: +List<U32>) -> Bool:
  vendor_chars_ok_go(bs, True{})

def vendor_ok(+vendor: +List<U32>) -> Bool:
  andb(at_least_n(1n, vendor), andb(vendor_first_char(vendor), vendor_chars_ok(vendor)))

def decide_version_string_go(total_ok: Bool, base_ok: Bool) -> VersionStringCheck:
  match total_ok:
    case False{}:
      VersionMalformed{"total-bounds"}
    case True{}:
      decide_version_string_go2(base_ok)

def alphabet_ok(+v: +List<U32>) -> Bool:
  alphabet_ok_go(v, True{})

def char_index_digit_pick(+c: U32, is_digit_: Bool) -> U32:
  match is_digit_:
    case True{}:
      U32.sub(c, 4)
    case False{}:
      char_index_boundary(c)

def decide_registry.checked(+kind: RegistryKind, +identity: +List<U32>, +publisher: +List<U32>, checked: Bool) -> RegistryDecision:
  match checked:
    case False{}:
      RegistryMalformed{"invalid bytes"}
    case True{}:
      decide_registry.go(kind, at_least_n(1n, identity), at_least_n(1n, publisher))

def decide_registry(+r: RegistryRecord) -> RegistryDecision:
  match r:
    case RegistryRecord{kind, identity, publisher}:
      decide_registry.checked(kind, identity, publisher, Common.bytes_ok(identity) && Common.bytes_ok(publisher))

def tail_ok_all(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>, at_least_: Bool) -> Bool:
  andb(tail_ok2(a), andb(tail_ok2(b), andb(tail_ok2(c), at_least_)))

def char_index_lower_pick(+c: U32, is_lower: Bool, is_digit_: Bool) -> U32:
  match is_lower:
    case True{}:
      U32.sub(c, 71)
    case False{}:
      char_index_digit_pick(c, is_digit_)

def tail_ok_parts(+parts: +List<+List<U32>>, at_least: Bool) -> Bool:
  match parts:
    case Con{+p1, Con{+p2, Con{+p3, Nil{}}}}:
      tail_ok_all(p1, p2, p3, at_least)
    case _:
      False{}

def char_index_upper_pick(+c: U32, is_upper: Bool, is_lower: Bool, is_digit_: Bool) -> U32:
  match is_upper:
    case True{}:
      U32.sub(c, 65)
    case False{}:
      char_index_lower_pick(c, is_lower, is_digit_)

def char_index(+c: U32) -> U32:
  char_index_upper_pick(c, andb(U32.is_ge(c, 65), U32.is_le(c, 90)), andb(U32.is_ge(c, 97), U32.is_le(c, 122)), andb(U32.is_ge(c, 48), U32.is_le(c, 57)))

def registry_flag_name(+idx: Nat) -> String:
  registry_flag_name_select(eq_nat.go(idx, 0n, True{}), eq_nat.go(idx, 1n, True{}), eq_nat.go(idx, 2n, True{}), eq_nat.go(idx, 3n, True{}))

# BRC-205 section 2. Unreserved octets must be literal. Validate UTF-8
# after exactly one decoding pass, even on attributes we do not recognize.
def nibble(digit: Bool, ch: U32) -> U32:
  match digit:
    case True{}: U32.sub(ch, 48)
    case False{}: U32.sub(ch, 55)

def decoded_utf8(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{_}: True{}
    case Fail{_}: False{}

def value_bytes(room: Nat, text: +List<U32>, acc: +List<U32>, valid: Bool) -> Bool:
  match room text valid:
    case _ _ False{}: False{}
    case _ Nil{} True{}: decoded_utf8(Common.utf8_decode(List.reverse(&2, U32, acc)))
    case 0n _ _: False{}
    case 1n+left 37 <> +a <> +b <> rest _:
      +octet = U32.add(U32.mul(16, nibble(is_digit(a), a)), nibble(is_digit(b), b))
      value_bytes(left, rest, octet <> acc, hex_upper(a) && hex_upper(b) && notb(unreserved(octet)))
    case 1n+left +h <> rest _:
      value_bytes(left, rest, h <> acc, unreserved(h))

def value_pct_ok(+v: +List<U32>) -> Bool:
  value_bytes(256n, v, [], at_least_n(1n, v))

def attribute_ok(+k: +List<U32>, +v: +List<U32>) -> Bool:
  andb(andb(key_grammar(k), value_pct_ok(v)), at_least_n(1n, v))

def attribute_eq(+pair: +List<+List<U32>>) -> Bool:
  match pair:
    case Con{+k, Con{+v, Nil{}}}:
      attribute_ok(k, v)
    case _:
      False{}

def prefix(+n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      match bs:
        case Nil{}:
          Nil{}
        case +h <> t:
          Con{h, prefix(p, t)}

def drop_n(+n: Nat, +bs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      bs
    case 1n+p:
      match bs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_n(p, t)

def push_acc(+h: U32, sep: U32, +acc: +List<+List<U32>>, +cur: +List<U32>, is_sep: Bool) -> +List<+List<U32>>:
  match is_sep:
    case True{}:
      List.append(&2, +List<U32>, acc, [cur])
    case False{}:
      acc

def push_cur(+h: U32, sep: U32, +cur: +List<U32>, is_sep: Bool) -> +List<U32>:
  match is_sep:
    case True{}:
      Nil{}
    case False{}:
      List.append(&2, U32, cur, Con{h, Nil{}})

# 3-part suffix tail (SemVer core, no leading zero except "0")

def split_on(+bs: +List<U32>, +sep: U32, +acc: +List<+List<U32>>, +cur: +List<U32>) -> +List<+List<U32>>:
  match bs:
    case Nil{}:
      List.append(&2, +List<U32>, acc, [cur])
    case +h <> t:
      split_on(t, sep, push_acc(h, sep, acc, cur, U32.is_eq(h, sep)), push_cur(h, sep, cur, U32.is_eq(h, sep)))

def tail_ok(+tail: +List<U32>) -> Bool:
  tail_ok_parts(split_on(tail, 46, Nil{}, Nil{}), at_least_n(5n, tail))

def base_shape(+bs: +List<U32>) -> Bool:
  andb(vendor_ok(prefix(last_hyphen_index(bs), bs)), tail_ok(drop_n((last_hyphen_index(bs) + 1n : Nat), bs)))

def version_base(+bs: +List<U32>) -> VersionStringCheck:
  decide_version_string_go(total_len_ok(bs), andb(base_ok(bs), base_shape(bs)))

def attribute_shape(+part: +List<U32>) -> Bool:
  attribute_eq(split_on(part, 61, Nil{}, Nil{}))

def split_all(+bs: +List<U32>) -> +List<+List<U32>>:
  split_on(bs, 59, Nil{}, Nil{})

def head_or_zero(+bs: +List<U32>) -> U32:
  match bs:
    case Nil{}:
      0
    case +h <> _:
      h

def pick_last_eq(is_eq: Bool, n: Nat, last: Nat) -> Nat:
  match is_eq:
    case True{}:
      n
    case False{}:
      last

def last_eq_index.go(+bs: +List<U32>, +n: Nat, last: Nat, +sep: U32) -> Nat:
  match bs:
    case Nil{}:
      last
    case +h <> t:
      last_eq_index.go(t, (n + 1n : Nat), pick_last_eq(U32.is_eq(h, sep), n, last), sep)

def first_eq_index(+bs: +List<U32>, sep: U32) -> Nat:
  last_eq_index.go(bs, 0n, bytes_len(bs), sep)

def key_of_attr(+part: +List<U32>) -> +List<U32>:
  prefix(first_eq_index(part, 61), part)

def no_duplicate_keys_go(+parts: +List<+List<U32>>, +acc: +List<+List<U32>>, ok: Bool) -> Bool:
  match parts:
    case Nil{}:
      ok
    case +h <> t:
      no_duplicate_keys_go(t, Con{key_of_attr(h), acc}, andb(ok, notb(is_dup_key(key_of_attr(h), acc))))

def no_duplicate_keys(+parts: +List<+List<U32>>) -> Bool:
  no_duplicate_keys_go(parts, Nil{}, True{})

def bump_found(found: Nat) -> Nat:
  (found + 1n : Nat)

def char_hit_update(hit: Nat, h: U32, is_target: Bool) -> Nat:
  match is_target:
    case True{}:
      (U32.to_nat(h) + 1n : Nat)
    case False{}:
      hit

def hit_to_char(hit: Nat) -> U32:
  match hit:
    case 0n:
      64
    case _:
      U32.from_nat(Nat.sub(hit, 1n))

def alphabet_index.go(+v: +List<U32>, +idx: Nat, +pos: Nat, found: Nat, hit: Nat) -> Nat:
  match v:
    case Nil{}:
      hit
    case +h <> t:
      alphabet_index.go(t, idx, (pos + 1n : Nat), bump_found(found), char_hit_update(hit, h, eq_nat.go(pos, idx, True{})))

def alphabet_index(+v: +List<U32>, idx: Nat) -> U32:
  hit_to_char(alphabet_index.go(v, idx, 0n, 0n, 0n))

def flag_is_set(+value: +List<U32>, +idx: Nat) -> Bool:
  flag_bit_check(char_index(alphabet_index(value, Nat.div(idx, 6n))), U32.shln(1, Nat.mod(idx, 6n)))

def decide_flag2(+value: +List<U32>, +idx: Nat, alphabet_ok_v: Bool, at_most: Bool, at_least: Bool) -> FlagDecision:
  match alphabet_ok_v:
    case False{}:
      FlagInvalid{}
    case True{}:
      match at_most:
        case False{}:
          FlagInvalid{}
        case True{}:
          match at_least:
            case False{}:
              FlagInvalid{}
            case True{}:
              decide_flag3(value, idx, flag_is_set(value, idx))

def decide_flag(+value: +List<U32>, +idx: Nat) -> FlagDecision:
  decide_flag2(value, idx, alphabet_ok(value), at_most_n(256n, value), at_least_n(1n, value))

def attributes_valid(room: Nat, parts: +List<+List<U32>>, +seen: +List<+List<U32>>, valid: Bool) -> Bool:
  match room parts valid:
    case _ _ False{}: False{}
    case _ Nil{} True{}: True{}
    case _ Nil{} <> Nil{} True{}: True{}
    case 1n+left Con{Con{32, +part}, rest} True{}:
      +key = key_of_attr(part)
      attributes_valid(left, rest, key <> seen, attribute_shape(part) && notb(is_dup_key(key, seen)))
    case _ _ _: False{}

def attributes_verdict(ok: Bool) -> VersionStringCheck:
  match ok:
    case False{}: VersionMalformed{"attributes"}
    case True{}: VersionOk{}

def version_attributes(base: VersionStringCheck, attrs: +List<+List<U32>>) -> VersionStringCheck:
  match base:
    case VersionMalformed{why}: VersionMalformed{why}
    case VersionOk{}: attributes_verdict(attributes_valid(24n, attrs, [], True{}))

def version_parts(parts: +List<+List<U32>>) -> VersionStringCheck:
  match parts:
    case Nil{}: VersionMalformed{"base-shape"}
    case base <> attrs: version_attributes(version_base(base), attrs)

def version_bounded(fits: Bool, bs: +List<U32>) -> VersionStringCheck:
  match fits:
    case False{}: VersionMalformed{"total-bounds"}
    case True{}: version_parts(split_all(bs))

def decide_version_string(+bs: +List<U32>) -> VersionStringCheck:
  version_bounded(Common.exactly_n_or_less(2048n, bs), bs)

def attribute_present(+parts: +List<+List<U32>>, +want: +List<U32>) -> Bool:
  match parts:
    case Nil{}: False{}
    case Con{Con{32, attr}, rest}: or_bool(bytes_eq(attr, want), attribute_present(rest, want))
    case _ <> rest: attribute_present(rest, want)

def attribute_checked(verdict: VersionStringCheck, bs: +List<U32>, want: +List<U32>) -> Bool:
  match verdict:
    case VersionOk{}: attribute_present(split_all(bs), want)
    case _: False{}

def has_attribute(+bs: +List<U32>, want: +List<U32>) -> Bool:
  attribute_checked(decide_version_string(bs), bs, want)
