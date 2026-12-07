import Base
import ./common.bend as Common

# ==============================================================================
# BRC-98 / BRC-99 / BRC-111 / BRC-123 registry boundaries (bsv-plan-cat-modules)
# References: ReferenceRepos/BRCs/wallet/0098.md (BRC-98 P Protocols)
#             ReferenceRepos/BRCs/wallet/0099.md (BRC-99 P Baskets)
#             ReferenceRepos/BRCs/wallet/0111.md (BRC-111 P Labels)
#             ReferenceRepos/BRCs/wallet/0123.md (BRC-123 Basket registry)
#
# WHAT THIS MODULE IS
#   * Three DISTINCT extension-scheme namespaces, never conflated:
#       Protocol   (BRC-98,  `p <scheme> <rest>` for wallet protocol permission)
#       Basket     (BRC-99,  `p <scheme> <rest>` for permissioned baskets)
#       Label      (BRC-111, `p <module> <rest>` for module-defined labels)
#   * One shared parser over ASCII bytes: the exact `p ` prefix (0x70 0x20),
#     a space-free scheme/module ID token, a single separating space, and a
#     nonempty payload. Scheme-ID grammar per namespace is enforced AFTER the
#     shared shape matches; the namespaces never share their grammar.
#       Protocol scheme: [a-z0-9]{1,30}   (BRC-98 reserves `p `; no registry in BRC)
#       Basket  scheme:  [a-z0-9]{2,30}   (BRC-99 + BRC-123 §3.1; single letters reserved)
#       Label module ID:  [a-z0-9]{1,30}   (BRC-111; no spaces; payload >= 1 char)
#   * Registry lookup is a PLAIN SUPPLIED INPUT: the wallet's installed modules.
#     `registry_lookup(entries, namespace, scheme_bytes)` classifies a scheme id
#     as Registered{category} / Reserved{} / UnknownScheme{} — the decision is
#     data, never inferred from bytes alone. Unknown schemes are rejected per
#     BRC-98/BRC-99/BRC-111 ("wallets must reject operations involving such IDs
#     unless they explicitly support the scheme ID").
#   * BRC-123 §4 ships the pinned basket registry (color, 1sat asset; bntft,
#     bntnft, iptft, iptnft draft-asset; app reserved) as constants the caller
#     may fold into their supplied registry; the pinned list is enumerable so a
#     fixture can exercise every registered name.
#   * Local registry constants per namespace: protocol/label registries are
#     shipped EMPTY on purpose (no defining BRC pins one); callers supply entries.
#
# WHAT THIS MODULE IS NOT
#   * Not a remote directory/lookup of schemes (ADAPTER port below).
#   * Not token/asset validation; registered scheme IDs carry their BRC forever.
#   * No canonical re-ordering, no URL/encoding conversions.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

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

def eq_nat(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  eq_nat(List.length(&2, U32, bs), target)

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(target, List.length(&2, U32, bs))

def at_most_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target)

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

def rev_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev_bytes.go(t, Con{h, acc})

def rev_bytes(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  rev_bytes.go(xs, acc)

def take_prefix.go(+n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      match xs:
        case Nil{}:
          acc
        case +h <> t:
          take_prefix.go(p, t, Con{h, acc})

def take_prefix(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  rev_bytes(take_prefix.go(n, xs, Nil{}), Nil{})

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

def drop_prefix(+n: Nat, +xs: +List<U32>) -> +List<U32>:
  drop_prefix.go(n, xs)

# --- ASCII byte classification ([a-z0-9] only; space is 0x20, nothing else) ---

def is_lower_digit.chk(+lower: Bool, +upper: Bool, +digit: Bool, +dend: Bool) -> Bool:
  or_bool(andb(lower, upper), andb(digit, dend))

def is_lower_digit(+b: U32) -> Bool:
  is_lower_digit.chk(U32.is_le(97, b), U32.is_le(b, 122), U32.is_le(48, b), U32.is_le(b, 57))

def every_scheme_byte(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      every_scheme_byte(t, andb(ok, is_lower_digit(h)))

def scheme_chars_ok(+bs: +List<U32>) -> Bool:
  every_scheme_byte(bs, True{})

# --- string -> bytes (ASCII passthrough; non-ASCII maps to 0xff) ---

def string_bytes.go(+s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      rev_bytes(acc, Nil{})
    case SCon{Chr{code}, rest}:
      string_bytes.go(rest, Con{code, acc})
    case SCon{_, rest}:
      string_bytes.go(rest, Con{255, acc})

def string_bytes(+s: String) -> +List<U32>:
  string_bytes.go(s, Nil{})

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

# ==============================================================================
# Namespaces and grammar per namespace
# ==============================================================================

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

type ExtensionNamespace is Data:
  ProtocolScheme{}
  BasketScheme{}
  LabelScheme{}

type ModuleError is Data:
  MissingPrefix{}
  EmptyScheme{}
  SchemeTooShort{}
  SchemeTooLong{}
  SchemeBadChar{}
  EmptyPayload{}
  NonBytePayload{}

type ParsedExtension is Data:
  ParsedExtension{namespace: ExtensionNamespace, scheme_id: +List<U32>, payload: +List<U32>}

type GrammarResult is Data:
  GrammarOk{}
  GrammarFail{error: ModuleError}

type PrefixSplit is Data:
  PrefixSplit{scheme_id: +List<U32>, payload: +List<U32>}

type PrefixSplitResult is Data:
  SplitOk{split: PrefixSplit}
  SplitFail{error: ModuleError}

# --- split "p <scheme> <rest>" by bytes ---

def starts_p_space.eq_chk(+h2: U32, is_p: Bool) -> Bool:
  match is_p:
    case False{}:
      False{}
    case True{}:
      U32.is_eq(h2, 32)

def starts_p_space.is_p(+t: +List<U32>, is_p: Bool) -> Bool:
  match t:
    case Nil{}:
      False{}
    case +h2 <> _:
      starts_p_space.eq_chk(h2, is_p)

def starts_p_space(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      starts_p_space.is_p(t, U32.is_eq(h, 112))

def mark_found(is_sep: Bool, +acc: Nat) -> Maybe<&2, Nat>:
  match is_sep:
    case True{}:
      Some{acc}
    case False{}:
      None{}

def find_space.go(+xs: +List<U32>, +acc: Nat, +found: Maybe<&2, Nat>) -> Maybe<&2, Nat>:
  match xs:
    case Nil{}:
      match found:
        case Some{n}:
          Some{n}
        case None{}:
          None{}
    case +h <> t:
      match found:
        case Some{n}:
          Some{n}
        case None{}:
          find_space.go(t, (acc + 1n : Nat), mark_found(U32.is_eq(h, 32), acc))

def find_space(+bs: +List<U32>) -> Maybe<&2, Nat>:
  find_space.go(bs, 0n, None{})

def split_p3.ok(+rest: +List<U32>, +i: Nat) -> PrefixSplitResult:
  SplitOk{PrefixSplit{take_prefix(i, rest), drop_prefix((i + 1n : Nat), rest)}}

def split_p3(+rest: +List<U32>, +i: Nat, payload_nonempty: Bool) -> PrefixSplitResult:
  match payload_nonempty:
    case False{}:
      SplitFail{EmptyPayload{}}
    case True{}:
      split_p3.ok(rest, i)

def split_p2(+rest: +List<U32>, space_at: Maybe<&2, Nat>) -> PrefixSplitResult:
  match space_at:
    case None{}:
      SplitFail{EmptyPayload{}}
    case Some{+i}:
      split_p3(rest, i, at_least_n(1n, drop_prefix((i + 1n : Nat), rest)))

def split_p.after_prefix(+rest: +List<U32>) -> PrefixSplitResult:
  split_p2(rest, find_space(rest))

def split_p.go(+bs: +List<U32>, has_prefix: Bool) -> PrefixSplitResult:
  match has_prefix:
    case False{}:
      SplitFail{MissingPrefix{}}
    case True{}:
      split_p.after_prefix(drop_prefix(2n, bs))

def split_p(+bs: +List<U32>) -> PrefixSplitResult:
  split_p.go(bs, starts_p_space(bs))

type ExtensionResult is Data:
  ExtensionOk{extension: ParsedExtension}
  ExtensionFail{error: ModuleError}

# BRC-98 reserves the prefix; no registry in the BRC; the scheme ID is
# [a-z0-9]{1,30} (the BRC gives no length bound; this boundary applies one).
def protocol_scheme_ok(+scheme: +List<U32>) -> Bool:
  andb(scheme_chars_ok(scheme), andb(at_least_n(1n, scheme), at_most_n(30n, scheme)))

# BRC-99 + BRC-123 §3.1: [a-z0-9]{2,30}; single-letter IDs reserved for core.
def basket_scheme_ok(+scheme: +List<U32>) -> Bool:
  andb(scheme_chars_ok(scheme), andb(at_least_n(2n, scheme), at_most_n(30n, scheme)))

# BRC-111: module IDs never contain spaces; >= 1 char (the BRC gives no
# explicit length cap; the 30-char bound is a ledger-recorded boundary choice).
def label_module_ok(+scheme: +List<U32>) -> Bool:
  andb(scheme_chars_ok(scheme), andb(at_least_n(1n, scheme), at_most_n(30n, scheme)))

def extension_tail.payload(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>, checked: Bool) -> ExtensionResult:
  match checked:
    case False{}:
      ExtensionFail{NonBytePayload{}}
    case True{}:
      ExtensionOk{ParsedExtension{namespace, scheme, payload}}

def extension_tail.chars2(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>, ok: Bool) -> ExtensionResult:
  match ok:
    case False{}:
      ExtensionFail{SchemeBadChar{}}
    case True{}:
      extension_tail.payload(namespace, scheme, payload, Common.bytes_ok(payload))

def extension_tail.chars(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>) -> ExtensionResult:
  extension_tail.chars2(namespace, scheme, payload, scheme_chars_ok(scheme))

def extension_tail.big2(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>, ok: Bool) -> ExtensionResult:
  match ok:
    case False{}:
      ExtensionFail{SchemeTooLong{}}
    case True{}:
      extension_tail.chars(namespace, scheme, payload)

def extension_tail.big(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>) -> ExtensionResult:
  extension_tail.big2(namespace, scheme, payload, at_most_n(30n, scheme))

def extension_tail.size2(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>, +min_len: Nat, ok: Bool) -> ExtensionResult:
  match ok:
    case False{}:
      ExtensionFail{SchemeTooShort{}}
    case True{}:
      extension_tail.big(namespace, scheme, payload)

def extension_tail.size(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>, +min_len: Nat) -> ExtensionResult:
  extension_tail.size2(namespace, scheme, payload, min_len, at_least_n(min_len, scheme))

def extension_tail(+namespace: ExtensionNamespace, +scheme: +List<U32>, +payload: +List<U32>, min_len: Nat) -> ExtensionResult:
  extension_tail.size(namespace, scheme, payload, min_len)

def protocol_extension.go(+scheme: +List<U32>, +payload: +List<U32>, ok: Bool) -> ExtensionResult:
  match ok:
    case False{}:
      ExtensionFail{SchemeTooShort{}}
    case True{}:
      extension_tail(ProtocolScheme{}, scheme, payload, 1n)

def protocol_extension(+scheme: +List<U32>, +payload: +List<U32>) -> ExtensionResult:
  match scheme:
    case Nil{}:
      ExtensionFail{EmptyScheme{}}
    case _:
      protocol_extension.go(scheme, payload, at_least_n(1n, scheme))

def basket_extension(+scheme: +List<U32>, +payload: +List<U32>) -> ExtensionResult:
  match scheme:
    case Nil{}:
      ExtensionFail{EmptyScheme{}}
    case _:
      extension_tail(BasketScheme{}, scheme, payload, 2n)

def label_extension(+scheme: +List<U32>, +payload: +List<U32>) -> ExtensionResult:
  match scheme:
    case Nil{}:
      ExtensionFail{EmptyScheme{}}
    case _:
      extension_tail(LabelScheme{}, scheme, payload, 1n)

def parse_extension.done(+namespace: ExtensionNamespace, +scheme_id: +List<U32>, +payload: +List<U32>) -> ExtensionResult:
  match namespace:
    case ProtocolScheme{}:
      protocol_extension(scheme_id, payload)
    case BasketScheme{}:
      basket_extension(scheme_id, payload)
    case LabelScheme{}:
      label_extension(scheme_id, payload)

def parse_extension.go(+namespace: ExtensionNamespace, +split: PrefixSplit) -> ExtensionResult:
  match split:
    case PrefixSplit{scheme_id, payload}:
      parse_extension.done(namespace, scheme_id, payload)

def parse_extension.args(+namespace: ExtensionNamespace, +split: PrefixSplit) -> ExtensionResult:
  match namespace:
    case ProtocolScheme{}:
      parse_extension.go(ProtocolScheme{}, split)
    case BasketScheme{}:
      parse_extension.go(BasketScheme{}, split)
    case LabelScheme{}:
      parse_extension.go(LabelScheme{}, split)

def parse_extension.out(+namespace: ExtensionNamespace, +split: PrefixSplitResult) -> ExtensionResult:
  match split:
    case SplitFail{error}:
      ExtensionFail{error}
    case SplitOk{split}:
      parse_extension.args(namespace, split)

def parse_extension.dispatch(+namespace: ExtensionNamespace, +split: PrefixSplitResult) -> ExtensionResult:
  match namespace:
    case ProtocolScheme{}:
      parse_extension.out(ProtocolScheme{}, split)
    case BasketScheme{}:
      parse_extension.out(BasketScheme{}, split)
    case LabelScheme{}:
      parse_extension.out(LabelScheme{}, split)

def parse_extension(+namespace: ExtensionNamespace, +bs: +List<U32>) -> ExtensionResult:
  match namespace:
    case ProtocolScheme{}:
      parse_extension.dispatch(ProtocolScheme{}, split_p(bs))
    case BasketScheme{}:
      parse_extension.dispatch(BasketScheme{}, split_p(bs))
    case LabelScheme{}:
      parse_extension.dispatch(LabelScheme{}, split_p(bs))

def parse_protocol_id(+bs: +List<U32>) -> ExtensionResult:
  parse_extension(ProtocolScheme{}, bs)

def parse_basket_id(+bs: +List<U32>) -> ExtensionResult:
  parse_extension(BasketScheme{}, bs)

def parse_label(+bs: +List<U32>) -> ExtensionResult:
  parse_extension(LabelScheme{}, bs)

# ==============================================================================
# Supplied registry inputs and lookup (BRC-123 §3/§4 registry as supplied input)
# ==============================================================================

type SchemeCategory is Data:
  AssetScheme{}
  InfrastructureScheme{}
  ReservedScheme{}

type RegistryEntry is Data:
  RegistryEntry{namespace: ExtensionNamespace, scheme_id: +List<U32>, category: SchemeCategory}

type RegistryHit is Data:
  Registered{category: SchemeCategory}
  Reserved{}
  UnknownScheme{}

def namespace_eq.protocol(+b: ExtensionNamespace) -> Bool:
  match b:
    case ProtocolScheme{}:
      True{}
    case _:
      False{}

def namespace_eq.basket(+b: ExtensionNamespace) -> Bool:
  match b:
    case BasketScheme{}:
      True{}
    case _:
      False{}

def namespace_eq.label(+b: ExtensionNamespace) -> Bool:
  match b:
    case LabelScheme{}:
      True{}
    case _:
      False{}

def namespace_eq(+a: ExtensionNamespace, +b: ExtensionNamespace) -> Bool:
  match a:
    case ProtocolScheme{}:
      namespace_eq.protocol(b)
    case BasketScheme{}:
      namespace_eq.basket(b)
    case LabelScheme{}:
      namespace_eq.label(b)

def registry_lookup.hit(+found: Maybe<&2, RegistryHit>) -> RegistryHit:
  match found:
    case None{}:
      UnknownScheme{}
    case Some{hit}:
      hit

def registered_for_category(+category: SchemeCategory) -> RegistryHit:
  match category:
    case ReservedScheme{}:
      Reserved{}
    case _:
      Registered{category}

# --- the BRC-123 §4 pinned basket registry as constants (categories are
# --- informational; routing behaviour is unchanged) ---

def registry_lookup.pick3(eq_bytes: Bool, +category: SchemeCategory) -> Maybe<&2, RegistryHit>:
  match eq_bytes:
    case True{}:
      Some{registered_for_category(category)}
    case False{}:
      None{}

def registry_lookup.pick2(+ns: ExtensionNamespace, +sid: +List<U32>, +category: SchemeCategory, +namespace: ExtensionNamespace, +scheme_id: +List<U32>, is_same: Bool, eq_bytes: Bool) -> Maybe<&2, RegistryHit>:
  match is_same:
    case False{}:
      None{}
    case True{}:
      registry_lookup.pick3(eq_bytes, category)

def registry_lookup.pick(+found: Maybe<&2, RegistryHit>, +ns: ExtensionNamespace, +sid: +List<U32>, +category: SchemeCategory, +namespace: ExtensionNamespace, +scheme_id: +List<U32>, is_same: Bool, eq_bytes: Bool) -> Maybe<&2, RegistryHit>:
  match found:
    case Some{hit}:
      Some{hit}
    case None{}:
      registry_lookup.pick2(ns, sid, category, namespace, scheme_id, is_same, eq_bytes)

def registry_lookup.go(+entries: +List<RegistryEntry>, +namespace: ExtensionNamespace, +scheme_id: +List<U32>, +found: Maybe<&2, RegistryHit>) -> RegistryHit:
  match entries:
    case Nil{}:
      registry_lookup.hit(found)
    case +h <> t:
      match h:
        case RegistryEntry{ns, sid, category}:
          +hit2 = registry_lookup.pick(found, ns, sid, category, namespace, scheme_id, namespace_eq(namespace, ns), bytes_eq(sid, scheme_id))
          registry_lookup.go(t, namespace, scheme_id, hit2)

def registry_lookup.checked(+entries: +List<RegistryEntry>, +namespace: ExtensionNamespace, +scheme_id: +List<U32>, checked: Bool) -> RegistryHit:
  match checked:
    case False{}:
      UnknownScheme{}
    case True{}:
      registry_lookup.go(entries, namespace, scheme_id, None{})

def registry_lookup(+entries: +List<RegistryEntry>, +namespace: ExtensionNamespace, +scheme_id: +List<U32>) -> RegistryHit:
  registry_lookup.checked(entries, namespace, scheme_id, Common.bytes_ok(scheme_id))

def registry_color() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [99, 111, 108, 111, 114], AssetScheme{}}

def registry_1sat() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [49, 115, 97, 116], AssetScheme{}}

def registry_bntft() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [98, 110, 116, 102, 116], AssetScheme{}}

def registry_bntnft() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [98, 110, 116, 110, 102, 116], AssetScheme{}}

def registry_iptft() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [105, 112, 116, 102, 116], AssetScheme{}}

def registry_iptnft() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [105, 112, 116, 110, 102, 116], AssetScheme{}}

def registry_app() -> RegistryEntry:
  RegistryEntry{BasketScheme{}, [97, 112, 112], ReservedScheme{}}

def pinned_basket_registry() -> +List<RegistryEntry>:
  Con{registry_color(), Con{registry_1sat(), Con{registry_bntft(), Con{registry_bntnft(), Con{registry_iptft(), Con{registry_iptnft(), Con{registry_app(), Nil{}}}}}}}}

def handle_basket_scheme(+entries: +List<RegistryEntry>, +scheme_id: +List<U32>) -> RegistryHit:
  registry_lookup(entries, BasketScheme{}, scheme_id)

# ==============================================================================
# Host ports (registry stewardship, remote lookup)
# ==============================================================================

type ModulePortAvailability is Data:
  ModuleUnavailable{}
  ModuleAvailable{}

def remote_registry_lookup_availability() -> ModulePortAvailability:
  ModuleUnavailable{}

def registry_sync_availability() -> ModulePortAvailability:
  ModuleUnavailable{}

def module_port_str(+p: ModulePortAvailability) -> String:
  match p:
    case ModuleUnavailable{}:
      "unavailable"
    case ModuleAvailable{}:
      "available"

def registry_hit_str(h: RegistryHit) -> String:
  match h:
    case Registered{_}:
      "registered"
    case Reserved{}:
      "reserved"
    case UnknownScheme{}:
      "unknown-scheme"

def module_error_tag(e: ModuleError) -> U32:
  match e:
    case MissingPrefix{}:
      1
    case EmptyScheme{}:
      2
    case SchemeTooShort{}:
      3
    case SchemeTooLong{}:
      4
    case SchemeBadChar{}:
      5
    case EmptyPayload{}:
      6
    case NonBytePayload{}:
      7

def module_error_str(e: ModuleError) -> String:
  match e:
    case MissingPrefix{}:
      "MissingPrefix"
    case EmptyScheme{}:
      "EmptyScheme"
    case SchemeTooShort{}:
      "SchemeTooShort"
    case SchemeTooLong{}:
      "SchemeTooLong"
    case SchemeBadChar{}:
      "SchemeBadChar"
    case EmptyPayload{}:
      "EmptyPayload"
    case NonBytePayload{}:
      "NonBytePayload"

def extension_result_str(+namespace: ExtensionNamespace, +bs: +List<U32>, +r: ExtensionResult) -> String:
  match r:
    case ExtensionOk{_}:
      "ok"
    case ExtensionFail{error}:
      module_error_str(error)
