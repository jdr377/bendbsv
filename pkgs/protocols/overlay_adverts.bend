import Base
import ./auth.bend as Auth
import ./common.bend as Common
import ../crypto/brc43_contract.bend as Brc43
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../script/binary.bend as Script
import ../script/templates.bend as Templates
import ../script/templates_extra.bend as Extra

# ==============================================================================
# BRC-23 / BRC-25 / BRC-87 / BRC-101 / BRC-180 overlay advertisement and
# discovery boundary (bsv-plan-cat-overlay-adverts)
# References: ReferenceRepos/BRCs/overlays/0023.md (CHIP, historical)
#             ReferenceRepos/BRCs/overlays/0025.md (CLAP, historical)
#             ReferenceRepos/BRCs/overlays/0087.md (Standardized Naming)
#             ReferenceRepos/BRCs/overlays/0101.md (Diverse URL Protocols, aspirational)
#             ReferenceRepos/BRCs/overlays/0180.md (Overlay Service Discovery at an Internet Domain)
#             ReferenceRepos/ts-stack/packages/sdk/src/overlay-tools/OverlayNames.ts
#
# WHAT THIS MODULE IS
#   * BRC-87 (Naming): the master-rules name validator (lowercase ASCII
#     letters, digits, single underscores as separators; no leading or
#     trailing underscore; no consecutive underscores; at most 256 bytes) and
#     the `tm_` (topic manager) / `ls_` (lookup service) namespace validators.
#     BRC-87 pins no other charset rule; non-ASCII bytes are rejected by the
#     ASCII-only master rules. The 256-byte length bound is enforced on the
#     ASCII byte domain, in which bytes and chars coincide.
#   * BRC-23 (CHIP, historical): typed advertisement token records
#     {discriminant, identity_key, domain, topic} validated for the CHIP
#     profile: discriminant exactly the string `CHIP`, identity key a 33-byte
#     compressed secp256k1 encoding (prefix 0x02/0x03), nonempty domain, topic
#     a `tm_`-namespace BRC-87 name. The BRC-48 signature-linkage process and
#     the admission of the token into the CHIP topic are NOT performed here;
#     they are crypto/network ports (typed Unavailable).
#   * BRC-25 (CLAP, historical): the same boundary with discriminant `CLAP`
#     and a `ls_`-namespace service name (BRC-24 provider ID).
#   * BRC-101 (Diversity of URL protocols, ASPIRATIONAL): a base-URL scheme
#     classifier for SHIP/SLAP advertisements. Per the pinned document, the
#     interoperable schemes are plain `https:` (production) and `http:` only
#     under an explicit local/development preset (caller-supplied boolean);
#     composite schemes (e.g. `https+bsvauth+smf:`) are rejected as
#     aspirational and are never interpreted. No scheme is ever inferred as
#     supported beyond the two cases above.
#   * BRC-180 (metanet.overlays at a domain): typed manifest records
#     (service name -> base URL). Producer-side validation: every key is a
#     BRC-87 name in the `tm_` or `ls_` namespace, every value passes the
#     base-URL check, duplicate keys are rejected (a JSON object carries no
#     meaningful duplicate keys). Consumer-side lookup ignores every key but
#     the one sought (the BRC's "client MUST ignore keys it does not
#     recognise"), returns None when absent ("that domain does not offer that
#     service") and never infers trust (see ports).
#   * BRC-23/25 lookup-service discovery queries: typed ChipQuery/ClapQuery
#     records {topic?/service?, advertiser?} validating the present fields
#     only (topic/service are BRC-87 namespaced names; advertiser is a
#     33-byte compressed identity key). Query EXECUTION (the AND stipulation)
#     is the lookup service's duty and is an adapter port, never performed
#     here. An empty query (no fields) is rejected as malformed; the BRC
#     leaves the all-absent case unspecified.
#
# WHAT THIS MODULE IS NOT
#   * CHIP and CLAP retain their historical ports. BRC-88 SHIP/SLAP
#     verifies PushDrop locking keys and field signatures below.
#   * Not an HTTP client: fetching `https://<domain>/manifest.json` is a host
#     duty (port `manifest_fetch_availability`).
#   * Not a trust decision: a declared host is never inferred trustworthy
#     (port `discovery_trust_availability`); only the domain's declaration is
#     modeled. Parsing signed bytes never proves authentication.
#   * SHIP/SLAP supports BRC-88 self verification for the owner and the
#     explicitly selected pinned SDK public-counterparty profile.
#   * No byte width is invented: no encoding is pinned by the listed BRCs for
#     the records above, so only typed records and validators are exposed.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type AdvertError is Data:
  EmptyName{}
  NameTooLong{}
  BadNameChar{}
  BadNameDoubleUnderscore{}
  BadNameEdge{}
  WrongPrefix{}
  BadDiscriminant{}
  BadIdentityKeyLength{}
  BadIdentityKeyPrefix{}
  BadDomain{}
  BadBaseUrl{}
  HttpNotAllowed{}
  SchemeComposite{}
  SchemeNotAllowed{}
  DuplicateName{}
  BadQuery{}

type AdvertOk is Data:
  AdvertOk{}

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

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def is_tm_chars(c1: Char, c2: Char, c3: Char) -> Bool:
  match c1:
    case Chr{116}:
      match c2:
        case Chr{109}:
          match c3:
            case Chr{95}:
              True{}
            case _:
              False{}
        case _:
          False{}
    case _:
      False{}

def is_ls_chars(c1: Char, c2: Char, c3: Char) -> Bool:
  match c1:
    case Chr{108}:
      match c2:
        case Chr{115}:
          match c3:
            case Chr{95}:
              True{}
            case _:
              False{}
        case _:
          False{}
    case _:
      False{}

def starts_with_tm(+s: String) -> Bool:
  match s:
    case SCon{c1, rest}:
      match rest:
        case SCon{c2, rest2}:
          match rest2:
            case SCon{c3, _}:
              is_tm_chars(c1, c2, c3)
            case _:
              False{}
        case _:
          False{}
    case SNil{}:
      False{}

def starts_with_ls(+s: String) -> Bool:
  match s:
    case SCon{c1, rest}:
      match rest:
        case SCon{c2, rest2}:
          match rest2:
            case SCon{c3, _}:
              is_ls_chars(c1, c2, c3)
            case _:
              False{}
        case _:
          False{}
    case SNil{}:
      False{}

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  # b in [lo, hi]; wrapping subtraction keeps tiny out-of-range values honest.
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

# ==============================================================================
# BRC-87 master-rules name validator (tm_ / ls_ namespaces)
# ==============================================================================

def name_byte_ok_code(+x: U32) -> Bool:
  # BRC-87 master rule 1: lower-case letters, digits (0-9), underscores.
  or_bool(code_in(x, 48, 57), or_bool(code_in(x, 97, 122), U32.is_eq(x, 95)))

def brc87_chars_ok(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +cok = name_byte_ok_code(x)
          brc87_chars_ok(rest, andb(ok, cok))

def brc87_no_double(+s: String, +prev_us: Bool, ok: Bool) -> Bool:
  # BRC-87 master rule 3: no consecutive underscores.
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +us = U32.is_eq(x, 95)
          +pair = andb(us, prev_us)
          +ok2 = andb(ok, notb(pair))
          brc87_no_double(rest, us, ok2)

def first_not_us(+s: String) -> Bool:
  # BRC-87 master rule 2 (lead): must not start with an underscore.
  match s:
    case SNil{}:
      False{}
    case SCon{c, _}:
      match c:
        case Chr{x}:
          notb(U32.is_eq(x, 95))

def last_not_us(+s: String, +acc: Bool) -> Bool:
  # BRC-87 master rule 2 (tail): must not end with an underscore.
  match s:
    case SNil{}:
      acc
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +us = U32.is_eq(x, 95)
          last_not_us(rest, notb(us))

def brc87_pick(empty: Bool, too_long: Bool, chars_ok: Bool, dbl_ok: Bool, first_ok: Bool, last_ok: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match empty:
    case True{}:
      Fail{EmptyName{}}
    case False{}:
      match too_long:
        case True{}:
          Fail{NameTooLong{}}
        case False{}:
          match chars_ok:
            case False{}:
              Fail{BadNameChar{}}
            case True{}:
              match dbl_ok:
                case False{}:
                  Fail{BadNameDoubleUnderscore{}}
                case True{}:
                  match first_ok:
                    case False{}:
                      Fail{BadNameEdge{}}
                    case True{}:
                      match last_ok:
                        case False{}:
                          Fail{BadNameEdge{}}
                        case True{}:
                          Done{AdvertOk{}}

def brc87_check(+s: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  # BRC-87 master rules 1-4. ASCII domain: bytes and chars coincide.
  +len = string_len_bytes(s)
  +empty = Nat.is_le(len, 0n)
  +too_long = Nat.is_le(257n, len)
  +chars_ok = brc87_chars_ok(s, True{})
  +dbl_ok = brc87_no_double(s, False{}, True{})
  +first_ok = first_not_us(s)
  +last_ok = last_not_us(s, True{})
  brc87_pick(empty, too_long, chars_ok, dbl_ok, first_ok, last_ok)

def advert_result_ok(r: Result<&2, &2, AdvertError, AdvertOk>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def brc87_ok(+s: String) -> Bool:
  advert_result_ok(brc87_check(s))

def tm_name_go(pref_ok: Bool, +s: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  match pref_ok:
    case False{}:
      Fail{WrongPrefix{}}
    case True{}:
      brc87_check(s)

def tm_name_check(+s: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  # Topic manager namespace: `tm_` prefix (BRC-87) then the master rules.
  +pref_ok = starts_with_tm(s)
  tm_name_go(pref_ok, s)

def ls_name_go(pref_ok: Bool, +s: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  match pref_ok:
    case False{}:
      Fail{WrongPrefix{}}
    case True{}:
      brc87_check(s)

def ls_name_check(+s: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  # Lookup service namespace: `ls_` prefix (BRC-87) then the master rules.
  +pref_ok = starts_with_ls(s)
  ls_name_go(pref_ok, s)

def tm_name_ok(+s: String) -> Bool:
  advert_result_ok(tm_name_check(s))

def ls_name_ok(+s: String) -> Bool:
  advert_result_ok(ls_name_check(s))

def namespace_auto_ls_go(ls: Bool, +name: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  match ls:
    case True{}:
      ls_name_check(name)
    case False{}:
      Fail{WrongPrefix{}}

def namespace_auto_ls(+name: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  +ls = starts_with_ls(name)
  namespace_auto_ls_go(ls, name)

def namespace_auto_tm(tm: Bool, +name: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  match tm:
    case True{}:
      tm_name_check(name)
    case False{}:
      namespace_auto_ls(name)

def namespace_auto_check(+name: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  # BRC-180 keys are "exactly as it is named in submission and lookup
  # requests" ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â the BRC-87 prefix is the only structure; detect either.
  +tm = starts_with_tm(name)
  namespace_auto_tm(tm, name)

# ==============================================================================
# Identity keys (BRC-31 identity keys are 33-byte compressed secp256k1 encodings)
# ==============================================================================

def idkey_prefix_ok(+k: +List<U32>) -> Bool:
  # Structural form only: compressed prefix 0x02 or 0x03. Curve membership and
  # everything cryptographic is a port, never checked here.
  match k:
    case Nil{}:
      False{}
    case +h <> _:
      or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def identity_key_go(len_ok: Bool, pref_ok: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match len_ok:
    case False{}:
      Fail{BadIdentityKeyLength{}}
    case True{}:
      match pref_ok:
        case False{}:
          Fail{BadIdentityKeyPrefix{}}
        case True{}:
          Done{AdvertOk{}}

def identity_key_check(+k: +List<U32>) -> Result<&2, &2, AdvertError, AdvertOk>:
  +len = List.length(&2, U32, k)
  +len_ok = andb(Nat.is_le(len, 33n), Nat.is_le(33n, len))
  +pref_ok = idkey_prefix_ok(k)
  identity_key_go(len_ok, pref_ok)

# ==============================================================================
# BRC-23 / BRC-25 advertisement token records (CHIP / CLAP)
# ==============================================================================

type AdvertToken is Data:
  AdvertToken{discriminant: String, identity_key: +List<U32>, domain: String, name: String}

def domain_go(empty: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  # The BRC pins no further domain-name grammar; only nonemptiness is checked.
  # Internet reachability of the host is a port (never inferred here).
  match empty:
    case True{}:
      Fail{BadDomain{}}
    case False{}:
      Done{AdvertOk{}}

def domain_check(+d: String) -> Result<&2, &2, AdvertError, AdvertOk>:
  +empty = Nat.is_le(string_len_bytes(d), 0n)
  domain_go(empty)

def namespace_check(+name: String, namespace_tm: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match namespace_tm:
    case True{}:
      tm_name_check(name)
    case False{}:
      ls_name_check(name)

def advert_token_pick(+disc_ok: Bool, +key_res: Result<&2, &2, AdvertError, AdvertOk>, +dom_res: Result<&2, &2, AdvertError, AdvertOk>, +name_res: Result<&2, &2, AdvertError, AdvertOk>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match disc_ok:
    case False{}:
      Fail{BadDiscriminant{}}
    case True{}:
      match key_res:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match dom_res:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              name_res

def advert_token_go(+t: AdvertToken, +want: String, namespace_tm: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match t:
    case AdvertToken{discriminant, identity_key, domain, name}:
      +disc_ok = String.eq(discriminant, want)
      +key_res = identity_key_check(identity_key)
      +dom_res = domain_check(domain)
      +name_res = namespace_check(name, namespace_tm)
      advert_token_pick(disc_ok, key_res, dom_res, name_res)

def chip_token_ok(+t: AdvertToken) -> Result<&2, &2, AdvertError, AdvertOk>:
  # BRC-23 CHIP profile: discriminant `CHIP`, topic name in the tm_ namespace.
  advert_token_go(t, "CHIP", True{})

def clap_token_ok(+t: AdvertToken) -> Result<&2, &2, AdvertError, AdvertOk>:
  # BRC-25 CLAP profile: discriminant `CLAP`, service name in the ls_ namespace.
  advert_token_go(t, "CLAP", False{})

# ==============================================================================
# BRC-23 / BRC-25 lookup-service discovery queries
# ==============================================================================

type ChipQuery is Data:
  ChipQuery{+topic: Maybe<&2, String>, +advertiser: Maybe<&2, +List<U32>>}

type ClapQuery is Data:
  ClapQuery{+service: Maybe<&2, String>, +advertiser: Maybe<&2, +List<U32>>}

def check_maybe_topic(+m: Maybe<&2, String>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match m:
    case None{}:
      Done{AdvertOk{}}
    case Some{s}:
      tm_name_check(s)

def check_maybe_service(+m: Maybe<&2, String>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match m:
    case None{}:
      Done{AdvertOk{}}
    case Some{s}:
      ls_name_check(s)

def check_maybe_advertiser(+m: Maybe<&2, +List<U32>>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match m:
    case None{}:
      Done{AdvertOk{}}
    case Some{k}:
      identity_key_check(k)

def any_query_field(+t: Maybe<&2, String>, +a: Maybe<&2, +List<U32>>) -> Bool:
  match t:
    case Some{_}:
      True{}
    case None{}:
      match a:
        case Some{_}:
          True{}
        case None{}:
          False{}

def query_pick(any: Bool, +first: Result<&2, &2, AdvertError, AdvertOk>, +second: Result<&2, &2, AdvertError, AdvertOk>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match any:
    case False{}:
      # Zero-field query: the BRCs leave this unspecified; rejected as malformed.
      Fail{BadQuery{}}
    case True{}:
      match first:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          second

def chip_query_ok(+q: ChipQuery) -> Result<&2, &2, AdvertError, AdvertOk>:
  match q:
    case ChipQuery{+topic, +advertiser}:
      +any = any_query_field(topic, advertiser)
      +topic_res = check_maybe_topic(topic)
      +adv_res = check_maybe_advertiser(advertiser)
      query_pick(any, topic_res, adv_res)

def clap_query_ok(+q: ClapQuery) -> Result<&2, &2, AdvertError, AdvertOk>:
  match q:
    case ClapQuery{+service, +advertiser}:
      +any = any_query_field(service, advertiser)
      +service_res = check_maybe_service(service)
      +adv_res = check_maybe_advertiser(advertiser)
      query_pick(any, service_res, adv_res)

# ==============================================================================
# BRC-101 (aspirational) base-URL scheme classification for SHIP/SLAP adverts
# ==============================================================================

type BaseUrlScheme is Data:
  UrlHttps{}
  UrlHttp{}
  UrlComposite{}
  UrlOther{}

type SchemeSplit is Data:
  SchemeSplit{scheme: String, rest: String}
  SchemeNone{}

def code_scheme_ok(+x: U32) -> Bool:
  # RFC 3986 scheme alphabet: letters, digits, '+', '-', '.'.
  or_bool(code_in(x, 48, 57),
    or_bool(code_in(x, 65, 90),
      or_bool(code_in(x, 97, 122),
        or_bool(U32.is_eq(x, 43),
          or_bool(U32.is_eq(x, 45),
            U32.is_eq(x, 46))))))

def scheme_split_pick(ok: Bool, +acc: String, +rest: String) -> SchemeSplit:
  match ok:
    case True{}:
      SchemeSplit{acc, rest}
    case False{}:
      SchemeNone{}

def scheme_scan.go(+s: String, ok: Bool, +acc: String, +n: Nat) -> SchemeSplit:
  # ok threads the running validity; the shrinking argument (s) is first.
  match s:
    case SNil{}:
      SchemeNone{}
    case SCon{c, rest}:
      match c:
        case Chr{58}:
          scheme_split_pick(ok, acc, rest)
        case Chr{x}:
          +room = Nat.is_lt(n, 40n)
          +cok = code_scheme_ok(x)
          +ok2 = andb(ok, andb(room, cok))
          scheme_scan.go(rest, ok2, acc ++ SCon{Chr{x}, SNil{}}, (n + 1n : Nat))

def scheme_split(+s: String) -> SchemeSplit:
  scheme_scan.go(s, True{}, SNil{}, 0n)

def string_contains_code(+s: String, +code: U32) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          or_bool(U32.is_eq(x, code), string_contains_code(rest, code))

def classify_pick(is_https: Bool, is_http: Bool, has_plus: Bool) -> BaseUrlScheme:
  match is_https:
    case True{}:
      UrlHttps{}
    case False{}:
      match is_http:
        case True{}:
          UrlHttp{}
        case False{}:
          match has_plus:
            case True{}:
              UrlComposite{}
            case False{}:
              UrlOther{}

def classify_scheme(+sch: String) -> BaseUrlScheme:
  +is_https = String.eq(sch, "https")
  +is_http = String.eq(sch, "http")
  +has_plus = string_contains_code(sch, 43)
  classify_pick(is_https, is_http, has_plus)

def remainder_bytes_ok(+s: String, ok: Bool) -> Bool:
  # Printable ASCII 33..126 only: no spaces, no controls, no DEL.
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 33, 126)
          remainder_bytes_ok(rest, andb(ok, pok))

def base_tail_ok(+rest: String) -> Bool:
  # After `scheme:` a base URL carries `//` and a nonempty clean remainder.
  match rest:
    case SCon{Chr{47}, SCon{Chr{47}, r}}:
      andb(Nat.is_le(1n, string_len_bytes(r)), remainder_bytes_ok(r, True{}))
    case SCon{_, _}:
      False{}
    case SNil{}:
      False{}

def base_url_https_pick(tail_ok: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match tail_ok:
    case True{}:
      Done{AdvertOk{}}
    case False{}:
      Fail{BadBaseUrl{}}

def base_url_http_pick(local_preset: Bool, tail_ok: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match local_preset:
    case False{}:
      # BRC-101 status note: http only under the SDK's `local` preset.
      Fail{HttpNotAllowed{}}
    case True{}:
      match tail_ok:
        case True{}:
          Done{AdvertOk{}}
        case False{}:
          Fail{BadBaseUrl{}}

def base_url_go(sch: BaseUrlScheme, tail_ok: Bool, local_preset: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match sch:
    case UrlHttps{}:
      base_url_https_pick(tail_ok)
    case UrlHttp{}:
      base_url_http_pick(local_preset, tail_ok)
    case UrlComposite{}:
      # BRC-101: composite schemes are future extension ideas, not interoperable.
      Fail{SchemeComposite{}}
    case UrlOther{}:
      Fail{SchemeNotAllowed{}}

def base_url_check_split(+split: SchemeSplit, local_preset: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match split:
    case SchemeSplit{scheme, rest}:
      +sch = classify_scheme(scheme)
      +tail_ok = base_tail_ok(rest)
      base_url_go(sch, tail_ok, local_preset)
    case SchemeNone{}:
      Fail{BadBaseUrl{}}

def base_url_ok(+u: String, local_preset: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  # `local_preset` is a caller-supplied deployment assertion (the SDK `local`
  # preset), never inferred from the URL itself.
  +split = scheme_split(u)
  base_url_check_split(split, local_preset)

# ==============================================================================
# BRC-180 metanet.overlays manifest records (service name -> base URL)
# ==============================================================================

type ManifestEntry is Data:
  ManifestEntry{name: String, base_url: String}

type OverlaysManifest is Data:
  OverlaysManifest{+entries: +List<ManifestEntry>}

def manifest_entry_pick(+name_res: Result<&2, &2, AdvertError, AdvertOk>, +url_res: Result<&2, &2, AdvertError, AdvertOk>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match name_res:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      url_res

def manifest_entry_check(+e: ManifestEntry, local_preset: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match e:
    case ManifestEntry{name, base_url}:
      +name_res = namespace_auto_check(name)
      +url_res = base_url_ok(base_url, local_preset)
      manifest_entry_pick(name_res, url_res)

def entries_contains_name(+xs: +List<ManifestEntry>, +name: String) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{e, rest}:
      match e:
        case ManifestEntry{en, _}:
          +eq = String.eq(en, name)
          or_bool(eq, entries_contains_name(rest, name))

def manifest_dup_free(+xs: +List<ManifestEntry>) -> Bool:
  # A JSON object carries no meaningful duplicate keys; duplicates rejected.
  match xs:
    case Nil{}:
      True{}
    case Con{e, rest}:
      match e:
        case ManifestEntry{en, _}:
          +dup = entries_contains_name(rest, en)
          andb(notb(dup), manifest_dup_free(rest))

def keep_first(acc: Result<&2, &2, AdvertError, AdvertOk>, new: Result<&2, &2, AdvertError, AdvertOk>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match acc:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      new

def every_manifest_go(+xs: +List<ManifestEntry>, +local_preset: Bool, acc: Result<&2, &2, AdvertError, AdvertOk>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match xs:
    case Nil{}:
      acc
    case Con{e, rest}:
      +entry_res = manifest_entry_check(e, local_preset)
      +acc2 = keep_first(acc, entry_res)
      every_manifest_go(rest, local_preset, acc2)

def dup_free_pick(dup_free: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  match dup_free:
    case True{}:
      Done{AdvertOk{}}
    case False{}:
      Fail{DuplicateName{}}

def overlays_manifest_finish(all: Result<&2, &2, AdvertError, AdvertOk>, +entries: +List<ManifestEntry>) -> Result<&2, &2, AdvertError, AdvertOk>:
  match all:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      +dup_free = manifest_dup_free(entries)
      dup_free_pick(dup_free)

def overlays_manifest_ok(+m: OverlaysManifest, local_preset: Bool) -> Result<&2, &2, AdvertError, AdvertOk>:
  # Producer-side validation of a metanet.overlays object. Trust in declared
  # hosts is NOT conferred by this check (see ports).
  match m:
    case OverlaysManifest{entries}:
      +all = every_manifest_go(entries, local_preset, Done{AdvertOk{}})
      overlays_manifest_finish(all, entries)

def manifest_lookup_pick_first(found: Maybe<&2, String>, eq: Bool, +url: String) -> Maybe<&2, String>:
  # First match wins; once a URL is found it is kept.
  match found:
    case Some{u}:
      Some{u}
    case None{}:
      match eq:
        case True{}:
          Some{url}
        case False{}:
          None{}

def manifest_lookup_go(+xs: +List<ManifestEntry>, +want: String, found: Maybe<&2, String>) -> Maybe<&2, String>:
  match xs:
    case Nil{}:
      found
    case Con{e, rest}:
      match e:
        case ManifestEntry{en, url}:
          +eq = String.eq(en, want)
          +found2 = manifest_lookup_pick_first(found, eq, url)
          manifest_lookup_go(rest, want, found2)

def manifest_lookup(+m: OverlaysManifest, +want: String) -> Maybe<&2, String>:
  # Consumer side (BRC-180): ignore every key but the one sought; absent or
  # unrecognised keys yield None ("that domain does not offer that service").
  # A None result NEVER licenses hostname probing or trust in a host.
  match m:
    case OverlaysManifest{entries}:
      manifest_lookup_go(entries, want, None{})

# ==============================================================================
# Host ports (network, crypto, trust, clock, UI ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â never performed here)
# ==============================================================================

type AdvertPortAvailability is Data:
  AdvertUnavailable{}
  AdvertAvailable{}

def reachability_availability() -> AdvertPortAvailability:
  # Internet reachability of an advertised host is never inferred here.
  AdvertUnavailable{}

def discovery_trust_availability() -> AdvertPortAvailability:
  # A declared host is not inferred trustworthy, only domain-claimed.
  AdvertUnavailable{}

def manifest_fetch_availability() -> AdvertPortAvailability:
  # Fetching https://<domain>/manifest.json is a host duty.
  AdvertUnavailable{}

def identity_link_availability() -> AdvertPortAvailability:
  # BRC-42/BRC-43 derivation linking the BRC-48 locking key to the identity key.
  AdvertUnavailable{}

def signature_verify_availability() -> AdvertPortAvailability:
  # BRC-48 signature verification over the token fields.
  AdvertUnavailable{}

def chip_query_execute_availability() -> AdvertPortAvailability:
  # The AND stipulation over CHIP advertisement UTXOs is the CHIP lookup
  # service's duty; never performed here.
  AdvertUnavailable{}

def clap_query_execute_availability() -> AdvertPortAvailability:
  # The AND stipulation over CLAP advertisement UTXOs is the CLAP lookup
  # service's duty; never performed here.
  AdvertUnavailable{}

# BRC-88 names the self counterparty. The pinned SDK public profile uses
# anyone and key-first framing. The caller selects the profile explicitly.
type DiscoveryKind is Data:
  Ship{}
  Slap{}

type DiscoveryVerification is Data:
  Brc88Public{}
  Brc88OwnedSelf{identity_private: +List<U32>}
  SdkAnyone{}

type DiscoveryError is Data:
  InvalidDiscoveryScript{}
  InvalidDiscoveryFields{}
  InvalidDiscoveryIdentity{}
  InvalidDiscoveryValue{}
  InvalidDiscoveryName{}
  InvalidDiscoveryUrl{}
  AmbiguousDiscoveryFields{}
  UnsupportedPublicSelfLink{}
  WrongOwnedIdentity{}
  DiscoveryLockMismatch{}
  DiscoverySignatureInvalid{}
  DiscoveryResourceLimit{}

type VerifiedDiscovery is Data:
  VerifiedDiscovery{kind: DiscoveryKind, identity: +List<U32>, base_url: String, name: String, locking_key: +List<U32>}

type DiscoveryFields is Data:
  DiscoveryFields{identity: +List<U32>, url: +List<U32>, name: +List<U32>, signature: +List<U32>, locking_key: +List<U32>}

def discovery_tag(kind: DiscoveryKind) -> +List<U32>:
  match kind:
    case Ship{}: [83, 72, 73, 80]
    case Slap{}: [83, 76, 65, 80]

def discovery_invoice(kind: DiscoveryKind) -> +List<U32>:
  match kind:
    case Ship{}: Auth.string_to_bytes("2-service host interconnect-1")
    case Slap{}: Auth.string_to_bytes("2-service lookup availability-1")

def discovery_name_ok(kind: DiscoveryKind, name: String) -> Bool:
  match kind:
    case Ship{}: tm_name_ok(name)
    case Slap{}: ls_name_ok(name)

def discovery_url_ok(+url: String, allow_local_http: Bool) -> Bool:
  Nat.is_le(string_len_bytes(url), 4096n) && advert_result_ok(base_url_ok(url, allow_local_http)) &&
  notb(string_contains_code(url, 64) || string_contains_code(url, 35) || string_contains_code(url, 63) || string_contains_code(url, 92))

# The SDK and this self envelope sign the concatenated four fields. The
# first two widths are fixed. Reject a second accepted URL/name partition.
def discovery_split.other(+tail: +List<U32>, +candidate_name: +List<U32>, original_name: +List<U32>, kind: DiscoveryKind, local_http: Bool) -> Bool:
  notb(Common.bytes_eq(candidate_name, original_name)) &&
  discovery_name_ok(kind, Auth.bytes_to_string(candidate_name)) &&
  discovery_url_ok(Auth.bytes_to_string(Bytes.reverse(tail)), local_http)

def discovery_split.scan(fuel: Nat, input: +List<U32>, +candidate_name: +List<U32>, +original_name: +List<U32>, +kind: DiscoveryKind, +local_http: Bool) -> Bool:
  match fuel input:
    case 0n _: False{}
    case _ Nil{}: False{}
    case 1n+next byte <> +tail:
      +candidate : +List<U32> = byte <> candidate_name
      discovery_split.other(tail, candidate, original_name, kind, local_http) ||
      discovery_split.scan(next, tail, candidate, original_name, kind, local_http)

def discovery_split_ambiguous(url: +List<U32>, +name: +List<U32>, kind: DiscoveryKind, local_http: Bool) -> Bool:
  discovery_split.scan(256n, Bytes.reverse(List.append(&2, U32, url, name)), Nil{}, name, kind, local_http)

def discovery_sdk_instructions(instrs: +List<Script.Instruction>) -> Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>:
  match instrs:
    case key <> check <> tag <> identity <> url <> name <> sig <> Script.ObjectCode{109, first, False{}} <> Script.ObjectCode{109, second, False{}} <> Script.ObjectCode{117, last, False{}} <> Nil{}:
      Extra.recognize_pushdrop_instrs(tag <> identity <> url <> name <> sig <> Script.ObjectCode{117, last, False{}} <> Script.ObjectCode{109, first, False{}} <> Script.ObjectCode{109, second, False{}} <> key <> check <> Nil{})
    case _:
      Fail{Common.Invalid{"invalid SDK discovery PushDrop layout"}}

def discovery_sdk_lock(parsed: Result<&2, &2, Script.ScriptError, Script.Script>) -> Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>:
  match parsed:
    case Fail{_}: Fail{Common.Invalid{"invalid discovery locking script"}}
    case Done{Script.Script{instructions}}: discovery_sdk_instructions(instructions)

def discovery_lock(mode: DiscoveryVerification, bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>:
  match mode:
    case SdkAnyone{}: discovery_sdk_lock(Script.parse_script(bytes))
    case _: Extra.recognize_pushdrop_bytes(bytes)

def discovery_fields.tag(ok: Bool, fields: DiscoveryFields) -> Result<&2, &2, DiscoveryError, DiscoveryFields>:
  match ok:
    case False{}: Fail{InvalidDiscoveryFields{}}
    case True{}: Done{fields}

def discovery_fields(parsed: Result<&2, &2, Common.Diagnostic, Extra.PushDropLock>, kind: DiscoveryKind) -> Result<&2, &2, DiscoveryError, DiscoveryFields>:
  match parsed:
    case Fail{_}: Fail{InvalidDiscoveryScript{}}
    case Done{Extra.PushDropLock{tag <> identity <> url <> name <> sig <> Nil{}, Templates.SecPubKey{key}}}:
      discovery_fields.tag(Common.bytes_eq(tag, discovery_tag(kind)), DiscoveryFields{identity, url, name, sig, key})
    case Done{_}: Fail{InvalidDiscoveryFields{}}

def discovery_child.result(result: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, DiscoveryError, +List<U32>>:
  match result:
    case Fail{_}: Fail{InvalidDiscoveryIdentity{}}
    case Done{key}: Done{key}

def discovery_child(result: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>) -> Result<&2, &2, DiscoveryError, +List<U32>>:
  discovery_child.result(Brc43.derived_public_sec(result))

def discovery_local_key.matches(ok: Bool, priv: +List<U32>, root: +List<U32>, invoice: +List<U32>) -> Result<&2, &2, DiscoveryError, +List<U32>>:
  match ok:
    case False{}: Fail{WrongOwnedIdentity{}}
    case True{}: discovery_child(Brc43.derive_child_bytes(priv, invoice, Brc43.Explicit{root}, Brc43.Public{}))

def discovery_local_key(root: Result<&2, &2, Common.Diagnostic, +List<U32>>, identity: +List<U32>, priv: +List<U32>, invoice: +List<U32>) -> Result<&2, &2, DiscoveryError, +List<U32>>:
  match root:
    case Fail{_}: Fail{WrongOwnedIdentity{}}
    case Done{+actual}: discovery_local_key.matches(Common.bytes_eq(actual, identity), priv, actual, invoice)

def discovery_signing_key(mode: DiscoveryVerification, identity: +List<U32>, invoice: +List<U32>) -> Result<&2, &2, DiscoveryError, +List<U32>>:
  match mode:
    case Brc88Public{}: Fail{UnsupportedPublicSelfLink{}}
    case Brc88OwnedSelf{+priv}: discovery_local_key(Brc43.counterparty_sec_bytes(priv, Brc43.Self{}), identity, priv, invoice)
    case SdkAnyone{}: discovery_child(Brc43.derive_child_bytes(Brc43.one_priv_bytes(), invoice, Brc43.Explicit{identity}, Brc43.Public{}))

def discovery_signature(r: Result<&2, &2, Common.Diagnostic, Bool>, token: VerifiedDiscovery) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match r:
    case Done{True{}}: Done{token}
    case _: Fail{DiscoverySignatureInvalid{}}

def discovery_signature.lock(matches: Bool, key: +List<U32>, signature: +List<U32>, digest: +List<U32>, token: VerifiedDiscovery) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match matches:
    case False{}: Fail{DiscoveryLockMismatch{}}
    case True{}: discovery_signature(Common.verify_der_ecdsa(digest, signature, key, False{}), token)

def discovery_signature.key(derived: Result<&2, &2, DiscoveryError, +List<U32>>, +key: +List<U32>, signature: +List<U32>, digest: +List<U32>, token: VerifiedDiscovery) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match derived:
    case Fail{error}: Fail{error}
    case Done{expected}: discovery_signature.lock(Common.bytes_eq(expected, key), key, signature, digest, token)

def discovery_authenticate(fields: DiscoveryFields, +kind: DiscoveryKind, mode: DiscoveryVerification) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match fields:
    case DiscoveryFields{+identity, +url, +name, signature, +key}:
      +data = List.append(&2, U32, discovery_tag(kind), List.append(&2, U32, identity, List.append(&2, U32, url, name)))
      discovery_signature.key(discovery_signing_key(mode, identity, discovery_invoice(kind)), key, signature, Hash.sha256(data), VerifiedDiscovery{kind, identity, Auth.bytes_to_string(url), Auth.bytes_to_string(name), key})

def discovery_validate.checked(identity_ok: Bool, url_ok: Bool, name_ok: Bool, ambiguous: Bool, fields: DiscoveryFields, kind: DiscoveryKind, mode: DiscoveryVerification) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match identity_ok url_ok name_ok ambiguous:
    case False{} _ _ _: Fail{InvalidDiscoveryIdentity{}}
    case True{} False{} _ _: Fail{InvalidDiscoveryUrl{}}
    case True{} True{} False{} _: Fail{InvalidDiscoveryName{}}
    case True{} True{} True{} True{}: Fail{AmbiguousDiscoveryFields{}}
    case True{} True{} True{} False{}: discovery_authenticate(fields, kind, mode)

def discovery_validate(r: Result<&2, &2, DiscoveryError, DiscoveryFields>, +kind: DiscoveryKind, mode: DiscoveryVerification, +local_http: Bool) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match r:
    case Fail{error}: Fail{error}
    case Done{+fields}:
      match fields:
        case DiscoveryFields{identity, +url, +name, _, key}:
          discovery_validate.checked(Common.sec_compressed_ok(identity) && Common.sec_compressed_ok(key),
            discovery_url_ok(Auth.bytes_to_string(url), local_http), discovery_name_ok(kind, Auth.bytes_to_string(name)),
            discovery_split_ambiguous(url, name, kind, local_http), fields, kind, mode)

def verify_discovery_advert.bounds(positive: Bool, fits: Bool, +kind: DiscoveryKind, +mode: DiscoveryVerification, local_http: Bool, script: +List<U32>) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  match positive fits:
    case False{} _: Fail{InvalidDiscoveryValue{}}
    case True{} False{}: Fail{DiscoveryResourceLimit{}}
    case True{} True{}:
      discovery_validate(discovery_fields(discovery_lock(mode, script), kind), kind, mode, local_http)

def verify_discovery_advert(kind: DiscoveryKind, mode: DiscoveryVerification, local_http: Bool, satoshis: U64.U64, +script: +List<U32>) -> Result<&2, &2, DiscoveryError, VerifiedDiscovery>:
  verify_discovery_advert.bounds(notb(U64.is_zero(satoshis)), Nat.is_le(List.length(&2, U32, script), 8192n), kind, mode, local_http, script)
