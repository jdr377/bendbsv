import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ./certificates_real.bend as CertsReal

# ==============================================================================
# Identity discovery, issuer packages and handle binding (bsv-plan-cat-identity-discovery)
# References: ReferenceRepos/BRCs/peer-to-peer/0068.md (BRC-68 Publishing Trust Anchor Details at an Internet Domain)
#             ReferenceRepos/BRCs/peer-to-peer/0169.md (BRC-169 Universal Handle Addressing and Resolution for the Metanet)
#             ReferenceRepos/BRCs/peer-to-peer/0202.md (BRC-202 Identity-Key Decentralized Identifiers)
#             ReferenceRepos/BRCs/peer-to-peer/0247.md (BRC-247 Identity-Key Issuer Attestation)
#             ReferenceRepos/BRCs/peer-to-peer/0248.md (BRC-248 Offline Issuer Identity Packages)
#
# WHAT THIS MODULE IS
#   * Pure, typed validators for the records of the identity-discovery stack:
#       - BRC-68 trust anchor: the `metanet.trust` object of a domain's
#         /manifest.json (name 5..30 UTF-8 bytes; note 5..50; icon an HTTPS
#         image URL (structure only); publicKey a 66-hex lowercase-hex
#         compressed secp256k1 key).
#       - BRC-169 handle grammar (section 2.1): `@handle[+tag][@ecosystem]`
#         over already-normalized (lowercase) input. handle 1..64, tag 1..32;
#         both alnum at the edges with only internal punctuation from
#         "._-"; ecosystem is a lowercase RFC 1123 FQDN (contains a dot) or
#         an alias (1..32 [a-z0-9-], alnum at the edges). Bare `@handle`
#         (same-ecosystem shorthand, section 2.2) is valid. Normalization
#         (lowercasing, paymail-style input conversion) is the caller's duty
#         per section 5.7 rule 1; this boundary rejects what normalization
#         would not produce. The +tag, when present, is part of the grammar
#         but is stripped by resolvers before lookup (section 3.1) - the
#         validator accepts and retains it structurally, nothing more.
#       - BRC-169 confusable-handle skeleton (section 2.3): lowercase,
#         remove `. _ -`, fold the normative sets {0,o} {1,l,i} {5,s} {2,z}
#         {8,b} {rn,m} {vv,w} to a single representative. The equivalence
#         classes are normative; the representative spelling is a documented
#         choice (o, l, s, z, b, m, w).
#       - BRC-169 handle resolution response (section 5.2) for a 200:
#         `metanetHandles` == "1.0", echoed handle within the grammar
#         (section 2.1, no tag), lowercase RFC 1123 FQDN domain, identityKey
#         66 lowercase hex compressed, messagebox an HTTPS URL, `revoked`
#         exactly "false", `ttl` a canonical unsigned decimal.
#       - BRC-169 error response (section 5.3): HTTP status in the five
#         listed (400/404/410/429/503); a known `error.code` must match its
#         status's table row; an unknown code is effective `unavailable`
#         per the section 5.3 rule, which any of the five statuses may
#         carry.
#       - BRC-169 certificate binding (section 4.1 rules 2, 3 and 4, and the
#         subject==identityKey equality): the caller-supplied certifier key
#         equals the caller-supplied manifest `metanet.trust.publicKey`;
#         the certificate's subject equals the resolution response's
#         identityKey; fields.handle and fields.domain equal the resolved
#         (normalized) handle and domain. Rules 1 (signature valid) and 5
#         (revocation unspent) are ports.
#       - BRC-202 identity-key did:key decoder: exact `did:key:z` prefix,
#         canonical base58btc decode (alphabet without 0, I, O and l),
#         exactly 35 decoded bytes starting `e7 01`, secp256k1 point
#         validation of the remaining 33 bytes, and re-encode equality.
#         DID document construction/resolution remain ports.
#       - BRC-247 identity-key issuer attestation (structural): the MAP
#         protocol constant `1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5`, the MAP
#         SET tape keys unique (work bound 64), `SET issuer <key>` carrying
#         a 66-hex compressed identity key, the SIGMA tape with algorithm
#         exactly "BRC77" (the BSM MAY-accept path of the BRC requires
#         address derivation and is out of scope here), a 1..64-byte
#         printable address field (no base58check decoding), a lowercase-hex
#         signature of 1..1024 decoded bytes, a canonical decimal `vin`
#         index (the spec's forbidden `-1` is rejected by construction),
#         and for a BRC-162 stamp output the `deploy` tape value equal to
#         the caller-supplied SHA-256 of output 0's locking script (hash
#         computation is a port; the equality check is here).
#       - BRC-248 offline issuer identity packages (v2): `v` == "2" (v:1
#         packages are not accepted by this boundary), identityKey 66
#         lowercase hex compressed, at most 8 certificates (caller-attested
#         count), at most 2 image entries (checked), a serialized-size
#         caller-attested bound of 163,840 bytes, and per image entry:
#         contentType exactly `image/webp | image/png | image/jpeg`, 1 to
#         65,536 decoded bytes, and the caller-computed SHA-256 of the
#         bytes equal to the caller-extracted UHRP hash from the certificate
#         field's URL. A certificate's label-name rule (1..80 chars, no
#         control characters, no leading/trailing whitespace) is checked by
#         brc248_label_ok for the adapter's per-certificate label selection.
#
# WHAT THIS MODULE IS NOT
#   * No JSON parser, no CBOR/bech decoding, no signature creation or
#     verification, no key derivation, no network, no
#     storage, no clock, no UI, no image rendering, no SHA-256. Domain/DID
#     retrieval, issuer trust, certificate verification, revocation and the
#     BAP identity-link chain (BRC-248 sections 5-7) are explicit ports with
#     typed Unavailable results.
#   * Parsing any of these records proves bytes and shapes only. It never
#     proves authentication, liveness, revocation state, issuer honesty or
#     intent. The handle-certificate signature check (BRC-169 section 4.1
#     rule 1) and the revocation check (section 4.2) gate any value-moving
#     reliance and are ports, not this module.
#   * No encoding is invented: hex strings and byte lists cross the boundary
#     as-written; JSON parsing is a host-adapter duty (see
#     pkgs/protocols/common.bend). Integers travel as canonical decimal
#     strings, never as JSON numbers.
#   * Provenance for displayed names/images (BRC-169 section 2.4 rule 4,
#     BRC-248 section 4) is a caller concern built on the ports; this module
#     checks shapes only.
# ==============================================================================

# A closed failure family for the identity-discovery boundary.
type IdentityDiscoveryError is Data:
  BadTrustName{}            # BRC-68 name not 5..30 UTF-8 bytes
  BadTrustNote{}            # BRC-68 note not 5..50 UTF-8 bytes
  BadTrustIcon{}            # BRC-68 icon not an HTTPS image URL (structure)
  BadPublicKey{}            # not a 66 lowercase hex compressed secp256k1 key
  BadHandle{}               # BRC-169 handle grammar violation (normalized input)
  BadTag{}                  # BRC-169 +tag grammar violation
  BadEcosystem{}            # BRC-169 ecosystem neither lowercase FQDN nor alias
  BadDomain{}               # not a lowercase RFC 1123 FQDN
  BadMessageBox{}           # messagebox not an HTTPS URL
  BadResolutionVersion{}    # BRC-169 metanetHandles != "1.0"
  BadRevoked{}              # BRC-169 revoked != "false" in a 200 response
  BadTtl{}                  # BRC-169 ttl not a canonical unsigned decimal
  BadErrorCode{}            # BRC-169 status/code pair not in the section 5.3 table
  BadCertificate{}          # BRC-169/BRC-248 certificate binding mismatch
  BadDidKey{}               # BRC-202 did:key structural failure
  BadStamp{}                # BRC-247 MAP/SIGMA tape malformed
  BadDeployHash{}           # BRC-247 deploy hash malformed or != output 0 script SHA-256
  BadMapKeys{}              # BRC-247 duplicate or too many MAP keys
  BadImageType{}            # BRC-248 contentType not webp/png/jpeg
  BadImageBytes{}           # BRC-248 image bytes empty or over 65,536
  BadImageHash{}            # BRC-248 image SHA-256 != UHRP hash from the URL
  BadLabel{}                # BRC-248 certificate label rule violation (1..80 chars)
  BadPackage{}              # BRC-248 package v2 envelope violation
  ResourceLimitExceeded{}   # a caller work bound refused the input; NOT a protocol opinion

def identity_discovery_error_tag(e: IdentityDiscoveryError) -> String:
  match e:
    case BadTrustName{}:
      "rejected:trust-name"
    case BadTrustNote{}:
      "rejected:trust-note"
    case BadTrustIcon{}:
      "rejected:trust-icon"
    case BadPublicKey{}:
      "rejected:identity-key"
    case BadHandle{}:
      "rejected:handle"
    case BadTag{}:
      "rejected:tag"
    case BadEcosystem{}:
      "rejected:ecosystem"
    case BadDomain{}:
      "rejected:domain"
    case BadMessageBox{}:
      "rejected:messagebox"
    case BadResolutionVersion{}:
      "rejected:resolution-version"
    case BadRevoked{}:
      "rejected:revoked"
    case BadTtl{}:
      "rejected:ttl"
    case BadErrorCode{}:
      "rejected:error-code"
    case BadCertificate{}:
      "rejected:certificate"
    case BadDidKey{}:
      "rejected:did-key"
    case BadStamp{}:
      "rejected:stamp"
    case BadDeployHash{}:
      "rejected:deploy-hash"
    case BadMapKeys{}:
      "rejected:map-keys"
    case BadImageType{}:
      "rejected:image-type"
    case BadImageBytes{}:
      "rejected:image-bytes"
    case BadImageHash{}:
      "rejected:image-hash"
    case BadLabel{}:
      "rejected:label"
    case BadPackage{}:
      "rejected:package"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"

def reject(e: IdentityDiscoveryError) -> String:
  identity_discovery_error_tag(e)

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

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def nat_eq.go(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          True{}
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_eq.go(p, q)

def nat_eq(a: Nat, b: Nat) -> Bool:
  nat_eq.go(a, b)

def nat_le.go(a: Nat, +b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_le.go(p, q, acc)

def nat_le(a: Nat, b: Nat) -> Bool:
  nat_le.go(a, b, True{})

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> +xa:
      match b:
        case Nil{}:
          False{}
        case +y <> +xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def lower_hex_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = or_bool(code_in(c, 48, 57), code_in(c, 97, 102))
      lower_hex_ok.go(rest, andb(ok, pok))

def lower_hex_ok(+s: String) -> Bool:
  lower_hex_ok.go(s, True{})

def hex_decode(s: Maybe<&1, List<&1, U32>>) -> Maybe<&2, +List<U32>>:
  match s:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def str_at_least(n: Nat, +s: String) -> Bool:
  nat_le(n, string_len_bytes(s))

def str_at_most(n: Nat, +s: String) -> Bool:
  nat_le(string_len_bytes(s), n)

# --------------------------------------------------------------------------
# Byte/string length probes (U32 domain; over == input strictly longer than limit)
# --------------------------------------------------------------------------

type ProbeCount is Data:
  ProbeCount{count: U32, over: Bool}

type Step is Data:
  Step{remaining: U32, count: U32, over: Bool}

def u32_count.go(+xs: +List<U32>, st: Step) -> ProbeCount:
  # over == (input strictly longer than limit); count saturates at limit
  match xs:
    case Nil{}:
      match st:
        case Step{remaining, count, over}:
          ProbeCount{count, over}
    case +h <> +t:
      match st:
        case Step{remaining, count, over}:
          match remaining:
            case 0:
              u32_count.go(t, Step{0, count, True{}})
            case _:
              u32_count.go(t, Step{U32.sub(remaining, 1), U32.add(count, 1), over})

def str_count.go(+s: String, st: Step) -> ProbeCount:
  match s:
    case SNil{}:
      match st:
        case Step{remaining, count, over}:
          ProbeCount{count, over}
    case SCon{_, rest}:
      match st:
        case Step{remaining, count, over}:
          match remaining:
            case 0:
              str_count.go(rest, Step{0, count, True{}})
            case _:
              str_count.go(rest, Step{U32.sub(remaining, 1), U32.add(count, 1), over})

def probe_over(c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      notb(over)

def probe_at_least_u32(min: U32, c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, _}:
      U32.is_le(min, count)

def str_len_check_le(limit: U32, +s: String) -> Bool:
  probe_over(str_count.go(s, Step{limit, 0, False{}}))

# --------------------------------------------------------------------------
# Identity keys (66 lowercase hex, compressed secp256k1) — shared boundary rule
# --------------------------------------------------------------------------

type KeyProbe is Data:
  KeyProbe{len: Nat, parity_ok: Bool}

def key_probe.go(+xs: +List<U32>, +acc: Nat, +parity_ok: Bool, +first: Bool) -> KeyProbe:
  match xs:
    case Nil{}:
      KeyProbe{acc, parity_ok}
    case +h <> +t:
      match first:
        case True{}:
          +pk = or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))
          key_probe.go(t, (acc + 1n : Nat), pk, False{})
        case False{}:
          key_probe.go(t, (acc + 1n : Nat), parity_ok, False{})

def compressed_key_probe(p: KeyProbe) -> Bool:
  match p:
    case KeyProbe{+len, parity_ok}:
      andb(nat_eq(len, 33n), parity_ok)

def compressed_key_bytes_ok(+bs: +List<U32>) -> Bool:
  compressed_key_probe(key_probe.go(bs, 0n, False{}, True{}))

def compressed_key_maybe_ok(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      compressed_key_bytes_ok(bs)
    case None{}:
      False{}

def identity_key_hex_ok(+s: String) -> Bool:
  andb(str_at_least(66n, s), andb(str_at_most(66n, s), andb(lower_hex_ok(s), compressed_key_maybe_ok(hex_decode(Bytes.from_hex(s))))))

def hex64_ok(+s: String) -> Bool:
  # exactly 32 bytes in lowercase hex (SHA-256 digests, BRC-247 deploy hash)
  andb(str_at_least(64n, s), andb(str_at_most(64n, s), lower_hex_ok(s)))

# --------------------------------------------------------------------------
# Decimal integer string (canonical, JS-safe): 1..15 digits, no leading zeros
# --------------------------------------------------------------------------

type DigProbe is Data:
  DigProbe{bad: Bool, count: Nat, first_zero: Bool, first: Bool}

def count_up(n: Nat) -> Nat:
  match n:
    case 0n:
      1n
    case _:
      (n + 1n : Nat)

def dig_probe.go(+s: String, +bad: Bool, +count: Nat, +first_zero: Bool, +first: Bool) -> DigProbe:
  match s:
    case SNil{}:
      DigProbe{bad, count, first_zero, first}
    case SCon{Chr{c}, rest}:
      +pok = code_in(c, 48, 57)
      +iz = U32.is_eq(c, 48)
      +nz = or_bool(andb(first, iz), andb(notb(first), first_zero))
      dig_probe.go(rest, or_bool(bad, notb(pok)), count_up(count), nz, False{})

def count_ok(+n: Nat, bound: Nat, ok: Bool) -> Bool:
  # n <= bound (here: count <= 15), walked with a shadow bound
  match n:
    case 0n:
      ok
    case 1n+p:
      match bound:
        case 0n:
          False{}
        case 1n+q:
          count_ok(p, q, ok)

def zero_count(+n: Nat) -> Bool:
  nat_le(n, 1n)

def some_count(+n: Nat) -> Bool:
  # 1..15 digits
  match n:
    case 0n:
      False{}
    case 1n+p:
      count_ok(p, 14n, True{})

def dig_final.check(bad: Bool, count: Nat, first_zero: Bool) -> Bool:
  match bad:
    case True{}:
      False{}
    case False{}:
      match first_zero:
        case True{}:
          zero_count(count)
        case False{}:
          some_count(count)

def dig_probe.final(p: DigProbe) -> Bool:
  match p:
    case DigProbe{bad, count, first_zero, _}:
      dig_final.check(bad, count, first_zero)

def decimal_int_ok(+s: String) -> Bool:
  dig_probe.final(dig_probe.go(s, False{}, 0n, False{}, True{}))

# --------------------------------------------------------------------------
# Control characters / URL characters / printable ASCII
# --------------------------------------------------------------------------

def no_control_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = andb(notb(code_in(c, 0, 31)), notb(U32.is_eq(c, 127)))
      no_control_ok.go(rest, andb(ok, pok))

def no_control_ok(+s: String) -> Bool:
  no_control_ok.go(s, True{})

def url_char_ok(+c: U32) -> Bool:
  andb(notb(code_in(c, 0, 32)), notb(U32.is_eq(c, 127)))

def url_chars_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = url_char_ok(c)
      url_chars_ok.go(rest, andb(ok, pok))

def url_chars_ok(+s: String) -> Bool:
  url_chars_ok.go(s, True{})

def printable_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = code_in(c, 33, 126)
      printable_ok.go(rest, andb(ok, pok))

def printable_ok(+s: String) -> Bool:
  printable_ok.go(s, True{})

# --------------------------------------------------------------------------
# str_take / str_drop / find (ASCII byte scanning)
# --------------------------------------------------------------------------

def find_plus_at.go(+s: String, +pos: Nat) -> Nat:
  # index of the first '+' (43) or '@' (64), or the string length
  match s:
    case SNil{}:
      pos
    case SCon{Chr{43}, _}:
      pos
    case SCon{Chr{64}, _}:
      pos
    case SCon{Chr{_}, rest}:
      find_plus_at.go(rest, (pos + 1n : Nat))

def find_plus_at(+s: String) -> Nat:
  find_plus_at.go(s, 0n)

def find_slash.go(+s: String, +pos: Nat) -> Nat:
  match s:
    case SNil{}:
      pos
    case SCon{Chr{47}, _}:
      pos
    case SCon{Chr{_}, rest}:
      find_slash.go(rest, (pos + 1n : Nat))

def find_slash(+s: String) -> Nat:
  find_slash.go(s, 0n)

def find_at64.go(+s: String, +pos: Nat) -> Nat:
  match s:
    case SNil{}:
      pos
    case SCon{Chr{64}, _}:
      pos
    case SCon{Chr{_}, rest}:
      find_at64.go(rest, (pos + 1n : Nat))

def find_at64(+s: String) -> Nat:
  find_at64.go(s, 0n)

def str_take(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      SNil{}
    case 1n+p:
      match s:
        case SCon{c, rest}:
          SCon{c, str_take(p, rest)}
        case SNil{}:
          SNil{}

def str_drop(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      s
    case 1n+p:
      match s:
        case SCon{_, rest}:
          str_drop(p, rest)
        case SNil{}:
          SNil{}

def count_dot.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{46}, rest}:
      count_dot.go(rest, (acc + 1n : Nat))
    case SCon{_, rest}:
      count_dot.go(rest, acc)

def has_dot(+s: String) -> Bool:
  notb(nat_eq(count_dot.go(s, 0n), 0n))

# --------------------------------------------------------------------------
# HTTPS URL boundary (structure only; image semantics are a port)
# --------------------------------------------------------------------------

def https_url_ok.no_host(rest_len: Nat, host_end: Nat) -> Bool:
  match rest_len:
    case 0n:
      False{}
    case _:
      nat_le(1n, host_end)

def https_url_split(+s: String) -> Bool:
  # s already known to start with "https://" and to be within the work bound;
  # the host segment (up to the first '/') must be nonempty
  +tail = str_drop(8n, s)
  https_url_ok.no_host(string_len_bytes(tail), find_slash(tail))

def https_prefix_ok(+s: String) -> Bool:
  String.eq(str_take(8n, s), "https://")

def https_url_ok(+s: String) -> Bool:
  # structure only: https scheme, nonempty host, <= 2048 bytes, no control chars/spaces
  andb(https_prefix_ok(s), andb(str_len_check_le(2048, s), andb(url_chars_ok(s), https_url_split(s))))

# --------------------------------------------------------------------------
# Segment probe (handles, tags, aliases): alnum at the edges, internal punct,
# length 1..max, with alias mode restricting punct to '-'
# --------------------------------------------------------------------------

type SegProbe is Data:
  SegProbe{bad: Bool, started: Bool, last_alnum: Bool, count: Nat}

type SegFlag is Data:
  IsAlias{}
  IsSegment{}

def seg_char_alias(+c: U32) -> Bool:
  # alias: [a-z0-9-]
  or_bool(or_bool(code_in(c, 48, 57), code_in(c, 97, 122)), U32.is_eq(c, 45))

def seg_char_segment(+c: U32) -> Bool:
  # handle/tag: [a-z0-9._-]
  or_bool(or_bool(code_in(c, 97, 122), code_in(c, 48, 57)), or_bool(or_bool(U32.is_eq(c, 46), U32.is_eq(c, 95)), U32.is_eq(c, 45)))

def seg_alnum_ok(+c: U32) -> Bool:
  or_bool(code_in(c, 48, 57), code_in(c, 97, 122))

def seg_probe.go(+s: String, +bad: Bool, +started: Bool, +last_alnum: Bool, +count: Nat, alias: SegFlag) -> SegProbe:
  match s:
    case SNil{}:
      SegProbe{bad, started, last_alnum, count}
    case SCon{Chr{c}, rest}:
      match alias:
        case IsAlias{}:
          +ok_c = seg_char_alias(c)
          +alnum_c = seg_alnum_ok(c)
          # first char must be alnum (edges of a nonempty segment); punct may be internal only
          +first_bad = andb(notb(started), notb(alnum_c))
          +bad2 = or_bool(bad, or_bool(notb(ok_c), first_bad))
          seg_probe.go(rest, bad2, True{}, alnum_c, count_up(count), IsAlias{})
        case IsSegment{}:
          +ok_c = seg_char_segment(c)
          +alnum_c = seg_alnum_ok(c)
          +first_bad = andb(notb(started), notb(alnum_c))
          +bad2 = or_bool(bad, or_bool(notb(ok_c), first_bad))
          seg_probe.go(rest, bad2, True{}, alnum_c, count_up(count), IsSegment{})

def seg_len_ok(+n: Nat, max: Nat) -> Bool:
  andb(nat_le(1n, n), nat_le(n, max))

def seg_probe.final(p: SegProbe, max: Nat) -> Bool:
  match p:
    case SegProbe{bad, started, last_alnum, count}:
      andb(notb(bad), andb(started, andb(last_alnum, seg_len_ok(count, max))))

def segment_ok(+s: String, max: Nat, alias: SegFlag) -> Bool:
  seg_probe.final(seg_probe.go(s, False{}, False{}, False{}, 0n, alias), max)

def handle_segment_ok(+s: String) -> Bool:
  segment_ok(s, 64n, IsSegment{})

def tag_segment_ok(+s: String) -> Bool:
  segment_ok(s, 32n, IsSegment{})

def alias_ok(+s: String) -> Bool:
  # BRC-169 alias grammar: 1..32 of alnum / "-"; alnum at the edges
  segment_ok(s, 32n, IsAlias{})

# --------------------------------------------------------------------------
# Domain (lowercase RFC 1123 FQDN): labels 1..63, total <= 253, >= 2 labels,
# starts/ends alnum per label, internal hyphens allowed
# --------------------------------------------------------------------------

def nat_gt(a: Nat, b: Nat) -> Bool:
  notb(nat_le(a, b))

def domain_char_ok(+c: U32) -> Bool:
  or_bool(or_bool(code_in(c, 97, 122), code_in(c, 48, 57)), U32.is_eq(c, 45))

type FqdnProbe is Data:
  FqdnProbe{bad: Bool, dot: Bool, total: Nat}

def fqdn_label_bad(label_start: Bool, prev_dash: Bool, label: Nat) -> Bool:
  or_bool(label_start, or_bool(prev_dash, nat_gt(label, 63n)))

def fqdn_probe.finish(bad: Bool, dot: Bool, label: Nat, total: Nat, prev_dash: Bool, label_start: Bool) -> FqdnProbe:
  FqdnProbe{or_bool(bad, fqdn_label_bad(label_start, prev_dash, label)), dot, total}

def fqdn_probe.go(+s: String, +bad: Bool, +dot: Bool, label: Nat, total: Nat, prev_dash: Bool, label_start: Bool) -> FqdnProbe:
  match s:
    case SNil{}:
      match total:
        case 0n:
          FqdnProbe{True{}, dot, total}
        case _:
          fqdn_probe.finish(bad, dot, label, total, prev_dash, label_start)
    case SCon{Chr{c}, rest}:
      match c:
        case 46:
          +bad2 = or_bool(bad, fqdn_label_bad(label_start, prev_dash, label))
          fqdn_probe.go(rest, bad2, True{}, 0n, (total + 1n : Nat), False{}, True{})
        case _:
          +ok = domain_char_ok(c)
          +start_dash = andb(label_start, U32.is_eq(c, 45))
          +bad2 = or_bool(bad, or_bool(notb(ok), start_dash))
          fqdn_probe.go(rest, bad2, dot, (label + 1n : Nat), (total + 1n : Nat), U32.is_eq(c, 45), False{})

def fqdn_probe.final_check(bad: Bool, dot: Bool, total: Nat) -> Bool:
  match bad:
    case True{}:
      False{}
    case False{}:
      andb(dot, nat_le(total, 253n))

def fqdn_probe.ok(p: FqdnProbe) -> Bool:
  match p:
    case FqdnProbe{bad, dot, total}:
      fqdn_probe.final_check(bad, dot, total)

def fqdn_ok(+s: String) -> Bool:
  fqdn_probe.ok(fqdn_probe.go(s, False{}, False{}, 0n, 0n, False{}, True{}))

# ==============================================================================
# BRC-68: trust anchor (`metanet.trust` entry of a domain's /manifest.json)
# ==============================================================================

def brc68.key_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadPublicKey{})

def brc68.icon_pick(ok: Bool, +public_key: String) -> String:
  match ok:
    case True{}:
      brc68.key_pick(identity_key_hex_ok(public_key))
    case False{}:
      reject(BadTrustIcon{})

def brc68.note_pick(ok: Bool, +icon: String, +public_key: String) -> String:
  match ok:
    case True{}:
      brc68.icon_pick(https_url_ok(icon), public_key)
    case False{}:
      reject(BadTrustNote{})

def brc68.name_pick(ok: Bool, +note: String, +icon: String, +public_key: String) -> String:
  match ok:
    case True{}:
      brc68.note_pick(andb(str_at_least(5n, note), str_len_check_le(50, note)), icon, public_key)
    case False{}:
      reject(BadTrustName{})

def brc68_trust_anchor_decision(+name: String, +note: String, +icon: String, +public_key: String) -> String:
  # BRC-68: name MUST be 5..30 chars, note MUST be 5..50, icon MUST be an HTTPS
  # image URL (the HTTPS SHOULD and the image-format MUST are ports; only the
  # structure is checked here), publicKey MUST be a compressed secp256k1 key in
  # lowercase hex starting 02/03. Byte length is used everywhere (UTF-8 bytes).
  brc68.name_pick(andb(str_at_least(5n, name), str_len_check_le(30, name)), note, icon, public_key)

# ==============================================================================
# BRC-169 section 2.3: confusable-handle skeleton
#
# lowercase; remove '.', '_', '-'; fold {0,o} {1,l,i} {5,s} {2,z} {8,b}
# {rn,m} {vv,w} to a single representative (chosen: o l s z b m w).
# The equivalence classes are normative; the representative spelling is a
# documented implementation choice. Case-insensitive input is supported.
# ==============================================================================

def fold_char.upper(upper: Bool, +c: U32) -> U32:
  match upper:
    case True{}:
      U32.add(c, 32)
    case False{}:
      c

def fold_char(+c: U32) -> U32:
  # ASCII case-insensitive fold (A-Z -> a-z)
  fold_char.upper(U32.is_lt(U32.sub(c, 65), 26), c)

def skeleton_fold(+c: U32) -> U32:
  # single-character folds; representatives: o l s z b (r n / v v fold in pass 2)
  match c:
    case 48:
      111
    case 111:
      111
    case 49:
      108
    case 105:
      108
    case 108:
      108
    case 53:
      115
    case 115:
      115
    case 50:
      122
    case 122:
      122
    case 56:
      98
    case 98:
      98
    case _:
      c

def skeleton_collect.go(+s: String, +acc: +List<U32>) -> +List<U32>:
  # pass 1 (reversed build): case fold, drop '.', '_', '-', apply single folds
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, rest}:
      match c:
        case 46:
          skeleton_collect.go(rest, acc)
        case 95:
          skeleton_collect.go(rest, acc)
        case 45:
          skeleton_collect.go(rest, acc)
        case _:
          skeleton_collect.go(rest, Con{skeleton_fold(fold_char(c)), acc})

def list_reverse.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      list_reverse.go(t, Con{h, acc})

def skeleton_pending(state: U32) -> +List<U32>:
  # state 1 = pending 'r', state 2 = pending 'v'; flush at end of input
  match state:
    case 1:
      Con{114, Nil{}}
    case 2:
      Con{118, Nil{}}
    case _:
      Nil{}

def skeleton_pairs.go(+xs: +List<U32>, state: U32) -> +List<U32>:
  # pass 2: fold the digraphs {rn, m} and {vv, w} (input already case folded)
  # state 0 = no pending; 1 = pending 'r'; 2 = pending 'v'
  match xs:
    case Nil{}:
      skeleton_pending(state)
    case +h <> +t:
      match h:
        case 114:
          match state:
            case 1:
              Con{114, skeleton_pairs.go(t, 1)}
            case 2:
              Con{118, skeleton_pairs.go(t, 1)}
            case _:
              skeleton_pairs.go(t, 1)
        case 118:
          match state:
            case 1:
              Con{114, skeleton_pairs.go(t, 2)}
            case 2:
              Con{119, skeleton_pairs.go(t, 0)}
            case _:
              skeleton_pairs.go(t, 2)
        case 110:
          match state:
            case 1:
              Con{109, skeleton_pairs.go(t, 0)}
            case 2:
              Con{118, Con{110, skeleton_pairs.go(t, 0)}}
            case _:
              Con{110, skeleton_pairs.go(t, 0)}
        case +hq:
          match state:
            case 1:
              Con{114, Con{hq, skeleton_pairs.go(t, 0)}}
            case 2:
              Con{118, Con{hq, skeleton_pairs.go(t, 0)}}
            case _:
              Con{hq, skeleton_pairs.go(t, 0)}

def bytes_to_string.go(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      SCon{Chr{h}, bytes_to_string.go(t)}

def brc169_skeleton(+s: String) -> String:
  bytes_to_string.go(skeleton_pairs.go(list_reverse.go(skeleton_collect.go(s, Nil{}), Nil{}), 0))

# ==============================================================================
# BRC-169 section 2.1: handle grammar — `@handle[+tag][@ecosystem]`
#
# Input MUST already be normalized (lowercase) per section 5.7 rule 1; this
# boundary rejects what normalization would not produce. Bare `@handle`
# (section 2.2) is valid. Ecosystem with a dot is a lowercase RFC 1123 FQDN;
# without one it is an alias (1..32 of [a-z0-9-], alnum at the edges).
# ==============================================================================

def brc169.eco_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadEcosystem{})

def brc169.fqdn_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadEcosystem{})

def brc169.eco_dot(is_domain: Bool, +eco: String) -> String:
  match is_domain:
    case True{}:
      brc169.fqdn_pick(fqdn_ok(eco))
    case False{}:
      brc169.eco_pick(alias_ok(eco))

def brc169.eco(+eco: String) -> String:
  brc169.eco_dot(has_dot(eco), eco)

def brc169.after_at(+eco_rest: String) -> String:
  # ecosystem segment runs to end of input; any other '@' or '+' inside fails
  # the FQDN/alias charsets
  brc169.eco(eco_rest)

def brc169.tag_rest2(+after: String) -> String:
  match after:
    case SNil{}:
      "accepted"
    case SCon{Chr{64}, eco_rest}:
      brc169.after_at(eco_rest)
    case _:
      reject(BadTag{})

def brc169.tag_rest(ok: Bool, +after: String) -> String:
  match ok:
    case True{}:
      brc169.tag_rest2(after)
    case False{}:
      reject(BadTag{})

def brc169.tag_phase(+rem: String) -> String:
  # rem = input after '+'; the tag ends at the next '@' or end of input
  +p = find_at64(rem)
  brc169.tag_rest(tag_segment_ok(str_take(p, rem)), str_drop(p, rem))

def brc169.ecosystem_or_tag(+rem: String) -> String:
  match rem:
    case SNil{}:
      "accepted"
    case SCon{Chr{43}, rem2}:
      brc169.tag_phase(rem2)
    case SCon{Chr{64}, eco_rest}:
      brc169.after_at(eco_rest)
    case _:
      reject(BadHandle{})

def brc169.handle_rest(ok: Bool, +after: String) -> String:
  match ok:
    case True{}:
      brc169.ecosystem_or_tag(after)
    case False{}:
      reject(BadHandle{})

def brc169.after_hash(+rest: String) -> String:
  # rest = input after the leading '@'; handle ends at the first '+' or '@'
  +p1 = find_plus_at(rest)
  brc169.handle_rest(handle_segment_ok(str_take(p1, rest)), str_drop(p1, rest))

def brc169.entry_len(ok: Bool, +token: String) -> String:
  match ok:
    case True{}:
      match token:
        case SCon{Chr{64}, rest}:
          brc169.after_hash(rest)
        case _:
          reject(BadHandle{})
    case False{}:
      reject(ResourceLimitExceeded{})

def brc169_handle_decision(+token: String) -> String:
  # work bound: 1 (token '@') + 64 (handle) + 1 ('+') + 32 (tag) + 1 ('@') + 253 (domain)
  brc169.entry_len(str_len_check_le(352, token), token)

# ==============================================================================
# BRC-169 sections 5.2/5.3/5.4: handle-resolution response (200) and error response
# ==============================================================================

def brc169.ttl_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadTtl{})

def brc169.revoked_pick(ok: Bool, +ttl: String) -> String:
  match ok:
    case True{}:
      brc169.ttl_pick(decimal_int_ok(ttl))
    case False{}:
      reject(BadRevoked{})

def brc169.box_pick(ok: Bool, +revoked: String, +ttl: String) -> String:
  match ok:
    case True{}:
      brc169.revoked_pick(String.eq(revoked, "false"), ttl)
    case False{}:
      reject(BadMessageBox{})

def brc169.key_pick(ok: Bool, +messagebox: String, +revoked: String, +ttl: String) -> String:
  match ok:
    case True{}:
      brc169.box_pick(https_url_ok(messagebox), revoked, ttl)
    case False{}:
      reject(BadPublicKey{})

def brc169.domain_pick(ok: Bool, +identity_key: String, +messagebox: String, +revoked: String, +ttl: String) -> String:
  match ok:
    case True{}:
      brc169.key_pick(identity_key_hex_ok(identity_key), messagebox, revoked, ttl)
    case False{}:
      reject(BadDomain{})

def brc169.handle_pick(ok: Bool, +domain: String, +identity_key: String, +messagebox: String, +revoked: String, +ttl: String) -> String:
  match ok:
    case True{}:
      brc169.domain_pick(fqdn_ok(domain), identity_key, messagebox, revoked, ttl)
    case False{}:
      reject(BadHandle{})

def brc169.version_pick(ok: Bool, +handle: String, +domain: String, +identity_key: String, +messagebox: String, +revoked: String, +ttl: String) -> String:
  match ok:
    case True{}:
      brc169.handle_pick(handle_segment_ok(handle), domain, identity_key, messagebox, revoked, ttl)
    case False{}:
      reject(BadResolutionVersion{})

def brc169_resolution_decision(+metanet_handles: String, +handle: String, +domain: String, +identity_key: String, +messagebox: String, +revoked: String, +ttl: String) -> String:
  # BRC-169 section 5.2/5.4, 200 response only:
  #   metanetHandles MUST be "1.0"; handle echoed within the section 2.1 grammar
  #   (no tag); domain a lowercase RFC 1123 FQDN; identityKey 66 lowercase hex
  #   compressed; messagebox an HTTPS URL (section 7 semantics are the relay
  #   boundary, bsv-plan-cat-relay); revoked exactly "false"; ttl a canonical
  #   unsigned decimal (section 5.4 advisory bounds are client behavior, not
  #   enforced here).
  brc169.version_pick(String.eq(metanet_handles, "1.0"), handle, domain, identity_key, messagebox, revoked, ttl)

def brc169.error_code_known(+code: String) -> Bool:
  or_bool(or_bool(String.eq(code, "malformed-handle"), String.eq(code, "handle-not-found")), or_bool(or_bool(String.eq(code, "handle-revoked"), String.eq(code, "rate-limited")), String.eq(code, "unavailable")))

def brc169.error_pair_ok(+code: String, +expected: String) -> Bool:
  # a known code must equal its table row; an unknown code is effective
  # `unavailable` and may carry any of the five statuses (section 5.3 rule 2)
  or_bool(String.eq(code, expected), notb(brc169.error_code_known(code)))

def brc169.error_status(+code: String, status: U32) -> Bool:
  match status:
    case 400:
      brc169.error_pair_ok(code, "malformed-handle")
    case 404:
      brc169.error_pair_ok(code, "handle-not-found")
    case 410:
      brc169.error_pair_ok(code, "handle-revoked")
    case 429:
      brc169.error_pair_ok(code, "rate-limited")
    case 503:
      brc169.error_pair_ok(code, "unavailable")
    case _:
      False{}

def brc169.error_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadErrorCode{})

def brc169.error_check(+code: String, status: U32) -> String:
  brc169.error_pick(brc169.error_status(code, status))

def brc169.error_version_pick(ok: Bool, +code: String, status: U32) -> String:
  match ok:
    case True{}:
      brc169.error_check(code, status)
    case False{}:
      reject(BadResolutionVersion{})

def brc169_error_decision(+metanet_handles: String, +code: String, status: U32) -> String:
  # BRC-169 section 5.3: the body MUST carry metanetHandles == "1.0"; the HTTP
  # status MUST be one of the five listed; a known error.code MUST match its
  # status row; an unknown error.code is effective `unavailable` (section 5.3
  # rule 2) for any of the five statuses. The `message` field is
  # human-readable, is not machine-parsed and is not checked here.
  brc169.error_version_pick(String.eq(metanet_handles, "1.0"), code, status)

def brc169_effective_error_code(+code: String) -> String:
  # BRC-169 section 5.3 rule 2: an unrecognized error.code MUST be treated as `unavailable`
  match code:
    case "malformed-handle":
      "malformed-handle"
    case "handle-not-found":
      "handle-not-found"
    case "handle-revoked":
      "handle-revoked"
    case "rate-limited":
      "rate-limited"
    case "unavailable":
      "unavailable"
    case _:
      "unavailable"

# ==============================================================================
# BRC-169 section 4.1: certificate binding (rules 2, 3 and 4)
#
# Rule 2: certifier == the manifest's metanet.trust.publicKey (the manifest is
#         caller-retrieved; its publicKey is the caller-supplied
#         manifest_certifier argument).
# Rule 3: fields.handle / fields.domain equal the resolved handle / domain
#         after normalization (both are supplied normalized here).
# Rule 4: subject == the resolution response's identityKey.
# Rule 1 (signature valid) and rule 5 (revocation unspent) are ports.
# ==============================================================================

def brc169.cert_domain_eq(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadCertificate{})

def brc169.cert_handle_eq(ok: Bool, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_domain_eq(String.eq(fields_domain, resolved_domain))
    case False{}:
      reject(BadCertificate{})

def brc169.cert_rule4(ok: Bool, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_handle_eq(String.eq(fields_handle, resolved_handle), fields_domain, resolved_domain)
    case False{}:
      reject(BadCertificate{})

def brc169.cert_rule2(ok: Bool, +subject: String, +identity_key: String, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_rule4(String.eq(subject, identity_key), fields_handle, resolved_handle, fields_domain, resolved_domain)
    case False{}:
      reject(BadCertificate{})

def brc169.cert_shape4(ok: Bool, +certifier: String, +manifest_certifier: String, +subject: String, +identity_key: String, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_rule2(String.eq(certifier, manifest_certifier), subject, identity_key, fields_handle, resolved_handle, fields_domain, resolved_domain)
    case False{}:
      reject(BadPublicKey{})

def brc169.cert_shape3(ok: Bool, +certifier: String, +manifest_certifier: String, +subject: String, +identity_key: String, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_shape4(identity_key_hex_ok(identity_key), certifier, manifest_certifier, subject, identity_key, fields_handle, resolved_handle, fields_domain, resolved_domain)
    case False{}:
      reject(BadPublicKey{})

def brc169.cert_shape2(ok: Bool, +certifier: String, +manifest_certifier: String, +subject: String, +identity_key: String, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_shape3(identity_key_hex_ok(subject), certifier, manifest_certifier, subject, identity_key, fields_handle, resolved_handle, fields_domain, resolved_domain)
    case False{}:
      reject(BadPublicKey{})

def brc169.cert_shape1(ok: Bool, +certifier: String, +manifest_certifier: String, +subject: String, +identity_key: String, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  match ok:
    case True{}:
      brc169.cert_shape2(identity_key_hex_ok(manifest_certifier), certifier, manifest_certifier, subject, identity_key, fields_handle, resolved_handle, fields_domain, resolved_domain)
    case False{}:
      reject(BadPublicKey{})

def brc169_certificate_binding_decision(+certifier: String, +manifest_certifier: String, +subject: String, +identity_key: String, +fields_handle: String, +resolved_handle: String, +fields_domain: String, +resolved_domain: String) -> String:
  # order: certifier shape, manifest key shape, subject shape, identity key
  # shape, then rule 2 (certifier == manifest key), rule 4 (subject ==
  # identity key), rule 3 (fields match resolved handle/domain).
  brc169.cert_shape1(identity_key_hex_ok(certifier), certifier, manifest_certifier, subject, identity_key, fields_handle, resolved_handle, fields_domain, resolved_domain)

# --------------------------------------------------------------------------
# Signature presence/width probe (lowercase hex, 1..1024 decoded bytes)
# --------------------------------------------------------------------------

def sig_state.zero(zero: Bool) -> U32:
  match zero:
    case True{}:
      2
    case False{}:
      1

def sig_state.count(over: Bool, count: U32) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      sig_state.zero(U32.is_eq(count, 0))

def signature_probe_count(c: ProbeCount) -> U32:
  match c:
    case ProbeCount{+count, over}:
      sig_state.count(over, count)

def sig_after_decode(m: Maybe<&2, +List<U32>>) -> U32:
  match m:
    case Some{bs}:
      signature_probe_count(u32_count.go(bs, Step{1024, 0, False{}}))
    case None{}:
      2

def sig_state.check(lower_ok: Bool, +s: String) -> U32:
  match lower_ok:
    case True{}:
      sig_after_decode(hex_decode(Bytes.from_hex(s)))
    case False{}:
      2

def signature_hex_state(+s: String) -> U32:
  # 0 = missing (empty), 1 = ok, 2 = malformed, 3 = over the work bound
  match s:
    case SNil{}:
      0
    case SCon{_, _}:
      sig_state.check(lower_hex_ok(s), s)

# ==============================================================================
# BRC-202: identity-key did:key decoder (BRC-202 section 2, R007)
#
# The decoder MUST require the exact `did:key:z` prefix, decode base58btc
# canonically, require exactly 35 decoded bytes starting `e7 01`, validate
# the remaining 33 bytes as a compressed secp256k1 point P, and require
# re-encoding to reproduce the input exactly. Whitespace, percent-encoded
# substitutes, padding, appended paths, queries and fragments are not
# valid inputs: they fail the prefix, alphabet, size, prefix-byte or
# re-encode checks. DID document construction remains a separate port.
# Radix conversion follows the in-repo pattern (hd.bend, inscriptions).
# ==============================================================================

def didb58.val6b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 65)}
    case False{}:
      None{}
def didb58.val6(+code: U32) -> Maybe<U32>:
  didb58.val6b(code, U32.is_lt(U32.sub(code, 109), 14))
def didb58.val5b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 64)}
    case False{}:
      didb58.val6(code)
def didb58.val5(+code: U32) -> Maybe<U32>:
  didb58.val5b(code, U32.is_lt(U32.sub(code, 97), 11))
def didb58.val4b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 58)}
    case False{}:
      didb58.val5(code)
def didb58.val4(+code: U32) -> Maybe<U32>:
  didb58.val4b(code, U32.is_lt(U32.sub(code, 80), 11))
def didb58.val3b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 57)}
    case False{}:
      didb58.val4(code)
def didb58.val3(+code: U32) -> Maybe<U32>:
  didb58.val3b(code, U32.is_lt(U32.sub(code, 74), 5))
def didb58.val2b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 56)}
    case False{}:
      didb58.val3(code)
def didb58.val2(+code: U32) -> Maybe<U32>:
  didb58.val2b(code, U32.is_lt(U32.sub(code, 65), 8))
def didb58.val1b(+code: U32, gate: Bool) -> Maybe<U32>:
  match gate:
    case True{}:
      Some{U32.sub(code, 49)}
    case False{}:
      didb58.val2(code)
def didb58.val(+code: U32) -> Maybe<U32>:
  didb58.val1b(code, U32.is_lt(U32.sub(code, 49), 9))

def didb58.digit_char(+c: Char) -> Maybe<U32>:
  match c:
    case Chr{x}:
      didb58.val(x)

def didb58.radix_carry.high(more: Bool, low: U32, high: U32) -> +List<U32>:
  match more:
    case True{}:
      [low, high]
    case False{}:
      [low]

def didb58.radix_carry(done: Bool, +radix: U32, +carry: U32) -> +List<U32>:
  match done:
    case True{}:
      Nil{}
    case False{}:
      +high = U32.div(carry, radix)
      didb58.radix_carry.high(U32.is_lt(0, high), U32.mod(carry, radix), high)

def didb58.radix_step(digits: +List<U32>, +from: U32, +to: U32, +carry: U32) -> +List<U32>:
  match digits:
    case Nil{}:
      didb58.radix_carry(U32.is_eq(carry, 0), to, carry)
    case digit <> tail:
      +sum = U32.add(U32.mul(digit, from), carry)
      Con{U32.mod(sum, to), didb58.radix_step(tail, from, to, U32.div(sum, to))}

def didb58.decode.go(+s: String, val: Maybe<U32>, +digits: +List<U32>) -> Maybe<&2, +List<U32>>:
  match s val:
    case SNil{} None{}:
      None{}
    case SNil{} Some{digit}:
      Some{Bytes.reverse(didb58.radix_step(digits, 58, 256, digit))}
    case SCon{head, tail} None{}:
      None{}
    case SCon{head, tail} Some{digit}:
      didb58.decode.go(tail, didb58.digit_char(head), didb58.radix_step(digits, 58, 256, digit))

def didb58.decode(+s: String) -> Maybe<&2, +List<U32>>:
  didb58.decode.go(s, Some{0}, Nil{})

def didb58.alphabet() -> String:
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def didb58.char_at(chars: String, index: Nat) -> Char:
  match chars:
    case SNil{}:
      Chr{49}
    case SCon{h, t}:
      match index:
        case 0n:
          h
        case 1n+n:
          didb58.char_at(t, n)

def didb58.encode_text(digits: +List<U32>, acc: String) -> String:
  match digits:
    case Nil{}:
      acc
    case digit <> tail:
      didb58.encode_text(tail, SCon{didb58.char_at(didb58.alphabet(), U32.to_nat(digit)), acc})

def didb58.encode_digits(bytes: +List<U32>, digits: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      didb58.encode_text(digits, SNil{})
    case byte <> tail:
      didb58.encode_digits(tail, didb58.radix_step(digits, 256, 58, byte))

def didb58.leading_zero(+bytes: +List<U32>) -> Bool:
  match bytes:
    case h <> _:
      U32.is_eq(h, 0)
    case Nil{}:
      False{}

def didb58.encode_leading(+bytes: +List<U32>, +head_zero: Bool) -> String:
  match bytes head_zero:
    case h <> t True{}:
      "1" ++ didb58.encode_leading(t, didb58.leading_zero(t))
    case _ _:
      didb58.encode_digits(bytes, Nil{})

def didb58.encode(+bytes: +List<U32>) -> String:
  didb58.encode_leading(bytes, didb58.leading_zero(bytes))

def brc202.did_body_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadDidKey{})

def brc202.did_rest_pick(ok: Bool, +bs: +List<U32>, +body: String) -> String:
  match ok:
    case True{}:
      brc202.did_body_pick(String.eq(didb58.encode(bs), body))
    case False{}:
      reject(BadDidKey{})

def brc202.did_bytes_pick(+bs: +List<U32>, +body: String) -> String:
  match bs:
    case Con{231, Con{1, +rest}}:
      brc202.did_rest_pick(andb(Nat.is_eq(List.length(&2, U32, rest), 33n), Common.sec_compressed_ok(rest)), bs, body)
    case _:
      reject(BadDidKey{})

def brc202.did_decode_pick(dec: Maybe<&2, +List<U32>>, +body: String) -> String:
  match dec:
    case None{}:
      reject(BadDidKey{})
    case Some{+bs}:
      brc202.did_bytes_pick(bs, body)

def brc202.did_prefix_pick(ok: Bool, +rest: String) -> String:
  match ok:
    case True{}:
      brc202.did_decode_pick(didb58.decode(rest), rest)
    case False{}:
      reject(BadDidKey{})

def brc202_did_key_decision(+did: String) -> String:
  # BRC-202 section 2: `did:key:` + `z` + base58btc(e7 01 || P), decoded
  # canonically with P validated on secp256k1 (see section header above).
  brc202.did_prefix_pick(String.eq(str_take(9n, did), "did:key:z"), str_drop(9n, did))

# ==============================================================================
# BRC-247: identity-key issuer attestation (structural)
#
# MAP protocol constant `1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5`; MAP keys MUST
# NOT repeat (work bound 64 keys, a caller work limit, not a protocol
# opinion); the SIGMA tape must carry algorithm exactly `BRC77` (the BSM
# MAY-accept path requires address derivation - a port - and is not accepted
# at this boundary); the address field is bounded as 1..64 printable ASCII
# (no base58check decoding); the signature is 1..1024 decoded lowercase-hex
# bytes; `vin` is a canonical decimal index (the BRC-247 prohibition of
# `-1` is enforced by construction - a minus sign is not a digit); for a
# BRC-162 stamp output, the MAP `deploy` value must equal the caller-supplied
# SHA-256 of output 0's locking script (the hash itself is a port).
# ==============================================================================

def brc247.issuer_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadPublicKey{})

def brc247.vin_pick(ok: Bool, +issuer_hex: String) -> String:
  match ok:
    case True{}:
      brc247.issuer_pick(identity_key_hex_ok(issuer_hex))
    case False{}:
      reject(BadStamp{})

def brc247.sig_pick(sg: U32, +vin: String, +issuer_hex: String) -> String:
  match sg:
    case 0:
      reject(BadStamp{})
    case 1:
      brc247.vin_pick(decimal_int_ok(vin), issuer_hex)
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadStamp{})

def brc247.address_pick(ok: Bool, +signature_hex: String, +vin: String, +issuer_hex: String) -> String:
  match ok:
    case True{}:
      brc247.sig_pick(signature_hex_state(signature_hex), vin, issuer_hex)
    case False{}:
      reject(BadStamp{})

def brc247.algorithm_pick(ok: Bool, +address: String, +signature_hex: String, +vin: String, +issuer_hex: String) -> String:
  match ok:
    case True{}:
      brc247.address_pick(andb(printable_ok(address), andb(str_at_least(1n, address), str_len_check_le(64, address))), signature_hex, vin, issuer_hex)
    case False{}:
      reject(BadStamp{})

def brc247.map_pick(ok: Bool, +algorithm: String, +address: String, +signature_hex: String, +vin: String, +issuer_hex: String) -> String:
  match ok:
    case True{}:
      brc247.algorithm_pick(String.eq(algorithm, "BRC77"), address, signature_hex, vin, issuer_hex)
    case False{}:
      reject(BadStamp{})

def brc247_stamp_decision(+map_protocol: String, +algorithm: String, +address: String, +signature_hex: String, +vin: String, +issuer_hex: String) -> String:
  # The order mirrors the tape: MAP protocol constant -> SIGMA algorithm ->
  # address -> signature -> vin -> issuer key.
  brc247.map_pick(String.eq(map_protocol, "1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5"), algorithm, address, signature_hex, vin, issuer_hex)

def brc247.deploy_eq(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadDeployHash{})

def brc247.deploy_output_shape(ok: Bool, +deploy_hash_hex: String, +output0_sha256_hex: String) -> String:
  match ok:
    case True{}:
      brc247.deploy_eq(String.eq(deploy_hash_hex, output0_sha256_hex))
    case False{}:
      reject(BadDeployHash{})

def brc247.deploy_shape(ok: Bool, +deploy_hash_hex: String, +output0_sha256_hex: String) -> String:
  match ok:
    case True{}:
      brc247.deploy_output_shape(hex64_ok(output0_sha256_hex), deploy_hash_hex, output0_sha256_hex)
    case False{}:
      reject(BadDeployHash{})

def brc247.deploy_stamp(+got: String, +deploy_hash_hex: String, +output0_sha256_hex: String) -> String:
  match got:
    case "accepted":
      brc247.deploy_shape(hex64_ok(deploy_hash_hex), deploy_hash_hex, output0_sha256_hex)
    case _:
      got

def brc247_deploy_stamp_decision(+map_protocol: String, +algorithm: String, +address: String, +signature_hex: String, +vin: String, +issuer_hex: String, +deploy_hash_hex: String, +output0_sha256_hex: String) -> String:
  # BRC-162 stamp: the MAP tape is mandatory and carries `deploy <sha256(output 0)>`.
  # The tape checks are shared with brc247_stamp_decision; then deploy hash
  # (64 lowercase hex) == caller-supplied SHA-256 of output 0's locking script.
  brc247.deploy_stamp(brc247_stamp_decision(map_protocol, algorithm, address, signature_hex, vin, issuer_hex), deploy_hash_hex, output0_sha256_hex)


type MapProbe is Data:
  MapProbe{count: Nat, dup: Bool, over: Bool}

def string_list_copy(+xs: +List<String>) -> +List<String>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> +t:
      Con{h, string_list_copy(t)}

def map_keys.contains.go(+k: String, +acc: +List<String>, acc_dup: Bool) -> Bool:
  match acc:
    case Nil{}:
      acc_dup
    case +h <> +t:
      map_keys.contains.go(k, t, or_bool(acc_dup, String.eq(k, h)))

def map_keys.go(+xs: +List<String>, +acc: +List<String>, +count: Nat, dup: Bool, over: Bool) -> MapProbe:
  match xs:
    case Nil{}:
      MapProbe{count, dup, over}
    case +h <> +t:
      +d2 = or_bool(dup, map_keys.contains.go(h, string_list_copy(acc), False{}))
      +next = count_up(count)
      +o2 = or_bool(over, nat_gt(next, 64n))
      map_keys.go(t, Con{h, acc}, next, d2, o2)

def brc247.map_dup(dup: Bool) -> String:
  match dup:
    case True{}:
      reject(BadMapKeys{})
    case False{}:
      "accepted"

def brc247.map_final(over: Bool, dup: Bool) -> String:
  match over:
    case True{}:
      reject(ResourceLimitExceeded{})
    case False{}:
      brc247.map_dup(dup)

def brc247.map_dup2(p: MapProbe) -> String:
  match p:
    case MapProbe{count, dup, over}:
      brc247.map_final(over, dup)

def brc247_map_keys_decision(+keys: +List<String>) -> String:
  # MAP keys MUST NOT repeat (and a script MUST NOT carry two issuer tapes -
  # the two-stamp-output rule is transaction-level, a port/ledger concern).
  # Work bound: at most 64 keys.
  brc247.map_dup2(map_keys.go(keys, Nil{}, 0n, False{}, False{}))

def brc247_map_keys_ok(+keys: +List<String>) -> Bool:
  String.eq(brc247_map_keys_decision(keys), "accepted")

# ==============================================================================
# BRC-248: offline issuer identity packages (v2)
#
# v MUST be "2" (v:1 packages are not accepted by this boundary); identityKey
# 66 lowercase hex compressed; at most 8 certificates (caller-attested count;
# the adapter MUST count the actual array); at most 2 images (checked);
# serialized package <= 163,840 bytes (caller-attested length; serialization
# is a host concern); per image: contentType exactly one of
# image/webp | image/png | image/jpeg, 1..65,536 decoded bytes, the
# caller-computed SHA-256 of the bytes equal to the caller-extracted UHRP
# hash from the certificate field's URL (the hashing itself is a port; the
# equality check is here). The certificate label-name rule (section 2:
# 1..80 chars, no control characters, no leading/trailing whitespace) is
# checked by brc248_label_ok for the adapter's per-certificate label pick.
# ==============================================================================

type ImageEntry is Data:
  ImageEntry{content_type: String, bytes: +List<U32>, sha256_hex: String, uhrp_hash_hex: String}

def image_bytes_state4(nonempty: Bool) -> U32:
  match nonempty:
    case True{}:
      1
    case False{}:
      2

def image_bytes_state3(over: Bool, count: U32) -> U32:
  match over:
    case True{}:
      2
    case False{}:
      image_bytes_state4(U32.is_le(1, count))

def image_bytes_state2(c: ProbeCount) -> U32:
  match c:
    case ProbeCount{+count, over}:
      image_bytes_state3(over, count)

def image_bytes_state(+bs: +List<U32>) -> U32:
  # 1 = 1..65536 bytes ok, 2 = empty or over 65,536
  image_bytes_state2(u32_count.go(bs, Step{65536, 0, False{}}))

def brc248.image_hash_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadImageHash{})


def brc248.image_bytes_pick(st: U32, +sha256_hex: String, +uhrp_hash_hex: String) -> String:
  match st:
    case 1:
      brc248.image_hash_pick(andb(hex64_ok(sha256_hex), andb(hex64_ok(uhrp_hash_hex), String.eq(sha256_hex, uhrp_hash_hex))))
    case _:
      reject(BadImageBytes{})

def brc248.image_type_pick(ok: Bool, +bytes: +List<U32>, +sha256_hex: String, +uhrp_hash_hex: String) -> String:
  match ok:
    case True{}:
      brc248.image_bytes_pick(image_bytes_state(bytes), sha256_hex, uhrp_hash_hex)
    case False{}:
      reject(BadImageType{})

def brc248_image_decision(+content_type: String, +bytes: +List<U32>, +sha256_hex: String, +uhrp_hash_hex: String) -> String:
  # BRC-248 section 3: contentType MUST be image/webp, image/png or image/jpeg;
  # 1..65,536 bytes; bytes decode to the UHRP URL's SHA-256.
  +ct_ok = or_bool(String.eq(content_type, "image/webp"), or_bool(String.eq(content_type, "image/png"), String.eq(content_type, "image/jpeg")))
  brc248.image_type_pick(ct_ok, bytes, sha256_hex, uhrp_hash_hex)

def brc248.images_second(+got: String, +t2: +List<ImageEntry>) -> String:
  match got:
    case "accepted":
      match t2:
        case Nil{}:
          "accepted"
        case _:
          reject(BadPackage{})
    case _:
      got

def brc248.images_first(+got: String, +t: +List<ImageEntry>) -> String:
  match got:
    case "accepted":
      match t:
        case Nil{}:
          "accepted"
        case +h <> +t2:
          match h:
            case ImageEntry{+content_type, +bytes, +sha256_hex, +uhrp_hash_hex}:
              brc248.images_second(brc248_image_decision(content_type, bytes, sha256_hex, uhrp_hash_hex), t2)
    case _:
      got

def brc248_images_decision(+images: +List<ImageEntry>) -> String:
  # at most 2 image entries (BRC-248 section 1); each is validated in turn
  match images:
    case Nil{}:
      "accepted"
    case +h <> +t:
      match h:
        case ImageEntry{+content_type, +bytes, +sha256_hex, +uhrp_hash_hex}:
          brc248.images_first(brc248_image_decision(content_type, bytes, sha256_hex, uhrp_hash_hex), t)

def brc248.pkg_size_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadPackage{})

def brc248.pkg_images_pick(ok: Bool, +serialized_len: U32) -> String:
  match ok:
    case True{}:
      brc248.pkg_size_pick(U32.is_le(serialized_len, 163840))
    case False{}:
      reject(BadPackage{})

def brc248.pkg_certs_pick(ok: Bool, +image_count: U32, +serialized_len: U32) -> String:
  match ok:
    case True{}:
      brc248.pkg_images_pick(U32.is_le(image_count, 2), serialized_len)
    case False{}:
      reject(BadPackage{})

def brc248.pkg_key_pick(ok: Bool, +cert_count: U32, +image_count: U32, +serialized_len: U32) -> String:
  match ok:
    case True{}:
      brc248.pkg_certs_pick(U32.is_le(cert_count, 8), image_count, serialized_len)
    case False{}:
      reject(BadPublicKey{})

def brc248.pkg_v_pick(ok: Bool, +identity_key: String, +cert_count: U32, +image_count: U32, +serialized_len: U32) -> String:
  match ok:
    case True{}:
      brc248.pkg_key_pick(identity_key_hex_ok(identity_key), cert_count, image_count, serialized_len)
    case False{}:
      reject(BadPackage{})

def brc248_package_decision(+v: String, +identity_key: String, +cert_count: U32, +image_count: U32, +serialized_len: U32) -> String:
  # BRC-248 section 1: v MUST be 2; identityKey is the only required member;
  # at most 8 certificates and 2 images; serialized package <= 163,840 bytes
  # (caller-attested; serialization is a host concern).
  brc248.pkg_v_pick(String.eq(v, "2"), identity_key, cert_count, image_count, serialized_len)

type LabelProbe is Data:
  LabelProbe{bad: Bool, started: Bool, last_ws: Bool, count: Nat}

def label_ws_ok(+c: U32) -> Bool:
  # JSON whitespace only: space, tab, CR, LF
  andb(notb(U32.is_eq(c, 32)), andb(notb(U32.is_eq(c, 9)), andb(notb(U32.is_eq(c, 13)), notb(U32.is_eq(c, 10)))))

def label_ctrl_ok(+c: U32) -> Bool:
  andb(notb(code_in(c, 0, 31)), notb(U32.is_eq(c, 127)))

def label_probe.go(+s: String, +bad: Bool, +started: Bool, +last_ws: Bool, +count: Nat) -> LabelProbe:
  match s:
    case SNil{}:
      LabelProbe{bad, started, last_ws, count}
    case SCon{Chr{c}, rest}:
      +ctrl = label_ctrl_ok(c)
      +ws = notb(label_ws_ok(c))
      +first_ws = andb(notb(started), notb(label_ws_ok(c)))
      +bad2 = or_bool(bad, or_bool(notb(ctrl), first_ws))
      label_probe.go(rest, bad2, True{}, ws, count_up(count))

def label_len_ok(+count: Nat) -> Bool:
  # 1..80 characters: count >= 1 and count-1 <= 79
  match count:
    case 0n:
      False{}
    case 1n+p:
      count_ok(p, 79n, True{})

def label_probe.final(p: LabelProbe) -> Bool:
  match p:
    case LabelProbe{bad, started, last_ws, count}:
      andb(notb(bad), andb(started, andb(notb(last_ws), label_len_ok(count))))

def brc248_label_ok(+s: String) -> Bool:
  # BRC-248 section 2 (name rule): 1..80 chars, no control characters,
  # no leading or trailing whitespace
  label_probe.final(label_probe.go(s, False{}, False{}, False{}, 0n))

def brc248.label_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadLabel{})

def brc248_label_decision(+s: String) -> String:
  brc248.label_pick(brc248_label_ok(s))

# ==============================================================================
# Real BRC-52 Certificate Verification & SHA-256 Content/Script Binding
# (bsv-plan-proto-identity-markets-real)
# ==============================================================================

def verify_discovery_certificate.go(v: CertsReal.SigValidity) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match v:
    case CertsReal.SigValid{}: Done{Unit{}}
    case CertsReal.SigInvalid{}: Fail{Common.Invalid{"discovery certificate signature verification failed"}}

def verify_discovery_certificate(+cert: CertsReal.Certificate) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_discovery_certificate.go(CertsReal.verify_certificate_signature(cert))

def verify_sha256_binding.eq(eq: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match eq:
    case True{}: Done{Unit{}}
    case False{}: Fail{Common.Invalid{"SHA-256 content hash mismatch"}}

def verify_sha256_binding.gate(ok: Bool, +payload: +List<U32>, +expected_hash32: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid payload bytes or expected 32-byte hash"}}
    case True{}: verify_sha256_binding.eq(Common.bytes_eq(Hash.sha256(payload), expected_hash32))

def verify_image_sha256(+image_bytes: +List<U32>, +expected_hash32: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_sha256_binding.gate(Common.bytes_ok(image_bytes) && Common.hash32_ok(expected_hash32), image_bytes, expected_hash32)

def verify_output_script_sha256(+script_bytes: +List<U32>, +expected_hash32: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_sha256_binding.gate(Common.bytes_ok(script_bytes) && Common.hash32_ok(expected_hash32), script_bytes, expected_hash32)

# ==============================================================================
# Host ports (domain/DID retrieval, revocation, icon fetch, BAP profile chain
# remain external; certificate signature & SHA-256 binding are wired above)
# ==============================================================================

type IdentityDiscoveryPortAvailability is Data:
  IdentityDiscoveryUnavailable{}
  IdentityDiscoveryAvailable{}

def domain_manifest_fetch_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryUnavailable{}

def certificate_signature_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryAvailable{}

def revocation_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryUnavailable{}

def did_decode_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryUnavailable{}

def image_sha256_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryAvailable{}

def output_script_sha256_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryAvailable{}

def icon_image_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryUnavailable{}

def bap_profile_availability() -> IdentityDiscoveryPortAvailability:
  IdentityDiscoveryUnavailable{}

def identity_discovery_port_str(+p: IdentityDiscoveryPortAvailability) -> String:
  match p:
    case IdentityDiscoveryUnavailable{}:
      "unavailable"
    case IdentityDiscoveryAvailable{}:
      "available"
