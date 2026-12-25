import Base
import ../primitives/hash.bend as Hash
import ../crypto/scalar256.bend as Scalar256

# ==============================================================================
# HD key-profile boundaries (bsv-plan-cat-hd)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/key-derivation/0032.md   BRC-32 (BIP32 Key Derivation Scheme)
#   ReferenceRepos/BRCs/key-derivation/0075.md   BRC-75 (Mnemonic For Master Private Key)
#   ReferenceRepos/ts-stack/packages/sdk/src/compat/HD.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/compat/Mnemonic.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/compat/bip-39-wordlist-en.ts
#
# WHAT THIS MODULE IS
#   The named, typed boundary for the two master-key/HD profiles and their
#   *request* records:
#
#     1. BRC-32 / BIP32 extended-key fields (78-byte serialization):
#        version (xprv 0x0488ADE4 / xpub 0x0488B21E only — no SLIP-132 or
#        ypub/zpub variants), depth (0..255), parent fingerprint (exactly
#        4 bytes), child index (any U32; the hardened bit is bit 31),
#        chain code (exactly 32 bytes), key data (exactly 33 bytes:
#        0x00 || 32-byte scalar in [1, n-1] for xprv, or a 33-byte
#        compressed SEC key for xpub). Root metadata: depth == 0 requires
#        child index == 0 and an all-zero fingerprint.
#        Base58Check framing is a HOST concern (no base58 in-tree); the
#        binary 78-byte record is the typed boundary here (see GAP G2).
#        Component bounds: derivation-path components are decimal digit
#        strings with an optional trailing apostrophe; each index is
#        <= 2147483647 (0x7fffffff); the hardened bit is applied by the
#        apostrophe, never by a component value >= 2^31.
#        Hardened derivation from a public node is refused (BIP32:
#        "Cannot do private key derivation without private key").
#
#     2. A derivation request (BRC-32/BIP32 paths):
#        parse_path turns "m", "m/44'/0'/0'/0/0" etc. into typed components
#        with the hardened bit applied (raw child index returned).
#        derivation_request checks the remaining depth budget against the
#        node's depth field and refuses hardened steps against a public
#        node. CHILD DERIVATION IS NOT EXECUTED HERE.
#
#     3. BRC-75 mnemonic / entropy inputs (the pinned BIP39 profile):
#        word counts 12/15/18/21/24; each word must be in the pinned
#        English wordlist (embedded verbatim from the reference corpus);
#        the mnemonic checksum is verified against the entropy's SHA-256.
#        Entropy inputs: exactly 16/20/24/28/32 bytes (128..256 bits,
#        multiple of 32 bits). The recovered entropy is exposed as a typed
#        record. THE MASTER KEY IS NOT DERIVED HERE.
#
#   BIP32 MASTER DERIVATION AND THE BRC-75 MASTER-KEY SCHEME ARE
#   STRUCTURALLY DISTINCT AND NEVER CONVERTIBLE IN THIS MODULE:
#     Bip32MasterDerivation{}  — HMAC-SHA512("Bitcoin seed", seed); IL is
#                                the scalar (mod n), IR the chain code.
#                                That KDF is a backend bead, not this
#                                module.
#     Brc75MasterKey{}         — BRC-75: private key = SHA-256(seed),
#                                where seed = PBKDF2(mnemonic, "mnemonic" +
#                                passphrase, 2048, 64, SHA512-HMAC). Again
#                                a backend bead.
#   The two types share no constructors; no function maps one to the other.
#
# WHAT THIS MODULE IS NOT
#   * No KDF, no HMAC, no PBKDF2, no SHA-512, no child derivation. The
#     only crypto executed here is SHA-256 of the entropy slice, reused
#     from the in-tree checked hash for the BIP39 checksum.
#   * No base58check codec (absent in-tree; see GAP G2).
#   * No mnemonic normalization (NFKD) and no passphrase transport: the
#     words list is the typed input; normalization is the host's (see
#     AMBIGUITY A6).
#   * No wallet, no storage, no UI, no network.
# ==============================================================================

type HdError is Data:
  BadVersion{}          # not xprv (0x0488ADE4) or xpub (0x0488B21E)
  BadDepth{}            # depth > 255
  BadFingerprintLength{} # parent fingerprint not exactly 4 bytes
  BadRootMetadata{}     # depth == 0 but child index != 0 or fingerprint != 0
  BadChainCode{}        # not exactly 32 bytes
  BadKeyData{}          # not exactly 33 bytes / wrong per-version shape
  BadPrivateKey{}       # private scalar not in [1, n-1]
  BadPathShape{}        # not "m" or "m/..."; empty component; trailing slash
  BadPathComponent{}    # component not digits[']? or index > 2147483647
  BadPathDepth{}        # node depth + path segments > 255
  HardenedFromPublic{}  # hardened component against a public (xpub) node
  WrongWordCount{}      # not one of 12/15/18/21/24 words
  UnknownWord{}         # a word not in the pinned English wordlist
  BadChecksum{}         # mnemonic checksum does not match
  BadEntropy{}          # not 16/20/24/28/32 bytes (or not a multiple of 4)
  MissingDependency{}

type ExtendedKey is Data:
  ExtendedKey{version: U32, depth: U32, parent_fingerprint: +List<U32>, child_index: U32, chain_code: +List<U32>, key_data: +List<U32>}

type DerivationStep is Data:
  DerivationStep{index: U32}

type PathComponent is Data:
  PathComponent{index: U32, hardened: Bool}

type DerivationPath is Data:
  DerivationPath{components: +List<PathComponent>}

# The two master-key schemes. Marker types; no conversions exist.
type Bip32MasterDerivation is Data:
  Bip32MasterDerivation{}

type Brc75MasterKey is Data:
  Brc75MasterKey{}

# The validated BRC-75 outcome: the recovered entropy bytes (the KDF input,
# never the derived key).
type MnemonicInput is Data:
  MnemonicInput{entropy: +List<U32>}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def list_len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def list_len_pc(+xs: +List<PathComponent>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      (1n + list_len_pc(t) : Nat)

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def all_zero(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +x <> t:
      U32.is_eq(x, 0) && all_zero(t)

def chars_eq(+c1: Char, +c2: Char) -> Bool:
  match c1 c2:
    case Chr{x} Chr{y}:
      U32.is_eq(x, y)

def string_eq.go(+a: String, +b: String, +eq: Bool) -> Bool:
  match a b:
    case SNil{} SNil{}:
      eq
    case SNil{} _:
      False{}
    case _ SNil{}:
      False{}
    case SCon{c1, t1} SCon{c2, t2}:
      string_eq.go(t1, t2, eq && chars_eq(c1, c2))

def string_eq(+a: String, +b: String) -> Bool:
  string_eq.go(a, b, True{})

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> codepoints(t)

def count_strings(+xs: +List<String>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      (1n + count_strings(t) : Nat)

def sec_prefix_ok(+sec: +List<U32>) -> Bool:
  match sec:
    case +p <> _:
      U32.is_eq(p, 2) || U32.is_eq(p, 3)
    case Nil{}:
      False{}

def private_scalar_in_range.go(m: Maybe<Scalar256.Scalar256>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{_}:
      True{}

def private_scalar_in_range(+bs: +List<U32>) -> Bool:
  # BIP32 private-key rule: the scalar must be in [1, n-1].
  private_scalar_in_range.go(Scalar256.secret_from_bytes(bs))

def drop_first(+xs: +List<U32>, +n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case _ <> t:
      match n:
        case 0n:
          xs
        case 1n+p:
          drop_first(t, p)

def take_first(+xs: +List<U32>, +n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match n:
        case 0n:
          Nil{}
        case 1n+p:
          Con{h, take_first(t, p)}

def take_last.go(+take_all: Bool, +xs: +List<U32>, +n: Nat) -> +List<U32>:
  match take_all:
    case True{}:
      xs
    case False{}:
      drop_first(xs, (list_len(xs) - n : Nat))

def take_last(+xs: +List<U32>, +n: Nat) -> +List<U32>:
  take_last.go(Nat.is_le(list_len(xs), n), xs, n)

# ==============================================================================
# 1. Extended-key records (BRC-32/BIP32)
# ==============================================================================

def version_xprv() -> U32:
  76066276

def version_xpub() -> U32:
  76067358

def is_xprv(+v: U32) -> Bool:
  U32.is_eq(v, version_xprv())

def is_xpub(+v: U32) -> Bool:
  U32.is_eq(v, version_xpub())

def version_ok(+v: U32) -> Bool:
  is_xprv(v) || is_xpub(v)

def key_data_private_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case +zero <> scalar:
      U32.is_eq(zero, 0) && private_scalar_in_range(scalar)
    case Nil{}:
      False{}

def key_data_public_ok(+bs: +List<U32>) -> Bool:
  exactly(33n, bs) && sec_prefix_ok(bs)

def key_data_gate.priv(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadPrivateKey{}}

def key_data_gate.pub(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadKeyData{}}

def key_data_gate.final(+g: Result<&2, &2, HdError, Unit>, +bs: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match g:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{bs}

def key_data_gate.go(+xprv: Bool, +exact33: Bool, +priv_key_ok: Bool, +pub_key_ok: Bool, +bs: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match xprv:
    case True{}:
      key_data_gate.final(key_data_gate.priv(exact33 && priv_key_ok), bs)
    case False{}:
      key_data_gate.final(key_data_gate.pub(pub_key_ok), bs)

def fingerprint_gate.go(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadFingerprintLength{}}

def chain_gate.go(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadChainCode{}}

def version_gate.go(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadVersion{}}

def depth_gate.go(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadDepth{}}

def root_metadata_gate.go(+ok: Bool) -> Result<&2, &2, HdError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadRootMetadata{}}

def extended_key.go(+v: Result<&2, &2, HdError, Unit>, +d: Result<&2, &2, HdError, Unit>, +f: Result<&2, &2, HdError, Unit>, +c: Result<&2, &2, HdError, Unit>, +key_result: Result<&2, &2, HdError, +List<U32>>, +version: U32, +depth: U32, +parent_fingerprint: +List<U32>, +child_index: U32, +chain_code: +List<U32>, +key_data: +List<U32>) -> Result<&2, &2, HdError, ExtendedKey>:
  match v:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match d:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match f:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match c:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  match key_result:
                    case Fail{e}:
                      Fail{e}
                    case Done{_}:
                      Done{ExtendedKey{version, depth, parent_fingerprint, child_index, chain_code, key_data}}

def extended_key.final(+done: Result<&2, &2, HdError, ExtendedKey>, +metadata_ok: Result<&2, &2, HdError, Unit>) -> Result<&2, &2, HdError, ExtendedKey>:
  match done:
    case Fail{e}:
      Fail{e}
    case Done{k}:
      match metadata_ok:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          Done{k}

def extended_key(+version: U32, +depth: U32, +parent_fingerprint: +List<U32>, +child_index: U32, +chain_code: +List<U32>, +key_data: +List<U32>) -> Result<&2, &2, HdError, ExtendedKey>:
  +version_okb = version_ok(version)
  +depth_ok = U32.is_le(depth, 255)
  +fingerprint_ok = exactly(4n, parent_fingerprint)
  +chain_ok = exactly(32n, chain_code)
  extended_key.final(extended_key.go(version_gate.go(version_okb), depth_gate.go(depth_ok), fingerprint_gate.go(fingerprint_ok), chain_gate.go(chain_ok), key_data_gate.go(is_xprv(version), exactly(33n, key_data), key_data_private_ok(key_data), key_data_public_ok(key_data), key_data), version, depth, parent_fingerprint, child_index, chain_code, key_data), root_metadata_gate.go(notb(U32.is_eq(depth, 0)) || (U32.is_eq(child_index, 0) && all_zero(parent_fingerprint))))

# ==============================================================================
# 2. Derivation paths and requests
# ==============================================================================

def raw_component_index(+hardened: Bool, +index: U32) -> U32:
  match hardened:
    case True{}:
      U32.add(index, 2147483648)
    case False{}:
      index

def derivation_steps(+components: +List<PathComponent>) -> +List<DerivationStep>:
  match components:
    case Nil{}:
      Nil{}
    case +h <> t:
      match h:
        case PathComponent{index, hardened}:
          Con{DerivationStep{raw_component_index(hardened, index)}, derivation_steps(t)}

def any_hardened(+components: +List<PathComponent>, +found: Bool) -> Bool:
  match components:
    case Nil{}:
      found
    case +h <> t:
      match h:
        case PathComponent{+index, hardened}:
          any_hardened(t, found || hardened)

def remaining_depth_ok.go(+small: Bool, +depth: U32, +count: Nat) -> Bool:
  match small:
    case True{}:
      U32.is_le(depth, U32.sub(255, U32.from_nat(count)))
    case False{}:
      False{}

def remaining_depth_ok(+depth: U32, +count: Nat) -> Bool:
  remaining_depth_ok.go(Nat.is_le(count, 255n), depth, count)

def components_in_range(+components: +List<PathComponent>) -> Bool:
  match components:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case PathComponent{index, _}:
          U32.is_lt(index, 2147483648) && components_in_range(t)

def derivation_request.go(+version_valid: Bool, +depth_ok: Bool, +hardened_from_public: Bool, +range_ok: Bool, +steps: +List<DerivationStep>) -> Result<&2, &2, HdError, +List<DerivationStep>>:
  match version_valid:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match depth_ok:
        case False{}:
          Fail{BadPathDepth{}}
        case True{}:
          match hardened_from_public:
            case True{}:
              Fail{HardenedFromPublic{}}
            case False{}:
              match range_ok:
                case False{}:
                  Fail{BadPathComponent{}}
                case True{}:
                  Done{steps}

def derivation_request(+key: ExtendedKey, +path: DerivationPath) -> Result<&2, &2, HdError, +List<DerivationStep>>:
  match key:
    case ExtendedKey{version, depth, +parent_fingerprint, +child_index, +chain_code, +key_data}:
      match path:
        case DerivationPath{components}:
          +count = list_len_pc(components)
          +hardened = any_hardened(components, False{})
          derivation_request.go(version_ok(version), remaining_depth_ok(depth, count), hardened && is_xpub(version), components_in_range(components), derivation_steps(components))

def digit_value(+b: U32) -> U32:
  U32.sub(b, 48)

def is_digit(+b: U32) -> Bool:
  U32.is_le(b, 57) && U32.is_ge(b, 48)

def is_apostrophe(+b: U32) -> Bool:
  U32.is_eq(b, 39)

# BRC-32 decimal components occupy the low 31 bits. Compare the prefix
# and ASCII digit before arithmetic, including the final digit at the limit.
def digit_fits(+acc: U32, +d: U32) -> Bool:
  is_digit(d) && (U32.is_lt(acc, 214748364) || (U32.is_eq(acc, 214748364) && U32.is_le(d, 55)))

def digit_step(fits: Bool, acc: U32, d: U32) -> U32:
  match fits:
    case False{}:
      0
    case True{}:
      U32.add(U32.mul(acc, 10), digit_value(d))

def digits_fold(+xs: +List<U32>, +acc: U32, ok: Bool) -> (U32 & Bool):
  match xs ok:
    case _ False{}:
      (0, False{})
    case Nil{} True{}:
      (acc, True{})
    case +d <> t True{}:
      +fits = digit_fits(acc, d)
      digits_fold(t, digit_step(fits, acc, d), fits)

# build_components is reached only after component_ok on all tokens.
def digits_value.fold(pair: (U32 & Bool)) -> U32:
  match pair:
    case (value, _):
      value

def digits_value(+xs: +List<U32>) -> U32:
  digits_value.fold(digits_fold(xs, 0, True{}))

def strip_last.go(+is_ap: Bool, +x: U32) -> +List<U32>:
  match is_ap:
    case True{}:
      Nil{}
    case False{}:
      Con{x, Nil{}}

def strip_trailing_apostrophe(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +x <> Nil{}:
      strip_last.go(is_apostrophe(x), x)
    case +x <> t:
      Con{x, strip_trailing_apostrophe(t)}

def ends_with_apostrophe(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +x <> Nil{}:
      is_apostrophe(x)
    case _ <> t:
      ends_with_apostrophe(t)

def component_ok.go(+r: Result<&2, &2, HdError, PathComponent>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def component_ok.fold(pair: (U32 & Bool), +digits: +List<U32>) -> Bool:
  match pair:
    case (_, ok):
      ok && Nat.is_le(1n, list_len(digits))

def component_ok(+tok: String) -> Bool:
  +xs = codepoints(tok)
  +digits = strip_trailing_apostrophe(xs)
  component_ok.fold(digits_fold(digits, 0, True{}), digits)

def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      (1n + string_len(t) : Nat)

def empty_string(+s: String) -> Bool:
  Nat.is_eq(0n, string_len(s))

def path_errors.go(+tokens: +List<String>, +shape_bad: Bool, +component_bad: Bool) -> (Bool & Bool):
  match tokens:
    case Nil{}:
      (shape_bad, component_bad)
    case +h <> t:
      path_errors.go(t, shape_bad || empty_string(h), component_bad || notb(component_ok(h)))

def build_components(+tokens: +List<String>) -> +List<PathComponent>:
  match tokens:
    case Nil{}:
      Nil{}
    case +h <> t:
      +xs = codepoints(h)
      Con{PathComponent{digits_value(strip_trailing_apostrophe(xs)), ends_with_apostrophe(xs)}, build_components(t)}

def split_first(+s: String, +cur: String) -> +List<String>:
  match s:
    case SNil{}:
      Con{cur, Nil{}}
    case SCon{Chr{47}, tail}:
      Con{cur, split_first(tail, SNil{})}
    case SCon{c, tail}:
      split_first(tail, cur ++ SCon{c, SNil{}})

def starts_with_m(+raw: String) -> Bool:
  match raw:
    case SCon{Chr{109}, rest}:
      match rest:
        case SNil{}:
          True{}
        case SCon{Chr{47}, _}:
          True{}
        case _:
          False{}
    case _:
      False{}

def drop_m_prefix(+raw: String) -> String:
  match raw:
    case SCon{Chr{109}, rest}:
      rest
    case _:
      raw

def leading_slash(+s: String) -> Bool:
  match s:
    case SCon{Chr{47}, _}:
      True{}
    case _:
      False{}

def drop_leading_slash(+s: String) -> String:
  match s:
    case SCon{Chr{47}, rest}:
      rest
    case _:
      s

def parse_path.components.go(pair: (Bool & Bool), +tokens: +List<String>) -> Result<&2, &2, HdError, DerivationPath>:
  match pair:
    case (shape_bad, component_bad):
      match shape_bad:
        case True{}:
          Fail{BadPathShape{}}
        case False{}:
          match component_bad:
            case True{}:
              Fail{BadPathComponent{}}
            case False{}:
              Done{DerivationPath{build_components(tokens)}}

def parse_path.components(+tokens: +List<String>) -> Result<&2, &2, HdError, DerivationPath>:
  parse_path.components.go(path_errors.go(tokens, False{}, False{}), tokens)

def parse_path.go2(+slash_ok: Bool, +rest: String) -> Result<&2, &2, HdError, DerivationPath>:
  match slash_ok:
    case True{}:
      parse_path.components(split_first(drop_leading_slash(rest), SNil{}))
    case False{}:
      Fail{BadPathShape{}}

def parse_path.go3(+rest: String) -> Result<&2, &2, HdError, DerivationPath>:
  parse_path.go2(leading_slash(rest), rest)

def parse_path.go4(+rest: String) -> Result<&2, &2, HdError, DerivationPath>:
  match rest:
    case SNil{}:
      Done{DerivationPath{Nil{}}}
    case _:
      parse_path.go3(rest)

def parse_path.go(+starts_m: Bool, +raw: String) -> Result<&2, &2, HdError, DerivationPath>:
  match starts_m:
    case False{}:
      Fail{BadPathShape{}}
    case True{}:
      parse_path.go4(drop_m_prefix(raw))

def parse_path(+raw: String) -> Result<&2, &2, HdError, DerivationPath>:
  parse_path.go(starts_with_m(raw), raw)


# ==============================================================================
# 3. BRC-75 mnemonic and entropy inputs (pinned BIP39 English profile)
# ==============================================================================

# Balanced 32 x 64-word chunks to keep JS/ESM AST nesting shallow for V8 (bsv-emxv).
def wordlist_cat(a: +List<String>, b: +List<String>) -> +List<String>:
  List.append(&2, String, a, b)

def wordlist_c00() -> +List<String>:
  [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among"
  ]

def wordlist_c01() -> +List<String>:
  [
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
    "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
    "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado"
  ]

def wordlist_c02() -> +List<String>:
  [
    "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
    "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
    "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
    "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
    "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
    "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood"
  ]

def wordlist_c03() -> +List<String>:
  [
    "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
    "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
    "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
    "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
    "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable"
  ]

def wordlist_c04() -> +List<String>:
  [
    "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
    "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
    "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child"
  ]

def wordlist_c05() -> +List<String>:
  [
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar",
    "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap", "clarify",
    "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff",
    "climb", "clinic", "clip", "clock", "clog", "close", "cloth", "cloud",
    "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine",
    "come", "comfort", "comic", "common", "company", "concert", "conduct", "confirm",
    "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper"
  ]

def wordlist_c06() -> +List<String>:
  [
    "copy", "coral", "core", "corn", "correct", "cost", "cotton", "couch",
    "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream",
    "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch",
    "crush", "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious",
    "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn"
  ]

def wordlist_c07() -> +List<String>:
  [
    "day", "deal", "debate", "debris", "decade", "december", "decide", "decline",
    "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay",
    "deliver", "demand", "demise", "denial", "dentist", "deny", "depart", "depend",
    "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
    "dial", "diamond", "diary", "dice", "diesel", "diet", "differ", "digital",
    "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover",
    "disease", "dish", "dismiss", "disorder", "display", "distance", "divert", "divide"
  ]

def wordlist_c08() -> +List<String>:
  [
    "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft",
    "dragon", "drama", "drastic", "draw", "dream", "dress", "drift", "drill",
    "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb",
    "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager",
    "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight",
    "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator"
  ]

def wordlist_c09() -> +List<String>:
  [
    "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ",
    "empower", "empty", "enable", "enact", "end", "endless", "endorse", "enemy",
    "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode",
    "equal", "equip", "era", "erase", "erode", "erosion", "error", "erupt",
    "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil",
    "evoke", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude",
    "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit"
  ]

def wordlist_c10() -> +List<String>:
  [
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend",
    "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint",
    "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy",
    "fantasy", "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault",
    "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field",
    "figure", "file", "film", "filter", "final", "find", "fine", "finger",
    "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness"
  ]

def wordlist_c11() -> +List<String>:
  [
    "fix", "flag", "flame", "flash", "flat", "flavor", "flee", "flight",
    "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot",
    "force", "forest", "forget", "fork", "fortune", "forum", "forward", "fossil",
    "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend",
    "fringe", "frog", "front", "frost", "frown", "frozen", "fruit", "fuel",
    "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment"
  ]

def wordlist_c12() -> +List<String>:
  [
    "gas", "gasp", "gate", "gather", "gauge", "gaze", "general", "genius",
    "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle",
    "ginger", "giraffe", "girl", "give", "glad", "glance", "glare", "glass",
    "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip",
    "govern", "gown", "grab", "grace", "grain", "grant", "grape", "grass",
    "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group",
    "grow", "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun"
  ]

def wordlist_c13() -> +List<String>:
  [
    "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard",
    "head", "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet",
    "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip",
    "hire", "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow",
    "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble",
    "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt", "husband"
  ]

def wordlist_c14() -> +List<String>:
  [
    "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill",
    "illegal", "illness", "image", "imitate", "immense", "immune", "impact", "impose",
    "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
    "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane",
    "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest",
    "invite", "involve", "iron", "island", "isolate", "issue", "item", "ivory",
    "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel"
  ]

def wordlist_c15() -> +List<String>:
  [
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump",
    "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep", "ketchup",
    "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit",
    "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
    "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law",
    "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn", "leave",
    "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend"
  ]

def wordlist_c16() -> +List<String>:
  [
    "length", "lens", "leopard", "lesson", "letter", "level", "liar", "liberty",
    "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load",
    "loan", "lobster", "local", "lock", "logic", "lonely", "long", "loop",
    "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber",
    "lunar", "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet",
    "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin"
  ]

def wordlist_c17() -> +List<String>:
  [
    "marine", "market", "marriage", "mask", "mass", "master", "match", "material",
    "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure",
    "meat", "mechanic", "medal", "media", "melody", "melt", "member", "memory",
    "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind",
    "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss", "mistake",
    "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment",
    "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning"
  ]

def wordlist_c18() -> +List<String>:
  [
    "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music",
    "must", "mutual", "myself", "mystery", "myth", "naive", "name", "napkin",
    "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative",
    "neglect", "neither", "nephew", "nerve", "nest", "net", "network", "neutral",
    "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice",
    "novel", "now", "nuclear", "number", "nurse", "nut", "oak", "obey"
  ]

def wordlist_c19() -> +List<String>:
  [
    "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
    "october", "odor", "off", "offer", "office", "often", "oil", "okay",
    "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit",
    "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
    "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over",
    "own", "owner", "oxygen", "oyster", "ozone", "pact", "paddle", "page",
    "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper"
  ]

def wordlist_c20() -> +List<String>:
  [
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path",
    "patient", "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut",
    "pear", "peasant", "pelican", "pen", "penalty", "pencil", "people", "pepper",
    "perfect", "permit", "person", "pet", "phone", "photo", "phrase", "physical",
    "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet",
    "plastic", "plate", "play", "please", "pledge", "pluck", "plug", "plunge",
    "poem", "poet", "point", "polar", "pole", "police", "pond", "pony"
  ]

def wordlist_c21() -> +List<String>:
  [
    "pool", "popular", "portion", "position", "possible", "post", "potato", "pottery",
    "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority",
    "prison", "private", "prize", "problem", "process", "produce", "profit", "program",
    "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide",
    "public", "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil",
    "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz"
  ]

def wordlist_c22() -> +List<String>:
  [
    "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio", "rail",
    "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid",
    "rare", "rate", "rather", "raven", "raw", "razor", "ready", "real",
    "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject",
    "relax", "release", "relief", "rely", "remain", "remember", "remind", "remove",
    "render", "renew", "rent", "reopen", "repair", "repeat", "replace", "report",
    "require", "rescue", "resemble", "resist", "resource", "response", "result", "retire"
  ]

def wordlist_c23() -> +List<String>:
  [
    "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid",
    "ring", "riot", "ripple", "risk", "ritual", "rival", "river", "road",
    "roast", "robot", "robust", "rocket", "romance", "roof", "rookie", "room",
    "rose", "rotate", "rough", "round", "route", "royal", "rubber", "rude",
    "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same",
    "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "say"
  ]

def wordlist_c24() -> +List<String>:
  [
    "scale", "scan", "scare", "scatter", "scene", "scheme", "school", "science",
    "scissors", "scorpion", "scout", "scrap", "screen", "script", "scrub", "sea",
    "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence",
    "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft",
    "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine",
    "ship", "shiver", "shock", "shoe", "shoot", "shop", "short", "shoulder",
    "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side"
  ]

def wordlist_c25() -> +List<String>:
  [
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar",
    "simple", "since", "sing", "siren", "sister", "situate", "six", "size",
    "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab",
    "slam", "sleep", "slender", "slice", "slide", "slight", "slim", "slogan",
    "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
    "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
    "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup"
  ]

def wordlist_c26() -> +List<String>:
  [
    "source", "south", "space", "spare", "spatial", "spawn", "speak", "special",
    "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
    "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium",
    "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
    "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting",
    "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject"
  ]

def wordlist_c27() -> +List<String>:
  [
    "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest",
    "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme",
    "sure", "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain",
    "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table",
    "tackle", "tag", "tail", "talent", "talk", "tank", "tape", "target",
    "task", "taste", "tattoo", "taxi", "teach", "team", "tell", "ten",
    "tenant", "tennis", "tent", "term", "test", "text", "thank", "that"
  ]

def wordlist_c28() -> +List<String>:
  [
    "theme", "then", "theory", "there", "they", "thing", "this", "thought",
    "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger",
    "tilt", "timber", "time", "tiny", "tip", "tired", "tissue", "title",
    "toast", "tobacco", "today", "toddler", "toe", "together", "toilet", "token",
    "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth", "top",
    "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
    "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic",
    "train", "transfer", "trap", "trash", "travel", "tray", "treat", "tree"
  ]

def wordlist_c29() -> +List<String>:
  [
    "trend", "trial", "tribe", "trick", "trigger", "trim", "trip", "trophy",
    "trouble", "truck", "true", "truly", "trumpet", "trust", "truth", "try",
    "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
    "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical",
    "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo",
    "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe", "unknown",
    "unlock", "until", "unusual", "unveil", "update", "upgrade", "uphold", "upon",
    "upper", "upset", "urban", "urge", "usage", "use", "used", "useful"
  ]

def wordlist_c30() -> +List<String>:
  [
    "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley",
    "valve", "van", "vanish", "vapor", "various", "vast", "vault", "vehicle",
    "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very",
    "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view",
    "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
    "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote",
    "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut", "want",
    "warfare", "warm", "warrior", "wash", "wasp", "waste", "water", "wave"
  ]

def wordlist_c31() -> +List<String>:
  [
    "way", "wealth", "weapon", "wear", "weasel", "weather", "web", "wedding",
    "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
    "wild", "will", "win", "window", "wine", "wing", "wink", "winner",
    "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman",
    "wonder", "wood", "wool", "word", "work", "world", "worry", "worth",
    "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo"
  ]

def wordlist_g0() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c00(), wordlist_c01()), wordlist_cat(wordlist_c02(), wordlist_c03()))

def wordlist_g1() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c04(), wordlist_c05()), wordlist_cat(wordlist_c06(), wordlist_c07()))

def wordlist_g2() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c08(), wordlist_c09()), wordlist_cat(wordlist_c10(), wordlist_c11()))

def wordlist_g3() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c12(), wordlist_c13()), wordlist_cat(wordlist_c14(), wordlist_c15()))

def wordlist_g4() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c16(), wordlist_c17()), wordlist_cat(wordlist_c18(), wordlist_c19()))

def wordlist_g5() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c20(), wordlist_c21()), wordlist_cat(wordlist_c22(), wordlist_c23()))

def wordlist_g6() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c24(), wordlist_c25()), wordlist_cat(wordlist_c26(), wordlist_c27()))

def wordlist_g7() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_c28(), wordlist_c29()), wordlist_cat(wordlist_c30(), wordlist_c31()))

def wordlist_h0() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_g0(), wordlist_g1()), wordlist_cat(wordlist_g2(), wordlist_g3()))

def wordlist_h1() -> +List<String>:
  wordlist_cat(wordlist_cat(wordlist_g4(), wordlist_g5()), wordlist_cat(wordlist_g6(), wordlist_g7()))

def wordlist() -> +List<String>:
  wordlist_cat(wordlist_h0(), wordlist_h1())

def is_allowed_word_count(+count: Nat) -> Bool:
  match count:
    case 12n:
      True{}
    case 15n:
      True{}
    case 18n:
      True{}
    case 21n:
      True{}
    case 24n:
      True{}
    case _:
      False{}

def pick_found(+found: Maybe<&2, U32>, +eq: Bool, +index: U32) -> Maybe<&2, U32>:
  match found:
    case Some{i}:
      Some{i}
    case None{}:
      match eq:
        case True{}:
          Some{index}
        case False{}:
          None{}

def word_index(+words: +List<String>, +target: String, +index: U32, +found: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match words found:
    case _ Some{i}:
      Some{i}
    case Nil{} None{}:
      None{}
    case +h <> t None{}:
      word_index(t, target, U32.add(index, 1), pick_found(None{}, string_eq(h, target), index))

def word_known.go(+m: Maybe<&2, U32>) -> Bool:
  match m:
    case Some{_}:
      True{}
    case None{}:
      False{}

def word_known(+target: String) -> Bool:
  word_known.go(word_index(wordlist(), target, 0, None{}))

def words_known(+words: +List<String>) -> Bool:
  match words:
    case Nil{}:
      True{}
    case +h <> t:
      word_known(h) && words_known(t)

def force_index(+m: Maybe<&2, U32>) -> U32:
  match m:
    case Some{i}:
      i
    case None{}:
      0

def indices_of(+words: +List<String>) -> +List<U32>:
  match words:
    case Nil{}:
      Nil{}
    case +h <> t:
      Con{force_index(word_index(wordlist(), h, 0, None{})), indices_of(t)}

def collect_indices.go2(+known: Bool, +words: +List<String>) -> Maybe<&2, +List<U32>>:
  match known:
    case True{}:
      Some{indices_of(words)}
    case False{}:
      None{}

def collect_indices.go(+words: +List<String>, +index: Maybe<&2, U32>, +acc: +List<U32>) -> Maybe<&2, +List<U32>>:
  match words index:
    case _ None{}:
      None{}
    case Nil{} Some{i}:
      Some{List.reverse(&2, U32, Con{i, acc})}
    case +h <> t Some{i}:
      collect_indices.go(t, word_index(wordlist(), h, 0, None{}), Con{i, acc})

def collect_indices(+words: +List<String>) -> Maybe<&2, +List<U32>>:
  match words:
    case Nil{}:
      Some{Nil{}}
    case +h <> t:
      collect_indices.go(t, word_index(wordlist(), h, 0, None{}), Nil{})

def bits_of_index(+idx: U32) -> +List<U32>:
  [
    U32.and(U32.shrn(idx, 10n), 1),
    U32.and(U32.shrn(idx, 9n), 1),
    U32.and(U32.shrn(idx, 8n), 1),
    U32.and(U32.shrn(idx, 7n), 1),
    U32.and(U32.shrn(idx, 6n), 1),
    U32.and(U32.shrn(idx, 5n), 1),
    U32.and(U32.shrn(idx, 4n), 1),
    U32.and(U32.shrn(idx, 3n), 1),
    U32.and(U32.shrn(idx, 2n), 1),
    U32.and(U32.shrn(idx, 1n), 1),
    U32.and(idx, 1),
  ]

def concat_bits(+indices: +List<U32>) -> +List<U32>:
  match indices:
    case Nil{}:
      Nil{}
    case +h <> t:
      List.append(&2, U32, bits_of_index(h), concat_bits(t))

def pack8(+b0: U32, +b1: U32, +b2: U32, +b3: U32, +b4: U32, +b5: U32, +b6: U32, +b7: U32) -> U32:
  U32.add(
    U32.add(U32.add(U32.add(
      U32.mul(b0, 128), U32.mul(b1, 64)), U32.mul(b2, 32)), U32.mul(b3, 16)),
    U32.add(U32.add(U32.add(
      U32.mul(b4, 8), U32.mul(b5, 4)), U32.mul(b6, 2)), b7))

def pack_bytes(+bits: +List<U32>) -> +List<U32>:
  match bits:
    case Nil{}:
      Nil{}
    case +b0 <> +r0:
      match r0:
        case +b1 <> +r1:
          match r1:
            case +b2 <> +r2:
              match r2:
                case +b3 <> +r3:
                  match r3:
                    case +b4 <> +r4:
                      match r4:
                        case +b5 <> +r5:
                          match r5:
                            case +b6 <> +r6:
                              match r6:
                                case +b7 <> t:
                                  Con{pack8(b0, b1, b2, b3, b4, b5, b6, b7), pack_bytes(t)}
                                case Nil{}:
                                  Nil{}
                            case Nil{}:
                              Nil{}
                          case Nil{}:
                            Nil{}
                    case Nil{}:
                      Nil{}
                case Nil{}:
                  Nil{}
            case Nil{}:
              Nil{}
        case Nil{}:
          Nil{}

def pack_small(+bits: +List<U32>, +acc: U32) -> U32:
  match bits:
    case Nil{}:
      acc
    case +b <> t:
      pack_small(t, U32.add(U32.mul(acc, 2), b))

def cs_bits_of(+count: Nat) -> Nat:
  match count:
    case 12n:
      4n
    case 15n:
      5n
    case 18n:
      6n
    case 21n:
      7n
    case 24n:
      8n
    case _:
      0n

def ent_bits_of(+count: Nat) -> Nat:
  match count:
    case 12n:
      128n
    case 15n:
      160n
    case 18n:
      192n
    case 21n:
      224n
    case 24n:
      256n
    case _:
      0n

def top_bits(+b: U32, +cs: Nat) -> U32:
  match cs:
    case 4n:
      U32.shrn(b, 4n)
    case 5n:
      U32.shrn(b, 3n)
    case 6n:
      U32.shrn(b, 2n)
    case 7n:
      U32.shrn(b, 1n)
    case _:
      b

def first_byte(+bs: +List<U32>) -> U32:
  match bs:
    case +b <> _:
      b
    case Nil{}:
      0

def checksum_ok.go(+entropy: +List<U32>, +eq: Bool) -> Result<&2, &2, HdError, MnemonicInput>:
  match eq:
    case True{}:
      Done{MnemonicInput{entropy}}
    case False{}:
      Fail{BadChecksum{}}

def checksum_ok(+indices: +List<U32>, +count: Nat) -> Result<&2, &2, HdError, MnemonicInput>:
  +bits = concat_bits(indices)
  +entropy = pack_bytes(take_first(bits, ent_bits_of(count)))
  +hash0 = first_byte(Hash.sha256(entropy))
  checksum_ok.go(entropy, U32.is_eq(top_bits(hash0, cs_bits_of(count)), pack_small(take_last(bits, cs_bits_of(count)), 0)))

def mnemonic_input.go(+count_ok: Bool, +indices: Maybe<&2, +List<U32>>, +words: +List<String>, +count: Nat) -> Result<&2, &2, HdError, MnemonicInput>:
  match count_ok:
    case False{}:
      Fail{WrongWordCount{}}
    case True{}:
      match indices:
        case None{}:
          Fail{UnknownWord{}}
        case Some{ixs}:
          checksum_ok(ixs, count)

def mnemonic_input(+words: +List<String>) -> Result<&2, &2, HdError, MnemonicInput>:
  +count = count_strings(words)
  mnemonic_input.go(is_allowed_word_count(count), collect_indices(words), words, count)

def is_allowed_entropy_len(+len: Nat) -> Bool:
  match len:
    case 16n:
      True{}
    case 20n:
      True{}
    case 24n:
      True{}
    case 28n:
      True{}
    case 32n:
      True{}
    case _:
      False{}


def entropy_gate.go(+ok: Bool, +bs: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match ok:
    case True{}:
      Done{bs}
    case False{}:
      Fail{BadEntropy{}}

def entropy_input(+bs: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  +len = list_len(bs)
  entropy_gate.go(is_allowed_entropy_len(len), bs)

# ==============================================================================
# 4. BIP32 master derivation vs BRC-75 master key (structurally distinct)
# ==============================================================================

def bip32_master_scheme() -> Bip32MasterDerivation:
  Bip32MasterDerivation{}

def brc75_master_scheme() -> Brc75MasterKey:
  Brc75MasterKey{}

type HdPortAvailability is Data:
  Available{}
  Unavailable{}

def bip32_kdf_derivation_availability() -> HdPortAvailability:
  Unavailable{}

def brc75_kdf_derivation_availability() -> HdPortAvailability:
  Unavailable{}

def child_derivation_availability() -> HdPortAvailability:
  Unavailable{}

def needed_kdf_result() -> Result<&2, &2, HdError, Unit>:
  Fail{MissingDependency{}}

# The pinned BIP39 English wordlist, embedded verbatim from
# ReferenceRepos/ts-stack/packages/sdk/src/compat/bip-39-wordlist-en.ts
# (the pinned reference corpus; see LICENSE note in GAP G3).
