import Base
import ../protocols/hd.bend as Profile
import ../protocols/common.bend as Common
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../primitives/fe256.bend as Fe
import ./kdf.bend as Kdf
import ./scalar256.bend as Scalar
import ./public_key.bend as Sec
import ./secp256k1_limb.bend as Curve
import ./inverse256.bend as Inverse

# BRC-32/BIP32 mainnet extended keys and BRC-75/BIP39 English mnemonics.
# Profile owns the record, path, entropy, wordlist and checksum schemas.
# BRC-75's SHA-256(seed) and BIP32's HMAC-SHA512 master node are distinct.
# All derivation starts from explicit caller input. Normalize passphrases to
# NFKD in the Unicode adapter before calling the named UTF-8 byte boundary.

type HdError is Data:
  ProfileError{error: Profile.HdError}
  InvalidSeed{}
  InvalidMaster{}
  InvalidChild{}
  InvalidPublicKey{}
  InvalidEncoding{}
  BadPassphrase{}
  KdfError{error: Kdf.KdfError}
  CurveError{}

def append(xs: +List<U32>, ys: +List<U32>) -> +List<U32>:
  List.append(&2, U32, xs, ys)

def fits_byte_limit(bytes: +List<U32>, limit: Nat) -> Bool:
  Validated.rest_is_nil(Validated.drop_n(limit, bytes))

def exact_bytes(+bytes: +List<U32>, +size: Nat) -> Bool:
  Validated.count_at_least(size, bytes) && fits_byte_limit(bytes, size)

def validate_key.public(key: Profile.ExtendedKey, decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match decoded:
    case Done{_}:
      Done{key}
    case Fail{_}:
      Fail{InvalidPublicKey{}}

def validate_key.shape(version_private: Bool, +key: Profile.ExtendedKey, key_data: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match version_private:
    case True{}:
      Done{key}
    case False{}:
      validate_key.public(key, Sec.decode_sec_pubkey(key_data))

def validate_key.profile(result: Result<&2, &2, Profile.HdError, Profile.ExtendedKey>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match result:
    case Fail{error}:
      Fail{ProfileError{error}}
    case Done{+key}:
      match key:
        case Profile.ExtendedKey{version, depth, fingerprint, index, chain, key_data}:
          validate_key.shape(Profile.is_xprv(version), key, key_data)

def validate_key.bytes(fingerprint_ok: Bool, chain_ok: Bool, key_size_ok: Bool, version: U32, depth: U32, fingerprint: +List<U32>, index: U32, chain: +List<U32>, key_data: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match fingerprint_ok:
    case False{}:
      Fail{ProfileError{Profile.BadFingerprintLength{}}}
    case True{}:
      match chain_ok:
        case False{}:
          Fail{ProfileError{Profile.BadChainCode{}}}
        case True{}:
          match key_size_ok:
            case False{}:
              Fail{ProfileError{Profile.BadKeyData{}}}
            case True{}:
              validate_key.profile(Profile.extended_key(version, depth, fingerprint, index, chain, key_data))

def validate_key(key: Profile.ExtendedKey) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match key:
    case Profile.ExtendedKey{version, depth, +fingerprint, index, +chain, +key_data}:
      validate_key.bytes(exact_bytes(fingerprint, 4n) && Validated.bytes_ok(Profile.take_first(fingerprint, 4n)), exact_bytes(chain, 32n) && Validated.bytes_ok(Profile.take_first(chain, 32n)), exact_bytes(key_data, 33n), version, depth, fingerprint, index, chain, key_data)

def master.split(+mac: +List<U32>, scalar: Maybe<Scalar.Scalar256>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match scalar:
    case None{}:
      Fail{InvalidMaster{}}
    case Some{secret}:
      Done{Profile.ExtendedKey{Profile.version_xprv(), 0, [0, 0, 0, 0], 0, Profile.drop_first(mac, 32n), Con{0, Scalar.scalar_to_be_bytes(secret)}}}

def master.checked(ok: Bool, seed: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match ok:
    case False{}:
      Fail{InvalidSeed{}}
    case True{}:
      +mac = Kdf.hmac_sha512([66, 105, 116, 99, 111, 105, 110, 32, 115, 101, 101, 100], seed)
      master.split(mac, Scalar.secret_from_bytes(Profile.take_first(mac, 32n)))

def master.size(ok: Bool, +seed: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match ok:
    case False{}:
      Fail{InvalidSeed{}}
    case True{}:
      master.checked(Validated.bytes_ok(seed), seed)

def master(+seed: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  master.size(Validated.count_at_least(16n, seed) && fits_byte_limit(seed, 64n), seed)

def scalar_point(secret: Scalar.Scalar256) -> Curve.Point:
  Curve.ScalarMulBits(Sec.bytes_to_fe256(Scalar.scalar_to_be_bytes(secret)), Curve.generator())

def compressed.point(normal: Result<&2, &2, Inverse.InverseError, Curve.Point>) -> Result<&2, &2, HdError, +List<U32>>:
  match normal:
    case Fail{_}:
      Fail{CurveError{}}
    case Done{point}:
      match point:
        case Curve.Infinity{}:
          Fail{InvalidChild{}}
        case Curve.Jacobian{x, y, z}:
          Done{Sec.encode_sec_pubkey(x, y)}

def compressed(point: Curve.Point) -> Result<&2, &2, HdError, +List<U32>>:
  compressed.point(Curve.affine_normalize(point))

def public_data.secret(secret: Maybe<Scalar.Scalar256>) -> Result<&2, &2, HdError, +List<U32>>:
  match secret:
    case None{}:
      Fail{ProfileError{Profile.BadPrivateKey{}}}
    case Some{value}:
      compressed(scalar_point(value))

def public_data(private: Bool, key_data: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match private:
    case True{}:
      public_data.secret(Scalar.secret_from_bytes(Profile.drop_first(key_data, 1n)))
    case False{}:
      Done{key_data}

def neuter.public(public_key: Result<&2, &2, HdError, +List<U32>>, depth: U32, fingerprint: +List<U32>, index: U32, chain: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match public_key:
    case Fail{error}:
      Fail{error}
    case Done{key_data}:
      Done{Profile.ExtendedKey{Profile.version_xpub(), depth, fingerprint, index, chain, key_data}}

def neuter.checked(result: Result<&2, &2, HdError, Profile.ExtendedKey>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      match key:
        case Profile.ExtendedKey{version, depth, fingerprint, index, chain, key_data}:
          neuter.public(public_data(Profile.is_xprv(version), key_data), depth, fingerprint, index, chain)

def neuter(parent: Profile.ExtendedKey) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  neuter.checked(validate_key(parent))

# Unlike a private key, the BIP32 child tweak may be zero. It must still
# represent 32 octets and be less than n, without modular reduction.
def child_tweak.zero(zero: Bool, tweak: +List<U32>) -> Maybe<Scalar.Scalar256>:
  match zero:
    case True{}:
      Some{Scalar.zero256()}
    case False{}:
      Scalar.secret_from_bytes(tweak)

def child_tweak(+tweak: +List<U32>) -> Maybe<Scalar.Scalar256>:
  child_tweak.zero(Validated.exactly_32(tweak) && Profile.all_zero(tweak), tweak)

def child_private.nonzero(zero: Bool, secret: Scalar.Scalar256) -> Result<&2, &2, HdError, +List<U32>>:
  match zero:
    case True{}:
      Fail{InvalidChild{}}
    case False{}:
      Done{Con{0, Scalar.scalar_to_be_bytes(secret)}}

def child_private.sum(+secret: Scalar.Scalar256) -> Result<&2, &2, HdError, +List<U32>>:
  child_private.nonzero(Scalar.scalar_is_zero(secret), secret)

def child_private(tweak: Scalar.Scalar256, secret: Maybe<Scalar.Scalar256>) -> Result<&2, &2, HdError, +List<U32>>:
  match secret:
    case None{}:
      Fail{ProfileError{Profile.BadPrivateKey{}}}
    case Some{parent}:
      child_private.sum(Scalar.add256s(parent, tweak))

def child_public(tweak: Scalar.Scalar256, public_key: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, HdError, +List<U32>>:
  match public_key:
    case Fail{_}:
      Fail{InvalidPublicKey{}}
    case Done{coordinates}:
      match coordinates:
        case Sec.SecPubKey{x, y}:
          compressed(Curve.CheckedAdd(Curve.Jacobian{x, y, Fe.one256()}, scalar_point(tweak)))

def child_key_data(private: Bool, tweak: Scalar.Scalar256, key_data: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match private:
    case True{}:
      child_private(tweak, Scalar.secret_from_bytes(Profile.drop_first(key_data, 1n)))
    case False{}:
      child_public(tweak, Sec.decode_sec_pubkey(key_data))

def child_result(result: Result<&2, &2, HdError, +List<U32>>, version: U32, depth: U32, index: U32, fingerprint: +List<U32>, chain: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      Done{Profile.ExtendedKey{version, depth, fingerprint, index, chain, key}}

def child_mac.split(tweak: Maybe<Scalar.Scalar256>, +mac: +List<U32>, key_data: +List<U32>, public_key: +List<U32>, +version: U32, depth: U32, index: U32) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match tweak:
    case None{}:
      Fail{InvalidChild{}}
    case Some{value}:
      result fingerprint = child_key_data(Profile.is_xprv(version), value, key_data) Profile.take_first(Hash.ripemd160(Hash.sha256(public_key)), 4n)
      child_result(result, version, U32.add(depth, 1), index, fingerprint, Profile.drop_first(mac, 32n))

def child_mac.input(hardened: Bool, key_data: +List<U32>, public_key: +List<U32>) -> +List<U32>:
  match hardened:
    case True{}:
      key_data
    case False{}:
      public_key

def is_hardened(index: U32) -> Bool:
  U32.is_ge(index, 2147483648)

def child_mac(public_result: Result<&2, &2, HdError, +List<U32>>, +key_data: +List<U32>, chain: +List<U32>, version: U32, depth: U32, +index: U32) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match public_result:
    case Fail{error}:
      Fail{error}
    case Done{+public_key}:
      +mac = Kdf.hmac_sha512(chain, append(child_mac.input(is_hardened(index), key_data, public_key), Hash.put_u32_be(index)))
      child_mac.split(child_tweak(Profile.take_first(mac, 32n)), mac, key_data, public_key, version, depth, index)

def derive_child.rules(depth_ok: Bool, forbidden: Bool, private: Bool, +key_data: +List<U32>, chain: +List<U32>, version: U32, depth: U32, index: U32) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match depth_ok:
    case False{}:
      Fail{ProfileError{Profile.BadPathDepth{}}}
    case True{}:
      match forbidden:
        case True{}:
          Fail{ProfileError{Profile.HardenedFromPublic{}}}
        case False{}:
          child_mac(public_data(private, key_data), key_data, chain, version, depth, index)

def derive_child.checked(result: Result<&2, &2, HdError, Profile.ExtendedKey>, +index: U32) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      match key:
        case Profile.ExtendedKey{+version, +depth, fingerprint, old_index, chain, +key_data}:
          +private = Profile.is_xprv(version)
          derive_child.rules(U32.is_lt(depth, 255), Profile.is_xpub(version) && is_hardened(index), private, key_data, chain, version, depth, index)

def derive_child(parent: Profile.ExtendedKey, index: U32) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  derive_child.checked(validate_key(parent), index)

# BIP32 retries with the next numeric index. An xprv can cross into the
# hardened range, while an xpub cannot. Never wrap an exhausted index.
def retry_index.limit(at_limit: Bool, index: U32) -> Maybe<U32>:
  match at_limit:
    case True{}:
      None{}
    case False{}:
      Some{U32.add(index, 1)}

def retry_index(+index: U32, public_only: Bool) -> Maybe<U32>:
  retry_index.limit((public_only && U32.is_eq(index, 2147483647)) || U32.is_eq(index, 4294967295), index)

def retry_parent_index(parent: Profile.ExtendedKey, index: U32) -> Maybe<U32>:
  match parent:
    case Profile.ExtendedKey{version, depth, fingerprint, old_index, chain, key_data}:
      retry_index(index, Profile.is_xpub(version))
def derive_child_retry.result(remaining: Nat, next: Maybe<U32>, result: Result<&2, &2, HdError, Profile.ExtendedKey>, +parent: Profile.ExtendedKey) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match remaining:
    case 0n:
      result
    case 1n+rest:
      match next:
        case None{}:
          result
        case Some{+index}:
          match result:
            case Done{child}:
              Done{child}
            case Fail{error}:
              match error:
                case InvalidChild{}:
                  derive_child_retry.result(rest, retry_parent_index(parent, index), derive_child(parent, index), parent)
                case other:
                  Fail{other}

def derive_child_retry(+parent: Profile.ExtendedKey, +index: U32, attempts: Nat) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match attempts:
    case 0n:
      Fail{InvalidChild{}}
    case 1n+remaining:
      derive_child_retry.result(remaining, retry_parent_index(parent, index), derive_child(parent, index), parent)

def path_components_ok(components: +List<Profile.PathComponent>) -> Bool:
  match components:
    case Nil{}:
      True{}
    case head <> tail:
      match head:
        case Profile.PathComponent{index, hardened}:
          U32.is_lt(index, 2147483648) && path_components_ok(tail)

def derive_path.steps(steps: +List<Profile.DerivationStep>, parent: Result<&2, &2, HdError, Profile.ExtendedKey>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match steps:
    case Nil{}:
      parent
    case head <> tail:
      match head:
        case Profile.DerivationStep{index}:
          derive_path.steps(tail, derive_child.checked(parent, index))

def derive_path.request(parent: Profile.ExtendedKey, steps: Result<&2, &2, Profile.HdError, +List<Profile.DerivationStep>>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match steps:
    case Fail{error}:
      Fail{ProfileError{error}}
    case Done{path}:
      derive_path.steps(path, validate_key(parent))

def derive_path.components(ok: Bool, +parent: Profile.ExtendedKey, path: Profile.DerivationPath) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match ok:
    case False{}:
      Fail{ProfileError{Profile.BadPathComponent{}}}
    case True{}:
      derive_path.request(parent, Profile.derivation_request(parent, path))

def derive_path(parent: Profile.ExtendedKey, +path: Profile.DerivationPath) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match path:
    case Profile.DerivationPath{components}:
      derive_path.components(path_components_ok(components), parent, path)

# The BIP32 record is 78 bytes in network byte order. Base58Check adds the
# first four bytes of SHA256d over that record.
def serialize_checked(result: Result<&2, &2, HdError, Profile.ExtendedKey>) -> Result<&2, &2, HdError, +List<U32>>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{key}:
      match key:
        case Profile.ExtendedKey{version, depth, fingerprint, index, chain, key_data}:
          Done{append(Hash.put_u32_be(version), Con{depth, append(fingerprint, append(Hash.put_u32_be(index), append(chain, key_data)))})}

def serialize(key: Profile.ExtendedKey) -> Result<&2, &2, HdError, +List<U32>>:
  serialize_checked(validate_key(key))

def parse_header(bytes: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match bytes:
    case a <> b <> c <> d <> depth <> fa <> fb <> fc <> fd <> ia <> ib <> ic <> id <> +tail:
      validate_key(Profile.ExtendedKey{Hash.word4(a, b, c, d), depth, [fa, fb, fc, fd], Hash.word4(ia, ib, ic, id), Profile.take_first(tail, 32n), Profile.drop_first(tail, 32n)})
    case _:
      Fail{InvalidEncoding{}}

def parse_checked(ok: Bool, bytes: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match ok:
    case True{}:
      parse_header(bytes)
    case False{}:
      Fail{InvalidEncoding{}}

def parse(+bytes: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  parse_checked(exact_bytes(bytes, 78n) && Validated.bytes_ok(Profile.take_first(bytes, 78n)), bytes)

# Each digit operation uses at most 58 * 256 - 1, so all carries fit in
# U32. Lists of target digits are little-endian.
def radix_carry.high(has_high: Bool, low: U32, high: U32) -> +List<U32>:
  match has_high:
    case True{}:
      [low, high]
    case False{}:
      [low]

def radix_carry(done: Bool, +radix: U32, +carry: U32) -> +List<U32>:
  match done:
    case True{}:
      Nil{}
    case False{}:
      +high = U32.div(carry, radix)
      radix_carry.high(U32.is_lt(0, high), U32.mod(carry, radix), high)

def radix_step(digits: +List<U32>, +from: U32, +to: U32, +carry: U32) -> +List<U32>:
  match digits:
    case Nil{}:
      radix_carry(U32.is_eq(carry, 0), to, carry)
    case digit <> tail:
      +sum = U32.add(U32.mul(digit, from), carry)
      Con{U32.mod(sum, to), radix_step(tail, from, to, U32.div(sum, to))}

def base58_alphabet() -> String:
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def base58_char(chars: String, index: Nat) -> Char:
  match chars:
    case SNil{}:
      Chr{49}
    case SCon{h, t}:
      match index:
        case 0n:
          h
        case 1n+n:
          base58_char(t, n)

def base58_encode_text(digits: +List<U32>, acc: String) -> String:
  match digits:
    case Nil{}:
      acc
    case digit <> tail:
      base58_encode_text(tail, SCon{base58_char(base58_alphabet(), U32.to_nat(digit)), acc})

def base58_encode_digits(bytes: +List<U32>, digits: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      base58_encode_text(digits, SNil{})
    case byte <> tail:
      base58_encode_digits(tail, radix_step(digits, 256, 58, byte))

def base58check_payload(result: Result<&2, &2, HdError, +List<U32>>) -> Result<&2, &2, HdError, String>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{+payload}:
      # The validated mainnet version starts with 0x04, so no leading 1s.
      Done{base58_encode_digits(append(payload, Profile.take_first(Hash.hash256(payload), 4n)), Nil{})}

def encode_base58check(key: Profile.ExtendedKey) -> Result<&2, &2, HdError, String>:
  base58check_payload(serialize(key))

def base58_digit.match_char(equal: Bool, index: U32) -> Maybe<U32>:
  match equal:
    case True{}:
      Some{index}
    case False{}:
      None{}

def base58_digit(chars: String, found: Maybe<U32>, +char: Char, +index: U32) -> Maybe<U32>:
  match chars:
    case SNil{}:
      found
    case SCon{h, t}:
      match found:
        case Some{digit}:
          Some{digit}
        case None{}:
          base58_digit(t, base58_digit.match_char(Profile.chars_eq(h, char), index), char, U32.add(index, 1))

def base58_decode.checksum(ok: Bool, data: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match ok:
    case True{}:
      parse(data)
    case False{}:
      Fail{InvalidEncoding{}}

def base58_decode.payload(size_ok: Bool, +bytes: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match size_ok:
    case False{}:
      Fail{InvalidEncoding{}}
    case True{}:
      +data = Profile.take_first(bytes, 78n)
      base58_decode.checksum(Profile.bytes_eq(Profile.take_first(Hash.hash256(data), 4n), Profile.drop_first(bytes, 78n)), data)

def base58_decode.go(fuel: Nat, chars: String, value: Maybe<U32>, digits: +List<U32>) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  match fuel:
    case 0n:
      match chars:
        case SCon{_, _}:
          Fail{InvalidEncoding{}}
        case SNil{}:
          match value:
            case None{}:
              Fail{InvalidEncoding{}}
            case Some{digit}:
              +bytes = Bytes.reverse(radix_step(digits, 58, 256, digit))
              base58_decode.payload(Profile.exactly(82n, bytes), bytes)
    case 1n+remaining:
      match chars:
        case SNil{}:
          Fail{InvalidEncoding{}}
        case SCon{head, tail}:
          match value:
            case None{}:
              Fail{InvalidEncoding{}}
            case Some{digit}:
              base58_decode.go(remaining, tail, base58_digit(base58_alphabet(), None{}, head, 0), radix_step(digits, 58, 256, digit))

def decode_base58check(text: String) -> Result<&2, &2, HdError, Profile.ExtendedKey>:
  # A mainnet xprv/xpub is exactly 111 characters. Starting the radix
  # conversion with a zero digit leaves its empty numeric accumulator unchanged.
  base58_decode.go(111n, text, Some{0}, Nil{})

def mnemonic_suffix(words: +List<String>) -> String:
  match words:
    case Nil{}:
      SNil{}
    case head <> tail:
      SCon{Chr{32}, String.append(head, mnemonic_suffix(tail))}

def mnemonic_sentence(words: +List<String>) -> String:
  match words:
    case Nil{}:
      SNil{}
    case word <> tail:
      String.append(word, mnemonic_suffix(tail))

def seed_from_mnemonic.kdf(result: Result<&2, &2, Kdf.KdfError, +List<U32>>) -> Result<&2, &2, HdError, +List<U32>>:
  match result:
    case Done{seed}:
      Done{seed}
    case Fail{error}:
      Fail{KdfError{error}}

def seed_from_mnemonic.passphrase(ok: Bool, words: +List<String>, passphrase_nfkd_utf8: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadPassphrase{}}
    case True{}:
      # The validated English words and separator are already ASCII/NFKD.
      +password = Profile.codepoints(mnemonic_sentence(words))
      +salt = append([109, 110, 101, 109, 111, 110, 105, 99], passphrase_nfkd_utf8)
      seed_from_mnemonic.kdf(Kdf.pbkdf2_sha512(password, salt, 2048n, 64n))

def seed_from_mnemonic.checked(checked: Result<&2, &2, Profile.HdError, Profile.MnemonicInput>, words: +List<String>, +passphrase_nfkd_utf8: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  match checked:
    case Fail{error}:
      Fail{ProfileError{error}}
    case Done{_}:
      seed_from_mnemonic.passphrase(Common.utf8_validate(passphrase_nfkd_utf8), words, passphrase_nfkd_utf8)

def seed_from_mnemonic_nfkd(+words: +List<String>, passphrase_nfkd_utf8: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  seed_from_mnemonic.checked(Profile.mnemonic_input(words), words, passphrase_nfkd_utf8)

def brc75_key.scalar(scalar: Maybe<Scalar.Scalar256>) -> Result<&2, &2, HdError, +List<U32>>:
  match scalar:
    case Some{value}:
      Done{Scalar.scalar_to_be_bytes(value)}
    case None{}:
      Fail{InvalidMaster{}}

def brc75_key.seed(result: Result<&2, &2, HdError, +List<U32>>) -> Result<&2, &2, HdError, +List<U32>>:
  match result:
    case Fail{error}:
      Fail{error}
    case Done{seed}:
      brc75_key.scalar(Scalar.secret_from_bytes(Hash.sha256(seed)))

def brc75_key_from_mnemonic_nfkd(words: +List<String>, passphrase_nfkd_utf8: +List<U32>) -> Result<&2, &2, HdError, +List<U32>>:
  brc75_key.seed(seed_from_mnemonic_nfkd(words, passphrase_nfkd_utf8))

# The entropy and checksum are read MSB first in 11-bit groups. At most
# 19 bits are buffered, and every word index is bounded by the 11-bit mask.
def english_word(words: +List<String>, index: Nat) -> String:
  match words:
    case Nil{}:
      SNil{}
    case word <> tail:
      match index:
        case 0n:
          word
        case 1n+previous:
          english_word(tail, previous)

def word_groups(fuel: Nat, enough: Bool, +tail: +List<U32>, +buffer: U32, +bits: Nat) -> +List<String>:
  match fuel:
    case 0n:
      Nil{}
    case 1n+remaining_fuel:
      match enough:
        case False{}:
          match tail:
            case Nil{}:
              Nil{}
            case byte <> rest:
              +count = (bits + 8n : Nat)
              word_groups(remaining_fuel, Nat.is_le(11n, count), rest, U32.or(U32.shln(buffer, 8n), byte), count)
        case True{}:
          +remaining = (bits - 11n : Nat)
          +index = U32.and(U32.shrn(buffer, remaining), 2047)
          +mask = U32.sub(U32.shln(1, remaining), 1)
          Con{english_word(Profile.wordlist(), U32.to_nat(index)), word_groups(remaining_fuel, False{}, tail, U32.and(buffer, mask), remaining)}

def entropy_words.checksum(+entropy: +List<U32>, +checksum_bits: Nat) -> +List<String>:
  # Keep only the required leading bits of the SHA256 checksum, then emit
  # the exact number of words. The zero fill after the checksum is <11 bits.
  +checksum = Profile.top_bits(Profile.first_byte(Hash.sha256(entropy)), checksum_bits)
  # At most 33 byte reads and 24 word emissions.
  word_groups(57n, False{}, append(entropy, [U32.shln(checksum, (8n - checksum_bits : Nat))]), 0, 0n)

def entropy_words.checked(bytes_ok: Bool, result: Result<&2, &2, Profile.HdError, +List<U32>>) -> Result<&2, &2, HdError, +List<String>>:
  match bytes_ok:
    case False{}:
      Fail{ProfileError{Profile.BadEntropy{}}}
    case True{}:
      match result:
        case Fail{error}:
          Fail{ProfileError{error}}
        case Done{+entropy}:
          Done{entropy_words.checksum(entropy, (Profile.list_len(entropy) / 4n : Nat))}

def mnemonic_from_entropy(+entropy: +List<U32>) -> Result<&2, &2, HdError, +List<String>>:
  entropy_words.checked(Validated.bytes_ok(entropy), Profile.entropy_input(entropy))
