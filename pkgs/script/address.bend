import Base
import ./templates.bend as Templates
import ../crypto/hd.bend as Hd
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../primitives/bytes.bend as Bytes
import ../protocols/hd.bend as Profile
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-16 P2PKH Base58Check addresses (bsv-av1e.30).
#
# Provenance: ReferenceRepos/BRCs/scripts/0016.md (pinned in
# planning/brc-coverage.json). Serialization (BRC-16 §Serialization Format):
#   [Version Byte][PubKeyHash][Checksum]
# version 0x00 mainnet / 0x6F testnet; PubKeyHash is exactly 20 bytes;
# Checksum is the first 4 bytes of double-SHA256(version || hash).
# (The BRC text says "double-SHA256 of the serialized script"; the field
# layout and both pinned examples resolve the input as version || hash.)
#
# Boundaries:
#   * Reuses the canonical radix primitives of pkgs/crypto/hd.bend and the
#     P2PKH lock construction/recognition of pkgs/script/templates.bend.
#     HD's encoder assumes no leading zero bytes; this module adds the
#     Base58 leading-zero rule (one '1' per leading 0x00 byte) explicitly.
#   * Decode bounds the input to 35 chars BEFORE any radix work
#     (35 = Base58 length of the maximal 25-byte payload, 0xff * 25).
#   * A locking script carries no network. Every script<->address
#     conversion takes an explicit Network; the network is never recovered
#     from script bytes. Address->script checks the requested network
#     against the address version byte (NetworkMismatch); an unrecognized
#     version byte is WrongVersion, not a mismatch.
#   * Recognition/valid address says nothing about key ownership or spend
#     validity (same boundary as templates.bend).
# ==============================================================================

type Network is Data:
  Mainnet{}
  Testnet{}

type AddressError is Data:
  TooLong{}
  InvalidLength{}
  InvalidCharacter{}
  BadChecksum{}
  WrongVersion{}
  NetworkMismatch{}
  InvalidHash{}
  InvalidScript{}
  InvalidNetwork{}

type DecodedAddress is Data:
  DecodedAddress{network: Network, hash: Templates.Hash160}

def append2(+xs: +List<U32>, +ys: +List<U32>) -> +List<U32>:
  List.append(&2, U32, xs, ys)

def next_zero_count(is_zero: Bool, +zeros: Nat) -> Nat:
  match is_zero:
    case True{}:
      (zeros + 1n : Nat)
    case False{}:
      zeros

# --------------------------------------------------------------------------
# Network / version mapping (BRC-16: 0x00 mainnet, 0x6F testnet)
# --------------------------------------------------------------------------

def version_byte(network: Network) -> U32:
  match network:
    case Mainnet{}:
      0
    case Testnet{}:
      111

def network_code(network: Network) -> U32:
  match network:
    case Mainnet{}:
      0
    case Testnet{}:
      1

def network_of_version.go(is_main: Bool, is_test: Bool) -> Result<&2, &2, AddressError, Network>:
  match is_main is_test:
    case True{} _:
      Done{Mainnet{}}
    case False{} True{}:
      Done{Testnet{}}
    case False{} False{}:
      Fail{WrongVersion{}}

def network_of_version(+v: U32) -> Result<&2, &2, AddressError, Network>:
  network_of_version.go(U32.is_eq(v, 0), U32.is_eq(v, 111))

def network_of_code.go(is_main: Bool, is_test: Bool) -> Result<&2, &2, AddressError, Network>:
  match is_main is_test:
    case True{} _:
      Done{Mainnet{}}
    case False{} True{}:
      Done{Testnet{}}
    case False{} False{}:
      Fail{InvalidNetwork{}}

def network_of_code(+code: U32) -> Result<&2, &2, AddressError, Network>:
  network_of_code.go(U32.is_eq(code, 0), U32.is_eq(code, 1))

def network_eq(a: Network, b: Network) -> Bool:
  match a b:
    case Mainnet{} Mainnet{}:
      True{}
    case Testnet{} Testnet{}:
      True{}
    case _ _:
      False{}

# --------------------------------------------------------------------------
# Checked payload: version || hash20 || first4(double-SHA256(version||hash))
# --------------------------------------------------------------------------

def checksum4(+payload: +List<U32>) -> +List<U32>:
  Profile.take_first(Hash.hash256(payload), 4n)

def payload_go(ok: Bool, network: Network, +hash_bytes: +List<U32>) -> Result<&2, &2, AddressError, +List<U32>>:
  match ok:
    case True{}:
      +body = append2([version_byte(network)], hash_bytes)
      Done{append2(body, checksum4(body))}
    case False{}:
      Fail{InvalidHash{}}

def payload_bytes(network: Network, +hash_bytes: +List<U32>) -> Result<&2, &2, AddressError, +List<U32>>:
  payload_go(Templates.hash160_ok(hash_bytes), network, hash_bytes)

# --------------------------------------------------------------------------
# Base58 encode with the leading-zero rule, reusing HD radix primitives.
# Hd.base58_encode_digits ignores leading 0x00 bytes (a zero byte into an
# empty accumulator is a no-op), so each leading zero byte is emitted as
# one '1' and the digit encoding covers the remainder.
# --------------------------------------------------------------------------

def leading_zero_count.go(+bs: +List<U32>, +acc: Nat, +still: Bool) -> Nat:
  match bs still:
    case Nil{} _:
      acc
    case _ False{}:
      acc
    case +h <> t True{}:
      +zero = U32.is_eq(h, 0)
      leading_zero_count.go(t, next_zero_count(zero, acc), zero)

def leading_zero_count(+bs: +List<U32>) -> Nat:
  leading_zero_count.go(bs, 0n, True{})

def ones_string(n: Nat) -> String:
  match n:
    case 0n:
      SNil{}
    case 1n+p:
      SCon{Chr{49}, ones_string(p)}

def zero_bytes(n: Nat) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      Con{0, zero_bytes(p)}

def base58_encode(+bs: +List<U32>) -> String:
  String.append(ones_string(leading_zero_count(bs)), Hd.base58_encode_digits(bs, Nil{}))

def encode_result(r: Result<&2, &2, AddressError, +List<U32>>) -> Result<&2, &2, AddressError, String>:
  match r:
    case Done{payload}:
      Done{base58_encode(payload)}
    case Fail{e}:
      Fail{e}

def p2pkh_address(network: Network, +hash_bytes: +List<U32>) -> Result<&2, &2, AddressError, String>:
  encode_result(payload_bytes(network, hash_bytes))

def p2pkh_address_of_hash160(network: Network, hash: Templates.Hash160) -> Result<&2, &2, AddressError, String>:
  match hash:
    case Templates.Hash160{bytes}:
      p2pkh_address(network, bytes)

def p2pkh_address_of_lock(network: Network, lock: Templates.P2pkhLock) -> Result<&2, &2, AddressError, String>:
  match lock:
    case Templates.P2pkhLock{hash}:
      p2pkh_address_of_hash160(network, hash)

# --------------------------------------------------------------------------
# Payload interpretation: exact 25 bytes (checked at decode finish),
# checksum, version, 20-byte hash. Checksum is verified before the
# version byte is interpreted.
# --------------------------------------------------------------------------

def version_of(+raw: +List<U32>) -> U32:
  match raw:
    case +v <> _:
      v
    case Nil{}:
      0

def decode_hash.go(ok: Bool, network: Network, +hash_bytes: +List<U32>) -> Result<&2, &2, AddressError, DecodedAddress>:
  match ok:
    case True{}:
      Done{DecodedAddress{network, Templates.Hash160{hash_bytes}}}
    case False{}:
      Fail{InvalidHash{}}

def decode_version.go(r: Result<&2, &2, AddressError, Network>, +raw: +List<U32>) -> Result<&2, &2, AddressError, DecodedAddress>:
  match r:
    case Done{network}:
      +hash_bytes = Profile.take_first(Profile.drop_first(raw, 1n), 20n)
      decode_hash.go(Templates.hash160_ok(hash_bytes), network, hash_bytes)
    case Fail{e}:
      Fail{e}

def decode_checked.go(ok: Bool, +raw: +List<U32>) -> Result<&2, &2, AddressError, DecodedAddress>:
  match ok:
    case True{}:
      decode_version.go(network_of_version(version_of(raw)), raw)
    case False{}:
      Fail{BadChecksum{}}

def decode_payload(+raw: +List<U32>) -> Result<&2, &2, AddressError, DecodedAddress>:
  +data = Profile.take_first(raw, 21n)
  decode_checked.go(Profile.bytes_eq(checksum4(data), Profile.drop_first(raw, 21n)), raw)

# --------------------------------------------------------------------------
# Base58 decode: bounded first, then digit lookup + radix conversion
# (reusing HD primitives), leading '1's restored as zero bytes. The digit
# of the current char is applied one step later (the lag pattern of
# Hd.base58_decode.go) so the loop matches only its parameters.
# --------------------------------------------------------------------------

def within_limit(fuel: Nat, chars: String) -> Bool:
  match fuel chars:
    case 0n SNil{}:
      True{}
    case 0n SCon{_, _}:
      False{}
    case 1n+rest SNil{}:
      True{}
    case 1n+rest SCon{_, tail}:
      within_limit(rest, tail)

def decode_finish.go(ok: Bool, +raw: +List<U32>) -> Result<&2, &2, AddressError, +List<U32>>:
  match ok:
    case True{}:
      Done{raw}
    case False{}:
      Fail{InvalidLength{}}

def decode_finish(+digits: +List<U32>, +zeros: Nat) -> Result<&2, &2, AddressError, +List<U32>>:
  +raw = append2(zero_bytes(zeros), Bytes.reverse(digits))
  decode_finish.go(Profile.exactly(25n, raw), raw)

def decode_go(chars: String, started: Bool, prev: Maybe<U32>, prev_one: Bool, +digits: +List<U32>, +zeros: Nat, +leading: Bool) -> Result<&2, &2, AddressError, +List<U32>>:
  match chars started prev:
    case SNil{} False{} _:
      decode_finish(digits, zeros)
    case SNil{} True{} None{}:
      Fail{InvalidCharacter{}}
    case SNil{} True{} Some{pd}:
      +next_leading = leading && prev_one
      decode_finish(Hd.radix_step(digits, 58, 256, pd), next_zero_count(next_leading, zeros))
    case SCon{+head, tail} False{} _:
      decode_go(tail, True{}, Hd.base58_digit(Hd.base58_alphabet(), None{}, head, 0), Profile.chars_eq(head, Chr{49}), digits, zeros, leading)
    case SCon{+head, tail} True{} None{}:
      Fail{InvalidCharacter{}}
    case SCon{+head, tail} True{} Some{pd}:
      +next_leading = leading && prev_one
      decode_go(tail, True{}, Hd.base58_digit(Hd.base58_alphabet(), None{}, head, 0), Profile.chars_eq(head, Chr{49}), Hd.radix_step(digits, 58, 256, pd), next_zero_count(next_leading, zeros), next_leading)

def decode_raw(r: Result<&2, &2, AddressError, +List<U32>>) -> Result<&2, &2, AddressError, DecodedAddress>:
  match r:
    case Done{raw}:
      decode_payload(raw)
    case Fail{e}:
      Fail{e}

def decode_start.go(ok: Bool, +text: String) -> Result<&2, &2, AddressError, DecodedAddress>:
  match ok:
    case True{}:
      decode_raw(decode_go(text, False{}, None{}, False{}, Nil{}, 0n, True{}))
    case False{}:
      Fail{TooLong{}}

def decode_p2pkh_address(+text: String) -> Result<&2, &2, AddressError, DecodedAddress>:
  # 35 chars bounds every 25-byte Base58Check payload before radix work.
  decode_start.go(within_limit(35n, text), text)

# --------------------------------------------------------------------------
# Requested-network decode: recognized-but-different version is a precise
# NetworkMismatch; an unrecognized version stays WrongVersion.
# --------------------------------------------------------------------------

def decode_for_network.go(eq: Bool, network: Network, hash: Templates.Hash160) -> Result<&2, &2, AddressError, DecodedAddress>:
  match eq:
    case True{}:
      Done{DecodedAddress{network, hash}}
    case False{}:
      Fail{NetworkMismatch{}}

def decode_for_network_result(requested: Network, r: Result<&2, &2, AddressError, DecodedAddress>) -> Result<&2, &2, AddressError, DecodedAddress>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{DecodedAddress{+network, hash}}:
      decode_for_network.go(network_eq(network, requested), network, hash)

def decode_p2pkh_address_for_network(network: Network, text: String) -> Result<&2, &2, AddressError, DecodedAddress>:
  decode_for_network_result(network, decode_p2pkh_address(text))

# --------------------------------------------------------------------------
# Script composition. The script payload is templates.bend's canonical
# 25-byte lock; the network always comes from the caller, never the script.
# --------------------------------------------------------------------------

def lock_of_decoded(decoded: DecodedAddress) -> Templates.P2pkhLock:
  match decoded:
    case DecodedAddress{_, hash}:
      Templates.P2pkhLock{hash}

def lock_result(r: Result<&2, &2, AddressError, DecodedAddress>) -> Result<&2, &2, AddressError, Templates.P2pkhLock>:
  match r:
    case Done{decoded}:
      Done{lock_of_decoded(decoded)}
    case Fail{e}:
      Fail{e}

def p2pkh_lock_of_address(text: String) -> Result<&2, &2, AddressError, Templates.P2pkhLock>:
  lock_result(decode_p2pkh_address(text))

def p2pkh_lock_of_address_for_network(network: Network, text: String) -> Result<&2, &2, AddressError, Templates.P2pkhLock>:
  lock_result(decode_p2pkh_address_for_network(network, text))

def lock_bytes_result(r: Result<&2, &2, AddressError, Templates.P2pkhLock>) -> Result<&2, &2, AddressError, +List<U32>>:
  match r:
    case Done{lock}:
      Done{Templates.p2pkh_lock_bytes(lock)}
    case Fail{e}:
      Fail{e}

def p2pkh_lock_bytes_of_address(text: String) -> Result<&2, &2, AddressError, +List<U32>>:
  lock_bytes_result(p2pkh_lock_of_address(text))

def p2pkh_lock_bytes_of_address_for_network(network: Network, text: String) -> Result<&2, &2, AddressError, +List<U32>>:
  lock_bytes_result(p2pkh_lock_of_address_for_network(network, text))

def extract_result(r: Result<&2, &2, Common.Diagnostic, Templates.P2pkhLock>) -> Result<&2, &2, AddressError, Templates.Hash160>:
  match r:
    case Done{Templates.P2pkhLock{hash}}:
      Done{hash}
    case Fail{_}:
      Fail{InvalidScript{}}

def extract_p2pkh_hash(+script: +List<U32>) -> Result<&2, &2, AddressError, Templates.Hash160>:
  extract_result(Templates.recognize_p2pkh_lock_bytes(script))

def script_address_result(r: Result<&2, &2, AddressError, Templates.Hash160>, network: Network) -> Result<&2, &2, AddressError, String>:
  match r:
    case Done{hash}:
      p2pkh_address_of_hash160(network, hash)
    case Fail{e}:
      Fail{e}

def p2pkh_address_of_script(network: Network, +script: +List<U32>) -> Result<&2, &2, AddressError, String>:
  script_address_result(extract_p2pkh_hash(script), network)
