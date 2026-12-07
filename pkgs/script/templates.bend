import Base
import ./binary.bend as ScriptBin
import ../crypto/der.bend as Der
import ../crypto/public_key.bend as Sec
import ../crypto/brc43_contract.bend as Brc43Contract
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../protocols/common.bend as Common

# ==============================================================================
# BRC-16 (Pay to Public Key Hash) locking/unlocking templates and BRC-29
# (Simple Authenticated BSV P2PKH Payment) transcript construction
# (bsv-plan-p2pkh).
#
# Provenance: ReferenceRepos/BRCs/scripts/0016.md,
# ReferenceRepos/BRCs/payments/0029.md,
# ReferenceRepos/ts-stack/packages/sdk/src/script/templates/P2PKH.ts.
#
# OP_DUP 0x76, OP_HASH160 0xa9, OP_PUSHBYTES_20 0x14, OP_EQUALVERIFY 0x88,
# OP_CHECKSIG 0xac. The locking script is exactly 25 bytes:
#   76 a9 14 <20-byte pubkey hash> 88 ac
#
# Boundaries (all validated HERE unless noted):
#   Hash160        exactly 20 bytes, all < 256.
#   SecPubKey      canonical SEC SHAPE only: 33 or 65 bytes, all < 256.
#                  Curve equation, infinity exclusion and parity are DELEGATED
#                  to the public-key codec bead and are NOT checked here.
#   Der.DerSignature  real DER parse boundary from pkgs/crypto/der.bend.
#   P2pkhUnlock    signature (validated DerSignature) + one sighash-type byte
#                  + SecPubKey; constructed/recognized as DATA only.
#
# Recognition NEVER implies spend validity: a recognized P2PKH lock says
# nothing about ownership, and a recognized unlock says nothing about the
# signature's validity for that hash. Spend verification needs a real
# CHECKSIG with a SIGHASH preimage (out of scope; see p2pkh_capability()).
#
# BRC-29 transcript: the derivation payload (protocol [2, "3241645161d8"],
# keyID "<derivationPrefix> <derivationSuffix>", invoice bytes, availability
# flag) is constructible TODAY and is built here. Derivation of the payment
# keys themselves needs real BRC-42 (bsv-plan-brc42-real); availability
# reports Unsupported{} until it lands. The invoice uses the validated
# BRC-43 contract types (exact "2-3241645161d8-<prefix> <suffix>" UTF-8
# bytes).
#
# Push encoding: minimal-length headers (0x01..0x4b direct; 0x4c with one
# length byte; 0x4d with a 2-byte LE length; 0x4e with a 4-byte LE length).
# ==============================================================================

type Hash160 is Data:
  Hash160{bytes: +List<U32>}

type SecPubKey is Data:
  SecPubKey{sec: +List<U32>}

type P2pkhLock is Data:
  P2pkhLock{hash: Hash160}

type P2pkhUnlock is Data:
  P2pkhUnlock{signature: Der.DerSignature, sighash_type: U32, sec: SecPubKey}

type Brc29Transcript is Data:
  Brc29Transcript{+prefix: String, +suffix: String, invoice: +List<U32>, availability: Brc43Contract.DerivationAvailability}

type Capability is Data:
  Capable{}
  Unsupported{}

type P2pkhCapability is Data:
  P2pkhCapability{+construction: Capability, +signature_verification: Capability, +spend_verification: Capability}

def p2pkh_capability() -> P2pkhCapability:
  P2pkhCapability{Capable{}, Unsupported{}, Unsupported{}}

# --------------------------------------------------------------------------
# List comparison (20-byte hash comparison for the matching rule)
# --------------------------------------------------------------------------

def list_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{+hx, tx}:
      match ys:
        case Nil{}:
          False{}
        case Con{hy, ty}:
          list_eq(tx, ty, acc && U32.is_eq(hx, hy))

# --------------------------------------------------------------------------
# Hash160 boundary: exactly 20 bytes, all < 256
# --------------------------------------------------------------------------

def exactly_20(+xs: +List<U32>) -> Bool:
  (Validated.count_at_least(20n, xs) && Validated.rest_is_nil(Validated.drop_n(20n, xs)))

def hash160_ok(+xs: +List<U32>) -> Bool:
  (exactly_20(xs) && Validated.bytes_ok(xs))

def make_hash160_go(+xs: +List<U32>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, Hash160>:
  match ok:
    case True{}:
      Done{Hash160{xs}}
    case False{}:
      Fail{Common.Invalid{"hash160 must be exactly 20 bytes, all < 256"}}

def make_hash160(+xs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Hash160>:
  make_hash160_go(xs, hash160_ok(xs))

# HASH160 of SEC bytes (Bitcoin standard address / PKH); 20 bytes by
# construction.
def hash160_of(+xs: +List<U32>) -> Hash160:
  Hash160{Hash.hash160(xs)}

# --------------------------------------------------------------------------
# SecPubKey boundary: validate wire encoding and curve membership.
# --------------------------------------------------------------------------

def sec_pubkey_ok.go(r: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Bool:
  match r:
    case Done{key}:
      True{}
    case Fail{error}:
      False{}

def sec_pubkey_ok(+xs: +List<U32>) -> Bool:
  sec_pubkey_ok.go(Sec.decode_sec_pubkey(xs))

def make_sec_pubkey_go(+xs: +List<U32>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, SecPubKey>:
  match ok:
    case True{}:
      Done{SecPubKey{xs}}
    case False{}:
      Fail{Common.Invalid{"invalid SEC public key"}}

def make_sec_pubkey(+xs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, SecPubKey>:
  make_sec_pubkey_go(xs, sec_pubkey_ok(xs))

# --------------------------------------------------------------------------
# Minimal-length push encoder
# --------------------------------------------------------------------------

def push_data_go(+d: +List<U32>, d75: Bool, d255: Bool, d65535: Bool, +n: Nat) -> +List<U32>:
  match d75:
    case True{}:
      List.append(&2, U32, [U32.from_nat(n)], d)
    case False{}:
      match d255:
        case True{}:
          List.append(&2, U32, [76, U32.from_nat(n)], d)
        case False{}:
          match d65535:
            case True{}:
              +lo = U32.from_nat(Nat.mod(n, 256n))
              +hi = U32.from_nat(Nat.mod(Nat.div(n, 256n), 256n))
              List.append(&2, U32, [77, lo, hi], d)
            case False{}:
              +n0 = U32.from_nat(Nat.mod(n, 256n))
              +n1 = U32.from_nat(Nat.mod(Nat.div(n, 256n), 256n))
              +n2 = U32.from_nat(Nat.mod(Nat.div(n, 65536n), 256n))
              +n3 = U32.from_nat(Nat.mod(Nat.div(n, 16777216n), 256n))
              List.append(&2, U32, [78, n0, n1, n2, n3], d)

def push_data(+d: +List<U32>) -> +List<U32>:
  +n = List.length(&2, U32, d)
  push_data_go(d, Nat.is_le(n, 75n), Nat.is_le(n, 255n), Nat.is_le(n, 65535n), n)

# --------------------------------------------------------------------------
# P2PKH locking template: 0x76 0xa9 0x14 <20> 0x88 0xac
# --------------------------------------------------------------------------

def p2pkh_lock_bytes(lock: P2pkhLock) -> +List<U32>:
  match lock:
    case P2pkhLock{hash}:
      match hash:
        case Hash160{bytes}:
          List.append(&2, U32, List.append(&2, U32, [118, 169, 20], bytes), [136, 172])

def p2pkh_lock_script(lock: P2pkhLock) -> Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>:
  ScriptBin.parse_script(p2pkh_lock_bytes(lock))

# NOTE (resolved by bsv-1c9n): pkgs/script/binary.bend used to misclassify
# 0x7e..0x8a as DISABLED; the disabled flag was re-audited against BRC-106
# (ReferenceRepos/BRCs/scripts/0106.md) and now reports False for every live
# opcode (0x87 OP_EQUAL, 0x88 OP_EQUALVERIFY and the rest of the range) and
# True only for 0x50/0x89/0x8a/0xff. The recognizer below still does NOT
# consult the disabled flag: recognition is positional over the exact opcode
# sequence and leaves disabled-flag policy to the interpreter layer.
#
# OP_DUP (0x76)
def instr_dup_ok(i: ScriptBin.Instruction) -> Bool:
  match i:
    case ScriptBin.ObjectCode{opcode, +offset, +disabled}:
      U32.is_eq(opcode, 118)
    case _:
      False{}

# OP_HASH160 (0xa9)
def instr_hash160_ok(i: ScriptBin.Instruction) -> Bool:
  match i:
    case ScriptBin.ObjectCode{opcode, +offset, +disabled}:
      U32.is_eq(opcode, 169)
    case _:
      False{}

# OP_EQUALVERIFY (0x88)
def instr_equalverify_ok(i: ScriptBin.Instruction) -> Bool:
  match i:
    case ScriptBin.ObjectCode{opcode, +offset, +disabled}:
      U32.is_eq(opcode, 136)
    case _:
      False{}

# OP_CHECKSIG (0xac)
def instr_checksig_ok(i: ScriptBin.Instruction) -> Bool:
  match i:
    case ScriptBin.ObjectCode{opcode, +offset, +disabled}:
      U32.is_eq(opcode, 172)
    case _:
      False{}

# Direct (non-PUSHDATA) 20-byte push, all < 256; returns the pushed bytes.
def push20_data_go(+data: +List<U32>, ok: Bool) -> Maybe<&2, +List<U32>>:
  match ok:
    case True{}:
      Some{data}
    case False{}:
      None{}

def push20_data(i: ScriptBin.Instruction) -> Maybe<&2, +List<U32>>:
  match i:
    case ScriptBin.Push{encoding, +data, +offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          push20_data_go(data, hash160_ok(data))
        case _:
          None{}
    case _:
      None{}

def recognize_p2pkh_lock_finish(ok4: Bool, rest4: +List<ScriptBin.Instruction>, +hash_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match ok4:
    case True{}:
      match rest4:
        case Nil{}:
          Done{P2pkhLock{Hash160{hash_bytes}}}
        case _:
          Fail{Common.Invalid{"P2PKH lock script must be exactly the 5-instruction template"}}
    case False{}:
      Fail{Common.Invalid{"P2PKH lock script: expected OP_CHECKSIG (0xac)"}}

def recognize_p2pkh_lock_eqverify(ok3: Bool, rest3: +List<ScriptBin.Instruction>, +hash_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match ok3:
    case True{}:
      match rest3:
        case i4 <> rest4:
          recognize_p2pkh_lock_finish(instr_checksig_ok(i4), rest4, hash_bytes)
        case Nil{}:
          Fail{Common.Invalid{"P2PKH lock script: missing OP_CHECKSIG"}}
    case False{}:
      Fail{Common.Invalid{"P2PKH lock script: expected OP_EQUALVERIFY (0x88)"}}

def recognize_p2pkh_lock_push(push: Maybe<&2, +List<U32>>, rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match push:
    case Some{hash_bytes}:
      match rest2:
        case i3 <> rest3:
          recognize_p2pkh_lock_eqverify(instr_equalverify_ok(i3), rest3, hash_bytes)
        case Nil{}:
          Fail{Common.Invalid{"P2PKH lock script: missing OP_EQUALVERIFY and OP_CHECKSIG"}}
    case None{}:
      Fail{Common.Invalid{"P2PKH lock script: expected a direct 20-byte push of the pubkey hash"}}

def recognize_p2pkh_lock_hash160(ok1: Bool, rest1: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match ok1:
    case True{}:
      match rest1:
        case i2 <> rest2:
          recognize_p2pkh_lock_push(push20_data(i2), rest2)
        case Nil{}:
          Fail{Common.Invalid{"P2PKH lock script: missing the pubkey hash push"}}
    case False{}:
      Fail{Common.Invalid{"P2PKH lock script: expected OP_HASH160 (0xa9)"}}

def recognize_p2pkh_lock_head(ok0: Bool, rest0: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match ok0:
    case True{}:
      match rest0:
        case i1 <> rest1:
          recognize_p2pkh_lock_hash160(instr_hash160_ok(i1), rest1)
        case Nil{}:
          Fail{Common.Invalid{"P2PKH lock script: missing OP_HASH160 onwards"}}
    case False{}:
      Fail{Common.Invalid{"P2PKH lock script: expected OP_DUP (0x76)"}}

def recognize_p2pkh_lock_instrs(instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match instrs:
    case i0 <> rest0:
      recognize_p2pkh_lock_head(instr_dup_ok(i0), rest0)
    case Nil{}:
      Fail{Common.Invalid{"P2PKH lock script: empty script"}}

def recognize_p2pkh_lock_script(+script: ScriptBin.Script) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match script:
    case ScriptBin.Script{instructions}:
      recognize_p2pkh_lock_instrs(instructions)

def recognize_p2pkh_lock_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  match parsed:
    case Done{script}:
      recognize_p2pkh_lock_script(script)
    case Fail{e}:
      Fail{Common.Invalid{"script failed to parse"}}

def recognize_p2pkh_lock_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, P2pkhLock>:
  recognize_p2pkh_lock_parsed(ScriptBin.parse_script(bs))


# --------------------------------------------------------------------------
# P2PKH unlocking template: <sig><sighash-type-byte> <sec-pubkey> as two
# minimal pushes (BRC-16). Recognition does NOT imply signature/spend
# validity.
# --------------------------------------------------------------------------

type SigSplit is Data:
  SigSplit{bytes: +List<U32>, last: U32}

def reverse_list(+xs: +List<U32>) -> +List<U32>:
  List.reverse(&2, U32, xs)

def split_last_go(+rev: +List<U32>) -> Maybe<SigSplit>:
  match rev:
    case Nil{}:
      None{}
    case Con{last_byte, rest_reversed}:
      Some{SigSplit{reverse_list(rest_reversed), last_byte}}

def split_last(+xs: +List<U32>) -> Maybe<SigSplit>:
  split_last_go(reverse_list(xs))

def p2pkh_unlock_bytes_der(ok_sighash: Bool, enc: Result<&2, &2, Der.DerError, +List<U32>>, +sighash_type: U32, sec_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok_sighash:
    case True{}:
      match enc:
        case Done{der}:
          Done{List.append(&2, U32, push_data(List.append(&2, U32, der, [sighash_type])), push_data(sec_bytes))}
        case Fail{e}:
          Fail{Common.Invalid{"signature DER encoding failed"}}
    case False{}:
      Fail{Common.Invalid{"sighash type must be one byte (0-255)"}}

def p2pkh_unlock_bytes(unlock: P2pkhUnlock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match unlock:
    case P2pkhUnlock{+signature, +sighash_type, sec}:
      match sec:
        case SecPubKey{sec}:
          p2pkh_unlock_bytes_der(U32.is_lt(sighash_type, 256), Der.der_encode(signature), sighash_type, sec)

# Any pushed blob, regardless of encoding (minimal or not).
def push_any_data(i: ScriptBin.Instruction) -> Maybe<&2, +List<U32>>:
  match i:
    case ScriptBin.Push{encoding, +data, +offset, nonminimal}:
      Some{data}
    case _:
      None{}

def unlock_der_parsed(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +sighash_type: U32, sec: SecPubKey) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match parsed:
    case Done{signature}:
      Done{P2pkhUnlock{signature, sighash_type, sec}}
    case Fail{e}:
      Fail{Common.Invalid{"P2PKH unlock: signature push is not a valid DER blob"}}

def unlock_der(+der_bytes: +List<U32>, +sighash_type: U32, sec: SecPubKey) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  unlock_der_parsed(Der.der_parse(der_bytes), sighash_type, sec)

def unlock_sec_split(+sig_bytes: +List<U32>, maybe_split: Maybe<SigSplit>, sec: SecPubKey) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match maybe_split:
    case Some{split}:
      match split:
        case SigSplit{bytes, last}:
          unlock_der(bytes, last, sec)
    case None{}:
      Fail{Common.Invalid{"P2PKH unlock: signature push is empty"}}

def unlock_sec_bytes(+sig_bytes: +List<U32>, sec: Result<&2, &2, Common.Diagnostic, SecPubKey>) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match sec:
    case Done{sec_v}:
      unlock_sec_split(sig_bytes, split_last(sig_bytes), sec_v)
    case Fail{d}:
      Fail{d}

def unlock_sec(sig: Maybe<&2, +List<U32>>, sec_push: Maybe<&2, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match sig:
    case Some{sig_bytes}:
      match sec_push:
        case Some{sec_bytes}:
          unlock_sec_bytes(sig_bytes, make_sec_pubkey(sec_bytes))
        case None{}:
          Fail{Common.Invalid{"P2PKH unlock: expected a SEC pubkey push as the second instruction"}}
    case None{}:
      Fail{Common.Invalid{"P2PKH unlock: expected a signature push as the first instruction"}}

def recognize_p2pkh_unlock_tail(rest1: +List<ScriptBin.Instruction>, sig: Maybe<&2, +List<U32>>, sec: Maybe<&2, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match rest1:
    case Nil{}:
      unlock_sec(sig, sec)
    case _:
      Fail{Common.Invalid{"P2PKH unlock script must contain exactly two pushes"}}

def recognize_p2pkh_unlock_instrs(instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match instrs:
    case i0 <> rest0:
      match rest0:
        case i1 <> rest1:
          recognize_p2pkh_unlock_tail(rest1, push_any_data(i0), push_any_data(i1))
        case Nil{}:
          Fail{Common.Invalid{"P2PKH unlock script needs a signature push and a pubkey push"}}
    case Nil{}:
      Fail{Common.Invalid{"P2PKH unlock script: empty script"}}

def recognize_p2pkh_unlock_script(+script: ScriptBin.Script) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match script:
    case ScriptBin.Script{instructions}:
      recognize_p2pkh_unlock_instrs(instructions)

def recognize_p2pkh_unlock_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  match parsed:
    case Done{script}:
      recognize_p2pkh_unlock_script(script)
    case Fail{e}:
      Fail{Common.Invalid{"script failed to parse"}}

def recognize_p2pkh_unlock_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, P2pkhUnlock>:
  recognize_p2pkh_unlock_parsed(ScriptBin.parse_script(bs))

# The matching rule: hash160(sec) == lock hash. Recognition is NOT spend
# verification (no signature check here).
def p2pkh_unlock_matches(unlock: P2pkhUnlock, lock: P2pkhLock) -> Bool:
  match unlock:
    case P2pkhUnlock{+signature, +sighash_type, sec}:
      match sec:
        case SecPubKey{sec}:
          match lock:
            case P2pkhLock{hash}:
              match hash:
                case Hash160{bytes}:
                  list_eq(Hash.hash160(sec), bytes, True{})

# --------------------------------------------------------------------------
# BRC-29: derivation payload (protocol [2, "3241645161d8"], keyID
# "<prefix> <suffix>"), constructible today. Key derivation itself reports
# Unsupported{} until real BRC-42 lands; the invoice is exact UTF-8.
# --------------------------------------------------------------------------

def brc29_keyed(key: Result<&2, &2, Common.Diagnostic, Common.KeyId>, pname: Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, +prefix: String, +suffix: String) -> Result<&2, &2, Common.Diagnostic, Brc29Transcript>:
  match key:
    case Done{key_id}:
      match pname:
        case Done{prot}:
          Done{Brc29Transcript{prefix, suffix, Brc43Contract.invoice43_bytes(Brc43Contract.Invoice43{Brc43Contract.Level2{}, prot, key_id}), Brc43Contract.derivation_availability()}}
        case Fail{d}:
          Fail{d}
    case Fail{d}:
      Fail{d}

def brc29_transcript(+prefix: String, +suffix: String) -> Result<&2, &2, Common.Diagnostic, Brc29Transcript>:
  brc29_keyed(Brc43Contract.make_key_id(String.append(prefix, String.append(" ", suffix))), Brc43Contract.make_protocol_name("3241645161d8"), prefix, suffix)
