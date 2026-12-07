import Base
import ./templates.bend as Templates
import ./binary.bend as ScriptBin
import ../crypto/der.bend as Der
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../protocols/common.bend as Common

# ==============================================================================
# Reference templates (bsv-plan-script-templates):
#   BRC-17  Pay to R Puzzle Hash     (ReferenceRepos/BRCs/scripts/0017.md)
#   BRC-18  False Return             (ReferenceRepos/BRCs/scripts/0018.md)
#   BRC-19  Pay to True Return       (ReferenceRepos/BRCs/scripts/0019.md)
#   BRC-47  Bare Multi-Signature     (ReferenceRepos/BRCs/scripts/0047.md)
#   BRC-48  Pay to Push Drop         (ReferenceRepos/BRCs/scripts/0048.md)
#
# Provenance TS: PushDrop.ts / PushDropValidation.ts, RPuzzle.ts (OP.ts opcode
# values). Local BRC text wins; documented deltas below.
#
# Design notes:
#   * BRC-18 and BRC-19 stay DISTINCT (FalseReturn vs TrueReturn): 0x00 0x6a
#     vs 0x51 0x6a; neither is treated as a spendable payment.
#   * BRC-17 R-puzzle: builder/recognizer cover the lock shape only. The
#     signature requirement (R component hashed to the puzzle hash) is a
#     SEPARATE delegated verifier capability — never implied here.
#   * BRC-47 bare multisig: M and N are SmallInt opcodes OP_1..OP_16
#     (0x51..0x60); 1 <= M <= N <= 16. SEC pushes are 33/65 bytes (shape
#     check only; curve validation delegated to the public-key codec bead).
#     Spend validation is delegated; recognition never implies authorization.
#     Unlock is [OP_0] ++ sig pushes (the OP_0 is deliberate OP_CHECKMULTISIG
#     bug compatibility); each sig blob is shape-checked (9..73 bytes,
#     DER++sighash) without interpreting it.
#   * BRC-48 PushDrop: fields are pushed with the minimal small-int / OP_0 /
#     OP_1NEGATE rules (PushDropValidation.ts canonical minimality). Drop
#     order follows the SPEC EXAMPLE in BRC-48.md ("<data> <data> <data>
#     OP_DROP OP_2DROP"): ODD field counts emit one OP_DROP first, then
#     OP_2DROPs; EVEN counts emit OP_2DROPs only. The locking pubkey is
#     pushed last, then OP_CHECKSIG (the "after" lock position of the spec
#     example). Note: the ts-stack PushDrop emits the REVERSED order for odd
#     N; the local BRC text wins, and recognition is strict to the spec
#     order.
#   * Hash ops (TS OP.ts): RIPEMD160 0xa6, SHA1 0xa7, SHA256 0xa8,
#     HASH160 0xa9, HASH256 0xaa.
#   * Recognition NEVER implies spend validity or authorization for ANY of
#     these templates; capability reports split construction from signature
#     and spend verification everywhere.
# ==============================================================================

# --------------------------------------------------------------------------
# Shared capability report (data only; verification never implied)
# --------------------------------------------------------------------------

def templates_capability() -> Templates.P2pkhCapability:
  Templates.P2pkhCapability{Templates.Capable{}, Templates.Unsupported{}, Templates.Unsupported{}}

# --------------------------------------------------------------------------
# Opcode classification helpers (positional, never the disabled flag)
# --------------------------------------------------------------------------

def instr_object_ok(i: ScriptBin.Instruction, +expected: U32) -> Bool:
  match i:
    case ScriptBin.ObjectCode{opcode, +offset, +disabled}:
      U32.is_eq(opcode, expected)
    case _:
      False{}

# Small-int opcode -> its value (OP_0..OP_16 -> 0..16; OP_1NEGATE -> 129)
def instr_small_int_range(+opcode: U32, ge81: Bool, le96: Bool) -> Maybe<&2, U32>:
  match ge81:
    case True{}:
      match le96:
        case True{}:
          Some{U32.sub(opcode, 80)}
        case False{}:
          None{}
    case False{}:
      None{}

def instr_small_int_value_go(+opcode: U32, is_zero: Bool, is_negate: Bool, ge81: Bool, le96: Bool) -> Maybe<&2, U32>:
  match is_zero:
    case True{}:
      Some{0}
    case False{}:
      match is_negate:
        case True{}:
          Some{129}
        case False{}:
          instr_small_int_range(opcode, ge81, le96)

def instr_small_int_eq(i: ScriptBin.Instruction, +expected: U32) -> Bool:
  match i:
    case ScriptBin.SmallInt{+opcode, +offset}:
      U32.is_eq(opcode, expected)
    case _:
      False{}


def instr_small_int_value(i: ScriptBin.Instruction) -> Maybe<&2, U32>:
  match i:
    case ScriptBin.SmallInt{+opcode, +offset}:
      instr_small_int_value_go(opcode, U32.is_eq(opcode, 0), U32.is_eq(opcode, 79), U32.is_ge(opcode, 81), U32.is_le(opcode, 96))
    case _:
      None{}

# Any push whose blob is non-empty; minimal (nonminimal flag must be false).
def instr_push_minimal(i: ScriptBin.Instruction) -> Maybe<&2, +List<U32>>:
  match i:
    case ScriptBin.Push{encoding, +data, +offset, nonminimal}:
      match data:
        case Nil{}:
          None{}
        case _:
          match nonminimal:
            case True{}:
              None{}
            case False{}:
              Some{data}
    case _:
      None{}

# Direct-push-only SEC-sized push (canonical for keys); returns the blob.
def count_between(min_len: Nat, max_len: Nat, +xs: +List<U32>) -> Bool:
  (Validated.count_at_least(min_len, xs) && Common.exactly_n_or_less(max_len, xs) && Validated.bytes_ok(xs))

def direct_sized_go2(+data: +List<U32>, min_len: Nat, max_len: Nat, ok: Bool) -> Maybe<&2, +List<U32>>:
  match ok:
    case True{}:
      Some{data}
    case False{}:
      None{}

def direct_sized_go(+data: +List<U32>, +min_len: Nat, +max_len: Nat) -> Maybe<&2, +List<U32>>:
  +ok = count_between(min_len, max_len, data)
  direct_sized_go2(data, min_len, max_len, ok)

# --------------------------------------------------------------------------
# Minimal push encoding (PushDropValidation.ts canonical rules)
# --------------------------------------------------------------------------

def instr_push_direct_sized(i: ScriptBin.Instruction, min_len: Nat, max_len: Nat) -> Maybe<&2, +List<U32>>:
  match i:
    case ScriptBin.Push{encoding, +data, +offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          match nonminimal:
            case True{}:
              None{}
            case False{}:
              direct_sized_go(data, min_len, max_len)
        case _:
          None{}
    case _:
      None{}

def min_push_one_check(+h: U32, is_zero: Bool, small16: Bool, is_0x81: Bool) -> +List<U32>:
  match is_zero:
    case True{}:
      [0]
    case False{}:
      match small16:
        case True{}:
          [U32.add(80, h)]
        case False{}:
          match is_0x81:
            case True{}:
              [79]
            case False{}:
              [1, h]

def min_push_one(+h: U32) -> +List<U32>:
  min_push_one_check(h, U32.is_eq(h, 0), U32.is_le(h, 16), U32.is_eq(h, 129))

def min_push_data(+d: +List<U32>) -> +List<U32>:
  match d:
    case Nil{}:
      [0]
    case Con{+h, t}:
      match t:
        case Nil{}:
          min_push_one(h)
        case _:
          Templates.push_data(d)

def encode_fields(+fields: +List<+List<U32>>, acc: +List<U32>) -> +List<U32>:
  match fields:
    case Nil{}:
      acc
    case Con{+h, t}:
      encode_fields(t, List.append(&2, U32, acc, min_push_data(h)))

def reverse_fields(+xs: +List<+List<U32>>) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{+h, t}:
      List.append(&2, +List<U32>, reverse_fields(t), [h])


# --------------------------------------------------------------------------
# BRC-17: Pay to R Puzzle Hash
# --------------------------------------------------------------------------

type RPuzzleType is Data:
  RPuzzleRaw{}
  RPuzzleSha1{}
  RPuzzleSha256{}
  RPuzzleHash256{}
  RPuzzleRipeMd160{}
  RPuzzleHash160{}

type RPuzzleLock is Data:
  RPuzzleLock{puzzle_type: RPuzzleType, +value: +List<U32>}

type RPuzzleUnlock is Data:
  RPuzzleUnlock{signature: Der.DerSignature, sighash_type: U32, sec: Templates.SecPubKey}

def rpuzzle_hash_op(t: RPuzzleType) -> Maybe<&2, U32>:
  match t:
    case RPuzzleRaw{}:
      None{}
    case RPuzzleSha1{}:
      Some{167}
    case RPuzzleSha256{}:
      Some{168}
    case RPuzzleHash256{}:
      Some{170}
    case RPuzzleRipeMd160{}:
      Some{166}
    case RPuzzleHash160{}:
      Some{169}

def rpuzzle_hash_op_matches(t: RPuzzleType, i: ScriptBin.Instruction) -> Bool:
  match t:
    case RPuzzleRaw{}:
      False{}
    case RPuzzleSha1{}:
      instr_object_ok(i, 167)
    case RPuzzleSha256{}:
      instr_object_ok(i, 168)
    case RPuzzleHash256{}:
      instr_object_ok(i, 170)
    case RPuzzleRipeMd160{}:
      instr_object_ok(i, 166)
    case RPuzzleHash160{}:
      instr_object_ok(i, 169)

# Sequence: OVER(0x78) 3(0x53) SPLIT(0x7f) NIP(0x77) 1(0x51) SPLIT(0x7f)
#           SWAP(0x7c) SPLIT(0x7f) DROP(0x75) [hash op]* push(value)
#           EQUALVERIFY(0x88) CHECKSIG(0xac)
def rpuzzle_head() -> +List<U32>:
  [120, 83, 127, 119, 81, 127, 124, 127, 117]

def rpuzzle_tail() -> +List<U32>:
  [136, 172]

def rpuzzle_build(+value: +List<U32>, hash_op: Maybe<&2, U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match hash_op:
    case None{}:
      Done{List.append(&2, U32, rpuzzle_head(), List.append(&2, U32, Templates.push_data(value), rpuzzle_tail()))}
    case Some{op}:
      Done{List.append(&2, U32, rpuzzle_head(), List.append(&2, U32, [op], List.append(&2, U32, Templates.push_data(value), rpuzzle_tail())))}

def rpuzzle_value_check(+value: +List<U32>, hash_op: Maybe<&2, U32>, is_empty: Bool, ok75: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match is_empty:
    case True{}:
      Fail{Common.Invalid{"rpuzzle value must be non-empty"}}
    case False{}:
      match ok75:
        case True{}:
          rpuzzle_build(value, hash_op)
        case False{}:
          Fail{Common.Invalid{"rpuzzle value push must be <= 75 bytes (direct push)"}}

def rpuzzle_exact_digest_size(n: Nat, +value: +List<U32>) -> Bool:
  (Nat.is_eq(List.length(&2, U32, value), n) && Validated.bytes_ok(value))

def rpuzzle_valid_value(t: RPuzzleType, +value: +List<U32>) -> Bool:
  match t:
    case RPuzzleRaw{}:
      Validated.bytes_ok(value)
    case RPuzzleSha1{}:
      rpuzzle_exact_digest_size(20n, value)
    case RPuzzleSha256{}:
      rpuzzle_exact_digest_size(32n, value)
    case RPuzzleHash256{}:
      rpuzzle_exact_digest_size(32n, value)
    case RPuzzleRipeMd160{}:
      rpuzzle_exact_digest_size(20n, value)
    case RPuzzleHash160{}:
      rpuzzle_exact_digest_size(20n, value)

def rpuzzle_checked_build(ok: Bool, puzzle_type: RPuzzleType, +value: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case True{}:
      rpuzzle_value_check(value, rpuzzle_hash_op(puzzle_type), Nat.is_eq(List.length(&2, U32, value), 0n), Nat.is_lt(List.length(&2, U32, value), 76n))
    case False{}:
      Fail{Common.Invalid{"rpuzzle value has an invalid digest width or byte"}}

def rpuzzle_lock_bytes(lock: RPuzzleLock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match lock:
    case RPuzzleLock{+puzzle_type, +value}:
      rpuzzle_checked_build(rpuzzle_valid_value(puzzle_type, value), puzzle_type, value)

# Alias routing to the same digest-width and octet-validated builder (v2 public surface).
def rpuzzle_lock_bytes_checked(lock: RPuzzleLock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  rpuzzle_lock_bytes(lock)

def instr_push_nonempty_go(+data: +List<U32>, ok: Bool) -> Maybe<&2, +List<U32>>:
  match ok:
    case True{}:
      Some{data}
    case False{}:
      None{}

def instr_push_nonempty(+data: +List<U32>) -> Maybe<&2, +List<U32>>:
  instr_push_nonempty_go(data, Validated.count_at_least(1n, data))

def instr_push_direct_minimal(i: ScriptBin.Instruction) -> Maybe<&2, +List<U32>>:
  match i:
    case ScriptBin.Push{encoding, +data, +offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          match nonminimal:
            case True{}:
              None{}
            case False{}:
              instr_push_nonempty(data)
        case _:
          None{}
    case _:
      None{}

def recognize_rpuzzle_done(ok_cs: Bool, rest5: +List<ScriptBin.Instruction>, +value: +List<U32>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok_cs:
    case True{}:
      match rest5:
        case Nil{}:
          Done{RPuzzleLock{puzzle_type, value}}
        case _:
          Fail{Common.Invalid{"rpuzzle lock script must be exactly the template"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_CHECKSIG (0xac)"}}
def recognize_rpuzzle_checksig(ok_eq: Bool, rest4: +List<ScriptBin.Instruction>, +value: +List<U32>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok_eq:
    case True{}:
      match rest4:
        case i5 <> rest5:
          recognize_rpuzzle_done(instr_object_ok(i5, 172), rest5, value, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing OP_CHECKSIG"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_EQUALVERIFY (0x88)"}}
def recognize_rpuzzle_eqverify(rest3: +List<ScriptBin.Instruction>, +value: +List<U32>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match rest3:
    case i4 <> rest4:
      recognize_rpuzzle_checksig(instr_object_ok(i4, 136), rest4, value, puzzle_type)
    case Nil{}:
      Fail{Common.Invalid{"rpuzzle lock script: missing OP_EQUALVERIFY"}}
def recognize_rpuzzle_value(ok: Bool, rest: +List<ScriptBin.Instruction>, +value: +List<U32>, type_: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      recognize_rpuzzle_eqverify(rest, value, type_)
    case False{}:
      Fail{Common.Invalid{"rpuzzle value has an invalid digest width or byte"}}

def recognize_rpuzzle_pushed(rest3: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType, push: Maybe<&2, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match push:
    case Some{+value}:
      recognize_rpuzzle_value(rpuzzle_valid_value(puzzle_type, value), rest3, value, puzzle_type)
    case None{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected a minimal direct push of the value bytes"}}
def recognize_rpuzzle_push(rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match rest:
    case i3 <> rest3:
      recognize_rpuzzle_pushed(rest3, puzzle_type, instr_push_direct_minimal(i3))
    case Nil{}:
      Fail{Common.Invalid{"rpuzzle lock script: missing the value push"}}
def recognize_rpuzzle_hashop_ok(rest2: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType, ok: Bool) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      recognize_rpuzzle_push(rest2, puzzle_type)
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: hash op does not match the puzzle type"}}
def recognize_rpuzzle_hashop(rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match rest:
    case i <> rest2:
      recognize_rpuzzle_hashop_ok(rest2, puzzle_type, rpuzzle_hash_op_matches(puzzle_type, i))
    case Nil{}:
      Fail{Common.Invalid{"rpuzzle lock script: missing the hash op"}}
def recognize_rpuzzle_after_drop(rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match puzzle_type:
    case RPuzzleRaw{}:
      recognize_rpuzzle_push(rest, puzzle_type)
    case _:
      recognize_rpuzzle_hashop(rest, puzzle_type)
def recognize_rpuzzle_drop(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      recognize_rpuzzle_after_drop(rest, puzzle_type)
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_DROP (0x75)"}}
def recognize_rpuzzle_split3(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_drop(instr_object_ok(i, 117), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_SPLIT (0x7f)"}}
def recognize_rpuzzle_swap(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_split3(instr_object_ok(i, 127), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_SWAP (0x7c)"}}
def recognize_rpuzzle_split2(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_swap(instr_object_ok(i, 124), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_SPLIT (0x7f)"}}
def recognize_rpuzzle_op1(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_split2(instr_object_ok(i, 127), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_1 (0x51)"}}
def recognize_rpuzzle_nip(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_op1(instr_small_int_eq(i, 81), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_NIP (0x77)"}}
def recognize_rpuzzle_split1(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_nip(instr_object_ok(i, 119), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_SPLIT (0x7f)"}}
def recognize_rpuzzle_op3_ok(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_split1(instr_object_ok(i, 127), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_3 (0x53)"}}
def recognize_rpuzzle_over_ok(ok: Bool, rest: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match ok:
    case True{}:
      match rest:
        case i <> rest2:
          recognize_rpuzzle_op3_ok(instr_small_int_eq(i, 83), rest2, puzzle_type)
        case Nil{}:
          Fail{Common.Invalid{"rpuzzle lock script: missing follow-on opcodes"}}
    case False{}:
      Fail{Common.Invalid{"rpuzzle lock script: expected OP_OVER (0x78)"}}
def recognize_rpuzzle_over(instrs: +List<ScriptBin.Instruction>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match instrs:
    case i <> rest:
      recognize_rpuzzle_over_ok(instr_object_ok(i, 120), rest, puzzle_type)
    case Nil{}:
      Fail{Common.Invalid{"rpuzzle lock script: empty script"}}


def recognize_rpuzzle_script(+script: ScriptBin.Script, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match script:
    case ScriptBin.Script{instructions}:
      recognize_rpuzzle_over(instructions, puzzle_type)

def recognize_rpuzzle_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  match parsed:
    case Done{script}:
      recognize_rpuzzle_script(script, puzzle_type)
    case Fail{e}:
      Fail{Common.Invalid{"script failed to parse"}}

def recognize_rpuzzle_bytes(+bs: +List<U32>, +puzzle_type: RPuzzleType) -> Result<&2, &2, Common.Diagnostic, RPuzzleLock>:
  recognize_rpuzzle_parsed(ScriptBin.parse_script(bs), puzzle_type)

# unlock: <sig-blob> <sec> two pushes, sig blob = DER ++ one sighash byte
def rpuzzle_unlock_bytes_der(ok_sighash: Bool, enc: Result<&2, &2, Der.DerError, +List<U32>>, +sighash_type: U32, sec_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok_sighash:
    case True{}:
      match enc:
        case Done{der}:
          Done{List.append(&2, U32, Templates.push_data(List.append(&2, U32, der, [sighash_type])), Templates.push_data(sec_bytes))}
        case Fail{e}:
          Fail{Common.Invalid{"signature DER encoding failed"}}
    case False{}:
      Fail{Common.Invalid{"sighash type must be one byte (0-255)"}}

def rpuzzle_unlock_bytes(unlock: RPuzzleUnlock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match unlock:
    case RPuzzleUnlock{+signature, +sighash_type, sec}:
      match sec:
        case Templates.SecPubKey{sec}:
          rpuzzle_unlock_bytes_der(U32.is_lt(sighash_type, 256), Der.der_encode(signature), sighash_type, sec)

def make_rpuzzle_unlock_parsed(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +sighash_type: U32, sec: Templates.SecPubKey) -> Result<&2, &2, Common.Diagnostic, RPuzzleUnlock>:
  match parsed:
    case Done{signature}:
      Done{RPuzzleUnlock{signature, sighash_type, sec}}
    case Fail{e}:
      Fail{Common.Invalid{"rpuzzle unlock: signature is not a valid DER blob"}}

def make_rpuzzle_unlock(+der_bytes: +List<U32>, +sighash_type: U32, sec: Templates.SecPubKey) -> Result<&2, &2, Common.Diagnostic, RPuzzleUnlock>:
  make_rpuzzle_unlock_parsed(Der.der_parse(der_bytes), sighash_type, sec)


# --------------------------------------------------------------------------
# BRC-18 (False Return, non-spendable record) and BRC-19 (True Return,
# spendable, one satoshi) — DISTINCT types and recognizers.
# --------------------------------------------------------------------------

type FalseReturn is Data:
  FalseReturn{data: +List<+List<U32>>}

type TrueReturn is Data:
  TrueReturn{data: +List<+List<U32>>}

# Internal carrier for the shared recognizer engine; typed wrappers convert.
type ReturnData is Data:
  ReturnData{data: +List<+List<U32>>}

def false_return_bytes(r: FalseReturn) -> +List<U32>:
  match r:
    case FalseReturn{+data}:
      List.append(&2, U32, [0, 106], encode_fields(data, Nil{}))

def true_return_bytes(r: TrueReturn) -> +List<U32>:
  match r:
    case TrueReturn{+data}:
      List.append(&2, U32, [81, 106], encode_fields(data, Nil{}))

def instr_field_smallrange(+opcode: U32, ge81: Bool, le96: Bool) -> Maybe<&2, +List<U32>>:
  match ge81:
    case True{}:
      match le96:
        case True{}:
          Some{[U32.sub(opcode, 80)]}
        case False{}:
          None{}
    case False{}:
      None{}

def instr_field(i: ScriptBin.Instruction) -> Maybe<&2, +List<U32>>:
  match i:
    case ScriptBin.SmallInt{+opcode, +offset}:
      match opcode:
        case 0:
          Some{Nil{}}
        case 79:
          Some{[129]}
        case _:
          instr_field_smallrange(opcode, U32.is_ge(opcode, 81), U32.is_le(opcode, 96))
    case ScriptBin.Push{encoding, +data, +offset, nonminimal}:
      match nonminimal:
        case True{}:
          None{}
        case False{}:
          Some{data}
    case _:
      None{}

def return_fields_go(+instrs: +List<ScriptBin.Instruction>, field: Maybe<&2, +List<U32>>, is_false: Bool, +acc: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match instrs:
    case Nil{}:
      match field:
        case Some{f}:
          Done{ReturnData{reverse_fields(f <> acc)}}
        case None{}:
          Done{ReturnData{reverse_fields(acc)}}
    case i <> rest:
      match field:
        case Some{f}:
          return_fields_go(rest, instr_field(i), is_false, f <> acc)
        case None{}:
          Fail{Common.Invalid{"return script: expected a minimal data push after OP_RETURN"}}

def return_fields_all(+instrs: +List<ScriptBin.Instruction>, is_false: Bool, +acc: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match instrs:
    case Nil{}:
      Done{ReturnData{reverse_fields(acc)}}
    case i <> rest:
      return_fields_go(rest, instr_field(i), is_false, acc)

def return_ret(ok1: Bool, rest1: +List<ScriptBin.Instruction>, is_false: Bool) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match ok1:
    case True{}:
      return_fields_all(rest1, is_false, Nil{})
    case False{}:
      Fail{Common.Invalid{"return script: expected OP_RETURN (0x6a)"}}

def false_return_head_fail(is_false: Bool) -> Common.Diagnostic:
  match is_false:
    case True{}:
      Common.Invalid{"BRC-18: expected OP_0 (0x00) as the first opcode"}
    case False{}:
      Common.Invalid{"BRC-19: expected OP_1 (0x51) as the first opcode"}

def return_head(ok0: Bool, rest0: +List<ScriptBin.Instruction>, is_false: Bool) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match ok0:
    case True{}:
      match rest0:
        case i1 <> rest1:
          return_ret(instr_object_ok(i1, 106), rest1, is_false)
        case Nil{}:
          Fail{Common.Invalid{"return script: missing OP_RETURN"}}
    case False{}:
      Fail{false_return_head_fail(is_false)}

def recognize_return_instrs(instrs: +List<ScriptBin.Instruction>, is_false: Bool, +expected_first: U32) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match instrs:
    case i0 <> rest0:
      return_head(instr_small_int_eq(i0, expected_first), rest0, is_false)
    case Nil{}:
      Fail{Common.Invalid{"return script: empty script"}}

def recognize_return_script(+script: ScriptBin.Script, is_false: Bool, +expected_first: U32) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match script:
    case ScriptBin.Script{instructions}:
      recognize_return_instrs(instructions, is_false, expected_first)

def recognize_return_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, is_false: Bool, +expected_first: U32) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  match parsed:
    case Done{script}:
      recognize_return_script(script, is_false, expected_first)
    case Fail{e}:
      Fail{Common.Invalid{"script failed to parse"}}

def recognize_return_bytes(+bs: +List<U32>, is_false: Bool, +expected_first: U32) -> Result<&2, &2, Common.Diagnostic, ReturnData>:
  recognize_return_parsed(ScriptBin.parse_script(bs), is_false, expected_first)

def recognize_false_typed(r: Result<&2, &2, Common.Diagnostic, ReturnData>) -> Result<&2, &2, Common.Diagnostic, FalseReturn>:
  match r:
    case Done{d}:
      match d:
        case ReturnData{data}:
          Done{FalseReturn{data}}
    case Fail{e}:
      Fail{e}

def recognize_true_typed(r: Result<&2, &2, Common.Diagnostic, ReturnData>) -> Result<&2, &2, Common.Diagnostic, TrueReturn>:
  match r:
    case Done{d}:
      match d:
        case ReturnData{data}:
          Done{TrueReturn{data}}
    case Fail{e}:
      Fail{e}

def recognize_false_return_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, FalseReturn>:
  recognize_false_typed(recognize_return_bytes(bs, True{}, 0))

def recognize_true_return_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, TrueReturn>:
  recognize_true_typed(recognize_return_bytes(bs, False{}, 81))


# --------------------------------------------------------------------------
# BRC-47: Bare Multi-Signature (M-of-N; M and N are SmallInt opcodes)
# --------------------------------------------------------------------------

type MultisigLock is Data:
  MultisigLock{m: U32, n: U32, keys: +List<Templates.SecPubKey>}

type MultisigUnlock is Data:
  MultisigUnlock{+signatures: +List<+List<U32>>}

type KeySplit is Data:
  KeySplit{keys: +List<Templates.SecPubKey>, n: U32, +rest: +List<ScriptBin.Instruction>}

def encode_key(+k: Templates.SecPubKey, acc: +List<U32>) -> +List<U32>:
  match k:
    case Templates.SecPubKey{sec}:
      List.append(&2, U32, acc, Templates.push_data(sec))

def encode_keys(+keys: +List<Templates.SecPubKey>, acc: +List<U32>) -> +List<U32>:
  match keys:
    case Nil{}:
      acc
    case Con{+h, t}:
      encode_keys(t, encode_key(h, acc))

def multisig_build(+m: U32, +n: U32, +keys: +List<Templates.SecPubKey>, m_ge: Bool, m_le: Bool, mn_le: Bool, n_le: Bool, count_ok: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match m_ge:
    case True{}:
      match m_le:
        case True{}:
          match mn_le:
            case True{}:
              match n_le:
                case True{}:
                  match count_ok:
                    case True{}:
                      Done{List.append(&2, U32, List.append(&2, U32, [U32.add(80, m)], encode_keys(keys, Nil{})), [U32.add(80, n), 174])}
                    case False{}:
                      Fail{Common.Invalid{"multisig: number of keys must equal N"}}
                case False{}:
                  Fail{Common.Invalid{"multisig: N must be <= 16"}}
            case False{}:
              Fail{Common.Invalid{"multisig: M must be <= N"}}
        case False{}:
          Fail{Common.Invalid{"multisig: M must be <= 16"}}
    case False{}:
      Fail{Common.Invalid{"multisig: M must be >= 1"}}

def multisig_lock_bytes(lock: MultisigLock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match lock:
    case MultisigLock{+m, +n, +keys}:
      multisig_build(m, n, keys, U32.is_ge(m, 1), U32.is_le(m, 16), U32.is_le(m, n), U32.is_le(n, 16), U32.is_eq(U32.from_nat(List.length(&2, Templates.SecPubKey, keys)), n))

def reverse_keys(+xs: +List<Templates.SecPubKey>) -> +List<Templates.SecPubKey>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{+h, t}:
      List.append(&2, Templates.SecPubKey, reverse_keys(t), [h])

def make_sec_key_go(+blob: +List<U32>, ok: Bool) -> Maybe<&2, Templates.SecPubKey>:
  match ok:
    case True{}:
      Some{Templates.SecPubKey{blob}}
    case False{}:
      None{}

def make_sec_key(+blob: +List<U32>) -> Maybe<&2, Templates.SecPubKey>:
  make_sec_key_go(blob, Templates.sec_pubkey_ok(blob))

def make_sec_key_of(m: Maybe<&2, +List<U32>>) -> Maybe<&2, Templates.SecPubKey>:
  match m:
    case Some{blob}:
      make_sec_key(blob)
    case None{}:
      None{}

def collect_sec_keys(+instrs: +List<ScriptBin.Instruction>, +acc: +List<Templates.SecPubKey>, n_small: Maybe<&2, U32>, sec: Maybe<&2, Templates.SecPubKey>) -> Maybe<&2, KeySplit>:
  match instrs:
    case Nil{}:
      None{}
    case i <> rest:
      match rest:
        case Nil{}:
          match n_small:
            case Some{n}:
              Some{KeySplit{reverse_keys(acc), n, Nil{}}}
            case None{}:
              None{}
        case +i2 <> rest2:
          match n_small:
            case Some{n}:
              Some{KeySplit{reverse_keys(acc), n, i2 <> rest2}}
            case None{}:
              match sec:
                case Some{k}:
                  collect_sec_keys(i2 <> rest2, Con{k, acc}, instr_small_int_value(i2), make_sec_key_of(instr_push_direct_sized(i2, 33n, 65n)))
                case None{}:
                  None{}

def multisig_checksig(ok: Bool, rest2: +List<ScriptBin.Instruction>, m: U32, n: U32, +keys: +List<Templates.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match ok:
    case True{}:
      match rest2:
        case Nil{}:
          Done{MultisigLock{m, n, keys}}
        case _:
          Fail{Common.Invalid{"multisig: exactly the template, ending in OP_CHECKMULTISIG"}}
    case False{}:
      Fail{Common.Invalid{"multisig: expected OP_CHECKMULTISIG (0xae)"}}

def multisig_rest_check(+rest: +List<ScriptBin.Instruction>, m: U32, n: U32, +keys: +List<Templates.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match rest:
    case i <> rest2:
      multisig_checksig(instr_object_ok(i, 174), rest2, m, n, keys)
    case Nil{}:
      Fail{Common.Invalid{"multisig: missing OP_CHECKMULTISIG"}}

def multisig_mn_check(m: U32, n: U32, +rest: +List<ScriptBin.Instruction>, +keys: +List<Templates.SecPubKey>, mn_ok: Bool, n_ok: Bool, count_ok: Bool) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match mn_ok:
    case True{}:
      match n_ok:
        case True{}:
          match count_ok:
            case True{}:
              multisig_rest_check(rest, m, n, keys)
            case False{}:
              Fail{Common.Invalid{"multisig: number of keys must equal N"}}
        case False{}:
          Fail{Common.Invalid{"multisig: N must be in 1..16"}}
    case False{}:
      Fail{Common.Invalid{"multisig: M must be <= N"}}

def multisig_mn_computed(+m: U32, +n: U32, +rest: +List<ScriptBin.Instruction>, +keys: +List<Templates.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  multisig_mn_check(m, n, rest, keys, U32.is_le(m, n), U32.is_ge(n, 1) && U32.is_le(n, 16), U32.is_eq(U32.from_nat(List.length(&2, Templates.SecPubKey, keys)), n))

def multisig_keysplit(m: U32, ks: Maybe<&2, KeySplit>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match ks:
    case Some{split}:
      match split:
        case KeySplit{keys, n, rest}:
          multisig_mn_computed(m, n, rest, keys)
    case None{}:
      Fail{Common.Invalid{"multisig: malformed key pushes"}}

def recognize_multisig_keys(+rest0: +List<ScriptBin.Instruction>, mval: U32) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match rest0:
    case Nil{}:
      Fail{Common.Invalid{"multisig: no keys present"}}
    case +j <> restj:
      multisig_keysplit(mval, collect_sec_keys(rest0, Nil{}, instr_small_int_value(j), make_sec_key_of(instr_push_direct_sized(j, 33n, 65n))))

def recognize_multisig_m_range(rest0: +List<ScriptBin.Instruction>, mval: U32, ge1: Bool, le16: Bool) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match ge1:
    case True{}:
      match le16:
        case True{}:
          recognize_multisig_keys(rest0, mval)
        case False{}:
          Fail{Common.Invalid{"multisig: M must be <= 16"}}
    case False{}:
      Fail{Common.Invalid{"multisig: M must be >= 1"}}

def recognize_multisig_m(rest0: +List<ScriptBin.Instruction>, m: Maybe<&2, U32>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match m:
    case Some{+mval}:
      recognize_multisig_m_range(rest0, mval, U32.is_ge(mval, 1), U32.is_le(mval, 16))
    case None{}:
      Fail{Common.Invalid{"multisig: first opcode must be OP_1..OP_16 (small integer)"}}

def recognize_multisig_instrs(instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match instrs:
    case i0 <> rest0:
      recognize_multisig_m(rest0, instr_small_int_value(i0))
    case Nil{}:
      Fail{Common.Invalid{"multisig: empty script"}}

def recognize_multisig_script(+script: ScriptBin.Script) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match script:
    case ScriptBin.Script{instructions}:
      recognize_multisig_instrs(instructions)

def recognize_multisig_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  match parsed:
    case Done{script}:
      recognize_multisig_script(script)
    case Fail{e}:
      Fail{Common.Invalid{"script failed to parse"}}

def recognize_multisig_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, MultisigLock>:
  recognize_multisig_parsed(ScriptBin.parse_script(bs))

# unlock: OP_0 followed by M signature pushes (each DER ++ one sighash byte)
def multisig_der_ok(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>) -> Bool:
  match parsed:
    case Done{sig}:
      True{}
    case Fail{err}:
      False{}

def multisig_unlock_sig_ok.der(split: Maybe<Templates.SigSplit>) -> Bool:
  match split:
    case Some{Templates.SigSplit{der, scope}}:
      multisig_der_ok(Der.der_parse(der))
    case None{}:
      False{}

def multisig_unlock_sig_ok.gate(ok: Bool, +s: +List<U32>) -> Bool:
  match ok:
    case True{}:
      multisig_unlock_sig_ok.der(Templates.split_last(s))
    case False{}:
      False{}

def multisig_unlock_sig_ok(+s: +List<U32>) -> Bool:
  multisig_unlock_sig_ok.gate((Validated.count_at_least(9n, s) && Common.exactly_n_or_less(73n, s) && Validated.bytes_ok(s)), s)

def encode_sigs(+sigs: +List<+List<U32>>, acc: +List<U32>) -> +List<U32>:
  match sigs:
    case Nil{}:
      acc
    case Con{+h, t}:
      encode_sigs(t, List.append(&2, U32, acc, min_push_data(h)))

def all_sigs_ok(+sigs: +List<+List<U32>>) -> Bool:
  match sigs:
    case Nil{}:
      True{}
    case Con{+h, t}:
      (multisig_unlock_sig_ok(h) && all_sigs_ok(t))

def multisig_unlock_sig_scan(+sigs: +List<+List<U32>>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case True{}:
      Done{List.append(&2, U32, [0], encode_sigs(sigs, Nil{}))}
    case False{}:
      Fail{Common.Invalid{"multisig: each signature must be a DER blob plus sighash type byte (9..73 bytes)"}}


# --------------------------------------------------------------------------
# BRC-48: Pay to Push Drop — fields min-pushed, spec drop order, P2PK lock
# --------------------------------------------------------------------------

type PushDropLock is Data:
  PushDropLock{fields: +List<+List<U32>>, sec: Templates.SecPubKey}

type PushDropUnlock is Data:
  PushDropUnlock{signature: Der.DerSignature, sighash_type: U32}

type FieldSplit is Data:
  FieldSplit{fields: +List<+List<U32>>, +rest: +List<ScriptBin.Instruction>}

def multisig_unlock_check(+sigs: +List<+List<U32>>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case True{}:
      multisig_unlock_sig_scan(sigs, all_sigs_ok(sigs))
    case False{}:
      Fail{Common.Invalid{"multisig: at most 16 signatures"}}

def replicate_2drop(k: Nat) -> +List<U32>:
  match k:
    case 0n:
      Nil{}
    case 1n+p:
      109 <> replicate_2drop(p)

def drop_ops_go(+n: Nat, odd: Bool) -> +List<U32>:
  match odd:
    case True{}:
      List.append(&2, U32, [117], replicate_2drop(Nat.div(Nat.sub(n, 1n), 2n)))
    case False{}:
      replicate_2drop(Nat.div(n, 2n))

def drop_ops(+n: Nat) -> +List<U32>:
  drop_ops_go(n, Nat.is_eq(Nat.mod(n, 2n), 1n))

def build_pushdrop(+fields: +List<+List<U32>>, +sec_bytes: +List<U32>, +pushed_fields: +List<U32>, +drops: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  Done{List.append(&2, U32, pushed_fields, List.append(&2, U32, drops, List.append(&2, U32, Templates.push_data(sec_bytes), [172])))}

def pushdrop_build(+fields: +List<+List<U32>>, empty: Bool, sec: Templates.SecPubKey) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match empty:
    case True{}:
      Fail{Common.Invalid{"pushdrop: at least one field is required"}}
    case False{}:
      match sec:
        case Templates.SecPubKey{sec}:
          build_pushdrop(fields, sec, encode_fields(fields, Nil{}), drop_ops(List.length(&2, +List<U32>, fields)))

def pushdrop_lock_bytes(lock: PushDropLock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match lock:
    case PushDropLock{+fields, +sec}:
      pushdrop_build(fields, Nat.is_eq(List.length(&2, +List<U32>, fields), 0n), sec)

def instr_or_drop(+instrs: +List<ScriptBin.Instruction>) -> Maybe<&2, +List<U32>>:
  match instrs:
    case Nil{}:
      None{}
    case i <> rest:
      instr_field(i)

def pushdrop_collect_stop_opcode(i: ScriptBin.Instruction, rest: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>, opcode: U32) -> Maybe<&2, FieldSplit>:
  match opcode:
    case 117:
      Some{FieldSplit{reverse_fields(acc), i <> rest}}
    case 109:
      Some{FieldSplit{reverse_fields(acc), i <> rest}}
    case _:
      None{}

def pushdrop_collect_stop(i: ScriptBin.Instruction, rest: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>) -> Maybe<&2, FieldSplit>:
  match i:
    case ScriptBin.ObjectCode{+opcode, +offset, +disabled}:
      pushdrop_collect_stop_opcode(i, rest, acc, opcode)
    case _:
      None{}

def pushdrop_collect(+instrs: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>, field: Maybe<&2, +List<U32>>) -> Maybe<&2, FieldSplit>:
  match instrs:
    case Nil{}:
      None{}
    case i <> rest:
      match field:
        case Some{f}:
          pushdrop_collect(rest, f <> acc, instr_or_drop(rest))
        case None{}:
          pushdrop_collect_stop(i, rest, acc)

def collect_pushdrop_fields(+instrs: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>) -> Maybe<&2, FieldSplit>:
  match instrs:
    case Nil{}:
      None{}
    case i <> rest:
      pushdrop_collect(instrs, acc, instr_field(i))

# Drop chain: consumes the spec-ordered drop ops, stopping AT the
# locking pubkey push (which must exist and be a direct 33/65-byte push).
def pushdrop_drops_go(+instrs: +List<ScriptBin.Instruction>, _s1: Unit, _s2: Unit, phase_odd: Bool, remaining: Nat, sec_push: Maybe<&2, +List<U32>>, is117: Bool, is109: Bool) -> Maybe<&2, +List<ScriptBin.Instruction>>:
  match instrs:
    case Nil{}:
      match phase_odd:
        case True{}:
          None{}
        case False{}:
          match remaining:
            case 0n:
              Some{Nil{}}
            case _:
              None{}
    case i <> rest:
      match rest:
        case Nil{}:
          match phase_odd:
            case True{}:
              None{}
            case False{}:
              match remaining:
                case 0n:
                  match sec_push:
                    case Some{blob}:
                      Some{Con{i, Nil{}}}
                    case None{}:
                      None{}
                case _:
                  None{}
        case +i2 <> _rest2:
          match phase_odd:
            case True{}:
              match sec_push:
                case Some{blob}:
                  None{}
                case None{}:
                  match is117:
                    case True{}:
                      pushdrop_drops_go(rest, Unit{}, Unit{}, False{}, Nat.sub(remaining, 1n), instr_push_direct_sized(i2, 33n, 65n), instr_object_ok(i2, 117), instr_object_ok(i2, 109))
                    case False{}:
                      None{}
            case False{}:
              match remaining:
                case 0n:
                  match sec_push:
                    case Some{blob}:
                      Some{i <> rest}
                    case None{}:
                      None{}
                case 1n+r:
                  match sec_push:
                    case Some{blob}:
                      None{}
                    case None{}:
                      match is109:
                        case True{}:
                          pushdrop_drops_go(rest, Unit{}, Unit{}, False{}, Nat.sub(remaining, 2n), instr_push_direct_sized(i2, 33n, 65n), instr_object_ok(i2, 117), instr_object_ok(i2, 109))
                        case False{}:
                          None{}

def pushdrop_made_key_go(+fields: +List<+List<U32>>, sec: Maybe<&2, Templates.SecPubKey>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match sec:
    case Some{sec_v}:
      Done{PushDropLock{fields, sec_v}}
    case None{}:
      Fail{Common.Invalid{"pushdrop: pubkey push must be 33 or 65 bytes, all < 256"}}




def pushdrop_made_key(+fields: +List<+List<U32>>, +blob: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  pushdrop_made_key_go(fields, make_sec_key(blob))




def pushdrop_made(+fields: +List<+List<U32>>, +blob: +List<U32>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match ok:
    case True{}:
      pushdrop_made_key(fields, blob)
    case False{}:
      Fail{Common.Invalid{"pushdrop: expected OP_CHECKSIG (0xac)"}}




def pushdrop_sec_checksig(rest2: +List<ScriptBin.Instruction>, +fields: +List<+List<U32>>, +blob: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match rest2:
    case i <> rest3:
      match rest3:
        case Nil{}:
          pushdrop_made(fields, blob, instr_object_ok(i, 172))
        case _:
          Fail{Common.Invalid{"pushdrop: exactly the template, ending in OP_CHECKSIG"}}
    case Nil{}:
      Fail{Common.Invalid{"pushdrop: missing OP_CHECKSIG"}}




def pushdrop_sec_check(rest2: +List<ScriptBin.Instruction>, +fields: +List<+List<U32>>, sec: Maybe<&2, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match sec:
    case Some{blob}:
      pushdrop_sec_checksig(rest2, fields, blob)
    case None{}:
      Fail{Common.Invalid{"pushdrop: expected a direct-push 33 or 65 byte pubkey"}}




def pushdrop_sec(+rest: +List<ScriptBin.Instruction>, fields: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match rest:
    case i <> rest2:
      pushdrop_sec_check(rest2, fields, instr_push_direct_sized(i, 33n, 65n))
    case Nil{}:
      Fail{Common.Invalid{"pushdrop: missing the locking pubkey push"}}




def recognize_pushdrop_after(drops: Maybe<&2, +List<ScriptBin.Instruction>>, +fields: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match drops:
    case Some{rest2}:
      pushdrop_sec(rest2, fields)
    case None{}:
      Fail{Common.Invalid{"pushdrop: drop ops must be the spec order (DROP then 2DROP* for odd N, 2DROP* for even N)"}}

def recognize_pushdrop_drops(rest: +List<ScriptBin.Instruction>, +fields: +List<+List<U32>>, odd: Bool) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match rest:
    case +i2 <> rest2:
      recognize_pushdrop_after(pushdrop_drops_go(rest, Unit{}, Unit{}, odd, List.length(&2, +List<U32>, fields), instr_push_direct_sized(i2, 33n, 65n), instr_object_ok(i2, 117), instr_object_ok(i2, 109)), fields)
    case Nil{}:
      Fail{Common.Invalid{"pushdrop: expected the drop ops"}}

def recognize_pushdrop_odd(+rest: +List<ScriptBin.Instruction>, +fields: +List<+List<U32>>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  recognize_pushdrop_drops(rest, fields, Nat.is_eq(Nat.mod(List.length(&2, +List<U32>, fields), 2n), 1n))

def recognize_pushdrop_collected(split: Maybe<&2, FieldSplit>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match split:
    case Some{split_v}:
      match split_v:
        case FieldSplit{fields, rest}:
          recognize_pushdrop_odd(rest, fields)
    case None{}:
      Fail{Common.Invalid{"pushdrop: data pushes must end at the DROP ops"}}

def recognize_pushdrop_instrs(instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  recognize_pushdrop_collected(collect_pushdrop_fields(instrs, Nil{}))

def recognize_pushdrop_script(+script: ScriptBin.Script) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match script:
    case ScriptBin.Script{instructions}:
      recognize_pushdrop_instrs(instructions)

def recognize_pushdrop_parsed(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  match parsed:
    case Done{script}:
      recognize_pushdrop_script(script)
    case Fail{e}:
      Fail{Common.Invalid{"script failed to parse"}}

def recognize_pushdrop_bytes(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PushDropLock>:
  recognize_pushdrop_parsed(ScriptBin.parse_script(bs))

# unlock: single DER++sighash push
def pushdrop_unlock_bytes_der(ok_sighash: Bool, enc: Result<&2, &2, Der.DerError, +List<U32>>, +sighash_type: U32) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok_sighash:
    case True{}:
      match enc:
        case Done{der}:
          Done{Templates.push_data(List.append(&2, U32, der, [sighash_type]))}
        case Fail{e}:
          Fail{Common.Invalid{"signature DER encoding failed"}}
    case False{}:
      Fail{Common.Invalid{"sighash type must be one byte (0-255)"}}

def pushdrop_unlock_bytes(unlock: PushDropUnlock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match unlock:
    case PushDropUnlock{+signature, +sighash_type}:
      pushdrop_unlock_bytes_der(U32.is_lt(sighash_type, 256), Der.der_encode(signature), sighash_type)

def make_pushdrop_unlock_parsed(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +sighash_type: U32) -> Result<&2, &2, Common.Diagnostic, PushDropUnlock>:
  match parsed:
    case Done{signature}:
      Done{PushDropUnlock{signature, sighash_type}}
    case Fail{e}:
      Fail{Common.Invalid{"pushdrop unlock: signature push is not a valid DER blob"}}
def multisig_unlock_bytes(unlock: MultisigUnlock) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match unlock:
    case MultisigUnlock{+signatures}:
      multisig_unlock_check(signatures, Nat.is_le(List.length(&2, +List<U32>, signatures), 16n))

