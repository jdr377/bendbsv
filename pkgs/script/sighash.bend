import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize
import ./binary.bend as ScriptBin

# ==============================================================================
# BSV/ForkID (BIP-143-style) transaction digest preimage and hashing
# (bsv-plan-sighash-forkid)
#
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/TransactionSignature.ts
#     (formatBip143, bip143PrevoutsHash/SequencesHash/OutputsHash,
#      hashPrevouts/hashSequences/hashOutputs, OP_CODESEPARATOR semantics)
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#     (#requireTruthyTopStack, code-separator tracking through branches)
#   BIP-143 (the digest formula this format implements; the published corpus
#     is reproduced verbatim in LAWS.bend for cross-implementation pinning)
#   pkgs/primitives/hash.bend (Hash.hash256 = SHA256d used for BIP-143)
#
# Semantics (exact, from the reference):
#   Double-SHA256 of the serialization of:
#     1. nVersion (4 bytes LE)
#     2. hashPrevouts (32 bytes; ZERO when ANYONECANPAY)
#     3. hashSequence (32 bytes; ZERO when ANYONECANPAY, SIGHASH_SINGLE or
#        SIGHASH_NONE)
#     4. outpoint of the input being signed (32-byte txid in WIRE order +
#        4-byte LE output index)
#     5. scriptCode of the input (serialized as a script inside CTxOuts:
#        CompactSize length prefix + script bytes; the caller supplies the
#        already code-separator-stripped scriptCode)
#     6. value of the output spent by this input (8-byte LE)
#     7. nSequence of the input (4-byte LE)
#     8. hashOutputs (32 bytes; see below)
#     9. nLockTime (4 bytes LE)
#    10. sighash type (4 bytes LE, scope >>> 0)
#   hashOutputs:
#     * base type not SINGLE/NONE: dSHA256 of every output serialized as
#       (8-byte LE amount + CompactSize script length + script bytes)
#     * SIGHASH_SINGLE and inputIndex < outputs.length: dSHA256 of that
#       single output (same serialization)
#     * otherwise: 32 zero bytes
#
# API contract:
#   * Inputs and their txids are in WIRE order (as they appear on the wire);
#     no endianness flipping is performed anywhere.
#   * The current input's index is bounds-checked; an out-of-range index is
#     a typed Fail{InputIndexOutOfRange{}}, never a silent garbage digest.
#   * SINGLE with an out-of-range inputIndex is NOT an error — it is the
#     consensus-defined zero hashOutputs case.
#   * The caller supplies authenticated prior-output amount/script-derived
#     context via `outputs`/`inputs` — nothing here reads any ambient
#     environment (no cache is accepted; shared hash recomputation is a
#     caller-side optimization that must not change semantics).
#   * CODESEPARATOR support is compositional: `sighash_subscript` drops the
#     instructions up to (not including) the byte AFTER the last executed
#     OP_CODESEPARATOR and re-encodes the rest verbatim (parse/encode
#     roundtrips are byte-exact), which is the exact scriptCode the BSV
#     node digests after executing a code separator.
#   * Caches are deliberately not part of this API: (digest, preimage) are
#     a pure function of (transaction, input index, scope, scriptCode).
# ==============================================================================

type Input is Data:
  Input{txid: +List<U32>, vout: U32, sequence: U32}

type Output is Data:
  Output{satoshis: U64.U64, script: +List<U32>}

type SighashError is Data:
  InputIndexOutOfRange{}

def sighash_all() -> U32:
  1

def sighash_none() -> U32:
  2

def sighash_single() -> U32:
  3

def sighash_chronicle() -> U32:
  32

def sighash_forkid() -> U32:
  64

def sighash_anyonecanpay() -> U32:
  128

def u32_le_bytes(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def append_all(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def zero_hash() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def base_scope(+scope: U32) -> U32:
  U32.and(scope, 31)

def is_anyonecanpay(+scope: U32) -> Bool:
  U32.is_eq(U32.and(scope, 128), 128)

def is_single(+scope: U32) -> Bool:
  U32.is_eq(U32.and(scope, 31), 3)

def is_none(+scope: U32) -> Bool:
  U32.is_eq(U32.and(scope, 31), 2)

def sequence_bytes(inp: Input) -> +List<U32>:
  match inp:
    case Input{txid, vout, sequence}:
      u32_le_bytes(sequence)

def input_prevout_bytes(inp: Input) -> +List<U32>:
  match inp:
    case Input{txid, vout, sequence}:
      append_all(txid, u32_le_bytes(vout))

def all_prevouts_bytes(+inputs: +List<Input>) -> +List<U32>:
  match inputs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      append_all(input_prevout_bytes(h), all_prevouts_bytes(t))

def all_sequences_bytes(+inputs: +List<Input>) -> +List<U32>:
  match inputs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      append_all(sequence_bytes(h), all_sequences_bytes(t))

def hash_prevouts.go(+acp: Bool, +inputs: +List<Input>) -> +List<U32>:
  match acp:
    case True{}:
      zero_hash()
    case False{}:
      Hash.hash256(all_prevouts_bytes(inputs))

def hash_prevouts(+scope: U32, +inputs: +List<Input>) -> +List<U32>:
  hash_prevouts.go(is_anyonecanpay(scope), inputs)

def hash_sequences.go3(+single: Bool, +none: Bool, +inputs: +List<Input>) -> +List<U32>:
  match single:
    case True{}:
      zero_hash()
    case False{}:
      match none:
        case True{}:
          zero_hash()
        case False{}:
          Hash.hash256(all_sequences_bytes(inputs))

def hash_sequences.go2(+acp: Bool, +single: Bool, +none: Bool, +inputs: +List<Input>) -> +List<U32>:
  match acp:
    case True{}:
      zero_hash()
    case False{}:
      hash_sequences.go3(single, none, inputs)

def hash_sequences(+scope: U32, +inputs: +List<Input>) -> +List<U32>:
  hash_sequences.go2(is_anyonecanpay(scope), is_single(scope), is_none(scope), inputs)

def nth_input.zero(+inputs: +List<Input>, +n: U32, +zero: Bool) -> Result<&2, &2, SighashError, Input>:
  match inputs:
    case Nil{}:
      Fail{InputIndexOutOfRange{}}
    case Con{h, t}:
      match zero:
        case True{}:
          Done{h}
        case False{}:
          nth_input.zero(t, U32.sub(n, 1), U32.is_eq(U32.sub(n, 1), 0))

def nth_input(+inputs: +List<Input>, +n: U32) -> Result<&2, &2, SighashError, Input>:
  nth_input.zero(inputs, n, U32.is_eq(n, 0))

def nth_output.zero(+outputs: +List<Output>, +n: U32, +zero: Bool) -> Maybe<Output>:
  match outputs:
    case Nil{}:
      None{}
    case Con{h, t}:
      match zero:
        case True{}:
          Some{h}
        case False{}:
          nth_output.zero(t, U32.sub(n, 1), U32.is_eq(U32.sub(n, 1), 0))

def nth_output(+outputs: +List<Output>, +n: U32) -> Maybe<Output>:
  nth_output.zero(outputs, n, U32.is_eq(n, 0))

type KeepLen is Data:
  KeepLen{n: Nat, bs: +List<U32>}

def keep_len.acc(+h: U32, tail: KeepLen) -> KeepLen:
  match tail:
    case KeepLen{n, rest}:
      KeepLen{Nat.add(n, 1n), h <> rest}

def keep_len(+bs: +List<U32>) -> KeepLen:
  match bs:
    case Nil{}:
      KeepLen{0n, Nil{}}
    case Con{h, t}:
      keep_len.acc(h, keep_len(t))

def script_prefix_from_len(+n: Nat) -> +List<U32>:
  CompactSize.encode(U64.U64{U32.from_nat(n), 0})

def script_prefix.go(kl: KeepLen) -> +List<U32>:
  match kl:
    case KeepLen{n, rest}:
      append_all(script_prefix_from_len(n), rest)

def script_prefix(+script: +List<U32>) -> +List<U32>:
  script_prefix.go(keep_len(script))

def output_bytes.go(+satoshis: U64.U64, kl: KeepLen) -> +List<U32>:
  match kl:
    case KeepLen{n, script}:
      append_all(U64.to_le_bytes(satoshis), append_all(script_prefix_from_len(n), script))

def output_bytes(+o: Output) -> +List<U32>:
  match o:
    case Output{satoshis, script}:
      output_bytes.go(satoshis, keep_len(script))

def all_outputs_bytes(+outputs: +List<Output>) -> +List<U32>:
  match outputs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      append_all(output_bytes(h), all_outputs_bytes(t))

def hash_outputs_all(+outputs: +List<Output>) -> +List<U32>:
  Hash.hash256(all_outputs_bytes(outputs))

def hash_outputs.emit(+o: Output) -> +List<U32>:
  match o:
    case Output{satoshis, script}:
      Hash.hash256(output_bytes.go(satoshis, keep_len(script)))

def hash_outputs.single_hash(m: Maybe<Output>) -> +List<U32>:
  match m:
    case Some{o}:
      hash_outputs.emit(o)
    case None{}:
      zero_hash()

def hash_outputs.single(+outputs: +List<Output>, +input_index: U32) -> +List<U32>:
  hash_outputs.single_hash(nth_output(outputs, input_index))

def hash_outputs.scope_gate(+single: Bool, +none: Bool, +outputs: +List<Output>, +input_index: U32) -> +List<U32>:
  match single:
    case True{}:
      hash_outputs.single(outputs, input_index)
    case False{}:
      match none:
        case True{}:
          zero_hash()
        case False{}:
          hash_outputs_all(outputs)

def hash_outputs(+scope: U32, +outputs: +List<Output>, +input_index: U32) -> +List<U32>:
  hash_outputs.scope_gate(is_single(scope), is_none(scope), outputs, input_index)

# --------------------------------------------------------------------------
# preimage and digest
# --------------------------------------------------------------------------

def preimage_emit.go(+version: U32, +locktime: U32, +txid: +List<U32>, +vout: U32, +sequence: U32, +hp: +List<U32>, +hs: +List<U32>, +ho: +List<U32>, +subscript: +List<U32>, +source_satoshis: U64.U64, +scope: U32, kl: KeepLen) -> Result<&2, &2, SighashError, +List<U32>>:
  match kl:
    case KeepLen{slen, subscript2}:
      Done{
        append_all(u32_le_bytes(version),
          append_all(hp,
            append_all(hs,
              append_all(append_all(txid, u32_le_bytes(vout)),
                append_all(append_all(script_prefix_from_len(slen), subscript2),
                  append_all(U64.to_le_bytes(source_satoshis),
                    append_all(u32_le_bytes(sequence),
                      append_all(ho,
                        append_all(u32_le_bytes(locktime), u32_le_bytes(scope))))))))))
      }

def preimage_emit(+version: U32, +locktime: U32, +txid: +List<U32>, +vout: U32, +sequence: U32, +hp: +List<U32>, +hs: +List<U32>, +ho: +List<U32>, +subscript: +List<U32>, +source_satoshis: U64.U64, +scope: U32) -> Result<&2, &2, SighashError, +List<U32>>:
  preimage_emit.go(version, locktime, txid, vout, sequence, hp, hs, ho, subscript, source_satoshis, scope, keep_len(subscript))

def sighash_preimage.go(+version: U32, +locktime: U32, +inputs: +List<Input>, +outputs: +List<Output>, +input_index: U32, +subscript: +List<U32>, +source_satoshis: U64.U64, +scope: U32, r: Result<&2, &2, SighashError, Input>) -> Result<&2, &2, SighashError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cur}:
      match cur:
        case Input{txid, vout, sequence}:
          +hp = hash_prevouts(scope, inputs)
          +hs = hash_sequences(scope, inputs)
          +ho = hash_outputs(scope, outputs, input_index)
          preimage_emit(version, locktime, txid, vout, sequence, hp, hs, ho, subscript, source_satoshis, scope)

def sighash_preimage(+version: U32, +locktime: U32, +inputs: +List<Input>, +outputs: +List<Output>, +input_index: U32, +subscript: +List<U32>, +source_satoshis: U64.U64, +scope: U32) -> Result<&2, &2, SighashError, +List<U32>>:
  sighash_preimage.go(version, locktime, inputs, outputs, input_index, subscript, source_satoshis, scope, nth_input(inputs, input_index))

def sighash_digest.go(r: Result<&2, &2, SighashError, +List<U32>>) -> Result<&2, &2, SighashError, +List<U32>>:
  match r:
    case Done{preimage}:
      Done{Hash.hash256(preimage)}
    case Fail{e}:
      Fail{e}

def sighash_digest(+version: U32, +locktime: U32, +inputs: +List<Input>, +outputs: +List<Output>, +input_index: U32, +subscript: +List<U32>, +source_satoshis: U64.U64, +scope: U32) -> Result<&2, &2, SighashError, +List<U32>>:
  sighash_digest.go(sighash_preimage(version, locktime, inputs, outputs, input_index, subscript, source_satoshis, scope))

# --------------------------------------------------------------------------
# CODESEPARATOR support: the scriptCode after the last executed separator
# --------------------------------------------------------------------------

def u32_gte.go(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case EQ{}:
      True{}
    case GT{}:
      True{}

def u32_gte(+a: U32, +b: U32) -> Bool:
  u32_gte.go(U32.cmp(a, b))

def suffix_from.go(+keep: Bool, h: ScriptBin.Instruction, +rest: +List<ScriptBin.Instruction>, +keep_from: U32) -> +List<ScriptBin.Instruction>:
  match keep:
    case True{}:
      h <> rest
    case False{}:
      rest

def suffix_from(+insts: +List<ScriptBin.Instruction>, +keep_from: U32) -> +List<ScriptBin.Instruction>:
  match insts:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      suffix_from.go(u32_gte(ScriptBin.instruction_offset(h), keep_from), h, suffix_from(t, keep_from), keep_from)

def sighash_subscript.after(+offset: U32, +script: ScriptBin.Script) -> +List<U32>:
  match script:
    case ScriptBin.Script{instructions}:
      ScriptBin.encode_script(ScriptBin.Script{suffix_from(instructions, U32.add(offset, 1))})

# The scriptCode for a digest after executing an OP_CODESEPARATOR at byte
# offset `from_offset`; None means no separator executed (the whole script,
# re-encoded verbatim).
def sighash_subscript(+script: ScriptBin.Script, from_offset: Maybe<U32>) -> +List<U32>:
  match from_offset:
    case None{}:
      ScriptBin.encode_script(script)
    case Some{offset}:
      sighash_subscript.after(offset, script)
