import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize
import ./binary.bend as ScriptBin
import ./sighash.bend as Sighash

# ==============================================================================
# Legacy (OTDA) transaction-signature digest, activation-profile gated
# (bsv-plan-sighash-legacy)
#
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/TransactionSignature.ts
#     (formatOTDA, writeInputs/writeOutputs, originalScriptCode, formatBytes
#      CHRONICLE/FORKID selection, usesOtdaSingleBug)
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#     (#isDefinedHashType — base scope must be 1/2/3; #verifySignature — the
#      usesOtdaSingleBug substitution; lastCodeSeparator slicing is the
#      caller's job, exactly as it is for the ForkID path)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/BigNumber.ts
#   pkgs/script/sighash.bend (the BIP-143/FORKID sibling; API shape copied,
#     the FORKID fixtures there are unchanged and must stay green)
#
# ACTIVATION PROFILE (explicit context, never a silent guess)
# -----------------------------------------------------------
# select_profile(sighashForkIdEnabled, ignoreChronicle, scope) decides which
# digest algorithm a verifying context uses. The truth table is exactly the
# reference's formatBytes with added guards:
#   base scope (scope & 31) outside {1 ALL, 2 NONE, 3 SINGLE}
#                                                     -> UnsupportedProfile{base}
#   CHRONICLE (0x20) set and NOT ignoreChronicle      -> UseLegacy{}
#                                                        (Chronicle restores the
#                                                        original OTDA digest;
#                                                        the preimage still
#                                                        embeds the full scope)
#   ignoreChronicle set                                -> the CHRONICLE bit is
#                                                        ignored; rows below
#                                                        decide (bitcoin-abc
#                                                        compatibility mode)
#   FORKID (0x40) set and sighashForkIdEnabled        -> UseForkId{}
#   FORKID (0x40) set and NOT sighashForkIdEnabled    -> UseLegacy{}
#   FORKID clear                                      -> UseLegacy{} (the
#                                                        pre-activation /
#                                                        forkid-disabled path)
# Unsupported profiles return UnsupportedProfile{base} and MUST NOT be
# digested: there is no guessed fallback for unknown scopes (base 0, 4..31).
#
# SEMANTICS (OTDA, pinned from the reference line by line)
# --------------------------------------------------------
#   preimage := nVersion (4B LE)
#            || varint(selected input count)
#            || inputs serialized IN ORDER:
#                 txid (32 wire bytes; no endianness flipping anywhere)
#                 || vout (4B LE)
#                 || varint(script length) || script bytes
#                 || sequence (4B LE)
#               Non-current inputs: EMPTY script, sequence ZEROED iff
#               SINGLE/NONE. The current input keeps its ACTUAL sequence and
#               carries the COMPACTED script (see below). ANYONECANPAY: only
#               the current input is serialized.
#            || varint(output count)
#            || outputs serialized: ALL -> every output; SINGLE -> inputIndex
#               placeholders (UInt64LE(-1) + empty script), then the matching
#               output if inputIndex < len(outputs), and nothing afterward;
#               NONE -> [] (varint 0).
#            || nLockTime (4B LE) || sighash type (4B LE, full scope)
#   The digest is Hash.hash256(preimage) (SHA256d).
#   CODESEPARATOR handling (originalScriptCode): every OP_CODESEPARATOR
#   instruction is REMOVED from the serialized script — a payload-aware walk,
#   not a byte scan; a 0xab byte inside a PUSHDATA payload is preserved. The
#   walk operates on an already-parsed instruction list, so the reference's
#   raw-byte early-break malformed tail cannot arise.
#   SUBSCRIPT ENTRY POINT: the subscript is passed as raw bytes and parsed
#   here (TS parity); an unparseable subscript fails Fail{MalformedSubscript{}},
#   never a zero sentinel. Any pre-processing of the checksig cut is the
#   caller's job (the LAST-executed-separator cut for both digest flavors;
#   the removal of the signature DER blob itself — Spend.ts
#   subscript.findAndDelete — is likewise the caller's pre-processing step;
#   find_and_delete_script_push below implements it for PUSHes).
#   SINGLE OUT OF RANGE (usesOtdaSingleBug): when SINGLE and
#   inputIndex >= len(outputs) the digest never happens — the verification
#   path substitutes the 32-byte little-endian integer 1. This module returns
#   Done{[1, 0, ..., 0]} from sighash_legacy_digest; sighash_legacy_preimage
#   itself fails closed with Fail{SingleInputOutOfRange{}} because pinning
#   inputIndex placeholder outputs is unbounded work by hostile index.
#   Out-of-range ordinary input index: Fail{InputIndexOutOfRange{}}.
#   NO protocol magnitude is converted to Nat: input_index/outputs are counted
#   with List.length and bounded walks; Nat is used only for those counts and
#   fuels over byte/instruction counts.
# ==============================================================================

type LegacySighashError is Data:
  MalformedSubscript{}
  InputIndexOutOfRange{}
  SingleInputOutOfRange{}
  UnsupportedProfile{base: U32}

type ProfileDecision is Data:
  UseForkId{}
  UseLegacy{}
  ProfileUnsupported{base: U32}

# --------------------------------------------------------------------------
# activation profile selection (explicit context)
# --------------------------------------------------------------------------

def is_chronicle(+scope: U32) -> Bool:
  U32.is_eq(U32.and(scope, 32), 32)

def is_forkid_flag(+scope: U32) -> Bool:
  U32.is_eq(U32.and(scope, 64), 64)

def base_defined(+base: U32) -> Bool:
  U32.is_eq(base, 1) || U32.is_eq(base, 2) || U32.is_eq(base, 3)

def or_two(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def and_two(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def bool_not_lt(+lt: Bool) -> Bool:
  match lt:
    case True{}:
      False{}
    case False{}:
      True{}

def select_profile.enabled_gate(+enabled: Bool) -> ProfileDecision:
  match enabled:
    case True{}:
      UseForkId{}
    case False{}:
      UseLegacy{}

def select_profile.forkid_gate(+forkid: Bool, +enabled: Bool) -> ProfileDecision:
  match forkid:
    case True{}:
      select_profile.enabled_gate(enabled)
    case False{}:
      UseLegacy{}

def select_profile.chronicle_effective(+ignore_chronicle: Bool, +forkid: Bool, +enabled: Bool) -> ProfileDecision:
  match ignore_chronicle:
    case True{}:
      select_profile.forkid_gate(forkid, enabled)
    case False{}:
      UseLegacy{}

def select_profile.chronicle(+chron: Bool, +ignore_chronicle: Bool, +forkid: Bool, +enabled: Bool) -> ProfileDecision:
  match chron:
    case True{}:
      select_profile.chronicle_effective(ignore_chronicle, forkid, enabled)
    case False{}:
      select_profile.forkid_gate(forkid, enabled)

def select_profile.defined(+defined: Bool, +chron: Bool, +ignore_chronicle: Bool, +forkid: Bool, +enabled: Bool, +base: U32) -> ProfileDecision:
  match defined:
    case False{}:
      ProfileUnsupported{base}
    case True{}:
      select_profile.chronicle(chron, ignore_chronicle, forkid, enabled)

def select_profile(+fork_id_enabled: Bool, +ignore_chronicle: Bool, +scope: U32) -> ProfileDecision:
  +base = U32.and(scope, 31)
  select_profile.defined(base_defined(base), is_chronicle(scope), ignore_chronicle, is_forkid_flag(scope), fork_id_enabled, base)

# --------------------------------------------------------------------------
# helpers (code separator removal; signature-push FindAndDelete)
# --------------------------------------------------------------------------

def codesep_strip(+insts: +List<ScriptBin.Instruction>) -> +List<ScriptBin.Instruction>:
  match insts:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match h:
        case ScriptBin.CodeSeparator{offset}:
          codesep_strip(t)
        case _:
          h <> codesep_strip(t)

def strip_codesep_script(+script: ScriptBin.Script) -> ScriptBin.Script:
  match script:
    case ScriptBin.Script{instructions}:
      ScriptBin.Script{codesep_strip(instructions)}

def stripped_subscript.gate(r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match r:
    case Done{s}:
      Done{ScriptBin.encode_script(strip_codesep_script(s))}
    case Fail{e}:
      Fail{MalformedSubscript{}}

# The OTDA subscript: raw bytes in, compacted script bytes out (every
# OP_CODESEPARATOR removed). Exposed for the laws and the probe.
def stripped_subscript(+bs: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  stripped_subscript.gate(ScriptBin.parse_script(bs))

def list_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Nil{} _ <> _:
      False{}
    case _ <> _ Nil{}:
      False{}
    case x <> xr y <> yr:
      and_two(U32.is_eq(x, y), list_eq(xr, yr))

type DropGate is Data:
  DropGate{drop: Bool}

def canonical_sig_header.large(+size: U32, fits16: Bool) -> +List<U32>:
  match fits16:
    case True{}:
      ScriptBin.push_header(ScriptBin.PushData2{}, size)
    case False{}:
      ScriptBin.push_header(ScriptBin.PushData4{}, size)

def canonical_sig_header.extended(+size: U32, fits8: Bool) -> +List<U32>:
  match fits8:
    case True{}:
      ScriptBin.push_header(ScriptBin.PushData1{}, size)
    case False{}:
      canonical_sig_header.large(size, U32.is_lt(size, 65536))

def canonical_sig_header.go(+size: U32, direct: Bool) -> +List<U32>:
  match direct:
    case True{}:
      [size]
    case False{}:
      canonical_sig_header.extended(size, U32.is_lt(size, 256))

def canonical_sig_header(+size: U32) -> +List<U32>:
  canonical_sig_header.go(size, U32.is_lt(size, 76))

def drop_gate_inst(h: ScriptBin.Instruction, +data: +List<U32>) -> DropGate:
  match h:
    case ScriptBin.SmallInt{opcode, offset}:
      DropGate{and_two(U32.is_eq(opcode, 0), list_eq(Nil{}, data))}
    case ScriptBin.Push{encoding, payload, offset, nonminimal}:
      +size = U32.from_nat(List.length(&2, U32, data))
      DropGate{and_two(list_eq(ScriptBin.push_header(encoding, size), canonical_sig_header(size)), list_eq(payload, data))}
    case _:
      DropGate{False{}}

def drop_gate_head(+rest: +List<ScriptBin.Instruction>, +data: +List<U32>) -> DropGate:
  match rest:
    case Nil{}:
      DropGate{False{}}
    case Con{h, t}:
      drop_gate_inst(h, data)

def find_and_delete_script.go(+insts: +List<ScriptBin.Instruction>, +data: +List<U32>, +drop: DropGate) -> +List<ScriptBin.Instruction>:
  match insts drop:
    case Nil{} _:
      Nil{}
    case Con{h, t} DropGate{True{}}:
      find_and_delete_script.go(t, data, drop_gate_head(t, data))
    case Con{h, t} DropGate{False{}}:
      h <> find_and_delete_script.go(t, data, drop_gate_head(t, data))

def find_and_delete_script(+insts: +List<ScriptBin.Instruction>, +data: +List<U32>) -> +List<ScriptBin.Instruction>:
  find_and_delete_script.go(insts, data, drop_gate_head(insts, data))

# FindAndDelete for a pushed payload (Spend.ts:
# subscript.findAndDelete(new Script().writeBin(bufSig))). Removes the exact
# serialized push at instruction boundaries, including OP_0 for an empty
# signature. Noncanonical push prefixes and opaque tail bytes are preserved.
def find_and_delete_script_push(+script: ScriptBin.Script, +data: +List<U32>) -> ScriptBin.Script:
  match script:
    case ScriptBin.Script{instructions}:
      ScriptBin.Script{find_and_delete_script(instructions, data)}

# --------------------------------------------------------------------------
# input / output serialization
# --------------------------------------------------------------------------

def otda_input_bytes.go(+txid: +List<U32>, +vout: U32, +sequence: U32, kl: Sighash.KeepLen) -> +List<U32>:
  match kl:
    case Sighash.KeepLen{n, script}:
      Sighash.append_all(txid,
        Sighash.append_all(Sighash.u32_le_bytes(vout),
          Sighash.append_all(Sighash.script_prefix_from_len(n),
            Sighash.append_all(script, Sighash.u32_le_bytes(sequence)))))

def otda_input_bytes(+txid: +List<U32>, +vout: U32, +sequence: U32, +script: +List<U32>) -> +List<U32>:
  otda_input_bytes.go(txid, vout, sequence, Sighash.keep_len(script))

def current_input_bytes(inp: Sighash.Input, +script: +List<U32>) -> +List<U32>:
  match inp:
    case Sighash.Input{txid, vout, sequence}:
      otda_input_bytes(txid, vout, sequence, script)

def stub_input_bytes(inp: Sighash.Input, +sequence: U32) -> +List<U32>:
  match inp:
    case Sighash.Input{txid, vout, iseq}:
      otda_input_bytes(txid, vout, sequence, [])

def other_input_bytes.real(inp: Sighash.Input) -> +List<U32>:
  match inp:
    case Sighash.Input{txid, vout, sequence}:
      otda_input_bytes(txid, vout, sequence, [])

def other_input_bytes(+zero_seq: Bool, inp: Sighash.Input) -> +List<U32>:
  match zero_seq:
    case True{}:
      stub_input_bytes(inp, 0)
    case False{}:
      other_input_bytes.real(inp)

def emit_stub_branch(+acp: Bool, +zero_seq: Bool, inp: Sighash.Input) -> +List<U32>:
  match acp:
    case True{}:
      []
    case False{}:
      other_input_bytes(zero_seq, inp)

def otda_inputs(+inputs: +List<Sighash.Input>, +idx: U32, +past_current: Bool, +zero_seq: Bool, +acp: Bool, +cur_script: +List<U32>, +acc: +List<U32>, +at_zero: Bool) -> +List<U32>:
  match inputs:
    case Nil{}:
      acc
    case Con{h, t}:
      match past_current:
        case True{}:
          otda_inputs(t, idx, True{}, zero_seq, acp, cur_script, Sighash.append_all(acc, emit_stub_branch(acp, zero_seq, h)), False{})
        case False{}:
          match at_zero:
            case True{}:
              otda_inputs(t, 4294967295, True{}, zero_seq, acp, cur_script, Sighash.append_all(acc, current_input_bytes(h, cur_script)), False{})
            case False{}:
              otda_inputs(t, U32.sub(idx, 1), False{}, zero_seq, acp, cur_script, Sighash.append_all(acc, emit_stub_branch(acp, zero_seq, h)), U32.is_eq(U32.sub(idx, 1), 0))

def selected_inputs_count(+inputs: +List<Sighash.Input>, +acp: Bool) -> Nat:
  match acp:
    case True{}:
      1n
    case False{}:
      List.length(&2, Sighash.Input, inputs)

def placeholder_output() -> +List<U32>:
  [255, 255, 255, 255, 255, 255, 255, 255, 0]

def otda_outputs_all(+outputs: +List<Sighash.Output>) -> +List<U32>:
  match outputs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Sighash.append_all(Sighash.output_bytes(h), otda_outputs_all(t))

def otda_outputs_single(+idx: Nat, +outputs: +List<Sighash.Output>, +acc: +List<U32>) -> +List<U32>:
  match idx:
    case 0n:
      match outputs:
        case Nil{}:
          acc
        case Con{h, t}:
          Sighash.append_all(acc, Sighash.output_bytes(h))
    case 1n+p:
      match outputs:
        case Nil{}:
          acc
        case Con{h, t}:
          otda_outputs_single(p, t, Sighash.append_all(acc, placeholder_output()))

def otda_outputs.scope_gate(+single: Bool, +none: Bool, +outputs: +List<Sighash.Output>, +input_index: U32) -> +List<U32>:
  match single:
    case True{}:
      otda_outputs_single(U32.to_nat(input_index), outputs, Nil{})
    case False{}:
      match none:
        case True{}:
          Nil{}
        case False{}:
          otda_outputs_all(outputs)

def otda_outputs_single_count(+idx: Nat, +outputs: +List<Sighash.Output>) -> Nat:
  match idx:
    case 0n:
      match outputs:
        case Nil{}:
          0n
        case Con{h, t}:
          1n
    case 1n+p:
      match outputs:
        case Nil{}:
          0n
        case Con{h, t}:
          Nat.add(1n, otda_outputs_single_count(p, t))

def otda_outputs_count(+single: Bool, +none: Bool, +outputs: +List<Sighash.Output>, +input_index: U32) -> Nat:
  match single:
    case True{}:
      otda_outputs_single_count(U32.to_nat(input_index), outputs)
    case False{}:
      match none:
        case True{}:
          0n
        case False{}:
          List.length(&2, Sighash.Output, outputs)

# --------------------------------------------------------------------------
# preimage and digest
# --------------------------------------------------------------------------

def one_hash32() -> +List<U32>:
  [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def outputs_len_u32(+outputs: +List<Sighash.Output>) -> U32:
  U32.from_nat(List.length(&2, Sighash.Output, outputs))

def bool_gte_index(+lt: Bool) -> Bool:
  # True iff input_index >= len(outputs)  (input_index is NOT < len)
  match lt:
    case True{}:
      False{}
    case False{}:
      True{}

def single_out_of_range(+single: Bool, +input_index: U32, +outputs: +List<Sighash.Output>) -> Bool:
  match single:
    case True{}:
      bool_gte_index(U32.is_lt(input_index, outputs_len_u32(outputs)))
    case False{}:
      False{}

def base_scope_gate(+ok: Bool, +scope: U32) -> Result<&2, &2, LegacySighashError, U32>:
  match ok:
    case True{}:
      Done{scope}
    case False{}:
      Fail{UnsupportedProfile{U32.and(scope, 31)}}

def nth_input_gate(r: Result<&2, &2, Sighash.SighashError, Sighash.Input>) -> Result<&2, &2, LegacySighashError, Sighash.Input>:
  match r:
    case Done{i}:
      Done{i}
    case Fail{e}:
      Fail{InputIndexOutOfRange{}}

def preimage_inner(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +cur_script: +List<U32>, +scope: U32) -> +List<U32>:
  +acp = Sighash.is_anyonecanpay(scope)
  +single = Sighash.is_single(scope)
  +none = Sighash.is_none(scope)
  +zero_seq = or_two(single, none)
  +ins = otda_inputs(inputs, input_index, False{}, zero_seq, acp, cur_script, Nil{}, U32.is_eq(input_index, 0))
  +outs = otda_outputs.scope_gate(single, none, outputs, input_index)
  +n_in = selected_inputs_count(inputs, acp)
  +n_out = otda_outputs_count(single, none, outputs, input_index)
  Sighash.append_all(Sighash.u32_le_bytes(version),
    Sighash.append_all(Sighash.script_prefix_from_len(n_in),
      Sighash.append_all(ins,
        Sighash.append_all(Sighash.script_prefix_from_len(n_out),
          Sighash.append_all(outs,
            Sighash.append_all(Sighash.u32_le_bytes(locktime), Sighash.u32_le_bytes(scope)))))))

def sighash_legacy_preimage.single_gate(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, +oor: Bool, +script_bytes: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match oor:
    case True{}:
      Fail{SingleInputOutOfRange{}}
    case False{}:
      Done{preimage_inner(version, locktime, inputs, outputs, input_index, script_bytes, scope)}

def sighash_legacy_preimage.build(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, r: Result<&2, &2, LegacySighashError, +List<U32>>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{script_bytes}:
      sighash_legacy_preimage.single_gate(version, locktime, inputs, outputs, input_index, scope, single_out_of_range(Sighash.is_single(scope), input_index, outputs), script_bytes)

def sighash_legacy_preimage.input_gate(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, r: Result<&2, &2, LegacySighashError, Sighash.Input>, +subscript: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cur}:
      sighash_legacy_preimage.build(version, locktime, inputs, outputs, input_index, scope, stripped_subscript(subscript))

def sighash_legacy_preimage.base_wrap(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, g: Result<&2, &2, LegacySighashError, U32>, +subscript: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match g:
    case Done{s}:
      sighash_legacy_preimage.input_gate(version, locktime, inputs, outputs, input_index, scope, nth_input_gate(Sighash.nth_input(inputs, input_index)), subscript)
    case Fail{e}:
      Fail{e}

def sighash_legacy_preimage(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +subscript: +List<U32>, +scope: U32) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  sighash_legacy_preimage.base_wrap(version, locktime, inputs, outputs, input_index, scope, base_scope_gate(base_defined(U32.and(scope, 31)), scope), subscript)

def sighash_legacy_digest.single_gate(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, +oor: Bool, +script_bytes: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match oor:
    case True{}:
      Done{one_hash32()}
    case False{}:
      Done{Hash.hash256(preimage_inner(version, locktime, inputs, outputs, input_index, script_bytes, scope))}

def sighash_legacy_digest.build(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, r: Result<&2, &2, LegacySighashError, +List<U32>>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{script_bytes}:
      sighash_legacy_digest.single_gate(version, locktime, inputs, outputs, input_index, scope, single_out_of_range(Sighash.is_single(scope), input_index, outputs), script_bytes)

def sighash_legacy_digest.input_gate(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, r: Result<&2, &2, LegacySighashError, Sighash.Input>, +subscript: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cur}:
      sighash_legacy_digest.build(version, locktime, inputs, outputs, input_index, scope, stripped_subscript(subscript))

def sighash_legacy_digest.base_wrap(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +scope: U32, g: Result<&2, &2, LegacySighashError, U32>, +subscript: +List<U32>) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  match g:
    case Done{s}:
      sighash_legacy_digest.input_gate(version, locktime, inputs, outputs, input_index, scope, nth_input_gate(Sighash.nth_input(inputs, input_index)), subscript)
    case Fail{e}:
      Fail{e}

def sighash_legacy_digest(+version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +subscript: +List<U32>, +scope: U32) -> Result<&2, &2, LegacySighashError, +List<U32>>:
  sighash_legacy_digest.base_wrap(version, locktime, inputs, outputs, input_index, scope, base_scope_gate(base_defined(U32.and(scope, 31)), scope), subscript)
