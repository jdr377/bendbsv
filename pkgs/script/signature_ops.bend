import Base
import ./stack.bend as Stack
import ./number.bend as Num
import ./sighash.bend as Sighash
import ./sighash_legacy.bend as Legacy
import ./binary.bend as ScriptBin
import ../primitives/bytes.bend as Bytes
import ../primitives/validated.bend as Validated
import ../primitives/u64.bend as U64
import ../crypto/der.bend as Der
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/public_key.bend as Sec
import ../crypto/scalar256.bend as Scalar

# ==============================================================================
# Real CHECKSIG / CHECKMULTISIG for the script engine (bsv-plan-script-checksig)
#
# Reference (local BRC text wins over TS behavior):
#   ReferenceRepos/ts-stack/packages/sdk/src/script/Spend.ts
#     (OP_CHECKSIG/OP_CHECKSIGVERIFY/OP_CHECKMULTISIG/OP_CHECKMULTISIGVERIFY:
#      pop order (pubkey, sig) / (N, keys, M, sigs, dummy); the encoding
#      checks run BEFORE verification and are hard script errors; empty
#      signatures are tolerated at the DER stage and evaluate to false;
#      NULLDUMMY/NULLFAIL are profile-gated; SIGHASH digest selection via
#      usesOtdaSingleBug/SIGHASH_FORKID gating; subscript = chunks AFTER the
#      last OP_CODESEPARATOR; FindAndDelete of exactly the signature bytes
#      on the non-FORKID path, skipped for FORKID; signatures and keys are
#      matched in stack order: sig1 matches pub1, first match wins, keys are
#      burned on non-match, sigs only on match; if sigs remaining exceed
#      keys remaining at any step the opcode fails)
#   ReferenceRepos/ts-stack/packages/sdk/src/primitives/TransactionSignature.ts
#     (SIGHASH_ALL/NONE/SINGLE/CHRONICLE(0x20)/FORKID(0x40)/ANYONECANPAY(0x80);
#      isDefinedHashType: base scope must be in {1,2,3}; Chronicle bit requires
#      the Chronicle profile; strict signature encoding is the
#      STRICTENC default)
#   pkgs/script/sighash.bend (BIP-143 / FORKID preimage + digest)
#   pkgs/script/sighash_legacy.bend (legacy OTDA; select_profile truth table —
#     CHRONICLE+ignoreChronicle=False -> UseLegacy; FORKID enabled + FORKID
#     bit -> UseForkId; FORKID bit without the context flag -> UseLegacy;
#     base scope outside {1,2,3} -> UnsupportedProfile and MUST NOT digest)
#   pkgs/crypto/der.bend (strict X.690 DER: minimal INTEGERs, sign-bit
#     padding, canonical length, full consumption; r/s in [1, n))
#   pkgs/crypto/ecdsa_limb.bend (full-width ECDSA verify; low_s flag is an
#     EXPLICIT policy input, passed verbatim from SigContext)
#
# Trust boundary / semantics (NO unchecked path exists):
#   * The digest is ALWAYS computed from the authenticated context
#     (SigContext): version, locktime, inputs/outputs, input_index, the full
#     script being executed, the last-executed OP_CODESEPARATOR offset and
#     the source amount. Nothing about the transaction is taken from the
#     stack or inferred from the signature.
#   * The trailing sighash byte is split OFF the signature BEFORE DER
#     parsing; DER is parsed strict; r/s are re-range-checked [1, n) by the
#     DER layer; the SEC pubkey is validated (x/y < p, on-curve, prefix in
#     {02,03,04}) by Sec.decode_sec_pubkey.
#   * Digest selection: scope's FORKID bit decides FORKID vs OTDA exactly
#     like the reference, but the CHRONICLE (0x20) bit and the FORKID bit
#     without the context's fork_id_enabled flag both route to OTDA, and a
#     base scope outside {1,2,3} rejects as ProfileUnsupported{base} —
#     never a guessed digest.
#   * The subscript for FindAndDelete is computed from the FULL script cut
#     at the last-executed code separator (sighash.sighash_subscript), then
#     every NON-EMPTY signature is FindAndDelete'd in stack order on the
#     non-FORKID path. Empty signatures never trigger FindAndDelete (the
#     reference's empty-push deletion is rejected as a deviating TS bug; the
#     local consensus text deletes only non-empty signature pushes).
#   * CHECKSIG/CHECKMULTISIG encoding violations (DER, SEC, script-number,
#     low-S under require_low_s, STRICTENC-style hash type) are hard script
#     ERRORS (Fail{...}), not false pushes, exactly like the reference
#     scriptEvaluationError path. Verification mismatch is a false push.
#     CHECK*VERIFY turns a false push into an error. Empty signatures are
#     tolerated at the DER stage (verify evaluates to false) but still
#     burn their key slot in CHECKMULTISIG and still cannot match.
#   * NULLFAIL (ctx.nullfail): a non-empty signature that fails verification
#     under a failing opcode is an error, not a false push (BIP-146).
#   * NULLDUMMY (ctx.null_dummy): the CHECKMULTISIG dummy item MUST be
#     empty (BIP-146 / Genesis NULLDUMMY); a non-empty dummy is an error.
#   * Signature ordering: signature 1 (bottom of the sig block) matches key
#     1 (bottom of the key block); keys burn on non-match; sigs only burn
#     on match; sigs remaining > keys remaining fails. Keys and sigs are
#     paired in stack order after both blocks are reversed to canonical
#     order.
#   * low_s verification is the VerifierPolicy flag: require_low_s=true
#     rejects s > halfN at the encoding gate (no ECDSA reached); the flag
#     is explicit per SigContext, never an unconditional rule. The verify
#     call itself runs with low_s=False so the explicit policy is not
#     double-applied.
#   * The empty-signature "verify" never reaches ECDSA; the multisig dummy
#     is popped and (under null_dummy) validated; HasNonEmptySignature is
#     tracked exactly for the NULLFAIL rule.
#   * No toy curve, no Nat magnitudes, no first-byte digest truncation.
#   * Lax/relaxed DER is NOT supported by this module (post-Genesis strict
#     profile only); unsupported profiles return explicit errors, never a
#     guessed acceptance.
#   * Code-separator in the UNLOCKING script continuing into the locking
#     script (combined-script semantics) is out of scope: SigContext.script
#     is the script being executed; the engine owns the two-script handoff.
# ==============================================================================

type SigOpError is Data:
  InsufficientStackItems{}
  BadSignatureEncoding{}
  BadPublicKeyEncoding{}
  BadScriptNumber{}
  LowSRequired{}
  ProfileUnsupported{base: U32}
  InputIndexOutOfRange{}
  SubscriptUnparseable{}
  NullDummy{}
  NullFail{}
  CheckSigVerifyFailed{}
  CheckMultisigVerifyFailed{}
  Internal{}

type SigContext is Data:
  SigContext{fork_id_enabled: Bool, ignore_chronicle: Bool, nullfail: Bool, require_low_s: Bool, chronicle_enabled: Bool, null_dummy: Bool, +version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +script: ScriptBin.Script, +code_separator: Maybe<&2, U32>, +source_satoshis: U64.U64}

# --- small stack helpers ----------------------------------------------------

def item_bytes.go(item: Stack.StackItem) -> +List<U32>:
  match item:
    case Stack.StackBytes{bytes}:
      bytes

def item_bytes(item: Stack.StackItem) -> +List<U32>:
  item_bytes.go(item)

def push_bool(stack: Stack.ScriptStack, ok: Bool) -> Stack.ScriptStack:
  match ok:
    case True{}:
      Stack.push(stack, Stack.StackBytes{[1]})
    case False{}:
      Stack.push(stack, Stack.StackBytes{Nil{}})

def bytes_len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def drop_last(+xs: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match t:
        case Nil{}:
          Nil{}
        case _:
          h <> drop_last(t)

def reverse_items(+xs: +List<Stack.StackItem>) -> +List<Stack.StackItem>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      List.append(&2, Stack.StackItem, reverse_items(t), [h])

def any_nonempty(+sigs: +List<Stack.StackItem>) -> Bool:
  match sigs:
    case Nil{}:
      False{}
    case Con{h, t}:
      match h:
        case Stack.StackBytes{bytes}:
          match bytes:
            case Nil{}:
              any_nonempty(t)
            case _:
              True{}

# --- script numbers (transaction counts are sign-magnitude ScriptNumbers) ------

type CountPolicy is Data:
  CountPolicy{minimal: Bool, max_bytes: U32}

def script_num.mag(code: Cmp, +mag: +List<U32>) -> Result<&2, &2, SigOpError, U32>:
  match code:
    case GT{}:
      Fail{BadScriptNumber{}}
    case _:
      Done{Num.bounded_mag_u32(Num.strip_le_zeros(mag))}

def script_num.sign(neg: Bool, +mag: +List<U32>) -> Result<&2, &2, SigOpError, U32>:
  match neg:
    case True{}:
      Fail{BadScriptNumber{}}
    case False{}:
      script_num.mag(Num.compare_mag(mag, [255, 255, 255, 127]), mag)

def script_num.dec(r: Result<&2, &2, Num.NumError, +List<U32>>) -> Result<&2, &2, SigOpError, U32>:
  match r:
    case Fail{e}:
      Fail{BadScriptNumber{}}
    case Done{+d}:
      script_num.sign(Num.is_strictly_negative(d), Num.magnitude.extract(d))

def script_num.bytes(ok: Bool, +bs: +List<U32>, policy: CountPolicy) -> Result<&2, &2, SigOpError, U32>:
  match ok:
    case False{}:
      Fail{BadScriptNumber{}}
    case True{}:
      match policy:
        case CountPolicy{minimal, max_bytes}:
          script_num.dec(Num.decode(bs, minimal, max_bytes))

def script_num_checked(+bs: +List<U32>, policy: CountPolicy) -> Result<&2, &2, SigOpError, U32>:
  script_num.bytes(Validated.bytes_ok(bs), bs, policy)

def script_num(+bs: +List<U32>) -> Result<&2, &2, SigOpError, U32>:
  script_num_checked(bs, CountPolicy{True{}, 4})

# --- sighash-byte handling ----------------------------------------------------

def is_defined_base(+base: U32) -> Bool:
  Num.bool_or(Num.bool_or(U32.is_eq(base, 1), U32.is_eq(base, 2)), U32.is_eq(base, 3))

def chronicle_ok(+ctx: SigContext, +scope: U32) -> Bool:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      Num.bool_or(Num.bool_not(U32.is_eq(U32.and(scope, 32), 32)), chronicle_enabled)

def check_low_s.violation(v: Bool, s: Scalar.Scalar256) -> Result<&2, &2, SigOpError, Scalar.Scalar256>:
  match v:
    case True{}:
      Fail{LowSRequired{}}
    case False{}:
      Done{s}

# The DER strike zone: parse strict, then the profile gates run in the
# reference order (DER first, then hash-type -> Chronicle bit -> low-S).
def check_low_s.gate(+ctx: SigContext, +s: Scalar.Scalar256) -> Result<&2, &2, SigOpError, Scalar.Scalar256>:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      match require_low_s:
        case False{}:
          Done{s}
        case True{}:
          check_low_s.violation(Ecl.low_s_violation(s), s)

def s_of(sig: Der.DerSignature) -> Scalar.Scalar256:
  match sig:
    case Der.DerSig{r, s}:
      s

def check_sig_encoding.lows(m: Result<&2, &2, SigOpError, Scalar.Scalar256>, +sig: Der.DerSignature) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{s2}:
      match sig:
        case Der.DerSig{r, s}:
          Done{Some{Der.DerSig{r, s2}}}

# --- FindAndDelete (legacy path only; non-empty sigs only) ----------------------

type FadStep is Data:
  FadStep{+subscript: +List<U32>, failed: Bool}

def check_sig_encoding.chron(chron: Bool, +ctx: SigContext, +sig: Der.DerSignature) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  match chron:
    case False{}:
      Fail{BadSignatureEncoding{}}
    case True{}:
      check_sig_encoding.lows(check_low_s.gate(ctx, s_of(sig)), sig)

def check_sig_encoding.defined(ok: Bool, chron: Bool, +ctx: SigContext, +sig: Der.DerSignature) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  match ok:
    case False{}:
      Fail{BadSignatureEncoding{}}
    case True{}:
      check_sig_encoding.chron(chron, ctx, sig)

def check_sig_encoding.parsed(r: Result<&2, &2, Der.DerError, Der.DerSignature>, +ctx: SigContext, +scope: U32) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  match r:
    case Fail{e}:
      Fail{BadSignatureEncoding{}}
    case Done{sig}:
      check_sig_encoding.defined(is_defined_base(U32.and(scope, 31)), chronicle_ok(ctx, scope), ctx, sig)

def check_sig_encoding.split(+der_bs: +List<U32>, +scope: U32, +ctx: SigContext) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  check_sig_encoding.parsed(Der.der_parse(der_bs), ctx, scope)

def check_sig_encoding.min(ok: Bool, +ctx: SigContext, +buf_sig: +List<U32>) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  match ok:
    case False{}:
      Fail{BadSignatureEncoding{}}
    case True{}:
      check_sig_encoding.split(drop_last(buf_sig), Num.last_byte(buf_sig), ctx)

def check_sig_encoding.len(n: Nat, +ctx: SigContext, +buf_sig: +List<U32>) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  match n:
    case 0n:
      Done{None{}}
    case _:
      check_sig_encoding.min(Validated.count_at_least(9n, buf_sig), ctx, buf_sig)

def check_sig_encoding(+ctx: SigContext, +buf_sig: +List<U32>) -> Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>:
  check_sig_encoding.len(bytes_len(buf_sig), ctx, buf_sig)

def fad_for_profile(profile: Legacy.ProfileDecision) -> Bool:
  match profile:
    case Legacy.UseLegacy{}:
      True{}
    case _:
      False{}

def fad_needed(+ctx: SigContext, +scope: U32) -> Bool:
  match ctx:
    case SigContext{fork_id_enabled, ignore_chronicle, nullfail, require_low_s, chronicle_enabled, null_dummy, version, locktime, inputs, outputs, input_index, script, code_separator, source_satoshis}:
      fad_for_profile(Legacy.select_profile(fork_id_enabled, ignore_chronicle, scope))

def fad_flag(+ctx: SigContext, +bytes: +List<U32>) -> Bool:
  match bytes:
    case Nil{}:
      True{}
    case Con{h, t}:
      fad_needed(ctx, Num.last_byte(bytes))

def fad_one.parse(r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, +bytes: +List<U32>) -> FadStep:
  match r:
    case Fail{e}:
      FadStep{Nil{}, True{}}
    case Done{sc}:
      match sc:
        case ScriptBin.Script{instructions}:
          FadStep{ScriptBin.encode_script(ScriptBin.Script{Legacy.find_and_delete_script(instructions, bytes)}), False{}}

def fad_one(+subscript: +List<U32>, +bytes: +List<U32>, +fad: Bool) -> FadStep:
  match fad:
    case False{}:
      FadStep{subscript, False{}}
    case True{}:
      fad_one.parse(ScriptBin.parse_script(subscript), bytes)

def fad_all(+rest: +List<Stack.StackItem>, +ctx: SigContext, +subscript: +List<U32>, fs: FadStep) -> Result<&2, &2, SigOpError, +List<U32>>:
  match rest:
    case Nil{}:
      match fs:
        case FadStep{subscript2, failed}:
          match failed:
            case True{}:
              Fail{SubscriptUnparseable{}}
            case False{}:
              Done{subscript2}
    case Con{h, t}:
      match h:
        case Stack.StackBytes{bytes}:
          match fs:
            case FadStep{subscript2, failed}:
              match failed:
                case True{}:
                  Fail{SubscriptUnparseable{}}
                case False{}:
                  fad_all(t, ctx, subscript2, fad_one(subscript2, bytes, fad_flag(ctx, bytes)))

def fad_all_entry(+subscript: +List<U32>, +sigs: +List<Stack.StackItem>, +ctx: SigContext) -> Result<&2, &2, SigOpError, +List<U32>>:
  match sigs:
    case Nil{}:
      Done{subscript}
    case Con{h, t}:
      match h:
        case Stack.StackBytes{bytes}:
          fad_all(t, ctx, subscript, fad_one(subscript, bytes, fad_flag(ctx, bytes)))

# --- digest computation (scope byte decides the algorithm) --------------------

def compute_digest.forkid(r: Result<&2, &2, Sighash.SighashError, +List<U32>>) -> Result<&2, &2, SigOpError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{InputIndexOutOfRange{}}
    case Done{d}:
      Done{d}

def compute_digest.legacy(r: Result<&2, &2, Legacy.LegacySighashError, +List<U32>>) -> Result<&2, &2, SigOpError, +List<U32>>:
  match r:
    case Fail{e}:
      match e:
        case Legacy.UnsupportedProfile{base}:
          Fail{ProfileUnsupported{base}}
        case Legacy.InputIndexOutOfRange{}:
          Fail{InputIndexOutOfRange{}}
        case Legacy.SingleInputOutOfRange{}:
          Fail{Internal{}}
        case Legacy.MalformedSubscript{}:
          Fail{SubscriptUnparseable{}}
    case Done{d}:
      Done{d}

def compute_digest.profile(d: Legacy.ProfileDecision, +fork_id_enabled: Bool, +ignore_chronicle: Bool, +version: U32, +locktime: U32, +inputs: +List<Sighash.Input>, +outputs: +List<Sighash.Output>, +input_index: U32, +subscript: +List<U32>, +source_satoshis: U64.U64, +scope: U32) -> Result<&2, &2, SigOpError, +List<U32>>:
  match d:
    case Legacy.ProfileUnsupported{base}:
      Fail{ProfileUnsupported{base}}
    case Legacy.UseForkId{}:
      compute_digest.forkid(Sighash.sighash_digest(version, locktime, inputs, outputs, input_index, subscript, source_satoshis, scope))
    case Legacy.UseLegacy{}:
      compute_digest.legacy(Legacy.sighash_legacy_digest(version, locktime, inputs, outputs, input_index, subscript, scope))

def compute_digest(+ctx: SigContext, +subscript: +List<U32>, +scope: U32) -> Result<&2, &2, SigOpError, +List<U32>>:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      compute_digest.profile(Legacy.select_profile(fork_id_enabled, ignore_chronicle, scope), fork_id_enabled, ignore_chronicle, version, locktime, inputs, outputs, input_index, subscript, source_satoshis, scope)

# --- shared gates ---------------------------------------------------------------

def check_pubkey_encoding.gate(m: Result<&2, &2, Sec.SecError, Sec.SecPubKey>) -> Result<&2, &2, SigOpError, Bool>:
  match m:
    case Fail{e}:
      Fail{BadPublicKeyEncoding{}}
    case Done{q}:
      Done{True{}}

def check_pubkey_encoding(+buf_pub: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  check_pubkey_encoding.gate(Sec.decode_sec_pubkey(buf_pub))

def ec_verify.go(r: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Result<&2, &2, SigOpError, Bool>:
  match r:
    case Fail{e}:
      Fail{Internal{}}
    case Done{b}:
      Done{b}

def ec_verify(+digest: +List<U32>, +dersig: Der.DerSignature, +buf_pub: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match dersig:
    case Der.DerSig{r, s}:
      ec_verify.go(Ecl.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), buf_pub, False{}))

def subscript_of(+script: ScriptBin.Script, +code_separator: Maybe<&2, U32>) -> +List<U32>:
  match code_separator:
    case None{}:
      Sighash.sighash_subscript(script, None{})
    case Some{offset}:
      Sighash.sighash_subscript(script, Some{offset})

def sub_for(+ctx: SigContext, +buf_sig: +List<U32>) -> Result<&2, &2, SigOpError, +List<U32>>:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      fad_all_entry(subscript_of(script, code_separator), [Stack.StackBytes{buf_sig}], ctx)

def nullfail_gate.go(+ok: Bool, +non_empty_sig: Bool) -> Result<&2, &2, SigOpError, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      match non_empty_sig:
        case True{}:
          Fail{NullFail{}}
        case False{}:
          Done{False{}}

def nullfail_gate(+ok: Bool, +non_empty_sig: Bool, +ctx: SigContext) -> Result<&2, &2, SigOpError, Bool>:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      match nullfail:
        case False{}:
          Done{ok}
        case True{}:
          nullfail_gate.go(ok, non_empty_sig)

def verify_push.true_fail(+ok: Bool, stack: Stack.ScriptStack, +msig: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match ok:
    case True{}:
      Done{stack}
    case False{}:
      match msig:
        case True{}:
          Fail{CheckMultisigVerifyFailed{}}
        case False{}:
          Fail{CheckSigVerifyFailed{}}

def verify_push.gate(r: Result<&2, &2, SigOpError, Bool>, stack: Stack.ScriptStack, +verify_only: Bool, +msig: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ok}:
      match verify_only:
        case True{}:
          verify_push.true_fail(ok, stack, msig)
        case False{}:
          Done{push_bool(stack, ok)}

def verify_push(stack: Stack.ScriptStack, +ok: Bool, +non_empty_sig: Bool, +verify_only: Bool, +msig: Bool, +ctx: SigContext) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  verify_push.gate(nullfail_gate(ok, non_empty_sig, ctx), stack, verify_only, msig)

# --- CHECKSIG / CHECKSIGVERIFY -------------------------------------------------

def checksig_flow.ec3(r: Result<&2, &2, SigOpError, Bool>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ok}:
      verify_push(stack2, ok, True{}, verify_only, False{}, ctx)

def checksig_flow.ec2(r: Result<&2, &2, SigOpError, +List<U32>>, +dersig: Der.DerSignature, +buf_pub: +List<U32>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{digest}:
      checksig_flow.ec3(ec_verify(digest, dersig, buf_pub), stack2, ctx, verify_only)

def checksig_flow.ec(+r: Result<&2, &2, SigOpError, +List<U32>>, +dersig: Der.DerSignature, +buf_pub: +List<U32>, +buf_sig: +List<U32>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{subscript}:
      checksig_flow.ec2(compute_digest(ctx, subscript, Num.last_byte(buf_sig)), dersig, buf_pub, stack2, ctx, verify_only)

def checksig_flow.finish(+msig: Maybe<&2, Der.DerSignature>, +buf_pub: +List<U32>, +buf_sig: +List<U32>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match msig:
    case None{}:
      verify_push(stack2, False{}, False{}, verify_only, False{}, ctx)
    case Some{dersig}:
      checksig_flow.ec(sub_for(ctx, buf_sig), dersig, buf_pub, buf_sig, stack2, ctx, verify_only)

def checksig_flow.pub(r: Result<&2, &2, SigOpError, Bool>, +buf_pub: +List<U32>, +buf_sig: +List<U32>, +msig: Maybe<&2, Der.DerSignature>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ok}:
      checksig_flow.finish(msig, buf_pub, buf_sig, stack2, ctx, verify_only)

def checksig_flow.sig_ok(m: Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>, +buf_pub: +List<U32>, +buf_sig: +List<U32>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{msig}:
      checksig_flow.pub(check_pubkey_encoding(buf_pub), buf_pub, buf_sig, msig, stack2, ctx, verify_only)

def checksig_flow.sig(+buf_pub: +List<U32>, +buf_sig: +List<U32>, stack2: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  checksig_flow.sig_ok(check_sig_encoding(ctx, buf_sig), buf_pub, buf_sig, stack2, ctx, verify_only)

def checksig_flow.pop2(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>, +buf_pub: +List<U32>, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case None{}:
      Fail{InsufficientStackItems{}}
    case Some{(sig_item, s2)}:
      checksig_flow.sig(buf_pub, item_bytes(sig_item), s2, ctx, verify_only)

def checksig_flow.pop1(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case None{}:
      Fail{InsufficientStackItems{}}
    case Some{(pub_item, s1)}:
      checksig_flow.pop2(Stack.pop(s1), item_bytes(pub_item), ctx, verify_only)

def checksig_flow(stack: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  checksig_flow.pop1(Stack.pop(stack), ctx, verify_only)

def checksig(stack: Stack.ScriptStack, +ctx: SigContext) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  checksig_flow(stack, ctx, False{})

def checksigverify(stack: Stack.ScriptStack, +ctx: SigContext) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  checksig_flow(stack, ctx, True{})

# --- CHECKMULTISIG / CHECKMULTISIGVERIFY ----------------------------------------

type PopNOut is Data:
  PopNOut{+items: +List<Stack.StackItem>, stack: Stack.ScriptStack}

def pop_n(count: Nat, +acc: +List<Stack.StackItem>, stack: Stack.ScriptStack, pop: Maybe<(Stack.StackItem & Stack.ScriptStack)>) -> Result<&2, &2, SigOpError, PopNOut>:
  match count:
    case 0n:
      Done{PopNOut{acc, stack}}
    case 1n+q:
      match pop:
        case None{}:
          Fail{InsufficientStackItems{}}
        case Some{(item, +rest)}:
          pop_n(q, item <> acc, rest, Stack.pop(rest))

def ms_verify.ec(r: Result<&2, &2, SigOpError, +List<U32>>, +dersig: Der.DerSignature, +buf_pub: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{digest}:
      ec_verify(digest, dersig, buf_pub)

def ms_verify.key(gate: Result<&2, &2, SigOpError, Bool>, +sig: Maybe<&2, Der.DerSignature>, +key: +List<U32>, +scope: U32, +ctx: SigContext, +subscript: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match gate:
    case Fail{e}:
      Fail{e}
    case Done{ok}:
      match sig:
        case None{}:
          Done{False{}}
        case Some{dersig}:
          ms_verify.ec(compute_digest(ctx, subscript, scope), dersig, key)

def ms_verify(gate: Result<&2, &2, SigOpError, Maybe<&2, Der.DerSignature>>, +key: +List<U32>, +scope: U32, +ctx: SigContext, +subscript: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match gate:
    case Fail{e}:
      Fail{e}
    case Done{sig}:
      ms_verify.key(check_pubkey_encoding(key), sig, key, scope, ctx, subscript)

type KeyMatch is Data:
  StopMatching{}
  InspectResult{r: Result<&2, &2, SigOpError, Bool>}

def ms_step.try_key(exhausted: Bool, +sig: +List<U32>, +key: +List<U32>, +ctx: SigContext, +subscript: +List<U32>) -> KeyMatch:
  match exhausted:
    case True{}:
      StopMatching{}
    case False{}:
      InspectResult{ms_verify(check_sig_encoding(ctx, sig), key, Num.last_byte(sig), ctx, subscript)}

def ms_step(+keys: +List<Stack.StackItem>, +sigs: +List<Stack.StackItem>, keys_remaining: Nat, sigs_remaining: Nat, +ctx: SigContext, +subscript: +List<U32>) -> KeyMatch:
  match keys sigs:
    case Con{Stack.StackBytes{key}, _} Con{Stack.StackBytes{sig}, _}:
      ms_step.try_key(Nat.is_gt(sigs_remaining, keys_remaining), sig, key, ctx, subscript)
    case _ _:
      StopMatching{}

def ms_match.go(+keys: +List<Stack.StackItem>, +sigs: +List<Stack.StackItem>, +keys_remaining: Nat, +sigs_remaining: Nat, step: KeyMatch, +ctx: SigContext, +subscript: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match keys sigs keys_remaining step:
    case _ Nil{} _ _:
      Done{True{}}
    case _ _ _ InspectResult{Fail{e}}:
      Fail{e}
    case Con{_, +keys_rest} Con{_, +sigs_rest} 1n+k InspectResult{Done{True{}}}:
      +remaining = Nat.sub(sigs_remaining, 1n)
      ms_match.go(keys_rest, sigs_rest, k, remaining, ms_step(keys_rest, sigs_rest, k, remaining, ctx, subscript), ctx, subscript)
    case Con{_, +keys_rest} Con{_, _} 1n+k InspectResult{Done{False{}}}:
      ms_match.go(keys_rest, sigs, k, sigs_remaining, ms_step(keys_rest, sigs, k, sigs_remaining, ctx, subscript), ctx, subscript)
    case _ _ _ _:
      Done{False{}}

def ms_match(+keys: +List<Stack.StackItem>, +sigs: +List<Stack.StackItem>, +keys_remaining: Nat, +sigs_remaining: Nat, +ctx: SigContext, +subscript: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  ms_match.go(keys, sigs, keys_remaining, sigs_remaining, ms_step(keys, sigs, keys_remaining, sigs_remaining, ctx, subscript), ctx, subscript)

def ms_entry(+keys: +List<Stack.StackItem>, +sigs: +List<Stack.StackItem>, +ctx: SigContext, +subscript: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  ms_match(keys, sigs, List.length(&2, Stack.StackItem, keys), List.length(&2, Stack.StackItem, sigs), ctx, subscript)

def null_dummy_gate.go(+dummy_bs: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match dummy_bs:
    case Nil{}:
      Done{True{}}
    case Con{h, t}:
      Fail{NullDummy{}}

def null_dummy_gate(+ctx: SigContext, +dummy_bs: +List<U32>) -> Result<&2, &2, SigOpError, Bool>:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      match null_dummy:
        case False{}:
          Done{True{}}
        case True{}:
          null_dummy_gate.go(dummy_bs)

def msig_flow.match_it(r: Result<&2, &2, SigOpError, Bool>, +sigs: +List<Stack.StackItem>, s5: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ok}:
      verify_push(s5, ok, any_nonempty(sigs), verify_only, True{}, ctx)

def msig_flow.fad(r: Result<&2, &2, SigOpError, +List<U32>>, +sigs: +List<Stack.StackItem>, +keys: +List<Stack.StackItem>, s5: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{subscript}:
      msig_flow.match_it(ms_entry(keys, sigs, ctx, subscript), sigs, s5, ctx, verify_only)

def msig_flow.subscript(+ctx: SigContext, +sigs: +List<Stack.StackItem>, +keys: +List<Stack.StackItem>, s5: Stack.ScriptStack, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match ctx:
    case SigContext{+fork_id_enabled, +ignore_chronicle, +nullfail, +require_low_s, +chronicle_enabled, +null_dummy, +version, +locktime, +inputs, +outputs, +input_index, +script, +code_separator, +source_satoshis}:
      msig_flow.fad(fad_all_entry(subscript_of(script, code_separator), sigs, ctx), sigs, keys, s5, ctx, verify_only)

def msig_flow.dummy.go(m: Result<&2, &2, SigOpError, Bool>, +sigs: +List<Stack.StackItem>, +keys: +List<Stack.StackItem>, s5: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{ok}:
      msig_flow.subscript(ctx, sigs, keys, s5, verify_only)

def msig_flow.dummy(+dummy_bs: +List<U32>, +sigs: +List<Stack.StackItem>, +keys: +List<Stack.StackItem>, s5: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  msig_flow.dummy.go(null_dummy_gate(ctx, dummy_bs), sigs, keys, s5, ctx, verify_only)

def msig_flow.popDummy(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>, +sigs: +List<Stack.StackItem>, +keys: +List<Stack.StackItem>, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case None{}:
      Fail{InsufficientStackItems{}}
    case Some{(dummy_item, s5)}:
      msig_flow.dummy(item_bytes(dummy_item), sigs, keys, s5, ctx, verify_only)

def msig_flow.sigs(r: Result<&2, &2, SigOpError, PopNOut>, +keys: +List<Stack.StackItem>, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{pn}:
      match pn:
        case PopNOut{items, stack}:
          msig_flow.popDummy(Stack.pop(stack), List.reverse(&2, Stack.StackItem, items), keys, ctx, verify_only)

def pop_count(bound_exceeded: Bool, count: U32, +stack: Stack.ScriptStack) -> Result<&2, &2, SigOpError, PopNOut>:
  match bound_exceeded:
    case True{}:
      Fail{InsufficientStackItems{}}
    case False{}:
      pop_n(U32.to_nat(count), Nil{}, stack, Stack.pop(stack))

def pop_count.checked(+count: U32, +stack: Stack.ScriptStack) -> Result<&2, &2, SigOpError, PopNOut>:
  pop_count(U32.is_lt(U32.from_nat(Stack.depth(stack)), count), count, stack)

def msig_flow.nsig3(bad: Bool, +keys: +List<Stack.StackItem>, +s3: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool, +n_sigs: U32) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match bad:
    case True{}:
      Fail{BadScriptNumber{}}
    case False{}:
      msig_flow.sigs(pop_count.checked(n_sigs, s3), keys, ctx, verify_only)

def msig_flow.nsig2(r: Result<&2, &2, SigOpError, U32>, +keys: +List<Stack.StackItem>, +s3: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+n_sigs}:
      msig_flow.nsig3(U32.is_lt(U32.from_nat(List.length(&2, Stack.StackItem, keys)), n_sigs), keys, s3, ctx, verify_only, n_sigs)

def msig_flow.nsig(+m_bs: +List<U32>, +keys: +List<Stack.StackItem>, +s3: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  msig_flow.nsig2(script_num_checked(m_bs, numbers), keys, s3, ctx, verify_only)

def msig_flow.popM(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>, +keys: +List<Stack.StackItem>, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case None{}:
      Fail{InsufficientStackItems{}}
    case Some{(m_item, s3)}:
      msig_flow.nsig(item_bytes(m_item), keys, s3, ctx, verify_only, numbers)

def msig_flow.keys2(r: Result<&2, &2, SigOpError, PopNOut>, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{pn}:
      match pn:
        case PopNOut{items, stack}:
          msig_flow.popM(Stack.pop(stack), List.reverse(&2, Stack.StackItem, items), ctx, verify_only, numbers)

def msig_flow.keys(r: Result<&2, &2, SigOpError, U32>, +s1: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{n_keys}:
      msig_flow.keys2(pop_count.checked(n_keys, s1), ctx, verify_only, numbers)

def msig_flow.nkey(+n_bs: +List<U32>, +s1: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  msig_flow.keys(script_num_checked(n_bs, numbers), s1, ctx, verify_only, numbers)

def msig_flow.popN(m: Maybe<(Stack.StackItem & Stack.ScriptStack)>, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  match m:
    case None{}:
      Fail{InsufficientStackItems{}}
    case Some{(n_item, s1)}:
      msig_flow.nkey(item_bytes(n_item), s1, ctx, verify_only, numbers)

def msig_flow(stack: Stack.ScriptStack, +ctx: SigContext, +verify_only: Bool, +numbers: CountPolicy) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  msig_flow.popN(Stack.pop(stack), ctx, verify_only, numbers)

def checkmultisig(stack: Stack.ScriptStack, +ctx: SigContext) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  msig_flow(stack, ctx, False{}, CountPolicy{True{}, 4})

def checkmultisigverify(stack: Stack.ScriptStack, +ctx: SigContext) -> Result<&2, &2, SigOpError, Stack.ScriptStack>:
  msig_flow(stack, ctx, True{}, CountPolicy{True{}, 4})
