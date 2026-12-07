import Base
import ../crypto/der.bend as Der
import ../crypto/ecdsa_limb.bend as Ecdsa
import ../crypto/inverse256.bend as Inverse
import ../crypto/public_key.bend as Sec
import ../crypto/scalar256.bend as Scalar
import ../crypto/secp256k1_limb.bend as Curve
import ../primitives/fe256.bend as Fe
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ../script/binary.bend as ScriptBin

# ==============================================================================
# Inscription, signed-inscription and sealed-reveal records
# (bsv-plan-cat-inscriptions)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/tokens/0160.md (BRC-160, Inscription Envelopes)
#   ReferenceRepos/BRCs/tokens/0217.md (BRC-217, Authenticated 1Sat Inscription)
#   ReferenceRepos/BRCs/tokens/0370.md (BRC-370, Sealed 1Sat Ordinal Reveal)
#   ReferenceRepos/ts-stack/packages/sdk/src/script (interop evidence only)
#
# WHAT THIS MODULE IS - three DISTINCT validators, one per named boundary:
#   1. SYNTAX - envelope_check (BRC-160): the ord envelope grammar over a
#      parsed script's instruction stream:
#        OP_FALSE OP_IF <"ord"> field/value* OP_ENDIF
#      Field tags: SmallInt OP_0..OP_16 (0x00, 0x51..0x60) or, per the tag
#      alias rule, a single-byte push of 0x00 or 0x01. Values are exactly one
#      push each. Field 0 terminates the list (followed by OP_ENDIF); field
#      values repeat last-wins (the last occurrence wins). Unknown tags are
#      preserved verbatim. Content-type must be present, valid UTF-8,
#      non-empty. Content MAY be empty. Field 3 = parent outpoint: 36 bytes
#      (32-byte txid + 4-byte little-endian vout) or 32 bytes (txid only,
#      treated as vout 0). Placement relative to the lock is accepted
#      anywhere (decision A2).
#   2. AUTHENTICITY - transcript_check and verify_author (BRC-217): the
#      authenticated inscription output. Exactly one bare OP_RETURN (0x6a); a
#      leading OP_FALSE (0x00 0x6a) strands the satoshi and is rejected
#      (R3/R15); at most one OP_RETURN (R2). After the OP_RETURN: pushes
#      only (R17 structural order), then the optional metadata pushes and
#      the author section in pinned order [Pipe?] AIP-prefix, signing
#      address, "BITCOIN_ECDSA", 65-byte recoverable signature, selector
#      "-1" (R7..R10, R12). Minimal pushes are counted, never enforced
#      (AMBIGUITY A5). The signed range is reconstructed as the output-
#      script bytes before the author-section delimiter (the pipe push, or
#      the AIP prefix push when there is no pipe) - it INCLUDES the 0x6a,
#      EXCLUDES the pipe and the author pushes (R12). Signature record
#      checks: header byte 0x1b..0x22; r,s each in [1, n-1]; s <= n/2
#      (R13/R17 low-s). verify_author recovers the SEC public key, verifies
#      the ECDSA signature over the BSM digest and checks the Base58Check
#      address reported by the transcript.
#   3. KEY RELEASE - reveal_public_check / grant_check / wrap_shape (BRC-370):
#      the public-reveal output (TKORV1, exactly four minimal pushes, no
#      trailing data - 3.4); the targeted-reveal grant record (4.1/4.2:
#      magic TKRG1, v 1, typed JSON-string fields carried as typed records,
#      owner/recipient are 33-byte compressed SEC shapes, key_commitment
#      32 bytes, outpoint regex ^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$); the BIE1
#      wrap BLOB SHAPE only (4.4: "BIE1" || ephemeral 33 || ciphertext
#      (>= 16, multiple of 16) || MAC 32). The canonical-JSON signed range
#      (4.3) is emitted by canonical_grant_bytes and byte-compared against
#      the pinned Case B vector of the BRC. Grant signatures receive strict
#      DER and scalar validation. The key release port still owns grant
#      authentication and decryption.
#
# WHAT THIS MODULE IS NOT
#   * No content authenticity for BRC-160 inscriptions: an envelope proves
#     data was in a script, never who authored it and never that the
#     token's current outpoint descends from that origin.
#   * No AES-256-GCM / AES-128-CBC / HMAC / ECDH computation.
#   * No Base58Check decode of addresses.
#   * No script interpretation (R4 is the script engine's job).
#   * No rescan-for-AIP-prefix anywhere; the author section is located by
#     structural position from the end of the pushes (R17).
#
# EFFECTS: key release and Script execution are external operations. The
# legacy recovery port reports Unavailable{} for its historical contract.
#
# NUMERIC CONTRACT: byte counts and list lengths travel as Nat; satoshis are
# absent here (value belongs to the transaction layer); the outpoint regex's
# vout part is a string boundary, not a number.
# ==============================================================================

type InscriptionError is Data:
  # ---- BRC-160 SYNTAX (envelope) ----
  NotAnEnvelope{}          # no OP_FALSE OP_IF "ord" triple found anywhere
  BadEnvelopeOrder{}       # OP_ENDIF missing or misplaced; field 0 must terminate the list
  BadFieldTag{}            # tag position had no field tag, or a value position was not a push
  BadContentType{}         # content type missing, not UTF-8, or empty
  BadEnvelopeContent{}     # content (field 0) missing before OP_ENDIF
  BadParent{}              # parent (field 3) not exactly 32 (txid-only) or 36 (txid+vout) bytes
  # ---- BRC-217 AUTHENTICITY (signed inscription transcript) ----
  MissingReturn{}          # no bare OP_RETURN found
  StrandedReturn{}         # OP_FALSE OP_RETURN (strands the satoshi), or more than one OP_RETURN
  BadSectionOrder{}        # non-push after the OP_RETURN, or no author section at all
  BadMinimalPush{}         # (reserved; counted not enforced - AMBIGUITY A5)
  BadAuthorPrefix{}        # AIP prefix push not exactly "15PciHG22SNLQJXMoSUaWVi7WSqc7hCfva"
  BadSigningAddress{}      # not ASCII 33/34 bytes, leading '1', base58 alphabet
  BadAlgorithm{}           # PUSH("BITCOIN_ECDSA") absent or pushed before the address
  BadSignatureBytes{}      # signature push not exactly 65 raw bytes
  BadSignatureHeader{}     # header byte outside 0x1b..0x22
  BadSignatureLowS{}       # r or s zero, r or s >= n, or s > n/2
  SignatureRecoveryFailed{}
  SignatureVerificationFailed{}
  SigningAddressMismatch{}
  BadSelector{}            # selector push not exactly ASCII "-1"
  ScriptParseFailed{}      # the script bytes did not parse as instructions
  # ---- BRC-370 KEY RELEASE (sealed reveal) ----
  BadPublicReveal{}        # the TKORV1 output shape mismatch (3.1/3.4)
  BadRevealPush{}          # a push in the reveal is not minimal (3.4)
  BadScriptId{}            # reveal script_id push not exactly 32 bytes
  BadDataKey{}             # reveal data_key push not exactly 32 bytes
  BadOutpointText{}        # outpoint string not matching ^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$
  BadGrantMagic{}          # magic is not the string "TKRG1"
  BadGrantVersion{}        # v is not the integer 1
  BadGrantHex{}            # script_id/key_commitment/owner/recipient hex malformed or wrong lengths
  BadOwnerKey{}            # owner not a 33-byte compressed SEC shape (02/03 prefix)
  BadRecipientKey{}        # recipient not a 33-byte compressed SEC shape (02/03 prefix)
  BadGrantTimestamp{}      # ts not a plain integer string (0|[1-9][0-9]*)
  BadGrantSignature{}      # sig not a DER-framed ECDSA signature
  BadGrantLength{}         # a grant string field exceeds the sane bound (1024 bytes)
  BadWrapEncoding{}        # wrap not base64, or not "BIE1" || ephemeral(33) || ct || mac(32)
  MissingDependency{}

# ---- BRC-160 records ----

type EnvelopeField is Data:
  EnvelopeField{tag: U32, value: +List<U32>, nonminimal: Bool}

type ParentOutpoint is Data:
  ParentOutpoint{txid: +List<U32>, vout: U32, has_vout: Bool}

type Envelope is Data:
  # Unknown fields (tag not in {0,1,3}) are preserved verbatim, in occurrence
  # order. Known fields are resolved last-wins per BRC-160.
  Envelope{content_type: +List<U32>, content: +List<U32>, parent: ParentOutpoint, unknown_fields: +List<EnvelopeField>, total_fields: Nat, nonminimal_pushes: Nat}

# ---- BRC-217 records ----

type PushVal is Data:
  PushVal{offset: U32, end: U32, nonminimal: Bool, value: +List<U32>}

type PairBytes is Data:
  PairBytes{first: +List<U32>, rest: +List<U32>}

type SigPair is Data:
  SigPair{chk: SignatureCheck, bytes: +List<U32>}

type FlagBytes is Data:
  FlagBytes{flag: Bool, bytes: +List<U32>}

type TailScan is Data:
  TailScan{opreturns: Nat, stranded: Bool, non_push_after: Bool, nonminimal: Nat, pushes: +List<PushVal>}

type Transcript is Data:
  # signed_range = output-script bytes before the author-section delimiter
  # (the pipe push, or the AIP prefix push when there is no pipe). It
  # includes the bare OP_RETURN byte and ends at the last byte of the
  # metadata section (or at the OP_RETURN byte when there is no metadata).
  Transcript{signed_range: +List<U32>, signing_address: +List<U32>, signature: +List<U32>, has_pipe: Bool, metadata_pushes: Nat, nonminimal_pushes: Nat}

# ---- BRC-370 records ----

type PublicReveal is Data:
  PublicReveal{script_id: +List<U32>, data_key: +List<U32>, outpoint: +List<U32>}

type GrantFields is Data:
  # All eight binding fields as the JSON boundary carries them: strings.
  # ts is a plain-integer string; the canonical bytes are emitted from
  # these strings verbatim (never through a numeric conversion). v is the
  # pinned integer 1 (BRC-370 section 4.2).
  GrantFields{magic: String, v: U32, key_commitment: String, outpoint: String, owner: String, recipient: String, script_id: String, ts: String}

type Grant is Data:
  Grant{magic: String, v: U32, key_commitment: String, outpoint: String, owner: String, recipient: String, script_id: String, ts: String, sig: String, wrap: String}

type Bie1Blob is Data:
  Bie1Blob{ephemeral: +List<U32>, ciphertext: +List<U32>, mac: +List<U32>}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

type WalkState is Data:
  # reason: 0=ok, 1=no OP_ENDIF / trailing junk structure, 2=tag position was not a tag, 3=value position was not a push, 4=content missing
  WalkState{reason: Nat, total_fields: Nat, nonminimal_pushes: Nat, fields: +List<EnvelopeField>}

type WalkOut is Data:
  WalkOut{fields: +List<EnvelopeField>, total_fields: Nat, nonminimal_pushes: Nat}

type Res is Data:
  Res{has_content: Bool, content: +List<U32>, has_ct: Bool, ct: +List<U32>, has_parent: Bool, parent: +List<U32>, unknown: +List<EnvelopeField>, total_fields: Nat, nonminimal_pushes: Nat}

type OrdScan is Data:
  OrdScan{ok: Bool, rest: +List<ScriptBin.Instruction>}

type SignatureCheck is Data:
  SignatureCheck{header_ok: Bool, rs_ok: Bool}

type HexScan is Data:
  HexScan{ok: Bool, acc: +List<U32>, rest: +List<U32>}

type ColonScan is Data:
  ColonScan{ok: Bool, hex: +List<U32>, rest: +List<U32>}

type OutTailScan is Data:
  OutTailScan{ok: Bool, acc: +List<U32>}

type InscriptionPort is Data:
  Available{}
  Unavailable{}

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}
def list_len(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      list_len(t, (acc + 1n : Nat))
def at(+xs: +List<U32>, n: Nat) -> U32:
  match xs n:
    case Nil{} _:
      0
    case +h <> t 0n:
      h
    case h <> t 1n+p:
      at(t, p)
def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))
def take_bytes.go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      List.reverse(&2, U32, acc)
    case +h <> t:
      match n:
        case 0n:
          List.reverse(&2, U32, acc)
        case 1n+p:
          take_bytes.go(t, p, Con{h, acc})
def take_keep.go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> PairBytes:
  match xs:
    case Nil{}:
      PairBytes{List.reverse(&2, U32, acc), Nil{}}
    case +h <> t:
      match n:
        case 0n:
          PairBytes{List.reverse(&2, U32, acc), Con{h, t}}
        case 1n+p:
          take_keep.go(t, p, Con{h, acc})
def drop_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case _ <> t:
      match n:
        case 0n:
          xs
        case 1n+p:
          drop_bytes(t, p)
def push_header_len(enc: ScriptBin.PushSize) -> U32:
  match enc:
    case ScriptBin.DirectPush{}:
      1
    case ScriptBin.PushData1{}:
      2
    case ScriptBin.PushData2{}:
      3
    case ScriptBin.PushData4{}:
      5
def aip_prefix() -> +List<U32>:
  [49, 53, 80, 99, 105, 72, 71, 50, 50, 83, 78, 76, 81, 74, 88, 77, 111, 83, 85, 97, 87, 86, 105, 55, 87, 83, 113, 99, 55, 104, 67, 102, 118, 97]
def bitcoin_ecdsa() -> +List<U32>:
  [66, 73, 84, 67, 79, 73, 78, 95, 69, 67, 68, 83, 65]
def ord_tag() -> +List<U32>:
  [111, 114, 100]
def bool_to_nat(+b: Bool) -> Nat:
  match b:
    case True{}:
      1n
    case False{}:
      0n
def maybe_cons(keep: Bool, +v: PushVal, +xs: +List<PushVal>) -> +List<PushVal>:
  match keep:
    case True{}:
      Con{v, xs}
    case False{}:
      xs
def if_nonmin(+b: Bool) -> Nat:
  match b:
    case True{}:
      1n
    case False{}:
      0n
def bsm_magic() -> +List<U32>:
  [66, 105, 116, 99, 111, 105, 110, 32, 83, 105, 103, 110, 101, 100, 32, 77, 101, 115, 115, 97, 103, 101, 58, 10]
def bsm_len_bytes.select2(+small: Bool, +n: Nat) -> +List<U32>:
  match small:
    case True{}:
      +ln = U32.from_nat(n)
      [253, U32.and(ln, 255), U32.shrn(ln, 8n)]
    case False{}:
      +ln = U32.from_nat(n)
      [254, U32.and(ln, 255), U32.and(U32.shrn(ln, 8n), 255), U32.and(U32.shrn(ln, 16n), 255), U32.shrn(ln, 24n)]
def is_lower_hex(+x: U32) -> Bool:
  (U32.is_ge(x, 48) && U32.is_le(x, 57)) || (U32.is_ge(x, 97) && U32.is_le(x, 102))
def is_digit(+x: U32) -> Bool:
  U32.is_ge(x, 48) && U32.is_le(x, 57)
def is_base58(+b: U32) -> Bool:
  (U32.is_ge(b, 49) && U32.is_le(b, 57)) || (U32.is_ge(b, 65) && U32.is_le(b, 72)) || (U32.is_ge(b, 74) && U32.is_le(b, 78)) || (U32.is_ge(b, 80) && U32.is_le(b, 90)) || (U32.is_ge(b, 97) && U32.is_le(b, 107)) || (U32.is_ge(b, 109) && U32.is_le(b, 122))
def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      (1n + string_len(t) : Nat)
def string_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      Con{x, string_bytes(t)}
def bytes_to_string(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +h <> t:
      SCon{Chr{h}, bytes_to_string(t)}

# ==============================================================================
# 1. BRC-160 envelope (SYNTAX)
# ==============================================================================
def is_op_endif(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 104)
    case _:
      False{}
def envelope.walk.content_end(+yes: Bool, +t: +List<ScriptBin.Instruction>, +field: EnvelopeField, +acc: +List<EnvelopeField>, total_fields: Nat, nonminimal_pushes: Nat) -> WalkState:
  match yes:
    case True{}:
      WalkState{0n, total_fields, nonminimal_pushes, Con{field, acc}}
    case False{}:
      WalkState{1n, total_fields, nonminimal_pushes, Con{field, acc}}

# Field walk. One self-recursive def; every phase arm is matched directly
# on the consecutive binders of the enclosing match.
def fields_reverse.go(+xs: +List<EnvelopeField>, +acc: +List<EnvelopeField>) -> +List<EnvelopeField>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      fields_reverse.go(t, Con{h, acc})
def is_one(op: U32) -> Bool:
  U32.is_eq(op, 1)
def is_three(op: U32) -> Bool:
  U32.is_eq(op, 3)
def is_zero(op: U32) -> Bool:
  U32.is_eq(op, 0)

# Resolve last-wins known fields and collect unknown fields, preserving
# the original occurrence order. Content/ct/parent bytes each travel
# with the record; unknown fields are preserved verbatim.
def resolve.go(+fields: +List<EnvelopeField>, content: +List<U32>, content_set: Bool, ct: +List<U32>, ct_set: Bool, parent: +List<U32>, parent_set: Bool, +unknown: +List<EnvelopeField>, +total_fields: Nat, +nonminimal_pushes: Nat) -> Res:
  match fields:
    case Nil{}:
      Res{content_set, content, ct_set, ct, parent_set, parent, unknown, total_fields, nonminimal_pushes}
    case +f <> +t:
      match f:
        case EnvelopeField{tag, value, nonminimal}:
          match tag:
            case 0:
              resolve.go(t, value, True{}, ct, ct_set, parent, parent_set, unknown, (total_fields + 1n : Nat), (nonminimal_pushes + if_nonmin(nonminimal) : Nat))
            case 1:
              resolve.go(t, content, content_set, value, True{}, parent, parent_set, unknown, (total_fields + 1n : Nat), (nonminimal_pushes + if_nonmin(nonminimal) : Nat))
            case 3:
              resolve.go(t, content, content_set, ct, ct_set, value, True{}, unknown, (total_fields + 1n : Nat), (nonminimal_pushes + if_nonmin(nonminimal) : Nat))
            case _:
              resolve.go(t, content, content_set, ct, ct_set, parent, parent_set, Con{EnvelopeField{tag, value, nonminimal}, unknown}, (total_fields + 1n : Nat), (nonminimal_pushes + if_nonmin(nonminimal) : Nat))

# ==============================================================================
# 2. BRC-160 envelope (SYNTAX) - assembly and public entry
# ==============================================================================
def le32_scan(+xs: +List<U32>, acc: U32, +shift: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      le32_scan(t, U32.add(acc, U32.mul(U32.and(h, 255), shift)), U32.mul(shift, 256))
def utf8_ok_nonempty.check(ok: Bool, n: Nat) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      Nat.is_le(1n, n)
def envelope.finish.parent_gate(+r: Result<&2, &2, InscriptionError, ParentOutpoint>, +ct: +List<U32>, +content: +List<U32>, +unknown: +List<EnvelopeField>, +total_fields: Nat, +nonminimal_pushes: Nat) -> Result<&2, &2, InscriptionError, Envelope>:
  match r:
    case Done{p}:
      Done{Envelope{ct, content, p, unknown, total_fields, nonminimal_pushes}}
    case Fail{e}:
      Fail{e}
def find_ord(+instrs: +List<ScriptBin.Instruction>) -> OrdScan:
  match instrs:
    case Nil{}:
      OrdScan{False{}, Nil{}}
    case +a <> +t1:
      match a:
        case ScriptBin.SmallInt{opcode, offset}:
          match opcode:
            case 0:
              match t1:
                case Nil{}:
                  OrdScan{False{}, Nil{}}
                case +b <> +t2:
                  match b:
                    case ScriptBin.ObjectCode{opcode, offset, disabled}:
                      match opcode:
                        case 99:
                          match t2:
                            case Nil{}:
                              OrdScan{False{}, Nil{}}
                            case +c <> +t3:
                              match c:
                                case ScriptBin.Push{encoding, data, offset, nonminimal}:
                                  match encoding:
                                    case ScriptBin.DirectPush{}:
                                      match data:
                                        case Nil{}:
                                          find_ord(t3)
                                        case +x <> +t:
                                          match x:
                                            case 111:
                                              match t:
                                                case Nil{}:
                                                  find_ord(t3)
                                                case +y <> +u:
                                                  match y:
                                                    case 114:
                                                      match u:
                                                        case Nil{}:
                                                          find_ord(t3)
                                                        case +z <> +v:
                                                          match z:
                                                            case 100:
                                                              match v:
                                                                case Nil{}:
                                                                  OrdScan{True{}, t3}
                                                                case _:
                                                                  find_ord(t3)
                                                            case _:
                                                              find_ord(t3)
                                                        case _:
                                                          find_ord(t3)
                                                    case _:
                                                      find_ord(t3)
                                                case _:
                                                  find_ord(t3)
                                            case _:
                                              find_ord(t3)
                                    case _:
                                      find_ord(t3)
                                case _:
                                  find_ord(Con{c, t3})
                        case _:
                          find_ord(Con{b, t2})
                    case _:
                      find_ord(Con{b, t2})
            case _:
              find_ord(t1)
        case _:
          find_ord(t1)
def push_offset.go(+p: PushVal) -> U32:
  match p:
    case PushVal{offset, end, nonminimal, value}:
      offset
def push_bytes.go(+p: PushVal) -> +List<U32>:
  match p:
    case PushVal{offset, end, nonminimal, value}:
      value
def first_check(first: Bool, h: U32) -> Bool:
  match first:
    case True{}:
      U32.is_eq(h, 49)
    case False{}:
      True{}
def addr_shape.len(n: Nat) -> Bool:
  match n:
    case 33n:
      True{}
    case 34n:
      True{}
    case _:
      False{}
def signed_range.go(+bs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      List.reverse(&2, U32, acc)
    case +h <> t:
      match n:
        case 0n:
          List.reverse(&2, U32, acc)
        case 1n+p:
          signed_range.go(t, p, Con{h, acc})

# r/s range checks against the secp256k1 group order N and N/2.
def out_colon.check(+is_colon: Bool, +ok_hex: Bool, +hex: +List<U32>, +rest: +List<U32>) -> ColonScan:
  match is_colon:
    case True{}:
      ColonScan{ok_hex, hex, rest}
    case False{}:
      ColonScan{False{}, hex, Nil{}}
def out_tail.fin4(ok: Bool, +acc: +List<U32>) -> OutTailScan:
  OutTailScan{ok, acc}
def reveal_outpoint.final(+t: OutTailScan) -> FlagBytes:
  match t:
    case OutTailScan{ok, acc}:
      FlagBytes{ok, List.reverse(&2, U32, acc)}

# ---- public reveal output (TKORV1)
def take_pair3(+ok: Bool, +hdr: +List<U32>, +rest: +List<U32>) -> Maybe<&2, PairBytes>:
  match ok:
    case True{}:
      Some{PairBytes{hdr, rest}}
    case False{}:
      None{}
def push_of_len.gate(+ok: Bool, +t: +List<U32>) -> FlagBytes:
  match ok:
    case True{}:
      FlagBytes{True{}, t}
    case False{}:
      FlagBytes{False{}, Nil{}}
def reveal_public_check.tail(+tail: +List<U32>, +sid: +List<U32>, +key: +List<U32>, +outpoint: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match tail:
    case Nil{}:
      Done{PublicReveal{sid, key, outpoint}}
    case _:
      Fail{BadPublicReveal{}}

# ==============================================================================
# 6. Targeted reveal grant (BRC-370) and the canonical signed range
# ==============================================================================
def sec_prefix_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> t:
      U32.is_eq(h, 2) || U32.is_eq(h, 3)


# BIE1 wrap blob: "BIE1" || ephemeral(33) || ciphertext (>= 16, multiple of
# 16) || mac(32). Shape only; opening is the crypto port.
def ge48_and_mod16(+ln: U32) -> Bool:
  U32.is_ge(ln, 48) && U32.is_eq(U32.mod(U32.sub(ln, 32), 16), 0)
def wrap_shape.mac(+pair: PairBytes, +eph: +List<U32>) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  match pair:
    case PairBytes{ct, mac}:
      Done{Bie1Blob{eph, ct, mac}}

# ==============================================================================
# 7. Targeted reveal grant (BRC-370) — field-by-field validation
# ==============================================================================
# All eight binding fields plus sig and wrap are checked in a fixed order;
# each check is a pure predicate over the bytes/strings. 4.2 requires the
# rejection to happen before any signature processing, so the order below is
# binding.
def grant_magic(magic: String) -> Bool:
  String.eq(magic, "TKRG1")
def grant_version(v: U32) -> Bool:
  U32.is_eq(v, 1)
def grant_outpoint_ok.go(+pair: FlagBytes) -> Bool:
  match pair:
    case FlagBytes{ok, _bytes}:
      ok
def grant_sig_ok.shape(+r: Result<&2, &2, Der.DerError, Der.DerSignature>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}
def grant_check.wrap(+r: Result<&2, &2, InscriptionError, Bie1Blob>, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{Grant{magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap}}

# ==============================================================================
# 8. The canonical signed range for the grant (BRC-370 §4.3)
# ==============================================================================
def grant_domain() -> String:
  "sealed-ordinal-reveal-grant-v1"
def quoted(+s: String) -> String:
  SCon{Chr{34}, SNil{}} ++ s ++ SCon{Chr{34}, SNil{}}

# The pinned SML for the eight fields, exactly as printed by the BRC's
# Case B vector: {"key_commitment":"...","magic":"TKRG1",...,"ts":N,"v":1}
def ecdsa_recovery_port_availability() -> InscriptionPort:
  # BRC-217 verification step 6 (public-key recovery and address match) is
  # the crypto backend's duty; never caller-supplied.
  Unavailable{}
def key_release_port_availability() -> InscriptionPort:
  # BRC-370 opening: AES-256-GCM / AES-128-CBC / HMAC-SHA256 / ECDH /
  # SHA-256/512. Never performed here.
  Unavailable{}
def script_engine_port_availability() -> InscriptionPort:
  # R4 (executed lock+envelope leaves a single true item) is the script
  # engine's duty; never this module's.
  Unavailable{}
def needed_backend_result() -> Result<&2, &2, InscriptionError, Unit>:
  Fail{MissingDependency{}}
def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})
def take_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  take_bytes.go(xs, n, Nil{})
def take_keep(+xs: +List<U32>, n: Nat) -> PairBytes:
  take_keep.go(xs, n, Nil{})
def push_ends(+offset: U32, enc: ScriptBin.PushSize, +data: +List<U32>) -> U32:
  U32.add(U32.add(offset, push_header_len(enc)), U32.from_nat(List.length(&2, U32, data)))
def bsm_len_bytes.select(+small: Bool, +n: Nat) -> +List<U32>:
  match small:
    case True{}:
      [U32.from_nat(n)]
    case False{}:
      bsm_len_bytes.select2(Nat.is_le(n, 65535n), n)
def out_hex.go(+bs: +List<U32>, n: Nat, ok: Bool, +acc: +List<U32>) -> HexScan:
  match bs:
    case Nil{}:
      HexScan{False{}, acc, Nil{}}
    case +h <> t:
      match n:
        case 0n:
          HexScan{ok, acc, Con{h, t}}
        case 1n+p:
          out_hex.go(t, p, ok && is_lower_hex(h), Con{h, acc})
def is_digits_only(+t: +List<U32>, ok: Bool) -> Bool:
  match t:
    case Nil{}:
      ok
    case +h <> rest:
      is_digits_only(rest, ok && is_digit(h))

# DER framing: 0x30 LEN 0x02 r_len r 0x02 s_len s; LEN == total - 2; r_len,
# s_len in 1..33; total in 8..72. Framing only; the ECDSA check is a port.
def all_base58(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      all_base58(t) && is_base58(h)
def string_bounded(+s: String, n: Nat) -> Bool:
  Nat.is_le(string_len(s), n)
def envelope.walk.content_ok(+data: +List<U32>, +nonminimal: Bool, +rest: +List<ScriptBin.Instruction>, +acc: +List<EnvelopeField>, total_fields: Nat, nonminimal_pushes: Nat) -> WalkState:
  match rest:
    case Nil{}:
      WalkState{1n, total_fields, nonminimal_pushes, acc}
    case +i <> +t:
      envelope.walk.content_end(is_op_endif(i), t, EnvelopeField{0, data, nonminimal}, acc, total_fields, nonminimal_pushes)
def fields_reverse(+xs: +List<EnvelopeField>) -> +List<EnvelopeField>:
  fields_reverse.go(xs, Nil{})
def parent_outpoint.finish(pair: PairBytes) -> Result<&2, &2, InscriptionError, ParentOutpoint>:
  match pair:
    case PairBytes{txid, rest}:
      Done{ParentOutpoint{txid, le32_scan(rest, 0, 1), True{}}}
def utf8_ok_nonempty(+bs: +List<U32>) -> Bool:
  utf8_ok_nonempty.check(Common.utf8_validate(bs), List.length(&2, U32, bs))
def push_offset(+p: PushVal) -> U32:
  push_offset.go(p)
def push_bytes(+p: PushVal) -> +List<U32>:
  push_bytes.go(p)
def addr_shape.go(+bs: +List<U32>, +first: Bool, +ok: Bool, n: Nat, +acc: +List<U32>) -> FlagBytes:
  match bs:
    case Nil{}:
      FlagBytes{ok && notb(first) && addr_shape.len(n), List.reverse(&2, U32, acc)}
    case +h <> t:
      addr_shape.go(t, False{}, ok && is_base58(h) && first_check(first, h), n, Con{h, acc})
def signed_range(+bs: +List<U32>, delim: U32) -> +List<U32>:
  signed_range.go(bs, U32.to_nat(delim), Nil{})
def out_colon.gate(+ok_hex: Bool, +hex: +List<U32>, +rest: +List<U32>) -> ColonScan:
  match rest:
    case Nil{}:
      ColonScan{False{}, hex, Nil{}}
    case +h <> t:
      out_colon.check(U32.is_eq(h, 58), ok_hex, hex, t)
def out_tail.fin3(first_zero: Bool, n: Nat, +acc: +List<U32>) -> OutTailScan:
  match first_zero:
    case False{}:
      OutTailScan{True{}, acc}
    case True{}:
      out_tail.fin4(Nat.is_eq(n, 1n), acc)
def take_pair2(need: Nat, +pair: PairBytes) -> Maybe<&2, PairBytes>:
  match pair:
    case PairBytes{hdr, rest}:
      take_pair3(Nat.is_eq(List.length(&2, U32, hdr), need), hdr, rest)
def push_of_len(+bs: +List<U32>) -> FlagBytes:
  match bs:
    case Nil{}:
      FlagBytes{False{}, Nil{}}
    case +h <> +t:
      push_of_len.gate(U32.is_eq(h, 32), t)
def reveal_public_check.outpoint.validate(+split: FlagBytes, +tail: +List<U32>, +sid: +List<U32>, +key: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match split:
    case FlagBytes{ok, outpoint}:
      match ok:
        case False{}:
          Fail{BadOutpointText{}}
        case True{}:
          reveal_public_check.tail(tail, sid, key, outpoint)
def canonical_grant_string(+g: GrantFields) -> String:
  match g:
    case GrantFields{magic, v, key_commitment, outpoint, owner, recipient, script_id, ts}:
      grant_domain()
        ++ SCon{Chr{0}, SNil{}}
        ++ SCon{Chr{123}, SNil{}}
        ++ quoted("key_commitment") ++ SCon{Chr{58}, SNil{}} ++ quoted(key_commitment)
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("magic") ++ SCon{Chr{58}, SNil{}} ++ quoted(magic)
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("outpoint") ++ SCon{Chr{58}, SNil{}} ++ quoted(outpoint)
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("owner") ++ SCon{Chr{58}, SNil{}} ++ quoted(owner)
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("recipient") ++ SCon{Chr{58}, SNil{}} ++ quoted(recipient)
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("script_id") ++ SCon{Chr{58}, SNil{}} ++ quoted(script_id)
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("ts") ++ SCon{Chr{58}, SNil{}} ++ ts
        ++ SCon{Chr{44}, SNil{}}
        ++ quoted("v") ++ SCon{Chr{58}, SNil{}} ++ "1"
        ++ SCon{Chr{125}, SNil{}}
def wrap_shape.split3(+ok: Bool, ln: U32, +rest: +List<U32>, +eph: +List<U32>) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  match ok:
    case False{}:
      Fail{BadWrapEncoding{}}
    case True{}:
      wrap_shape.mac(take_keep(rest, U32.to_nat(U32.sub(ln, 32))), eph)
def transcript.scan(+instrs: +List<ScriptBin.Instruction>, prev_op: U32, +opreturns: Nat, stranded: Bool, non_push_after: Bool, nonminimal: Nat, +pushes: +List<PushVal>) -> TailScan:
  match instrs:
    case Nil{}:
      TailScan{opreturns, stranded, non_push_after, nonminimal, pushes}
    case +i <> +t:
      match i:
        case ScriptBin.SmallInt{opcode, offset}:
          transcript.scan(t, opcode, opreturns, stranded, non_push_after || Nat.is_ge(opreturns, 1n), nonminimal, pushes)
        case ScriptBin.ObjectCode{opcode, offset, disabled}:
          transcript.scan(t, opcode,
            (opreturns + bool_to_nat(U32.is_eq(opcode, 106)) : Nat),
            stranded || (U32.is_eq(opcode, 106) && U32.is_eq(prev_op, 0)),
            non_push_after || (notb(U32.is_eq(opcode, 106)) && Nat.is_ge(opreturns, 1n)),
            nonminimal, pushes)
        case ScriptBin.CodeSeparator{offset}:
          transcript.scan(t, 171, opreturns, stranded, non_push_after || Nat.is_ge(opreturns, 1n), nonminimal, pushes)
        case ScriptBin.ReturnTail{data, offset}:
          transcript.scan(t, 255, opreturns, stranded, True{}, nonminimal, pushes)
        case ScriptBin.Push{encoding, data, offset, nm}:
          transcript.scan(t, 255, opreturns, stranded, non_push_after,
            (nonminimal + bool_to_nat(Nat.is_ge(opreturns, 1n) && nm) : Nat),
            maybe_cons(Nat.is_ge(opreturns, 1n), PushVal{offset, push_ends(offset, encoding, data), nm, data}, pushes))
def bsm_len_bytes(+n: Nat) -> +List<U32>:
  bsm_len_bytes.select(Nat.is_le(n, 252n), n)
def out_hex(+bs: +List<U32>) -> HexScan:
  out_hex.go(bs, 64n, True{}, Nil{})
def is_compressed_sec_gate(n: Nat, +bs: +List<U32>) -> Bool:
  match n:
    case 33n:
      sec_prefix_ok(bs)
    case _:
      False{}
# hex_decode validates the alphabet and even length; only the decoded
# byte count is asserted here.
def is_hex_ok2(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>, n: Nat) -> Bool:
  match r:
    case Done{bs}:
      Nat.is_eq(List.length(&2, U32, bs), n)
    case Fail{_}:
      False{}
def is_canonical_integer.first(+h: U32, +t: +List<U32>) -> Bool:
  match h:
    case 48:
      match t:
        case Nil{}:
          True{}
        case _:
          False{}
    case _:
      is_digits_only(t, is_digit(h))
def grant_bounded(magic: String, v: U32, key_commitment: String, outpoint: String, owner: String, recipient: String, script_id: String, ts: String, sig: String, wrap: String) -> Bool:
  string_bounded(magic, 1024n) && string_bounded(key_commitment, 1024n) && string_bounded(outpoint, 1024n) && string_bounded(owner, 1024n) && string_bounded(recipient, 1024n) && string_bounded(script_id, 1024n) && string_bounded(ts, 1024n) && string_bounded(sig, 1024n) && string_bounded(wrap, 1024n)
type EnvelopeTag is Data:
  BodyTag{}
  NumberedTag{number: U32}
  InvalidTag{}

def envelope_tag.small_int(+opcode: U32, zero: Bool, numbered: Bool) -> EnvelopeTag:
  match zero numbered:
    case True{} _:
      BodyTag{}
    case False{} True{}:
      NumberedTag{U32.sub(opcode, 80)}
    case _ _:
      InvalidTag{}

def envelope_tag.alias(zero: Bool, one: Bool) -> EnvelopeTag:
  match zero one:
    case True{} _:
      BodyTag{}
    case False{} True{}:
      NumberedTag{1}
    case _ _:
      InvalidTag{}

def envelope_tag(+instructions: +List<ScriptBin.Instruction>) -> EnvelopeTag:
  match instructions:
    case ScriptBin.SmallInt{+opcode, offset} <> rest:
      envelope_tag.small_int(opcode, U32.is_eq(opcode, 0), U32.is_ge(opcode, 81) && U32.is_le(opcode, 96))
    case ScriptBin.Push{ScriptBin.DirectPush{}, [+tag], offset, nonminimal} <> rest:
      envelope_tag.alias(U32.is_eq(tag, 0), U32.is_eq(tag, 1))
    case _:
      InvalidTag{}

def envelope.walk.empty_body(zero: Bool, +rest: +List<ScriptBin.Instruction>, +acc: +List<EnvelopeField>, n: Nat, nonminimal: Nat) -> WalkState:
  match zero:
    case False{}:
      WalkState{3n, n, nonminimal, acc}
    case True{}:
      envelope.walk.content_ok(Nil{}, False{}, rest, acc, n, nonminimal)

def envelope.walk(+instructions: +List<ScriptBin.Instruction>, tag: EnvelopeTag, n: Nat, nonminimal: Nat, +acc: +List<EnvelopeField>) -> WalkState:
  match instructions tag:
    case Nil{} _:
      WalkState{4n, n, nonminimal, acc}
    case _ InvalidTag{}:
      WalkState{2n, n, nonminimal, acc}
    case first <> Nil{} _:
      WalkState{1n, n, nonminimal, acc}
    case first <> ScriptBin.Push{encoding, data, offset, nonminimal_value} <> rest BodyTag{}:
      envelope.walk.content_ok(data, nonminimal_value, rest, acc, n, nonminimal)
    case first <> ScriptBin.SmallInt{opcode, offset} <> rest BodyTag{}:
      envelope.walk.empty_body(U32.is_eq(opcode, 0), rest, acc, n, nonminimal)
    case first <> ScriptBin.Push{encoding, data, offset, nonminimal_value} <> +rest NumberedTag{number}:
      envelope.walk(rest, envelope_tag(rest), n, nonminimal, EnvelopeField{number, data, nonminimal_value} <> acc)
    case _ _:
      WalkState{3n, n, nonminimal, acc}

def parent_outpoint.split(+p: +List<U32>) -> Result<&2, &2, InscriptionError, ParentOutpoint>:
  parent_outpoint.finish(take_keep(p, 32n))
def addr_shape(+bs: +List<U32>) -> FlagBytes:
  addr_shape.go(bs, True{}, True{}, List.length(&2, U32, bs), Nil{})
def transcript.finish(+raw: +List<U32>, delim: U32, has_pipe: Bool, metadata_pushes: Nat, nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  Done{Transcript{signed_range(raw, delim), addr_bytes, signature, has_pipe, metadata_pushes, nonminimal}}
def out_colon(+r: HexScan) -> ColonScan:
  match r:
    case HexScan{ok, acc, rest}:
      out_colon.gate(ok, acc, rest)
def out_tail.fin2(+nonempty: Bool, first_zero: Bool, n: Nat, +acc: +List<U32>) -> OutTailScan:
  match nonempty:
    case False{}:
      OutTailScan{False{}, acc}
    case True{}:
      out_tail.fin3(first_zero, n, acc)
def canonical_grant_bytes(+g: GrantFields) -> +List<U32>:
  string_bytes(canonical_grant_string(g))

# ==============================================================================
# 9. Explicit ports with typed unavailable results
# ==============================================================================
def wrap_shape.split2(+ln: Nat, +rest: +List<U32>, +eph: +List<U32>) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  wrap_shape.split3(ge48_and_mod16(U32.from_nat(ln)), U32.from_nat(ln), rest, eph)
def bsm_preimage(+m: +List<U32>) -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, Con{24, bsm_magic()}, bsm_len_bytes(List.length(&2, U32, m))), m)
def is_compressed_sec(+bs: +List<U32>) -> Bool:
  is_compressed_sec_gate(List.length(&2, U32, bs), bs)
def is_hex_ok(+s: String, n: Nat) -> Bool:
  is_hex_ok2(Common.hex_decode(s), n)
def is_canonical_integer(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case +h <> +t:
      is_canonical_integer.first(h, t)
def parent_outpoint.go(ln: Nat, +p: +List<U32>) -> Result<&2, &2, InscriptionError, ParentOutpoint>:
  match ln:
    case 32n:
      Done{ParentOutpoint{p, 0, False{}}}
    case 36n:
      parent_outpoint.split(p)
    case _:
      Fail{BadParent{}}
def transcript.author.pipe.finish(t6_len: Nat, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>, +delim: U32) -> Result<&2, &2, InscriptionError, Transcript>:
  # A pipe immediately before the author section is the delimiter (R12),
  # even with no prior section it introduces; R7 is a builder rule, so the
  # verifier does not reject on an empty prior section.
  transcript.finish(raw, delim, True{}, t6_len, nonminimal, signature, addr_bytes)
def transcript.author.no_pipe(t6_len: Nat, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>, delim: U32) -> Result<&2, &2, InscriptionError, Transcript>:
  transcript.finish(raw, delim, False{}, (t6_len + 1n : Nat), nonminimal, signature, addr_bytes)
def out_tail.fin(+n: Nat, first_zero: Bool, ok: Bool, +acc: +List<U32>) -> OutTailScan:
  # the BRC regex caps the vout at: '0' | [1-9][0-9]{0,9} (at most 10 digits)
  match ok:
    case False{}:
      OutTailScan{False{}, acc}
    case True{}:
      out_tail.fin2(Nat.is_le(1n, n) && Nat.is_le(n, 10n), first_zero, n, acc)
def wrap_shape.split(+pair: PairBytes) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  match pair:
    case PairBytes{eph, rest}:
      wrap_shape.split2(List.length(&2, U32, rest), rest, eph)
def signed_message_hash(+m: +List<U32>) -> +List<U32>:
  Hash.hash256(bsm_preimage(m))
def grant_recipient_ok.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      is_compressed_sec(bs)
    case Fail{_}:
      False{}
def grant_script_id_ok(+s: String) -> Bool:
  is_hex_ok(s, 32n)
def grant_commitment_ok(+s: String) -> Bool:
  is_hex_ok(s, 32n)
def grant_ts_ok(+s: String) -> Bool:
  is_canonical_integer(string_bytes(s))
def parent_outpoint(+p: +List<U32>) -> Result<&2, &2, InscriptionError, ParentOutpoint>:
  parent_outpoint.go(List.length(&2, U32, p), p)
def transcript.author.pipe.gate(+is_pipe: Bool, +pipe_offset: U32, +t6: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>, delim_prefix: U32) -> Result<&2, &2, InscriptionError, Transcript>:
  match is_pipe:
    case True{}:
      transcript.author.pipe.finish(List.length(&2, PushVal, t6), raw, nonminimal, signature, addr_bytes, pipe_offset)
    case False{}:
      transcript.author.no_pipe(List.length(&2, PushVal, t6), raw, nonminimal, signature, addr_bytes, delim_prefix)
def out_tail.go(+bs: +List<U32>, +n: Nat, first_zero: Bool, ok: Bool, +acc: +List<U32>) -> OutTailScan:
  match bs:
    case Nil{}:
      out_tail.fin(n, first_zero, ok, acc)
    case +h <> t:
      out_tail.go(t, (n + 1n : Nat), first_zero || (Nat.is_eq(n, 0n) && U32.is_eq(h, 48)), ok && is_digit(h), Con{h, acc})
def sig_rs_ok.scalars(r: Maybe<Scalar.Scalar256>, s: Maybe<Scalar.Scalar256>) -> Bool:
  match r s:
    case Some{rk} Some{sk}:
      notb(Ecdsa.low_s_violation(sk))
    case _ _:
      False{}

def sig_rs_ok(+r: +List<U32>, +s: +List<U32>) -> Bool:
  sig_rs_ok.scalars(Scalar.secret_from_bytes(r), Scalar.secret_from_bytes(s))
def wrap_shape.tag(+ok: Bool, +rest: +List<U32>) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  match ok:
    case False{}:
      Fail{BadWrapEncoding{}}
    case True{}:
      wrap_shape.split(take_keep(rest, 33n))
def grant_recipient_ok(+s: String) -> Bool:
  grant_recipient_ok.go(Common.hex_decode(s))
def envelope.finish.parent(+parent_set: Bool, +parent: +List<U32>, +ct: +List<U32>, +content: +List<U32>, +unknown: +List<EnvelopeField>, +total_fields: Nat, +nonminimal_pushes: Nat) -> Result<&2, &2, InscriptionError, Envelope>:
  match parent_set:
    case False{}:
      Done{Envelope{ct, content, ParentOutpoint{Nil{}, 0, False{}}, unknown, total_fields, nonminimal_pushes}}
    case True{}:
      envelope.finish.parent_gate(parent_outpoint(parent), ct, content, unknown, total_fields, nonminimal_pushes)
def transcript.author.pipe(+t5: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>, delim_prefix: U32) -> Result<&2, &2, InscriptionError, Transcript>:
  match t5:
    case Nil{}:
      transcript.finish(raw, delim_prefix, False{}, 0n, nonminimal, signature, addr_bytes)
    case +p_maybe <> +t6:
      match p_maybe:
        case PushVal{pipe_offset, end, nonminimal2, value}:
          transcript.author.pipe.gate(bytes_eq(value, [124]), pipe_offset, t6, raw, nonminimal, signature, addr_bytes, delim_prefix)
def out_tail.check(+ok: Bool, +hex: +List<U32>, +rest: +List<U32>) -> OutTailScan:
  match ok:
    case False{}:
      OutTailScan{False{}, Nil{}}
    case True{}:
      out_tail.go(rest, 0n, False{}, True{}, Con{58, hex})
def sig_shape.rs(pair: PairBytes, header_ok: Bool, +rebuilt: +List<U32>) -> SigPair:
  match pair:
    case PairBytes{r, s}:
      SigPair{SignatureCheck{header_ok, sig_rs_ok(r, s)}, rebuilt}
def wrap_shape.tag_pair(+pair: PairBytes) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  match pair:
    case PairBytes{tag, rest}:
      wrap_shape.tag(bytes_eq(tag, [66, 73, 69, 49]), rest)
def grant_owner_ok(+s: String) -> Bool:
  grant_recipient_ok(s)
def envelope.finish.content(+content_set: Bool, +content: +List<U32>, +parent_set: Bool, +parent: +List<U32>, +ct: +List<U32>, +unknown: +List<EnvelopeField>, +total_fields: Nat, +nonminimal_pushes: Nat) -> Result<&2, &2, InscriptionError, Envelope>:
  match content_set:
    case False{}:
      Fail{BadEnvelopeContent{}}
    case True{}:
      envelope.finish.parent(parent_set, parent, ct, content, unknown, total_fields, nonminimal_pushes)
def transcript.author.prefix.gate(+ok: Bool, delim_prefix: U32, +t5: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match ok:
    case False{}:
      Fail{BadAuthorPrefix{}}
    case True{}:
      transcript.author.pipe(t5, raw, nonminimal, signature, addr_bytes, delim_prefix)
def out_tail(+r: ColonScan) -> OutTailScan:
  match r:
    case ColonScan{ok, hex, rest}:
      out_tail.check(ok, hex, rest)
def sig_shape.check(+header_ok: Bool, +rest: +List<U32>, +rebuilt: +List<U32>) -> SigPair:
  sig_shape.rs(take_keep(rest, 32n), header_ok, rebuilt)
def wrap_shape.check(+bytes: +List<U32>) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  wrap_shape.tag_pair(take_keep(bytes, 4n))
def envelope.finish.ct_gate(+ok: Bool, +ct: +List<U32>, +content_set: Bool, +content: +List<U32>, +parent_set: Bool, +parent: +List<U32>, +unknown: +List<EnvelopeField>, +total_fields: Nat, +nonminimal_pushes: Nat) -> Result<&2, &2, InscriptionError, Envelope>:
  match ok:
    case False{}:
      Fail{BadContentType{}}
    case True{}:
      envelope.finish.content(content_set, content, parent_set, parent, ct, unknown, total_fields, nonminimal_pushes)
def transcript.author.prefix.parts(+p_aip: PushVal, +t5: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match p_aip:
    case PushVal{aip_offset, end, nonminimal2, value}:
      transcript.author.prefix.gate(bytes_eq(value, aip_prefix()), aip_offset, t5, raw, nonminimal, signature, addr_bytes)
def reveal_outpoint_text(+bs: +List<U32>) -> FlagBytes:
  reveal_outpoint.final(out_tail(out_colon(out_hex(bs))))
def sig_shape.head(hdr: +List<U32>, +rest: +List<U32>) -> SigPair:
  match hdr:
    case +h <> Nil{}:
      sig_shape.check(U32.is_ge(h, 27) && U32.is_le(h, 34), rest, Con{h, rest})
    case _:
      SigPair{SignatureCheck{False{}, False{}}, Nil{}}
def wrap_shape.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  match r:
    case Done{bytes}:
      wrap_shape.check(bytes)
    case Fail{_}:
      Fail{BadWrapEncoding{}}
def envelope.finish.ct(+ct_set: Bool, +ct: +List<U32>, +content_set: Bool, +content: +List<U32>, +parent_set: Bool, +parent: +List<U32>, +unknown: +List<EnvelopeField>, +total_fields: Nat, +nonminimal_pushes: Nat) -> Result<&2, &2, InscriptionError, Envelope>:
  match ct_set:
    case False{}:
      Fail{BadContentType{}}
    case True{}:
      envelope.finish.ct_gate(utf8_ok_nonempty(ct), ct, content_set, content, parent_set, parent, unknown, total_fields, nonminimal_pushes)
def transcript.author.prefix(+t4: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>, +addr_bytes: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match t4:
    case +p_aip <> +t5:
      transcript.author.prefix.parts(p_aip, t5, raw, nonminimal, signature, addr_bytes)
    case Nil{}:
      Fail{BadAuthorPrefix{}}
def reveal_public_check.outpoint.take(+pair: PairBytes, +sid: +List<U32>, +key: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match pair:
    case PairBytes{outpoint_bytes, tail}:
      reveal_public_check.outpoint.validate(reveal_outpoint_text(outpoint_bytes), tail, sid, key)
def grant_outpoint_ok(+s: String) -> Bool:
  grant_outpoint_ok.go(reveal_outpoint_text(string_bytes(s)))
def sig_shape.split(pair: PairBytes) -> SigPair:
  match pair:
    case PairBytes{hdr, rest}:
      sig_shape.head(hdr, rest)
def wrap_shape(+b64: String) -> Result<&2, &2, InscriptionError, Bie1Blob>:
  wrap_shape.go(Common.b64_decode(b64))
def envelope.finish(+r: Res) -> Result<&2, &2, InscriptionError, Envelope>:
  match r:
    case Res{has_content, content, has_ct, ct, has_parent, parent, unknown, total_fields, nonminimal_pushes}:
      envelope.finish.ct(has_ct, ct, has_content, content, has_parent, parent, fields_reverse(unknown), total_fields, nonminimal_pushes)
def transcript.author.address.gate(+pair: FlagBytes, +t4: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match pair:
    case FlagBytes{ok, addr_bytes}:
      match ok:
        case False{}:
          Fail{BadSigningAddress{}}
        case True{}:
          transcript.author.prefix(t4, raw, nonminimal, signature, addr_bytes)
def reveal_public_check.outpoint.nonzero(h: U32, +t: +List<U32>, +sid: +List<U32>, +key: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match h:
    case 0:
      Fail{BadPublicReveal{}}
    case _:
      reveal_public_check.outpoint.take(take_keep(t, U32.to_nat(h)), sid, key)
def sig_shape(+sig: +List<U32>) -> SigPair:
  sig_shape.split(take_keep(sig, 1n))
def grant_check.sig(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantSignature{}}
    case True{}:
      grant_check.wrap(wrap_shape(wrap), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def envelope.resolve(+fields: +List<EnvelopeField>) -> Result<&2, &2, InscriptionError, Envelope>:
  envelope.finish(resolve.go(fields, Nil{}, False{}, Nil{}, False{}, Nil{}, False{}, Nil{}, 0n, 0n))
def transcript.author.address(+t3: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match t3:
    case Nil{}:
      Fail{BadSigningAddress{}}
    case +p_addr <> +t4:
      transcript.author.address.gate(addr_shape(push_bytes(p_addr)), t4, raw, nonminimal, signature)
def reveal_public_check.outpoint.gate(+is_direct: Bool, h: U32, +t: +List<U32>, +sid: +List<U32>, +key: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match is_direct:
    case True{}:
      reveal_public_check.outpoint.nonzero(h, t, sid, key)
    case False{}:
      Fail{BadRevealPush{}}
def envelope.assemble.gate(+reason: Nat, +fields: +List<EnvelopeField>) -> Result<&2, &2, InscriptionError, Envelope>:
  match reason:
    case 0n:
      envelope.resolve(fields_reverse(fields))
    case _:
      Fail{BadEnvelopeOrder{}}
def transcript.author.algorithm.gate(+ok: Bool, +t3: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match ok:
    case False{}:
      Fail{BadAlgorithm{}}
    case True{}:
      transcript.author.address(t3, raw, nonminimal, signature)
def reveal_public_check.outpoint.tag(+h: U32, +t: +List<U32>, +sid: +List<U32>, +key: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  reveal_public_check.outpoint.gate(U32.is_lt(h, 76), h, t, sid, key)
def envelope.assemble(+walk: WalkState) -> Result<&2, &2, InscriptionError, Envelope>:
  match walk:
    case WalkState{reason, total_fields, nonminimal_pushes, fields}:
      envelope.assemble.gate(reason, fields)

# Locating the OP_FALSE OP_IF "ord" triple anywhere before the field list.
# Candidates restart strictly after the current position; a Push instruction
# can never start a triple, so a failed tag candidate loses nothing.
def transcript.author.algorithm(+t2: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat, +signature: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match t2:
    case Nil{}:
      Fail{BadAlgorithm{}}
    case +p_algo <> +t3:
      transcript.author.algorithm.gate(bytes_eq(push_bytes(p_algo), bitcoin_ecdsa()), t3, raw, nonminimal, signature)
def reveal_public_check.outpoint(+rest: +List<U32>, +sid: +List<U32>, +key: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match rest:
    case Nil{}:
      Fail{BadPublicReveal{}}
    case +h <> +t:
      reveal_public_check.outpoint.tag(h, t, sid, key)
def grant_sig_ok.go(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Done{bs}:
      grant_sig_ok.shape(Der.der_parse(bs))
    case Fail{_}:
      False{}
def envelope_check.found(ok: Bool, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, InscriptionError, Envelope>:
  match ok:
    case False{}:
      Fail{NotAnEnvelope{}}
    case True{}:
      envelope.assemble(envelope.walk(rest, envelope_tag(rest), 0n, 0n, Nil{}))
def transcript.author.sig_shape(+chk: SignatureCheck, +signature: +List<U32>, +t2: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match chk:
    case SignatureCheck{header_ok, rs_ok}:
      match header_ok:
        case False{}:
          Fail{BadSignatureHeader{}}
        case True{}:
          match rs_ok:
            case False{}:
              Fail{BadSignatureLowS{}}
            case True{}:
              transcript.author.algorithm(t2, raw, nonminimal, signature)
def reveal_public_check.key.hdr(+pair: FlagBytes, +rest: +List<U32>, +sid: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match pair:
    case FlagBytes{ok, key}:
      match ok:
        case False{}:
          Fail{BadDataKey{}}
        case True{}:
          reveal_public_check.outpoint(rest, sid, key)
def grant_sig_ok(+s: String) -> Bool:
  grant_sig_ok.go(Common.hex_decode(s))
def envelope_check.find(+scan: OrdScan) -> Result<&2, &2, InscriptionError, Envelope>:
  match scan:
    case OrdScan{ok, rest}:
      envelope_check.found(ok, rest)
def transcript.author.sig_check(+chk: SigPair, +t2: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match chk:
    case SigPair{chk, sig_bytes}:
      transcript.author.sig_shape(chk, sig_bytes, t2, raw, nonminimal)
def reveal_public_check.key(+r: Maybe<&2, PairBytes>, +sid: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match r:
    case None{}:
      Fail{BadRevealPush{}}
    case Some{pair}:
      match pair:
        case PairBytes{blob, rest}:
          reveal_public_check.key.hdr(push_of_len(blob), rest, sid)
def grant_check.owner(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadOwnerKey{}}
    case True{}:
      grant_check.sig(grant_sig_ok(sig), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def envelope_check.script(+s: ScriptBin.Script) -> Result<&2, &2, InscriptionError, Envelope>:
  match s:
    case ScriptBin.Script{instructions}:
      envelope_check.find(find_ord(instructions))
def transcript.author.signature(+t1: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match t1:
    case Nil{}:
      Fail{BadSignatureBytes{}}
    case +p_sig <> +t2:
      transcript.author.sig_check(sig_shape(push_bytes(p_sig)), t2, raw, nonminimal)
def reveal_public_check.script_id.hdr(+pair: FlagBytes, +rest: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match pair:
    case FlagBytes{ok, sid}:
      match ok:
        case False{}:
          Fail{BadScriptId{}}
        case True{}:
          reveal_public_check.key(take_pair2(33n, take_keep(rest, 33n)), sid)
def grant_check.commitment(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantHex{}}
    case True{}:
      grant_check.owner(grant_owner_ok(owner), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def envelope_check.parse(+r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, InscriptionError, Envelope>:
  match r:
    case Done{s}:
      envelope_check.script(s)
    case Fail{_}:
      Fail{ScriptParseFailed{}}
def transcript.author.selector(+ok: Bool, +t1: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match ok:
    case False{}:
      Fail{BadSelector{}}
    case True{}:
      transcript.author.signature(t1, raw, nonminimal)
def reveal_public_check.script_id(+r: Maybe<&2, PairBytes>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match r:
    case None{}:
      Fail{BadRevealPush{}}
    case Some{pair}:
      match pair:
        case PairBytes{blob, rest}:
          reveal_public_check.script_id.hdr(push_of_len(blob), rest)
def grant_check.recipient(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadRecipientKey{}}
    case True{}:
      grant_check.commitment(grant_commitment_ok(key_commitment), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def envelope_check(+bs: +List<U32>) -> Result<&2, &2, InscriptionError, Envelope>:
  envelope_check.parse(ScriptBin.parse_script_strict(bs))

# ==============================================================================
# 3. BRC-217 authenticated inscription (AUTHENTICITY)
# ==============================================================================

# Instruction walk: at most one bare OP_RETURN; an OP_FALSE immediately
# before it strands the satoshi; non-push instructions after it reject.
def transcript.check_author(+pushes: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match pushes:
    case Nil{}:
      Fail{BadSectionOrder{}}
    case +p_sel <> +t1:
      transcript.author.selector(bytes_eq(push_bytes(p_sel), [45, 49]), t1, raw, nonminimal)
def reveal_public_check.tag2(+ok: Bool, +rest: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match ok:
    case False{}:
      Fail{BadPublicReveal{}}
    case True{}:
      reveal_public_check.script_id(take_pair2(33n, take_keep(rest, 33n)))
def grant_check.outpoint(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadOutpointText{}}
    case True{}:
      grant_check.recipient(grant_recipient_ok(recipient), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript.check_nonpush(+non_push_after: Bool, +pushes: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match non_push_after:
    case True{}:
      Fail{BadSectionOrder{}}
    case False{}:
      transcript.check_author(pushes, raw, nonminimal)
def reveal_public_check.tag(+r: Maybe<&2, PairBytes>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match r:
    case None{}:
      Fail{BadPublicReveal{}}
    case Some{pair}:
      match pair:
        case PairBytes{tag, rest}:
          reveal_public_check.tag2(bytes_eq(tag, [6, 84, 75, 79, 82, 86, 49]), rest)
def grant_check.script_id(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantHex{}}
    case True{}:
      grant_check.outpoint(grant_outpoint_ok(outpoint), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript.check_return(opreturns: Nat, +non_push_after: Bool, +pushes: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match opreturns:
    case 0n:
      Fail{MissingReturn{}}
    case 1n:
      transcript.check_nonpush(non_push_after, pushes, raw, nonminimal)
    case _:
      Fail{StrandedReturn{}}
def reveal_public_check.hdr2(+ok: Bool, +rest: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match ok:
    case False{}:
      Fail{BadPublicReveal{}}
    case True{}:
      reveal_public_check.tag(take_pair2(7n, take_keep(rest, 7n)))
def grant_check.ts(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantTimestamp{}}
    case True{}:
      grant_check.script_id(grant_script_id_ok(script_id), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript.check(+stranded: Bool, +non_push_after: Bool, opreturns: Nat, +pushes: +List<PushVal>, +raw: +List<U32>, +nonminimal: Nat) -> Result<&2, &2, InscriptionError, Transcript>:
  match stranded:
    case True{}:
      Fail{StrandedReturn{}}
    case False{}:
      transcript.check_return(opreturns, non_push_after, pushes, raw, nonminimal)
def reveal_public_check.hdr(+r: Maybe<&2, PairBytes>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  match r:
    case None{}:
      Fail{BadPublicReveal{}}
    case Some{pair}:
      match pair:
        case PairBytes{hdr, rest}:
          reveal_public_check.hdr2(bytes_eq(hdr, [0, 106]), rest)
def grant_check.version(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantVersion{}}
    case True{}:
      grant_check.ts(grant_ts_ok(ts), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript.tail(+scan: TailScan, +raw: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match scan:
    case TailScan{opreturns, stranded, non_push_after, nonminimal, pushes}:
      transcript.check(stranded, non_push_after, opreturns, pushes, raw, nonminimal)
def reveal_public_check(+bs: +List<U32>) -> Result<&2, &2, InscriptionError, PublicReveal>:
  reveal_public_check.hdr(take_pair2(2n, take_keep(bs, 2n)))
def grant_check.magic(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantMagic{}}
    case True{}:
      grant_check.version(grant_version(v), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript.script(+s: ScriptBin.Script, +raw: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match s:
    case ScriptBin.Script{instructions}:
      transcript.tail(transcript.scan(instructions, 255, 0n, False{}, False{}, 0n, Nil{}), raw)
def grant_check.bounded(+ok: Bool, +magic: String, +v: U32, +key_commitment: String, +outpoint: String, +owner: String, +recipient: String, +script_id: String, +ts: String, +sig: String, +wrap: String) -> Result<&2, &2, InscriptionError, Grant>:
  match ok:
    case False{}:
      Fail{BadGrantLength{}}
    case True{}:
      grant_check.magic(grant_magic(magic), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript_check.parse(+r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, +bs: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  match r:
    case Done{s}:
      transcript.script(s, bs)
    case Fail{_}:
      Fail{ScriptParseFailed{}}

# ==============================================================================
# 4. BRC-370 sealed reveal (KEY RELEASE)
# ==============================================================================

# ---- outpoint text: ^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$
def grant_check(+g: Grant) -> Result<&2, &2, InscriptionError, Grant>:
  match g:
    case Grant{magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap}:
      grant_check.bounded(grant_bounded(magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap), magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap)
def transcript_check(+bs: +List<U32>) -> Result<&2, &2, InscriptionError, Transcript>:
  transcript_check.parse(ScriptBin.parse_script_strict(bs), bs)

# BRC-217 uses the compact BSM encoding. The curve point R is recovered from
# x = r + (recovery_id >> 1)*n and the parity bit in the compact header.
type VerifiedAuthor is Data:
  VerifiedAuthor{signing_address: +List<U32>, public_key: +List<U32>, signed_digest: +List<U32>}

def recovery_x.finish(ok: Bool, x: Scalar.Scalar256) -> Result<&2, &2, InscriptionError, +List<U32>>:
  match ok:
    case False{}:
      Fail{SignatureRecoveryFailed{}}
    case True{}:
      Done{Scalar.scalar_to_be_bytes(x)}

def recovery_x.checked(sum: U32 & Scalar.Scalar256) -> Result<&2, &2, InscriptionError, +List<U32>>:
  match sum:
    case (carry, x):
      recovery_x.finish(U32.is_eq(carry, 0), x)

def recovery_x(high: Bool, r: Scalar.Scalar256) -> Result<&2, &2, InscriptionError, +List<U32>>:
  match high:
    case False{}:
      Done{Scalar.scalar_to_be_bytes(r)}
    case True{}:
      recovery_x.checked(Inverse.add256s_raw(r, Scalar.n256()))

def recovery_point.decode(x: Result<&2, &2, InscriptionError, +List<U32>>, +prefix: U32) -> Result<&2, &2, Sec.SecError, Sec.SecPubKey>:
  match x:
    case Done{bytes}:
      Sec.decode_sec_pubkey(prefix <> bytes)
    case Fail{_}:
      Fail{Sec.OffCurve{}}

def serialize_author_key(compressed: Bool, +x: Fe.Fe256, +y: Fe.Fe256) -> +List<U32>:
  match compressed:
    case True{}:
      Sec.encode_sec_pubkey(x, y)
    case False{}:
      Sec.encode_sec_uncompressed_pubkey(x, y)

def normalize_recovered(result: Result<&2, &2, Inverse.InverseError, Curve.Point>, compressed: Bool) -> Result<&2, &2, InscriptionError, +List<U32>>:
  match result:
    case Done{Curve.Jacobian{x, y, z}}:
      Done{serialize_author_key(compressed, x, y)}
    case _:
      Fail{SignatureRecoveryFailed{}}

def recover_author_key.inverse(inv: Result<&2, &2, Inverse.InverseError, Scalar.Scalar256>, compressed: Bool, +s: Scalar.Scalar256, +z: Scalar.Scalar256, pt: Curve.Point) -> Result<&2, &2, InscriptionError, +List<U32>>:
  match inv:
    case Fail{_}:
      Fail{SignatureRecoveryFailed{}}
    case Done{+r_inverse}:
      a b = Scalar.mul256s(Scalar.sub256s(Scalar.zero256(), z), r_inverse) Scalar.mul256s(s, r_inverse)
      normalize_recovered(Curve.affine_normalize(Ecdsa.point_step(a, b, pt)), compressed)

def recover_author_key.point(parsed: Result<&2, &2, Sec.SecError, Sec.SecPubKey>, compressed: Bool, r: Scalar.Scalar256, s: Scalar.Scalar256, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, +List<U32>>:
  match parsed:
    case Fail{_}:
      Fail{SignatureRecoveryFailed{}}
    case Done{Sec.SecPubKey{x, y}}:
      recover_author_key.inverse(Inverse.inverse_n256(r), compressed, s, Scalar.digest_to_scalar(digest), Ecdsa.pub_point(x, y))

def recover_author_key(+flags: U32, +r: Scalar.Scalar256, s: Scalar.Scalar256, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, +List<U32>>:
  +compressed = U32.is_ge(flags, 4)
  +high = U32.is_eq(U32.and(flags, 2), 2)
  +prefix = U32.add(2, U32.and(flags, 1))
  recover_author_key.point(recovery_point.decode(recovery_x(high, r), prefix), compressed, r, s, digest)

# P2PKH uses a zero version byte. Each leading zero in the byte payload
# contributes a leading '1', including any leading zeros in HASH160.
def leading_zero(+bytes: +List<U32>) -> Bool:
  match bytes:
    case h <> _:
      U32.is_eq(h, 0)
    case Nil{}:
      False{}

def b58_radix_carry.high(more: Bool, low: U32, high: U32) -> +List<U32>:
  match more:
    case True{}:
      [low, high]
    case False{}:
      [low]

def b58_radix_carry(done: Bool, +radix: U32, +carry: U32) -> +List<U32>:
  match done:
    case True{}:
      Nil{}
    case False{}:
      +high = U32.div(carry, radix)
      b58_radix_carry.high(U32.is_lt(0, high), U32.mod(carry, radix), high)

def b58_radix_step(digits: +List<U32>, +from: U32, +to: U32, +carry: U32) -> +List<U32>:
  match digits:
    case Nil{}:
      b58_radix_carry(U32.is_eq(carry, 0), to, carry)
    case digit <> tail:
      +sum = U32.add(U32.mul(digit, from), carry)
      Con{U32.mod(sum, to), b58_radix_step(tail, from, to, U32.div(sum, to))}

def b58_alphabet() -> String:
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58_char(chars: String, index: Nat) -> Char:
  match chars:
    case SNil{}:
      Chr{49}
    case SCon{h, t}:
      match index:
        case 0n:
          h
        case 1n+n:
          b58_char(t, n)

def b58_encode_text(digits: +List<U32>, acc: String) -> String:
  match digits:
    case Nil{}:
      acc
    case digit <> tail:
      b58_encode_text(tail, SCon{b58_char(b58_alphabet(), U32.to_nat(digit)), acc})

def b58_encode_digits(bytes: +List<U32>, digits: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      b58_encode_text(digits, SNil{})
    case byte <> tail:
      b58_encode_digits(tail, b58_radix_step(digits, 256, 58, byte))

def base58_author.leading(+bytes: +List<U32>, +head_zero: Bool) -> String:
  match bytes head_zero:
    case h <> t True{}:
      "1" ++ base58_author.leading(t, leading_zero(t))
    case _ _:
      b58_encode_digits(bytes, Nil{})

def author_address.payload(+payload: +List<U32>) -> +List<U32>:
  string_bytes(base58_author.leading(List.append(&2, U32, payload, take_bytes(Hash.hash256(payload), 4n)), True{}))

def author_address(+key: +List<U32>) -> +List<U32>:
  author_address.payload(0 <> Hash.hash160(key))

def verify_author.address(matches: Bool, +address: +List<U32>, +key: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match matches:
    case False{}:
      Fail{SigningAddressMismatch{}}
    case True{}:
      Done{VerifiedAuthor{address, key, digest}}

def verify_author.signature(verified: Result<&2, &2, Ecdsa.EcdsaLimbError, Bool>, +address: +List<U32>, +key: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match verified:
    case Done{True{}}:
      verify_author.address(bytes_eq(author_address(key), address), address, key, digest)
    case _:
      Fail{SignatureVerificationFailed{}}

def verify_author.key(recovered: Result<&2, &2, InscriptionError, +List<U32>>, +r: Scalar.Scalar256, +s: Scalar.Scalar256, +address: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match recovered:
    case Fail{e}:
      Fail{e}
    case Done{+key}:
      verify_author.signature(Ecdsa.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), key, True{}), address, key, digest)

def verify_author.low_s(high_s: Bool, flags: U32, +r: Scalar.Scalar256, +s: Scalar.Scalar256, +address: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match high_s:
    case True{}:
      Fail{BadSignatureLowS{}}
    case False{}:
      verify_author.key(recover_author_key(flags, r, s, digest), r, s, address, digest)

def verify_author.scalars(r: Maybe<Scalar.Scalar256>, s: Maybe<Scalar.Scalar256>, flags: U32, +address: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match r s:
    case Some{rk} Some{+sk}:
      verify_author.low_s(Ecdsa.low_s_violation(sk), flags, rk, sk, address, digest)
    case _ _:
      Fail{BadSignatureLowS{}}

def verify_author.compact(parts: PairBytes, +flags: U32, +address: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match parts:
    case PairBytes{r, s}:
      verify_author.scalars(Scalar.secret_from_bytes(r), Scalar.secret_from_bytes(s), flags, address, digest)

def verify_author.header(header_ok: Bool, +header: U32, +bytes: +List<U32>, +address: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match header_ok:
    case False{}:
      Fail{BadSignatureHeader{}}
    case True{}:
      verify_author.compact(take_keep(bytes, 32n), U32.sub(header, 27), address, digest)

def verify_author.bytes(+signature: +List<U32>, +address: +List<U32>, +digest: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match signature:
    case Nil{}:
      Fail{BadSignatureBytes{}}
    case +header <> tail:
      verify_author.header(U32.is_ge(header, 27) && U32.is_le(header, 34), header, tail, address, digest)

def map_pairs_ok(+rest: +List<ScriptBin.Instruction>) -> Bool:
  match rest:
    case Nil{}:
      True{}
    case ScriptBin.Push{e1, b1, o1, n1} <> ScriptBin.Push{e2, b2, o2, n2} <> tail:
      map_pairs_ok(tail)
    case _:
      False{}

def authenticated_metadata_ok(+has_pipe: Bool, +rest: +List<ScriptBin.Instruction>) -> Bool:
  match rest:
    case Nil{}:
      True{}
    case ScriptBin.Push{e1, id, o1, n1} <> ScriptBin.Push{e2, command, o2, n2} <> tail:
      (has_pipe && bytes_eq(id, string_bytes("1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5")) && bytes_eq(command, [83, 69, 84]) && map_pairs_ok(tail))
    case _:
      False{}

def signed_return_layout(+instructions: +List<ScriptBin.Instruction>, +depth: Nat, +has_pipe: Bool) -> Bool:
  match instructions:
    case Nil{}:
      False{}
    case ScriptBin.ObjectCode{opcode, offset, disabled} <> rest:
      match opcode:
        case 99:
          signed_return_layout(rest, Nat.add(depth, 1n), has_pipe)
        case 100:
          signed_return_layout(rest, Nat.add(depth, 1n), has_pipe)
        case 104:
          signed_return_layout(rest, Nat.sub(depth, 1n), has_pipe)
        case 106:
          (Nat.is_eq(depth, 0n) && authenticated_metadata_ok(has_pipe, rest))
        case _:
          signed_return_layout(rest, depth, has_pipe)
    case _ <> rest:
      signed_return_layout(rest, depth, has_pipe)

def valid_signed_layout(parsed: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, has_pipe: Bool) -> Bool:
  match parsed:
    case Fail{_}:
      False{}
    case Done{ScriptBin.Script{instructions}}:
      signed_return_layout(instructions, 0n, has_pipe)

def verify_author.layout(ok: Bool, +signed_range: +List<U32>, +address: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match ok:
    case False{}:
      Fail{BadSectionOrder{}}
    case True{}:
      verify_author.bytes(signature, address, signed_message_hash(signed_range))

def verify_author.transcript(parsed: Result<&2, &2, InscriptionError, Transcript>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match parsed:
    case Fail{e}:
      Fail{e}
    case Done{Transcript{+signed_range, address, signature, has_pipe, metadata_pushes, nonminimal_pushes}}:
      verify_author.layout(valid_signed_layout(ScriptBin.parse_script_strict(signed_range), has_pipe), signed_range, address, signature)

def verify_author.envelope(parsed: Result<&2, &2, InscriptionError, Envelope>, +script: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  match parsed:
    case Fail{e}:
      Fail{e}
    case Done{envelope}:
      verify_author.transcript(transcript_check(script))

# Authenticates raw script bytes. The transaction boundary separately checks
# output amount, outpoint identity and any parent spend.
def verify_author(+script: +List<U32>) -> Result<&2, &2, InscriptionError, VerifiedAuthor>:
  verify_author.envelope(envelope_check(script), script)
