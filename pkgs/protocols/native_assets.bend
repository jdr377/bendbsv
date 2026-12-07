import Base
import ../primitives/u64.bend as U64
import ./common.bend as Common
import ../primitives/hash.bend as Hash
import ../script/binary.bend as ScriptBin

# ==============================================================================
# Native asset records: identifiers, amounts, compact encoding,
# versioned short-proof and countersignature fields (bsv-plan-cat-native-assets)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/tokens/0251.md (BRC-251 Bitcoin Native Tokens)
#   ReferenceRepos/BRCs/tokens/0252.md (BRC-252 Short Proofs)
#   ReferenceRepos/BRCs/tokens/0253.md (BRC-253 Issuer-Permissioned Tokens)
#   ReferenceRepos/BRCs/tokens/0255.md (BRC-255 BNT Compact Format)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction (interop evidence only)
#
# WHAT THIS MODULE IS - five DISTINCT boundaries:
#   1. IDENTIFIERS (BRC-251/255 Terms) - the asset id: HASH160(deploy txid ||
#      deploy output index), 20 bytes, written as 40 lowercase hex characters.
#      Derivation is checked here (ripemd160(sha256), both pure); the
#      display/CI boundary is the 40-char lowercase hex string.
#   2. AMOUNTS (BRC-255 §1) - minimally encoded non-negative little-endian
#      script numbers; the deploy's `supply` is a positive script number;
#      amounts and issuance tallies travel as checked two-word U64 and
#      conservation sums in an exact 128-bit domain.
#   3. COMPACT ENCODING (BRC-255 §1) - the output forms:
#        deploy:    <marker>             <supply> <payload> OP_2DROP OP_DROP <clause>
#        held:      <marker+asset id>     <amount> OP_2DROP <clause>
#        authority: <marker+asset id>     OP_0     OP_2DROP <clause>
#        capped:    <marker+asset id>     OP_0 <units issued> <members issued> OP_2DROP OP_2DROP <clause>
#      marker `bnt` (62 6e 74) for BRC-255, `ipt` (69 70 74) for BRC-253; a
#      held or authority push is exactly 23 bytes; a deploy's is exactly 3;
#      every first push is a direct push. The clause of a BNT output is
#      exactly `<holder key> OP_CHECKSIG` with a 33-byte compressed SEC key;
#      an IPT clause is one of the three BRC-253 §2 countersign shapes.
#   4. VERSIONED SHORT-PROOF FIELDS (BRC-252 §4) - the claim blob (`txid ||
#      count u16 LE || assets ascending by id`), the `bnt-step-1` envelope
#      (`u16 LE public-values length || public values || proof bytes`), and
#      the BRC-255 §6 proof package (`v` is exactly 1; subject is 32 bytes;
#      `txs` is nonempty hex and txs[0] == subject; `deploys` is hex, may be
#      empty).
#   5. COUNTERSIGNATURE FIELDS (BRC-253 §2) - the countersign clause shapes:
#      one issuer key, a shared m-of-n issuer set (1..5, 2m > n, keys in
#      deploy order, no duplicates), and either release branch (HASH160 of
#      a release secret, or a k-of-j release key set with 1..5, no release
#      key being an issuer key). The holder signs with sighash 0xC1 (0xC3
#      for a sale); the issuer signs with 0x41. Signature verification is
#      never performed here.
#
# WHAT THIS MODULE IS NOT
#   * No signature verification of any kind (issuer, holder, release).
#   * No DAG-CBOR payload decoding (the deploy payload is opaque bytes).
#   * No Extended Format transaction decoding (BRC-30 = dependency).
#   * No SP1/Groth16 step-proof verification (BRC-252; the proof type is
#     named, the verification is a PORT).
#   * No walk, no conservation across a transaction, no supply policy
#     enforcement, no mint rules - those are the transaction layer's cut.
#   * No issuer-key derivation (BRC-42 [2, "bnt issuer"] is the crypto port).
#
# EFFECTS: every externally performed operation is an explicit typed port
# whose availability this module reports as Unavailable{}.
#
# NUMERIC CONTRACT: byte counts travel as Nat; amounts travel as checked
# two-word U64; asset ids and hashes travel as byte lists; vout and output
# index travel as raw single bytes for the id preimage; the claim's u16
# counts travel as U32/Nat at the boundary.
# ==============================================================================

type NativeAssetError is Data:
  # ---- identifiers (BRC-251/255 Terms) ----
  BadAssetId{}           # not 20 bytes, or not 40 lowercase hex characters
  BadIndex{}             # deploy output index > 255
  # ---- amounts (BRC-255 §1) ----
  BadAmount{}            # not a minimally encoded non-negative script number, or zero where positive is required
  # ---- compact encoding (BRC-255 §1) ----
  BadMarker{}            # first push not a 3-byte bnt/ipt marker or a 23-byte marker+id direct push
  Bad2Drop{}             # OP_2DROP missing after the slots
  DropMismatch{}         # capped form missing the second OP_2DROP
  BadHolderKey{}         # clause not exactly <33-byte compressed SEC> OP_CHECKSIG
  BadCountersign{}       # IPT countersign clause shape invalid
  BadIssuerSet{}         # shared set: m,n out of 1..5, 2m <= n, duplicate keys
  BadReleaseSet{}        # key-set release: k,j out of 1..5, release key is an issuer key
  ScriptParseFailed{}    # the script did not parse
  # ---- versioned short-proof fields (BRC-252) ----
  BadStepClaim{}         # claim shape invalid (txid, count, order, flags, max/size)
  BadStepEnvelope{}      # bnt-step-1 envelope: truncated or public-values length mismatch
  BadProofPackage{}      # v != 1, subject not 32 bytes, txs empty or not hex, txs[0] != subject, deploys not hex
  # ---- effects ----
  MissingDependency{}

type Class is Data:
  Bnt{}
  Ipt{}

type TokenAmount is Data:
  TokenAmount{value: U64.U64}

type AssetId is Data:
  AssetId{bytes: +List<U32>}

type AssetOutput is Data:
  Deploy{class: Class, supply: TokenAmount, payload: Maybe<&2, +List<U32>>}
  Held{class: Class, id: AssetId, amount: TokenAmount}
  Authority{class: Class, id: AssetId}
  CappedAuthority{class: Class, id: AssetId, units_issued: TokenAmount, members_issued: TokenAmount}

type ClaimAsset is Data:
  ClaimAsset{id: AssetId, flags: U32, is_item: Bool, is_auth: Bool, max: Maybe<&2, U64.U64>, size: Maybe<&2, U64.U64>}

type StepClaim is Data:
  StepClaim{txid: +List<U32>, assets: +List<ClaimAsset>}

type StepProof is Data:
  StepProof{public_values: +List<U32>, proof: +List<U32>}

type ProofPackage is Data:
  ProofPackage{v: Nat, subject: +List<U32>, txs: +List<String>, deploys: +List<String>}

type PairBytes is Data:
  PairBytes{first: +List<U32>, rest: +List<U32>}

type Sum128 is Data:
  Sum128{lo: U64.U64, hi: U64.U64, over: Bool}


# ==============================================================================
# Small helpers (callees first)


# ==============================================================================



def bool_to_u32(+b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def is_digit(+x: U32) -> Bool:
  U32.is_ge(x, 48) && U32.is_le(x, 57)

def is_lower_hex(+x: U32) -> Bool:
  (U32.is_ge(x, 48) && U32.is_le(x, 57)) || (U32.is_ge(x, 97) && U32.is_le(x, 102))

def list_len(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case +_ <> t:
      list_len(t, (acc + 1n : Nat))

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

def cmp_bytes.byte(+lt: Bool, +eq: Bool) -> Cmp:
  match lt:
    case True{}:
      LT{}
    case False{}:
      match eq:
        case True{}:
          EQ{}
        case False{}:
          GT{}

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

def last_byte(+xs: +List<U32>) -> U32:
  match xs:
    case +h <> Nil{}:
      h
    case +_ <> t:
      last_byte(t)
    case Nil{}:
      0

def pred(n: Nat) -> Nat:
  match n:
    case 1n+p:
      p
    case 0n:
      0n

def is_msb_set(x: U32) -> Bool:
  U32.is_ge(x, 128)

def pad8.zeros(+n: Nat) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      Con{0, pad8.zeros(p)}

def le16_nat.go(+bs: +List<U32>, acc: Nat, +mul: Nat) -> Nat:
  match bs:
    case Nil{}:
      acc
    case +h <> t:
      le16_nat.go(t, Nat.add(acc, Nat.mul(mul, U32.to_nat(h))), Nat.mul(mul, 256n))

def le16_nat(+bs: +List<U32>, +len: Nat) -> Nat:
  le16_nat.go(bs, 0n, 1n)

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

def hex_nibble.gate(+small: Bool, +n: U32) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      (1n + string_len(t) : Nat)

def all_digits(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      all_digits(t) && is_digit(h)

def all_lower_hex(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      all_lower_hex(t) && is_lower_hex(h)

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def cmp_bytes.go(+a: +List<U32>, +b: +List<U32>, +acc: Cmp) -> Cmp:
  match a b:
    case Nil{} Nil{}:
      acc
    case Nil{} _:
      LT{}
    case _ Nil{}:
      GT{}
    case +x <> xt +y <> yt:
      match acc:
        case EQ{}:
          cmp_bytes.go(xt, yt, cmp_bytes.byte(U32.is_lt(x, y), U32.is_eq(x, y)))
        case _:
          acc

def take_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  take_bytes.go(xs, n, Nil{})

def take_keep(+xs: +List<U32>, n: Nat) -> PairBytes:
  take_keep.go(xs, n, Nil{})

def pad8(+bs: +List<U32>) -> +List<U32>:
  List.append(&2, U32, bs, pad8.zeros(Nat.sub(8n, list_len(bs, 0n))))

def hex_nibble(+n: U32) -> Char:
  hex_nibble.gate(U32.is_lt(n, 10), n)

def string_bounded(+s: String, n: Nat) -> Bool:
  Nat.is_le(string_len(s), n)

def cmp_bytes(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  cmp_bytes.go(a, b, EQ{})

def prev_byte(+bs: +List<U32>, n: Nat) -> U32:
  match n:
    case 0n:
      0
    case 1n:
      0
    case _:
      last_byte(take_bytes(bs, (pred(n) : Nat)))

def hex_of_byte(+b: U32) -> String:
  SCon{hex_nibble(U32.shrn(b, 4n)), SCon{hex_nibble(U32.mod(b, 16)), SNil{}}}

def hex_of_bytes(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +h <> t:
      hex_of_bytes(t, acc ++ hex_of_byte(h))


# ==============================================================================
# Amounts: minimally encoded non-negative little-endian script numbers


# ==============================================================================



def script_num.from_le_gate(r: Maybe<&1, U64.U64>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match r:
    case Some{v}:
      Done{v}
    case None{}:
      Fail{BadAmount{}}

def is_small_one_to_sixteen(+op: U32) -> Bool:
  U32.is_ge(op, 81) && U32.is_le(op, 96)

def amount_small.gate(+zero: Bool, +small: Bool, op: U32) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match zero:
    case True{}:
      Done{U64.U64{0, 0}}
    case False{}:
      match small:
        case True{}:
          Done{U64.U64{U32.sub(op, 80), 0}}
        case False{}:
          Fail{BadAmount{}}

def amount_small_positive.gate(+small: Bool, op: U32) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match small:
    case True{}:
      Done{U64.U64{U32.sub(op, 80), 0}}
    case False{}:
      Fail{BadAmount{}}

def amount_push_positive.check(+zero: Bool, +v: U64.U64) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match zero:
    case True{}:
      Fail{BadAmount{}}
    case False{}:
      Done{v}

def script_num.from_le(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  script_num.from_le_gate(U64.from_le_bytes(pad8(bs)))

def script_num.check9.gate(+sign_ok: Bool, +body_msb: Bool, +body: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match sign_ok:
    case False{}:
      Fail{BadAmount{}}
    case True{}:
      match body_msb:
        case True{}:
          script_num.from_le_gate(U64.from_le_bytes(body))
        case False{}:
          Fail{BadAmount{}}   # redundant sign byte: non-minimal

def amount_small(+op: U32) -> Result<&2, &2, NativeAssetError, U64.U64>:
  amount_small.gate(U32.is_eq(op, 0), is_small_one_to_sixteen(op), op)

def amount_small_positive(+op: U32) -> Result<&2, &2, NativeAssetError, U64.U64>:
  amount_small_positive.gate(is_small_one_to_sixteen(op), op)

def amount_push_positive.gate(+r: Result<&2, &2, NativeAssetError, U64.U64>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match r:
    case Done{v}:
      amount_push_positive.check(U64.is_zero(v), v)
    case Fail{e}:
      Fail{e}

def script_num.check4(+prev_msb: Bool, +bs: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match prev_msb:
    case False{}:
      Fail{BadAmount{}}   # redundant 0x00 sign byte: non-minimal
    case True{}:
      script_num.from_le(bs)

def script_num.check9.take(+pair: PairBytes, +bs: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match pair:
    case PairBytes{body, sign}:
      script_num.check9.gate(bytes_eq(sign, [0]), is_msb_set(last_byte(body)), body)

def script_num.check3(+zero_tail: Bool, +bs: +List<U32>, n: Nat) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match zero_tail:
    case True{}:
      script_num.check4(is_msb_set(prev_byte(bs, n)), bs)
    case False{}:
      script_num.from_le(bs)

def script_num.check9(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  script_num.check9.take(take_keep(bs, 8n), bs)

def script_num.check2(+neg: Bool, +bs: +List<U32>, n: Nat) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match neg:
    case True{}:
      Fail{BadAmount{}}
    case False{}:
      script_num.check3(U32.is_eq(last_byte(bs), 0), bs, n)

def script_num.check(+bs: +List<U32>, n: Nat) -> Result<&2, &2, NativeAssetError, U64.U64>:
  script_num.check2(is_msb_set(last_byte(bs)), bs, n)

def script_num.len(+n: Nat, +bs: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match n:
    case 0n:
      Fail{BadAmount{}}   # zero is OP_0, not a zero-length push
    case 1n:
      script_num.check(bs, 1n)
    case 2n:
      script_num.check(bs, 2n)
    case 3n:
      script_num.check(bs, 3n)
    case 4n:
      script_num.check(bs, 4n)
    case 5n:
      script_num.check(bs, 5n)
    case 6n:
      script_num.check(bs, 6n)
    case 7n:
      script_num.check(bs, 7n)
    case 8n:
      script_num.check(bs, 8n)
    case 9n:
      script_num.check9(bs)
    case _:
      Fail{BadAmount{}}

def script_num(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  script_num.len(list_len(bs, 0n), bs)

def amount_push(+nonminimal: Bool, +data: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match nonminimal:
    case True{}:
      Fail{BadAmount{}}   # the amount is minimally encoded; PUSHDATA-over-75 is non-minimal
    case False{}:
      script_num(data)

def amount_push_positive(+nonminimal: Bool, +data: +List<U32>) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match nonminimal:
    case True{}:
      Fail{BadAmount{}}
    case False{}:
      amount_push_positive.gate(script_num(data))

def amount_slot(+inst: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      amount_small(opcode)
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      amount_push(nonminimal, data)
    case _:
      Fail{BadAmount{}}

def amount_slot_positive(+inst: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, U64.U64>:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      amount_small_positive(opcode)
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      amount_push_positive(nonminimal, data)
    case _:
      Fail{BadAmount{}}


# ==============================================================================
# Identifiers: asset id derivation, byte and hex forms


# ==============================================================================



type Marked is Data:
  Marked{class: Class, id: AssetId}




# ==============================================================================
# Compact encoding: marker, asset-id push, slots


# ==============================================================================



def asset_id_derive.idx(+ok: Bool, +txid: +List<U32>, +index: U32) -> Result<&2, &2, NativeAssetError, AssetId>:
  match ok:
    case False{}:
      Fail{BadIndex{}}
    case True{}:
      Done{AssetId{Hash.ripemd160(Hash.sha256(List.append(&2, U32, txid, [index])))}}

def asset_id_from_hex.len(+ok: Bool, +bs: +List<U32>) -> Result<&2, &2, NativeAssetError, AssetId>:
  match ok:
    case False{}:
      Fail{BadAssetId{}}
    case True{}:
      Done{AssetId{bs}}

def asset_id_hex(+id: AssetId) -> String:
  match id:
    case AssetId{bs}:
      hex_of_bytes(bs, SNil{})

def asset_id_check_bytes.len(+ok: Bool, +bs: +List<U32>) -> Result<&2, &2, NativeAssetError, AssetId>:
  match ok:
    case False{}:
      Fail{BadAssetId{}}
    case True{}:
      Done{AssetId{bs}}

def class_of_bytes.gate(+is_bnt: Bool, +is_ipt: Bool, +m: +List<U32>) -> Maybe<&2, Class>:
  match is_bnt:
    case True{}:
      Some{Bnt{}}
    case False{}:
      match is_ipt:
        case True{}:
          Some{Ipt{}}
        case False{}:
          None{}

def marked_check.class(+class: Maybe<&2, Class>, +id_bytes: +List<U32>) -> Result<&2, &2, NativeAssetError, Marked>:
  match class:
    case Some{c}:
      Done{Marked{c, AssetId{id_bytes}}}
    case None{}:
      Fail{BadMarker{}}

def is_op_2drop(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 109)
    case _:
      False{}

def is_op_drop(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 117)
    case _:
      False{}

def is_op_equal(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 135)
    case _:
      False{}

def is_op_hash160(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 169)
    case _:
      False{}

def is_op_checksig(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 172)
    case _:
      False{}

def is_op_checksigverify(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 173)
    case _:
      False{}

def is_op_checkmultisig(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 174)
    case _:
      False{}

def is_op_if(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 99)
    case _:
      False{}

def is_op_else(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 103)
    case _:
      False{}

def is_op_endif(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      U32.is_eq(opcode, 104)
    case _:
      False{}

def asset_id_derive.len(+ok: Bool, +txid: +List<U32>, +index: U32) -> Result<&2, &2, NativeAssetError, AssetId>:
  match ok:
    case False{}:
      Fail{BadAssetId{}}
    case True{}:
      asset_id_derive.idx(U32.is_le(index, 255), txid, index)

def asset_id_from_hex.decode(+r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, NativeAssetError, AssetId>:
  match r:
    case Done{bs}:
      asset_id_from_hex.len(Nat.is_eq(list_len(bs, 0n), 20n), bs)
    case Fail{_}:
      Fail{BadAssetId{}}

def asset_id_check_bytes(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, AssetId>:
  asset_id_check_bytes.len(Nat.is_eq(list_len(bs, 0n), 20n), bs)

def class_of_bytes(+m: +List<U32>) -> Maybe<&2, Class>:
  class_of_bytes.gate(bytes_eq(m, [98, 110, 116]), bytes_eq(m, [105, 112, 116]), m)

def asset_id_derive(+txid: +List<U32>, +index: U32) -> Result<&2, &2, NativeAssetError, AssetId>:
  asset_id_derive.len(Nat.is_eq(list_len(txid, 0n), 32n), txid, index)

def asset_id_from_hex.bounded(+ok: Bool, +s: String) -> Result<&2, &2, NativeAssetError, AssetId>:
  match ok:
    case False{}:
      Fail{BadAssetId{}}
    case True{}:
      asset_id_from_hex.decode(Common.hex_decode(s))

def marker_of_push.len(+ok: Bool, +data: +List<U32>) -> Maybe<&2, Class>:
  match ok:
    case False{}:
      None{}
    case True{}:
      class_of_bytes(data)

def marked_check.split(+pair: PairBytes) -> Result<&2, &2, NativeAssetError, Marked>:
  match pair:
    case PairBytes{m, id_bytes}:
      marked_check.class(class_of_bytes(m), id_bytes)

def asset_id_from_hex(+s: String) -> Result<&2, &2, NativeAssetError, AssetId>:
  asset_id_from_hex.bounded(Nat.is_eq(string_len(s), 40n), s)

def marker_of_push(+data: +List<U32>) -> Maybe<&2, Class>:
  marker_of_push.len(Nat.is_eq(list_len(data, 0n), 3n), data)

def marked_check.len(+ok: Bool, +data: +List<U32>) -> Result<&2, &2, NativeAssetError, Marked>:
  match ok:
    case False{}:
      Fail{BadMarker{}}
    case True{}:
      marked_check.split(take_keep(data, 3n))

def marked_check(+data: +List<U32>) -> Result<&2, &2, NativeAssetError, Marked>:
  marked_check.len(Nat.is_eq(list_len(data, 0n), 23n), data)


# ==============================================================================
# SEC shape: 33-byte compressed secp256k1 public key (02/03 prefix + 32 bytes)


# ==============================================================================



# ==============================================================================
# Payload slot: any single push may carry the (opaque) deploy payload


# ==============================================================================



# ==============================================================================
# Prefix walk: marker, slots, drops, then the clause tail


# ==============================================================================



type WalkOut is Data:
  WalkOut{class: Class, id: Maybe<&2, AssetId>, supply: Maybe<&2, TokenAmount>, amount: Maybe<&2, TokenAmount>, units_issued: Maybe<&2, TokenAmount>, members_issued: Maybe<&2, TokenAmount>, payload: Maybe<&2, +List<U32>>, clause: +List<ScriptBin.Instruction>}



def sec_prefix_ok(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> t:
      U32.is_eq(h, 2) || U32.is_eq(h, 3)

def is_push_any(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      True{}
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      True{}
    case _:
      False{}

def payload_bytes(+inst: ScriptBin.Instruction) -> +List<U32>:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      [opcode]
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      data
    case _:
      []

def walk_deploy.drop2.gate(+ok: Bool, +rest: +List<ScriptBin.Instruction>, +c: Class, +supply: TokenAmount, +payload: Maybe<&2, +List<U32>>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match ok:
    case False{}:
      Fail{Bad2Drop{}}
    case True{}:
      Done{WalkOut{c, None{}, Some{supply}, None{}, None{}, None{}, payload, rest}}


# ---- held / authority / capped (marker+id push of 23 bytes) ----

def classify_slot.small(+is_zero: Bool, +is_small_pos: Bool) -> Nat:
  match is_zero:
    case True{}:
      0n
    case False{}:
      match is_small_pos:
        case True{}:
          1n
        case False{}:
          2n

def classify_slot(+inst: ScriptBin.Instruction) -> Nat:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      classify_slot.small(U32.is_eq(opcode, 0), is_small_one_to_sixteen(opcode))
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      1n
    case _:
      2n

def class_of(+m: Marked) -> Class:
  match m:
    case Marked{class, id}:
      class

def id_of(+m: Marked) -> AssetId:
  match m:
    case Marked{class, id}:
      id

def sec_shape.gate(+ok: Bool, +bs: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      sec_prefix_ok(bs)

def walk_deploy.drop2(+rest: +List<ScriptBin.Instruction>, +c: Class, +supply: TokenAmount, +payload: Maybe<&2, +List<U32>>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i4 <> +rest2:
      walk_deploy.drop2.gate(is_op_drop(i4), rest2, c, supply, payload)

def walk_capped_drops2.gate(+ok: Bool, +rest: +List<ScriptBin.Instruction>, +m: Marked, +units: TokenAmount, +members: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match ok:
    case False{}:
      Fail{DropMismatch{}}
    case True{}:
      Done{WalkOut{class_of(m), Some{id_of(m)}, None{}, None{}, Some{units}, Some{members}, None{}, rest}}

def walk_held.drop.gate(+ok: Bool, +rest: +List<ScriptBin.Instruction>, +m: Marked, +amt: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match ok:
    case False{}:
      Fail{Bad2Drop{}}
    case True{}:
      Done{WalkOut{class_of(m), Some{id_of(m)}, None{}, Some{amt}, None{}, None{}, None{}, rest}}

def sec_shape(+bs: +List<U32>) -> Bool:
  sec_shape.gate(Nat.is_eq(list_len(bs, 0n), 33n), bs)

def walk_deploy.drop.gate(+ok: Bool, +rest: +List<ScriptBin.Instruction>, +c: Class, +supply: TokenAmount, +payload: Maybe<&2, +List<U32>>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match ok:
    case False{}:
      Fail{Bad2Drop{}}
    case True{}:
      walk_deploy.drop2(rest, c, supply, payload)

def walk_capped_drops2(+rest: +List<ScriptBin.Instruction>, +m: Marked, +units: TokenAmount, +members: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i5 <> +rest2:
      walk_capped_drops2.gate(is_op_2drop(i5), rest2, m, units, members)

def walk_held.drop(+rest: +List<ScriptBin.Instruction>, +m: Marked, +amt: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i2 <> +rest2:
      walk_held.drop.gate(is_op_2drop(i2), rest2, m, amt)

def walk_deploy.drop(+rest: +List<ScriptBin.Instruction>, +c: Class, +supply: TokenAmount, +payload: Maybe<&2, +List<U32>>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i3 <> +rest2:
      walk_deploy.drop.gate(is_op_2drop(i3), rest2, c, supply, payload)

def walk_capped_drops.gate(+ok: Bool, +rest: +List<ScriptBin.Instruction>, +m: Marked, +units: TokenAmount, +members: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match ok:
    case False{}:
      Fail{DropMismatch{}}
    case True{}:
      walk_capped_drops2(rest, m, units, members)

def walk_held.amount(+r: Result<&2, &2, NativeAssetError, U64.U64>, +rest: +List<ScriptBin.Instruction>, +m: Marked) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match r:
    case Done{amt}:
      walk_held.drop(rest, m, TokenAmount{amt})
    case Fail{e}:
      Fail{e}

def walk_deploy.payload.gate(+ok: Bool, +i2: ScriptBin.Instruction, +rest2: +List<ScriptBin.Instruction>, +c: Class, +supply: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match ok:
    case False{}:
      Fail{Bad2Drop{}}
    case True{}:
      walk_deploy.drop(rest2, c, supply, Some{payload_bytes(i2)})

def walk_capped_drops(+rest: +List<ScriptBin.Instruction>, +m: Marked, +units: TokenAmount, +members: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i4 <> +rest2:
      walk_capped_drops.gate(is_op_2drop(i4), rest2, m, units, members)

def walk_held(+rest: +List<ScriptBin.Instruction>, +m: Marked, +i1: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, WalkOut>:
  walk_held.amount(amount_slot_positive(i1), rest, m)

def walk_deploy.payload(+rest: +List<ScriptBin.Instruction>, +c: Class, +supply: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i2 <> +rest2:
      walk_deploy.payload.gate(is_push_any(i2), i2, rest2, c, supply)

def walk_capped_members.gate(+r: Result<&2, &2, NativeAssetError, U64.U64>, +rest: +List<ScriptBin.Instruction>, +m: Marked, +units: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match r:
    case Done{members}:
      walk_capped_drops(rest, m, units, TokenAmount{members})
    case Fail{e}:
      Fail{e}

def walk_deploy.supply.gate(+r: Result<&2, &2, NativeAssetError, U64.U64>, +rest: +List<ScriptBin.Instruction>, +c: Class) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match r:
    case Done{supply}:
      walk_deploy.payload(rest, c, TokenAmount{supply})
    case Fail{e}:
      Fail{e}

def walk_capped_members(+rest: +List<ScriptBin.Instruction>, +m: Marked, +units: TokenAmount) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{BadAmount{}}
    case +i3 <> +rest2:
      walk_capped_members.gate(amount_slot(i3), rest2, m, units)

def walk_deploy.supply(+rest: +List<ScriptBin.Instruction>, +c: Class) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{BadAmount{}}
    case +i1 <> +rest2:
      walk_deploy.supply.gate(amount_slot_positive(i1), rest2, c)

def walk_capped_units.gate(+r: Result<&2, &2, NativeAssetError, U64.U64>, +rest: +List<ScriptBin.Instruction>, +m: Marked) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match r:
    case Done{units}:
      walk_capped_members(rest, m, TokenAmount{units})
    case Fail{e}:
      Fail{e}

def walk_deploy.marker(+class: Maybe<&2, Class>, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match class:
    case Some{c}:
      walk_deploy.supply(rest, c)
    case None{}:
      Fail{BadMarker{}}

def walk_capped_units(+rest: +List<ScriptBin.Instruction>, +m: Marked, +i2: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, WalkOut>:
  walk_capped_units.gate(amount_slot_positive(i2), rest, m)

def walk_deploy(+i0: ScriptBin.Instruction, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match i0:
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          walk_deploy.marker(marker_of_push(data), rest)
        case _:
          Fail{BadMarker{}}
    case _:
      Fail{BadMarker{}}

def walk_authority.gate(+is_2drop: Bool, +rest2: +List<ScriptBin.Instruction>, +m: Marked, +i2: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match is_2drop:
    case True{}:
      Done{WalkOut{class_of(m), Some{id_of(m)}, None{}, None{}, None{}, None{}, None{}, rest2}}
    case False{}:
      walk_capped_units(rest2, m, i2)

def walk_authority(+rest: +List<ScriptBin.Instruction>, +m: Marked) -> Result<&2, &2, NativeAssetError, WalkOut>:
  # After OP_0 comes either OP_2DROP (authority) or <units issued> (capped)
  match rest:
    case Nil{}:
      Fail{Bad2Drop{}}
    case +i2 <> +rest2:
      walk_authority.gate(is_op_2drop(i2), rest2, m, i2)

def walk_marked.slot.gate(+slot: Nat, +rest: +List<ScriptBin.Instruction>, +m: Marked, +i1: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match slot:
    case 0n:
      walk_authority(rest, m)
    case 1n:
      walk_held(rest, m, i1)
    case _:
      Fail{BadAmount{}}

def walk_marked.slot(+rest: +List<ScriptBin.Instruction>, +m: Marked) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match rest:
    case Nil{}:
      Fail{BadAmount{}}
    case +i1 <> +rest2:
      walk_marked.slot.gate(classify_slot(i1), rest2, m, i1)

def walk_marked.id(+r: Result<&2, &2, NativeAssetError, Marked>, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match r:
    case Done{m}:
      walk_marked.slot(rest, m)
    case Fail{e}:
      Fail{e}

def walk_marked(+i0: ScriptBin.Instruction, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, WalkOut>:
  match i0:
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          walk_marked.id(marked_check(data), rest)
        case _:
          Fail{BadMarker{}}
    case _:
      Fail{BadMarker{}}


# ==============================================================================
# IPT countersign clause: one key / shared set / either release branch.
# Bend has no differently-named mutual recursion: the key-set readers are
# self-recursive collectors that accumulate raw SEC-shaped keys until the tag
# SmallInt, then ONE gate validates the whole set (sec shape, uniqueness,
# 1<=m<=n<=5, 2m>n, release keys disjoint from issuer keys).
# Key ORDER inside a set is not enforced by this shape check: the deploy
# bytes (a dependency) are the only source of "deploy order"; nothing here
# can claim to know it. Order is recorded as DEPENDENCY in the ledger.

# ==============================================================================

def is_small_one_to_five(+op: U32) -> Bool:
  U32.is_ge(op, 81) && U32.is_le(op, 85)

def two_m_gt_n(+m: U32, +n: U32) -> Bool:
  U32.is_ge(U32.mul(2, m), U32.add(n, 1))

def contains_bytes(+x: +List<U32>, +ys: +List<+List<U32>>) -> Bool:
  match ys:
    case Nil{}:
      False{}
    case +y <> t:
      bytes_eq(x, y) || contains_bytes(x, t)

def unique_keys(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      notb(contains_bytes(h, t)) && unique_keys(t)

def sec_shapes(+xs: +List<+List<U32>>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      sec_shapes(t, ok && sec_shape(h))

def issuer_free(+xs: +List<+List<U32>>, +issuer_keys: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      notb(contains_bytes(h, issuer_keys)) && issuer_free(t, issuer_keys)

def list_len_ll(+xs: +List<+List<U32>>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_ll(t, (acc + 1n : Nat))

def push_20(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          Nat.is_eq(list_len(data, 0n), 20n)
        case _:
          False{}
    case _:
      False{}


# ---- ordered building blocks ----

def clause_ipt.endif.end(+t: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match t:
    case Nil{}:
      Done{Unit{}}
    case _:
      Fail{BadCountersign{}}


# Release key set reader: k already consumed; collects raw SEC keys until
# the OP_one-to-five j tag; then validates the set as one body of AND-gates.

def clause_ipt.endif.gate(+ok: Bool, +t: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.endif.end(t)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.endif(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +t:
      clause_ipt.endif.gate(is_op_endif(i), t)

def ipt_release_keyset.finish.gate(+ok: Bool, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.endif(rest2)
    case False{}:
      Fail{BadCountersign{}}

def ipt_release_keyset.finish(+ok: Bool, +t: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case False{}:
      Fail{BadCountersign{}}
    case True{}:
      match t:
        case Nil{}:
          Fail{BadCountersign{}}
        case +i <> +rest2:
          ipt_release_keyset.finish.gate(is_op_checkmultisig(i), rest2)

def ipt_release_keyset.tag_gate(+small: Bool, +k: U32, +j: U32, +t: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match small:
    case False{}:
      Fail{BadCountersign{}}
    case True{}:
      ipt_release_keyset.finish(U32.is_le(k, j) && Nat.is_eq(list_len_ll(acc, 0n), U32.to_nat(j)) && unique_keys(acc) && sec_shapes(acc, True{}) && issuer_free(acc, issuer_keys), t)

def ipt_release_keyset(+rest: +List<ScriptBin.Instruction>, k: U32, +acc: +List<+List<U32>>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +t:
      match i:
        case ScriptBin.Push{encoding, data, offset, nonminimal}:
          match encoding:
            case ScriptBin.DirectPush{}:
              ipt_release_keyset(t, k, Con{data, acc}, issuer_keys)
            case _:
              Fail{BadCountersign{}}
        case ScriptBin.SmallInt{opcode, offset}:
          ipt_release_keyset.tag_gate(is_small_one_to_five(opcode), k, U32.sub(opcode, 80), t, acc, issuer_keys)
        case _:
          Fail{BadCountersign{}}


# ---- the else branch ----

def clause_ipt.release.secret.equal.gate(+ok: Bool, +t: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.endif(t)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.release.secret.equal(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +t:
      clause_ipt.release.secret.equal.gate(is_op_equal(i), t)

def clause_ipt.release.secret.hash.gate(+ok: Bool, +t: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.release.secret.equal(t)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.release.secret.hash(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +t:
      clause_ipt.release.secret.hash.gate(push_20(i), t)

def clause_ipt.release.secret(+ok: Bool, +t: +List<ScriptBin.Instruction>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.release.secret.hash(t)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.release.keyset(+small: Bool, k: U32, +rest: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match small:
    case True{}:
      ipt_release_keyset(rest, k, acc, issuer_keys)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.release.classify(+i: ScriptBin.Instruction, +t: +List<ScriptBin.Instruction>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match i:
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      clause_ipt.release.secret(is_op_hash160(i), t, issuer_keys)
    case ScriptBin.SmallInt{opcode, offset}:
      clause_ipt.release.keyset(is_small_one_to_five(opcode), U32.sub(opcode, 80), t, Nil{}, issuer_keys)
    case _:
      Fail{BadCountersign{}}

def clause_ipt.release(+rest: +List<ScriptBin.Instruction>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +t:
      clause_ipt.release.classify(i, t, issuer_keys)

def clause_ipt.else_gate(+ok: Bool, +rest: +List<ScriptBin.Instruction>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.release(rest, issuer_keys)
    case False{}:
      Fail{BadCountersign{}}


# Shared issuer set reader: OP_m already consumed; collects the set until
# the OP_one-to-five n tag; one gate validates the whole set.

def clause_ipt.else_(+rest: +List<ScriptBin.Instruction>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +rest2:
      clause_ipt.else_gate(is_op_else(i), rest2, issuer_keys)

def ipt_multisig.finish.gate(+ok: Bool, +rest2: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.else_(rest2, acc)
    case False{}:
      Fail{BadCountersign{}}

def ipt_multisig.finish(+ok: Bool, +t: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case False{}:
      Fail{BadCountersign{}}
    case True{}:
      match t:
        case Nil{}:
          Fail{BadCountersign{}}
        case +i <> +rest2:
          ipt_multisig.finish.gate(is_op_checkmultisig(i), rest2, acc)

def ipt_multisig.tag_gate(+small: Bool, +m: U32, +n: U32, +t: +List<ScriptBin.Instruction>, +acc: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match small:
    case False{}:
      Fail{BadCountersign{}}
    case True{}:
      ipt_multisig.finish(U32.is_le(m, n) && two_m_gt_n(m, n) && Nat.is_eq(list_len_ll(acc, 0n), U32.to_nat(n)) && unique_keys(acc) && sec_shapes(acc, True{}), t, acc)

def ipt_multisig(+rest: +List<ScriptBin.Instruction>, m: U32, +acc: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +t:
      match i:
        case ScriptBin.Push{encoding, data, offset, nonminimal}:
          match encoding:
            case ScriptBin.DirectPush{}:
              ipt_multisig(t, m, Con{data, acc})
            case _:
              Fail{BadCountersign{}}
        case ScriptBin.SmallInt{opcode, offset}:
          ipt_multisig.tag_gate(is_small_one_to_five(opcode), m, U32.sub(opcode, 80), t, acc)
        case _:
          Fail{BadCountersign{}}


# ---- issuer branch: one key, or OP_m ... OP_n shared set ----

def clause_ipt.issuer.one.check.gate(+ok: Bool, +rest3: +List<ScriptBin.Instruction>, +issuer_keys: +List<+List<U32>>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.else_(rest3, issuer_keys)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.issuer.one.check(+rest2: +List<ScriptBin.Instruction>, +key: +List<U32>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest2:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i <> +rest3:
      clause_ipt.issuer.one.check.gate(is_op_checksig(i), rest3, Con{key, Nil{}})

def clause_ipt.issuer.one.gate(+ok: Bool, +rest2: +List<ScriptBin.Instruction>, +key: +List<U32>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.issuer.one.check(rest2, key)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.issuer.one(+enc: ScriptBin.PushSize, +data: +List<U32>, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match enc:
    case ScriptBin.DirectPush{}:
      clause_ipt.issuer.one.gate(sec_shape(data), rest2, data)
    case _:
      Fail{BadCountersign{}}

def clause_ipt.issuer.shared(+small: Bool, m: U32, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match small:
    case True{}:
      ipt_multisig(rest2, m, Nil{})
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.issuer.classify(+i3: ScriptBin.Instruction, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match i3:
    case ScriptBin.SmallInt{opcode, offset}:
      clause_ipt.issuer.shared(is_small_one_to_five(opcode), U32.sub(opcode, 80), rest2)
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      clause_ipt.issuer.one(encoding, data, rest2)
    case _:
      Fail{BadCountersign{}}

def clause_ipt.issuer(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i3 <> +rest2:
      clause_ipt.issuer.classify(i3, rest2)

def clause_ipt.if_gate(+ok: Bool, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.issuer(rest2)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.if_(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i2 <> +rest2:
      clause_ipt.if_gate(is_op_if(i2), rest2)

def clause_ipt.verify.gate(+ok: Bool, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case True{}:
      clause_ipt.if_(rest2)
    case False{}:
      Fail{BadCountersign{}}

def clause_ipt.verify(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i1 <> +rest2:
      clause_ipt.verify.gate(is_op_checksigverify(i1), rest2)

def ipt_sec_push.shape(+ok: Bool, +data: +List<U32>) -> Result<&2, &2, NativeAssetError, +List<U32>>:
  match ok:
    case True{}:
      Done{data}
    case False{}:
      Fail{BadCountersign{}}

def ipt_sec_push(+inst: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, +List<U32>>:
  match inst:
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          ipt_sec_push.shape(sec_shape(data), data)
        case _:
          Fail{BadCountersign{}}
    case _:
      Fail{BadCountersign{}}

def clause_ipt.holder(+r: Result<&2, &2, NativeAssetError, +List<U32>>, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match r:
    case Done{_}:
      clause_ipt.verify(rest)
    case Fail{_}:
      Fail{BadCountersign{}}

def clause_ipt(+instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match instrs:
    case Nil{}:
      Fail{BadCountersign{}}
    case +i0 <> +rest:
      clause_ipt.holder(ipt_sec_push(i0), rest)


# ==============================================================================
# BNT clause: exactly <33-byte compressed SEC> OP_CHECKSIG
# ==============================================================================

def bnt_sec_push.shape(+ok: Bool, +data: +List<U32>) -> Result<&2, &2, NativeAssetError, +List<U32>>:
  match ok:
    case True{}:
      Done{data}
    case False{}:
      Fail{BadHolderKey{}}

def bnt_sec_push(+inst: ScriptBin.Instruction) -> Result<&2, &2, NativeAssetError, +List<U32>>:
  match inst:
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      match encoding:
        case ScriptBin.DirectPush{}:
          bnt_sec_push.shape(sec_shape(data), data)
        case _:
          Fail{BadHolderKey{}}
    case _:
      Fail{BadHolderKey{}}

def clause_bnt.end(+rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest2:
    case Nil{}:
      Done{Unit{}}
    case _:
      Fail{BadHolderKey{}}

def clause_bnt.checksig.gate(+ok: Bool, +rest2: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match ok:
    case False{}:
      Fail{BadHolderKey{}}
    case True{}:
      clause_bnt.end(rest2)

def clause_bnt.checksig(+rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match rest:
    case Nil{}:
      Fail{BadHolderKey{}}
    case +i1 <> +rest2:
      clause_bnt.checksig.gate(is_op_checksig(i1), rest2)

def clause_bnt.holder(+r: Result<&2, &2, NativeAssetError, +List<U32>>, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match r:
    case Done{_}:
      clause_bnt.checksig(rest)
    case Fail{e}:
      Fail{e}

def clause_bnt(+instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match instrs:
    case Nil{}:
      Fail{BadHolderKey{}}
    case +i0 <> +rest:
      clause_bnt.holder(bnt_sec_push(i0), rest)



# ==============================================================================
# BRC-252 A4: the step-proof claim and the bnt-step-1 envelope
# The claim walker is ONE self-recursive monolith (Bend has no differently-named
# mutual recursion). All branching is inline on constructor fields only;
# every computed-Bool decision passes through a gate on a param; the walker
# never matches a call result.
# ==============================================================================

def has_flag(flags: U32, +bit: U32) -> Bool:
  U32.is_eq(U32.and(flags, bit), bit)

def u64_of_bytes.gate(r: Maybe<&1, U64.U64>) -> U64.U64:
  match r:
    case Some{v}:
      v
    case None{}:
      U64.U64{4294967295, 4294967295}

def u64_of_bytes(+bs: +List<U32>) -> U64.U64:
  u64_of_bytes.gate(U64.from_le_bytes(bs))

def step_claim.ascending.gate(+cmp: Cmp) -> Bool:
  match cmp:
    case LT{}:
      True{}
    case _:
      False{}

def step_claim.rising.gate(+this_ok: Bool, ids_ok: Bool) -> Bool:
  match this_ok:
    case True{}:
      ids_ok
    case False{}:
      False{}

def step_claim.rising(+has_prev: Bool, +cmp: Cmp, ids_ok: Bool) -> Bool:
  match has_prev:
    case False{}:
      ids_ok
    case True{}:
      step_claim.rising.gate(step_claim.ascending.gate(cmp), ids_ok)

def step_claim.finish.ascending(+ok: Bool, +txid: +List<U32>, +acc: +List<ClaimAsset>) -> Result<&2, &2, NativeAssetError, StepClaim>:
  match ok:
    case True{}:
      Done{StepClaim{txid, List.reverse(&2, ClaimAsset, acc)}}
    case False{}:
      Fail{BadStepClaim{}}

def step_claim.finish(+xs: +List<U32>, +txid: +List<U32>, +acc: +List<ClaimAsset>, ids_ok: Bool) -> Result<&2, &2, NativeAssetError, StepClaim>:
  match xs:
    case Nil{}:
      step_claim.finish.ascending(ids_ok, txid, acc)
    case _:
      Fail{BadStepClaim{}}

def step_claim.read_assets(+n: Nat, +xs: +List<U32>, +txid: +List<U32>, +acc: +List<ClaimAsset>, ids_ok: Bool, +prev: +List<U32>, has_prev: Bool) -> Result<&2, &2, NativeAssetError, StepClaim>:
  match n:
    case 0n:
      step_claim.finish(xs, txid, acc, ids_ok)
    case 1n+p:
      match xs:
        case +i0 <> +i1 <> +i2 <> +i3 <> +i4 <> +i5 <> +i6 <> +i7 <> +i8 <> +i9 <> +i10 <> +i11 <> +i12 <> +i13 <> +i14 <> +i15 <> +i16 <> +i17 <> +i18 <> +i19 <> +flags <> +rest2:
          match flags:
            case 0:
              step_claim.read_assets(p, rest2, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 0, False{}, False{}, None{}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
            case 1:
              step_claim.read_assets(p, rest2, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 1, True{}, False{}, None{}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
            case 2:
              step_claim.read_assets(p, rest2, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 2, False{}, True{}, None{}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
            case 3:
              step_claim.read_assets(p, rest2, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 3, True{}, True{}, None{}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
            case 4:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 4, False{}, False{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 5:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 5, True{}, False{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 6:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 6, False{}, True{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 7:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 7, True{}, True{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, None{}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 8:
              match rest2:
                case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 8, False{}, False{}, None{}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 9:
              match rest2:
                case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 9, True{}, False{}, None{}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 10:
              match rest2:
                case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 10, False{}, True{}, None{}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 11:
              match rest2:
                case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest3:
                  step_claim.read_assets(p, rest3, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 11, True{}, True{}, None{}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                case _:
                  Fail{BadStepClaim{}}
            case 12:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  match rest3:
                    case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest4:
                      step_claim.read_assets(p, rest4, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 12, False{}, False{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                    case _:
                      Fail{BadStepClaim{}}
                case _:
                  Fail{BadStepClaim{}}
            case 13:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  match rest3:
                    case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest4:
                      step_claim.read_assets(p, rest4, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 13, True{}, False{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                    case _:
                      Fail{BadStepClaim{}}
                case _:
                  Fail{BadStepClaim{}}
            case 14:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  match rest3:
                    case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest4:
                      step_claim.read_assets(p, rest4, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 14, False{}, True{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                    case _:
                      Fail{BadStepClaim{}}
                case _:
                  Fail{BadStepClaim{}}
            case 15:
              match rest2:
                case +m0 <> +m1 <> +m2 <> +m3 <> +m4 <> +m5 <> +m6 <> +m7 <> +rest3:
                  match rest3:
                    case +s0 <> +s1 <> +s2 <> +s3 <> +s4 <> +s5 <> +s6 <> +s7 <> +rest4:
                      step_claim.read_assets(p, rest4, txid, Con{ClaimAsset{AssetId{Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}}, 15, True{}, True{}, Some{u64_of_bytes(Con{m0, Con{m1, Con{m2, Con{m3, Con{m4, Con{m5, Con{m6, Con{m7, Nil{}}}}}}}}})}, Some{u64_of_bytes(Con{s0, Con{s1, Con{s2, Con{s3, Con{s4, Con{s5, Con{s6, Con{s7, Nil{}}}}}}}}})}}, acc}, step_claim.rising(has_prev, cmp_bytes(prev, Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}), ids_ok), Con{i0, Con{i1, Con{i2, Con{i3, Con{i4, Con{i5, Con{i6, Con{i7, Con{i8, Con{i9, Con{i10, Con{i11, Con{i12, Con{i13, Con{i14, Con{i15, Con{i16, Con{i17, Con{i18, Con{i19, Nil{}}}}}}}}}}}}}}}}}}}}}, True{})
                    case _:
                      Fail{BadStepClaim{}}
                case _:
                  Fail{BadStepClaim{}}

            case _:
              Fail{BadStepClaim{}}
        case _:
          Fail{BadStepClaim{}}

def step_claim_check(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, StepClaim>:
  match bs:
    case +t0 <> +t1 <> +t2 <> +t3 <> +t4 <> +t5 <> +t6 <> +t7 <> +t8 <> +t9 <> +t10 <> +t11 <> +t12 <> +t13 <> +t14 <> +t15 <> +t16 <> +t17 <> +t18 <> +t19 <> +t20 <> +t21 <> +t22 <> +t23 <> +t24 <> +t25 <> +t26 <> +t27 <> +t28 <> +t29 <> +t30 <> +t31 <> +c0 <> +c1 <> +rest:
      step_claim.read_assets(le16_nat(Con{c0, Con{c1, Nil{}}}, 2n), rest, Con{t0, Con{t1, Con{t2, Con{t3, Con{t4, Con{t5, Con{t6, Con{t7, Con{t8, Con{t9, Con{t10, Con{t11, Con{t12, Con{t13, Con{t14, Con{t15, Con{t16, Con{t17, Con{t18, Con{t19, Con{t20, Con{t21, Con{t22, Con{t23, Con{t24, Con{t25, Con{t26, Con{t27, Con{t28, Con{t29, Con{t30, Con{t31, Nil{}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}, Nil{}, True{}, Nil{}, False{})
    case _:
      Fail{BadStepClaim{}}


def step_envelope.finish(+public_values: +List<U32>, +proof: +List<U32>) -> Result<&2, &2, NativeAssetError, StepProof>:
  match proof:
    case Nil{}:
      Fail{BadStepEnvelope{}}
    case _:
      Done{StepProof{public_values, proof}}

def step_envelope.take(+pair: PairBytes) -> Result<&2, &2, NativeAssetError, StepProof>:
  match pair:
    case PairBytes{public_values, proof}:
      step_envelope.finish(public_values, proof)

def step_envelope.read_gate(+ok: Bool, +rest: +List<U32>, +len: Nat) -> Result<&2, &2, NativeAssetError, StepProof>:
  match ok:
    case False{}:
      Fail{BadStepEnvelope{}}
    case True{}:
      step_envelope.take(take_keep(rest, len))

def step_envelope.read(+len: Nat, +rest: +List<U32>) -> Result<&2, &2, NativeAssetError, StepProof>:
  step_envelope.read_gate(Nat.is_le(len, list_len(rest, 0n)), rest, len)

def step_envelope.len_len(+ok: Bool, +len_bytes: +List<U32>, +rest: +List<U32>) -> Result<&2, &2, NativeAssetError, StepProof>:
  match ok:
    case False{}:
      Fail{BadStepEnvelope{}}
    case True{}:
      step_envelope.read(le16_nat(len_bytes, 2n), rest)

def step_envelope.take_len(+pair: PairBytes) -> Result<&2, &2, NativeAssetError, StepProof>:
  match pair:
    case PairBytes{len_bytes, rest}:
      step_envelope.len_len(Nat.is_eq(list_len(len_bytes, 0n), 2n), len_bytes, rest)

def step_envelope_check(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, StepProof>:
  step_envelope.take_len(take_keep(bs, 2n))


# ==============================================================================
# Proof package (BRC-255 §6): v == 1, subject, txs/deploys hex strings

# ==============================================================================

# ==============================================================================
# Ports with typed unavailable results

# ==============================================================================

type NativeAssetPort is Data:
  Available{}
  Unavailable{}

def is_hex_str.go(+xs: +List<U32>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      is_hex_str.go(t, ok && is_lower_hex(h))

def is_hex_str(+s: String) -> Bool:
  is_hex_str.go(string_bytes(s), Nat.is_eq(Nat.mod(string_len(s), 2n), 0n) && Nat.is_ge(string_len(s), 2n))

def is_hex_str.nonempty(+s: String) -> Bool:
  is_hex_str(s)

def hex_list_ok(+xs: +List<String>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> t:
      is_hex_str.nonempty(h) && hex_list_ok(t)

def hex_of_subject(+bs: +List<U32>) -> String:
  hex_of_bytes(bs, SNil{})

def proof_package.check.deploys_gate(+ok: Bool, +p: ProofPackage) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  match ok:
    case False{}:
      Fail{BadProofPackage{}}
    case True{}:
      Done{p}

def proof_package.check.deploys(+p: ProofPackage, +txs_ok: Bool, +deploys: +List<String>) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  match txs_ok:
    case False{}:
      Fail{BadProofPackage{}}
    case True{}:
      proof_package.check.deploys_gate(hex_list_ok(deploys), p)

def proof_package.check.subject_gate(+p: ProofPackage, +first_ok: Bool, +rest: +List<String>, +deploys: +List<String>) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  match first_ok:
    case False{}:
      Fail{BadProofPackage{}}
    case True{}:
      proof_package.check.deploys(p, hex_list_ok(rest), deploys)

def proof_package.check.first(+p: ProofPackage, +first: String, +rest: +List<String>, +deploys: +List<String>, +subject: +List<U32>) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  proof_package.check.subject_gate(p, String.eq(first, hex_of_subject(subject)), rest, deploys)

def proof_package.check.txs(+p: ProofPackage, +txs: +List<String>, +deploys: +List<String>, +subject: +List<U32>) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  match txs:
    case Nil{}:
      Fail{BadProofPackage{}}
    case +first <> +rest:
      proof_package.check.first(p, first, rest, deploys, subject)

def proof_package.check(+p: ProofPackage, +v_ok: Bool, +subject_ok: Bool, +txs: +List<String>, +deploys: +List<String>, +subject: +List<U32>) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  match v_ok:
    case False{}:
      Fail{BadProofPackage{}}
    case True{}:
      match subject_ok:
        case False{}:
          Fail{BadProofPackage{}}
        case True{}:
          proof_package.check.txs(p, txs, deploys, subject)

def proof_package_check(+p: ProofPackage) -> Result<&2, &2, NativeAssetError, ProofPackage>:
  match p:
    case ProofPackage{v, subject, txs, deploys}:
      proof_package.check(p, Nat.is_eq(v, 1n), Nat.is_eq(list_len(subject, 0n), 32n), txs, deploys, subject)

def ecdsa_port_availability() -> NativeAssetPort:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, NativeAssetError, Unit>:
  Fail{MissingDependency{}}


# ==============================================================================
# Public entry: the compact encoding walk, prefix then clause

# ==============================================================================

def clause_check(+class: Class, +instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, Unit>:
  match class:
    case Bnt{}:
      clause_bnt(instrs)
    case Ipt{}:
      clause_ipt(instrs)

def assemble.dispatch4(+class: Class, +cid: AssetId, +units_issued: Maybe<&2, TokenAmount>, +members_issued: Maybe<&2, TokenAmount>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match units_issued:
    case Some{u}:
      match members_issued:
        case Some{m}:
          Done{CappedAuthority{class, cid, u, m}}
        case None{}:
          Fail{BadAmount{}}
    case None{}:
      Done{Authority{class, cid}}

def assemble.dispatch3b(+class: Class, +cid: AssetId, +amount: Maybe<&2, TokenAmount>, +units_issued: Maybe<&2, TokenAmount>, +members_issued: Maybe<&2, TokenAmount>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match amount:
    case Some{a}:
      Done{Held{class, cid, a}}
    case None{}:
      assemble.dispatch4(class, cid, units_issued, members_issued)

def assemble.dispatch3(+class: Class, +id: Maybe<&2, AssetId>, +amount: Maybe<&2, TokenAmount>, +units_issued: Maybe<&2, TokenAmount>, +members_issued: Maybe<&2, TokenAmount>, +payload: Maybe<&2, +List<U32>>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match id:
    case None{}:
      Fail{BadMarker{}}
    case Some{cid}:
      assemble.dispatch3b(class, cid, amount, units_issued, members_issued)

def assemble.dispatch2(+class: Class, +id: Maybe<&2, AssetId>, +supply: Maybe<&2, TokenAmount>, +amount: Maybe<&2, TokenAmount>, +units_issued: Maybe<&2, TokenAmount>, +members_issued: Maybe<&2, TokenAmount>, +payload: Maybe<&2, +List<U32>>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match supply:
    case Some{s}:
      Done{Deploy{class, s, payload}}
    case None{}:
      assemble.dispatch3(class, id, amount, units_issued, members_issued, payload)

def assemble.dispatch(+walk: WalkOut) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match walk:
    case WalkOut{class, id, supply, amount, units_issued, members_issued, payload, clause}:
      assemble.dispatch2(class, id, supply, amount, units_issued, members_issued, payload)

def assemble.clause(+walk: WalkOut, +r: Result<&2, &2, NativeAssetError, Unit>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match r:
    case Done{_}:
      assemble.dispatch(walk)
    case Fail{e}:
      Fail{e}

def assemble(+walk: WalkOut) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match walk:
    case WalkOut{class, id, supply, amount, units_issued, members_issued, payload, clause}:
      assemble.clause(walk, clause_check(class, clause))

def asset_output_check.unwrap(+r: Result<&2, &2, NativeAssetError, WalkOut>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match r:
    case Done{w}:
      assemble(w)
    case Fail{e}:
      Fail{e}

def asset_output_check.walk.len23(+twentythree: Bool, +i0: ScriptBin.Instruction, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match twentythree:
    case True{}:
      asset_output_check.unwrap(walk_marked(i0, rest))
    case False{}:
      Fail{BadMarker{}}

def asset_output_check.walk.len(+three: Bool, +i0: ScriptBin.Instruction, +rest: +List<ScriptBin.Instruction>, +data: +List<U32>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match three:
    case True{}:
      asset_output_check.unwrap(walk_deploy(i0, rest))
    case False{}:
      asset_output_check.walk.len23(Nat.is_eq(list_len(data, 0n), 23n), i0, rest)

def asset_output_check.walk.form(+i0: ScriptBin.Instruction, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match i0:
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      asset_output_check.walk.len(Nat.is_eq(list_len(data, 0n), 3n), i0, rest, data)
    case _:
      Fail{BadMarker{}}

def asset_output_check.walk(+instrs: +List<ScriptBin.Instruction>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match instrs:
    case Nil{}:
      Fail{BadMarker{}}
    case +i0 <> +rest:
      asset_output_check.walk.form(i0, rest)

def asset_output_check.parse(+r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  match r:
    case Done{s}:
      match s:
        case ScriptBin.Script{instructions}:
          asset_output_check.walk(instructions)
    case Fail{_}:
      Fail{ScriptParseFailed{}}

def asset_output_check(+bs: +List<U32>) -> Result<&2, &2, NativeAssetError, AssetOutput>:
  asset_output_check.parse(ScriptBin.parse_script(bs))

