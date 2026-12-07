import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ../script/binary.bend as ScriptBin

# ==============================================================================
# 1Color codec: exact coin/resource identity, transfer and proof references
# (bsv-plan-cat-onecolor)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/tokens/0162.md (BRC-162 1Color)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction (interop evidence only)
#
# WHAT THIS MODULE IS - the 1Color binary prefix, validation split three ways:
#   1. PREFIX (wire format) - the exact `<push id | OP_0> <push amount | OP_0>
#      OP_2DROP [<push payload> OP_DROP] <rest>` layout over the instruction
#      stream, with BSV script-number rules for the amount slot:
#        * Token id: empty (OP_0) on deploys; otherwise a direct push of
#          exactly 32 bytes (deploy output 0) or 36 bytes (legacy BRC-161
#          deploys at a non-zero output; txid internal byte order +
#          uint32 LE vout). Any other push of an id is invalid. A 36-byte id
#          whose vout is 0 is non-canonical and invalid.
#        * Amount: minimally encoded non-negative little-endian script
#          number; domain 0..2^64-1; 0 marks authority; > 0 is value. The
#          maximum encodes in nine bytes (8 value bytes + 0x00 sign byte).
#          OP_0 is the zero amount; OP_1..OP_16 are the minimal script-number
#          encodings of 1..16; any other form is invalid unless it is a
#          minimally encoded data push. Negative values and non-minimal
#          encodings are invalid.
#        * OP_2DROP (0x6d) MUST follow the two pushes.
#        * An optional payload follows OP_2DROP as a single push followed by
#          OP_DROP (0x75); presence never affects validity and the payload is
#          opaque (DAG-CBOR is NOT decoded here).
#   2. TRANSFER - per-token-id conservation check as a pure gate, run by the
#      host per transaction: either an authority of the same token is spent
#      (typed authority references, mint path), or the sum of valid value
#      input amounts is >= the sum of valid value output amounts
#      (all-or-nothing). Sums are computed in an exact 128-bit domain
#      (two U64 limbs), never in Nat.
#   3. PROOF REFERENCES - `coin_id_text` emits the defined display form
#      `<64 hex display-order txid>_<vout>` (byte reversal of the wire txid;
#      for a 32-byte id, vout 0). The BRC-176 packet that proves outputs of
#      the deploy/authority lineage is that profile's envelope (BRC-176
#      bead); validity is never inferred from parse success.
#
# WHAT THIS MODULE IS NOT
#   * No signature verification of any kind (BRC-92/Sig attestation lives in
#     the attestation layer); no chain reads; no BEEF walking; no UTXO set.
#   * No satoshi arithmetic: a token amount is a TOKEN quantity, never a
#     satoshi value. The two share only the checked U64 carrier.
#   * No DAG-CBOR payload decoding, no `req`/`ext` profile enforcement
#     (BRC-207 wallet-processing layer): payloads are opaque bytes here.
#   * No indexer admission, no balance sums across transactions, no issuance
#     control (issuer authority is the host's rule, not a parse outcome).
#   * A deploy being output 0 of its transaction is a transaction-view fact
#     (DEPENDENCY); it cannot be checked here and is never inferred.
#
# EFFECTS: every externally performed operation is an explicit typed port
# whose availability this module reports as Unavailable{}.
#
# NUMERIC CONTRACT: byte counts and list lengths travel as Nat; token amounts
# travel as checked two-word U64 (wire string not needed here - the wire is
# binary); the vout is consumed as uint32 LE and re-emitted as bounded
# decimal vouts; Nat never holds a magnitude.
# ==============================================================================

type OneColorError is Data:
  # ---- PREFIX (wire) ----
  BadId{}                # id slot: not OP_0 or a direct push of exactly 32 or 36 bytes; 36-byte with vout == 0
  BadAmount{}            # amount slot: not minimal, negative, above 2^64-1, or OP_1NEGATE
  BadDrop{}              # OP_2DROP (0x6d) missing after the two slots
  BadPayloadDrop{}       # payload push not followed by OP_DROP (0x75)
  # ---- ROLES / TRANSFER ----
  BadCoinRole{}          # role inconsistency (reserved)
  OverBalance{}          # value outputs exceed value inputs for the token (no authority spent)
  # ---- PROOF REFERENCES ----
  BadOutpoint{}          # outpoint construction failed for this coin id (reserved)
  ScriptParseFailed{}
  MissingDependency{}

type CoinId is Data:
  # The canonical token id in WIRE (internal/little-endian) byte order.
  # vout == 0 for a 32-byte id (implied vout 0).
  CoinId{txid: +List<U32>, vout: U32}

type TokenAmount is Data:
  TokenAmount{value: U64.U64}

type Coin is Data:
  DeployFixed{amount: TokenAmount}       # id empty, amount > 0
  DeployAuthority{}                      # id empty, amount == 0
  Value{id: CoinId, amount: TokenAmount} # id present, amount > 0
  Authority{id: CoinId}                  # id present, amount == 0

type CoinParse is Data:
  CoinParse{coin: Coin, payload: Maybe<&2, +List<U32>>}




# ==============================================================================
# Record types (continued)
# ==============================================================================

type PairBytes is Data:
  PairBytes{first: +List<U32>, rest: +List<U32>}

type Sum128 is Data:
  # hi/lo are the 128-bit accumulator; `over` is a sticky full-width overflow bit.
  Sum128{lo: U64.U64, hi: U64.U64, over: Bool}


# ==============================================================================
# Small helpers (callees first)













# ==============================================================================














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

def reverse_go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      reverse_go(t, Con{h, acc})

def le32_scan(+xs: +List<U32>, acc: U32, +shift: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      le32_scan(t, U32.add(acc, U32.mul(U32.and(h, 255), shift)), U32.mul(shift, 256))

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

def digit_char(+n: U32) -> Char:
  Chr{U32.add(48, n)}

def script_num.from_le_gate(r: Maybe<&1, U64.U64>) -> Result<&2, &2, OneColorError, U64.U64>:
  match r:
    case Some{v}:
      Done{v}
    case None{}:
      Fail{BadAmount{}}

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def take_bytes(+xs: +List<U32>, n: Nat) -> +List<U32>:
  take_bytes.go(xs, n, Nil{})

def take_keep(+xs: +List<U32>, n: Nat) -> PairBytes:
  take_keep.go(xs, n, Nil{})

def reverse_bytes(+xs: +List<U32>) -> +List<U32>:
  reverse_go(xs, Nil{})

def pad8(+bs: +List<U32>) -> +List<U32>:
  List.append(&2, U32, bs, pad8.zeros(Nat.sub(8n, list_len(bs, 0n))))

def hex_nibble(+n: U32) -> Char:
  hex_nibble.gate(U32.is_lt(n, 10), n)

def u32_decimal.go(fuel: Nat, +v: U32) -> String:
  match fuel:
    case 0n:
      SNil{}
    case 1n+p:
      match v:
        case 0:
          SNil{}
        case _:
          u32_decimal.go(p, (v / 10 : U32)) ++ SCon{digit_char((v % 10 : U32)), SNil{}}

def script_num.check9.gate(+sign_ok: Bool, +body_msb: Bool, +body: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  match sign_ok:
    case False{}:
      Fail{BadAmount{}}
    case True{}:
      match body_msb:
        case True{}:
          script_num.from_le_gate(U64.from_le_bytes(body))
        case False{}:
          Fail{BadAmount{}}   # redundant sign byte: non-minimal

def prev_byte(+bs: +List<U32>, n: Nat) -> U32:
  match n:
    case 0n:
      0
    case 1n:
      0
    case _:
      last_byte(take_bytes(bs, (pred(n) : Nat)))

def script_num.from_le(+bs: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  script_num.from_le_gate(U64.from_le_bytes(pad8(bs)))

def hex_of_byte(+b: U32) -> String:
  SCon{hex_nibble(U32.shrn(b, 4n)), SCon{hex_nibble(U32.mod(b, 16)), SNil{}}}

def u32_decimal(v: U32) -> String:
  match v:
    case 0:
      "0"
    case _:
      u32_decimal.go(10n, v)

# ---- script numbers (LE, non-negative, minimally encoded) ----

# value parse from up to 9 bytes, little-endian. Non-negative only; an MSB
# set on the last byte (or 0x80 as the sign marker with an all-zero body)
# rejects. A trailing 0x00 requires the preceding byte to have MSB set.

def script_num.check9.take(+pair: PairBytes, +bs: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  match pair:
    case PairBytes{body, sign}:
      script_num.check9.gate(bytes_eq(sign, [0]), is_msb_set(last_byte(body)), body)

def script_num.check4(+prev_msb: Bool, +bs: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  match prev_msb:
    case False{}:
      Fail{BadAmount{}}   # redundant 0x00 sign byte: non-minimal
    case True{}:
      script_num.from_le(bs)

def hex_of_bytes(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +h <> t:
      hex_of_bytes(t, acc ++ hex_of_byte(h))

# minimal decimal rendering of a U32 (vout), no leading zeros

def script_num.check9(+bs: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  script_num.check9.take(take_keep(bs, 8n), bs)

def script_num.check3(+zero_tail: Bool, +bs: +List<U32>, n: Nat) -> Result<&2, &2, OneColorError, U64.U64>:
  match zero_tail:
    case True{}:
      script_num.check4(is_msb_set(prev_byte(bs, n)), bs)
    case False{}:
      script_num.from_le(bs)

def script_num.check2(+neg: Bool, +bs: +List<U32>, n: Nat) -> Result<&2, &2, OneColorError, U64.U64>:
  match neg:
    case True{}:
      Fail{BadAmount{}}
    case False{}:
      script_num.check3(U32.is_eq(last_byte(bs), 0), bs, n)

def script_num.check(+bs: +List<U32>, n: Nat) -> Result<&2, &2, OneColorError, U64.U64>:
  script_num.check2(is_msb_set(last_byte(bs)), bs, n)

def script_num.len(+n: Nat, +bs: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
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

def script_num(+bs: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  script_num.len(list_len(bs, 0n), bs)


# ==============================================================================
# 1. PREFIX (wire) - id slot, amount slot, OP_2DROP, optional payload













# ==============================================================================














def is_small_one_to_sixteen(+op: U32) -> Bool:
  U32.is_ge(op, 81) && U32.is_le(op, 96)

def amount_small.gate(+zero: Bool, +small: Bool, op: U32) -> Result<&2, &2, OneColorError, U64.U64>:
  match zero:
    case True{}:
      Done{U64.U64{0, 0}}
    case False{}:
      match small:
        case True{}:
          Done{U64.U64{U32.sub(op, 80), 0}}
        case False{}:
          Fail{BadAmount{}}

def amount_push(+nonminimal: Bool, +data: +List<U32>) -> Result<&2, &2, OneColorError, U64.U64>:
  match nonminimal:
    case True{}:
      Fail{BadAmount{}}   # the amount is minimally encoded; PUSHDATA-over-75 is non-minimal
    case False{}:
      script_num(data)

def id_push36.gate(+zero: Bool, +vout: U32, +txid: +List<U32>) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  match zero:
    case True{}:
      Fail{BadId{}}   # non-canonical: a 36-byte id whose vout is 0
    case False{}:
      Done{Some{CoinId{txid, vout}}}

def id_small.gate(+zero: Bool) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  match zero:
    case True{}:
      Done{None{}}
    case False{}:
      Fail{BadId{}}

def role.authority(+id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> Coin:
  match id_opt:
    case None{}:
      DeployAuthority{}
    case Some{cid}:
      Authority{cid}

def role.value(+id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> Coin:
  match id_opt:
    case None{}:
      DeployFixed{TokenAmount{amt}}
    case Some{cid}:
      Value{cid, TokenAmount{amt}}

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

def payload_bytes(+inst: ScriptBin.Instruction) -> +List<U32>:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      [opcode]
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      data
    case ScriptBin.ObjectCode{opcode, offset, disabled}:
      [opcode]
    case _:
      []

def is_payload_push(+inst: ScriptBin.Instruction) -> Bool:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      True{}
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      True{}
    case _:
      False{}

def coin_check.done(+r: Result<&2, &2, OneColorError, CoinParse>) -> Result<&2, &2, OneColorError, CoinParse>:
  match r:
    case Done{v}:
      Done{v}
    case Fail{e}:
      Fail{e}

def amount_small(+op: U32) -> Result<&2, &2, OneColorError, U64.U64>:
  amount_small.gate(U32.is_eq(op, 0), is_small_one_to_sixteen(op), op)

def id_push36.vout(+vout: U32, +txid: +List<U32>) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  id_push36.gate(U32.is_eq(vout, 0), vout, txid)

def id_small(+op: U32) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  id_small.gate(U32.is_eq(op, 0))

def role.gate(+zero: Bool, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> Coin:
  match zero:
    case True{}:
      role.authority(id_opt, amt)
    case False{}:
      role.value(id_opt, amt)

def amount_slot(+inst: ScriptBin.Instruction) -> Result<&2, &2, OneColorError, U64.U64>:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      amount_small(opcode)
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      amount_push(nonminimal, data)
    case _:
      Fail{BadAmount{}}

def id_push36.take(+pair: PairBytes) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  match pair:
    case PairBytes{txid, rest}:
      id_push36.vout(le32_scan(rest, 0, 1), txid)

def role(+id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> Coin:
  role.gate(U64.is_zero(amt), id_opt, amt)

def id_push36(+data: +List<U32>) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  id_push36.take(take_keep(data, 32n))

def coin_check.payload.finish(+is_drop: Bool, +i3: ScriptBin.Instruction, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> CoinParse:
  match is_drop:
    case True{}:
  CoinParse{role(id_opt, amt), Some{payload_bytes(i3)}}
    case False{}:
      CoinParse{role(id_opt, amt), None{}}

def id_push_len(+n: Nat, +data: +List<U32>) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  match n:
    case 32n:
      Done{Some{CoinId{data, 0}}}
    case 36n:
      id_push36(data)
    case _:
      Fail{BadId{}}

def coin_check.payload.drop(+rest2: +List<ScriptBin.Instruction>, +i3: ScriptBin.Instruction, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> CoinParse:
  match rest2:
    case Nil{}:
      CoinParse{role(id_opt, amt), None{}}
    case +i4 <> +_rest:
      coin_check.payload.finish(is_op_drop(i4), i3, id_opt, amt)

def id_push(+enc: ScriptBin.PushSize, +data: +List<U32>) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  match enc:
    case ScriptBin.DirectPush{}:
      id_push_len(list_len(data, 0n), data)
    case _:
      Fail{BadId{}}   # a 32- or 36-byte id is a direct push of its bytes

def coin_check.payload.push(+is_push: Bool, +i3: ScriptBin.Instruction, +rest2: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> CoinParse:
  match is_push:
    case False{}:
      CoinParse{role(id_opt, amt), None{}}
    case True{}:
      coin_check.payload.drop(rest2, i3, id_opt, amt)

def id_slot(+inst: ScriptBin.Instruction) -> Result<&2, &2, OneColorError, Maybe<&2, CoinId>>:
  match inst:
    case ScriptBin.SmallInt{opcode, offset}:
      id_small(opcode)
    case ScriptBin.Push{encoding, data, offset, nonminimal}:
      id_push(encoding, data)
    case _:
      Fail{BadId{}}

def coin_check.payload.go(+rest: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> CoinParse:
  match rest:
    case Nil{}:
      CoinParse{role(id_opt, amt), None{}}
    case +i3 <> +rest2:
      coin_check.payload.push(is_payload_push(i3), i3, rest2, id_opt, amt)

def coin_check.payload(+rest: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> CoinParse:
  coin_check.payload.go(rest, id_opt, amt)

def coin_check.drop_done(+ok: Bool, +rest2: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> Result<&2, &2, OneColorError, CoinParse>:
  match ok:
    case False{}:
      Fail{BadDrop{}}
    case True{}:
      Done{coin_check.payload(rest2, id_opt, amt)}

def coin_check.drop(+rest: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>, +amt: U64.U64) -> Result<&2, &2, OneColorError, CoinParse>:
  match rest:
    case Nil{}:
      Fail{BadDrop{}}
    case +i2 <> +rest2:
      coin_check.drop_done(is_op_2drop(i2), rest2, id_opt, amt)

def coin_check.amt_done(+r: Result<&2, &2, OneColorError, U64.U64>, +rest: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>) -> Result<&2, &2, OneColorError, CoinParse>:
  match r:
    case Done{amt}:
      coin_check.drop(rest, id_opt, amt)
    case Fail{e}:
      Fail{e}

def coin_check.amt(+rest: +List<ScriptBin.Instruction>, +id_opt: Maybe<&2, CoinId>) -> Result<&2, &2, OneColorError, CoinParse>:
  match rest:
    case Nil{}:
      Fail{BadAmount{}}
    case +i1 <> +rest2:
      coin_check.amt_done(amount_slot(i1), rest2, id_opt)

def coin_check.id_done(+r: Result<&2, &2, OneColorError, Maybe<&2, CoinId>>, +rest: +List<ScriptBin.Instruction>) -> Result<&2, &2, OneColorError, CoinParse>:
  match r:
    case Done{id_opt}:
      coin_check.amt(rest, id_opt)
    case Fail{e}:
      Fail{e}

def coin_check.instructions(+instrs: +List<ScriptBin.Instruction>, +bs: +List<U32>) -> Result<&2, &2, OneColorError, CoinParse>:
  match instrs:
    case Nil{}:
      Fail{BadId{}}
    case +i0 <> +rest:
      coin_check.id_done(id_slot(i0), rest)

def coin_check.script(+s: ScriptBin.Script, +bs: +List<U32>) -> Result<&2, &2, OneColorError, CoinParse>:
  match s:
    case ScriptBin.Script{instructions}:
      coin_check.instructions(instructions, bs)

def coin_check.parse(+r: Result<&2, &2, ScriptBin.ScriptError, ScriptBin.Script>, +bs: +List<U32>) -> Result<&2, &2, OneColorError, CoinParse>:
  match r:
    case Done{s}:
      coin_check.script(s, bs)
    case Fail{_}:
      Fail{ScriptParseFailed{}}

def coin_check(+bs: +List<U32>) -> Result<&2, &2, OneColorError, CoinParse>:
  coin_check.parse(ScriptBin.parse_script(bs), bs)


# ==============================================================================
# 2. TRANSFER - per-token-id conservation in an exact 128-bit domain


# ==============================================================================



type Add32Out is Data:
  Add32Out{lo: U32, hi: U32}



type Add64Out is Data:
  Add64Out{lo: U64.U64, hi: U64.U64}

# 32-bit limb add with carry-in and carry-out (0 or 1)


def bool_to_u32(+b: Bool) -> U32:
  match b:
    case True{}:
      1
    case False{}:
      0

def add64c.go3(+r1: Add32Out, +lo0: U32) -> Add64Out:
  match r1:
    case Add32Out{lo1, carry1}:
      Add64Out{U64.U64{lo0, lo1}, U64.U64{carry1, 0}}

def u64_nonzero.gate(+z: Bool) -> Bool:
  match z:
    case True{}:
      False{}
    case False{}:
      True{}

def zero128() -> Sum128:
  Sum128{U64.U64{0, 0}, U64.U64{0, 0}, False{}}

def cmp128.hi(+cmp: Cmp, +a_lo: U64.U64, +b_lo: U64.U64) -> Cmp:
  match cmp:
    case EQ{}:
      U64.cmp_u64(a_lo, b_lo)
    case _:
      cmp

def balance.sums.fin(+cmp: Cmp) -> Result<&2, &2, OneColorError, Unit>:
  match cmp:
    case GT{}:
      Fail{OverBalance{}}
    case _:
      Done{Unit{}}

def u32_add_carry(+x: U32, +y: U32, +cin: U32) -> U32:
  +s1 = U32.add(x, y)
  +c1 = bool_to_u32(U32.is_lt(s1, x))
  +s2 = U32.add(s1, cin)
  +c2 = bool_to_u32(U32.is_lt(s2, s1))
  U32.add(c1, c2)

def u64_nonzero(x: U64.U64) -> Bool:
  u64_nonzero.gate(U64.is_zero(x))

def cmp128.b(+a_lo: U64.U64, +a_hi: U64.U64, +b: Sum128) -> Cmp:
  match b:
    case Sum128{b_lo, b_hi, _}:
      cmp128.hi(U64.cmp_u64(a_hi, b_hi), a_lo, b_lo)

def balance.sums.gate(+over: Bool, +cmp: Cmp) -> Result<&2, &2, OneColorError, Unit>:
  match over:
    case True{}:
      Fail{OverBalance{}}
    case False{}:
      balance.sums.fin(cmp)

def add32c(+x: U32, +y: U32, +cin: U32) -> Add32Out:
  Add32Out{U32.add(U32.add(x, y), cin), u32_add_carry(x, y, cin)}

# 64-bit add with carry-out (0/1 as a U64 word)

def sum128_add.step2(+hi_out: Add64Out, +lo: U64.U64, +hi0_carry: U64.U64, +a_over: Bool, +b_over: Bool) -> Sum128:
  match hi_out:
    case Add64Out{hi, hi_carry}:
      Sum128{lo, hi, a_over || b_over || u64_nonzero(hi0_carry) || u64_nonzero(hi_carry)}

def cmp128(+a: Sum128, +b: Sum128) -> Cmp:
  match a:
    case Sum128{a_lo, a_hi, _}:
      cmp128.b(a_lo, a_hi, b)

def add64c.go2(+r0: Add32Out, +x1: U32, +y1: U32) -> Add64Out:
  match r0:
    case Add32Out{lo0, carry0}:
      add64c.go3(add32c(x1, y1, carry0), lo0)

def balance.sums(+si: Sum128, +so: Sum128) -> Result<&2, &2, OneColorError, Unit>:
  match si:
    case Sum128{_, _, si_over}:
      match so:
        case Sum128{_, _, so_over}:
          balance.sums.gate(si_over || so_over, cmp128(so, si))

def add64c.go(+x0: U32, +x1: U32, +y0: U32, +y1: U32) -> Add64Out:
  add64c.go2(add32c(x0, y0, 0), x1, y1)

def add64c(+x: U64.U64, +y: U64.U64) -> Add64Out:
  match x:
    case U64.U64{x0, x1}:
      match y:
        case U64.U64{y0, y1}:
          add64c.go(x0, x1, y0, y1)

def sum128_add.step(+lo_out: Add64Out, +hi0_out: Add64Out, +a_over: Bool, +b_over: Bool) -> Sum128:
  match lo_out:
    case Add64Out{lo, lo_carry}:
      match hi0_out:
        case Add64Out{hi0, hi0_carry}:
          sum128_add.step2(add64c(hi0, lo_carry), lo, hi0_carry, a_over, b_over)

def sum128_add(a: Sum128, b: Sum128) -> Sum128:
  match a:
    case Sum128{a_lo, a_hi, a_over}:
      match b:
        case Sum128{b_lo, b_hi, b_over}:
          sum128_add.step(add64c(a_lo, b_lo), add64c(a_hi, b_hi), a_over, b_over)

def sum128_of(+xs: +List<TokenAmount>, acc: Sum128) -> Sum128:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case TokenAmount{v}:
          sum128_of(t, sum128_add(acc, Sum128{v, U64.U64{0, 0}, False{}}))

def balance.authority(+refs: +List<CoinId>, +inputs: +List<TokenAmount>, +outputs: +List<TokenAmount>) -> Result<&2, &2, OneColorError, Unit>:
  match refs:
    case Nil{}:
      balance.sums(sum128_of(inputs, zero128()), sum128_of(outputs, zero128()))
    case _:
      Done{Unit{}}   # mint path: a valid same-token authority is spent; value need not be covered

def balance_check(+inputs: +List<TokenAmount>, +outputs: +List<TokenAmount>, +authority_refs: +List<CoinId>) -> Result<&2, &2, OneColorError, Unit>:
  balance.authority(authority_refs, inputs, outputs)


# ==============================================================================
# 3. PROOF REFERENCES - the defined display form of the coin id













# ==============================================================================
# BRC-162 fixes the display form as `<64 hex display-order txid>_<vout>`; the
# 32 txid bytes are REVERSED relative to the wire (internal/little-endian)
# order. A 32-byte id always renders with vout 0.














# ==============================================================================
# 4. Ports with typed unavailable results













# ==============================================================================














def coin_id_text(+id: CoinId) -> String:
  match id:
    case CoinId{txid, vout}:
      hex_of_bytes(reverse_bytes(txid), SNil{}) ++ SCon{Chr{95}, SNil{}} ++ u32_decimal(vout)

# ==============================================================================
# 5. Real ECDSA, Outpoint & 128-bit Conservation Verification
# (bsv-plan-proto-identity-markets-real)
# ==============================================================================

def coin_id_checked(+id: CoinId) -> Bool:
  match id:
    case CoinId{txid, vout}:
      Common.outpoint_ok(txid, vout)

def verify_signed_onecolor_transfer.sig(rs: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match rs:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"1Color transfer ECDSA signature invalid"}}

def verify_signed_onecolor_transfer.bal(rb: Result<&2, &2, OneColorError, Unit>, +digest32: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match rb:
    case Fail{_}: Fail{Common.Invalid{"1Color 128-bit token balance conservation failed"}}
    case Done{_}: verify_signed_onecolor_transfer.sig(Common.verify_der_ecdsa(digest32, sig_der, signer_pub, False{}))

def verify_signed_onecolor_transfer.gate(ok: Bool, +inputs: +List<TokenAmount>, +outputs: +List<TokenAmount>, +authority_refs: +List<CoinId>, +digest32: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid 1Color outpoint, digest, or signer public key"}}
    case True{}: verify_signed_onecolor_transfer.bal(balance_check(inputs, outputs, authority_refs), digest32, sig_der, signer_pub)

def verify_signed_onecolor_transfer(+coin_id: CoinId, +inputs: +List<TokenAmount>, +outputs: +List<TokenAmount>,
    +authority_refs: +List<CoinId>, +digest32: +List<U32>, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = coin_id_checked(coin_id) && Common.hash32_ok(digest32) && Common.bytes_ok(sig_der) && Common.sec_pubkey_ok(signer_pub)
  verify_signed_onecolor_transfer.gate(ok, inputs, outputs, authority_refs, digest32, sig_der, signer_pub)

def needed_backend_result() -> Result<&2, &2, OneColorError, Unit>:
  Fail{MissingDependency{}}

