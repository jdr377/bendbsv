import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as TBytes
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/beef_validate.bend as BeefValidate
import ../merkle/spv.bend as Spv
import ./inscriptions.bend as Inscriptions
import ./onecolor.bend as OneColor
import ./bsv21.bend as Bsv21

# ==============================================================================
# BSV-21 quantity and supplied validity proof validation (bsv-plan-bsv21-validity)
#
# References (pinned BRC text is authoritative):
#   ReferenceRepos/BRCs/tokens/0161.md  (BRC-161: BSV-21 Token Protocol)
#   ReferenceRepos/BRCs/tokens/0162.md  (BRC-162: 1Color Binary Encoding)
#   ReferenceRepos/BRCs/tokens/0163.md  (BRC-163: BSV-21 Basket & Metadata)
#   ReferenceRepos/BRCs/tokens/0176.md  (BRC-176: BSV-21 Validity Proof Packet)
#   ReferenceRepos/BRCs/transactions/0233.md (BRC-233: Subject BEEF)
#   ReferenceRepos/BRCs/transactions/0158.md (BRC-158: Outpoint BEEF)
#   ReferenceRepos/BRCs/transactions/0062.md (BRC-62: BEEF V1)
#   ReferenceRepos/BRCs/transactions/0096.md (BRC-96: BEEF V2)
#
# WHAT THIS MODULE IS
#   * Pure, supplied-evidence BSV-21 / 1Color validity proof evaluator.
#   * Parses BRC-176 envelopes (Subject BEEF 0x5709beef, Outpoint BEEF
#     0x16a7beef, Bare BEEF V1/V2) and explicitly rejects Atomic BEEF
#     (0x01010101).
#   * Verifies the underlying BEEF transaction graph, BUMP proofs, and
#     caller-supplied Spv.ChainView via BeefValidate.graph_verify BEFORE any
#     token rule runs. When require_trusted_spv is True, only GraphVerified{}
#     is accepted; unanchored/synthetic DAGs and agreement-only graphs fail
#     closed with UntrustedSpvAnchor{status}.
#   * Decodes outputs with BRC-176 precedence: BRC-162 binary 1Color first,
#     falling back to BRC-160 ord inscription ("application/bsv-20") + strict
#     BRC-161 JSON parser (all known fields must be JSON strings; unrecognized
#     keys ignored; decimal uint64 amt capped at 20 digits and 2^64 - 1;
#     never converts token amounts to unary Nat).
#   * Evaluates backward DAG lineage prove(outpoint) with:
#       - explicit active-stack cycle detection (CycleDetected{}),
#       - outpoint-keyed memoization across shared/diamond ancestors,
#       - duplicate-input rejection per transaction (DuplicateInput{}),
#       - exact 128-bit conservation sums (OneColor.Sum128, sticky overflow),
#       - strict authority rules (mint/auth require proven authority; auth and
#         burn inputs contribute 0 to value sum I; auth never relaxes JSON
#         transfer/burn conservation I >= O),
#       - explicit step/depth fuel policy (ResourceLimit{}).
#   * Reports in ProofReport the exact supplied proof context that established
#     validity (envelope, BEEF version, BeefValidate.GraphStatus, anchored and
#     agreement counts, SPV requirement, memo hits, and each proven subject's
#     script-decoded (outpoint, token_id, kind, amount, encoding)).
#   * Refuses untrusted external indexer claims (evaluate_indexer_claim always
#     returns Fail{UnverifiedClaimRejected{}}).
#   * Keeps BRC-163 basket metadata validation in a separate layer requiring
#     an already-proven ProvenSubject.
# ==============================================================================

# ==============================================================================
# 1. Core domain types
# ==============================================================================

type OutpointKey is Data:
  OutpointKey{txid_le: +List<U32>, vout: U32}

type TokenId is Data:
  TokenId{txid_le: +List<U32>, vout: U32}

type TokenEncoding is Data:
  JsonBsv21{}
  BinaryOneColor{}

type TokenKind is Data:
  DeployMint{}
  DeployAuth{}
  Mint{}
  Auth{}
  Transfer{}
  Burn{}
  BinaryValue{}

type DecodedToken is Data:
  DecodedToken{token_id: TokenId, kind: TokenKind, amount: U64.U64, encoding: TokenEncoding}

type EnvelopeKind is Data:
  SubjectBeefEnv{txid_le: +List<U32>}
  OutpointBeefEnv{outpoint: OutpointKey}
  BareBeefEnv{}

type BeefVersionKind is Data:
  BeefV1Kind{}
  BeefV2Kind{}

type Bsv21ValidError is Data:
  BadEnvelope{}
  AtomicBeefForbidden{}
  BadBeefWire{err: BeefWire.BeefWireError}
  BeefGraphInvalid{err: BeefValidate.GraphError}
  UntrustedSpvAnchor{status: BeefValidate.GraphStatus}
  MissingSubjectTx{}
  SubjectOutOfRange{}
  NotBsv21Output{}
  InvalidOperation{}
  DuplicateInput{}
  CycleDetected{}
  MissingAncestry{}
  ConservationViolation{}
  MissingAuthority{}
  AmountOverflow{}
  ResourceLimit{}
  BasketIneligible{}
  UnverifiedClaimRejected{}

type ProofContext is Data:
  ProofContext{
    chain_view: Spv.ChainView,
    known_txids: +List<+List<U32>>,
    require_trusted_spv: Bool,
    max_steps: Nat
  }

type ProvenSubject is Data:
  ProvenSubject{
    outpoint: OutpointKey,
    token_id: TokenId,
    kind: TokenKind,
    amount: U64.U64,
    encoding: TokenEncoding
  }

type ProofReport is Data:
  ProofReport{
    envelope: EnvelopeKind,
    beef_version: BeefVersionKind,
    graph_status: BeefValidate.GraphStatus,
    n_records: Nat,
    n_anchored: Nat,
    n_agreement: Nat,
    trusted_spv_required: Bool,
    memo_hits: Nat,
    subjects: +List<ProvenSubject>
  }

type IndexerClaim is Data:
  IndexerClaim{
    source: String,
    outpoint: OutpointKey,
    claimed_token_id: TokenId,
    claimed_amount: U64.U64,
    indexer_says_valid: Bool
  }

type BasketMetadata is Data:
  BasketMetadata{
    basket: String,
    satoshis: U64.U64,
    custom_instructions_len: Nat,
    tags: +List<String>
  }

type BasketVerified is Data:
  BasketVerified{
    basket: String,
    token_id: TokenId,
    amount: U64.U64
  }

type BagEntry is Data:
  BagRaw{txid_le: +List<U32>, tx: TBytes.TransactionBytes}
  BagTxidOnly{txid_le: +List<U32>}

type BagLookup is Data:
  FoundRaw{tx: TBytes.TransactionBytes}
  FoundTxidOnly{}
  FoundMissing{}

type DecodeOutcome is Data:
  DecodeNone{}
  DecodeErr{err: Bsv21ValidError}
  DecodeOk{tok: DecodedToken}

type PairBytes is Data:
  PairBytes{first: +List<U32>, rest: +List<U32>}

type ParsedEnvelope is Data:
  ParsedEnvelope{kind: EnvelopeKind, body: +List<U32>}

type ParsedBeef is Data:
  ParsedBeef{version: BeefVersionKind, beef: BeefWire.BeefV2}

type JsonStrOut is Data:
  JsonStrOut{bytes: +List<U32>, rest: +List<U32>}

type JsonObjFields is Data:
  JsonObjFields{
    p: Maybe<&2, +List<U32>>,
    op: Maybe<&2, +List<U32>>,
    id: Maybe<&2, +List<U32>>,
    amt: Maybe<&2, +List<U32>>
  }

type MemoOutcome is Data:
  MemoProven{tok: DecodedToken}
  MemoUnproven{err: Bsv21ValidError}

type MemoEntry is Data:
  MemoEntry{outpoint: OutpointKey, outcome: MemoOutcome}

type ProveFrame is Data:
  ProveFrame{
    outpoint: OutpointKey,
    tok: DecodedToken,
    tx: TBytes.TransactionBytes,
    rem_inputs: +List<TBytes.TxInBytes>,
    in_sum: OneColor.Sum128,
    has_auth: Bool,
    saw_missing: Bool,
    saw_txid_only: Bool
  }

type ProveOneResult is Data:
  ProveOneResult{
    outcome: MemoOutcome,
    memo: +List<MemoEntry>,
    memo_hits: Nat
  }

type ProveSubjectsResult is Data:
  ProveSubjectsResult{
    proven: +List<ProvenSubject>,
    memo_hits: Nat
  }

type OutputSumOut is Data:
  OutputSumOk{sum: OneColor.Sum128}
  OutputSumErr{err: Bsv21ValidError}

type SkipMode is Data:
  SkipVal{}
  SkipObjAfterVal{}
  SkipArrAfterVal{}

type KnownKey is Data:
  KeyP{}
  KeyOp{}
  KeyId{}
  KeyAmt{}
  KeyOther{}

type JsonFieldsStep is Data:
  JsonFieldsDone{fields: JsonObjFields, rest: +List<U32>}
  JsonFieldsErr{}

type ParsedOpTag is Data:
  OpTagDeployMint{}
  OpTagDeployAuth{}
  OpTagMint{}
  OpTagAuth{}
  OpTagTransfer{}
  OpTagBurn{}
  OpTagUnknown{}

type MagicKind is Data:
  MagicAtomic{}
  MagicSubject{}
  MagicOutpoint{}
  MagicBareV1{}
  MagicBareV2{}
  MagicUnknown{}

# ==============================================================================
# 2. Exact byte, list, U64, and Sum128 primitives (no Nat value magnitudes)
# ==============================================================================

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, acc: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          False{}
    case +ha <> ta:
      match b:
        case Nil{}:
          False{}
        case +hb <> tb:
          bytes_eq.go(ta, tb, acc && U32.is_eq(ha, hb))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def reverse_bytes.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      reverse_bytes.go(t, Con{h, acc})

def reverse_bytes(+xs: +List<U32>) -> +List<U32>:
  reverse_bytes.go(xs, Nil{})

def take_keep.go(n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> PairBytes:
  match n:
    case 0n:
      PairBytes{reverse_bytes(acc), xs}
    case 1n+p:
      match xs:
        case Nil{}:
          PairBytes{reverse_bytes(acc), Nil{}}
        case +h <> t:
          take_keep.go(p, t, Con{h, acc})

def take_keep(+xs: +List<U32>, n: Nat) -> PairBytes:
  take_keep.go(n, xs, Nil{})

def list_len_u32(+xs: +List<U32>, acc: Nat) -> Nat:
  match xs:
    case Nil{}:
      acc
    case _ <> t:
      list_len_u32(t, (acc + 1n : Nat))

def le32_scan(+xs: +List<U32>, acc: U32, +shift: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      le32_scan(t, U32.add(acc, U32.mul(U32.and(h, 255), shift)), U32.mul(shift, 256))

def outpoint_eq(+a: OutpointKey, +b: OutpointKey) -> Bool:
  match a:
    case OutpointKey{ta, va}:
      match b:
        case OutpointKey{tb, vb}:
          bytes_eq(ta, tb) && U32.is_eq(va, vb)

def token_id_eq(+a: TokenId, +b: TokenId) -> Bool:
  match a:
    case TokenId{ta, va}:
      match b:
        case TokenId{tb, vb}:
          bytes_eq(ta, tb) && U32.is_eq(va, vb)

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{alo, ahi}:
      match b:
        case U64.U64{blo, bhi}:
          U32.is_eq(alo, blo) && U32.is_eq(ahi, bhi)

def add_u64_to_sum128(+acc: OneColor.Sum128, +v: U64.U64) -> OneColor.Sum128:
  OneColor.sum128_add(acc, OneColor.Sum128{v, U64.U64{0, 0}, False{}})

def sum128_is_zero(+s: OneColor.Sum128) -> Bool:
  match s:
    case OneColor.Sum128{lo, hi, over}:
      U64.is_zero(lo) && U64.is_zero(hi) && Bool.not(over)

def check_conservation.cmp(c: Cmp) -> Result<&2, &2, Bsv21ValidError, Unit>:
  match c:
    case LT{}:
      Fail{ConservationViolation{}}
    case _:
      Done{Unit{}}

def check_conservation.gate(over: Bool, +c: Cmp) -> Result<&2, &2, Bsv21ValidError, Unit>:
  match over:
    case True{}:
      Fail{AmountOverflow{}}
    case False{}:
      check_conservation.cmp(c)

def check_conservation(+in_sum: OneColor.Sum128, +out_sum: OneColor.Sum128) -> Result<&2, &2, Bsv21ValidError, Unit>:
  match in_sum:
    case OneColor.Sum128{_, _, in_over}:
      match out_sum:
        case OneColor.Sum128{_, _, out_over}:
          check_conservation.gate(in_over || out_over, OneColor.cmp128(in_sum, out_sum))

# ==============================================================================
# 3. Canonical decimal U64 / U32 and lowercase hex token-id parsers
#    Explicit max-digit policy: 20 digits for uint64 (<= 2^64 - 1),
#    10 digits for uint32 (<= 2^32 - 1). Zero unary Nat value conversion.
# ==============================================================================

def is_ascii_digit(+c: U32) -> Bool:
  U32.is_ge(c, 48) && U32.is_le(c, 57)

def hex_nib.a(is_dec: Bool, +is_hex: Bool, +c: U32) -> Maybe<&2, U32>:
  match is_dec:
    case True{}:
      Some{U32.sub(c, 48)}
    case False{}:
      match is_hex:
        case True{}:
          Some{U32.sub(c, 87)}
        case False{}:
          None{}

def hex_nibble(+c: U32) -> Maybe<&2, U32>:
  hex_nib.a(U32.is_ge(c, 48) && U32.is_le(c, 57), U32.is_ge(c, 97) && U32.is_le(c, 102), c)

def parse_hex_pair(hi: Maybe<&2, U32>, lo: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match hi lo:
    case Some{a} Some{b}:
      Some{U32.add(U32.mul(a, 16), b)}
    case _ _:
      None{}

def parse_hex_32.step(rem: Nat, byte: Maybe<&2, U32>, +rest: +List<U32>, +acc: +List<U32>) -> Maybe<&2, +List<U32>>:
  match rem:
    case 0n:
      match byte:
        case None{}:
          None{}
        case Some{b}:
          match rest:
            case Nil{}:
              Some{reverse_bytes(Con{b, acc})}
            case _:
              None{}
    case 1n+p:
      match byte:
        case None{}:
          None{}
        case Some{b}:
          match rest:
            case +h1 <> (+h2 <> t):
              parse_hex_32.step(p, parse_hex_pair(hex_nibble(h1), hex_nibble(h2)), t, Con{b, acc})
            case _:
              None{}

def parse_hex_32(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case +h1 <> (+h2 <> t):
      parse_hex_32.step(31n, parse_hex_pair(hex_nibble(h1), hex_nibble(h2)), t, Nil{})
    case _:
      None{}

def u64_mul10_add.step4(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{AmountOverflow{}}
    case Done{v}:
      Done{v}

def u64_mul10_add.step3(r: Result<&2, &2, U64.AmountError, U64.U64>, +d: U32) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{AmountOverflow{}}
    case Done{x10}:
      u64_mul10_add.step4(U64.add(x10, U64.U64{d, 0}))

def u64_mul10_add.step2(r: Result<&2, &2, U64.AmountError, U64.U64>, +x2: U64.U64, +d: U32) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{AmountOverflow{}}
    case Done{x8}:
      u64_mul10_add.step3(U64.add(x8, x2), d)

def u64_mul10_add.step1(r: Result<&2, &2, U64.AmountError, U64.U64>, +x2: U64.U64, +d: U32) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{AmountOverflow{}}
    case Done{+x4}:
      u64_mul10_add.step2(U64.add(x4, x4), x2, d)

def u64_mul10_add.step0(r: Result<&2, &2, U64.AmountError, U64.U64>, +d: U32) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{AmountOverflow{}}
    case Done{+x2}:
      u64_mul10_add.step1(U64.add(x2, x2), x2, d)

def u64_mul10_add(+acc: U64.U64, +d: U32) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  u64_mul10_add.step0(U64.add(acc, acc), d)

def all_digits(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      True{}
    case +h <> t:
      is_ascii_digit(h) && all_digits(t)

def parse_dec_u64.over_or_bad(digits_ok: Bool) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match digits_ok:
    case True{}:
      Fail{AmountOverflow{}}
    case False{}:
      Fail{InvalidOperation{}}

def parse_dec_u64.step_gate(is_dig: Bool, +h: U32, +acc: U64.U64) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match is_dig:
    case False{}:
      Fail{InvalidOperation{}}
    case True{}:
      u64_mul10_add(acc, U32.sub(h, 48))

def parse_dec_u64.step(r: Result<&2, &2, Bsv21ValidError, U64.U64>, +t: +List<U32>) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match r:
    case Done{next}:
      Done{next}
    case Fail{InvalidOperation{}}:
      Fail{InvalidOperation{}}
    case Fail{_}:
      parse_dec_u64.over_or_bad(all_digits(t))

def parse_dec_u64.loop(fuel: Nat, +bs: +List<U32>, step: Result<&2, &2, Bsv21ValidError, U64.U64>) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match fuel:
    case 0n:
      match bs:
        case Nil{}:
          step
        case +h <> t:
          match step:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              parse_dec_u64.over_or_bad(is_ascii_digit(h) && all_digits(t))
    case 1n+p:
      match bs:
        case Nil{}:
          step
        case +h <> +t:
          match step:
            case Fail{e}:
              Fail{e}
            case Done{acc}:
              parse_dec_u64.loop(p, t, parse_dec_u64.step(parse_dec_u64.step_gate(is_ascii_digit(h), h, acc), t))

def parse_dec_u64.zero_tail(+t: +List<U32>) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match t:
    case Nil{}:
      Done{U64.U64{0, 0}}
    case _:
      Fail{InvalidOperation{}}

def parse_dec_u64.head(is_zero: Bool, +is_dig: Bool, +h: U32, +t: +List<U32>) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match is_zero:
    case True{}:
      parse_dec_u64.zero_tail(t)
    case False{}:
      match is_dig:
        case False{}:
          Fail{InvalidOperation{}}
        case True{}:
          parse_dec_u64.loop(19n, t, Done{U64.U64{U32.sub(h, 48), 0}})

def parse_decimal_u64_strict(+bs: +List<U32>) -> Result<&2, &2, Bsv21ValidError, U64.U64>:
  match bs:
    case Nil{}:
      Fail{InvalidOperation{}}
    case +h <> t:
      parse_dec_u64.head(U32.is_eq(h, 48), is_ascii_digit(h), h, t)

def u64_to_u32_opt(hi_zero: Bool, +lo: U32) -> Maybe<&2, U32>:
  match hi_zero:
    case True{}:
      Some{lo}
    case False{}:
      None{}

def parse_dec_u32.finish(r: Result<&2, &2, Bsv21ValidError, U64.U64>) -> Maybe<&2, U32>:
  match r:
    case Fail{_}:
      None{}
    case Done{U64.U64{lo, hi}}:
      u64_to_u32_opt(U32.is_eq(hi, 0), lo)

def parse_decimal_u32_strict(+bs: +List<U32>) -> Maybe<&2, U32>:
  parse_dec_u32.finish(parse_decimal_u64_strict(bs))

def parse_token_id.vout(tx_disp: Maybe<&2, +List<U32>>, vout_opt: Maybe<&2, U32>) -> Maybe<&2, TokenId>:
  match tx_disp vout_opt:
    case Some{disp} Some{vout}:
      Some{TokenId{reverse_bytes(disp), vout}}
    case _ _:
      None{}

def parse_token_id.sep(is_under: Bool, +hex_part: +List<U32>, +vout_part: +List<U32>) -> Maybe<&2, TokenId>:
  match is_under:
    case False{}:
      None{}
    case True{}:
      parse_token_id.vout(parse_hex_32(hex_part), parse_decimal_u32_strict(vout_part))

def parse_token_id.split(pair: PairBytes) -> Maybe<&2, TokenId>:
  match pair:
    case PairBytes{hex_part, rest}:
      match rest:
        case +sep <> vout_part:
          parse_token_id.sep(U32.is_eq(sep, 95), hex_part, vout_part)
        case Nil{}:
          None{}

def parse_token_id_str(+bs: +List<U32>) -> Maybe<&2, TokenId>:
  parse_token_id.split(take_keep(bs, 64n))

# ==============================================================================
# 4. Strict BRC-161 flat JSON object parser (pure Bend, bounded skip depth)
# ==============================================================================

def is_json_ws(+c: U32) -> Bool:
  U32.is_eq(c, 32) || U32.is_eq(c, 9) || U32.is_eq(c, 10) || U32.is_eq(c, 13)

def skip_ws.go(+t: +List<U32>, ws: Bool, +h: U32) -> +List<U32>:
  match t:
    case Nil{}:
      match ws:
        case True{}:
          Nil{}
        case False{}:
          Con{h, Nil{}}
    case +h2 <> t2:
      match ws:
        case True{}:
          skip_ws.go(t2, is_json_ws(h2), h2)
        case False{}:
          Con{h, Con{h2, t2}}

def skip_ws(+bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +h <> t:
      skip_ws.go(t, is_json_ws(h), h)

def is_hex_any(+c: U32) -> Bool:
  (U32.is_ge(c, 48) && U32.is_le(c, 57)) || (U32.is_ge(c, 97) && U32.is_le(c, 102)) || (U32.is_ge(c, 65) && U32.is_le(c, 70))

def hex_any_val.hi(is_lo: Bool, c: U32) -> U32:
  match is_lo:
    case True{}:
      U32.sub(c, 87)
    case False{}:
      U32.sub(c, 55)

def hex_any_val.dec(is_dec: Bool, +c: U32) -> U32:
  match is_dec:
    case True{}:
      U32.sub(c, 48)
    case False{}:
      hex_any_val.hi(U32.is_ge(c, 97) && U32.is_le(c, 102), c)

def hex_any_val(+c: U32) -> U32:
  hex_any_val.dec(U32.is_ge(c, 48) && U32.is_le(c, 57), c)

def encode_u4_cp.mid(is_2b: Bool, +cp: U32, +rest: +List<U32>, +acc: +List<U32>) -> JsonStrOut:
  match is_2b:
    case True{}:
      JsonStrOut{Con{U32.add(128, U32.and(cp, 63)), Con{U32.add(192, U32.shrn(cp, 6n)), acc}}, rest}
    case False{}:
      JsonStrOut{Con{U32.add(128, U32.and(cp, 63)), Con{U32.add(128, U32.and(U32.shrn(cp, 6n), 63)), Con{U32.add(224, U32.shrn(cp, 12n)), acc}}}, rest}

def encode_u4_cp.lo(is_1b: Bool, +cp: U32, +rest: +List<U32>, +acc: +List<U32>) -> JsonStrOut:
  match is_1b:
    case True{}:
      JsonStrOut{Con{cp, acc}, rest}
    case False{}:
      encode_u4_cp.mid(U32.is_lt(cp, 2048), cp, rest, acc)

def parse_json_str.u4(ok: Bool, +a: U32, +b: U32, +c: U32, +d: U32, +rest: +List<U32>, +acc: +List<U32>) -> Maybe<&2, JsonStrOut>:
  match ok:
    case False{}:
      None{}
    case True{}:
      +cp = U32.add(U32.mul(hex_any_val(a), 4096), U32.add(U32.mul(hex_any_val(b), 256), U32.add(U32.mul(hex_any_val(c), 16), hex_any_val(d))))
      Some{encode_u4_cp.lo(U32.is_lt(cp, 128), cp, rest, acc)}

def esc_simple_pick(is_q: Bool, +is_bs: Bool, +is_sl: Bool, +is_b: Bool, +is_f: Bool, +is_n: Bool, +is_r: Bool, +is_t: Bool) -> Maybe<&2, U32>:
  match is_q:
    case True{}:
      Some{34}
    case False{}:
      match is_bs:
        case True{}:
          Some{92}
        case False{}:
          match is_sl:
            case True{}:
              Some{47}
            case False{}:
              match is_b:
                case True{}:
                  Some{8}
                case False{}:
                  match is_f:
                    case True{}:
                      Some{12}
                    case False{}:
                      match is_n:
                        case True{}:
                          Some{10}
                        case False{}:
                          match is_r:
                            case True{}:
                              Some{13}
                            case False{}:
                              match is_t:
                                case True{}:
                                  Some{9}
                                case False{}:
                                  None{}

def parse_json_str.esc_simple(+c: U32) -> Maybe<&2, U32>:
  esc_simple_pick(U32.is_eq(c, 34), U32.is_eq(c, 92), U32.is_eq(c, 47), U32.is_eq(c, 98), U32.is_eq(c, 102), U32.is_eq(c, 110), U32.is_eq(c, 114), U32.is_eq(c, 116))

type StrStep is Data:
  StrDone{out: JsonStrOut}
  StrCont{rest: +List<U32>, acc: +List<U32>}
  StrFail{}

def str_step.u4_res(r: Maybe<&2, JsonStrOut>) -> StrStep:
  match r:
    case None{}:
      StrFail{}
    case Some{JsonStrOut{nacc, nrest}}:
      StrCont{nrest, nacc}

def str_step.esc_res(r: Maybe<&2, U32>, +et: +List<U32>, +acc: +List<U32>) -> StrStep:
  match r:
    case None{}:
      StrFail{}
    case Some{ch}:
      StrCont{et, Con{ch, acc}}

def str_step.esc_kind(is_u: Bool, +e: U32, +et: +List<U32>, +acc: +List<U32>) -> StrStep:
  match is_u:
    case True{}:
      match et:
        case +u1 <> (+u2 <> (+u3 <> (+u4 <> ur))):
          str_step.u4_res(parse_json_str.u4(is_hex_any(u1) && is_hex_any(u2) && is_hex_any(u3) && is_hex_any(u4), u1, u2, u3, u4, ur, acc))
        case _:
          StrFail{}
    case False{}:
      str_step.esc_res(parse_json_str.esc_simple(e), et, acc)

def str_step.char(is_quote: Bool, +is_esc: Bool, +is_ctrl: Bool, +h: U32, +t: +List<U32>, +acc: +List<U32>) -> StrStep:
  match is_quote:
    case True{}:
      StrDone{JsonStrOut{reverse_bytes(acc), t}}
    case False{}:
      match is_esc:
        case True{}:
          match t:
            case Nil{}:
              StrFail{}
            case +e <> et:
              str_step.esc_kind(U32.is_eq(e, 117), e, et, acc)
        case False{}:
          match is_ctrl:
            case True{}:
              StrFail{}
            case False{}:
              StrCont{t, Con{h, acc}}

def str_step_one(+bs: +List<U32>, +acc: +List<U32>) -> StrStep:
  match bs:
    case Nil{}:
      StrFail{}
    case +h <> t:
      str_step.char(U32.is_eq(h, 34), U32.is_eq(h, 92), U32.is_lt(h, 32), h, t, acc)

def parse_json_str.loop(fuel: Nat, step: StrStep) -> Maybe<&2, JsonStrOut>:
  match fuel:
    case 0n:
      match step:
        case StrDone{out}:
          Some{out}
        case _:
          None{}
    case 1n+p:
      match step:
        case StrFail{}:
          None{}
        case StrDone{out}:
          Some{out}
        case StrCont{rest, acc}:
          parse_json_str.loop(p, str_step_one(rest, acc))

def parse_json_str.open(is_q: Bool, +t: +List<U32>) -> Maybe<&2, JsonStrOut>:
  match is_q:
    case True{}:
      parse_json_str.loop(list_len_u32(t, 0n), str_step_one(t, Nil{}))
    case False{}:
      None{}

def parse_json_str(+bs: +List<U32>) -> Maybe<&2, JsonStrOut>:
  match bs:
    case Nil{}:
      None{}
    case +h <> t:
      parse_json_str.open(U32.is_eq(h, 34), t)

def skip_json_lit.cmp(+tl: +List<U32>, eq: Bool, +tb: +List<U32>) -> Maybe<&2, +List<U32>>:
  match tl:
    case Nil{}:
      match eq:
        case True{}:
          Some{tb}
        case False{}:
          None{}
    case +hl2 <> tl2:
      match eq:
        case False{}:
          None{}
        case True{}:
          match tb:
            case Nil{}:
              None{}
            case +hb2 <> tb2:
              skip_json_lit.cmp(tl2, U32.is_eq(hb2, hl2), tb2)

def skip_json_lit(+lit: +List<U32>, +bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match lit:
    case Nil{}:
      Some{bs}
    case +hl <> tl:
      match bs:
        case Nil{}:
          None{}
        case +hb <> tb:
          skip_json_lit.cmp(tl, U32.is_eq(hb, hl), tb)

def is_num_char(+c: U32) -> Bool:
  is_ascii_digit(c) || U32.is_eq(c, 45) || U32.is_eq(c, 43) || U32.is_eq(c, 46) || U32.is_eq(c, 101) || U32.is_eq(c, 69)

def skip_json_num.go(+t: +List<U32>, keep: Bool, +h: U32) -> +List<U32>:
  match t:
    case Nil{}:
      match keep:
        case True{}:
          Nil{}
        case False{}:
          Con{h, Nil{}}
    case +h2 <> t2:
      match keep:
        case False{}:
          Con{h, Con{h2, t2}}
        case True{}:
          skip_json_num.go(t2, is_num_char(h2), h2)

def skip_json_num.start(ok: Bool, +t: +List<U32>) -> Maybe<&2, +List<U32>>:
  match ok:
    case False{}:
      None{}
    case True{}:
      match t:
        case Nil{}:
          Some{Nil{}}
        case +h2 <> t2:
          Some{skip_json_num.go(t2, is_num_char(h2), h2)}

def skip_json_num(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}:
      None{}
    case +h <> t:
      skip_json_num.start(is_ascii_digit(h) || U32.is_eq(h, 45), t)

type SkipStep is Data:
  SkipStepOk{rest: +List<U32>, stack: +List<SkipMode>}
  SkipStepFail{}

def skip_obj_colon(is_col: Bool, +after_col: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match is_col:
    case True{}:
      SkipStepOk{after_col, Con{SkipVal{}, Con{SkipObjAfterVal{}, srest}}}
    case False{}:
      SkipStepFail{}

def skip_obj_after_key(+after_k: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match after_k:
    case +col <> after_col:
      skip_obj_colon(U32.is_eq(col, 58), after_col, srest)
    case Nil{}:
      SkipStepFail{}

def skip_obj_key_res(r: Maybe<&2, JsonStrOut>, +srest: +List<SkipMode>) -> SkipStep:
  match r:
    case None{}:
      SkipStepFail{}
    case Some{JsonStrOut{_, after_k}}:
      skip_obj_after_key(skip_ws(after_k), srest)

def skip_obj_open.check(is_close: Bool, +s2: +List<U32>, +r2: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match is_close:
    case True{}:
      SkipStepOk{r2, srest}
    case False{}:
      skip_obj_key_res(parse_json_str(s2), srest)

def skip_obj_open(+s2: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match s2:
    case Nil{}:
      SkipStepFail{}
    case +c <> +r2:
      skip_obj_open.check(U32.is_eq(c, 125), Con{c, r2}, r2, srest)

def skip_arr_open.check(is_close: Bool, +s2: +List<U32>, +r2: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match is_close:
    case True{}:
      SkipStepOk{r2, srest}
    case False{}:
      SkipStepOk{s2, Con{SkipVal{}, Con{SkipArrAfterVal{}, srest}}}

def skip_arr_open(+s2: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match s2:
    case Nil{}:
      SkipStepFail{}
    case +c <> +r2:
      skip_arr_open.check(U32.is_eq(c, 93), Con{c, r2}, r2, srest)

def skip_lit_res(r: Maybe<&2, +List<U32>>, +srest: +List<SkipMode>) -> SkipStep:
  match r:
    case None{}:
      SkipStepFail{}
    case Some{rest}:
      SkipStepOk{rest, srest}

def skip_str_res(r: Maybe<&2, JsonStrOut>, +srest: +List<SkipMode>) -> SkipStep:
  match r:
    case None{}:
      SkipStepFail{}
    case Some{JsonStrOut{_, rest}}:
      SkipStepOk{rest, srest}

type JsonValStart is Data:
  StartStr{}
  StartObj{}
  StartArr{}
  StartTrue{}
  StartFalse{}
  StartNull{}
  StartOther{}

def classify_val_start.pick(q: Bool, +ob: Bool, +ar: Bool, +tr: Bool, +fa: Bool, +nu: Bool) -> JsonValStart:
  match q:
    case True{}:
      StartStr{}
    case False{}:
      match ob:
        case True{}:
          StartObj{}
        case False{}:
          match ar:
            case True{}:
              StartArr{}
            case False{}:
              match tr:
                case True{}:
                  StartTrue{}
                case False{}:
                  match fa:
                    case True{}:
                      StartFalse{}
                    case False{}:
                      match nu:
                        case True{}:
                          StartNull{}
                        case False{}:
                          StartOther{}

def classify_val_start(+h: U32) -> JsonValStart:
  classify_val_start.pick(U32.is_eq(h, 34), U32.is_eq(h, 123), U32.is_eq(h, 91), U32.is_eq(h, 116), U32.is_eq(h, 102), U32.is_eq(h, 110))

def skip_val_dispatch(k: JsonValStart, +s: +List<U32>, +t: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match k:
    case StartStr{}:
      skip_str_res(parse_json_str.loop(list_len_u32(t, 0n), str_step_one(t, Nil{})), srest)
    case StartObj{}:
      skip_obj_open(skip_ws(t), srest)
    case StartArr{}:
      skip_arr_open(skip_ws(t), srest)
    case StartTrue{}:
      skip_lit_res(skip_json_lit([114, 117, 101], t), srest)
    case StartFalse{}:
      skip_lit_res(skip_json_lit([97, 108, 115, 101], t), srest)
    case StartNull{}:
      skip_lit_res(skip_json_lit([117, 108, 108], t), srest)
    case StartOther{}:
      skip_lit_res(skip_json_num(s), srest)

def skip_obj_after.check(is_close: Bool, +is_comma: Bool, +r: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match is_close:
    case True{}:
      SkipStepOk{r, srest}
    case False{}:
      match is_comma:
        case True{}:
          skip_obj_key_res(parse_json_str(skip_ws(r)), srest)
        case False{}:
          SkipStepFail{}

def skip_arr_after.check(is_close: Bool, +is_comma: Bool, +r: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match is_close:
    case True{}:
      SkipStepOk{r, srest}
    case False{}:
      match is_comma:
        case True{}:
          SkipStepOk{r, Con{SkipVal{}, Con{SkipArrAfterVal{}, srest}}}
        case False{}:
          SkipStepFail{}

def skip_one_step(mode: SkipMode, +s: +List<U32>, +srest: +List<SkipMode>) -> SkipStep:
  match mode:
    case SkipVal{}:
      match s:
        case Nil{}:
          SkipStepFail{}
        case +h <> +t:
          skip_val_dispatch(classify_val_start(h), Con{h, t}, t, srest)
    case SkipObjAfterVal{}:
      match s:
        case Nil{}:
          SkipStepFail{}
        case +c <> r:
          skip_obj_after.check(U32.is_eq(c, 125), U32.is_eq(c, 44), r, srest)
    case SkipArrAfterVal{}:
      match s:
        case Nil{}:
          SkipStepFail{}
        case +c <> r:
          skip_arr_after.check(U32.is_eq(c, 93), U32.is_eq(c, 44), r, srest)

def skip_json_value.loop(fuel: Nat, step: SkipStep) -> Maybe<&2, +List<U32>>:
  match fuel:
    case 0n:
      match step:
        case SkipStepOk{bs, Nil{}}:
          Some{bs}
        case _:
          None{}
    case 1n+p:
      match step:
        case SkipStepFail{}:
          None{}
        case SkipStepOk{bs, stack}:
          match stack:
            case Nil{}:
              Some{bs}
            case mode <> srest:
              skip_json_value.loop(p, skip_one_step(mode, skip_ws(bs), srest))

def skip_json_value(+bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  skip_json_value.loop(256n, SkipStepOk{bs, Con{SkipVal{}, Nil{}}})

def classify_key.pick(is_p: Bool, +is_op: Bool, +is_id: Bool, +is_amt: Bool) -> KnownKey:
  match is_p:
    case True{}:
      KeyP{}
    case False{}:
      match is_op:
        case True{}:
          KeyOp{}
        case False{}:
          match is_id:
            case True{}:
              KeyId{}
            case False{}:
              match is_amt:
                case True{}:
                  KeyAmt{}
                case False{}:
                  KeyOther{}

def classify_key(+k: +List<U32>) -> KnownKey:
  classify_key.pick(bytes_eq(k, [112]), bytes_eq(k, [111, 112]), bytes_eq(k, [105, 100]), bytes_eq(k, [97, 109, 116]))

def set_known_field(k: KnownKey, +val: +List<U32>, +f: JsonObjFields) -> JsonObjFields:
  match k:
    case KeyP{}:
      match f:
        case JsonObjFields{_, op, id, amt}:
          JsonObjFields{Some{val}, op, id, amt}
    case KeyOp{}:
      match f:
        case JsonObjFields{p, _, id, amt}:
          JsonObjFields{p, Some{val}, id, amt}
    case KeyId{}:
      match f:
        case JsonObjFields{p, op, _, amt}:
          JsonObjFields{p, op, Some{val}, amt}
    case KeyAmt{}:
      match f:
        case JsonObjFields{p, op, id, _}:
          JsonObjFields{p, op, id, Some{val}}
    case KeyOther{}:
      f

type ObjIter is Data:
  ObjIterDone{fields: JsonObjFields, rest: +List<U32>}
  ObjIterNext{rest: +List<U32>, acc: JsonObjFields}
  ObjIterErr{}

def obj_after_val.check(is_close: Bool, +is_comma: Bool, +rest: +List<U32>, +acc: JsonObjFields) -> ObjIter:
  match is_close:
    case True{}:
      ObjIterDone{acc, rest}
    case False{}:
      match is_comma:
        case True{}:
          ObjIterNext{rest, acc}
        case False{}:
          ObjIterErr{}

def obj_after_val(+s: +List<U32>, +acc: JsonObjFields) -> ObjIter:
  match s:
    case Nil{}:
      ObjIterErr{}
    case +sep <> rest:
      obj_after_val.check(U32.is_eq(sep, 125), U32.is_eq(sep, 44), rest, acc)

def obj_other_val(r: Maybe<&2, +List<U32>>, +acc: JsonObjFields) -> ObjIter:
  match r:
    case None{}:
      ObjIterErr{}
    case Some{after_v}:
      obj_after_val(skip_ws(after_v), acc)

def obj_known_val(r: Maybe<&2, JsonStrOut>, +kk: KnownKey, +acc: JsonObjFields) -> ObjIter:
  match r:
    case None{}:
      ObjIterErr{}
    case Some{JsonStrOut{val, after_v}}:
      obj_after_val(skip_ws(after_v), set_known_field(kk, val, acc))

def obj_dispatch_val(kk: KnownKey, +val_s: +List<U32>, +acc: JsonObjFields) -> ObjIter:
  match kk:
    case KeyOther{}:
      obj_other_val(skip_json_value(val_s), acc)
    case KeyP{}:
      obj_known_val(parse_json_str(val_s), KeyP{}, acc)
    case KeyOp{}:
      obj_known_val(parse_json_str(val_s), KeyOp{}, acc)
    case KeyId{}:
      obj_known_val(parse_json_str(val_s), KeyId{}, acc)
    case KeyAmt{}:
      obj_known_val(parse_json_str(val_s), KeyAmt{}, acc)

def obj_colon(is_col: Bool, +key: +List<U32>, +after_col: +List<U32>, +acc: JsonObjFields) -> ObjIter:
  match is_col:
    case False{}:
      ObjIterErr{}
    case True{}:
      obj_dispatch_val(classify_key(key), skip_ws(after_col), acc)

def obj_after_key(+key: +List<U32>, +s: +List<U32>, +acc: JsonObjFields) -> ObjIter:
  match s:
    case Nil{}:
      ObjIterErr{}
    case +col <> after_col:
      obj_colon(U32.is_eq(col, 58), key, after_col, acc)

def obj_key_res(r: Maybe<&2, JsonStrOut>, +acc: JsonObjFields) -> ObjIter:
  match r:
    case None{}:
      ObjIterErr{}
    case Some{JsonStrOut{key, after_k}}:
      obj_after_key(key, skip_ws(after_k), acc)

def parse_json_obj.loop(fuel: Nat, iter: ObjIter) -> JsonFieldsStep:
  match fuel:
    case 0n:
      match iter:
        case ObjIterDone{fields, rest}:
          JsonFieldsDone{fields, rest}
        case _:
          JsonFieldsErr{}
    case 1n+p:
      match iter:
        case ObjIterErr{}:
          JsonFieldsErr{}
        case ObjIterDone{fields, rest}:
          JsonFieldsDone{fields, rest}
        case ObjIterNext{bs, acc}:
          parse_json_obj.loop(p, obj_key_res(parse_json_str(skip_ws(bs)), acc))

def parse_json_obj.check_nil(+rest: +List<U32>, +fields: JsonObjFields) -> Maybe<&2, JsonObjFields>:
  match rest:
    case Nil{}:
      Some{fields}
    case _:
      None{}

def parse_json_obj.finish(step: JsonFieldsStep) -> Maybe<&2, JsonObjFields>:
  match step:
    case JsonFieldsErr{}:
      None{}
    case JsonFieldsDone{fields, rest}:
      parse_json_obj.check_nil(skip_ws(rest), fields)

def empty_json_fields() -> JsonObjFields:
  +none_p : Maybe<&2, +List<U32>> = None{}
  +none_op : Maybe<&2, +List<U32>> = None{}
  +none_id : Maybe<&2, +List<U32>> = None{}
  +none_amt : Maybe<&2, +List<U32>> = None{}
  JsonObjFields{none_p, none_op, none_id, none_amt}

def parse_bsv21_json.body(is_close: Bool, +s2: +List<U32>, +r2: +List<U32>) -> Maybe<&2, JsonObjFields>:
  match is_close:
    case True{}:
      parse_json_obj.check_nil(skip_ws(r2), empty_json_fields())
    case False{}:
      parse_json_obj.finish(parse_json_obj.loop(128n, ObjIterNext{s2, empty_json_fields()}))

def parse_bsv21_json.after_open(+s2: +List<U32>) -> Maybe<&2, JsonObjFields>:
  match s2:
    case Nil{}:
      None{}
    case +c <> +r2:
      parse_bsv21_json.body(U32.is_eq(c, 125), Con{c, r2}, r2)

def parse_bsv21_json.open(is_open: Bool, +t: +List<U32>) -> Maybe<&2, JsonObjFields>:
  match is_open:
    case False{}:
      None{}
    case True{}:
      parse_bsv21_json.after_open(skip_ws(t))

def parse_bsv21_json.start(+s: +List<U32>) -> Maybe<&2, JsonObjFields>:
  match s:
    case Nil{}:
      None{}
    case +h <> t:
      parse_bsv21_json.open(U32.is_eq(h, 123), t)

def parse_bsv21_json(+bs: +List<U32>) -> Maybe<&2, JsonObjFields>:
  parse_bsv21_json.start(skip_ws(bs))

# ==============================================================================
# 5. Output decoder (BRC-176 §Decode: 1Color binary wins over BRC-161 JSON)
# ==============================================================================

def ct_bsv20() -> +List<U32>:
  [97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 98, 115, 118, 45, 50, 48]

def proto_bsv20() -> +List<U32>:
  [98, 115, 118, 45, 50, 48]

def op_deploy_mint() -> +List<U32>:
  [100, 101, 112, 108, 111, 121, 43, 109, 105, 110, 116]

def op_deploy_auth() -> +List<U32>:
  [100, 101, 112, 108, 111, 121, 43, 97, 117, 116, 104]

def op_mint() -> +List<U32>:
  [109, 105, 110, 116]

def op_auth() -> +List<U32>:
  [97, 117, 116, 104]

def op_transfer() -> +List<U32>:
  [116, 114, 97, 110, 115, 102, 101, 114]

def op_burn() -> +List<U32>:
  [98, 117, 114, 110]

def classify_op.pick(dm: Bool, +da: Bool, +m: Bool, +a: Bool, +tr: Bool, +bu: Bool) -> ParsedOpTag:
  match dm:
    case True{}:
      OpTagDeployMint{}
    case False{}:
      match da:
        case True{}:
          OpTagDeployAuth{}
        case False{}:
          match m:
            case True{}:
              OpTagMint{}
            case False{}:
              match a:
                case True{}:
                  OpTagAuth{}
                case False{}:
                  match tr:
                    case True{}:
                      OpTagTransfer{}
                    case False{}:
                      match bu:
                        case True{}:
                          OpTagBurn{}
                        case False{}:
                          OpTagUnknown{}

def classify_op(+op: +List<U32>) -> ParsedOpTag:
  classify_op.pick(
    bytes_eq(op, op_deploy_mint()),
    bytes_eq(op, op_deploy_auth()),
    bytes_eq(op, op_mint()),
    bytes_eq(op, op_auth()),
    bytes_eq(op, op_transfer()),
    bytes_eq(op, op_burn())
  )

def decode_json_amt_res(r: Result<&2, &2, Bsv21ValidError, U64.U64>, +kind: TokenKind, +tid: TokenId) -> DecodeOutcome:
  match r:
    case Fail{e}:
      DecodeErr{e}
    case Done{val}:
      DecodeOk{DecodedToken{tid, kind, val, JsonBsv21{}}}

def decode_json_amt_req(+kind: TokenKind, +tid: TokenId, amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match amt_opt:
    case None{}:
      DecodeErr{InvalidOperation{}}
    case Some{amt_bs}:
      decode_json_amt_res(parse_decimal_u64_strict(amt_bs), kind, tid)

def decode_json_no_amt(+kind: TokenKind, +tid: TokenId, amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match amt_opt:
    case Some{_}:
      DecodeErr{InvalidOperation{}}
    case None{}:
      DecodeOk{DecodedToken{tid, kind, U64.U64{0, 0}, JsonBsv21{}}}

def decode_json_tid_res(tid_opt: Maybe<&2, TokenId>, +kind: TokenKind, +need_amt: Bool, +amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match tid_opt:
    case None{}:
      DecodeErr{InvalidOperation{}}
    case Some{tid}:
      match need_amt:
        case True{}:
          decode_json_amt_req(kind, tid, amt_opt)
        case False{}:
          decode_json_no_amt(kind, tid, amt_opt)

def decode_json_with_id(+kind: TokenKind, +need_amt: Bool, id_opt: Maybe<&2, +List<U32>>, +amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match id_opt:
    case None{}:
      DecodeErr{InvalidOperation{}}
    case Some{id_bs}:
      decode_json_tid_res(parse_token_id_str(id_bs), kind, need_amt, amt_opt)

def decode_json_deploy(id_opt: Maybe<&2, +List<U32>>, +need_amt: Bool, +kind: TokenKind, +self_tid: TokenId, +amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match id_opt:
    case Some{_}:
      DecodeErr{InvalidOperation{}}
    case None{}:
      match need_amt:
        case True{}:
          decode_json_amt_req(kind, self_tid, amt_opt)
        case False{}:
          decode_json_no_amt(kind, self_tid, amt_opt)

def decode_json_op_tag(tag: ParsedOpTag, +self_tid: TokenId, +id_opt: Maybe<&2, +List<U32>>, +amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match tag:
    case OpTagDeployMint{}:
      decode_json_deploy(id_opt, True{}, DeployMint{}, self_tid, amt_opt)
    case OpTagDeployAuth{}:
      decode_json_deploy(id_opt, False{}, DeployAuth{}, self_tid, amt_opt)
    case OpTagMint{}:
      decode_json_with_id(Mint{}, True{}, id_opt, amt_opt)
    case OpTagAuth{}:
      decode_json_with_id(Auth{}, False{}, id_opt, amt_opt)
    case OpTagTransfer{}:
      decode_json_with_id(Transfer{}, True{}, id_opt, amt_opt)
    case OpTagBurn{}:
      decode_json_with_id(Burn{}, True{}, id_opt, amt_opt)
    case OpTagUnknown{}:
      DecodeErr{InvalidOperation{}}

def decode_json_proto(proto_ok: Bool, +op_bs: +List<U32>, +self_tid: TokenId, +id_opt: Maybe<&2, +List<U32>>, +amt_opt: Maybe<&2, +List<U32>>) -> DecodeOutcome:
  match proto_ok:
    case False{}:
      DecodeErr{InvalidOperation{}}
    case True{}:
      decode_json_op_tag(classify_op(op_bs), self_tid, id_opt, amt_opt)

def decode_json_fields(+self_tid: TokenId, fields: JsonObjFields) -> DecodeOutcome:
  match fields:
    case JsonObjFields{p_opt, op_opt, id_opt, amt_opt}:
      match p_opt op_opt:
        case Some{p_bs} Some{op_bs}:
          decode_json_proto(bytes_eq(p_bs, proto_bsv20()), op_bs, self_tid, id_opt, amt_opt)
        case _ _:
          DecodeErr{InvalidOperation{}}

def decode_json_payload.res(r: Maybe<&2, JsonObjFields>, +self_tid: TokenId) -> DecodeOutcome:
  match r:
    case None{}:
      DecodeErr{InvalidOperation{}}
    case Some{fields}:
      decode_json_fields(self_tid, fields)

def decode_json_payload(+self_tid: TokenId, +content: +List<U32>) -> DecodeOutcome:
  decode_json_payload.res(parse_bsv21_json(content), self_tid)

def decode_inscription.ct(is_bsv20: Bool, +self_tid: TokenId, +content: +List<U32>) -> DecodeOutcome:
  match is_bsv20:
    case False{}:
      DecodeNone{}
    case True{}:
      decode_json_payload(self_tid, content)

def decode_inscription.res(r: Result<&2, &2, Inscriptions.InscriptionError, Inscriptions.Envelope>, +self_tid: TokenId) -> DecodeOutcome:
  match r:
    case Fail{_}:
      DecodeNone{}
    case Done{Inscriptions.Envelope{ct, content, _, _, _, _}}:
      decode_inscription.ct(bytes_eq(ct, ct_bsv20()), self_tid, content)

def decode_inscription(+self_tid: TokenId, +script: +List<U32>) -> DecodeOutcome:
  decode_inscription.res(Inscriptions.envelope_check(script), self_tid)

def decode_onecolor_coin(+self_tid: TokenId, coin: OneColor.Coin) -> DecodedToken:
  match coin:
    case OneColor.DeployFixed{OneColor.TokenAmount{amt}}:
      DecodedToken{self_tid, DeployMint{}, amt, BinaryOneColor{}}
    case OneColor.DeployAuthority{}:
      DecodedToken{self_tid, DeployAuth{}, U64.U64{0, 0}, BinaryOneColor{}}
    case OneColor.Value{OneColor.CoinId{txid, vout}, OneColor.TokenAmount{amt}}:
      DecodedToken{TokenId{txid, vout}, BinaryValue{}, amt, BinaryOneColor{}}
    case OneColor.Authority{OneColor.CoinId{txid, vout}}:
      DecodedToken{TokenId{txid, vout}, Auth{}, U64.U64{0, 0}, BinaryOneColor{}}

def decode_output_token.bin(r: Result<&2, &2, OneColor.OneColorError, OneColor.CoinParse>, +self_tid: TokenId, +script: +List<U32>) -> DecodeOutcome:
  match r:
    case Done{OneColor.CoinParse{coin, _}}:
      DecodeOk{decode_onecolor_coin(self_tid, coin)}
    case Fail{_}:
      decode_inscription(self_tid, script)

# BRC-176 §Decode: try binary 1Color first; if an output parses under both
# binary and JSON, binary wins.
def decode_output_token(+outpoint: OutpointKey, +script: +List<U32>) -> DecodeOutcome:
  match outpoint:
    case OutpointKey{txid_le, vout}:
      decode_output_token.bin(OneColor.coin_check(script), TokenId{txid_le, vout}, script)

# ==============================================================================
# 6. BRC-176 envelope framing & BEEF V1/V2 wire parser
# ==============================================================================

def magic_subject_beef() -> +List<U32>:
  [87, 9, 190, 239]

def magic_outpoint_beef() -> +List<U32>:
  [22, 167, 190, 239]

def magic_atomic_beef() -> +List<U32>:
  [1, 1, 1, 1]

def magic_beef_v1() -> +List<U32>:
  [1, 0, 190, 239]

def magic_beef_v2() -> +List<U32>:
  [2, 0, 190, 239]

def classify_magic.pick(at: Bool, +su: Bool, +ou: Bool, +v1: Bool, +v2: Bool) -> MagicKind:
  match at:
    case True{}:
      MagicAtomic{}
    case False{}:
      match su:
        case True{}:
          MagicSubject{}
        case False{}:
          match ou:
            case True{}:
              MagicOutpoint{}
            case False{}:
              match v1:
                case True{}:
                  MagicBareV1{}
                case False{}:
                  match v2:
                    case True{}:
                      MagicBareV2{}
                    case False{}:
                      MagicUnknown{}

def classify_magic(+m: +List<U32>) -> MagicKind:
  classify_magic.pick(
    bytes_eq(m, magic_atomic_beef()),
    bytes_eq(m, magic_subject_beef()),
    bytes_eq(m, magic_outpoint_beef()),
    bytes_eq(m, magic_beef_v1()),
    bytes_eq(m, magic_beef_v2())
  )

def parse_envelope.outpoint_vout.ok(ok: Bool, +txid_le: +List<U32>, +vout_bs: +List<U32>, +body: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match ok:
    case False{}:
      Fail{BadEnvelope{}}
    case True{}:
      Done{ParsedEnvelope{OutpointBeefEnv{OutpointKey{txid_le, le32_scan(vout_bs, 0, 1)}}, body}}

def parse_envelope.outpoint_vout(+txid_le: +List<U32>, pair: PairBytes) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match pair:
    case PairBytes{+vout_bs, body}:
      parse_envelope.outpoint_vout.ok(Nat.is_eq(list_len_u32(vout_bs, 0n), 4n), txid_le, vout_bs, body)

def parse_envelope.outpoint.ok(ok: Bool, +txid_le: +List<U32>, +rest: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match ok:
    case False{}:
      Fail{BadEnvelope{}}
    case True{}:
      parse_envelope.outpoint_vout(txid_le, take_keep(rest, 4n))

def parse_envelope.outpoint(pair: PairBytes) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match pair:
    case PairBytes{+txid_le, rest}:
      parse_envelope.outpoint.ok(Nat.is_eq(list_len_u32(txid_le, 0n), 32n), txid_le, rest)

def parse_envelope.subject.ok(ok: Bool, +txid_le: +List<U32>, +body: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match ok:
    case False{}:
      Fail{BadEnvelope{}}
    case True{}:
      Done{ParsedEnvelope{SubjectBeefEnv{txid_le}, body}}

def parse_envelope.subject(pair: PairBytes) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match pair:
    case PairBytes{+txid_le, body}:
      parse_envelope.subject.ok(Nat.is_eq(list_len_u32(txid_le, 0n), 32n), txid_le, body)

def parse_envelope.dispatch(mk: MagicKind, +rest: +List<U32>, +full: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match mk:
    case MagicAtomic{}:
      Fail{AtomicBeefForbidden{}}
    case MagicSubject{}:
      parse_envelope.subject(take_keep(rest, 32n))
    case MagicOutpoint{}:
      parse_envelope.outpoint(take_keep(rest, 32n))
    case MagicBareV1{}:
      Done{ParsedEnvelope{BareBeefEnv{}, full}}
    case MagicBareV2{}:
      Done{ParsedEnvelope{BareBeefEnv{}, full}}
    case MagicUnknown{}:
      Fail{BadEnvelope{}}

def parse_envelope.magic(pair: PairBytes, +full: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  match pair:
    case PairBytes{hdr, rest}:
      parse_envelope.dispatch(classify_magic(hdr), rest, full)

def parse_brc176_envelope(+packet: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedEnvelope>:
  parse_envelope.magic(take_keep(packet, 4n), packet)

def parse_beef_body.v1(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Result<&2, &2, Bsv21ValidError, ParsedBeef>:
  match r:
    case Fail{e}:
      Fail{BadBeefWire{e}}
    case Done{v1}:
      Done{ParsedBeef{BeefV1Kind{}, BeefValidate.project_v1(v1)}}

def parse_beef_body.v2(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Result<&2, &2, Bsv21ValidError, ParsedBeef>:
  match r:
    case Fail{e}:
      Fail{BadBeefWire{e}}
    case Done{v2}:
      Done{ParsedBeef{BeefV2Kind{}, v2}}

def parse_beef_body.dispatch(mk: MagicKind, +body: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedBeef>:
  match mk:
    case MagicBareV1{}:
      parse_beef_body.v1(BeefWire.deserialize_checked(body))
    case MagicBareV2{}:
      parse_beef_body.v2(BeefWire.deserialize_v2_checked(body))
    case MagicAtomic{}:
      Fail{AtomicBeefForbidden{}}
    case _:
      Fail{BadEnvelope{}}

def parse_beef_body.magic(pair: PairBytes, +body: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedBeef>:
  match pair:
    case PairBytes{hdr, _}:
      parse_beef_body.dispatch(classify_magic(hdr), body)

def parse_beef_body(+body: +List<U32>) -> Result<&2, &2, Bsv21ValidError, ParsedBeef>:
  parse_beef_body.magic(take_keep(body, 4n), body)

# ==============================================================================
# 7. SPV trust gate, duplicate-input check, and bag indexing
# ==============================================================================

def spv_status_trusted(status: BeefValidate.GraphStatus) -> Bool:
  match status:
    case BeefValidate.GraphVerified{}:
      True{}
    case _:
      False{}

def check_spv_policy.gate(trusted: Bool, +status: BeefValidate.GraphStatus) -> Result<&2, &2, Bsv21ValidError, Unit>:
  match trusted:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{UntrustedSpvAnchor{status}}

def check_spv_policy(require_trusted: Bool, +status: BeefValidate.GraphStatus) -> Result<&2, &2, Bsv21ValidError, Unit>:
  match require_trusted:
    case False{}:
      Done{Unit{}}
    case True{}:
      check_spv_policy.gate(spv_status_trusted(status), status)

def outpoint_in_list.go(+xs: +List<OutpointKey>, found: Bool, +op: OutpointKey) -> Bool:
  match xs:
    case Nil{}:
      found
    case +h <> t:
      match found:
        case True{}:
          True{}
        case False{}:
          outpoint_in_list.go(t, outpoint_eq(op, h), op)

def outpoint_in_list(+op: OutpointKey, +xs: +List<OutpointKey>) -> Bool:
  outpoint_in_list.go(xs, False{}, op)

def tx_inputs_dup.go(+inputs: +List<TBytes.TxInBytes>, is_dup: Bool, +seen: +List<OutpointKey>) -> Bool:
  match inputs:
    case Nil{}:
      is_dup
    case TBytes.TxInBytes{Prevout.Outpoint{+txid, +vout}, _, _} <> +rest:
      match is_dup:
        case True{}:
          True{}
        case False{}:
          +op : OutpointKey = OutpointKey{txid, vout}
          tx_inputs_dup.go(rest, outpoint_in_list(op, seen), Con{op, seen})

def has_duplicate_inputs(+inputs: +List<TBytes.TxInBytes>) -> Bool:
  tx_inputs_dup.go(inputs, False{}, Nil{})

def check_bag_no_dup_inputs.go(+bag: +List<BagEntry>, has_dup: Bool) -> Result<&2, &2, Bsv21ValidError, Unit>:
  match bag:
    case Nil{}:
      match has_dup:
        case True{}:
          Fail{DuplicateInput{}}
        case False{}:
          Done{Unit{}}
    case BagTxidOnly{_} <> +rest:
      match has_dup:
        case True{}:
          Fail{DuplicateInput{}}
        case False{}:
          check_bag_no_dup_inputs.go(rest, False{})
    case BagRaw{_, TBytes.TransactionBytes{_, +inputs, _, _}} <> +rest:
      match has_dup:
        case True{}:
          Fail{DuplicateInput{}}
        case False{}:
          check_bag_no_dup_inputs.go(rest, has_duplicate_inputs(inputs))

def check_bag_no_dup_inputs(+bag: +List<BagEntry>) -> Result<&2, &2, Bsv21ValidError, Unit>:
  check_bag_no_dup_inputs.go(bag, False{})

def bag_from_v2_records(+recs: +List<BeefWire.BeefV2Record>) -> +List<BagEntry>:
  match recs:
    case Nil{}:
      Nil{}
    case BeefWire.RawBeefV2{+tx, _} <> rest:
      Con{BagRaw{TBytes.txid(tx), tx}, bag_from_v2_records(rest)}
    case BeefWire.TxidOnlyV2{txid} <> rest:
      Con{BagTxidOnly{txid}, bag_from_v2_records(rest)}

def bag_pick_raw(eq: Bool, +tx: TBytes.TransactionBytes) -> BagLookup:
  match eq:
    case True{}:
      FoundRaw{tx}
    case False{}:
      FoundMissing{}

def bag_pick_tid(eq: Bool) -> BagLookup:
  match eq:
    case True{}:
      FoundTxidOnly{}
    case False{}:
      FoundMissing{}

def bag_lookup.go(+bag: +List<BagEntry>, found: BagLookup, +txid_le: +List<U32>) -> BagLookup:
  match bag:
    case Nil{}:
      found
    case BagRaw{+tid, +tx} <> +rest:
      match found:
        case FoundRaw{rtx}:
          FoundRaw{rtx}
        case FoundTxidOnly{}:
          FoundTxidOnly{}
        case FoundMissing{}:
          bag_lookup.go(rest, bag_pick_raw(bytes_eq(tid, txid_le), tx), txid_le)
    case BagTxidOnly{+tid} <> +rest:
      match found:
        case FoundRaw{rtx}:
          FoundRaw{rtx}
        case FoundTxidOnly{}:
          FoundTxidOnly{}
        case FoundMissing{}:
          bag_lookup.go(rest, bag_pick_tid(bytes_eq(tid, txid_le)), txid_le)

def bag_lookup(+bag: +List<BagEntry>, +txid_le: +List<U32>) -> BagLookup:
  bag_lookup.go(bag, FoundMissing{}, txid_le)

def output_at.go(+outs: +List<TBytes.TxOutBytes>, +idx: U32, +is_zero: Bool) -> Maybe<&2, TBytes.TxOutBytes>:
  match outs:
    case Nil{}:
      None{}
    case h <> rest:
      match is_zero:
        case True{}:
          Some{h}
        case False{}:
          +next = U32.sub(idx, 1)
          output_at.go(rest, next, U32.is_eq(next, 0))

def output_at(+outs: +List<TBytes.TxOutBytes>, +idx: U32) -> Maybe<&2, TBytes.TxOutBytes>:
  output_at.go(outs, idx, U32.is_eq(idx, 0))

# ==============================================================================
# 8. Memoized, cycle-checked BRC-176 backward DAG prove(outpoint)
# ==============================================================================

def frame_stack_contains.go(+frames: +List<ProveFrame>, found: Bool, +op: OutpointKey) -> Bool:
  match frames:
    case Nil{}:
      found
    case ProveFrame{+fop, _, _, _, _, _, _, _} <> +rest:
      match found:
        case True{}:
          True{}
        case False{}:
          frame_stack_contains.go(rest, outpoint_eq(fop, op), op)

def frame_stack_contains(+frames: +List<ProveFrame>, +op: OutpointKey) -> Bool:
  frame_stack_contains.go(frames, False{}, op)

def memo_pick(eq: Bool, +outcome: MemoOutcome) -> Maybe<&2, MemoOutcome>:
  match eq:
    case True{}:
      Some{outcome}
    case False{}:
      None{}

def memo_lookup.go(+memo: +List<MemoEntry>, found: Maybe<&2, MemoOutcome>, +op: OutpointKey) -> Maybe<&2, MemoOutcome>:
  match memo:
    case Nil{}:
      found
    case MemoEntry{+mop, +outcome} <> +rest:
      match found:
        case Some{v}:
          Some{v}
        case None{}:
          memo_lookup.go(rest, memo_pick(outpoint_eq(mop, op), outcome), op)

def memo_lookup(+memo: +List<MemoEntry>, +op: OutpointKey) -> Maybe<&2, MemoOutcome>:
  memo_lookup.go(memo, None{}, op)

def token_is_deploy(k: TokenKind) -> Bool:
  match k:
    case DeployMint{}:
      True{}
    case DeployAuth{}:
      True{}
    case _:
      False{}

def token_is_authority(k: TokenKind) -> Bool:
  match k:
    case DeployAuth{}:
      True{}
    case Auth{}:
      True{}
    case _:
      False{}

def token_is_burn(k: TokenKind) -> Bool:
  match k:
    case Burn{}:
      True{}
    case _:
      False{}

def token_counts_in_out_sum(k: TokenKind, +has_auth: Bool) -> Bool:
  match k:
    case Transfer{}:
      True{}
    case Burn{}:
      True{}
    case BinaryValue{}:
      Bool.not(has_auth)
    case _:
      False{}

def token_needs_conservation(k: TokenKind, +has_auth: Bool) -> Bool:
  token_counts_in_out_sum(k, has_auth)

def sum_out_add_if(add: Bool, +acc: OneColor.Sum128, +amt: U64.U64) -> OneColor.Sum128:
  match add:
    case True{}:
      add_u64_to_sum128(acc, amt)
    case False{}:
      acc

def sum_out_step(dec: DecodeOutcome, +target_id: TokenId, +has_auth: Bool, +acc: OneColor.Sum128) -> OneColor.Sum128:
  match dec:
    case DecodeOk{DecodedToken{cid, ckind, camt, _}}:
      sum_out_add_if(token_id_eq(cid, target_id) && token_counts_in_out_sum(ckind, has_auth), acc, camt)
    case _:
      acc

def sum_same_id_outputs.go(+outs: +List<TBytes.TxOutBytes>, +txid_le: +List<U32>, +vout: U32, +target_id: TokenId, +has_auth: Bool, +acc: OneColor.Sum128) -> OutputSumOut:
  match outs:
    case Nil{}:
      OutputSumOk{acc}
    case TBytes.TxOutBytes{_, script} <> rest:
      +nacc = sum_out_step(decode_output_token(OutpointKey{txid_le, vout}, script), target_id, has_auth, acc)
      sum_same_id_outputs.go(rest, txid_le, U32.add(vout, 1), target_id, has_auth, nacc)

def sum_same_id_outputs(+tx: TBytes.TransactionBytes, +txid_le: +List<U32>, +target_id: TokenId, +has_auth: Bool) -> OutputSumOut:
  match tx:
    case TBytes.TransactionBytes{_, _, outs, _}:
      sum_same_id_outputs.go(outs, txid_le, 0, target_id, has_auth, OneColor.zero128())

def eval_frame_conservation.err(saw_txid_only: Bool, +saw_missing: Bool, +in_is_zero: Bool) -> Bsv21ValidError:
  match saw_txid_only:
    case True{}:
      MissingAncestry{}
    case False{}:
      match saw_missing:
        case True{}:
          match in_is_zero:
            case True{}:
              MissingAncestry{}
            case False{}:
              ConservationViolation{}
        case False{}:
          ConservationViolation{}

def eval_frame_auth.err(missing_any: Bool) -> Bsv21ValidError:
  match missing_any:
    case True{}:
      MissingAncestry{}
    case False{}:
      MissingAuthority{}

def eval_frame_cons_res(r: Result<&2, &2, Bsv21ValidError, Unit>, +tok: DecodedToken, +saw_txid_only: Bool, +saw_missing: Bool, +in_is_zero: Bool) -> Result<&2, &2, Bsv21ValidError, MemoOutcome>:
  match r:
    case Done{_}:
      Done{MemoProven{tok}}
    case Fail{AmountOverflow{}}:
      Fail{AmountOverflow{}}
    case Fail{_}:
      Done{MemoUnproven{eval_frame_conservation.err(saw_txid_only, saw_missing, in_is_zero)}}

def eval_frame_auth_path(in_over: Bool, +has_auth: Bool, +tok: DecodedToken, +saw_txid_only: Bool, +saw_missing: Bool) -> Result<&2, &2, Bsv21ValidError, MemoOutcome>:
  match in_over:
    case True{}:
      Fail{AmountOverflow{}}
    case False{}:
      match has_auth:
        case True{}:
          Done{MemoProven{tok}}
        case False{}:
          Done{MemoUnproven{eval_frame_auth.err(saw_txid_only || saw_missing)}}

def eval_frame_dispatch(needs_cons: Bool, +in_sum: OneColor.Sum128, +out_sum: OneColor.Sum128, +has_auth: Bool, +tok: DecodedToken, +saw_txid_only: Bool, +saw_missing: Bool) -> Result<&2, &2, Bsv21ValidError, MemoOutcome>:
  match needs_cons:
    case True{}:
      eval_frame_cons_res(check_conservation(in_sum, out_sum), tok, saw_txid_only, saw_missing, sum128_is_zero(in_sum))
    case False{}:
      match in_sum:
        case OneColor.Sum128{_, _, in_over}:
          eval_frame_auth_path(in_over, has_auth, tok, saw_txid_only, saw_missing)

def eval_frame_out_res(os: OutputSumOut, +in_sum: OneColor.Sum128, +has_auth: Bool, +tok: DecodedToken, +kind: TokenKind, +saw_txid_only: Bool, +saw_missing: Bool) -> Result<&2, &2, Bsv21ValidError, MemoOutcome>:
  match os:
    case OutputSumErr{e}:
      Fail{e}
    case OutputSumOk{out_sum}:
      eval_frame_dispatch(token_needs_conservation(kind, has_auth), in_sum, out_sum, has_auth, tok, saw_txid_only, saw_missing)

def eval_completed_frame(+f: ProveFrame) -> Result<&2, &2, Bsv21ValidError, MemoOutcome>:
  match f:
    case ProveFrame{OutpointKey{+txid_le, _}, +tok, +tx, _, +in_sum, +has_auth, +saw_missing, +saw_txid_only}:
      match tok:
        case DecodedToken{+tid, +kind, _, _}:
          eval_frame_out_res(sum_same_id_outputs(tx, txid_le, tid, has_auth), in_sum, has_auth, tok, kind, saw_txid_only, saw_missing)

def accum_proven_input.pick(is_auth: Bool, +is_burn: Bool, +parent: ProveFrame, +samt: U64.U64) -> ProveFrame:
  match is_auth:
    case True{}:
      match parent:
        case ProveFrame{op, tok, tx, rem_inputs, in_sum, _, saw_missing, saw_txid_only}:
          ProveFrame{op, tok, tx, rem_inputs, in_sum, True{}, saw_missing, saw_txid_only}
    case False{}:
      match is_burn:
        case True{}:
          parent
        case False{}:
          match parent:
            case ProveFrame{op, tok, tx, rem_inputs, in_sum, has_auth, saw_missing, saw_txid_only}:
              ProveFrame{op, tok, tx, rem_inputs, add_u64_to_sum128(in_sum, samt), has_auth, saw_missing, saw_txid_only}

def accum_proven_input(+parent: ProveFrame, +spent: DecodedToken) -> ProveFrame:
  match spent:
    case DecodedToken{_, skind, samt, _}:
      accum_proven_input.pick(token_is_authority(skind), token_is_burn(skind), parent, samt)

type LoopStep is Data:
  LoopFail{err: Bsv21ValidError}
  LoopDone{res: ProveOneResult}
  LoopNext{frames: +List<ProveFrame>, memo: +List<MemoEntry>, memo_hits: Nat}

def prove_step.pop_parent(+frest: +List<ProveFrame>, outcome: MemoOutcome, +nmemo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match frest:
    case Nil{}:
      LoopDone{ProveOneResult{outcome, nmemo, memo_hits}}
    case parent <> prest:
      match outcome:
        case MemoProven{proven_tok}:
          LoopNext{Con{accum_proven_input(parent, proven_tok), prest}, nmemo, memo_hits}
        case MemoUnproven{_}:
          LoopNext{Con{parent, prest}, nmemo, memo_hits}

def prove_step.pop_done(r: Result<&2, &2, Bsv21ValidError, MemoOutcome>, +op: OutpointKey, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match r:
    case Fail{hard_err}:
      LoopFail{hard_err}
    case Done{+outcome}:
      prove_step.pop_parent(frest, outcome, Con{MemoEntry{op, outcome}, memo}, memo_hits)

def prove_step.deploy_or_push(is_dep: Bool, +src_op: OutpointKey, +spent: DecodedToken, +src_tx: TBytes.TransactionBytes, +cur_next: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match is_dep:
    case True{}:
      +nmemo : +List<MemoEntry> = Con{MemoEntry{src_op, MemoProven{spent}}, memo}
      LoopNext{Con{accum_proven_input(cur_next, spent), frest}, nmemo, memo_hits}
    case False{}:
      match src_tx:
        case TBytes.TransactionBytes{_, src_ins, _, _}:
          +child : ProveFrame = ProveFrame{src_op, spent, src_tx, src_ins, OneColor.zero128(), False{}, False{}, False{}}
          LoopNext{Con{child, Con{cur_next, frest}}, memo, memo_hits}

def prove_step.memo_res(m: Maybe<&2, MemoOutcome>, +src_op: OutpointKey, +spent: DecodedToken, +skind: TokenKind, +src_tx: TBytes.TransactionBytes, +cur_next: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match m:
    case Some{MemoProven{cached_tok}}:
      LoopNext{Con{accum_proven_input(cur_next, cached_tok), frest}, memo, (memo_hits + 1n : Nat)}
    case Some{MemoUnproven{_}}:
      LoopNext{Con{cur_next, frest}, memo, (memo_hits + 1n : Nat)}
    case None{}:
      prove_step.deploy_or_push(token_is_deploy(skind), src_op, spent, src_tx, cur_next, frest, memo, memo_hits)

def prove_step.cycle(in_stack: Bool, +src_op: OutpointKey, +spent: DecodedToken, +skind: TokenKind, +src_tx: TBytes.TransactionBytes, +cur_next: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match in_stack:
    case True{}:
      LoopFail{CycleDetected{}}
    case False{}:
      prove_step.memo_res(memo_lookup(memo, src_op), src_op, spent, skind, src_tx, cur_next, frest, memo, memo_hits)

def prove_step.same_id(same: Bool, +src_op: OutpointKey, +spent: DecodedToken, +skind: TokenKind, +src_tx: TBytes.TransactionBytes, +cur_next: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match same:
    case False{}:
      LoopNext{Con{cur_next, frest}, memo, memo_hits}
    case True{}:
      prove_step.cycle(frame_stack_contains(Con{cur_next, frest}, src_op), src_op, spent, skind, src_tx, cur_next, frest, memo, memo_hits)

def prove_step.dec_src(dec: DecodeOutcome, +tid: TokenId, +src_op: OutpointKey, +src_tx: TBytes.TransactionBytes, +cur_next: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match dec:
    case DecodeOk{+spent}:
      match spent:
        case DecodedToken{sid, skind, _, _}:
          prove_step.same_id(token_id_eq(sid, tid), src_op, spent, skind, src_tx, cur_next, frest, memo, memo_hits)
    case _:
      LoopNext{Con{cur_next, frest}, memo, memo_hits}

def prove_step.out_opt(o: Maybe<&2, TBytes.TxOutBytes>, +tid: TokenId, +src_op: OutpointKey, +src_tx: TBytes.TransactionBytes, +cur_next: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match o:
    case None{}:
      LoopNext{Con{cur_next, frest}, memo, memo_hits}
    case Some{TBytes.TxOutBytes{_, src_script}}:
      prove_step.dec_src(decode_output_token(src_op, src_script), tid, src_op, src_tx, cur_next, frest, memo, memo_hits)

def prove_step.bag_res(lu: BagLookup, +ptxid: +List<U32>, +pvout: U32, +op: OutpointKey, +tok: DecodedToken, +tx: TBytes.TransactionBytes, +in_rest: +List<TBytes.TxInBytes>, +in_sum: OneColor.Sum128, +has_auth: Bool, +saw_missing: Bool, +saw_txid_only: Bool, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match lu:
    case FoundMissing{}:
      LoopNext{Con{ProveFrame{op, tok, tx, in_rest, in_sum, has_auth, True{}, saw_txid_only}, frest}, memo, memo_hits}
    case FoundTxidOnly{}:
      LoopNext{Con{ProveFrame{op, tok, tx, in_rest, in_sum, has_auth, saw_missing, True{}}, frest}, memo, memo_hits}
    case FoundRaw{+src_tx}:
      match src_tx:
        case TBytes.TransactionBytes{_, _, src_outs, _}:
          match tok:
            case DecodedToken{tid, _, _, _}:
              +cur_next : ProveFrame = ProveFrame{op, tok, tx, in_rest, in_sum, has_auth, saw_missing, saw_txid_only}
              prove_step.out_opt(output_at(src_outs, pvout), tid, OutpointKey{ptxid, pvout}, src_tx, cur_next, frest, memo, memo_hits)

def prove_step_one(+bag: +List<BagEntry>, +cur: ProveFrame, +frest: +List<ProveFrame>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> LoopStep:
  match cur:
    case ProveFrame{op, tok, tx, rem_inputs, in_sum, has_auth, saw_missing, saw_txid_only}:
      match rem_inputs:
        case Nil{}:
          prove_step.pop_done(eval_completed_frame(cur), op, frest, memo, memo_hits)
        case TBytes.TxInBytes{Prevout.Outpoint{+ptxid, +pvout}, _, _} <> in_rest:
          prove_step.bag_res(bag_lookup(bag, ptxid), ptxid, pvout, op, tok, tx, in_rest, in_sum, has_auth, saw_missing, saw_txid_only, frest, memo, memo_hits)

def prove_loop(fuel: Nat, step: LoopStep, +bag: +List<BagEntry>) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  match fuel:
    case 0n:
      match step:
        case LoopFail{e}:
          Fail{e}
        case LoopDone{res}:
          Done{res}
        case LoopNext{_, _, _}:
          Fail{ResourceLimit{}}
    case 1n+p:
      match step:
        case LoopFail{e}:
          Fail{e}
        case LoopDone{res}:
          Done{res}
        case LoopNext{frames, memo, memo_hits}:
          match frames:
            case Nil{}:
              Fail{MissingAncestry{}}
            case cur <> frest:
              prove_loop(p, prove_step_one(bag, cur, frest, memo, memo_hits), bag)

def prove_single.is_dep(is_dep: Bool, +fuel: Nat, +bag: +List<BagEntry>, +op: OutpointKey, +tok: DecodedToken, +tx: TBytes.TransactionBytes, +ins: +List<TBytes.TxInBytes>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  match is_dep:
    case True{}:
      +out : MemoOutcome = MemoProven{tok}
      Done{ProveOneResult{out, Con{MemoEntry{op, out}, memo}, memo_hits}}
    case False{}:
      +root : ProveFrame = ProveFrame{op, tok, tx, ins, OneColor.zero128(), False{}, False{}, False{}}
      prove_loop(fuel, LoopNext{Con{root, Nil{}}, memo, memo_hits}, bag)

def prove_single.dec(dec: DecodeOutcome, +fuel: Nat, +bag: +List<BagEntry>, +op: OutpointKey, +tx: TBytes.TransactionBytes, +ins: +List<TBytes.TxInBytes>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  match dec:
    case DecodeNone{}:
      Fail{NotBsv21Output{}}
    case DecodeErr{e}:
      Fail{e}
    case DecodeOk{+tok}:
      match tok:
        case DecodedToken{_, kind, _, _}:
          prove_single.is_dep(token_is_deploy(kind), fuel, bag, op, tok, tx, ins, memo, memo_hits)

def prove_single.out(o: Maybe<&2, TBytes.TxOutBytes>, +fuel: Nat, +bag: +List<BagEntry>, +op: OutpointKey, +tx: TBytes.TransactionBytes, +ins: +List<TBytes.TxInBytes>, +memo: +List<MemoEntry>, +memo_hits: Nat) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  match o:
    case None{}:
      Fail{SubjectOutOfRange{}}
    case Some{TBytes.TxOutBytes{_, script}}:
      prove_single.dec(decode_output_token(op, script), fuel, bag, op, tx, ins, memo, memo_hits)

def prove_single.bag(lu: BagLookup, +fuel: Nat, +bag: +List<BagEntry>, +op: OutpointKey, +vout: U32, +memo: +List<MemoEntry>, +memo_hits: Nat) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  match lu:
    case FoundMissing{}:
      Fail{MissingSubjectTx{}}
    case FoundTxidOnly{}:
      Fail{MissingSubjectTx{}}
    case FoundRaw{+tx}:
      match tx:
        case TBytes.TransactionBytes{_, ins, outs, _}:
          prove_single.out(output_at(outs, vout), fuel, bag, op, tx, ins, memo, memo_hits)

def prove_single.memo(m: Maybe<&2, MemoOutcome>, +fuel: Nat, +bag: +List<BagEntry>, +op: OutpointKey, +memo: +List<MemoEntry>, +memo_hits: Nat) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  match m:
    case Some{cached}:
      Done{ProveOneResult{cached, memo, (memo_hits + 1n : Nat)}}
    case None{}:
      match op:
        case OutpointKey{txid_le, vout}:
          prove_single.bag(bag_lookup(bag, txid_le), fuel, bag, op, vout, memo, memo_hits)

def prove_single_outpoint(+fuel: Nat, +bag: +List<BagEntry>, +op: OutpointKey, +memo: +List<MemoEntry>, +memo_hits: Nat) -> Result<&2, &2, Bsv21ValidError, ProveOneResult>:
  prove_single.memo(memo_lookup(memo, op), fuel, bag, op, memo, memo_hits)

def proven_from_tok(+op: OutpointKey, tok: DecodedToken) -> ProvenSubject:
  match tok:
    case DecodedToken{tid, kind, amt, enc}:
      ProvenSubject{op, tid, kind, amt, enc}

type SubjStep is Data:
  SubjStepFail{err: Bsv21ValidError}
  SubjStepOk{memo: +List<MemoEntry>, memo_hits: Nat, acc: +List<ProvenSubject>}

def prove_subjects.one(r: Result<&2, &2, Bsv21ValidError, ProveOneResult>, +op: OutpointKey, +acc: +List<ProvenSubject>) -> SubjStep:
  match r:
    case Fail{e}:
      SubjStepFail{e}
    case Done{ProveOneResult{outcome, nmemo, nhits}}:
      match outcome:
        case MemoUnproven{e}:
          SubjStepFail{e}
        case MemoProven{tok}:
          SubjStepOk{nmemo, nhits, Con{proven_from_tok(op, tok), acc}}

def prove_subjects.go(+subjects: +List<OutpointKey>, step: SubjStep, +fuel: Nat, +bag: +List<BagEntry>) -> Result<&2, &2, Bsv21ValidError, ProveSubjectsResult>:
  match subjects:
    case Nil{}:
      match step:
        case SubjStepFail{e}:
          Fail{e}
        case SubjStepOk{_, memo_hits, acc}:
          Done{ProveSubjectsResult{List.reverse(&2, ProvenSubject, acc), memo_hits}}
    case +op <> +rest:
      match step:
        case SubjStepFail{e}:
          Fail{e}
        case SubjStepOk{memo, memo_hits, acc}:
          prove_subjects.go(rest, prove_subjects.one(prove_single_outpoint(fuel, bag, op, memo, memo_hits), op, acc), fuel, bag)

def collect_subj_step(dec: DecodeOutcome, +op: OutpointKey, +acc: +List<OutpointKey>) -> +List<OutpointKey>:
  match dec:
    case DecodeNone{}:
      acc
    case _:
      Con{op, acc}

def collect_tx_bsv21_subjects.go(+outs: +List<TBytes.TxOutBytes>, +txid_le: +List<U32>, +vout: U32, +acc: +List<OutpointKey>) -> +List<OutpointKey>:
  match outs:
    case Nil{}:
      List.reverse(&2, OutpointKey, acc)
    case TBytes.TxOutBytes{_, script} <> rest:
      +op : OutpointKey = OutpointKey{txid_le, vout}
      collect_tx_bsv21_subjects.go(rest, txid_le, U32.add(vout, 1), collect_subj_step(decode_output_token(op, script), op, acc))

def resolve_nonempty(+found: +List<OutpointKey>) -> Result<&2, &2, Bsv21ValidError, +List<OutpointKey>>:
  match found:
    case Nil{}:
      Fail{NotBsv21Output{}}
    case _:
      Done{found}

def resolve_subj_tx(lu: BagLookup, +txid_le: +List<U32>) -> Result<&2, &2, Bsv21ValidError, +List<OutpointKey>>:
  match lu:
    case FoundRaw{TBytes.TransactionBytes{_, _, outs, _}}:
      resolve_nonempty(collect_tx_bsv21_subjects.go(outs, txid_le, 0, Nil{}))
    case _:
      Fail{MissingSubjectTx{}}

def subjects_match_txid(+xs: +List<OutpointKey>, +txid_le: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case OutpointKey{t, _} <> rest:
      bytes_eq(t, txid_le) && subjects_match_txid(rest, txid_le)

def resolve_subj_subset(ok: Bool, +caller_subjects: +List<OutpointKey>) -> Result<&2, &2, Bsv21ValidError, +List<OutpointKey>>:
  match ok:
    case True{}:
      Done{caller_subjects}
    case False{}:
      Fail{MissingSubjectTx{}}

def resolve_envelope_subjects(env: EnvelopeKind, +caller_subjects: +List<OutpointKey>, +bag: +List<BagEntry>) -> Result<&2, &2, Bsv21ValidError, +List<OutpointKey>>:
  match env:
    case OutpointBeefEnv{op}:
      Done{Con{op, Nil{}}}
    case BareBeefEnv{}:
      resolve_nonempty(caller_subjects)
    case SubjectBeefEnv{+txid_le}:
      match caller_subjects:
        case Con{h, t}:
          resolve_subj_subset(subjects_match_txid(Con{h, t}, txid_le), Con{h, t})
        case Nil{}:
          resolve_subj_tx(bag_lookup(bag, txid_le), txid_le)

# ==============================================================================
# 9. Public verification entrypoints
# ==============================================================================

def verify_typed_graph.proved(r: Result<&2, &2, Bsv21ValidError, ProveSubjectsResult>, +env: EnvelopeKind, +ver: BeefVersionKind, +status: BeefValidate.GraphStatus, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +req_spv: Bool) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ProveSubjectsResult{proven, hits}}:
      Done{ProofReport{env, ver, status, n_rec, n_anc, n_agr, req_spv, hits, proven}}

def verify_typed_graph.resolved(r: Result<&2, &2, Bsv21ValidError, +List<OutpointKey>>, +max_steps: Nat, +bag: +List<BagEntry>, +env: EnvelopeKind, +ver: BeefVersionKind, +status: BeefValidate.GraphStatus, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +req_spv: Bool) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{resolved_subjects}:
      verify_typed_graph.proved(prove_subjects.go(resolved_subjects, SubjStepOk{Nil{}, 0n, Nil{}}, max_steps, bag), env, ver, status, n_rec, n_anc, n_agr, req_spv)

def verify_typed_graph.nodup(r: Result<&2, &2, Bsv21ValidError, Unit>, +env: EnvelopeKind, +subjects: +List<OutpointKey>, +bag: +List<BagEntry>, +max_steps: Nat, +ver: BeefVersionKind, +status: BeefValidate.GraphStatus, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +req_spv: Bool) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      verify_typed_graph.resolved(resolve_envelope_subjects(env, subjects, bag), max_steps, bag, env, ver, status, n_rec, n_anc, n_agr, req_spv)

def verify_typed_graph.spv(r: Result<&2, &2, Bsv21ValidError, Unit>, +bag: +List<BagEntry>, +subjects: +List<OutpointKey>, +env: EnvelopeKind, +ver: BeefVersionKind, +status: BeefValidate.GraphStatus, +n_rec: Nat, +n_anc: Nat, +n_agr: Nat, +req_spv: Bool, +max_steps: Nat) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      verify_typed_graph.nodup(check_bag_no_dup_inputs(bag), env, subjects, bag, max_steps, ver, status, n_rec, n_anc, n_agr, req_spv)

def verify_typed_graph(+bag: +List<BagEntry>, +subjects: +List<OutpointKey>, +env: EnvelopeKind, +ver: BeefVersionKind, +gok: BeefValidate.GraphOk, +ctx: ProofContext) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match gok:
    case BeefValidate.GraphOk{n_rec, n_anc, n_agr, +status}:
      match ctx:
        case ProofContext{_, _, +req_spv, max_steps}:
          verify_typed_graph.spv(check_spv_policy(req_spv, status), bag, subjects, env, ver, status, n_rec, n_anc, n_agr, req_spv, max_steps)

def verify_packet.graph(gr: Result<&2, &2, BeefValidate.GraphError, BeefValidate.GraphOk>, +recs: +List<BeefWire.BeefV2Record>, +caller_subjects: +List<OutpointKey>, +env_kind: EnvelopeKind, +ver_kind: BeefVersionKind, +ctx: ProofContext) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match gr:
    case Fail{gerr}:
      Fail{BeefGraphInvalid{gerr}}
    case Done{gok}:
      verify_typed_graph(bag_from_v2_records(recs), caller_subjects, env_kind, ver_kind, gok, ctx)

def verify_packet.beef(br: Result<&2, &2, Bsv21ValidError, ParsedBeef>, +caller_subjects: +List<OutpointKey>, +env_kind: EnvelopeKind, +ctx: ProofContext) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match br:
    case Fail{e}:
      Fail{e}
    case Done{ParsedBeef{ver_kind, +beef_v2}}:
      match beef_v2:
        case BeefWire.BeefV2{_, recs}:
          match ctx:
            case ProofContext{view, known, _, _}:
              verify_packet.graph(BeefValidate.graph_verify(beef_v2, view, known), recs, caller_subjects, env_kind, ver_kind, ctx)

def verify_packet.env(er: Result<&2, &2, Bsv21ValidError, ParsedEnvelope>, +caller_subjects: +List<OutpointKey>, +ctx: ProofContext) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match er:
    case Fail{e}:
      Fail{e}
    case Done{ParsedEnvelope{env_kind, body}}:
      verify_packet.beef(parse_beef_body(body), caller_subjects, env_kind, ctx)

def verify_bsv21_packet(+packet: +List<U32>, +caller_subjects: +List<OutpointKey>, +ctx: ProofContext) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  verify_packet.env(parse_brc176_envelope(packet), caller_subjects, ctx)

# ==============================================================================
# 10. Anti-indexer-trust boundary (never accepts indexer claims as proof)
# ==============================================================================

def evaluate_indexer_claim(+claim: IndexerClaim) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  Fail{UnverifiedClaimRejected{}}

def check_claim_matches_subjects(+claim: IndexerClaim, +proven: +List<ProvenSubject>) -> Bool:
  match claim:
    case IndexerClaim{_, cop, ctid, camt, _}:
      match proven:
        case Con{ProvenSubject{pop, ptid, _, pamt, _}, Nil{}}:
          outpoint_eq(cop, pop) && token_id_eq(ctid, ptid) && u64_eq(camt, pamt)
        case _:
          False{}

def verify_claim.match_gate(ok: Bool, +rep: ProofReport) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match ok:
    case True{}:
      Done{rep}
    case False{}:
      Fail{UnverifiedClaimRejected{}}

def verify_claim.res(r: Result<&2, &2, Bsv21ValidError, ProofReport>, +claim: IndexerClaim) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+rep}:
      match rep:
        case ProofReport{_, _, _, _, _, _, _, _, proven}:
          verify_claim.match_gate(check_claim_matches_subjects(claim, proven), rep)

def verify_claim_against_packet(+claim: IndexerClaim, +packet: +List<U32>, +ctx: ProofContext) -> Result<&2, &2, Bsv21ValidError, ProofReport>:
  match claim:
    case IndexerClaim{_, cop, _, _, _}:
      verify_claim.res(verify_bsv21_packet(packet, Con{cop, Nil{}}, ctx), claim)

# ==============================================================================
# 11. Separate BRC-163 basket metadata layer (never substitutes for proof)
# ==============================================================================

def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      (1n + string_len(t) : Nat)

def tags_within_bounds(+tags: +List<String>) -> Bool:
  match tags:
    case Nil{}:
      True{}
    case +h <> t:
      +ln = string_len(h)
      Nat.is_le(1n, ln) && Nat.is_le(ln, 300n) && tags_within_bounds(t)

def kind_is_basket_value(k: TokenKind) -> Bool:
  match k:
    case DeployMint{}:
      True{}
    case Mint{}:
      True{}
    case Transfer{}:
      True{}
    case BinaryValue{}:
      True{}
    case _:
      False{}

def ascii_lower_pick(is_upper: Bool, x: U32) -> Char:
  match is_upper:
    case True{}:
      Chr{U32.add(x, 32)}
    case False{}:
      Chr{x}

def ascii_lower_char(c: Char) -> Char:
  match c:
    case Chr{+x}:
      ascii_lower_pick(U32.is_ge(x, 65) && U32.is_le(x, 90), x)

def string_lower(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{c, t}:
      SCon{ascii_lower_char(c), string_lower(t)}

def validate_basket_metadata.gate(ok: Bool, +norm: String, +tid: TokenId, +amt: U64.U64) -> Result<&2, &2, Bsv21ValidError, BasketVerified>:
  match ok:
    case True{}:
      Done{BasketVerified{norm, tid, amt}}
    case False{}:
      Fail{BasketIneligible{}}

def validate_basket_metadata(+proven: ProvenSubject, +meta: BasketMetadata) -> Result<&2, &2, Bsv21ValidError, BasketVerified>:
  match proven:
    case ProvenSubject{_, tid, kind, amt, _}:
      match meta:
        case BasketMetadata{basket, sats, ci_len, tags}:
          +norm = string_lower(basket)
          validate_basket_metadata.gate(
            kind_is_basket_value(kind) && String.eq(norm, "bsv21") && u64_eq(sats, U64.U64{1, 0}) && Nat.is_le(ci_len, 1000n) && tags_within_bounds(tags),
            norm,
            tid,
            amt
          )
