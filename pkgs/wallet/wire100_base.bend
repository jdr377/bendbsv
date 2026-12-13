import Base
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../primitives/cursor.bend as Cursor
import ../primitives/compactsize.bend as CompactSize
import ../protocols/common.bend as Common
import ./method_types.bend as Methods

# ==============================================================================
# BRC-100 Wallet Wire shared bounded codec (bsv-av1e.23)
#
# Authority: ReferenceRepos/BRCs/wallet/0100.md lines 1552-1657, 2555-2564.
#
# Wire conventions pinned here:
#   - Request frame: call_code (1B, 1..28) || orig_len (1B, 0..250) ||
#     originator UTF-8 FQDN bytes || method-specific params (exact consumption).
#   - Response frame:
#     * Error code 0 || method-specific success payload (exact consumption).
#     * Error code 1..255 || VarInt len + UTF-8 message ||
#       optional VarInt len (-1 absent, 0 present-empty, n present) + UTF-8 stack
#       (exact consumption, zero trailing bytes).
#   - CompactSize / VarInt is canonical (minimal); lengths and collection counts
#     are checked against bounded limits BEFORE allocation/iteration.
#   - Optional VarInt uses the 9-byte -1 sentinel (0xff + 8*0xff) for None{},
#     strictly distinct from 0 (0x00) for empty bytes/string/list or zero value.
#   - Optional Int8 boolean uses 1=Some{True}, 0=Some{False}, 255(-1)=None;
#     strict boolean uses 0/1 only.
#   - Optional Int8 length (privilegedReason) uses 255(-1)=None, 0..127=Some{len}.
#   - Outpoint uses 32-byte display-order TXID + canonical VarInt U32 vout.
# ==============================================================================

type WireError is Data:
  WireTruncated{}
  WireTrailing{}
  WireNonMinimal{}
  WireBadByte{}
  WireBadUtf8{}
  WireBadOriginator{}
  WireUnknownCallCode{}
  WireBadFlag{}
  WireBadLength{}
  WireBadCount{}
  WireDuplicateKey{}
  WireAmbiguousEncoding{}
  WireResourceLimit{}
  WireInvalidValue{}

type WireSignedOffset is Data:
  OffsetOldest{skip: U32}
  OffsetNewest{skip: U32}

type WireSignedSats is Data:
  SignedPos{mag: U64.U64}
  SignedNeg{mag: U64.U64}

type WireOutpoint is Data:
  WireOutpoint{txid: +List<U32>, vout: U32}

type WireKv is Data:
  WireKv{key: +List<U32>, val: +List<U32>}

type WireProtocolId is Data:
  WireProtocolId{level: U32, name: +List<U32>}

type WireCounterparty is Data:
  WireCpNone{}
  WireCpSelf{}
  WireCpAnyone{}
  WireCpPubKey{pub: +List<U32>}

type WirePrivParams is Data:
  WirePrivParams{privileged: Maybe<&2, Bool>, reason: Maybe<&2, +List<U32>>}

type WireKeyParams is Data:
  WireKeyParams{
    protocol: WireProtocolId,
    key_id: +List<U32>,
    counterparty: WireCounterparty,
    priv: WirePrivParams
  }

type WireRequestFrame is Data:
  WireRequestFrame{method: Methods.Method, originator: +List<U32>, params: +List<U32>}

type WireResponseFrame is Data:
  WireRespOk{data: +List<U32>}
  WireRespErr{code: U32, message: +List<U32>, stack: Maybe<&2, +List<U32>>}

type OutU8 is Data:
  OutU8{val: U32, rest: Cursor.Cursor}

type OutBool is Data:
  OutBool{val: Bool, rest: Cursor.Cursor}

type OutOptBool is Data:
  OutOptBool{val: Maybe<&2, Bool>, rest: Cursor.Cursor}

type OutU32 is Data:
  OutU32{val: U32, rest: Cursor.Cursor}

type OutOptU32 is Data:
  OutOptU32{val: Maybe<&2, U32>, rest: Cursor.Cursor}

type OutU64 is Data:
  OutU64{val: U64.U64, rest: Cursor.Cursor}

type OutSignedOffset is Data:
  OutSignedOffset{val: WireSignedOffset, rest: Cursor.Cursor}

type OutSignedSats is Data:
  OutSignedSats{val: WireSignedSats, rest: Cursor.Cursor}

type OutBytes is Data:
  OutBytes{val: +List<U32>, rest: Cursor.Cursor}

type OutOptBytes is Data:
  OutOptBytes{val: Maybe<&2, +List<U32>>, rest: Cursor.Cursor}

type OutBytesList is Data:
  OutBytesList{val: +List<+List<U32>>, rest: Cursor.Cursor}

type OutOptBytesList is Data:
  OutOptBytesList{val: Maybe<&2, +List<+List<U32>>>, rest: Cursor.Cursor}

type OutOutpoint is Data:
  OutOutpoint{val: WireOutpoint, rest: Cursor.Cursor}

type OutOutpointList is Data:
  OutOutpointList{val: +List<WireOutpoint>, rest: Cursor.Cursor}

type OutOptOutpointList is Data:
  OutOptOutpointList{val: Maybe<&2, +List<WireOutpoint>>, rest: Cursor.Cursor}

type OutKvMap is Data:
  OutKvMap{val: +List<WireKv>, rest: Cursor.Cursor}

type OutProtocolId is Data:
  OutProtocolId{val: WireProtocolId, rest: Cursor.Cursor}

type OutCounterparty is Data:
  OutCounterparty{val: WireCounterparty, rest: Cursor.Cursor}

type OutPrivParams is Data:
  OutPrivParams{val: WirePrivParams, rest: Cursor.Cursor}

type OutKeyParams is Data:
  OutKeyParams{val: WireKeyParams, rest: Cursor.Cursor}

# ------------------------------------------------------------------------------
# Bounded resource limits, sentinels, and result combinators
# ------------------------------------------------------------------------------

def max_wire_bytes() -> U32:
  131072

def max_wire_items() -> U32:
  1024

def varint_minus_one() -> U64.U64:
  U64.U64{4294967295, 4294967295}

def max_satoshis() -> U64.U64:
  U64.U64{1510424576, 488944}

def app(+a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def cat2(a: Result<&2, &2, WireError, +List<U32>>, b: Result<&2, &2, WireError, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match a b:
    case Fail{e} _: Fail{e}
    case Done{_} Fail{e}: Fail{e}
    case Done{x} Done{y}: Done{app(x, y)}

def cat3(a: Result<&2, &2, WireError, +List<U32>>, b: Result<&2, &2, WireError, +List<U32>>, c: Result<&2, &2, WireError, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  cat2(a, cat2(b, c))

def cat4(a: Result<&2, &2, WireError, +List<U32>>, b: Result<&2, &2, WireError, +List<U32>>, c: Result<&2, &2, WireError, +List<U32>>, d: Result<&2, &2, WireError, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  cat2(cat2(a, b), cat2(c, d))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  match a b:
    case Nil{} Nil{}: True{}
    case ha <> ta hb <> tb:
      U32.is_eq(ha, hb) && bytes_eq(ta, tb)
    case _ _: False{}

def u32_le_limit(+x: U32, +lim: U32) -> Bool:
  Bool.not(U32.is_gt(x, lim))

def in_range(+x: U32, lo: U32, hi: U32) -> Bool:
  Bool.not(U32.is_lt(x, lo)) && Bool.not(U32.is_gt(x, hi))

def parse_err(e: Cursor.ParseError) -> WireError:
  match e:
    case Cursor.UnexpectedEof{}: WireTruncated{}
    case Cursor.BadByte{}: WireBadByte{}
    case Cursor.ResourceLimit{}: WireResourceLimit{}

def compact_err(e: CompactSize.CompactError) -> WireError:
  match e:
    case CompactSize.Truncated{}: WireTruncated{}
    case CompactSize.NonMinimal{}: WireNonMinimal{}
    case CompactSize.ResourceLimit{}: WireResourceLimit{}

def is_eof(c: Cursor.Cursor) -> Bool:
  match c:
    case Cursor.Cursor{Nil{}}: True{}
    case Cursor.Cursor{Con{_, _}}: False{}

def require_eof(c: Cursor.Cursor) -> Result<&2, &2, WireError, Unit>:
  match c:
    case Cursor.Cursor{Nil{}}: Done{Unit{}}
    case Cursor.Cursor{Con{_, _}}: Fail{WireTrailing{}}

def remaining_bytes(c: Cursor.Cursor) -> +List<U32>:
  match c:
    case Cursor.Cursor{bs}: bs

def open_cursor_m(mc: Maybe<Cursor.Cursor>) -> Result<&2, &2, WireError, Cursor.Cursor>:
  match mc:
    case None{}: Fail{WireBadByte{}}
    case Some{c}: Done{c}

def open_cursor(+bs: +List<U32>) -> Result<&2, &2, WireError, Cursor.Cursor>:
  open_cursor_m(Cursor.new_cursor(bs))

# ------------------------------------------------------------------------------
# Method <-> Call Code (1..28) bijection (BRC-100 lines 1578-1607)
# ------------------------------------------------------------------------------

def method_to_code(m: Methods.Method) -> U32:
  match m:
    case Methods.CreateAction{}: 1
    case Methods.SignAction{}: 2
    case Methods.AbortAction{}: 3
    case Methods.ListActions{}: 4
    case Methods.InternalizeAction{}: 5
    case Methods.ListOutputs{}: 6
    case Methods.RelinquishOutput{}: 7
    case Methods.GetPublicKey{}: 8
    case Methods.RevealCounterpartyKeyLinkage{}: 9
    case Methods.RevealSpecificKeyLinkage{}: 10
    case Methods.Encrypt{}: 11
    case Methods.Decrypt{}: 12
    case Methods.CreateHmac{}: 13
    case Methods.VerifyHmac{}: 14
    case Methods.CreateSignature{}: 15
    case Methods.VerifySignature{}: 16
    case Methods.AcquireCertificate{}: 17
    case Methods.ListCertificates{}: 18
    case Methods.ProveCertificate{}: 19
    case Methods.RelinquishCertificate{}: 20
    case Methods.DiscoverByIdentityKey{}: 21
    case Methods.DiscoverByAttributes{}: 22
    case Methods.IsAuthenticated{}: 23
    case Methods.WaitForAuthentication{}: 24
    case Methods.GetHeight{}: 25
    case Methods.GetHeaderForHeight{}: 26
    case Methods.GetNetwork{}: 27
    case Methods.GetVersion{}: 28

def code_to_method_d_go(b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool, b7: Bool) -> Maybe<&2, Methods.Method>:
  match b1 b2 b3 b4 b5 b6 b7:
    case True{} _ _ _ _ _ _: Some{Methods.DiscoverByAttributes{}}
    case _ True{} _ _ _ _ _: Some{Methods.IsAuthenticated{}}
    case _ _ True{} _ _ _ _: Some{Methods.WaitForAuthentication{}}
    case _ _ _ True{} _ _ _: Some{Methods.GetHeight{}}
    case _ _ _ _ True{} _ _: Some{Methods.GetHeaderForHeight{}}
    case _ _ _ _ _ True{} _: Some{Methods.GetNetwork{}}
    case _ _ _ _ _ _ True{}: Some{Methods.GetVersion{}}
    case _ _ _ _ _ _ _: None{}

def code_to_method_d(+c: U32) -> Maybe<&2, Methods.Method>:
  code_to_method_d_go(U32.is_eq(c, 22), U32.is_eq(c, 23), U32.is_eq(c, 24), U32.is_eq(c, 25), U32.is_eq(c, 26), U32.is_eq(c, 27), U32.is_eq(c, 28))

def code_to_method_c_go(b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool, b7: Bool, c: U32) -> Maybe<&2, Methods.Method>:
  match b1 b2 b3 b4 b5 b6 b7:
    case True{} _ _ _ _ _ _: Some{Methods.CreateSignature{}}
    case _ True{} _ _ _ _ _: Some{Methods.VerifySignature{}}
    case _ _ True{} _ _ _ _: Some{Methods.AcquireCertificate{}}
    case _ _ _ True{} _ _ _: Some{Methods.ListCertificates{}}
    case _ _ _ _ True{} _ _: Some{Methods.ProveCertificate{}}
    case _ _ _ _ _ True{} _: Some{Methods.RelinquishCertificate{}}
    case _ _ _ _ _ _ True{}: Some{Methods.DiscoverByIdentityKey{}}
    case _ _ _ _ _ _ _: code_to_method_d(c)

def code_to_method_c(+c: U32) -> Maybe<&2, Methods.Method>:
  code_to_method_c_go(U32.is_eq(c, 15), U32.is_eq(c, 16), U32.is_eq(c, 17), U32.is_eq(c, 18), U32.is_eq(c, 19), U32.is_eq(c, 20), U32.is_eq(c, 21), c)

def code_to_method_b_go(b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool, b7: Bool, c: U32) -> Maybe<&2, Methods.Method>:
  match b1 b2 b3 b4 b5 b6 b7:
    case True{} _ _ _ _ _ _: Some{Methods.GetPublicKey{}}
    case _ True{} _ _ _ _ _: Some{Methods.RevealCounterpartyKeyLinkage{}}
    case _ _ True{} _ _ _ _: Some{Methods.RevealSpecificKeyLinkage{}}
    case _ _ _ True{} _ _ _: Some{Methods.Encrypt{}}
    case _ _ _ _ True{} _ _: Some{Methods.Decrypt{}}
    case _ _ _ _ _ True{} _: Some{Methods.CreateHmac{}}
    case _ _ _ _ _ _ True{}: Some{Methods.VerifyHmac{}}
    case _ _ _ _ _ _ _: code_to_method_c(c)

def code_to_method_b(+c: U32) -> Maybe<&2, Methods.Method>:
  code_to_method_b_go(U32.is_eq(c, 8), U32.is_eq(c, 9), U32.is_eq(c, 10), U32.is_eq(c, 11), U32.is_eq(c, 12), U32.is_eq(c, 13), U32.is_eq(c, 14), c)

def code_to_method_a_go(b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool, b7: Bool, c: U32) -> Maybe<&2, Methods.Method>:
  match b1 b2 b3 b4 b5 b6 b7:
    case True{} _ _ _ _ _ _: Some{Methods.CreateAction{}}
    case _ True{} _ _ _ _ _: Some{Methods.SignAction{}}
    case _ _ True{} _ _ _ _: Some{Methods.AbortAction{}}
    case _ _ _ True{} _ _ _: Some{Methods.ListActions{}}
    case _ _ _ _ True{} _ _: Some{Methods.InternalizeAction{}}
    case _ _ _ _ _ True{} _: Some{Methods.ListOutputs{}}
    case _ _ _ _ _ _ True{}: Some{Methods.RelinquishOutput{}}
    case _ _ _ _ _ _ _: code_to_method_b(c)

def code_to_method(+c: U32) -> Maybe<&2, Methods.Method>:
  code_to_method_a_go(U32.is_eq(c, 1), U32.is_eq(c, 2), U32.is_eq(c, 3), U32.is_eq(c, 4), U32.is_eq(c, 5), U32.is_eq(c, 6), U32.is_eq(c, 7), c)

# ------------------------------------------------------------------------------
# Originator FQDN validation (UTF-8, <= 250 octets, labels 1..63, optional :port)
# ------------------------------------------------------------------------------

type FqdnSt is Data:
  FqdnLabel{len: U32, last_hyphen: Bool}
  FqdnPort{digits: U32, acc: U32}
  FqdnBad{}

def fqdn_label_char_ok(+b: U32) -> Bool:
  in_range(b, 97, 122) || in_range(b, 48, 57) || U32.is_eq(b, 45) || U32.is_gt(b, 127)

def fqdn_step_label_dot(len_ok: Bool, last_hyphen: Bool) -> FqdnSt:
  match len_ok last_hyphen:
    case True{} False{}: FqdnLabel{0, False{}}
    case _ _: FqdnBad{}

def fqdn_step_label_colon(len_ok: Bool, last_hyphen: Bool) -> FqdnSt:
  match len_ok last_hyphen:
    case True{} False{}: FqdnPort{0, 0}
    case _ _: FqdnBad{}

def fqdn_step_label_len(lt63: Bool, len: U32, is_hyphen: Bool) -> FqdnSt:
  match lt63:
    case True{}: FqdnLabel{(len + 1 : U32), is_hyphen}
    case False{}: FqdnBad{}

def fqdn_step_label_ch(ok: Bool, is_hyphen: Bool, len_zero: Bool, +len: U32) -> FqdnSt:
  match ok is_hyphen len_zero:
    case False{} _ _: FqdnBad{}
    case True{} True{} True{}: FqdnBad{}
    case True{} _ _: fqdn_step_label_len(U32.is_lt(len, 63), len, is_hyphen)

def fqdn_step_label_go(is_dot: Bool, is_colon: Bool, +b: U32, +len: U32, last_hyphen: Bool) -> FqdnSt:
  match is_dot is_colon:
    case True{} _: fqdn_step_label_dot(U32.is_gt(len, 0), last_hyphen)
    case False{} True{}: fqdn_step_label_colon(U32.is_gt(len, 0), last_hyphen)
    case False{} False{}:
      fqdn_step_label_ch(fqdn_label_char_ok(b), U32.is_eq(b, 45), U32.is_eq(len, 0), len)

def fqdn_step_label(+b: U32, +len: U32, last_hyphen: Bool) -> FqdnSt:
  fqdn_step_label_go(U32.is_eq(b, 46), U32.is_eq(b, 58), b, len, last_hyphen)

def fqdn_step_port_bound(ok: Bool, digits: U32, nxt: U32) -> FqdnSt:
  match ok:
    case True{}: FqdnPort{(digits + 1 : U32), nxt}
    case False{}: FqdnBad{}

def fqdn_step_port_digit_go(is_dig: Bool, lt5: Bool, d: U32, digits: U32, acc: U32) -> FqdnSt:
  match is_dig lt5:
    case True{} True{}:
      +nxt = (acc * 10 + d : U32)
      fqdn_step_port_bound(u32_le_limit(nxt, 65535), digits, nxt)
    case _ _: FqdnBad{}

def fqdn_step_port_digit(is_dig: Bool, d: U32, +digits: U32, acc: U32) -> FqdnSt:
  fqdn_step_port_digit_go(is_dig, U32.is_lt(digits, 5), d, digits, acc)

def fqdn_walk(+bs: +List<U32>, st: FqdnSt) -> Bool:
  match bs st:
    case Nil{} FqdnLabel{+len, last_hyphen}:
      U32.is_gt(len, 0) && Bool.not(last_hyphen)
    case Nil{} FqdnPort{+digits, _}:
      U32.is_gt(digits, 0)
    case Nil{} FqdnBad{}:
      False{}
    case _ FqdnBad{}:
      False{}
    case +b <> t FqdnLabel{len, last_hyphen}:
      fqdn_walk(t, fqdn_step_label(b, len, last_hyphen))
    case +b <> t FqdnPort{digits, acc}:
      fqdn_walk(t, fqdn_step_port_digit(in_range(b, 48, 57), (b - 48 : U32), digits, acc))

def originator_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}: True{}
    case Con{_, _}:
      u32_le_limit(U32.from_nat(List.length(&2, U32, bs)), 250)
      && Common.utf8_validate(bs)
      && fqdn_walk(bs, FqdnLabel{0, False{}})

# ------------------------------------------------------------------------------
# Primitive readers & writers
# ------------------------------------------------------------------------------

def read_u8_res(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, WireError, OutU8>:
  match r:
    case Fail{e}: Fail{parse_err(e)}
    case Done{Cursor.CursorU32{v, rest}}: Done{OutU8{v, rest}}

def read_u8(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutU8>:
  read_u8_res(Cursor.read_byte(c))

def write_u8_ok(ok: Bool, v: U32) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{[v]}
    case False{}: Fail{WireBadByte{}}

def write_u8(+v: U32) -> Result<&2, &2, WireError, +List<U32>>:
  write_u8_ok(U32.is_lt(v, 256), v)

def read_bool_go(is0: Bool, is1: Bool, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutBool>:
  match is0 is1:
    case True{} _: Done{OutBool{False{}, rest}}
    case False{} True{}: Done{OutBool{True{}, rest}}
    case False{} False{}: Fail{WireBadFlag{}}

def read_bool_res(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, OutBool>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+v, rest}}: read_bool_go(U32.is_eq(v, 0), U32.is_eq(v, 1), rest)

def read_bool(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBool>:
  read_bool_res(read_u8(c))

def write_bool(b: Bool) -> +List<U32>:
  match b:
    case False{}: [0]
    case True{}: [1]

def read_opt_bool_go(is_neg1: Bool, is0: Bool, is1: Bool, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBool>:
  match is_neg1 is0 is1:
    case True{} _ _: Done{OutOptBool{None{}, rest}}
    case False{} True{} _: Done{OutOptBool{Some{False{}}, rest}}
    case False{} False{} True{}: Done{OutOptBool{Some{True{}}, rest}}
    case False{} False{} False{}: Fail{WireBadFlag{}}

def read_opt_bool_res(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, OutOptBool>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+v, rest}}: read_opt_bool_go(U32.is_eq(v, 255), U32.is_eq(v, 0), U32.is_eq(v, 1), rest)

def read_opt_bool(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBool>:
  read_opt_bool_res(read_u8(c))

def write_opt_bool(mb: Maybe<&2, Bool>) -> +List<U32>:
  match mb:
    case None{}: [255]
    case Some{False{}}: [0]
    case Some{True{}}: [1]

def read_varint_u64_res(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, WireError, OutU64>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{CompactSize.CompactOut{v, rest}}: Done{OutU64{v, rest}}

def read_varint_u64(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutU64>:
  read_varint_u64_res(CompactSize.decode(c))

def write_varint_u64(+v: U64.U64) -> +List<U32>:
  CompactSize.encode(v)

def read_varint_u32_hi(hi_zero: Bool, lo: U32, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutU32>:
  match hi_zero:
    case True{}: Done{OutU32{lo, rest}}
    case False{}: Fail{WireInvalidValue{}}

def read_varint_u32_res(r: Result<&2, &2, WireError, OutU64>) -> Result<&2, &2, WireError, OutU32>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU64{U64.U64{lo, hi}, rest}}: read_varint_u32_hi(U32.is_eq(hi, 0), lo, rest)

def read_varint_u32(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutU32>:
  read_varint_u32_res(read_varint_u64(c))

def write_varint_u32(+v: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{v, 0})

def read_opt_varint_u32_pick(is_neg1: Bool, hi_zero: Bool, lo: U32, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptU32>:
  match is_neg1 hi_zero:
    case True{} _: Done{OutOptU32{None{}, rest}}
    case False{} True{}: Done{OutOptU32{Some{lo}, rest}}
    case False{} False{}: Fail{WireInvalidValue{}}

def read_opt_varint_u32_res(r: Result<&2, &2, WireError, OutU64>) -> Result<&2, &2, WireError, OutOptU32>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU64{U64.U64{+lo, +hi}, rest}}:
      read_opt_varint_u32_pick(Common.u64_eq(U64.U64{lo, hi}, varint_minus_one()), U32.is_eq(hi, 0), lo, rest)

def read_opt_varint_u32(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptU32>:
  read_opt_varint_u32_res(read_varint_u64(c))

def write_opt_varint_u32(mv: Maybe<&2, U32>) -> +List<U32>:
  match mv:
    case None{}: CompactSize.encode(varint_minus_one())
    case Some{v}: CompactSize.encode(U64.U64{v, 0})

def read_signed_offset_pick(hi_zero: Bool, hi_all: Bool, lo: U32, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutSignedOffset>:
  match hi_zero hi_all:
    case True{} _: Done{OutSignedOffset{OffsetOldest{lo}, rest}}
    case False{} True{}: Done{OutSignedOffset{OffsetNewest{(4294967295 - lo : U32)}, rest}}
    case False{} False{}: Fail{WireInvalidValue{}}

def read_signed_offset_res(r: Result<&2, &2, WireError, OutU64>) -> Result<&2, &2, WireError, OutSignedOffset>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU64{U64.U64{lo, +hi}, rest}}:
      read_signed_offset_pick(U32.is_eq(hi, 0), U32.is_eq(hi, 4294967295), lo, rest)

def read_signed_offset(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutSignedOffset>:
  read_signed_offset_res(read_varint_u64(c))

def write_signed_offset(off: WireSignedOffset) -> +List<U32>:
  match off:
    case OffsetOldest{skip}: CompactSize.encode(U64.U64{skip, 0})
    case OffsetNewest{skip}: CompactSize.encode(U64.U64{(4294967295 - skip : U32), 4294967295})

def u64_twos_neg_go(lo_zero: Bool, inv_lo: U32, inv_hi: U32) -> U64.U64:
  match lo_zero:
    case True{}: U64.U64{0, (inv_hi + 1 : U32)}
    case False{}: U64.U64{(inv_lo + 1 : U32), inv_hi}

def u64_twos_neg(+x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{+lo, +hi}:
      u64_twos_neg_go(U32.is_eq(lo, 0), (4294967295 - lo : U32), (4294967295 - hi : U32))

def read_signed_sats_neg(ok: Bool, mag: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutSignedSats>:
  match ok:
    case True{}: Done{OutSignedSats{SignedNeg{mag}, rest}}
    case False{}: Fail{WireInvalidValue{}}

def read_signed_sats_pick(is_pos: Bool, +raw: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutSignedSats>:
  match is_pos:
    case True{}: Done{OutSignedSats{SignedPos{raw}, rest}}
    case False{}:
      +mag = u64_twos_neg(raw)
      read_signed_sats_neg(Common.u64_le(mag, max_satoshis()) && Bool.not(Common.u64_eq(mag, U64.U64{0, 0})), mag, rest)

def read_signed_sats_res(r: Result<&2, &2, WireError, OutU64>) -> Result<&2, &2, WireError, OutSignedSats>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU64{+raw, rest}}:
      read_signed_sats_pick(Common.u64_le(raw, max_satoshis()), raw, rest)

def read_signed_sats(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutSignedSats>:
  read_signed_sats_res(read_varint_u64(c))

def write_signed_sats_ok(ok: Bool, +raw: U64.U64) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{CompactSize.encode(raw)}
    case False{}: Fail{WireInvalidValue{}}

def write_signed_sats(s: WireSignedSats) -> Result<&2, &2, WireError, +List<U32>>:
  match s:
    case SignedPos{+m}:
      write_signed_sats_ok(Common.u64_le(m, max_satoshis()), m)
    case SignedNeg{+m}:
      write_signed_sats_ok(Common.u64_le(m, max_satoshis()) && Bool.not(Common.u64_eq(m, U64.U64{0, 0})), u64_twos_neg(m))

def read_fixed_bytes_res(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, WireError, OutBytes>:
  match r:
    case Fail{e}: Fail{parse_err(e)}
    case Done{Cursor.CursorExact{bs, rest}}: Done{OutBytes{bs, rest}}

def read_fixed_bytes(+n: U32, c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  read_fixed_bytes_res(Cursor.read_exact(max_wire_bytes(), n, c))

def read_varint_bytes_count(r: Result<&2, &2, CompactSize.CompactError, U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{n}: read_fixed_bytes(n, rest)

def read_varint_bytes_res(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, WireError, OutBytes>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{CompactSize.CompactOut{len, rest}}:
      read_varint_bytes_count(CompactSize.to_count(len, max_wire_bytes()), rest)

def read_varint_bytes(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  read_varint_bytes_res(CompactSize.decode(c))

def write_varint_bytes_ok(ok: Bool, n: U32, bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{app(write_varint_u32(n), bs)}
    case False{}: Fail{WireBadByte{}}

def write_varint_bytes(+bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  +n = U32.from_nat(List.length(&2, U32, bs))
  write_varint_bytes_ok(Validated.bytes_ok(bs) && u32_le_limit(n, max_wire_bytes()), n, bs)

def read_opt_varint_bytes_wrap(r: Result<&2, &2, WireError, OutBytes>) -> Result<&2, &2, WireError, OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{bs, rest}}: Done{OutOptBytes{Some{bs}, rest}}

def read_opt_varint_bytes_pick(is_neg1: Bool, len: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytes>:
  match is_neg1:
    case True{}: Done{OutOptBytes{None{}, rest}}
    case False{}: read_opt_varint_bytes_wrap(read_varint_bytes_count(CompactSize.to_count(len, max_wire_bytes()), rest))

def read_opt_varint_bytes_res(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, WireError, OutOptBytes>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{CompactSize.CompactOut{+len, rest}}:
      read_opt_varint_bytes_pick(Common.u64_eq(len, varint_minus_one()), len, rest)

def read_opt_varint_bytes(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytes>:
  read_opt_varint_bytes_res(CompactSize.decode(c))

def write_opt_varint_bytes(mbs: Maybe<&2, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match mbs:
    case None{}: Done{CompactSize.encode(varint_minus_one())}
    case Some{bs}: write_varint_bytes(bs)

def check_utf8_out(ok: Bool, bs: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  match ok:
    case True{}: Done{OutBytes{bs, rest}}
    case False{}: Fail{WireBadUtf8{}}

def read_utf8_res(r: Result<&2, &2, WireError, OutBytes>) -> Result<&2, &2, WireError, OutBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{+bs, rest}}: check_utf8_out(Common.utf8_validate(bs), bs, rest)

def read_utf8(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  read_utf8_res(read_varint_bytes(c))

def write_utf8_ok(ok: Bool, bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: write_varint_bytes(bs)
    case False{}: Fail{WireBadUtf8{}}

def write_utf8(+bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  write_utf8_ok(Common.utf8_validate(bs), bs)

def check_opt_utf8_out(ok: Bool, bs: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytes>:
  match ok:
    case True{}: Done{OutOptBytes{Some{bs}, rest}}
    case False{}: Fail{WireBadUtf8{}}

def read_opt_utf8_res(r: Result<&2, &2, WireError, OutOptBytes>) -> Result<&2, &2, WireError, OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptBytes{None{}, rest}}: Done{OutOptBytes{None{}, rest}}
    case Done{OutOptBytes{Some{+bs}, rest}}: check_opt_utf8_out(Common.utf8_validate(bs), bs, rest)

def read_opt_utf8(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytes>:
  read_opt_utf8_res(read_opt_varint_bytes(c))

def write_opt_utf8(mbs: Maybe<&2, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match mbs:
    case None{}: Done{CompactSize.encode(varint_minus_one())}
    case Some{bs}: write_utf8(bs)

def read_int8_opt_utf8_read(r: Result<&2, &2, WireError, OutBytes>) -> Result<&2, &2, WireError, OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{+bs, rest}}: check_opt_utf8_out(Common.utf8_validate(bs), bs, rest)

def read_int8_opt_utf8_len(is_neg1: Bool, is_valid: Bool, n: U32, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytes>:
  match is_neg1 is_valid:
    case True{} _: Done{OutOptBytes{None{}, rest}}
    case False{} True{}: read_int8_opt_utf8_read(read_fixed_bytes(n, rest))
    case False{} False{}: Fail{WireBadLength{}}

def read_int8_opt_utf8_res(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, OutOptBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+b, rest}}: read_int8_opt_utf8_len(U32.is_eq(b, 255), u32_le_limit(b, 127), b, rest)

def read_int8_opt_utf8(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytes>:
  read_int8_opt_utf8_res(read_u8(c))

def write_int8_opt_utf8_ok(ok: Bool, n: U32, bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{n <> bs}
    case False{}: Fail{WireBadLength{}}

def write_int8_opt_utf8(mbs: Maybe<&2, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match mbs:
    case None{}: Done{[255]}
    case Some{+bs}:
      +n = U32.from_nat(List.length(&2, U32, bs))
      write_int8_opt_utf8_ok(Common.utf8_validate(bs) && u32_le_limit(n, 127), n, bs)

def sec33_ok(+bs: +List<U32>) -> Bool:
  match bs:
    case +h <> _:
      (U32.is_eq(h, 2) || U32.is_eq(h, 3)) && U32.is_eq(U32.from_nat(List.length(&2, U32, bs)), 33) && Validated.bytes_ok(bs)
    case Nil{}: False{}

def check_pubkey33_out(ok: Bool, bs: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  match ok:
    case True{}: Done{OutBytes{bs, rest}}
    case False{}: Fail{WireInvalidValue{}}

def read_pubkey33_res(r: Result<&2, &2, WireError, OutBytes>) -> Result<&2, &2, WireError, OutBytes>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{+bs, rest}}: check_pubkey33_out(sec33_ok(bs), bs, rest)

def read_pubkey33(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  read_pubkey33_res(read_fixed_bytes(33, c))

def write_pubkey33_ok(ok: Bool, bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{bs}
    case False{}: Fail{WireInvalidValue{}}

def write_pubkey33(+bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  write_pubkey33_ok(sec33_ok(bs), bs)

def fixed32_ok(+bs: +List<U32>) -> Bool:
  U32.is_eq(U32.from_nat(List.length(&2, U32, bs)), 32) && Validated.bytes_ok(bs)

def read_fixed32(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  read_fixed_bytes(32, c)

def write_fixed32_ok(ok: Bool, bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{bs}
    case False{}: Fail{WireBadLength{}}

def write_fixed32(+bs: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  write_fixed32_ok(fixed32_ok(bs), bs)

def read_outpoint_vout(r: Result<&2, &2, WireError, OutU32>, txid: +List<U32>) -> Result<&2, &2, WireError, OutOutpoint>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU32{vout, rest}}: Done{OutOutpoint{WireOutpoint{txid, vout}, rest}}

def read_outpoint_txid(r: Result<&2, &2, WireError, OutBytes>) -> Result<&2, &2, WireError, OutOutpoint>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{txid, rest}}: read_outpoint_vout(read_varint_u32(rest), txid)

def read_outpoint(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOutpoint>:
  read_outpoint_txid(read_fixed32(c))

def write_outpoint_ok(ok: Bool, txid: +List<U32>, vout: U32) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{app(txid, write_varint_u32(vout))}
    case False{}: Fail{WireBadLength{}}

def write_outpoint(op: WireOutpoint) -> Result<&2, &2, WireError, +List<U32>>:
  match op:
    case WireOutpoint{+txid, vout}: write_outpoint_ok(fixed32_ok(txid), txid, vout)

# ------------------------------------------------------------------------------
# Bounded collection readers & writers
# ------------------------------------------------------------------------------

def rev_bytes_list_go(+xs: +List<+List<U32>>, acc: +List<+List<U32>>) -> +List<+List<U32>>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_bytes_list_go(t, h <> acc)

def rev_outpoint_list_go(+xs: +List<WireOutpoint>, acc: +List<WireOutpoint>) -> +List<WireOutpoint>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_outpoint_list_go(t, h <> acc)

def rev_kv_list_go(+xs: +List<WireKv>, acc: +List<WireKv>) -> +List<WireKv>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_kv_list_go(t, h <> acc)

def read_count_to(r: Result<&2, &2, CompactSize.CompactError, U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutU32>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{cnt}: Done{OutU32{cnt, rest}}

def read_count_res(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, WireError, OutU32>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{CompactSize.CompactOut{n, rest}}: read_count_to(CompactSize.to_count(n, max_wire_items()), rest)

def read_count_bounded(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutU32>:
  read_count_res(CompactSize.decode(c))

def read_opt_count_to(r: Result<&2, &2, CompactSize.CompactError, U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptU32>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{cnt}: Done{OutOptU32{Some{cnt}, rest}}

def read_opt_count_pick(is_neg1: Bool, n: U64.U64, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptU32>:
  match is_neg1:
    case True{}: Done{OutOptU32{None{}, rest}}
    case False{}: read_opt_count_to(CompactSize.to_count(n, max_wire_items()), rest)

def read_opt_count_res(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, WireError, OutOptU32>:
  match r:
    case Fail{e}: Fail{compact_err(e)}
    case Done{CompactSize.CompactOut{+n, rest}}:
      read_opt_count_pick(Common.u64_eq(n, varint_minus_one()), n, rest)

def read_opt_count_bounded(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptU32>:
  read_opt_count_res(CompactSize.decode(c))

type ListLoopSt is Data:
  ListGo{c: Cursor.Cursor, acc: +List<+List<U32>>}
  ListErr{e: WireError}

def list_step_res(r: Result<&2, &2, WireError, OutBytes>, acc: +List<+List<U32>>) -> ListLoopSt:
  match r:
    case Fail{e}: ListErr{e}
    case Done{OutBytes{item, rest}}: ListGo{rest, item <> acc}

def read_utf8_loop(n: Nat, st: ListLoopSt) -> Result<&2, &2, WireError, OutBytesList>:
  match n st:
    case _ ListErr{e}: Fail{e}
    case 0n ListGo{c, acc}: Done{OutBytesList{rev_bytes_list_go(acc, []), c}}
    case 1n+p ListGo{c, acc}: read_utf8_loop(p, list_step_res(read_utf8(c), acc))

def read_utf8_list_res(r: Result<&2, &2, WireError, OutU32>) -> Result<&2, &2, WireError, OutBytesList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU32{cnt, rest}}: read_utf8_loop(U32.to_nat(cnt), ListGo{rest, []})

def read_utf8_list(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytesList>:
  read_utf8_list_res(read_count_bounded(c))

def wrap_opt_bytes_list(r: Result<&2, &2, WireError, OutBytesList>) -> Result<&2, &2, WireError, OutOptBytesList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytesList{xs, rest}}: Done{OutOptBytesList{Some{xs}, rest}}

def read_opt_utf8_list_res(r: Result<&2, &2, WireError, OutOptU32>) -> Result<&2, &2, WireError, OutOptBytesList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptU32{None{}, rest}}: Done{OutOptBytesList{None{}, rest}}
    case Done{OutOptU32{Some{cnt}, rest}}: wrap_opt_bytes_list(read_utf8_loop(U32.to_nat(cnt), ListGo{rest, []}))

def read_opt_utf8_list(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytesList>:
  read_opt_utf8_list_res(read_opt_count_bounded(c))

def write_utf8_items(+xs: +List<+List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: cat2(write_utf8(h), write_utf8_items(t))

def write_list_header(ok: Bool, cnt: U32, body: Result<&2, &2, WireError, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case False{}: Fail{WireResourceLimit{}}
    case True{}: cat2(Done{write_varint_u32(cnt)}, body)

def write_utf8_list(+xs: +List<+List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  +cnt = U32.from_nat(List.length(&2, +List<U32>, xs))
  write_list_header(u32_le_limit(cnt, max_wire_items()), cnt, write_utf8_items(xs))

def write_opt_utf8_list(mxs: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, WireError, +List<U32>>:
  match mxs:
    case None{}: Done{CompactSize.encode(varint_minus_one())}
    case Some{xs}: write_utf8_list(xs)

def read_fixed32_loop(n: Nat, st: ListLoopSt) -> Result<&2, &2, WireError, OutBytesList>:
  match n st:
    case _ ListErr{e}: Fail{e}
    case 0n ListGo{c, acc}: Done{OutBytesList{rev_bytes_list_go(acc, []), c}}
    case 1n+p ListGo{c, acc}: read_fixed32_loop(p, list_step_res(read_fixed32(c), acc))

def read_fixed32_list_res(r: Result<&2, &2, WireError, OutU32>) -> Result<&2, &2, WireError, OutBytesList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU32{cnt, rest}}: read_fixed32_loop(U32.to_nat(cnt), ListGo{rest, []})

def read_fixed32_list(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytesList>:
  read_fixed32_list_res(read_count_bounded(c))

def read_opt_fixed32_list_res(r: Result<&2, &2, WireError, OutOptU32>) -> Result<&2, &2, WireError, OutOptBytesList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptU32{None{}, rest}}: Done{OutOptBytesList{None{}, rest}}
    case Done{OutOptU32{Some{cnt}, rest}}: wrap_opt_bytes_list(read_fixed32_loop(U32.to_nat(cnt), ListGo{rest, []}))

def read_opt_fixed32_list(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptBytesList>:
  read_opt_fixed32_list_res(read_opt_count_bounded(c))

def write_fixed32_items(+xs: +List<+List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: cat2(write_fixed32(h), write_fixed32_items(t))

def write_fixed32_list(+xs: +List<+List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  +cnt = U32.from_nat(List.length(&2, +List<U32>, xs))
  write_list_header(u32_le_limit(cnt, max_wire_items()), cnt, write_fixed32_items(xs))

def write_opt_fixed32_list(mxs: Maybe<&2, +List<+List<U32>>>) -> Result<&2, &2, WireError, +List<U32>>:
  match mxs:
    case None{}: Done{CompactSize.encode(varint_minus_one())}
    case Some{xs}: write_fixed32_list(xs)

def read_pubkey33_loop(n: Nat, st: ListLoopSt) -> Result<&2, &2, WireError, OutBytesList>:
  match n st:
    case _ ListErr{e}: Fail{e}
    case 0n ListGo{c, acc}: Done{OutBytesList{rev_bytes_list_go(acc, []), c}}
    case 1n+p ListGo{c, acc}: read_pubkey33_loop(p, list_step_res(read_pubkey33(c), acc))

def read_pubkey33_list_res(r: Result<&2, &2, WireError, OutU32>) -> Result<&2, &2, WireError, OutBytesList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU32{cnt, rest}}: read_pubkey33_loop(U32.to_nat(cnt), ListGo{rest, []})

def read_pubkey33_list(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytesList>:
  read_pubkey33_list_res(read_count_bounded(c))

def write_pubkey33_items(+xs: +List<+List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: cat2(write_pubkey33(h), write_pubkey33_items(t))

def write_pubkey33_list(+xs: +List<+List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  +cnt = U32.from_nat(List.length(&2, +List<U32>, xs))
  write_list_header(u32_le_limit(cnt, max_wire_items()), cnt, write_pubkey33_items(xs))

type OpLoopSt is Data:
  OpGo{c: Cursor.Cursor, acc: +List<WireOutpoint>}
  OpErr{e: WireError}

def op_step_res(r: Result<&2, &2, WireError, OutOutpoint>, acc: +List<WireOutpoint>) -> OpLoopSt:
  match r:
    case Fail{e}: OpErr{e}
    case Done{OutOutpoint{op, rest}}: OpGo{rest, op <> acc}

def read_outpoint_loop(n: Nat, st: OpLoopSt) -> Result<&2, &2, WireError, OutOutpointList>:
  match n st:
    case _ OpErr{e}: Fail{e}
    case 0n OpGo{c, acc}: Done{OutOutpointList{rev_outpoint_list_go(acc, []), c}}
    case 1n+p OpGo{c, acc}: read_outpoint_loop(p, op_step_res(read_outpoint(c), acc))

def wrap_opt_outpoint_list(r: Result<&2, &2, WireError, OutOutpointList>) -> Result<&2, &2, WireError, OutOptOutpointList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOutpointList{xs, rest}}: Done{OutOptOutpointList{Some{xs}, rest}}

def read_opt_outpoint_list_res(r: Result<&2, &2, WireError, OutOptU32>) -> Result<&2, &2, WireError, OutOptOutpointList>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptU32{None{}, rest}}: Done{OutOptOutpointList{None{}, rest}}
    case Done{OutOptU32{Some{cnt}, rest}}: wrap_opt_outpoint_list(read_outpoint_loop(U32.to_nat(cnt), OpGo{rest, []}))

def read_opt_outpoint_list(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutOptOutpointList>:
  read_opt_outpoint_list_res(read_opt_count_bounded(c))

def write_outpoint_items(+xs: +List<WireOutpoint>) -> Result<&2, &2, WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: cat2(write_outpoint(h), write_outpoint_items(t))

def write_opt_outpoint_list(mxs: Maybe<&2, +List<WireOutpoint>>) -> Result<&2, &2, WireError, +List<U32>>:
  match mxs:
    case None{}: Done{CompactSize.encode(varint_minus_one())}
    case Some{+xs}:
      +cnt = U32.from_nat(List.length(&2, WireOutpoint, xs))
      write_list_header(u32_le_limit(cnt, max_wire_items()), cnt, write_outpoint_items(xs))

# Unique-key map
def kv_has_key(+xs: +List<WireKv>, +k: +List<U32>) -> Bool:
  match xs:
    case Nil{}: False{}
    case WireKv{ek, _} <> t:
      bytes_eq(ek, k) || kv_has_key(t, k)

def kv_map_unique(+xs: +List<WireKv>) -> Bool:
  match xs:
    case Nil{}: True{}
    case WireKv{k, _} <> t:
      Bool.not(kv_has_key(t, k)) && kv_map_unique(t)

type KvLoopSt is Data:
  KvGo{c: Cursor.Cursor, acc: +List<WireKv>}
  KvErr{e: WireError}

def read_kv_val(val_utf8: Bool, c: Cursor.Cursor) -> Result<&2, &2, WireError, OutBytes>:
  match val_utf8:
    case True{}: read_utf8(c)
    case False{}: read_varint_bytes(c)

def kv_step_val(r: Result<&2, &2, WireError, OutBytes>, k: +List<U32>, acc: +List<WireKv>) -> KvLoopSt:
  match r:
    case Fail{e}: KvErr{e}
    case Done{OutBytes{v, rest}}: KvGo{rest, WireKv{k, v} <> acc}

def kv_step_dup(dup: Bool, val_utf8: Bool, k: +List<U32>, rest: Cursor.Cursor, acc: +List<WireKv>) -> KvLoopSt:
  match dup:
    case True{}: KvErr{WireDuplicateKey{}}
    case False{}: kv_step_val(read_kv_val(val_utf8, rest), k, acc)

def kv_step_key(r: Result<&2, &2, WireError, OutBytes>, val_utf8: Bool, +acc: +List<WireKv>) -> KvLoopSt:
  match r:
    case Fail{e}: KvErr{e}
    case Done{OutBytes{+k, rest}}: kv_step_dup(kv_has_key(acc, k), val_utf8, k, rest, acc)

def read_kv_loop(n: Nat, +val_utf8: Bool, st: KvLoopSt) -> Result<&2, &2, WireError, OutKvMap>:
  match n st:
    case _ KvErr{e}: Fail{e}
    case 0n KvGo{c, acc}: Done{OutKvMap{rev_kv_list_go(acc, []), c}}
    case 1n+p KvGo{c, acc}: read_kv_loop(p, val_utf8, kv_step_key(read_utf8(c), val_utf8, acc))

def read_kv_map_res(r: Result<&2, &2, WireError, OutU32>, val_utf8: Bool) -> Result<&2, &2, WireError, OutKvMap>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU32{cnt, rest}}: read_kv_loop(U32.to_nat(cnt), val_utf8, KvGo{rest, []})

def read_kv_map(val_utf8: Bool, c: Cursor.Cursor) -> Result<&2, &2, WireError, OutKvMap>:
  read_kv_map_res(read_count_bounded(c), val_utf8)

def write_kv_val(val_utf8: Bool, v: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match val_utf8:
    case True{}: write_utf8(v)
    case False{}: write_varint_bytes(v)

def write_kv_items(+val_utf8: Bool, +xs: +List<WireKv>) -> Result<&2, &2, WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case WireKv{k, v} <> t:
      cat3(write_utf8(k), write_kv_val(val_utf8, v), write_kv_items(val_utf8, t))

def write_kv_map_ok(lim_ok: Bool, uniq_ok: Bool, cnt: U32, val_utf8: Bool, xs: +List<WireKv>) -> Result<&2, &2, WireError, +List<U32>>:
  match lim_ok uniq_ok:
    case False{} _: Fail{WireResourceLimit{}}
    case True{} False{}: Fail{WireDuplicateKey{}}
    case True{} True{}: cat2(Done{write_varint_u32(cnt)}, write_kv_items(val_utf8, xs))

def write_kv_map(val_utf8: Bool, +xs: +List<WireKv>) -> Result<&2, &2, WireError, +List<U32>>:
  +cnt = U32.from_nat(List.length(&2, WireKv, xs))
  write_kv_map_ok(u32_le_limit(cnt, max_wire_items()), kv_map_unique(xs), cnt, val_utf8, xs)

# ------------------------------------------------------------------------------
# Shared BRC-100 structs: ProtocolID, Counterparty, Privileged, KeyRelated
# ------------------------------------------------------------------------------

def read_protocol_name(r: Result<&2, &2, WireError, OutBytes>, lvl: U32) -> Result<&2, &2, WireError, OutProtocolId>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{name, rest}}: Done{OutProtocolId{WireProtocolId{lvl, name}, rest}}

def read_protocol_lvl(ok: Bool, lvl: U32, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutProtocolId>:
  match ok:
    case False{}: Fail{WireBadFlag{}}
    case True{}: read_protocol_name(read_utf8(rest), lvl)

def read_protocol_id_res(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, OutProtocolId>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+lvl, rest}}: read_protocol_lvl(u32_le_limit(lvl, 2), lvl, rest)

def read_protocol_id(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutProtocolId>:
  read_protocol_id_res(read_u8(c))

def write_protocol_ok(ok: Bool, lvl: U32, name: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case False{}: Fail{WireBadFlag{}}
    case True{}: cat2(Done{[lvl]}, write_utf8(name))

def write_protocol_id(p: WireProtocolId) -> Result<&2, &2, WireError, +List<U32>>:
  match p:
    case WireProtocolId{+lvl, name}: write_protocol_ok(u32_le_limit(lvl, 2), lvl, name)

def read_cp_tail(r: Result<&2, &2, WireError, OutBytes>, b: U32) -> Result<&2, &2, WireError, OutCounterparty>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{tail32, rest}}: Done{OutCounterparty{WireCpPubKey{b <> tail32}, rest}}

def read_counterparty_byte(is0: Bool, is11: Bool, is12: Bool, is_sec: Bool, b: U32, rest: Cursor.Cursor) -> Result<&2, &2, WireError, OutCounterparty>:
  match is0 is11 is12 is_sec:
    case True{} _ _ _: Done{OutCounterparty{WireCpNone{}, rest}}
    case _ True{} _ _: Done{OutCounterparty{WireCpSelf{}, rest}}
    case _ _ True{} _: Done{OutCounterparty{WireCpAnyone{}, rest}}
    case _ _ _ True{}: read_cp_tail(read_fixed32(rest), b)
    case _ _ _ _: Fail{WireBadFlag{}}

def read_counterparty_res(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, OutCounterparty>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+b, rest}}:
      read_counterparty_byte(U32.is_eq(b, 0), U32.is_eq(b, 11), U32.is_eq(b, 12), (U32.is_eq(b, 2) || U32.is_eq(b, 3)), b, rest)

def read_counterparty(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutCounterparty>:
  read_counterparty_res(read_u8(c))

def write_counterparty(cp: WireCounterparty) -> Result<&2, &2, WireError, +List<U32>>:
  match cp:
    case WireCpNone{}: Done{[0]}
    case WireCpSelf{}: Done{[11]}
    case WireCpAnyone{}: Done{[12]}
    case WireCpPubKey{pub}: write_pubkey33(pub)

def read_priv_reason(r: Result<&2, &2, WireError, OutOptBytes>, priv: Maybe<&2, Bool>) -> Result<&2, &2, WireError, OutPrivParams>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptBytes{reason, rest}}: Done{OutPrivParams{WirePrivParams{priv, reason}, rest}}

def read_priv_res(r: Result<&2, &2, WireError, OutOptBool>) -> Result<&2, &2, WireError, OutPrivParams>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptBool{priv, rest}}: read_priv_reason(read_int8_opt_utf8(rest), priv)

def read_priv_params(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutPrivParams>:
  read_priv_res(read_opt_bool(c))

def write_priv_params(p: WirePrivParams) -> Result<&2, &2, WireError, +List<U32>>:
  match p:
    case WirePrivParams{priv, reason}: cat2(Done{write_opt_bool(priv)}, write_int8_opt_utf8(reason))

def read_kp_priv(r: Result<&2, &2, WireError, OutPrivParams>, proto: WireProtocolId, kid: +List<U32>, cp: WireCounterparty) -> Result<&2, &2, WireError, OutKeyParams>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutPrivParams{priv, rest}}: Done{OutKeyParams{WireKeyParams{proto, kid, cp, priv}, rest}}

def read_kp_cp(r: Result<&2, &2, WireError, OutCounterparty>, proto: WireProtocolId, kid: +List<U32>) -> Result<&2, &2, WireError, OutKeyParams>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutCounterparty{cp, rest}}: read_kp_priv(read_priv_params(rest), proto, kid, cp)

def read_kp_kid(r: Result<&2, &2, WireError, OutBytes>, proto: WireProtocolId) -> Result<&2, &2, WireError, OutKeyParams>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{kid, rest}}: read_kp_cp(read_counterparty(rest), proto, kid)

def read_kp_proto(r: Result<&2, &2, WireError, OutProtocolId>) -> Result<&2, &2, WireError, OutKeyParams>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutProtocolId{proto, rest}}: read_kp_kid(read_utf8(rest), proto)

def read_key_params(c: Cursor.Cursor) -> Result<&2, &2, WireError, OutKeyParams>:
  read_kp_proto(read_protocol_id(c))

def write_key_params(kp: WireKeyParams) -> Result<&2, &2, WireError, +List<U32>>:
  match kp:
    case WireKeyParams{proto, kid, cp, priv}:
      cat4(write_protocol_id(proto), write_utf8(kid), write_counterparty(cp), write_priv_params(priv))

# ------------------------------------------------------------------------------
# Top-level Wallet Wire Frame codecs (BRC-100 lines 1560-1636)
# ------------------------------------------------------------------------------

def decode_req_orig_ok(ok: Bool, m: Methods.Method, orig: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, WireError, WireRequestFrame>:
  match ok:
    case False{}: Fail{WireBadOriginator{}}
    case True{}: Done{WireRequestFrame{m, orig, remaining_bytes(rest)}}

def decode_req_orig_bytes(r: Result<&2, &2, WireError, OutBytes>, m: Methods.Method) -> Result<&2, &2, WireError, WireRequestFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{+orig, rest}}: decode_req_orig_ok(originator_ok(orig), m, orig, rest)

def decode_req_orig_len(ok: Bool, m: Methods.Method, olen: U32, r: Cursor.Cursor) -> Result<&2, &2, WireError, WireRequestFrame>:
  match ok:
    case False{}: Fail{WireBadOriginator{}}
    case True{}: decode_req_orig_bytes(read_fixed_bytes(olen, r), m)

def decode_req_olen(r: Result<&2, &2, WireError, OutU8>, m: Methods.Method) -> Result<&2, &2, WireError, WireRequestFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+olen, rest}}: decode_req_orig_len(u32_le_limit(olen, 250), m, olen, rest)

def decode_req_method(mm: Maybe<&2, Methods.Method>, c1: Cursor.Cursor) -> Result<&2, &2, WireError, WireRequestFrame>:
  match mm:
    case None{}: Fail{WireUnknownCallCode{}}
    case Some{m}: decode_req_olen(read_u8(c1), m)

def decode_req_code(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, WireRequestFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{code, c1}}: decode_req_method(code_to_method(code), c1)

def decode_req_open(r: Result<&2, &2, WireError, Cursor.Cursor>) -> Result<&2, &2, WireError, WireRequestFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{c0}: decode_req_code(read_u8(c0))

def decode_request_frame(+bytes: +List<U32>) -> Result<&2, &2, WireError, WireRequestFrame>:
  decode_req_open(open_cursor(bytes))

def encode_req_frame_ok(ok: Bool, m: Methods.Method, +orig: +List<U32>, params: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case False{}: Fail{WireBadOriginator{}}
    case True{}:
      +olen = U32.from_nat(List.length(&2, U32, orig))
      Done{method_to_code(m) <> (olen <> app(orig, params))}

def encode_request_frame(f: WireRequestFrame) -> Result<&2, &2, WireError, +List<U32>>:
  match f:
    case WireRequestFrame{m, +orig, +params}:
      encode_req_frame_ok(originator_ok(orig) && Validated.bytes_ok(params), m, orig, params)

def decode_resp_err_eof(r: Result<&2, &2, WireError, Unit>, code: U32, msg: +List<U32>, stack: Maybe<&2, +List<U32>>) -> Result<&2, &2, WireError, WireResponseFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{WireRespErr{code, msg, stack}}

def decode_resp_err_stack(r: Result<&2, &2, WireError, OutOptBytes>, code: U32, msg: +List<U32>) -> Result<&2, &2, WireError, WireResponseFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutOptBytes{stack, c3}}: decode_resp_err_eof(require_eof(c3), code, msg, stack)

def decode_resp_err_msg(r: Result<&2, &2, WireError, OutBytes>, code: U32) -> Result<&2, &2, WireError, WireResponseFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutBytes{msg, c2}}: decode_resp_err_stack(read_opt_utf8(c2), code, msg)

def decode_resp_pick(is_ok: Bool, code: U32, c1: Cursor.Cursor) -> Result<&2, &2, WireError, WireResponseFrame>:
  match is_ok:
    case True{}: Done{WireRespOk{remaining_bytes(c1)}}
    case False{}: decode_resp_err_msg(read_utf8(c1), code)

def decode_resp_code(r: Result<&2, &2, WireError, OutU8>) -> Result<&2, &2, WireError, WireResponseFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutU8{+code, c1}}: decode_resp_pick(U32.is_eq(code, 0), code, c1)

def decode_resp_open(r: Result<&2, &2, WireError, Cursor.Cursor>) -> Result<&2, &2, WireError, WireResponseFrame>:
  match r:
    case Fail{e}: Fail{e}
    case Done{c0}: decode_resp_code(read_u8(c0))

def decode_response_frame(+bytes: +List<U32>) -> Result<&2, &2, WireError, WireResponseFrame>:
  decode_resp_open(open_cursor(bytes))

def encode_resp_ok_check(ok: Bool, data: +List<U32>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case True{}: Done{0 <> data}
    case False{}: Fail{WireBadByte{}}

def encode_resp_err_check(ok: Bool, code: U32, msg: +List<U32>, stack: Maybe<&2, +List<U32>>) -> Result<&2, &2, WireError, +List<U32>>:
  match ok:
    case False{}: Fail{WireInvalidValue{}}
    case True{}: cat3(Done{[code]}, write_utf8(msg), write_opt_utf8(stack))

def encode_response_frame(f: WireResponseFrame) -> Result<&2, &2, WireError, +List<U32>>:
  match f:
    case WireRespOk{+data}: encode_resp_ok_check(Validated.bytes_ok(data), data)
    case WireRespErr{+code, msg, stack}: encode_resp_err_check(in_range(code, 1, 255), code, msg, stack)
