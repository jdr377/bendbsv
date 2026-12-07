import Base
import ./certificates_real.bend as Cert
import ../primitives/bytes.bend as Bytes
import ../primitives/bytes_proofs.bend as BytesProofs
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/cursor_proofs.bend as CursorProofs
import ../primitives/hash.bend as Hash
import ../primitives/raw_cursor_proofs.bend as RawCursor
import ../primitives/u64.bend as U64
import ../primitives/u64_proofs.bend as WordProofs
import ../primitives/validated.bend as Validated
import ../primitives/validated_proofs.bend as ByteProofs
import ../crypto/der.bend as Der
import ../crypto/der_proofs.bend as DerProofs
import ../crypto/public_key.bend as Sec
import ../transactions/codec_proofs.bend as CodecProofs
import ../transactions/raw_length_proofs.bend as RawLength

# BRC-52 exact CertificateBinary reconstruction and verified revelation.
# The statements are indexed by the original wire and the exact certificate
# returned by the live parser. Cryptographic success stays opaque to the
# structural proofs and uses the live signature and decryption entry points.

# Exact cursor reads and bounded structural counts

# A structural count is converted to Nat only when the parser turns it into
# recursion fuel. These bridges do not convert a protocol value to Nat.
def count_word(+n: Nat, count: Nat) -> Word(n):
  match count:
    case 0n: Word.zero(n)
    case 1n+rest: Word.inc(n, count_word(n, rest))

def count_u32(+n: Nat) -> {U32.from_nat(n) == U32{count_word(32n, n)} : U32}:
  match n:
    case 0n: {==}
    case 1n+rest:
      Equal.cong(U32, U32, U32.inc, U32.from_nat(rest), U32{count_word(32n, rest)}, count_u32(rest))

def count_word_double(+width: Nat, +n: Nat) ->
  {count_word(1n+width, Nat.double(n)) == WCon{False{}, count_word(width, n)} : Word(1n+width)}:
  match n:
    case 0n: {==}
    case 1n+rest:
      %Equal.sym(Word(1n+width), count_word(1n+width, Nat.double(rest)),
        WCon{False{}, count_word(width, rest)}, count_word_double(width, rest)) :
        {Word.inc(1n+width, Word.inc(1n+width, _)) == WCon{False{}, Word.inc(width, count_word(width, rest))} : Word(1n+width)}
      {==}

def count_word_inverse(+width: Nat, +w: Word(width)) -> {count_word(width, Word.to_nat(width, w)) == w : Word(width)}:
  match width:
    case 0n:
      match w:
        case WNil{}: {==}
    case 1n+rest:
      match w:
        case WCon{False{}, t}:
          %Equal.sym(Word(1n+rest), count_word(1n+rest, Nat.double(Word.to_nat(rest, t))),
            WCon{False{}, count_word(rest, Word.to_nat(rest, t))}, count_word_double(rest, Word.to_nat(rest, t))) :
            {_ == WCon{False{}, t} : Word(1n+rest)}
          Equal.cong(Word(rest), Word(1n+rest), v => WCon{False{}, v},
            count_word(rest, Word.to_nat(rest, t)), t, count_word_inverse(rest, t))
        case WCon{True{}, t}:
          %Equal.sym(Word(1n+rest), count_word(1n+rest, Nat.double(Word.to_nat(rest, t))),
            WCon{False{}, count_word(rest, Word.to_nat(rest, t))}, count_word_double(rest, Word.to_nat(rest, t))) :
            {Word.inc(1n+rest, _) == WCon{True{}, t} : Word(1n+rest)}
          Equal.cong(Word(rest), Word(1n+rest), v => WCon{True{}, v},
            count_word(rest, Word.to_nat(rest, t)), t, count_word_inverse(rest, t))

def count_inverse(+count: U32) -> {U32.from_nat(U32.to_nat(count)) == count : U32}:
  match count:
    case U32{w}:
      %Equal.sym(U32, U32.from_nat(Word.to_nat(32n, w)), U32{count_word(32n, Word.to_nat(32n, w))},
        count_u32(Word.to_nat(32n, w))) : {_ == U32{w} : U32}
      Equal.cong(Word(32n), U32, lane => U32{lane},
        count_word(32n, Word.to_nat(32n, w)), w, count_word_inverse(32n, w))

def adc_inverse_zero(+n: Nat, +word: Word(n)) ->
  {Word.adc(n, word, Word.zero(n), True{}, True{}) == word : Word(n)}:
  match n:
    case 0n:
      match word:
        case WNil{}: {==}
    case 1n+rest:
      match word:
        case WCon{False{}, tail}:
          Equal.cong(Word(rest), Word(1n+rest), w => WCon{False{}, w},
            Word.adc(rest, tail, Word.zero(rest), True{}, True{}), tail, adc_inverse_zero(rest, tail))
        case WCon{True{}, tail}:
          Equal.cong(Word(rest), Word(1n+rest), w => WCon{True{}, w},
            Word.adc(rest, tail, Word.zero(rest), True{}, True{}), tail, adc_inverse_zero(rest, tail))

def adc_sub_one_inc(+n: Nat, +word: Word(n)) ->
  {Word.inc(n, Word.adc(n, word, Word.zero(n), True{}, False{})) == word : Word(n)}:
  match n:
    case 0n:
      match word:
        case WNil{}: {==}
    case 1n+rest:
      match word:
        case WCon{False{}, tail}:
          Equal.cong(Word(rest), Word(1n+rest), w => WCon{False{}, w},
            Word.inc(rest, Word.adc(rest, tail, Word.zero(rest), True{}, False{})), tail,
            adc_sub_one_inc(rest, tail))
        case WCon{True{}, tail}:
          Equal.cong(Word(rest), Word(1n+rest), w => WCon{True{}, w},
            Word.adc(rest, tail, Word.zero(rest), True{}, True{}), tail, adc_inverse_zero(rest, tail))

def dec_inc(+count: U32) -> {U32.inc((count - 1 : U32)) == count : U32}:
  match count:
    case U32{WCon{False{}, tail}}:
      Equal.cong(Word(31n), U32, w => U32{WCon{False{}, w}},
        Word.inc(31n, Word.adc(31n, tail, Word.zero(31n), True{}, False{})), tail,
        adc_sub_one_inc(31n, tail))
    case U32{WCon{True{}, tail}}:
      Equal.cong(Word(31n), U32, w => U32{WCon{True{}, w}},
        Word.adc(31n, tail, Word.zero(31n), True{}, True{}), tail, adc_inverse_zero(31n, tail))


def cat(+left: +List<U32>, +right: +List<U32>) -> +List<U32>:
  List.append(&2, U32, left, right)

def prepend_split_assoc(+rev: +List<U32>, +byte: U32, pair: (+List<U32> & +List<U32>)) ->
  {RawCursor.prepend(Bytes.reverse(byte <> rev), pair) ==
    RawCursor.prepend(Bytes.reverse(rev), RawCursor.prepend([byte], pair)) : (+List<U32> & +List<U32>)}:
  match pair:
    case (prefix, rest):
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), part => (part, rest),
        cat(Bytes.reverse(byte <> rev), prefix), cat(Bytes.reverse(rev), byte <> prefix),
        BytesProofs.reverse_extend(byte, rev, prefix))

def split_model(+wire: +List<U32>, +count: U32, +zero: Bool, +rev: +List<U32>) ->
  {Cursor.split_go(wire, zero, rev, count) ==
    RawCursor.prepend(Bytes.reverse(rev), RawCursor.split_spec(wire, count, zero)) : (+List<U32> & +List<U32>)}:
  match wire zero:
    case Nil{} True{}:
      %Equal.sym(+List<U32>, cat(Bytes.reverse(rev), []), Bytes.reverse(rev), DerProofs.list_append_nil_right(Bytes.reverse(rev))) :
        {(Bytes.reverse(rev), []) == (_, []) : (+List<U32> & +List<U32>)}
      {==}
    case Nil{} False{}:
      %Equal.sym(+List<U32>, cat(Bytes.reverse(rev), []), Bytes.reverse(rev), DerProofs.list_append_nil_right(Bytes.reverse(rev))) :
        {(Bytes.reverse(rev), []) == (_, []) : (+List<U32> & +List<U32>)}
      {==}
    case h <> t True{}:
      %Equal.sym(+List<U32>, cat(Bytes.reverse(rev), []), Bytes.reverse(rev), DerProofs.list_append_nil_right(Bytes.reverse(rev))) :
        {(Bytes.reverse(rev), h <> t) == (_, h <> t) : (+List<U32> & +List<U32>)}
      {==}
    case h <> t False{}:
      +next = (count - 1 : U32)
      +done = U32.is_eq(next, 0)
      split = RawCursor.split_spec(t, next, done)
      Equal.trans((+List<U32> & +List<U32>),
        Cursor.split_go(t, done, h <> rev, next),
        RawCursor.prepend(Bytes.reverse(h <> rev), split),
        RawCursor.prepend(Bytes.reverse(rev), RawCursor.prepend([h], split)),
        split_model(t, next, done, h <> rev), prepend_split_assoc(rev, h, split))

def prepend_empty(pair: (+List<U32> & +List<U32>)) ->
  {RawCursor.prepend([], pair) == pair : (+List<U32> & +List<U32>)}:
  match pair:
    case (_, _): {==}

def split_take_model(+wire: +List<U32>, +n: U32) ->
  {Cursor.split_take(n, wire) == RawCursor.split_spec(wire, n, U32.is_eq(n, 0)) : (+List<U32> & +List<U32>)}:
  +zero = U32.is_eq(n, 0)
  model = RawCursor.split_spec(wire, n, zero)
  Equal.trans((+List<U32> & +List<U32>),
    Cursor.split_take(n, wire), RawCursor.prepend([], model), model,
    split_model(wire, n, zero, []), prepend_empty(model))

def exact_dispatch(+over: Bool, +fit: Bool, +wire: +List<U32>, +count: U32) ->
  {Cursor.read_exact_checked_worker(over, fit, wire, count) ==
    RawCursor.exact_spec_go(over, fit, Cursor.split_take(count, wire)) :
    Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>}:
  match over fit:
    case True{} _: {==}
    case False{} False{}: {==}
    case False{} True{}: {==}

def exact_model(+limit: U32, +n: U32, +wire: +List<U32>) ->
  {Cursor.read_exact(limit, n, Cursor.Cursor{wire}) == RawCursor.exact_spec(wire, n, limit) :
    Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>}:
  -R = Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>
  +over = U32.is_lt(limit, n)
  +fit = Cursor.fits(wire, n)
  +actual = Cursor.read_exact(limit, n, Cursor.Cursor{wire})
  +checked = Cursor.read_exact_checked_worker(over, fit, wire, n)
  split = Cursor.split_take(n, wire)
  model = RawCursor.split_spec(wire, n, U32.is_eq(n, 0))
  Equal.trans(R, actual, checked, RawCursor.exact_spec_go(over, fit, model),
    CursorProofs.exact_limit_dispatch(over, n, wire),
    Equal.trans(R, checked, RawCursor.exact_spec_go(over, fit, split), RawCursor.exact_spec_go(over, fit, model),
      exact_dispatch(over, fit, wire, n),
      Equal.cong((+List<U32> & +List<U32>), R, pair => RawCursor.exact_spec_go(over, fit, pair),
        split, model, split_take_model(wire, n))))

type ExactParts<wire: +List<U32>, n: U32, prefix: +List<U32>, rest: +List<U32>> is Type:
  ExactParts{
    consumed: {cat(prefix, rest) == wire : +List<U32>},
    width: {U32.from_nat(List.length(&2, U32, prefix)) == n : U32}
  }

def split_prepend_parts(+byte: U32, +wire: +List<U32>, +n: U32, pair: (+List<U32> & +List<U32>),
  parts: ExactParts<wire, (n - 1 : U32), CursorProofs.split_prefix(pair), CursorProofs.split_rest(pair)>) ->
  ExactParts<byte <> wire, n, CursorProofs.split_prefix(RawCursor.prepend([byte], pair)), CursorProofs.split_rest(RawCursor.prepend([byte], pair))>:
  match pair:
    case (+prefix, +rest):
      match parts:
        case ExactParts{joined, length}:
          ExactParts{
            Equal.cong(+List<U32>, +List<U32>, tail => byte <> tail, cat(prefix, rest), wire, joined),
            Equal.trans(U32, U32.from_nat(List.length(&2, U32, byte <> prefix)), U32.inc((n - 1 : U32)), n,
              Equal.cong(U32, U32, U32.inc, U32.from_nat(List.length(&2, U32, prefix)), (n - 1 : U32), length),
              dec_inc(n))
          }

def split_parts(+wire: +List<U32>, +n: U32, +zero: Bool,
  links: {U32.is_eq(n, 0) == zero : Bool},
  fit: {Cursor.fits_go(wire, n, zero) == True{} : Bool}) ->
  ExactParts<wire, n, CursorProofs.split_prefix(RawCursor.split_spec(wire, n, zero)),
    CursorProofs.split_rest(RawCursor.split_spec(wire, n, zero))>:
  match wire zero:
    case Nil{} True{}:
      ExactParts{{==}, Equal.sym(U32, n, 0, DerProofs.u32_is_eq_true_implies_eq(n, 0, links))}
    case Nil{} False{}:
      DerProofs.absurd_false_eq_true(ExactParts<[], n, [], []>, fit)
    case h <> t True{}:
      ExactParts{{==}, Equal.sym(U32, n, 0, DerProofs.u32_is_eq_true_implies_eq(n, 0, links))}
    case h <> t False{}:
      +next = (n - 1 : U32)
      +done = U32.is_eq(next, 0)
      split_prepend_parts(h, t, n, RawCursor.split_spec(t, next, done),
        split_parts(t, next, done, {==}, fit))

type ExactBytes<wire: +List<U32>, n: U32, prefix: +List<U32>, rest: +List<U32>> is Type:
  ExactBytes{
    parts: ExactParts<wire, n, prefix, rest>,
    octets: {Validated.bytes_ok(prefix) == True{} : Bool}
  }

def cursor_exact_facts(wire: +List<U32>, n: U32,
  r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Type:
  match r:
    case Done{Cursor.CursorExact{prefix, Cursor.Cursor{rest}}}:
      ExactBytes<wire, n, prefix, rest>
    case Fail{_}:
      Unit

def exact_emit_checked(+valid: Bool, +wire: +List<U32>, +n: U32, +prefix: +List<U32>, +rest: +List<U32>,
  octets: {Validated.bytes_ok(prefix) == valid : Bool}, parts: ExactParts<wire, n, prefix, rest>) ->
  cursor_exact_facts(wire, n, Cursor.read_exact_emit_checked(valid, prefix, rest)):
  match valid:
    case True{}: ExactBytes{parts, octets}
    case False{}: Unit{}

def exact_emit (+wire: +List<U32>, +n: U32, pair: (+List<U32> & +List<U32>),
  parts: ExactParts<wire, n, CursorProofs.split_prefix(pair), CursorProofs.split_rest(pair)>) ->
  cursor_exact_facts(wire, n, Cursor.read_exact_emit(pair)):
  match pair:
    case (+prefix, rest):
      exact_emit_checked(Validated.bytes_ok(prefix), wire, n, prefix, rest, {==}, parts)

def exact_model_facts(+over: Bool, +fit: Bool, +wire: +List<U32>, +n: U32,
  link: {Cursor.fits(wire, n) == fit : Bool}) ->
  cursor_exact_facts(wire, n, RawCursor.exact_spec_go(over, fit, RawCursor.split_spec(wire, n, U32.is_eq(n, 0)))):
  match over fit:
    case True{} _: Unit{}
    case False{} False{}: Unit{}
    case False{} True{}:
      +zero = U32.is_eq(n, 0)
      exact_emit(wire, n, RawCursor.split_spec(wire, n, zero), split_parts(wire, n, zero, {==}, link))

def exact_facts(+wire: +List<U32>, +limit: U32, +n: U32) ->
  cursor_exact_facts(wire, n, Cursor.read_exact(limit, n, Cursor.Cursor{wire})):
  -R = Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>
  %Equal.sym(R, Cursor.read_exact(limit, n, Cursor.Cursor{wire}), RawCursor.exact_spec(wire, n, limit),
    exact_model(limit, n, wire)) : cursor_exact_facts(wire, n, _)
  exact_model_facts(U32.is_lt(limit, n), Cursor.fits(wire, n), wire, n, {==})

def cert_exact_facts(wire: +List<U32>, n: U32,
  r: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>) -> Type:
  match r:
    case Done{Cursor.CursorExact{prefix, Cursor.Cursor{rest}}}: ExactBytes<wire, n, prefix, rest>
    case Fail{_}: Unit

def exact_wrap_facts(+wire: +List<U32>, +n: U32,
  r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  facts: cursor_exact_facts(wire, n, r)) -> cert_exact_facts(wire, n, Cert.read_exact.result(r)):
  match r:
    case Done{Cursor.CursorExact{prefix, Cursor.Cursor{rest}}}: facts
    case Fail{Cursor.ResourceLimit{}}: Unit{}
    case Fail{Cursor.UnexpectedEof{}}: Unit{}
    case Fail{Cursor.BadByte{}}: Unit{}

def cert_read_exact_facts(+wire: +List<U32>, +limit: U32, +n: U32) ->
  cert_exact_facts(wire, n, Cert.read_exact(limit, n, Cursor.Cursor{wire})):
  exact_wrap_facts(wire, n, Cursor.read_exact(limit, n, Cursor.Cursor{wire}), exact_facts(wire, limit, n))

# Canonical CompactSize prefixes consumed by the BRC-52 reader

def is_gt_true(+order: Cmp, h: {Cmp.is_gt(order) == True{} : Bool}) -> {order == GT{} : Cmp}:
  match order:
    case GT{}: {==}
    case EQ{}: DerProofs.absurd_false_eq_true({EQ{} == GT{} : Cmp}, h)
    case LT{}: DerProofs.absurd_false_eq_true({LT{} == GT{} : Cmp}, h)

def cmp_lt_high(+high: Cmp, +low: Cmp, no_low_lt: {Cmp.is_lt(low) == False{} : Bool},
  lt: {Cmp.is_lt(WordProofs.combine_hi_lo_cmp(high, low)) == True{} : Bool}) ->
  {Cmp.is_lt(high) == True{} : Bool}:
  match high:
    case LT{}: {==}
    case GT{}: lt
    case EQ{}:
      Equal.trans(Bool, False{}, Cmp.is_lt(low), True{},
        Equal.sym(Bool, Cmp.is_lt(low), False{}, no_low_lt), lt)

def cmp_below_one_zero.bits(+n: Nat, +bit: Bool, +tail: Word(n), +order: Cmp,
  link: {Word.cmp(n, tail, Word.zero(n)) == order : Cmp},
  below: {Cmp.is_lt(Word.cmp.fin(bit, True{}, order)) == True{} : Bool}) ->
  {WCon{bit, tail} == Word.zero(1n+n) : Word(1n+n)}:
  match bit order:
    case _ LT{}:
      DerProofs.absurd_false_eq_true({WCon{bit, tail} == Word.zero(1n+n) : Word(1n+n)},
        Equal.trans(Bool, False{}, Cmp.is_lt(Word.cmp(n, tail, Word.zero(n))), True{},
          Equal.sym(Bool, Cmp.is_lt(Word.cmp(n, tail, Word.zero(n))), False{}, CodecProofs.word_cmp_zero_not_lt(n, tail)),
          Equal.cong(Cmp, Bool, Cmp.is_lt, Word.cmp(n, tail, Word.zero(n)), LT{}, link)))
    case _ GT{}:
      DerProofs.absurd_false_eq_true({WCon{bit, tail} == Word.zero(1n+n) : Word(1n+n)}, below)
    case True{} EQ{}:
      DerProofs.absurd_false_eq_true({WCon{True{}, tail} == Word.zero(1n+n) : Word(1n+n)}, below)
    case False{} EQ{}:
      Equal.cong(Word(n), Word(1n+n), w => WCon{False{}, w}, tail, Word.zero(n),
        DerProofs.word_cmp_eq_implies_eq(n, tail, Word.zero(n), link))

def cmp_below_one_zero(+n: Nat, +high: Word(1n+n),
  below: {Cmp.is_lt(Word.cmp(1n+n, high, WCon{True{}, Word.zero(n)})) == True{} : Bool}) ->
  {high == Word.zero(1n+n) : Word(1n+n)}:
  match high:
    case WCon{bit, tail}:
      cmp_below_one_zero.bits(n, bit, tail, Word.cmp(n, tail, Word.zero(n)), {==}, below)

def octet_high_clear(+low: Word(8n), +high: Word(24n),
  bound: {U32.is_lt(U32{WordProofs.word_append(8n, 24n, low, high)}, 256) == True{} : Bool}) ->
  {high == Word.zero(24n) : Word(24n)}:
  +one : Word(24n) = WCon{True{}, Word.zero(23n)}
  +high_cmp = Word.cmp(24n, high, one)
  +low_cmp = Word.cmp(8n, low, Word.zero(8n))
  cmp_below_one_zero(23n, high,
    cmp_lt_high(high_cmp, low_cmp, CodecProofs.word_cmp_zero_not_lt(8n, low),
      Equal.trans(Bool, Cmp.is_lt(WordProofs.combine_hi_lo_cmp(high_cmp, low_cmp)),
        U32.is_lt(U32{WordProofs.word_append(8n, 24n, low, high)}, 256), True{},
        Equal.cong(Cmp, Bool, Cmp.is_lt, WordProofs.combine_hi_lo_cmp(high_cmp, low_cmp),
          Word.cmp(32n, WordProofs.word_append(8n, 24n, low, high), WordProofs.word_append(8n, 24n, Word.zero(8n), one)),
          Equal.sym(Cmp, Word.cmp(32n, WordProofs.word_append(8n, 24n, low, high), WordProofs.word_append(8n, 24n, Word.zero(8n), one)),
            WordProofs.combine_hi_lo_cmp(high_cmp, low_cmp), WordProofs.word_cmp_append_pf(8n, 24n, low, high, Word.zero(8n), one))),
        bound)))

type Octet<value: U32> is Type:
  Octet{
    bit0: Bool, bit1: Bool, bit2: Bool, bit3: Bool,
    bit4: Bool, bit5: Bool, bit6: Bool, bit7: Bool,
    padded: {value == CodecProofs.pad8(bit0, bit1, bit2, bit3, bit4, bit5, bit6, bit7) : U32}
  }

def as_octet(+value: U32, bound: {U32.is_lt(value, 256) == True{} : Bool}) -> Octet<value>:
  match value:
    case U32{WCon{a, WCon{b, WCon{c, WCon{d, WCon{e, WCon{f, WCon{g, WCon{h, hi}}}}}}}}}:
      +lo = CodecProofs.w8(a, b, c, d, e, f, g, h, 0n, WNil{})
      +none = Word.zero(24n)
      Octet{a, b, c, d, e, f, g, h,
        Equal.cong(Word(24n), U32, rest => U32{CodecProofs.w8(a, b, c, d, e, f, g, h, 24n, rest)},
          hi, none, octet_high_clear(lo, hi, bound))}


def padded(byte: Word(8n)) -> U32:
  U32{WordProofs.word_append(8n, 24n, byte, Word.zero(24n))}

def packed_word(a: Word(8n), b: Word(8n), c: Word(8n), d: Word(8n)) -> Word(32n):
  WordProofs.word_append(16n, 16n, WordProofs.word_append(8n, 8n, a, b), WordProofs.word_append(8n, 8n, c, d))

def pack_octets(a: Word(8n), b: Word(8n), c: Word(8n), d: Word(8n)) -> U32:
  U32{packed_word(a, b, c, d)}

def decoded_value(value: U64.U64) -> U32:
  match value:
    case U64.U64{lo, _}: lo

def pack_math(+a: Word(8n), +b: Word(8n), +c: Word(8n), +d: Word(8n)) ->
  {decoded_value(CompactSize.make_u64_lo(padded(a), padded(b), padded(c), padded(d))) ==
    pack_octets(a, b, c, d) : U32}:
  match a b c d:
    case WCon{a0, WCon{a1, WCon{a2, WCon{a3, WCon{a4, WCon{a5, WCon{a6, WCon{a7, WNil{}}}}}}}}} WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WNil{}}}}}}}}} WCon{c0, WCon{c1, WCon{c2, WCon{c3, WCon{c4, WCon{c5, WCon{c6, WCon{c7, WNil{}}}}}}}}} WCon{d0, WCon{d1, WCon{d2, WCon{d3, WCon{d4, WCon{d5, WCon{d6, WCon{d7, WNil{}}}}}}}}}:
      CodecProofs.reassemble_le4_pad8_pf(
        a0, a1, a2, a3, a4, a5, a6, a7,
        b0, b1, b2, b3, b4, b5, b6, b7,
        c0, c1, c2, c3, c4, c5, c6, c7,
        d0, d1, d2, d3, d4, d5, d6, d7)

def u32_add_zero_right(+x: U32) -> {(x + 0 : U32) == x : U32}:
  match x:
    case U32{w}:
      Equal.cong(Word(32n), U32, v => U32{v}, Word.adc(32n, w, Word.zero(32n), False{}, False{}), w,
        CodecProofs.word_adc_zero_right(32n, w))

def pack_math16(+a: Word(8n), +b: Word(8n)) ->
  {(padded(a) + padded(b) * 256 : U32) == pack_octets(a, b, Word.zero(8n), Word.zero(8n)) : U32}:
  +two = (padded(a) + padded(b) * 256 : U32)
  +zero = Word.zero(8n)
  +two_zero = (two + 0 : U32)
  Equal.trans(U32, two, two_zero, pack_octets(a, b, zero, zero),
    Equal.sym(U32, two_zero, two, u32_add_zero_right(two)),
    Equal.trans(U32, two_zero, (two_zero + 0 : U32), pack_octets(a, b, zero, zero),
      Equal.sym(U32, (two_zero + 0 : U32), two_zero, u32_add_zero_right(two_zero)),
      pack_math(a, b, zero, zero)))

def unpack_octets(+a: Word(8n), +b: Word(8n), +c: Word(8n), +d: Word(8n)) ->
  {Hash.put_u32_le(pack_octets(a, b, c, d)) == [padded(a), padded(b), padded(c), padded(d)] : +List<U32>}:
  match a b c d:
    case WCon{a0, WCon{a1, WCon{a2, WCon{a3, WCon{a4, WCon{a5, WCon{a6, WCon{a7, WNil{}}}}}}}}} WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WNil{}}}}}}}}} WCon{c0, WCon{c1, WCon{c2, WCon{c3, WCon{c4, WCon{c5, WCon{c6, WCon{c7, WNil{}}}}}}}}} WCon{d0, WCon{d1, WCon{d2, WCon{d3, WCon{d4, WCon{d5, WCon{d6, WCon{d7, WNil{}}}}}}}}}:
      +packed : U32 = U32{CodecProofs.w8(a0, a1, a2, a3, a4, a5, a6, a7, 24n, CodecProofs.w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, CodecProofs.w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, CodecProofs.w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))}
      +extract_0 = CodecProofs.u32_and_255_pad8_pf(a0, a1, a2, a3, a4, a5, a6, a7, CodecProofs.w8(b0, b1, b2, b3, b4, b5, b6, b7, 16n, CodecProofs.w8(c0, c1, c2, c3, c4, c5, c6, c7, 8n, CodecProofs.w8(d0, d1, d2, d3, d4, d5, d6, d7, 0n, WNil{}))))
      +extract_1 = CodecProofs.u32_and_255_pad8_pf(b0, b1, b2, b3, b4, b5, b6, b7, CodecProofs.w8(c0, c1, c2, c3, c4, c5, c6, c7, 16n, CodecProofs.w8(d0, d1, d2, d3, d4, d5, d6, d7, 8n, Word.zero(8n))))
      +extract_2 = CodecProofs.u32_and_255_pad8_pf(c0, c1, c2, c3, c4, c5, c6, c7, CodecProofs.w8(d0, d1, d2, d3, d4, d5, d6, d7, 16n, Word.zero(16n)))
      +extract_3 = CodecProofs.u32_and_255_pad8_pf(d0, d1, d2, d3, d4, d5, d6, d7, Word.zero(24n))
      %Equal.sym(U32, U32.and(packed, 255), CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), extract_0) :
        {[_, U32.and(U32.shrn(packed, 8n), 255), U32.and(U32.shrn(packed, 16n), 255), U32.and(U32.shrn(packed, 24n), 255)] == [CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), CodecProofs.pad8(c0, c1, c2, c3, c4, c5, c6, c7), CodecProofs.pad8(d0, d1, d2, d3, d4, d5, d6, d7)] : +List<U32>}
      %Equal.sym(U32, U32.and(U32.shrn(packed, 8n), 255), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), extract_1) :
        {[CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), _, U32.and(U32.shrn(packed, 16n), 255), U32.and(U32.shrn(packed, 24n), 255)] == [CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), CodecProofs.pad8(c0, c1, c2, c3, c4, c5, c6, c7), CodecProofs.pad8(d0, d1, d2, d3, d4, d5, d6, d7)] : +List<U32>}
      %Equal.sym(U32, U32.and(U32.shrn(packed, 16n), 255), CodecProofs.pad8(c0, c1, c2, c3, c4, c5, c6, c7), extract_2) :
        {[CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), _, U32.and(U32.shrn(packed, 24n), 255)] == [CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), CodecProofs.pad8(c0, c1, c2, c3, c4, c5, c6, c7), CodecProofs.pad8(d0, d1, d2, d3, d4, d5, d6, d7)] : +List<U32>}
      %Equal.sym(U32, U32.and(U32.shrn(packed, 24n), 255), CodecProofs.pad8(d0, d1, d2, d3, d4, d5, d6, d7), extract_3) :
        {[CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), CodecProofs.pad8(c0, c1, c2, c3, c4, c5, c6, c7), _] == [CodecProofs.pad8(a0, a1, a2, a3, a4, a5, a6, a7), CodecProofs.pad8(b0, b1, b2, b3, b4, b5, b6, b7), CodecProofs.pad8(c0, c1, c2, c3, c4, c5, c6, c7), CodecProofs.pad8(d0, d1, d2, d3, d4, d5, d6, d7)] : +List<U32>}
      {==}

def lt_not_gt(+order: Cmp, lt: {Cmp.is_lt(order) == True{} : Bool}) -> {Cmp.is_gt(order) == False{} : Bool}:
  match order:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}:
      DerProofs.absurd_false_eq_true({True{} == False{} : Bool}, lt)

def gt_not_lt(+order: Cmp, gt: {Cmp.is_gt(order) == True{} : Bool}) -> {Cmp.is_lt(order) == False{} : Bool}:
  match order:
    case GT{}: {==}
    case EQ{}: {==}
    case LT{}:
      DerProofs.absurd_false_eq_true({True{} == False{} : Bool}, gt)

def cmp_high_gt(+high: Cmp, +low: Cmp, low_not_gt: {Cmp.is_gt(low) == False{} : Bool},
  yes: {Cmp.is_gt(WordProofs.combine_hi_lo_cmp(high, low)) == True{} : Bool}) -> {high == GT{} : Cmp}:
  match high:
    case GT{}: {==}
    case LT{}: DerProofs.absurd_false_eq_true({LT{} == GT{} : Cmp}, yes)
    case EQ{}:
      DerProofs.absurd_false_eq_true({EQ{} == GT{} : Cmp},
        Equal.trans(Bool, False{}, Cmp.is_gt(low), True{}, Equal.sym(Bool, Cmp.is_gt(low), False{}, low_not_gt), yes))

def marked_gt(+lower: Cmp, +upper: Cmp, proof: {upper == GT{} : Cmp}) ->
  {WordProofs.combine_hi_lo_cmp(upper, lower) == GT{} : Cmp}:
  %Equal.sym(Cmp, upper, GT{}, proof) : {WordProofs.combine_hi_lo_cmp(_, lower) == GT{} : Cmp}
  {==}

def small_encoded(+order: Cmp, +n: U32, not_wide: {Cmp.is_gt(order) == False{} : Bool}) ->
  {CompactSize.encode_gt252(order, U64.U64{n, 0}) == [n] : +List<U32>}:
  match order:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}:
      DerProofs.absurd_false_eq_true({CompactSize.encode_gt252(GT{}, U64.U64{n, 0}) == [n] : +List<U32>},
        Equal.sym(Bool, True{}, False{}, not_wide))

def compare_gt_flip(+bound: U32, +value: U32) ->
  {U32.is_lt(bound, value) == Cmp.is_gt(U32.cmp(value, bound)) : Bool}:
  +left = U32.cmp(bound, value)
  +right = U32.cmp(value, bound)
  Equal.trans(Bool, Cmp.is_lt(left), Cmp.is_lt(RawLength.reverse_cmp(right)), Cmp.is_gt(right),
    Equal.cong(Cmp, Bool, Cmp.is_lt, left, RawLength.reverse_cmp(right), RawLength.cmp_reverse_u32(bound, value)),
    RawLength.lt_reverse_gt(right))

def compact_short(+n: U32, short: {U32.cmp(n, 253) == LT{} : Cmp}) ->
  {Cert.varint_u32(n) == [n] : +List<U32>}:
  small_encoded(U32.cmp(n, 252), n,
    Equal.trans(Bool, Cmp.is_gt(U32.cmp(n, 252)), Bool.not(Cmp.is_lt(U32.cmp(n, 253))), False{},
      Equal.trans(Bool, Cmp.is_gt(U32.cmp(n, 252)), U32.is_lt(252, n), Bool.not(Cmp.is_lt(U32.cmp(n, 253))),
        Equal.sym(Bool, U32.is_lt(252, n), Cmp.is_gt(U32.cmp(n, 252)), compare_gt_flip(252, n)),
        RawLength.threshold16(n)),
      Equal.cong(Cmp, Bool, order => Bool.not(Cmp.is_lt(order)), U32.cmp(n, 253), LT{}, short)))

def medium_encoder(+order: Cmp, +n: U32, h: {Cmp.is_gt(order) == False{} : Bool}) ->
  {CompactSize.encode_gt65535(order, U64.U64{n, 0}) ==
    (253 <> [(n % 256 : U32), ((n / 256) % 256 : U32)]) : +List<U32>}:
  match order:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}:
      DerProofs.absurd_false_eq_true({CompactSize.encode_gt65535(GT{}, U64.U64{n, 0}) ==
        (253 <> [(n % 256 : U32), ((n / 256) % 256 : U32)]) : +List<U32>},
        Equal.sym(Bool, True{}, False{}, h))

def packed16_upper(+lo: Word(16n)) ->
  {Cmp.is_gt(Word.cmp(32n, WordProofs.word_append(16n, 16n, lo, Word.zero(16n)),
    WordProofs.word_append(16n, 16n, RawLength.ones(16n), Word.zero(16n)))) == False{} : Bool}:
  +x = WordProofs.word_append(16n, 16n, lo, Word.zero(16n))
  +max = WordProofs.word_append(16n, 16n, RawLength.ones(16n), Word.zero(16n))
  +c = Word.cmp(16n, lo, RawLength.ones(16n))
  Equal.trans(Bool, Cmp.is_gt(Word.cmp(32n, x, max)), Cmp.is_gt(c), False{},
    Equal.cong(Cmp, Bool, Cmp.is_gt, Word.cmp(32n, x, max), c,
      WordProofs.word_cmp_append_pf(16n, 16n, lo, Word.zero(16n), RawLength.ones(16n), Word.zero(16n))),
    CodecProofs.word_cmp_not_gt_ones(16n, lo))

def max_short_word() -> Word(16n):
  CodecProofs.w8(False{}, False{}, True{}, True{}, True{}, True{}, True{}, True{}, 8n, Word.zero(8n))

def packed32_lower(+lo: Word(16n), +hi: Word(16n),
  above: {Word.cmp(32n, WordProofs.word_append(16n, 16n, lo, hi),
    WordProofs.word_append(16n, 16n, RawLength.ones(16n), Word.zero(16n))) == GT{} : Cmp}) ->
  {Word.cmp(32n, WordProofs.word_append(16n, 16n, lo, hi), WordProofs.word_append(16n, 16n, max_short_word(), Word.zero(16n))) == GT{} : Cmp}:
  +lim16 = RawLength.ones(16n)
  +lim8 = max_short_word()
  +high = Word.cmp(16n, hi, Word.zero(16n))
  +low = Word.cmp(16n, lo, lim16)
  +x = WordProofs.word_append(16n, 16n, lo, hi)
  +upper = WordProofs.word_append(16n, 16n, lim16, Word.zero(16n))
  +short = WordProofs.word_append(16n, 16n, lim8, Word.zero(16n))
  +large_high = cmp_high_gt(high, low, CodecProofs.word_cmp_not_gt_ones(16n, lo),
    Equal.cong(Cmp, Bool, Cmp.is_gt, WordProofs.combine_hi_lo_cmp(high, low), GT{},
      Equal.trans(Cmp, WordProofs.combine_hi_lo_cmp(high, low), Word.cmp(32n, x, upper), GT{},
        Equal.sym(Cmp, Word.cmp(32n, x, upper), WordProofs.combine_hi_lo_cmp(high, low),
          WordProofs.word_cmp_append_pf(16n, 16n, lo, hi, lim16, Word.zero(16n))),
        above)))
  Equal.trans(Cmp, Word.cmp(32n, x, short), WordProofs.combine_hi_lo_cmp(high, Word.cmp(16n, lo, lim8)), GT{},
    WordProofs.word_cmp_append_pf(16n, 16n, lo, hi, lim8, Word.zero(16n)),
    marked_gt(Word.cmp(16n, lo, lim8), high, large_high))


def first_two(bytes: +List<U32>) -> +List<U32>:
  match bytes:
    case a <> b <> _: [a, b]
    case _: []

def medium_from_packed(+a: Word(8n), +b: Word(8n),
  above: {Cmp.is_lt(U32.cmp(pack_octets(a, b, Word.zero(8n), Word.zero(8n)), 253)) == False{} : Bool}) ->
  {Cert.varint_u32(pack_octets(a, b, Word.zero(8n), Word.zero(8n))) == [253, padded(a), padded(b)] : +List<U32>}:
  +zero = Word.zero(8n)
  +n = pack_octets(a, b, zero, zero)
  +small = U32.cmp(n, 252)
  +medium = U32.cmp(n, 65535)
  +above_small = is_gt_true(small,
    Equal.trans(Bool, Cmp.is_gt(small), U32.is_lt(252, n), True{},
      Equal.sym(Bool, U32.is_lt(252, n), Cmp.is_gt(small), compare_gt_flip(252, n)),
      Equal.trans(Bool, U32.is_lt(252, n), Bool.not(Cmp.is_lt(U32.cmp(n, 253))), True{},
        RawLength.threshold16(n),
        Equal.cong(Bool, Bool, Bool.not, Cmp.is_lt(U32.cmp(n, 253)), False{}, above))))
  %Equal.sym(Cmp, small, GT{}, above_small) :
    {CompactSize.encode_gt252(_, U64.U64{n, 0}) == [253, padded(a), padded(b)] : +List<U32>}
  +encoded = medium_encoder(medium, n, packed16_upper(WordProofs.word_append(8n, 8n, a, b)))
  %Equal.sym(+List<U32>, CompactSize.encode_gt65535(medium, U64.U64{n, 0}),
    [253, (n % 256 : U32), ((n / 256) % 256 : U32)], encoded) :
    {_ == [253, padded(a), padded(b)] : +List<U32>}
  +arith = CodecProofs.compact_enc_u16_bytes_eq(n)
  %Equal.sym(+List<U32>, [(n % 256 : U32), ((n / 256) % 256 : U32)],
    first_two(Hash.put_u32_le(n)), arith) :
    {253 <> _ == [253, padded(a), padded(b)] : +List<U32>}
  Equal.cong(+List<U32>, +List<U32>, bytes => 253 <> first_two(bytes),
    Hash.put_u32_le(n), [padded(a), padded(b), 0, 0], unpack_octets(a, b, zero, zero))

def medium_from_octets(+a: Word(8n), +b: Word(8n),
  above: {Cmp.is_lt(U32.cmp((padded(a) + padded(b) * 256 : U32), 253)) == False{} : Bool}) ->
  {Cert.varint_u32((padded(a) + padded(b) * 256 : U32)) == [253, padded(a), padded(b)] : +List<U32>}:
  +raw = (padded(a) + padded(b) * 256 : U32)
  +packed = pack_octets(a, b, Word.zero(8n), Word.zero(8n))
  +cmp_raw = Cmp.is_lt(U32.cmp(raw, 253))
  +cmp_packed = Cmp.is_lt(U32.cmp(packed, 253))
  +packed_above = Equal.trans(Bool, cmp_packed, cmp_raw, False{},
    Equal.cong(U32, Bool, n => Cmp.is_lt(U32.cmp(n, 253)), packed, raw,
      Equal.sym(U32, raw, packed, pack_math16(a, b))), above)
  Equal.trans(+List<U32>, Cert.varint_u32(raw), Cert.varint_u32(packed), [253, padded(a), padded(b)],
    Equal.cong(U32, +List<U32>, n => Cert.varint_u32(n), raw, packed, pack_math16(a, b)), medium_from_packed(a, b, packed_above))

type CmpCopies<left: Cmp, right: Cmp> is Type:
  CmpCopies{first: {left == right : Cmp}, second: {left == right : Cmp}}

def duplicate_cmp(+left: Cmp, +right: Cmp, eq: {left == right : Cmp}) -> CmpCopies<left, right>:
  %eq : CmpCopies<left, _>
  CmpCopies{{==}, {==}}

def wide_from_packed.copies(+a: Word(8n), +b: Word(8n), +c: Word(8n), +d: Word(8n),
  copies: CmpCopies<U32.cmp(pack_octets(a, b, c, d), 65535), GT{}>) ->
  {Cert.varint_u32(pack_octets(a, b, c, d)) == [254, padded(a), padded(b), padded(c), padded(d)] : +List<U32>}:
  match copies:
    case CmpCopies{for_lower, above}:
      +n = pack_octets(a, b, c, d)
      +wrap : U64.U64 = U64.U64{n, 0}
      +small = U32.cmp(n, 252)
      +medium = U32.cmp(n, 65535)
      +largest = U32.cmp(n, 4294967295)
      +above_small = packed32_lower(WordProofs.word_append(8n, 8n, a, b), WordProofs.word_append(8n, 8n, c, d), for_lower)
      %Equal.sym(Cmp, small, GT{}, above_small) :
        {CompactSize.encode_gt252(_, wrap) == [254, padded(a), padded(b), padded(c), padded(d)] : +List<U32>}
      %Equal.sym(Cmp, medium, GT{}, above) :
        {CompactSize.encode_gt65535(_, wrap) == [254, padded(a), padded(b), padded(c), padded(d)] : +List<U32>}
      Equal.trans(+List<U32>, CompactSize.encode_gt4294967295(largest, wrap),
        254 <> Hash.put_u32_le(n), [254, padded(a), padded(b), padded(c), padded(d)],
        CodecProofs.encode_gt4294967295_u32_eq(largest, n, CodecProofs.u32_cmp_not_gt_max(n)),
        Equal.cong(+List<U32>, +List<U32>, tail => 254 <> tail,
          Hash.put_u32_le(n), [padded(a), padded(b), padded(c), padded(d)], unpack_octets(a, b, c, d)))

def wide_from_packed(+a: Word(8n), +b: Word(8n), +c: Word(8n), +d: Word(8n),
  above: {U32.cmp(pack_octets(a, b, c, d), 65535) == GT{} : Cmp}) ->
  {Cert.varint_u32(pack_octets(a, b, c, d)) == [254, padded(a), padded(b), padded(c), padded(d)] : +List<U32>}:
  wide_from_packed.copies(a, b, c, d, duplicate_cmp(U32.cmp(pack_octets(a, b, c, d), 65535), GT{}, above))

def wide_from_octets(+a: Word(8n), +b: Word(8n), +c: Word(8n), +d: Word(8n),
  above: {U32.cmp(decoded_value(CompactSize.make_u64_lo(padded(a), padded(b), padded(c), padded(d))), 65535) == GT{} : Cmp}) ->
  {Cert.varint_u32(decoded_value(CompactSize.make_u64_lo(padded(a), padded(b), padded(c), padded(d)))) ==
    [254, padded(a), padded(b), padded(c), padded(d)] : +List<U32>}:
  +raw = decoded_value(CompactSize.make_u64_lo(padded(a), padded(b), padded(c), padded(d)))
  +packed = pack_octets(a, b, c, d)
  +packed_above = Equal.trans(Cmp, U32.cmp(packed, 65535), U32.cmp(raw, 65535), GT{},
    Equal.cong(U32, Cmp, n => U32.cmp(n, 65535), packed, raw,
      Equal.sym(U32, raw, packed, pack_math(a, b, c, d))), above)
  Equal.trans(+List<U32>, Cert.varint_u32(raw), Cert.varint_u32(packed),
    [254, padded(a), padded(b), padded(c), padded(d)],
    Equal.cong(U32, +List<U32>, n => Cert.varint_u32(n), raw, packed, pack_math(a, b, c, d)),
    wide_from_packed(a, b, c, d, packed_above))


type ByteLane<value: U32> is Type:
  ByteLane{lane: Word(8n), exact: {value == padded(lane) : U32}}

def from_octet(+value: U32, proof: Octet<value>) -> ByteLane<value>:
  match proof:
    case Octet{a0, a1, a2, a3, a4, a5, a6, a7, exact}:
      ByteLane{CodecProofs.w8(a0, a1, a2, a3, a4, a5, a6, a7, 0n, WNil{}), exact}

def b16_layout(+a: U32, +b: U32) -> Type:
  +n = (a + b * 256 : U32)
  {Cmp.is_lt(U32.cmp(n, 253)) == False{} : Bool} -> {Cert.varint_u32(n) == [253, a, b] : +List<U32>}

def b16_encoding(+a: U32, +b: U32, lo: ByteLane<a>, hi: ByteLane<b>) -> b16_layout(a, b):
  match lo hi:
    case ByteLane{la, ea} ByteLane{lb, eb}:
      %Equal.sym(U32, a, padded(la), ea) : b16_layout(_, b)
      %Equal.sym(U32, b, padded(lb), eb) : b16_layout(padded(la), _)
      above => medium_from_octets(la, lb, above)

def b32_layout(+a: U32, +b: U32, +c: U32, +d: U32) -> Type:
  +n = decoded_value(CompactSize.make_u64_lo(a, b, c, d))
  {U32.cmp(n, 65535) == GT{} : Cmp} -> {Cert.varint_u32(n) == [254, a, b, c, d] : +List<U32>}

def b32_encoding(+a: U32, +b: U32, +c: U32, +d: U32,
  first: ByteLane<a>, second: ByteLane<b>, third: ByteLane<c>, fourth: ByteLane<d>) -> b32_layout(a, b, c, d):
  match first second third fourth:
    case ByteLane{la, ea} ByteLane{lb, eb} ByteLane{lc, ec} ByteLane{ld, ed}:
      %Equal.sym(U32, a, padded(la), ea) : b32_layout(_, b, c, d)
      %Equal.sym(U32, b, padded(lb), eb) : b32_layout(padded(la), _, c, d)
      %Equal.sym(U32, c, padded(lc), ec) : b32_layout(padded(la), padded(lb), _, d)
      %Equal.sym(U32, d, padded(ld), ed) : b32_layout(padded(la), padded(lb), padded(lc), _)
      above => wide_from_octets(la, lb, lc, ld, above)

def compact_facts(wire: +List<U32>, r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Type:
  match r:
    case Done{CompactSize.CompactOut{U64.U64{lo, hi}, Cursor.Cursor{rest}}}:
      {U32.is_eq(hi, 0) == True{} : Bool} -> {cat(Cert.varint_u32(lo), rest) == wire : +List<U32>}
    case Fail{_}: Unit

def with_and_both(-P: Type, +a: Bool, +b: Bool, proof: {(a && b) == True{} : Bool},
  k: ({a == True{} : Bool} -> {b == True{} : Bool} -> P)) -> P:
  match a:
    case True{}: k({==}, proof)
    case False{}: DerProofs.absurd_false_eq_true(P, proof)

def join_varint(+encoded: +List<U32>, +consumed: +List<U32>, +rest: +List<U32>, +whole: +List<U32>,
  equal_bytes: {encoded == consumed : +List<U32>}, joined: {cat(consumed, rest) == whole : +List<U32>}) ->
  {cat(encoded, rest) == whole : +List<U32>}:
  %Equal.sym(+List<U32>, encoded, consumed, equal_bytes) : {cat(_, rest) == whole : +List<U32>}
  joined

def canon16_facts(+order: Cmp, +a: U32, +b: U32, +wire: +List<U32>, +rest: +List<U32>,
  +cmp_eq: {U32.cmp((a + b * 256 : U32), 253) == order : Cmp},
  layout: b16_layout(a, b), joined: {cat([a, b], rest) == wire : +List<U32>}) ->
  compact_facts(253 <> wire, CompactSize.decode_u16_canon(order, (a + b * 256 : U32), Cursor.Cursor{rest})):
  match order:
    case LT{}: Unit{}
    case EQ{}:
      _ => join_varint(Cert.varint_u32((a + b * 256 : U32)), [253, a, b], rest, 253 <> wire,
        layout(Equal.cong(Cmp, Bool, Cmp.is_lt, U32.cmp((a + b * 256 : U32), 253), EQ{}, cmp_eq)),
        Equal.cong(+List<U32>, +List<U32>, tail => 253 <> tail, cat([a, b], rest), wire, joined))
    case GT{}:
      _ => join_varint(Cert.varint_u32((a + b * 256 : U32)), [253, a, b], rest, 253 <> wire,
        layout(Equal.cong(Cmp, Bool, Cmp.is_lt, U32.cmp((a + b * 256 : U32), 253), GT{}, cmp_eq)),
        Equal.cong(+List<U32>, +List<U32>, tail => 253 <> tail, cat([a, b], rest), wire, joined))

def checked16_facts(+ok: Bool, +a: U32, +b: U32, +wire: +List<U32>, +rest: +List<U32>,
  checked: {Validated.bytes_ok([a, b]) == ok : Bool},
  joined: {cat([a, b], rest) == wire : +List<U32>}) ->
  compact_facts(253 <> wire, CompactSize.decode_u16_checked(ok, [a, b], Cursor.Cursor{rest})):
  match ok:
    case False{}: Unit{}
    case True{}:
      +n = (a + b * 256 : U32)
      with_and_both(compact_facts(253 <> wire, CompactSize.decode_u16_canon(U32.cmp(n, 253), n, Cursor.Cursor{rest})),
        U32.is_lt(a, 256), Validated.bytes_ok([b]), ByteProofs.bytes_ok_as_and(a, [b], checked),
        a_ok => b_tail => canon16_facts(U32.cmp(n, 253), a, b, wire, rest, {==},
          b16_encoding(a, b, from_octet(a, as_octet(a, a_ok)),
            from_octet(b, as_octet(b, CodecProofs.and_left(U32.is_lt(b, 256), True{}, ByteProofs.bytes_ok_as_and(b, Nil{}, b_tail))))), joined))

def canon32_facts(+order: Cmp, +a: U32, +b: U32, +c: U32, +d: U32, +wire: +List<U32>, +rest: +List<U32>,
  +cmp_eq: {U32.cmp(decoded_value(CompactSize.make_u64_lo(a, b, c, d)), 65535) == order : Cmp},
  layout: b32_layout(a, b, c, d), joined: {cat([a, b, c, d], rest) == wire : +List<U32>}) ->
  compact_facts(254 <> wire, CompactSize.decode_u32_canon(order, CompactSize.make_u64_lo(a, b, c, d), Cursor.Cursor{rest})):
  match order:
    case LT{}: Unit{}
    case EQ{}: Unit{}
    case GT{}:
      _ => join_varint(Cert.varint_u32(decoded_value(CompactSize.make_u64_lo(a, b, c, d))), [254, a, b, c, d],
        rest, 254 <> wire, layout(cmp_eq),
        Equal.cong(+List<U32>, +List<U32>, tail => 254 <> tail, cat([a, b, c, d], rest), wire, joined))

def checked32_facts(+ok: Bool, +a: U32, +b: U32, +c: U32, +d: U32, +wire: +List<U32>, +rest: +List<U32>,
  checked: {Validated.bytes_ok([a, b, c, d]) == ok : Bool},
  joined: {cat([a, b, c, d], rest) == wire : +List<U32>}) ->
  compact_facts(254 <> wire, CompactSize.read32_compose_checked(ok, [a, b, c, d], Cursor.Cursor{rest})):
  match ok:
    case False{}: Unit{}
    case True{}:
      +value = CompactSize.make_u64_lo(a, b, c, d)
      +cmp = U64.cmp_u64(value, U64.U64{65535, 0})
      -answer = compact_facts(254 <> wire, CompactSize.decode_u32_canon(cmp, value, Cursor.Cursor{rest}))
      with_and_both(answer, U32.is_lt(a, 256), Validated.bytes_ok([b, c, d]), ByteProofs.bytes_ok_as_and(a, [b, c, d], checked),
        a_ok => bt => with_and_both(answer, U32.is_lt(b, 256), Validated.bytes_ok([c, d]), ByteProofs.bytes_ok_as_and(b, [c, d], bt),
          b_ok => ct => with_and_both(answer, U32.is_lt(c, 256), Validated.bytes_ok([d]), ByteProofs.bytes_ok_as_and(c, [d], ct),
            c_ok => dt =>
              canon32_facts(cmp, a, b, c, d, wire, rest, {==},
                b32_encoding(a, b, c, d,
                  from_octet(a, as_octet(a, a_ok)), from_octet(b, as_octet(b, b_ok)),
                  from_octet(c, as_octet(c, c_ok)),
                  from_octet(d, as_octet(d, CodecProofs.and_left(U32.is_lt(d, 256), True{}, ByteProofs.bytes_ok_as_and(d, Nil{}, dt))))),
                joined))))

def read16_from_cursor(+wire: +List<U32>,
  r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  proof: cursor_exact_facts(wire, 2, r)) ->
  compact_facts(253 <> wire, CompactSize.read16_go(CompactSize.read_rest_exact_go(r))):
  match r:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{[+a, +b], Cursor.Cursor{rest}}}:
      match proof:
        case ExactBytes{ExactParts{joined, _}, _}:
          checked16_facts(Validated.bytes_ok([a, b]), a, b, wire, rest, {==}, joined)
    case Done{Cursor.CursorExact{[], _}}: Unit{}
    case Done{Cursor.CursorExact{[_], _}}: Unit{}
    case Done{Cursor.CursorExact{_ <> _ <> _ <> _, _}}: Unit{}

def decode_16_facts(+wire: +List<U32>) ->
  compact_facts(253 <> wire, CompactSize.read16(Cursor.Cursor{wire})):
  read16_from_cursor(wire, Cursor.read_exact(2, 2, Cursor.Cursor{wire}), exact_facts(wire, 2, 2))

def read32_from_cursor(+wire: +List<U32>,
  r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
  proof: cursor_exact_facts(wire, 4, r)) ->
  compact_facts(254 <> wire, CompactSize.read32_go(CompactSize.read_rest_exact_go(r))):
  match r:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{[+a, +b, +c, +d], Cursor.Cursor{rest}}}:
      match proof:
        case ExactBytes{ExactParts{joined, _}, _}:
          checked32_facts(Validated.bytes_ok([a, b, c, d]), a, b, c, d, wire, rest, {==}, joined)
    case Done{Cursor.CursorExact{[], _}}: Unit{}
    case Done{Cursor.CursorExact{[_], _}}: Unit{}
    case Done{Cursor.CursorExact{[_, _], _}}: Unit{}
    case Done{Cursor.CursorExact{[_, _, _], _}}: Unit{}
    case Done{Cursor.CursorExact{_ <> _ <> _ <> _ <> _ <> _, _}}: Unit{}

def decode_32_facts(+wire: +List<U32>) ->
  compact_facts(254 <> wire, CompactSize.read32(Cursor.Cursor{wire})):
  read32_from_cursor(wire, Cursor.read_exact(4, 4, Cursor.Cursor{wire}), exact_facts(wire, 4, 4))

def wide_requires_high(+lo: U32, +hi: U32,
  wide: {U64.cmp_u64(U64.U64{lo, hi}, U64.U64{4294967295, 0}) == GT{} : Cmp},
  zero_high: {U32.is_eq(hi, 0) == True{} : Bool}) -> {False{} == True{} : Bool}:
  +actual = U64.cmp_u64(U64.U64{lo, hi}, U64.U64{4294967295, 0})
  +low_only = U32.cmp(lo, 4294967295)
  +equal_high = DerProofs.u32_is_eq_true_implies_eq(hi, 0, zero_high)
  +before = Equal.cong(Cmp, Bool, Cmp.is_gt, low_only, actual,
    Equal.cong(U32, Cmp, high => U64.cmp_u64(U64.U64{lo, high}, U64.U64{4294967295, 0}),
      0, hi, Equal.sym(U32, hi, 0, equal_high)))
  Equal.trans(Bool, False{}, Cmp.is_gt(low_only), True{},
    Equal.sym(Bool, Cmp.is_gt(low_only), False{}, CodecProofs.u32_cmp_not_gt_max(lo)),
    Equal.trans(Bool, Cmp.is_gt(low_only), Cmp.is_gt(actual), True{}, before,
      Equal.cong(Cmp, Bool, Cmp.is_gt, actual, GT{}, wide)))

def canon64_facts(+order: Cmp, +lo: U32, +hi: U32, +wire: +List<U32>, +rest: +List<U32>,
  linked: {U64.cmp_u64(U64.U64{lo, hi}, U64.U64{4294967295, 0}) == order : Cmp}) ->
  compact_facts(255 <> wire, CompactSize.decode_u64_canon(order, U64.U64{lo, hi}, Cursor.Cursor{rest})):
  match order:
    case LT{}: Unit{}
    case EQ{}: Unit{}
    case GT{}:
      zero_high => DerProofs.absurd_false_eq_true({cat(Cert.varint_u32(lo), rest) == 255 <> wire : +List<U32>},
        wide_requires_high(lo, hi, linked, zero_high))

def read64_from_maybe(+wire: +List<U32>, +rest: +List<U32>, value: Maybe<U64.U64>) ->
  compact_facts(255 <> wire, CompactSize.read64_maybe(value, Cursor.Cursor{rest})):
  match value:
    case None{}: Unit{}
    case Some{U64.U64{+lo, +hi}}:
      canon64_facts(U64.cmp_u64(U64.U64{lo, hi}, U64.U64{4294967295, 0}), lo, hi, wire, rest, {==})

def read64_from_cursor(+wire: +List<U32>, r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) ->
  compact_facts(255 <> wire, CompactSize.read64_go(CompactSize.read_rest_exact_go(r))):
  match r:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{span, Cursor.Cursor{rest}}}:
      read64_from_maybe(wire, rest, U64.from_le_bytes(span))

def decode_64_facts(+wire: +List<U32>) ->
  compact_facts(255 <> wire, CompactSize.read64(Cursor.Cursor{wire})):
  read64_from_cursor(wire, Cursor.read_exact(8, 8, Cursor.Cursor{wire}))

def decode_last_facts(+is_last: Bool, +tag: U32, +rest: +List<U32>,
  link: {U32.is_eq(tag, 255) == is_last : Bool}) ->
  compact_facts(tag <> rest, CompactSize.decode_last_tag(is_last, Cursor.Cursor{rest})):
  match is_last:
    case False{}: Unit{}
    case True{}:
      %Equal.sym(U32, tag, 255, DerProofs.u32_is_eq_true_implies_eq(tag, 255, link)) :
        compact_facts(_ <> rest, CompactSize.read64(Cursor.Cursor{rest}))
      decode_64_facts(rest)

def decode_254_facts(+order: Cmp, +tag: U32, +rest: +List<U32>, link: {U32.cmp(tag, 254) == order : Cmp}) ->
  compact_facts(tag <> rest, CompactSize.decode_254(order, tag, Cursor.Cursor{rest})):
  match order:
    case EQ{}:
      +tag_eq = DerProofs.u32_is_eq_true_implies_eq(tag, 254, Equal.cong(Cmp, Bool, Cmp.is_eq, U32.cmp(tag, 254), EQ{}, link))
      %Equal.sym(U32, tag, 254, tag_eq) : compact_facts(_ <> rest, CompactSize.read32(Cursor.Cursor{rest}))
      decode_32_facts(rest)
    case LT{}: decode_last_facts(U32.is_eq(tag, 255), tag, rest, {==})
    case GT{}: decode_last_facts(U32.is_eq(tag, 255), tag, rest, {==})

def decode_small_facts(+order: Cmp, +tag: U32, +rest: +List<U32>, link: {U32.cmp(tag, 253) == order : Cmp}) ->
  compact_facts(tag <> rest, CompactSize.decode_small(order, tag, Cursor.Cursor{rest})):
  match order:
    case LT{}:
      _ => Equal.cong(+List<U32>, +List<U32>, p => cat(p, rest), Cert.varint_u32(tag), [tag], compact_short(tag, link))
    case EQ{}:
      +tag_eq = DerProofs.u32_is_eq_true_implies_eq(tag, 253, Equal.cong(Cmp, Bool, Cmp.is_eq, U32.cmp(tag, 253), EQ{}, link))
      %Equal.sym(U32, tag, 253, tag_eq) : compact_facts(_ <> rest, CompactSize.read16(Cursor.Cursor{rest}))
      decode_16_facts(rest)
    case GT{}:
      decode_254_facts(U32.cmp(tag, 254), tag, rest, {==})

def decode_facts(+wire: +List<U32>) -> compact_facts(wire, CompactSize.decode(Cursor.Cursor{wire})):
  match wire:
    case Nil{}: Unit{}
    case +tag <> rest: decode_small_facts(U32.cmp(tag, 253), tag, rest, {==})

def varint_facts(wire: +List<U32>, r: Result<&2, &2, Cert.RevealError, Cursor.CursorU32>) -> Type:
  match r:
    case Done{Cursor.CursorU32{lo, Cursor.Cursor{rest}}}:
      {cat(Cert.varint_u32(lo), rest) == wire : +List<U32>}
    case Fail{_}: Unit

def varint_range_facts(+ok: Bool, +wire: +List<U32>, +lo: U32, +hi: U32, +limit: U32,
  +rest: +List<U32>, +over: Cert.RevealError,
  linked: {(U32.is_eq(hi, 0) && U32.is_le(lo, limit)) == ok : Bool},
  facts: compact_facts(wire, Done{CompactSize.CompactOut{U64.U64{lo, hi}, Cursor.Cursor{rest}}})) ->
  varint_facts(wire, Cert.read_varint.range(ok, lo, Cursor.Cursor{rest}, over)):
  match ok:
    case False{}: Unit{}
    case True{}:
      facts(CodecProofs.and_left(U32.is_eq(hi, 0), U32.is_le(lo, limit), linked))

def varint_result_facts(+wire: +List<U32>, +limit: U32, +over: Cert.RevealError,
  r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, facts: compact_facts(wire, r)) ->
  varint_facts(wire, Cert.read_varint.result(r, limit, over)):
  match r:
    case Fail{_}: Unit{}
    case Done{CompactSize.CompactOut{U64.U64{+lo, +hi}, Cursor.Cursor{rest}}}:
      varint_range_facts(U32.is_eq(hi, 0) && U32.is_le(lo, limit), wire, lo, hi, limit, rest, over, {==}, facts)

def cert_varint_facts(+wire: +List<U32>, +limit: U32, +over: Cert.RevealError) ->
  varint_facts(wire, Cert.read_varint(limit, Cursor.Cursor{wire}, over)):
  varint_result_facts(wire, limit, over, CompactSize.decode(Cursor.Cursor{wire}), decode_facts(wire))

# Length prefixes and ordered field entry slices

def compact32(value: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{value, 0})

def declared(+data: +List<U32>) -> +List<U32>:
  compact32(U32.from_nat(List.length(&2, U32, data)))

def length_facts(wire: +List<U32>, decoded: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>) -> Type:
  match decoded:
    case Done{Cursor.CursorExact{bytes, Cursor.Cursor{rest}}}:
      {cat(declared(bytes), cat(bytes, rest)) == wire : +List<U32>}
    case Fail{_}:
      Unit

def length_with_parts(+wire: +List<U32>, +n: U32, +after_prefix: +List<U32>,
  +bytes: +List<U32>, +rest: +List<U32>,
  parts: ExactParts<after_prefix, n, bytes, rest>,
  count_facts: {cat(compact32(n), after_prefix) == wire : +List<U32>}) ->
  {cat(declared(bytes), cat(bytes, rest)) == wire : +List<U32>}:
  match parts:
    case ExactParts{join, width}:
      %Equal.sym(+List<U32>, cat(bytes, rest), after_prefix, join) : {cat(declared(bytes), _) == wire : +List<U32>}
      %Equal.sym(U32, U32.from_nat(List.length(&2, U32, bytes)), n, width) :
        {cat(compact32(_), after_prefix) == wire : +List<U32>}
      count_facts

def length_with_read(+wire: +List<U32>, +n: U32, +after_prefix: +List<U32>,
  r: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>,
  facts: cert_exact_facts(after_prefix, n, r),
  count_facts: {cat(compact32(n), after_prefix) == wire : +List<U32>}) -> length_facts(wire, r):
  match r:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{bytes, Cursor.Cursor{rest}}}:
      match facts:
        case ExactBytes{parts, _}:
          length_with_parts(wire, n, after_prefix, bytes, rest, parts, count_facts)

def length_from_count(+wire: +List<U32>, +limit: U32,
  decoded: Result<&2, &2, Cert.RevealError, Cursor.CursorU32>,
  facts: varint_facts(wire, decoded)) ->
  length_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cursor.CursorU32, Cursor.CursorExact,
    decoded, n => Cert.read_length_prefixed.data(limit, n))):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorU32{+n, Cursor.Cursor{+after_prefix}}}:
      length_with_read(wire, n, after_prefix,
        Cert.read_exact(limit, n, Cursor.Cursor{after_prefix}),
        cert_read_exact_facts(after_prefix, limit, n), facts)

def length_prefixed_facts(+wire: +List<U32>, +limit: U32, +over_limit: Cert.RevealError) ->
  length_facts(wire, Cert.read_length_prefixed(limit, Cursor.Cursor{wire}, over_limit)):
  length_from_count(wire, limit, Cert.read_varint(limit, Cursor.Cursor{wire}, over_limit), cert_varint_facts(wire, limit, over_limit))

# This layout is independent of the certificate preimage and binary encoders.
def entry_wire(entry: Cert.CertField, rest: +List<U32>) -> +List<U32>:
  match entry:
    case Cert.CertField{+name, +value}:
      cat(declared(name), cat(name, cat(declared(value), cat(value, rest))))

def field_facts(wire: +List<U32>, decoded: Result<&2, &2, Cert.RevealError, Cert.WireField>) -> Type:
  match decoded:
    case Done{Cert.WireField{entry, Cursor.Cursor{rest}}}:
      {entry_wire(entry, rest) == wire : +List<U32>}
    case Fail{_}:
      Unit

def field_from_value(+wire: +List<U32>, +name: +List<U32>, +after_name: +List<U32>,
  decoded: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>,
  name_facts: {cat(declared(name), cat(name, after_name)) == wire : +List<U32>},
  value_facts: length_facts(after_name, decoded)) ->
  field_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cursor.CursorExact, Cert.WireField,
    decoded, v => Cert.read_field.tail(name, v))):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{value, Cursor.Cursor{rest}}}:
      %Equal.sym(+List<U32>, cat(declared(value), cat(value, rest)), after_name, value_facts) :
        {cat(declared(name), cat(name, _)) == wire : +List<U32>}
      name_facts

def field_from_name(+wire: +List<U32>, decoded: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>,
  facts: length_facts(wire, decoded)) ->
  field_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cursor.CursorExact, Cert.WireField,
    decoded, Cert.read_field.value)):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{name, Cursor.Cursor{+after_name}}}:
      field_from_value(wire, name, after_name,
        Cert.read_length_prefixed(1048576, Cursor.Cursor{after_name}, Cert.ResourceLimit{}), facts,
        length_prefixed_facts(after_name, 1048576, Cert.ResourceLimit{}))

def read_field_facts(+wire: +List<U32>) ->
  field_facts(wire, Cert.read_field(Cursor.Cursor{wire})):
  field_from_name(wire, Cert.read_length_prefixed(50, Cursor.Cursor{wire}, Cert.InvalidCertificate{}),
    length_prefixed_facts(wire, 50, Cert.InvalidCertificate{}))

# Each record entry is paired with the exact byte slices it consumed. The
# threaded byte suffix describes the start of the next entry or of the DER.
type OrderedEntries<fields: +List<Cert.CertField>, wire: +List<U32>, suffix: +List<U32>> is Type:
  EmptyEntries{
    empty: {fields == [] : +List<Cert.CertField>},
    remaining: {wire == suffix : +List<U32>}
  }
  EntryThen{
    entry: Cert.CertField,
    entries: +List<Cert.CertField>,
    next_wire: +List<U32>,
    ordered: {fields == entry <> entries : +List<Cert.CertField>},
    exactly_consumed: {entry_wire(entry, next_wire) == wire : +List<U32>},
    remaining: OrderedEntries<entries, next_wire, suffix>
  }

type ReadFields<fuel: Nat, wire: +List<U32>, rev: +List<Cert.CertField>,
  fields: +List<Cert.CertField>, suffix: +List<U32>> is Type:
  ReadFields{
    decoded: +List<Cert.CertField>,
    count: {List.length(&2, Cert.CertField, decoded) == fuel : Nat},
    accumulated: {fields == List.reverse.go(&2, Cert.CertField, rev, decoded) : +List<Cert.CertField>},
    entries: OrderedEntries<decoded, wire, suffix>
  }

def fields_facts(fuel: Nat, wire: +List<U32>, rev: +List<Cert.CertField>,
  decoded: Result<&2, &2, Cert.RevealError, Cert.WireFields>) -> Type:
  match decoded:
    case Done{Cert.WireFields{fields, Cursor.Cursor{rest}}}:
      ReadFields<fuel, wire, rev, fields, rest>
    case Fail{_}:
      Unit

def read_fields_next_facts(+fuel: Nat, +wire: +List<U32>) ->
  field_facts(wire, Cert.read_fields.next(fuel, Cursor.Cursor{wire})):
  match fuel:
    case 0n: Unit{}
    case 1n+_: read_field_facts(wire)

def prepend_read_field(+fuel: Nat, +wire: +List<U32>, +rev: +List<Cert.CertField>,
  +entry: Cert.CertField, +next_wire: +List<U32>,
  decoded: Result<&2, &2, Cert.RevealError, Cert.WireFields>,
  first: {entry_wire(entry, next_wire) == wire : +List<U32>},
  tail_facts: fields_facts(fuel, next_wire, entry <> rev, decoded)) ->
  fields_facts(1n+fuel, wire, rev, decoded):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cert.WireFields{fields, Cursor.Cursor{rest}}}:
      match tail_facts:
        case ReadFields{+decoded, count, accumulated, entries}:
          ReadFields{entry <> decoded,
            Equal.cong(Nat, Nat, n => 1n+n, List.length(&2, Cert.CertField, decoded), fuel, count),
            accumulated, EntryThen{entry, decoded, next_wire, {==}, first, entries}}

def read_fields_facts(+fuel: Nat, +wire: +List<U32>, +rev: +List<Cert.CertField>,
  +field: Result<&2, &2, Cert.RevealError, Cert.WireField>, first: field_facts(wire, field)) ->
  fields_facts(fuel, wire, rev, Cert.read_fields(fuel, Cursor.Cursor{wire}, field, rev)):
  match fuel field:
    case 0n Fail{_}:
      ReadFields{[], {==}, {==}, EmptyEntries{{==}, {==}}}
    case 0n Done{_}:
      ReadFields{[], {==}, {==}, EmptyEntries{{==}, {==}}}
    case 1n+tail Fail{_}:
      Unit{}
    case 1n+tail Done{Cert.WireField{+entry, Cursor.Cursor{+rest}}}:
      +next = Cert.read_fields.next(tail, Cursor.Cursor{rest})
      prepend_read_field(tail, wire, rev, entry, rest,
        Cert.read_fields(tail, Cursor.Cursor{rest}, next, entry <> rev), first,
        read_fields_facts(tail, rest, entry <> rev, next, read_fields_next_facts(tail, rest)))

type FieldTable<wire: +List<U32>, fields: +List<Cert.CertField>, suffix: +List<U32>> is Type:
  FieldTable{
    table_wire: +List<U32>,
    prefix: {cat(compact32(U32.from_nat(List.length(&2, Cert.CertField, fields))), table_wire) == wire : +List<U32>},
    entries: OrderedEntries<fields, table_wire, suffix>
  }

def table_facts(wire: +List<U32>, decoded: Result<&2, &2, Cert.RevealError, Cert.WireFields>) -> Type:
  match decoded:
    case Done{Cert.WireFields{fields, Cursor.Cursor{rest}}}:
      FieldTable<wire, fields, rest>
    case Fail{_}: Unit

def table_from_entries(+wire: +List<U32>, +table_wire: +List<U32>, +count: U32,
  decoded: Result<&2, &2, Cert.RevealError, Cert.WireFields>,
  declared_count: {cat(compact32(count), table_wire) == wire : +List<U32>},
  entries: fields_facts(U32.to_nat(count), table_wire, [], decoded)) ->
  table_facts(wire, decoded):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cert.WireFields{fields, Cursor.Cursor{sig}}}:
      match entries:
        case ReadFields{+read, n, accumulated, slices}:
          %Equal.sym(+List<Cert.CertField>, fields, read, accumulated) : FieldTable<wire, _, sig>
          FieldTable{table_wire,
            Equal.trans(+List<U32>,
              cat(compact32(U32.from_nat(List.length(&2, Cert.CertField, read))), table_wire),
              cat(compact32(count), table_wire), wire,
              Equal.cong(U32, +List<U32>, value => cat(compact32(value), table_wire),
                U32.from_nat(List.length(&2, Cert.CertField, read)), count,
                Equal.trans(U32, U32.from_nat(List.length(&2, Cert.CertField, read)), U32.from_nat(U32.to_nat(count)), count,
                  Equal.cong(Nat, U32, U32.from_nat, List.length(&2, Cert.CertField, read), U32.to_nat(count), n),
                  count_inverse(count))),
              declared_count),
            slices}

def table_from_fit(fit: Bool, +wire: +List<U32>, +table_wire: +List<U32>, +count: U32,
  declared_count: {cat(compact32(count), table_wire) == wire : +List<U32>}) ->
  table_facts(wire, Cert.read_fields.fit(fit, count, Cursor.Cursor{table_wire})):
  match fit:
    case False{}: Unit{}
    case True{}:
      +fuel = U32.to_nat(count)
      +first = Cert.read_fields.next(fuel, Cursor.Cursor{table_wire})
      table_from_entries(wire, table_wire, count, Cert.read_fields(fuel, Cursor.Cursor{table_wire}, first, []), declared_count,
        read_fields_facts(fuel, table_wire, [], first, read_fields_next_facts(fuel, table_wire)))

def table_from_count(+wire: +List<U32>,
  count: Result<&2, &2, Cert.RevealError, Cursor.CursorU32>,
  facts: varint_facts(wire, count)) ->
  table_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cursor.CursorU32, Cert.WireFields, count, Cert.read_fields.count)):
  match count:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorU32{+n, Cursor.Cursor{+rest}}}:
      table_from_fit(Cursor.fits(rest, U32.mul(n, 3)), wire, rest, n, facts)

def field_table_facts(+wire: +List<U32>) ->
  table_facts(wire, Cert.read_field_table(Cursor.Cursor{wire})):
  table_from_count(wire, Cert.read_varint(100000, Cursor.Cursor{wire}, Cert.ResourceLimit{}),
    cert_varint_facts(wire, 100000, Cert.ResourceLimit{}))

def live_frame(entry: Cert.CertField) -> +List<U32>:
  match entry:
    case Cert.CertField{name, value}: Cert.field_frame(name, value)

def frame_append(+entry: Cert.CertField, +suffix: +List<U32>) ->
  {cat(live_frame(entry), suffix) == entry_wire(entry, suffix) : +List<U32>}:
  match entry:
    case Cert.CertField{+name, +value}:
      +name_frame = cat(declared(name), name)
      +sizes = cat(name_frame, declared(value))
      +entry_frame = cat(sizes, value)
      %Equal.sym(+List<U32>, cat(entry_frame, suffix), cat(sizes, cat(value, suffix)),
        DerProofs.list_append_assoc(sizes, value, suffix)) :
        {_ == entry_wire(Cert.CertField{name, value}, suffix) : +List<U32>}
      %Equal.sym(+List<U32>, cat(sizes, cat(value, suffix)), cat(name_frame, cat(declared(value), cat(value, suffix))),
        DerProofs.list_append_assoc(name_frame, declared(value), cat(value, suffix))) :
        {_ == entry_wire(Cert.CertField{name, value}, suffix) : +List<U32>}
      DerProofs.list_append_assoc(declared(name), name, cat(declared(value), cat(value, suffix)))

# Live verified revelation and first failed prerequisite

def fail_ne_done(-A: Data, -P: Type, +err: Cert.RevealError, +out: A,
  h: {Fail{err} == Done{out} : Result<&2, &2, Cert.RevealError, A>}) -> P:
  DerProofs.absurd_false_eq_true(P,
    Equal.cong(Result<&2, &2, Cert.RevealError, A>, Bool, r => Result.is_done(&2, &2, Cert.RevealError, A, r),
      Fail{err}, Done{out}, h))

def same_done(-A: Data, +x: A, +y: A,
  h: {Done{x} == Done{y} : Result<&2, &2, Cert.RevealError, A>}) -> {x == y : A}:
  Equal.cong(Result<&2, &2, Cert.RevealError, A>, A, r => Result.default(&2, &2, Cert.RevealError, A, r, x),
    Done{x}, Done{y}, h)

def bind_success(-A: Data, -B: Data, -P: Type,
  +r: Result<&2, &2, Cert.RevealError, A>, -next: A -> Result<&2, &2, Cert.RevealError, B>, +out: B,
  h: {Result.bind(&2, &2, Cert.RevealError, A, B, r, next) == Done{out} : Result<&2, &2, Cert.RevealError, B>},
  k: (@val: A -> {r == Done{val} : Result<&2, &2, Cert.RevealError, A>} ->
    {r == Done{val} : Result<&2, &2, Cert.RevealError, A>} ->
    {next(val) == Done{out} : Result<&2, &2, Cert.RevealError, B>} -> P)) -> P:
  match r:
    case Fail{err}:
      fail_ne_done(B, P, err, out, h)
    case Done{val}:
      k(val, {==}, {==}, h)

def bind_unit_success(-B: Data, -P: Type,
  +r: Result<&2, &2, Cert.RevealError, Unit>, -next: Unit -> Result<&2, &2, Cert.RevealError, B>, +out: B,
  h: {Result.bind(&2, &2, Cert.RevealError, Unit, B, r, next) == Done{out} : Result<&2, &2, Cert.RevealError, B>},
  k: ({r == Done{Unit{}} : Result<&2, &2, Cert.RevealError, Unit>} ->
    {next(Unit{}) == Done{out} : Result<&2, &2, Cert.RevealError, B>} -> P)) -> P:
  match r:
    case Fail{err}:
      fail_ne_done(B, P, err, out, h)
    case Done{Unit{}}:
      k({==}, h)

def auth_success(+allowed: Bool,
  h: {Cert.require_authorized(allowed) == Done{Unit{}} : Result<&2, &2, Cert.RevealError, Unit>}) ->
  {allowed == True{} : Bool}:
  match allowed:
    case True{}: {==}
    case False{}: fail_ne_done(Unit, {False{} == True{} : Bool}, Cert.NotAuthorized{}, Unit{}, h)

def peer_success(+matches: Bool,
  h: {Cert.require_counterparty(matches) == Done{Unit{}} : Result<&2, &2, Cert.RevealError, Unit>}) ->
  {matches == True{} : Bool}:
  match matches:
    case True{}: {==}
    case False{}: fail_ne_done(Unit, {False{} == True{} : Bool}, Cert.DecryptionFailed{}, Unit{}, h)

def signed_success(+validity: Cert.SigValidity,
  h: {Cert.require_signature.result(validity) == Done{Unit{}} : Result<&2, &2, Cert.RevealError, Unit>}) ->
  {validity == Cert.SigValid{} : Cert.SigValidity}:
  match validity:
    case Cert.SigValid{}: {==}
    case Cert.SigInvalid{}:
      fail_ne_done(Unit, {Cert.SigInvalid{} == Cert.SigValid{} : Cert.SigValidity}, Cert.DecryptionFailed{}, Unit{}, h)

type FieldMember<fields: +List<Cert.CertField>, name: +List<U32>, value: +List<U32>> is Type:
  AtHead{
    rest: +List<Cert.CertField>,
    exact_entry: {fields == Cert.CertField{name, value} <> rest : +List<Cert.CertField>}
  }
  AfterHead{
    name_before: +List<U32>,
    value_before: +List<U32>,
    rest: +List<Cert.CertField>,
    exact_head: {fields == Cert.CertField{name_before, value_before} <> rest : +List<Cert.CertField>},
    different_name: {Cert.bytes_eq(name_before, name) == False{} : Bool},
    member: FieldMember<rest, name, value>
  }

def bytes_eq_false(+a: +List<U32>, +b: +List<U32>) -> {Cert.bytes_eq.go(a, b, False{}) == False{} : Bool}:
  match a b:
    case Nil{} Nil{}: {==}
    case Nil{} _ <> _: {==}
    case _ <> _ Nil{}: {==}
    case _ <> at _ <> bt: bytes_eq_false(at, bt)

def bytes_eq_sound.step(+same: Bool, +a: U32, +b: U32, +at: +List<U32>, +bt: +List<U32>,
  links: {U32.is_eq(a, b) == same : Bool},
  result: {Cert.bytes_eq.go(at, bt, same) == True{} : Bool},
  tail: ({Cert.bytes_eq.go(at, bt, True{}) == True{} : Bool} -> {at == bt : +List<U32>})) ->
  {a <> at == b <> bt : +List<U32>}:
  match same:
    case False{}:
      DerProofs.absurd_false_eq_true({a <> at == b <> bt : +List<U32>},
        Equal.trans(Bool, False{}, Cert.bytes_eq.go(at, bt, False{}), True{},
          Equal.sym(Bool, Cert.bytes_eq.go(at, bt, False{}), False{}, bytes_eq_false(at, bt)), result))
    case True{}:
      %Equal.sym(U32, a, b, DerProofs.u32_is_eq_true_implies_eq(a, b, links)) : {_ <> at == b <> bt : +List<U32>}
      %tail(result) : {b <> at == b <> _ : +List<U32>}
      {==}

def bytes_eq_sound(+a: +List<U32>, +b: +List<U32>, h: {Cert.bytes_eq(a, b) == True{} : Bool}) -> {a == b : +List<U32>}:
  match a b:
    case Nil{} Nil{}: {==}
    case Nil{} x <> xt: DerProofs.absurd_false_eq_true({Nil{} == x <> xt : +List<U32>}, h)
    case x <> xt Nil{}: DerProofs.absurd_false_eq_true({x <> xt == Nil{} : +List<U32>}, h)
    case x <> xt y <> yt:
      bytes_eq_sound.step(U32.is_eq(x, y), x, y, xt, yt, {==}, h, tail => bytes_eq_sound(xt, yt, tail))

def found_stays(+fields: +List<Cert.CertField>, +name: +List<U32>, +value: +List<U32>) ->
  {Cert.find_field.go(fields, name, Some{value}) == Done{value} : Result<&2, &2, Cert.RevealError, +List<U32>>}:
  match fields:
    case Nil{}: {==}
    case Cert.CertField{_, _} <> rest: found_stays(rest, name, value)

def member_step(+same: Bool, +fname: +List<U32>, +got: +List<U32>,
  +rest: +List<Cert.CertField>, +name: +List<U32>, +want: +List<U32>,
  links: {Cert.bytes_eq(fname, name) == same : Bool},
  success: {Cert.find_field.go(rest, name, Cert.find_field.pick(same, got)) == Done{want} : Result<&2, &2, Cert.RevealError, +List<U32>>},
  tail: ({Cert.find_field(rest, name) == Done{want} : Result<&2, &2, Cert.RevealError, +List<U32>>} -> FieldMember<rest, name, want>)) ->
  FieldMember<Cert.CertField{fname, got} <> rest, name, want>:
  match same:
    case True{}:
      +value_eq = same_done(+List<U32>, got, want,
        Equal.trans(Result<&2, &2, Cert.RevealError, +List<U32>>, Done{got},
          Cert.find_field.go(rest, name, Some{got}), Done{want},
          Equal.sym(Result<&2, &2, Cert.RevealError, +List<U32>>, Cert.find_field.go(rest, name, Some{got}), Done{got}, found_stays(rest, name, got)),
          success))
      %Equal.sym(+List<U32>, fname, name, bytes_eq_sound(fname, name, links)) : FieldMember<Cert.CertField{_, got} <> rest, name, want>
      %Equal.sym(+List<U32>, got, want, value_eq) : FieldMember<Cert.CertField{name, _} <> rest, name, want>
      AtHead{rest, {==}}
    case False{}:
      AfterHead{fname, got, rest, {==}, links, tail(success)}

def found_member(+fields: +List<Cert.CertField>, +name: +List<U32>, +value: +List<U32>,
  h: {Cert.find_field(fields, name) == Done{value} : Result<&2, &2, Cert.RevealError, +List<U32>>}) ->
  FieldMember<fields, name, value>:
  match fields:
    case Nil{}:
      fail_ne_done(+List<U32>, FieldMember<Nil{}, name, value>, Cert.FieldNotFound{}, value, h)
    case Cert.CertField{fname, got} <> rest:
      member_step(Cert.bytes_eq(fname, name), fname, got, rest, name, value, {==}, h,
        next => found_member(rest, name, value, next))

def fields_of(cert: Cert.Certificate) -> +List<Cert.CertField>:
  match cert:
    case Cert.Certificate{_, _, _, _, _, _, fields, _}:
      fields

def serial_of(cert: Cert.Certificate) -> +List<U32>:
  match cert:
    case Cert.Certificate{_, serial, _, _, _, _, _, _}:
      serial

def selected_peer(cert: Cert.Certificate, kind: Bool) -> +List<U32>:
  match cert:
    case Cert.Certificate{_, _, subject, certifier, _, _, _, _}:
      Cert.reveal_counterparty(kind, subject, certifier)

def revealed_name(field: Cert.RevealedField) -> +List<U32>:
  match field:
    case Cert.RevealedField{name, _}: name

def revealed_bytes(field: Cert.RevealedField) -> +List<U32>:
  match field:
    case Cert.RevealedField{_, plaintext}: plaintext

type RevealWitness<
  cert: Cert.Certificate, name: +List<U32>, authorized: Bool, wrapped: +List<U32>,
  peer: +List<U32>, secret: +List<U32>, kind: Bool, out: Cert.RevealedField> is Type:
  RevealWitness{
    field: +List<U32>,
    valid_signature: {Cert.verify_certificate_signature(cert) == Cert.SigValid{} : Cert.SigValidity},
    allowed: {authorized == True{} : Bool},
    correct_peer: {Cert.bytes_eq(peer, selected_peer(cert, kind)) == True{} : Bool},
    output_name: {revealed_name(out) == name : +List<U32>},
    selected: {Cert.find_field(fields_of(cert), name) == Done{field} : Result<&2, &2, Cert.RevealError, +List<U32>>},
    member: FieldMember<fields_of(cert), name, field>,
    decrypted: {Cert.decrypt_revealed_field(serial_of(cert), name, field, wrapped, peer, secret, kind) ==
      Done{revealed_bytes(out)} : Result<&2, &2, Cert.RevealError, +List<U32>>}
  }

def finish_reveal(+cert: Cert.Certificate, +name: +List<U32>, +authorized: Bool, +wrapped: +List<U32>,
  +peer: +List<U32>, +secret: +List<U32>, +kind: Bool, +out: Cert.RevealedField, +field: +List<U32>,
  valid_signature: {Cert.verify_certificate_signature(cert) == Cert.SigValid{} : Cert.SigValidity},
  allowed: {authorized == True{} : Bool},
  correct_peer: {Cert.bytes_eq(peer, selected_peer(cert, kind)) == True{} : Bool},
  selected: {Cert.find_field(fields_of(cert), name) == Done{field} : Result<&2, &2, Cert.RevealError, +List<U32>>},
  member: FieldMember<fields_of(cert), name, field>,
  +plaintext: +List<U32>,
  decrypted: {Cert.decrypt_revealed_field(serial_of(cert), name, field, wrapped, peer, secret, kind) ==
    Done{plaintext} : Result<&2, &2, Cert.RevealError, +List<U32>>},
  returned: {Done{Cert.RevealedField{name, plaintext}} == Done{out} : Result<&2, &2, Cert.RevealError, Cert.RevealedField>}) ->
  RevealWitness<cert, name, authorized, wrapped, peer, secret, kind, out>:
  %same_done(Cert.RevealedField, Cert.RevealedField{name, plaintext}, out, returned) :
    RevealWitness<cert, name, authorized, wrapped, peer, secret, kind, _>
  RevealWitness{field, valid_signature, allowed, correct_peer, {==}, selected, member, decrypted}

def reveal_success(+cert: Cert.Certificate, +name: +List<U32>, +authorized: Bool, +wrapped: +List<U32>,
  +peer: +List<U32>, +secret: +List<U32>, +kind: Bool, +out: Cert.RevealedField,
  h: {Cert.reveal_field_decrypted(cert, name, authorized, wrapped, peer, secret, kind) == Done{out} :
    Result<&2, &2, Cert.RevealError, Cert.RevealedField>}) ->
  RevealWitness<cert, name, authorized, wrapped, peer, secret, kind, out>:
  match cert:
    case Cert.Certificate{_, +serial, +subject, +certifier, _, _, +fields, _}:
      +matches = Cert.bytes_eq(peer, Cert.reveal_counterparty(kind, subject, certifier))
      -Answer = RevealWitness<cert, name, authorized, wrapped, peer, secret, kind, out>
      -R = Result<&2, &2, Cert.RevealError, Cert.RevealedField>
      -decrypt : +List<U32> -> R = field =>
        Result.bind(&2, &2, Cert.RevealError, +List<U32>, Cert.RevealedField,
          Cert.decrypt_revealed_field(serial, name, field, wrapped, peer, secret, kind),
          plaintext => Done{Cert.RevealedField{name, plaintext}})
      -after_signature : +List<U32> -> R = field =>
        Result.bind(&2, &2, Cert.RevealError, Unit, Cert.RevealedField,
          Cert.require_signature(cert), _ => decrypt(field))
      -after_peer : +List<U32> -> R = field =>
        Result.bind(&2, &2, Cert.RevealError, Unit, Cert.RevealedField,
          Cert.require_counterparty(matches), _ => after_signature(field))
      -after_auth : +List<U32> -> R = field =>
        Result.bind(&2, &2, Cert.RevealError, Unit, Cert.RevealedField,
          Cert.require_authorized(authorized), _ => after_peer(field))
      bind_success(+List<U32>, Cert.RevealedField, Answer, Cert.find_field(fields, name), after_auth, out, h,
        +field => selected => for_member => auth =>
          bind_unit_success(Cert.RevealedField, Answer, Cert.require_authorized(authorized), _ => after_peer(field), out, auth,
            allowed => peer_gate =>
              bind_unit_success(Cert.RevealedField, Answer, Cert.require_counterparty(matches), _ => after_signature(field), out, peer_gate,
                correct => signature_gate =>
                  bind_unit_success(Cert.RevealedField, Answer, Cert.require_signature(cert), _ => decrypt(field), out, signature_gate,
                    valid => decryption =>
                      chosen = found_member(fields, name, field, for_member)
                      bind_success(+List<U32>, Cert.RevealedField, Answer,
                        Cert.decrypt_revealed_field(serial, name, field, wrapped, peer, secret, kind),
                        plaintext => Done{Cert.RevealedField{name, plaintext}}, out, decryption,
                        plaintext => decrypted => _ => returned =>
                          finish_reveal(cert, name, authorized, wrapped, peer, secret, kind, out, field,
                            signed_success(Cert.verify_certificate_signature(cert), valid),
                            auth_success(authorized, allowed), peer_success(matches, correct), selected, chosen,
                            plaintext, decrypted, returned))))))

# The four prerequisites are checked in lookup, authorization, peer, and
# signature order. Each witness names the earliest failed check.
type EarlyFailure<cert: Cert.Certificate, name: +List<U32>, allowed: Bool, peer: +List<U32>, kind: Bool> is Type:
  MissingField{
    missing: {Cert.find_field(fields_of(cert), name) == Fail{Cert.FieldNotFound{}} :
      Result<&2, &2, Cert.RevealError, +List<U32>>}
  }
  Denied{
    field: +List<U32>,
    found: {Cert.find_field(fields_of(cert), name) == Done{field} : Result<&2, &2, Cert.RevealError, +List<U32>>},
    denied: {allowed == False{} : Bool}
  }
  WrongPeer{
    field: +List<U32>,
    found: {Cert.find_field(fields_of(cert), name) == Done{field} : Result<&2, &2, Cert.RevealError, +List<U32>>},
    permitted: {allowed == True{} : Bool},
    mismatch: {Cert.bytes_eq(peer, selected_peer(cert, kind)) == False{} : Bool}
  }
  BadCoreSignature{
    field: +List<U32>,
    found: {Cert.find_field(fields_of(cert), name) == Done{field} : Result<&2, &2, Cert.RevealError, +List<U32>>},
    permitted: {allowed == True{} : Bool},
    matched: {Cert.bytes_eq(peer, selected_peer(cert, kind)) == True{} : Bool},
    invalid: {Cert.verify_certificate_signature(cert) == Cert.SigInvalid{} : Cert.SigValidity}
  }

def early_error(-cert: Cert.Certificate, -name: +List<U32>, -allowed: Bool, -peer: +List<U32>, -kind: Bool,
  failure: EarlyFailure<cert, name, allowed, peer, kind>) -> Cert.RevealError:
  match failure:
    case MissingField{_}: Cert.FieldNotFound{}
    case Denied{_, _, _}: Cert.NotAuthorized{}
    case WrongPeer{_, _, _, _}: Cert.DecryptionFailed{}
    case BadCoreSignature{_, _, _, _, _}: Cert.DecryptionFailed{}

def reveal_checks(+name: +List<U32>, +field: Result<&2, &2, Cert.RevealError, +List<U32>>,
  +allowed: Bool, +matches: Bool, +validity: Cert.SigValidity,
  decrypt: +List<U32> -> Result<&2, &2, Cert.RevealError, +List<U32>>) ->
  Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
  do Result<&2, &2, Cert.RevealError, Cert.RevealedField>:
    encrypted : +List<U32> <- field
    permission : Unit <- Cert.require_authorized(allowed)
    party : Unit <- Cert.require_counterparty(matches)
    signed : Unit <- Cert.require_signature.result(validity)
    plaintext : +List<U32> <- decrypt(encrypted)
    return Cert.RevealedField{name, plaintext}

def reveal_fails_early(+cert: Cert.Certificate, +name: +List<U32>, +allowed: Bool, +wrapped: +List<U32>,
  +peer: +List<U32>, +secret: +List<U32>, +kind: Bool,
  failure: EarlyFailure<cert, name, allowed, peer, kind>) ->
  {Cert.reveal_field_decrypted(cert, name, allowed, wrapped, peer, secret, kind) ==
    Fail{early_error(cert, name, allowed, peer, kind, failure)} : Result<&2, &2, Cert.RevealError, Cert.RevealedField>}:
  match cert:
    case Cert.Certificate{_, +serial, _, _, _, _, +fields, _}:
      match failure:
        case MissingField{lookup}:
          -R = Result<&2, &2, Cert.RevealError, Cert.RevealedField>
          -F = Result<&2, &2, Cert.RevealError, +List<U32>>
          -decrypt : +List<U32> -> F = field => Cert.decrypt_revealed_field(serial, name, field, wrapped, peer, secret, kind)
          %Equal.sym(F, Cert.find_field(fields, name), Fail{Cert.FieldNotFound{}}, lookup) :
            {reveal_checks(name, _, allowed, Cert.bytes_eq(peer, selected_peer(cert, kind)),
              Cert.verify_certificate_signature(cert), decrypt) == Fail{Cert.FieldNotFound{}} : R}
          {==}
        case Denied{+field, found, denied}:
          -R = Result<&2, &2, Cert.RevealError, Cert.RevealedField>
          -F = Result<&2, &2, Cert.RevealError, +List<U32>>
          -decrypt : +List<U32> -> F = ciphertext => Cert.decrypt_revealed_field(serial, name, ciphertext, wrapped, peer, secret, kind)
          +matches = Cert.bytes_eq(peer, selected_peer(cert, kind))
          +sig = Cert.verify_certificate_signature(cert)
          %Equal.sym(F, Cert.find_field(fields, name), Done{field}, found) :
            {reveal_checks(name, _, allowed, matches, sig, decrypt) == Fail{Cert.NotAuthorized{}} : R}
          %Equal.sym(Bool, allowed, False{}, denied) :
            {reveal_checks(name, Done{field}, _, matches, sig, decrypt) == Fail{Cert.NotAuthorized{}} : R}
          {==}
        case WrongPeer{+field, found, permitted, mismatch}:
          -R = Result<&2, &2, Cert.RevealError, Cert.RevealedField>
          -F = Result<&2, &2, Cert.RevealError, +List<U32>>
          -decrypt : +List<U32> -> F = ciphertext => Cert.decrypt_revealed_field(serial, name, ciphertext, wrapped, peer, secret, kind)
          +matches = Cert.bytes_eq(peer, selected_peer(cert, kind))
          +sig = Cert.verify_certificate_signature(cert)
          %Equal.sym(F, Cert.find_field(fields, name), Done{field}, found) :
            {reveal_checks(name, _, allowed, matches, sig, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          %Equal.sym(Bool, allowed, True{}, permitted) :
            {reveal_checks(name, Done{field}, _, matches, sig, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          %Equal.sym(Bool, matches, False{}, mismatch) :
            {reveal_checks(name, Done{field}, True{}, _, sig, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          {==}
        case BadCoreSignature{+field, found, permitted, matched, invalid}:
          -R = Result<&2, &2, Cert.RevealError, Cert.RevealedField>
          -F = Result<&2, &2, Cert.RevealError, +List<U32>>
          -decrypt : +List<U32> -> F = ciphertext => Cert.decrypt_revealed_field(serial, name, ciphertext, wrapped, peer, secret, kind)
          +matches = Cert.bytes_eq(peer, selected_peer(cert, kind))
          +sig = Cert.verify_certificate_signature(cert)
          %Equal.sym(F, Cert.find_field(fields, name), Done{field}, found) :
            {reveal_checks(name, _, allowed, matches, sig, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          %Equal.sym(Bool, allowed, True{}, permitted) :
            {reveal_checks(name, Done{field}, _, matches, sig, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          %Equal.sym(Bool, matches, True{}, matched) :
            {reveal_checks(name, Done{field}, True{}, _, sig, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          %Equal.sym(Cert.SigValidity, sig, Cert.SigInvalid{}, invalid) :
            {reveal_checks(name, Done{field}, True{}, True{}, _, decrypt) == Fail{Cert.DecryptionFailed{}} : R}
          {==}

# Accepted core layout and the selected field's signed byte span

def take_n_go_acc(+n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> {Cert.take_n.go(n, xs, acc) == List.append(&2, U32, acc, Cert.take_n.go(n, xs, Nil{})) : +List<U32>}:
  match n:
    case 0n:
      match xs:
        case Nil{}:
          Equal.sym(+List<U32>, List.append(&2, U32, acc, Nil{}), acc, DerProofs.list_append_nil_right(acc))
        case Con{_, _}:
          Equal.sym(+List<U32>, List.append(&2, U32, acc, Nil{}), acc, DerProofs.list_append_nil_right(acc))
    case 1n+p:
      match xs:
        case Nil{}:
          Equal.sym(+List<U32>, List.append(&2, U32, acc, Nil{}), acc, DerProofs.list_append_nil_right(acc))
        case Con{+h, +t}:
          +ih1 = take_n_go_acc(p, t, List.append(&2, U32, acc, [h]))
          +ih2 = take_n_go_acc(p, t, [h])
          +assoc = DerProofs.list_append_assoc(acc, [h], Cert.take_n.go(p, t, Nil{}))
          +step2 = Equal.trans(+List<U32>,
            List.append(&2, U32, List.append(&2, U32, acc, [h]), Cert.take_n.go(p, t, Nil{})),
            List.append(&2, U32, acc, List.append(&2, U32, [h], Cert.take_n.go(p, t, Nil{}))),
            List.append(&2, U32, acc, Cert.take_n.go(p, t, [h])),
            assoc,
            Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, acc, r),
              List.append(&2, U32, [h], Cert.take_n.go(p, t, Nil{})),
              Cert.take_n.go(p, t, [h]),
              Equal.sym(+List<U32>, Cert.take_n.go(p, t, [h]), List.append(&2, U32, [h], Cert.take_n.go(p, t, Nil{})), ih2)))
          Equal.trans(+List<U32>,
            Cert.take_n.go(p, t, List.append(&2, U32, acc, [h])),
            List.append(&2, U32, List.append(&2, U32, acc, [h]), Cert.take_n.go(p, t, Nil{})),
            List.append(&2, U32, acc, Cert.take_n.go(p, t, [h])),
            ih1, step2)

def take_n_cons(+p: Nat, +h: U32, +t: +List<U32>) -> {Cert.take_n(1n+p, h <> t) == h <> Cert.take_n(p, t) : +List<U32>}:
  take_n_go_acc(p, t, [h])

def take_drop_append(+n: Nat, +xs: +List<U32>) -> {List.append(&2, U32, Cert.take_n(n, xs), Cert.drop_n(n, xs)) == xs : +List<U32>}:
  match n:
    case 0n:
      match xs:
        case Nil{}:
          {==}
        case Con{_, _}:
          {==}
    case 1n+p:
      match xs:
        case Nil{}:
          {==}
        case Con{+h, +t}:
          +h1 = Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, r, Cert.drop_n(p, t)),
            Cert.take_n(1n+p, h <> t), h <> Cert.take_n(p, t), take_n_cons(p, h, t))
          +h2 = Equal.cong(+List<U32>, +List<U32>, r => h <> r,
            List.append(&2, U32, Cert.take_n(p, t), Cert.drop_n(p, t)), t, take_drop_append(p, t))
          Equal.trans(+List<U32>,
            List.append(&2, U32, Cert.take_n(1n+p, h <> t), Cert.drop_n(p, t)),
            h <> List.append(&2, U32, Cert.take_n(p, t), Cert.drop_n(p, t)),
            h <> t,
            h1, h2)

def header_parts(+type_id: +List<U32>, +serial: +List<U32>, +subject: +List<U32>,
  +certifier: +List<U32>, +txid: +List<U32>) -> +List<U32>:
  cat(cat(cat(cat(type_id, serial), subject), certifier), txid)

def header_of(cert: Cert.Certificate) -> +List<U32>:
  match cert:
    case Cert.Certificate{type_id, serial, subject, certifier, txid, _, _, _}:
      header_parts(type_id, serial, subject, certifier, txid)

def revocation_index(cert: Cert.Certificate) -> U32:
  match cert:
    case Cert.Certificate{_, _, _, _, _, vout, _, _}: vout

def fixed_header_record(+header: +List<U32>, +vout: U32, +fields: +List<Cert.CertField>, +signature: +List<U32>) -> Cert.Certificate:
  +after_type = Cert.drop_n(32n, header)
  +after_serial = Cert.drop_n(32n, after_type)
  +after_subject = Cert.drop_n(33n, after_serial)
  +after_certifier = Cert.drop_n(33n, after_subject)
  Cert.Certificate{Cert.take_n(32n, header), Cert.take_n(32n, after_type),
    Cert.take_n(33n, after_serial), Cert.take_n(33n, after_subject), after_certifier, vout, fields, signature}

def rejoin_cut(+prefix: +List<U32>, +tail: +List<U32>, +n: Nat) ->
  {cat(cat(prefix, Cert.take_n(n, tail)), Cert.drop_n(n, tail)) == cat(prefix, tail) : +List<U32>}:
  Equal.trans(+List<U32>,
    cat(cat(prefix, Cert.take_n(n, tail)), Cert.drop_n(n, tail)),
    cat(prefix, cat(Cert.take_n(n, tail), Cert.drop_n(n, tail))), cat(prefix, tail),
    DerProofs.list_append_assoc(prefix, Cert.take_n(n, tail), Cert.drop_n(n, tail)),
    Equal.cong(+List<U32>, +List<U32>, xs => cat(prefix, xs),
      cat(Cert.take_n(n, tail), Cert.drop_n(n, tail)), tail, take_drop_append(n, tail)))

def rebuild_header(+header: +List<U32>, vout: U32, fields: +List<Cert.CertField>, signature: +List<U32>) ->
  {header_of(fixed_header_record(header, vout, fields, signature)) == header : +List<U32>}:
  +a = Cert.take_n(32n, header)
  +t1 = Cert.drop_n(32n, header)
  +b = Cert.take_n(32n, t1)
  +t2 = Cert.drop_n(32n, t1)
  +c = Cert.take_n(33n, t2)
  +t3 = Cert.drop_n(33n, t2)
  +d = Cert.take_n(33n, t3)
  +t4 = Cert.drop_n(33n, t3)
  +ab = cat(a, b)
  +abc = cat(ab, c)
  %Equal.sym(+List<U32>, cat(cat(abc, d), t4), cat(abc, t3), rejoin_cut(abc, t3, 33n)) :
    {_ == header : +List<U32>}
  %Equal.sym(+List<U32>, cat(abc, t3), cat(ab, t2), rejoin_cut(ab, t2, 33n)) :
    {_ == header : +List<U32>}
  %Equal.sym(+List<U32>, cat(ab, t2), cat(a, t1), rejoin_cut(a, t1, 32n)) :
    {_ == header : +List<U32>}
  take_drop_append(32n, header)

def ordered_wire(+fields: +List<Cert.CertField>, +suffix: +List<U32>) -> +List<U32>:
  match fields:
    case Nil{}: suffix
    case entry <> rest: entry_wire(entry, ordered_wire(rest, suffix))

def ordered_frames(+fields: +List<Cert.CertField>, +suffix: +List<U32>) ->
  {cat(Cert.fields_frame.entries(fields), suffix) == ordered_wire(fields, suffix) : +List<U32>}:
  match fields:
    case Nil{}: {==}
    case Cert.CertField{+name, +value} <> +rest:
      +entry : Cert.CertField = Cert.CertField{name, value}
      +head_frame = live_frame(entry)
      +tail_frame = Cert.fields_frame.entries(rest)
      +assoc = DerProofs.list_append_assoc(head_frame, tail_frame, suffix)
      +unfold_tail = Equal.cong(+List<U32>, +List<U32>, bytes => cat(head_frame, bytes),
        cat(tail_frame, suffix), ordered_wire(rest, suffix), ordered_frames(rest, suffix))
      Equal.trans(+List<U32>,
        cat(Cert.fields_frame.entries(entry <> rest), suffix),
        cat(head_frame, ordered_wire(rest, suffix)), ordered_wire(entry <> rest, suffix),
        Equal.trans(+List<U32>, cat(cat(head_frame, tail_frame), suffix), cat(head_frame, cat(tail_frame, suffix)),
          cat(head_frame, ordered_wire(rest, suffix)), assoc, unfold_tail),
        frame_append(entry, ordered_wire(rest, suffix)))

def ordered_matches(-fields: +List<Cert.CertField>, -table_wire: +List<U32>, +suffix: +List<U32>,
  trace: OrderedEntries<fields, table_wire, suffix>) -> {ordered_wire(fields, suffix) == table_wire : +List<U32>}:
  match trace:
    case EmptyEntries{empty, remaining}:
      %Equal.sym(+List<Cert.CertField>, fields, [], empty) : {ordered_wire(_, suffix) == table_wire : +List<U32>}
      Equal.sym(+List<U32>, table_wire, suffix, remaining)
    case EntryThen{+entry, +entries, +next_wire, rooted, step, rest}:
      %Equal.sym(+List<Cert.CertField>, fields, entry <> entries, rooted) : {ordered_wire(_, suffix) == table_wire : +List<U32>}
      %Equal.sym(+List<U32>, ordered_wire(entries, suffix), next_wire,
        ordered_matches(entries, next_wire, suffix, rest)) : {entry_wire(entry, _) == table_wire : +List<U32>}
      step

def rebuild_table(+wire: +List<U32>, +fields: +List<Cert.CertField>, +suffix: +List<U32>,
  trace: FieldTable<wire, fields, suffix>) ->
  {cat(Cert.fields_frame(fields), suffix) == wire : +List<U32>}:
  match trace:
    case FieldTable{+entries_wire, prefix, entries}:
      +index = Cert.varint_u32(U32.from_nat(List.length(&2, Cert.CertField, fields)))
      +entries_frame = Cert.fields_frame.entries(fields)
      +entries_binding = Equal.trans(+List<U32>, cat(entries_frame, suffix), ordered_wire(fields, suffix), entries_wire,
        ordered_frames(fields, suffix), ordered_matches(fields, entries_wire, suffix, entries))
      %Equal.sym(+List<U32>, cat(Cert.fields_frame(fields), suffix), cat(index, cat(entries_frame, suffix)),
        DerProofs.list_append_assoc(index, entries_frame, suffix)) : {_ == wire : +List<U32>}
      %Equal.sym(+List<U32>, cat(entries_frame, suffix), entries_wire, entries_binding) :
        {cat(index, _) == wire : +List<U32>}
      prefix


type Base64Text<text: +List<U32>> is Type:
  Base64Text{
    decoded: +List<U32>,
    accepted: {Cert.b64_text_to_bytes(text) == Done{decoded} : Result<&2, &2, Cert.RevealError, +List<U32>>}
  }

def base64_text(+text: +List<U32>,
  value: Result<&2, &2, Cert.RevealError, +List<U32>>,
  linked: {Cert.b64_text_to_bytes(text) == value : Result<&2, &2, Cert.RevealError, +List<U32>>},
  valid: {Cert.valid_field_value(value) == True{} : Bool}) -> Base64Text<text>:
  match value:
    case Fail{_}: DerProofs.absurd_false_eq_true(Base64Text<text>, valid)
    case Done{decoded}: Base64Text{decoded, linked}

# The set key is constructed from every original octet. This left inverse
# preserves composed and decomposed spellings as distinct byte sequences.
def name_key_roundtrip(+name: +List<U32>) ->
  {Cert.codepoints(Cert.utf8_to_string(name)) == name : +List<U32>}:
  match name:
    case Nil{}: {==}
    case h <> t:
      Equal.cong(+List<U32>, +List<U32>, rest => h <> rest,
        Cert.codepoints(Cert.utf8_to_string(t)), t, name_key_roundtrip(t))

type FieldChecks<names: Set(), name: +List<U32>, value: +List<U32>> is Type:
  FieldChecks{
    valid_name: {Cert.valid_field_name(name) == True{} : Bool},
    fresh_name: {Cert.unique_name(names, name) == True{} : Bool},
    exact_set_key: {Cert.codepoints(Cert.utf8_to_string(name)) == name : +List<U32>},
    octets: {Validated.bytes_ok(value) == True{} : Bool},
    base64: Base64Text<value>
  }

def field_value_facts(+name_ok: Bool, +names: Set(), +name: +List<U32>, +value: +List<U32>,
  linked: {(Cert.valid_field_name(name) && Cert.unique_name(names, name)) == name_ok : Bool},
  approved: {Cert.valid_fields.value(name_ok, value) == True{} : Bool}) -> FieldChecks<names, name, value>:
  match name_ok:
    case False{}:
      DerProofs.absurd_false_eq_true(FieldChecks<names, name, value>, approved)
    case True{}:
      -want = FieldChecks<names, name, value>
      +value_result = Cert.b64_text_to_bytes(value)
      with_and_both(want, Cert.valid_field_name(name), Cert.unique_name(names, name), linked,
        good_name => fresh => with_and_both(want, Validated.bytes_ok(value), Cert.valid_field_value(value_result), approved,
          octets => valid => FieldChecks{good_name, fresh, name_key_roundtrip(name), octets, base64_text(value, value_result, {==}, valid)}))

type NameAdmissions<names: Set(), fields: +List<Cert.CertField>> is Type:
  NoNames{empty: {fields == [] : +List<Cert.CertField>}}
  AdmitName{
    name: +List<U32>,
    value: +List<U32>,
    rest: +List<Cert.CertField>,
    original: {fields == Cert.CertField{name, value} <> rest : +List<Cert.CertField>},
    checked: FieldChecks<names, name, value>,
    remaining: NameAdmissions<Set.add(names, Cert.utf8_to_string(name)), rest>
  }

def name_admissions(+fields: +List<Cert.CertField>, +names: Set(),
  valid: {Cert.valid_fields(fields, names) == True{} : Bool}) -> NameAdmissions<names, fields>:
  match fields:
    case Nil{}: NoNames{{==}}
    case Cert.CertField{+name, +value} <> +rest:
      +ok = Cert.valid_field_name(name) && Cert.unique_name(names, name)
      +seen = Set.add(names, Cert.utf8_to_string(name))
      with_and_both(NameAdmissions<names, Cert.CertField{name, value} <> rest>,
        Cert.valid_fields.value(ok, value), Cert.valid_fields(rest, seen), valid,
        head_ok => tail_ok => AdmitName{name, value, rest, {==},
          field_value_facts(ok, names, name, value, {==}, head_ok),
          name_admissions(rest, seen, tail_ok)})

type ValidSec<raw: +List<U32>> is Type:
  ValidSec{
    bounds: {Cert.exactly_bytes(33n, raw) == True{} : Bool},
    pubkey: Sec.SecPubKey,
    decoded: {Sec.decode_sec_pubkey(raw) == Done{pubkey} : Result<&2, &2, Sec.SecError, Sec.SecPubKey>}
  }

def sec_decode_facts(+raw: +List<U32>, decoded: Result<&2, &2, Sec.SecError, Sec.SecPubKey>,
  link: {Sec.decode_sec_pubkey(raw) == decoded : Result<&2, &2, Sec.SecError, Sec.SecPubKey>},
  accepted: {Cert.valid_sec.result(decoded) == True{} : Bool},
  bounds: {Cert.exactly_bytes(33n, raw) == True{} : Bool}) -> ValidSec<raw>:
  match decoded:
    case Fail{_}: DerProofs.absurd_false_eq_true(ValidSec<raw>, accepted)
    case Done{key}: ValidSec{bounds, key, link}

def sec_facts(+raw: +List<U32>, accepted: {Cert.valid_sec(raw) == True{} : Bool}) -> ValidSec<raw>:
  +result = Sec.decode_sec_pubkey(raw)
  with_and_both(ValidSec<raw>, Cert.exactly_bytes(33n, raw), Cert.valid_sec.result(result),
    accepted, bounds => accepted_sec => sec_decode_facts(raw, result, {==}, accepted_sec, bounds))

type CoreChecks<type_id: +List<U32>, serial: +List<U32>, subject: +List<U32>, issuer: +List<U32>,
  txid: +List<U32>, fields: +List<Cert.CertField>> is Type:
  CoreChecks{
    type_width: {Cert.exactly_bytes(32n, type_id) == True{} : Bool},
    serial_width: {Cert.exactly_bytes(32n, serial) == True{} : Bool},
    subject_key: ValidSec<subject>,
    issuer_key: ValidSec<issuer>,
    txid_width: {Cert.exactly_bytes(32n, txid) == True{} : Bool},
    checked_fields: NameAdmissions<Set.new(), fields>
  }

def core_checks(cert: Cert.Certificate) -> Type:
  match cert:
    case Cert.Certificate{type_id, serial, subject, issuer, txid, _, fields, _}:
      CoreChecks<type_id, serial, subject, issuer, txid, fields>

def structure(cert: Cert.Certificate) -> Bool:
  match cert:
    case Cert.Certificate{type_id, serial, subject, certifier, txid, _, fields, _}:
      +fixed = Cert.exactly_bytes(32n, type_id) && Cert.exactly_bytes(32n, serial) &&
        Cert.exactly_bytes(32n, txid) && Cert.valid_fields(fields, Set.new())
      fixed && Cert.valid_sec(subject) && Cert.valid_sec(certifier)

def build_checks(+cert: Cert.Certificate) ->
  {Cert.certificate_preimage.build(cert) == Cert.certificate_preimage.checked(structure(cert), cert) :
    Result<&2, &2, Cert.RevealError, +List<U32>>}:
  match cert:
    case Cert.Certificate{_, _, _, _, _, _, _, _}: {==}

def shape_facts(+cert: Cert.Certificate, h: {structure(cert) == True{} : Bool}) -> core_checks(cert):
  match cert:
    case Cert.Certificate{+type_id, +serial, +subject, +issuer, +txid, _, +fields, _}:
      -want = CoreChecks<type_id, serial, subject, issuer, txid, fields>
      +type_ok = Cert.exactly_bytes(32n, type_id)
      +serial_ok = Cert.exactly_bytes(32n, serial)
      +txid_ok = Cert.exactly_bytes(32n, txid)
      +fields_ok = Cert.valid_fields(fields, Set.new())
      +subject_ok = Cert.valid_sec(subject)
      +issuer_ok = Cert.valid_sec(issuer)
      with_and_both(want, ((((type_ok && serial_ok) && txid_ok) && fields_ok) && subject_ok), issuer_ok, h,
        all_but_issuer => issuer_pass => with_and_both(want, (((type_ok && serial_ok) && txid_ok) && fields_ok),
          subject_ok, all_but_issuer,
          fixed => subject_pass => with_and_both(want, ((type_ok && serial_ok) && txid_ok), fields_ok, fixed,
            widths => fields_pass => with_and_both(want, (type_ok && serial_ok), txid_ok, widths,
              prior_widths => txid_pass => with_and_both(want, type_ok, serial_ok, prior_widths,
                type_pass => serial_pass => CoreChecks{type_pass, serial_pass, sec_facts(subject, subject_pass),
                  sec_facts(issuer, issuer_pass), txid_pass, name_admissions(fields, Set.new(), fields_pass)})))))

type SignatureSuffix<signature: +List<U32>> is Type:
  NoSignature{empty: {signature == [] : +List<U32>}}
  DerSuffix{
    first: U32,
    rest: +List<U32>,
    exact: {signature == first <> rest : +List<U32>},
    decoded: Der.DerSignature,
    strict_der: {Der.der_parse(signature) == Done{decoded} : Result<&2, &2, Der.DerError, Der.DerSignature>}
  }

def suffix_der(+first: U32, +rest: +List<U32>, r: Result<&2, &2, Der.DerError, Der.DerSignature>,
  parsed: {Der.der_parse(first <> rest) == r : Result<&2, &2, Der.DerError, Der.DerSignature>},
  accepted: {Cert.certificate_wire_signature.der(r) == True{} : Bool}) -> SignatureSuffix<first <> rest>:
  match r:
    case Fail{_}: DerProofs.absurd_false_eq_true(SignatureSuffix<first <> rest>, accepted)
    case Done{der}: DerSuffix{first, rest, {==}, der, parsed}

def suffix_facts(+signature: +List<U32>, h: {Cert.certificate_wire_signature(signature) == True{} : Bool}) ->
  SignatureSuffix<signature>:
  match signature:
    case Nil{}: NoSignature{{==}}
    case +first <> +rest: suffix_der(first, rest, Der.der_parse(first <> rest), {==}, h)

type CheckedBytes<wire: +List<U32>, cert: Cert.Certificate> is Type:
  CheckedBytes{
    header: +List<U32>,
    after_index: +List<U32>,
    unsigned_prefix: +List<U32>,
    from_header: {header_of(cert) == header : +List<U32>},
    layout: {unsigned_prefix == cat(cat(header, Cert.varint_u32(revocation_index(cert))),
      Cert.fields_frame(fields_of(cert))) : +List<U32>},
    ordered_fields: FieldTable<after_index, fields_of(cert), Cert.certificate_signature(cert)>,
    validated_shape: core_checks(cert),
    signature_suffix: SignatureSuffix<Cert.certificate_signature(cert)>,
    original_wire: {cat(unsigned_prefix, Cert.certificate_signature(cert)) == wire : +List<U32>},
    checked_preimage: {Cert.certificate_preimage.build(cert) == Done{unsigned_prefix} :
      Result<&2, &2, Cert.RevealError, +List<U32>>},
    serialized_wire: {Cert.serialize_certificate_binary(cert) == Done{wire} :
      Result<&2, &2, Cert.RevealError, +List<U32>>}
  }

def join_core(+cert: Cert.Certificate, +wire: +List<U32>, +header: +List<U32>,
  +after_header: +List<U32>, +after_index: +List<U32>,
  header_parts: {header_of(cert) == header : +List<U32>},
  consume_header: {cat(header, after_header) == wire : +List<U32>},
  consume_index: {cat(Cert.varint_u32(revocation_index(cert)), after_index) == after_header : +List<U32>},
  consume_table: {cat(Cert.fields_frame(fields_of(cert)), Cert.certificate_signature(cert)) == after_index : +List<U32>}) ->
  {cat(Cert.certificate_preimage(cert), Cert.certificate_signature(cert)) == wire : +List<U32>}:
  match cert:
    case Cert.Certificate{_, _, _, _, _, +index, +fields, +signature}:
      +h = header_of(cert)
      +vout = Cert.varint_u32(index)
      +table = Cert.fields_frame(fields)
      +head_index = cat(h, vout)
      %Equal.sym(+List<U32>, cat(cat(head_index, table), signature), cat(head_index, cat(table, signature)),
        DerProofs.list_append_assoc(head_index, table, signature)) : {_ == wire : +List<U32>}
      %Equal.sym(+List<U32>, cat(table, signature), after_index, consume_table) : {cat(head_index, _) == wire : +List<U32>}
      %Equal.sym(+List<U32>, cat(head_index, after_index), cat(h, cat(vout, after_index)),
        DerProofs.list_append_assoc(h, vout, after_index)) : {_ == wire : +List<U32>}
      %Equal.sym(+List<U32>, cat(vout, after_index), after_header, consume_index) : {cat(h, _) == wire : +List<U32>}
      %Equal.sym(+List<U32>, h, header, header_parts) : {cat(_, after_header) == wire : +List<U32>}
      consume_header

def show_layout(+cert: Cert.Certificate, +header: +List<U32>, binding: {header_of(cert) == header : +List<U32>}) ->
  {Cert.certificate_preimage(cert) == cat(cat(header, Cert.varint_u32(revocation_index(cert))),
    Cert.fields_frame(fields_of(cert))) : +List<U32>}:
  match cert:
    case Cert.Certificate{_, _, _, _, _, +index, +fields, _}:
      Equal.cong(+List<U32>, +List<U32>, head => cat(cat(head, Cert.varint_u32(index)), Cert.fields_frame(fields)),
        header_of(cert), header, binding)

def preimage_approved(+cert: Cert.Certificate, approved: {structure(cert) == True{} : Bool}) ->
  {Cert.certificate_preimage.build(cert) == Done{Cert.certificate_preimage(cert)} :
    Result<&2, &2, Cert.RevealError, +List<U32>>}:
  -R = Result<&2, &2, Cert.RevealError, +List<U32>>
  Equal.trans(R, Cert.certificate_preimage.build(cert), Cert.certificate_preimage.checked(structure(cert), cert),
    Done{Cert.certificate_preimage(cert)}, build_checks(cert),
    Equal.cong(Bool, R, ok => Cert.certificate_preimage.checked(ok, cert), structure(cert), True{}, approved))

def serialize_approved(+cert: Cert.Certificate, +wire: +List<U32>,
  +joined: {cat(Cert.certificate_preimage(cert), Cert.certificate_signature(cert)) == wire : +List<U32>},
  preimage: {Cert.certificate_preimage.build(cert) == Done{Cert.certificate_preimage(cert)} :
    Result<&2, &2, Cert.RevealError, +List<U32>>},
  signature: {Cert.certificate_wire_signature(Cert.certificate_signature(cert)) == True{} : Bool}) ->
  {Cert.serialize_certificate_binary(cert) == Done{wire} : Result<&2, &2, Cert.RevealError, +List<U32>>}:
  -R = Result<&2, &2, Cert.RevealError, +List<U32>>
  +s = Cert.certificate_signature(cert)
  +prefix = Cert.certificate_preimage(cert)
  +sig_ok = Cert.certificate_wire_signature(s)
  -finish : R -> R = r =>
    Result.bind(&2, &2, Cert.RevealError, +List<U32>, +List<U32>, r,
      bytes => Cert.serialize_certificate_binary.checked(sig_ok, bytes, s))
  %Equal.sym(R, Cert.certificate_preimage.build(cert), Done{prefix}, preimage) : {finish(_) == Done{wire} : R}
  %Equal.sym(Bool, sig_ok, True{}, signature) :
    {Cert.serialize_certificate_binary.checked(_, prefix, s) == Done{wire} : R}
  Equal.cong(+List<U32>, R, bytes => Done{bytes}, cat(prefix, s), wire, joined)

type AcceptedFlags<shape: Bool, sig: Bool> is Type:
  AcceptedFlags{
    shape_checked: {shape == True{} : Bool},
    shape_preimage: {shape == True{} : Bool},
    shape_serialize: {shape == True{} : Bool},
    signature_suffix: {sig == True{} : Bool},
    signature_serialize: {sig == True{} : Bool}
  }

def accepted_flags(+shape: Bool, +sig: Bool,
  shape_ok: {shape == True{} : Bool}, sig_ok: {sig == True{} : Bool}) -> AcceptedFlags<shape, sig>:
  %Equal.sym(Bool, shape, True{}, shape_ok) : AcceptedFlags<_, sig>
  %Equal.sym(Bool, sig, True{}, sig_ok) : AcceptedFlags<True{}, _>
  AcceptedFlags{{==}, {==}, {==}, {==}, {==}}

type WireTwice<bytes: +List<U32>, wire: +List<U32>> is Type:
  WireTwice{for_layout: {bytes == wire : +List<U32>}, for_serializer: {bytes == wire : +List<U32>}}

def repeat_join(+bytes: +List<U32>, +wire: +List<U32>, proof: {bytes == wire : +List<U32>}) ->
  WireTwice<bytes, wire>:
  %proof : WireTwice<bytes, _>
  WireTwice{{==}, {==}}

def checked_wire_facts(+cert: Cert.Certificate, +wire: +List<U32>, +header: +List<U32>, +after_index: +List<U32>,
  binding: {header_of(cert) == header : +List<U32>},
  layout: {Cert.certificate_preimage(cert) == cat(cat(header, Cert.varint_u32(revocation_index(cert))),
    Cert.fields_frame(fields_of(cert))) : +List<U32>},
  table: FieldTable<after_index, fields_of(cert), Cert.certificate_signature(cert)>,
  flags: AcceptedFlags<structure(cert), Cert.certificate_wire_signature(Cert.certificate_signature(cert))>,
  joined: WireTwice<cat(Cert.certificate_preimage(cert), Cert.certificate_signature(cert)), wire>) ->
  CheckedBytes<wire, cert>:
  match flags joined:
    case AcceptedFlags{for_shape, for_preimage, for_serialize, for_suffix, sig_serialize} WireTwice{original, original_again}:
      CheckedBytes{header, after_index, Cert.certificate_preimage(cert), binding, layout, table,
        shape_facts(cert, for_shape), suffix_facts(Cert.certificate_signature(cert), for_suffix), original,
        preimage_approved(cert, for_preimage),
        serialize_approved(cert, wire, original_again, preimage_approved(cert, for_serialize), sig_serialize)}

def parse_facts(wire: +List<U32>, decoded: Result<&2, &2, Cert.RevealError, Cert.Certificate>) -> Type:
  match decoded:
    case Fail{_}: Unit
    case Done{cert}: CheckedBytes<wire, cert>

def after_shape(+ok: Bool, +cert: Cert.Certificate, +wire: +List<U32>, +header: +List<U32>, +after_header: +List<U32>,
  +after_index: +List<U32>, +vout: U32, +fields: +List<Cert.CertField>, +signature: +List<U32>,
  same_cert: {cert == fixed_header_record(header, vout, fields, signature) : Cert.Certificate},
  linked: {structure(cert) == ok : Bool},
  sig_ok: {Cert.certificate_wire_signature(Cert.certificate_signature(cert)) == True{} : Bool},
  header_bytes: {cat(header, after_header) == wire : +List<U32>},
  index_bytes: {cat(Cert.varint_u32(vout), after_index) == after_header : +List<U32>},
  table: FieldTable<after_index, fields, signature>,
  encoded_fields: {cat(Cert.fields_frame(fields), signature) == after_index : +List<U32>}) ->
  parse_facts(wire, Result.bind(&2, &2, Cert.RevealError, +List<U32>, Cert.Certificate,
    Cert.certificate_preimage.checked(ok, cert), _ => Done{cert})):
  match ok:
    case False{}: Unit{}
    case True{}:
      -want : Cert.Certificate -> Type = c =>
        {structure(c) == True{} : Bool} ->
        {Cert.certificate_wire_signature(Cert.certificate_signature(c)) == True{} : Bool} ->
        CheckedBytes<wire, c>
      apply :
        ({structure(cert) == True{} : Bool} ->
         {Cert.certificate_wire_signature(Cert.certificate_signature(cert)) == True{} : Bool} -> CheckedBytes<wire, cert>) =
        %Equal.sym(Cert.Certificate, cert, fixed_header_record(header, vout, fields, signature), same_cert) : want(_)
        l => sig =>
          checked_wire_facts(fixed_header_record(header, vout, fields, signature), wire, header, after_index,
            rebuild_header(header, vout, fields, signature),
            show_layout(fixed_header_record(header, vout, fields, signature), header, rebuild_header(header, vout, fields, signature)),
            table, accepted_flags(structure(fixed_header_record(header, vout, fields, signature)), Cert.certificate_wire_signature(signature), l, sig),
            repeat_join(cat(Cert.certificate_preimage(fixed_header_record(header, vout, fields, signature)), signature), wire,
              join_core(fixed_header_record(header, vout, fields, signature), wire, header, after_header, after_index,
                rebuild_header(header, vout, fields, signature), header_bytes, index_bytes, encoded_fields)))
      apply(linked, sig_ok)

def after_signature(+sig_ok: Bool, +wire: +List<U32>, +header: +List<U32>, +after_header: +List<U32>,
  +after_index: +List<U32>, +vout: U32, +fields: +List<Cert.CertField>, +signature: +List<U32>,
  linked: {Cert.certificate_wire_signature(signature) == sig_ok : Bool},
  header_bytes: {cat(header, after_header) == wire : +List<U32>},
  index_bytes: {cat(Cert.varint_u32(vout), after_index) == after_header : +List<U32>},
  table: FieldTable<after_index, fields, signature>,
  encoded_fields: {cat(Cert.fields_frame(fields), signature) == after_index : +List<U32>}) ->
  parse_facts(wire, Cert.parse_certificate_binary.validated(sig_ok, fixed_header_record(header, vout, fields, signature))):
  match sig_ok:
    case False{}: Unit{}
    case True{}:
      -R = Result<&2, &2, Cert.RevealError, +List<U32>>
      +cert = fixed_header_record(header, vout, fields, signature)
      +ok = structure(cert)
      %Equal.sym(R, Cert.certificate_preimage.build(cert), Cert.certificate_preimage.checked(ok, cert),
        build_checks(cert)) :
        parse_facts(wire, Result.bind(&2, &2, Cert.RevealError, +List<U32>, Cert.Certificate, _, _ => Done{cert}))
      after_shape(ok, cert, wire, header, after_header, after_index, vout, fields, signature,
        {==}, {==}, linked, header_bytes, index_bytes, table, encoded_fields)

def parsed_table(+wire: +List<U32>, +header: +List<U32>, +after_header: +List<U32>, +after_index: +List<U32>,
  +vout: U32, +table: Result<&2, &2, Cert.RevealError, Cert.WireFields>,
  header_bytes: {cat(header, after_header) == wire : +List<U32>},
  index_bytes: {cat(Cert.varint_u32(vout), after_index) == after_header : +List<U32>},
  entries: table_facts(after_index, table), trace_for_join: table_facts(after_index, table)) ->
  parse_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cert.WireFields, Cert.Certificate, table,
    parts => Cert.parse_certificate_binary.parts(header, vout, parts))):
  match table:
    case Fail{_}: Unit{}
    case Done{Cert.WireFields{+fields, Cursor.Cursor{+signature}}}:
      after_signature(Cert.certificate_wire_signature(signature), wire, header, after_header, after_index, vout,
        fields, signature, {==}, header_bytes, index_bytes, entries,
        rebuild_table(after_index, fields, signature, trace_for_join))

def parsed_index(+wire: +List<U32>, +header: +List<U32>, +after_header: +List<U32>,
  +decoded: Result<&2, &2, Cert.RevealError, Cursor.CursorU32>,
  header_bytes: {cat(header, after_header) == wire : +List<U32>},
  index_bytes: varint_facts(after_header, decoded)) ->
  parse_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cursor.CursorU32, Cert.Certificate, decoded,
    index => Cert.parse_certificate_binary.vout(header, index))):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorU32{vout, Cursor.Cursor{+after_index}}}:
      +table = Cert.read_field_table(Cursor.Cursor{after_index})
      parsed_table(wire, header, after_header, after_index, vout, table, header_bytes, index_bytes,
        field_table_facts(after_index), field_table_facts(after_index))

def parsed_header(+wire: +List<U32>,
  decoded: Result<&2, &2, Cert.RevealError, Cursor.CursorExact>,
  read: cert_exact_facts(wire, 162, decoded)) ->
  parse_facts(wire, Result.bind(&2, &2, Cert.RevealError, Cursor.CursorExact, Cert.Certificate, decoded,
    Cert.parse_certificate_binary.header)):
  match decoded:
    case Fail{_}: Unit{}
    case Done{Cursor.CursorExact{header, Cursor.Cursor{+after_header}}}:
      match read:
        case ExactBytes{ExactParts{header_bytes, _}, _}:
          parsed_index(wire, header, after_header, Cert.read_varint(4294967295, Cursor.Cursor{after_header}, Cert.InvalidCertificate{}),
            header_bytes, cert_varint_facts(after_header, 4294967295, Cert.InvalidCertificate{}))

def parse_checked_bytes(+wire: +List<U32>) -> parse_facts(wire, Cert.parse_certificate_binary(wire)):
  parsed_header(wire, Cert.read_exact(162, 162, Cursor.Cursor{wire}), cert_read_exact_facts(wire, 162, 162))

def accepted_wire(+wire: +List<U32>, +cert: Cert.Certificate,
  accepted: {Cert.parse_certificate_binary(wire) == Done{cert} : Result<&2, &2, Cert.RevealError, Cert.Certificate>}) ->
  CheckedBytes<wire, cert>:
  -R = Result<&2, &2, Cert.RevealError, Cert.Certificate>
  %accepted : parse_facts(wire, _)
  parse_checked_bytes(wire)

type FieldSpan<wire: +List<U32>, name: +List<U32>, value: +List<U32>> is Type:
  FieldSpan{
    before: +List<U32>,
    after: +List<U32>,
    exact_bytes: {cat(before, entry_wire(Cert.CertField{name, value}, after)) == wire : +List<U32>}
  }

def extend_span(+prior: +List<U32>, +wire: +List<U32>, +name: +List<U32>, +value: +List<U32>,
  span: FieldSpan<wire, name, value>) -> FieldSpan<cat(prior, wire), name, value>:
  match span:
    case FieldSpan{+before, +after, original}:
      +marked = entry_wire(Cert.CertField{name, value}, after)
      FieldSpan{cat(prior, before), after,
        Equal.trans(+List<U32>, cat(cat(prior, before), marked), cat(prior, cat(before, marked)), cat(prior, wire),
          DerProofs.list_append_assoc(prior, before, marked),
          Equal.cong(+List<U32>, +List<U32>, rest => cat(prior, rest), cat(before, marked), wire, original))}

def selected_span(-fields: +List<Cert.CertField>, +name: +List<U32>, +value: +List<U32>,
  member: FieldMember<fields, name, value>) ->
  FieldSpan<ordered_wire(fields, []), name, value>:
  match member:
    case AtHead{rest, exact}:
      %Equal.sym(+List<Cert.CertField>, fields, Cert.CertField{name, value} <> rest, exact) :
        FieldSpan<ordered_wire(_, []), name, value>
      FieldSpan{[], ordered_wire(rest, []), {==}}
    case AfterHead{+name_before, +value_before, +rest, exact, _, inner}:
      +entry : Cert.CertField = Cert.CertField{name_before, value_before}
      +remaining = ordered_wire(rest, [])
      %Equal.sym(+List<Cert.CertField>, fields, entry <> rest, exact) : FieldSpan<ordered_wire(_, []), name, value>
      %frame_append(entry, remaining) : FieldSpan<_, name, value>
      extend_span(live_frame(entry), remaining, name, value, selected_span(rest, name, value, inner))

def prefix_span(+cert: Cert.Certificate, +header: +List<U32>, +prefix: +List<U32>,
  +name: +List<U32>, +value: +List<U32>,
  layout: {prefix == cat(cat(header, Cert.varint_u32(revocation_index(cert))),
    Cert.fields_frame(fields_of(cert))) : +List<U32>},
  member: FieldMember<fields_of(cert), name, value>) -> FieldSpan<prefix, name, value>:
  +fields = fields_of(cert)
  +header_index = cat(header, Cert.varint_u32(revocation_index(cert)))
  +count = Cert.varint_u32(U32.from_nat(List.length(&2, Cert.CertField, fields)))
  +entries = Cert.fields_frame.entries(fields)
  span = selected_span(fields, name, value, member)
  %Equal.sym(+List<U32>, prefix, cat(header_index, Cert.fields_frame(fields)), layout) : FieldSpan<_, name, value>
  %DerProofs.list_append_assoc(header_index, count, entries) : FieldSpan<_, name, value>
  %DerProofs.list_append_nil_right(entries) :
    FieldSpan<cat(cat(header_index, count), _), name, value>
  %Equal.sym(+List<U32>, cat(entries, []), ordered_wire(fields, []), ordered_frames(fields, [])) :
    FieldSpan<cat(cat(header_index, count), _), name, value>
  extend_span(cat(header_index, count), ordered_wire(fields, []), name, value, span)

type WireRevelation<wire: +List<U32>, cert: Cert.Certificate, name: +List<U32>,
  authorized: Bool, wrapped: +List<U32>, peer: +List<U32>, secret: +List<U32>, kind: Bool, out: Cert.RevealedField> is Type:
  WireRevelation{
    prefix: +List<U32>,
    ciphertext_text: +List<U32>,
    suffix: {cat(prefix, Cert.certificate_signature(cert)) == wire : +List<U32>},
    authenticated_preimage: {Cert.certificate_preimage.build(cert) == Done{prefix} : Result<&2, &2, Cert.RevealError, +List<U32>>},
    verified_signature: {Cert.verify_certificate_signature(cert) == Cert.SigValid{} : Cert.SigValidity},
    authorization_verified: {authorized == True{} : Bool},
    peer_matches: {Cert.bytes_eq(peer, selected_peer(cert, kind)) == True{} : Bool},
    selected: {Cert.find_field(fields_of(cert), name) == Done{ciphertext_text} : Result<&2, &2, Cert.RevealError, +List<U32>>},
    from_signed_bytes: FieldSpan<prefix, name, ciphertext_text>,
    result_name: {revealed_name(out) == name : +List<U32>},
    decrypted: {Cert.decrypt_revealed_field(serial_of(cert), name, ciphertext_text, wrapped, peer, secret, kind) ==
      Done{revealed_bytes(out)} : Result<&2, &2, Cert.RevealError, +List<U32>>}
  }

def bind_wire_revelation(+wire: +List<U32>, +cert: Cert.Certificate, +name: +List<U32>,
  authorized: Bool, wrapped: +List<U32>, peer: +List<U32>, secret: +List<U32>, kind: Bool, out: Cert.RevealedField,
  core: CheckedBytes<wire, cert>, revealed: RevealWitness<cert, name, authorized, wrapped, peer, secret, kind, out>) ->
  WireRevelation<wire, cert, name, authorized, wrapped, peer, secret, kind, out>:
  match core revealed:
    case CheckedBytes{header, _, +prefix, _, layout, _, _, _, whole, preimage, _}
      RevealWitness{+value, verified, allowed, party, result_name, selected, member, decrypted}:
      WireRevelation{prefix, value, whole, preimage, verified, allowed, party, selected,
        prefix_span(cert, header, prefix, name, value, layout, member), result_name, decrypted}

def wire_revelation(+wire: +List<U32>, +cert: Cert.Certificate, +name: +List<U32>,
  +authorized: Bool, +wrapped: +List<U32>, +peer: +List<U32>, +secret: +List<U32>, +kind: Bool, +out: Cert.RevealedField,
  parsed: {Cert.parse_certificate_binary(wire) == Done{cert} : Result<&2, &2, Cert.RevealError, Cert.Certificate>},
  revealed: {Cert.reveal_field_decrypted(cert, name, authorized, wrapped, peer, secret, kind) == Done{out} :
    Result<&2, &2, Cert.RevealError, Cert.RevealedField>}) ->
  WireRevelation<wire, cert, name, authorized, wrapped, peer, secret, kind, out>:
  bind_wire_revelation(wire, cert, name, authorized, wrapped, peer, secret, kind, out,
    accepted_wire(wire, cert, parsed), reveal_success(cert, name, authorized, wrapped, peer, secret, kind, out, revealed))
