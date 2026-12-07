import Base
import ./messages.bend as Msg
import ./message_codec_proofs.bend as MessageCodecProofs
import ../crypto/der_proofs.bend as DerProofs
import ../primitives/hash.bend as Hash
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/u64_proofs.bend as WordProofs
import ../primitives/validated.bend as Validated
import ../transactions/codec_proofs.bend as CodecProofs
import ../transactions/raw_length_proofs.bend as RawLength

# BRC-369 derivation framing, with byte checks and the actual hash boundary.
def symmetric_domain() -> +List<U32>:
  [109, 101, 116, 97, 110, 101, 116, 32, 107, 101, 121, 101, 100, 32, 99, 111, 110, 116, 101, 110, 116, 32, 115, 121, 109, 109, 101, 116, 114, 105, 99, 32, 118, 49]

def commitment_domain() -> +List<U32>:
  [109, 101, 116, 97, 110, 101, 116, 32, 107, 101, 121, 101, 100, 32, 99, 111, 110, 116, 101, 110, 116, 32, 99, 111, 109, 109, 105, 116, 109, 101, 110, 116, 32, 118, 49]

def append(+left: +List<U32>, +right: +List<U32>) -> +List<U32>:
  List.append(&2, U32, left, right)

def fixed_input(+index: Nat, +bytes: +List<U32>, octets: {Validated.bytes_ok(bytes) == True{} : Bool},
  width: {Msg.exactly(index, bytes) == True{} : Bool}) ->
  {(Validated.bytes_ok(bytes) && Msg.exactly(index, bytes)) == True{} : Bool}:
  CodecProofs.and_intro(Validated.bytes_ok(bytes), Msg.exactly(index, bytes), octets, width)

def symmetric_hash(+key: +List<U32>, octets: {Validated.bytes_ok(key) == True{} : Bool},
  width: {Msg.exactly(32n, key) == True{} : Bool}) ->
  {Msg.keyed_content_symmetric_key(key) == Done{Hash.sha256(append(symmetric_domain(), key))} :
    Result<&2, &2, Msg.TranscriptError, +List<U32>>}:
  %Equal.sym(Bool, (Validated.bytes_ok(key) && Msg.exactly(32n, key)), True{}, fixed_input(32n, key, octets, width)) :
    {Msg.keyed_content_symmetric_key.key(key, Msg.key32.gate(key, _)) ==
      Done{Hash.sha256(append(symmetric_domain(), key))} : Result<&2, &2, Msg.TranscriptError, +List<U32>>}
  {==}

def commitment_hash(+key: +List<U32>, octets: {Validated.bytes_ok(key) == True{} : Bool},
  width: {Msg.exactly(32n, key) == True{} : Bool}) ->
  {Msg.keyed_content_commitment_digest(key) == Done{Hash.sha256(append(commitment_domain(), key))} :
    Result<&2, &2, Msg.TranscriptError, +List<U32>>}:
  %Equal.sym(Bool, (Validated.bytes_ok(key) && Msg.exactly(32n, key)), True{}, fixed_input(32n, key, octets, width)) :
    {Msg.keyed_content_commitment_digest.key(key, Msg.key32.gate(key, _)) ==
      Done{Hash.sha256(append(commitment_domain(), key))} : Result<&2, &2, Msg.TranscriptError, +List<U32>>}
  {==}

def byte_at(+index: Nat, bytes: +List<U32>) -> U32:
  match index bytes:
    case _ Nil{}: 0
    case 0n h <> _: h
    case 1n+rest _ <> tail: byte_at(rest, tail)

def inputs_distinct(+key: +List<U32>, same: {append(Msg.keyed_symmetric_domain(), key) ==
  append(Msg.keyed_commitment_domain(), key) : +List<U32>}) -> Empty:
  +different = Equal.cong(+List<U32>, Bool, bytes => U32.is_eq(byte_at(22n, bytes), 99),
    append(Msg.keyed_symmetric_domain(), key), append(Msg.keyed_commitment_domain(), key), same)
  DerProofs.absurd_false_eq_true(Empty, different)

def be4(+epoch: U32) -> +List<U32>:
  Bytes.reverse(Hash.put_u32_le(epoch))

def release_hash(+id: +List<U32>, +epoch: U32, octets: {Validated.bytes_ok(id) == True{} : Bool},
  width: {Msg.exactly(32n, id) == True{} : Bool}) ->
  {Msg.keyed_release_key_id(id, epoch) == Done{Hash.sha256(append(id, be4(epoch)))} :
    Result<&2, &2, Msg.TranscriptError, +List<U32>>}:
  %Equal.sym(Bool, (Validated.bytes_ok(id) && Msg.exactly(32n, id)), True{}, fixed_input(32n, id, octets, width)) :
    {Msg.keyed_release_key_id.cid(id, epoch, Msg.hash32.gate(id, _)) ==
      Done{Hash.sha256(append(id, be4(epoch)))} : Result<&2, &2, Msg.TranscriptError, +List<U32>>}
  {==}

def iv_frame(+salt: +List<U32>, +index: U64.U64, octets: {Validated.bytes_ok(salt) == True{} : Bool},
  width: {Msg.exactly(4n, salt) == True{} : Bool}) ->
  {Msg.segment_iv(salt, index) == Done{append(salt, U64.to_be_bytes(index))} :
    Result<&2, &2, Msg.TranscriptError, +List<U32>>}:
  %Equal.sym(Bool, (Validated.bytes_ok(salt) && Msg.exactly(4n, salt)), True{}, fixed_input(4n, salt, octets, width)) :
    {Msg.segment_iv.salt(index, Msg.hash4.gate(salt, _)) ==
      Done{append(salt, U64.to_be_bytes(index))} : Result<&2, &2, Msg.TranscriptError, +List<U32>>}
  {==}

def length_append(+xs: +List<U32>, +ys: +List<U32>) ->
  {List.length(&2, U32, append(xs, ys)) == Nat.add(List.length(&2, U32, xs), List.length(&2, U32, ys)) : Nat}:
  match xs:
    case Nil{}: {==}
    case _ <> tail:
      Equal.cong(Nat, Nat, n => 1n+n, List.length(&2, U32, append(tail, ys)),
        Nat.add(List.length(&2, U32, tail), List.length(&2, U32, ys)), length_append(tail, ys))

def be8_width(index: U64.U64) -> {List.length(&2, U32, U64.to_be_bytes(index)) == 8n : Nat}:
  match index:
    case U64.U64{_, _}: {==}

def iv_width(+salt: +List<U32>, +index: U64.U64,
  width: {Msg.exactly(4n, salt) == True{} : Bool}) ->
  {List.length(&2, U32, append(salt, U64.to_be_bytes(index))) == 12n : Nat}:
  +count = Validated.count_at_least(4n, salt)
  +tail_empty = Validated.rest_is_nil(Validated.drop_n(4n, salt))
  +salt_size = MessageCodecProofs.with_and_both({List.length(&2, U32, salt) == 4n : Nat}, count, tail_empty, width,
    enough => empty => MessageCodecProofs.exact_shape_len(4n, salt, enough, empty))
  %Equal.sym(Nat, List.length(&2, U32, append(salt, U64.to_be_bytes(index))),
    Nat.add(List.length(&2, U32, salt), List.length(&2, U32, U64.to_be_bytes(index))),
    length_append(salt, U64.to_be_bytes(index))) : {_ == 12n : Nat}
  %Equal.sym(Nat, List.length(&2, U32, salt), 4n, salt_size) :
    {Nat.add(_, List.length(&2, U32, U64.to_be_bytes(index))) == 12n : Nat}
  Equal.cong(Nat, Nat, n => Nat.add(4n, n), List.length(&2, U32, U64.to_be_bytes(index)), 8n, be8_width(index))

# The mathematical model uses zero-extended addition and a bounded prefix.
# Each accepted step starts with two words at most 10,000.
def widen(word: U32) -> U64.U64:
  U64.U64{word, 0}

def le_not_gt(+c: Cmp, h: {Cmp.is_le(c) == True{} : Bool}) -> {Cmp.is_gt(c) == False{} : Bool}:
  match c:
    case LT{}: {==}
    case EQ{}: {==}
    case GT{}: DerProofs.absurd_false_eq_true({True{} == False{} : Bool}, h)

def upper_clear(+lo: Word(16n), +hi: Word(16n),
  bounded: {U32.is_le(U32{WordProofs.word_append(16n, 16n, lo, hi)}, 10000) == True{} : Bool}) ->
  {hi == Word.zero(16n) : Word(16n)}:
  +word = WordProofs.word_append(16n, 16n, lo, hi)
  +wrapped : U32 = U32{word}
  +limit : U32 = 10000
  +limit_low : Word(16n) = WCon{False{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, WCon{False{}, WCon{False{}, WCon{False{}, WCon{True{}, WCon{True{}, WCon{True{}, WCon{False{}, WCon{False{}, WCon{True{}, WCon{False{}, WCon{False{}, Word.zero(0n)}}}}}}}}}}}}}}}}
  +high = Word.cmp(16n, hi, Word.zero(16n))
  CodecProofs.word_cmp_zero_not_gt_implies_zero(16n, hi,
    CodecProofs.cmp_append_not_gt_hi(16n, 16n, lo, hi, limit_low, Word.zero(16n),
      le_not_gt(U32.cmp(wrapped, limit), bounded)))

def upper_carry(carry: Bool) -> {WordProofs.snd_w(16n,
  WordProofs.word_adc_carry(16n, Word.zero(16n), Word.zero(16n), carry)) == False{} : Bool}:
  match carry:
    case False{}: {==}
    case True{}: {==}

def split_add_no_carry(low_sum: (Word(16n) & Bool)) ->
  {WordProofs.snd_w(32n, WordProofs.adc_append_rhs(16n, 16n, low_sum, Word.zero(16n), Word.zero(16n))) == False{} : Bool}:
  match low_sum:
    case (lo, carry): upper_carry(carry)

def zero_upper_add(+a: Word(16n), +b: Word(16n)) ->
  {WordProofs.snd_w(32n, WordProofs.word_adc_carry(32n,
    WordProofs.word_append(16n, 16n, a, Word.zero(16n)), WordProofs.word_append(16n, 16n, b, Word.zero(16n)), False{})) ==
      False{} : Bool}:
  +zero = Word.zero(16n)
  +aa = WordProofs.word_append(16n, 16n, a, zero)
  +bb = WordProofs.word_append(16n, 16n, b, zero)
  low_sum = WordProofs.word_adc_carry(16n, a, b, False{})
  Equal.trans(Bool,
    WordProofs.snd_w(32n, WordProofs.word_adc_carry(32n, aa, bb, False{})),
    WordProofs.snd_w(32n, WordProofs.adc_append_rhs(16n, 16n, low_sum, zero, zero)),
    False{},
    Equal.cong((Word(32n) & Bool), Bool, pair => WordProofs.snd_w(32n, pair),
      WordProofs.word_adc_carry(32n, aa, bb, False{}),
      WordProofs.adc_append_rhs(16n, 16n, low_sum, zero, zero),
      WordProofs.word_adc_carry_append_pf(16n, 16n, a, zero, b, zero, False{})),
    split_add_no_carry(low_sum))

def bounded_add_carry_split(+a_low: Word(16n), +a_high: Word(16n), +b_low: Word(16n), +b_high: Word(16n),
  a_bound: {U32.is_le(U32{WordProofs.word_append(16n, 16n, a_low, a_high)}, 10000) == True{} : Bool},
  b_bound: {U32.is_le(U32{WordProofs.word_append(16n, 16n, b_low, b_high)}, 10000) == True{} : Bool}) ->
  {WordProofs.snd_w(32n, WordProofs.word_adc_carry(32n,
    WordProofs.word_append(16n, 16n, a_low, a_high), WordProofs.word_append(16n, 16n, b_low, b_high), False{})) ==
      False{} : Bool}:
  +zero = Word.zero(16n)
  %Equal.sym(Word(16n), a_high, zero, upper_clear(a_low, a_high, a_bound)) :
    {WordProofs.snd_w(32n, WordProofs.word_adc_carry(32n,
      WordProofs.word_append(16n, 16n, a_low, _), WordProofs.word_append(16n, 16n, b_low, b_high), False{})) == False{} : Bool}
  %Equal.sym(Word(16n), b_high, zero, upper_clear(b_low, b_high, b_bound)) :
    {WordProofs.snd_w(32n, WordProofs.word_adc_carry(32n,
      WordProofs.word_append(16n, 16n, a_low, zero), WordProofs.word_append(16n, 16n, b_low, _), False{})) == False{} : Bool}
  zero_upper_add(a_low, b_low)

def bounded_add_no_carry(+a: U32, +b: U32,
  a_bound: {U32.is_le(a, 10000) == True{} : Bool},
  b_bound: {U32.is_le(b, 10000) == True{} : Bool}) ->
  {U32.is_lt((a + b : U32), a) == False{} : Bool}:
  match a b:
    case U32{WCon{+a0, WCon{+a1, WCon{+a2, WCon{+a3, WCon{+a4, WCon{+a5, WCon{+a6, WCon{+a7, WCon{+a8, WCon{+a9, WCon{+a10, WCon{+a11, WCon{+a12, WCon{+a13, WCon{+a14, WCon{+a15, +a_high}}}}}}}}}}}}}}}}} U32{WCon{+b0, WCon{+b1, WCon{+b2, WCon{+b3, WCon{+b4, WCon{+b5, WCon{+b6, WCon{+b7, WCon{+b8, WCon{+b9, WCon{+b10, WCon{+b11, WCon{+b12, WCon{+b13, WCon{+b14, WCon{+b15, +b_high}}}}}}}}}}}}}}}}}:
      +a_low : Word(16n) = WCon{a0, WCon{a1, WCon{a2, WCon{a3, WCon{a4, WCon{a5, WCon{a6, WCon{a7, WCon{a8, WCon{a9, WCon{a10, WCon{a11, WCon{a12, WCon{a13, WCon{a14, WCon{a15, WNil{}}}}}}}}}}}}}}}}}
      +b_low : Word(16n) = WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}}}}}}}}}}
      +aw = WordProofs.word_append(16n, 16n, a_low, a_high)
      +bw = WordProofs.word_append(16n, 16n, b_low, b_high)
      Equal.trans(Bool,
        Cmp.is_lt(Word.cmp(32n, Word.add(32n, aw, bw), aw)),
        WordProofs.snd_w(32n, WordProofs.word_adc_carry(32n, aw, bw, False{})),
        False{},
        Equal.cong((Word(32n) & Bool), Bool, pair => WordProofs.snd_w(32n, pair),
          (Word.add(32n, aw, bw), Cmp.is_lt(Word.cmp(32n, Word.add(32n, aw, bw), aw))),
          WordProofs.word_adc_carry(32n, aw, bw, False{}), WordProofs.u32_add_flag_pair_pf(aw, bw)),
        bounded_add_carry_split(a_low, a_high, b_low, b_high, a_bound, b_bound))

def widened_add_exact(+a: U32, +b: U32,
  a_bound: {U32.is_le(a, 10000) == True{} : Bool},
  b_bound: {U32.is_le(b, 10000) == True{} : Bool}) ->
  {U64.add(widen(a), widen(b)) == Done{widen((a + b : U32))} : Result<&2, &2, U64.AmountError, U64.U64>}:
  +sum = (a + b : U32)
  %Equal.sym(Bool, U32.is_lt(sum, a), False{}, bounded_add_no_carry(a, b, a_bound, b_bound)) :
    {U64.add_finish(U32.is_lt((0 + U64.carry_bit(_) : U32), 0),
      U64.U64{sum, (0 + U64.carry_bit(_) : U32)}) == Done{widen(sum)} :
      Result<&2, &2, U64.AmountError, U64.U64>}
  {==}

def within_total(sum: U64.U64) -> Bool:
  Cmp.is_le(U64.cmp_u64(sum, widen(10000)))

def exact_total(sum: U64.U64) -> Bool:
  Cmp.is_eq(U64.cmp_u64(sum, widen(10000)))

# An independent recognizer for bounded mathematical prefixes, ending at
# 10,000. Success is defined by U64 addition before the prefix comparison.
def prefix_limit(sum: U64.U64, allowed: Bool, next: U64.U64 -> Bool) -> Bool:
  match allowed:
    case False{}: False{}
    case True{}: next(sum)

def prefix_added(result: Result<&2, &2, U64.AmountError, U64.U64>, next: U64.U64 -> Bool) -> Bool:
  match result:
    case Fail{_}: False{}
    case Done{+sum}: prefix_limit(sum, within_total(sum), next)

def prefix_share(sum: U64.U64, share: U32, allowed: Bool, next: U64.U64 -> Bool) -> Bool:
  match allowed:
    case False{}: False{}
    case True{}: prefix_added(U64.add(sum, widen(share)), next)

def bounded_prefix(payees: +List<Msg.KeyedPayee>, +sum: U64.U64) -> Bool:
  match payees:
    case Nil{}: exact_total(sum)
    case Msg.KeyedPayee{_, +share} <> tail:
      prefix_share(sum, share, within_total(widen(share)), total => bounded_prefix(tail, total))

def mathematical_sum(payees: +List<Msg.KeyedPayee>) -> Bool:
  match payees:
    case Nil{}: False{}
    case _ <> _: bounded_prefix(payees, widen(0))

def false_stays_false(+payees: +List<Msg.KeyedPayee>, +acc: U32, seen: Bool) ->
  {Msg.payees_go(payees, acc, seen, False{}) == False{} : Bool}:
  match payees:
    case Nil{}:
      match seen:
        case True{}: {==}
        case False{}: {==}
    case Msg.KeyedPayee{_, share} <> tail:
      false_stays_false(tail, (acc + share : U32), True{})

def compare_candidate(+ok: Bool, +payees: +List<Msg.KeyedPayee>, +sum: U32,
  link: {U32.is_le(sum, 10000) == ok : Bool},
  tail_proof: ({U32.is_le(sum, 10000) == True{} : Bool} ->
    {Msg.payees_go(payees, sum, True{}, True{}) == bounded_prefix(payees, widen(sum)) : Bool})) ->
  {Msg.payees_go(payees, sum, True{}, (True{} && ok)) ==
    prefix_limit(widen(sum), ok, total => bounded_prefix(payees, total)) : Bool}:
  match ok:
    case False{}: false_stays_false(payees, sum, True{})
    case True{}: tail_proof(link)

def compare_share(+ok: Bool, +payees: +List<Msg.KeyedPayee>, +acc: U32, +share: U32,
  acc_bound: {U32.is_le(acc, 10000) == True{} : Bool},
  share_bound: {U32.is_le(share, 10000) == ok : Bool},
  tail_proof: ({U32.is_le((acc + share : U32), 10000) == True{} : Bool} ->
    {Msg.payees_go(payees, (acc + share : U32), True{}, True{}) ==
      bounded_prefix(payees, widen((acc + share : U32))) : Bool})) ->
  {Msg.payees_go(payees, (acc + share : U32), True{}, (True{} && (ok && U32.is_le((acc + share : U32), 10000)))) ==
    prefix_share(widen(acc), share, ok, total => bounded_prefix(payees, total)) : Bool}:
  match ok:
    case False{}: false_stays_false(payees, (acc + share : U32), True{})
    case True{}:
      +sum = (acc + share : U32)
      %Equal.sym(Result<&2, &2, U64.AmountError, U64.U64>, U64.add(widen(acc), widen(share)), Done{widen(sum)},
        widened_add_exact(acc, share, acc_bound, share_bound)) :
        {Msg.payees_go(payees, sum, True{}, U32.is_le(sum, 10000)) == prefix_added(_, total => bounded_prefix(payees, total)) : Bool}
      compare_candidate(U32.is_le(sum, 10000), payees, sum, {==}, tail_proof)

def fold_matches_sum(+payees: +List<Msg.KeyedPayee>, +acc: U32,
  bounded: {U32.is_le(acc, 10000) == True{} : Bool}) ->
  {Msg.payees_go(payees, acc, True{}, True{}) == bounded_prefix(payees, widen(acc)) : Bool}:
  match payees:
    case Nil{}: {==}
    case Msg.KeyedPayee{_, +share} <> +tail:
      compare_share(U32.is_le(share, 10000), tail, acc, share, bounded, {==},
        next_bound => fold_matches_sum(tail, (acc + share : U32), next_bound))

def payee_sum_iff(+payees: +List<Msg.KeyedPayee>) ->
  {Msg.payees_total_share_ok(payees) == mathematical_sum(payees) : Bool}:
  match payees:
    case Nil{}: {==}
    case Msg.KeyedPayee{_, +share} <> +tail:
      compare_share(U32.is_le(share, 10000), tail, 0, share, {==}, {==},
        next_bound => fold_matches_sum(tail, (0 + share : U32), next_bound))

def payee_sound(+payees: +List<Msg.KeyedPayee>, accepted: {Msg.payees_total_share_ok(payees) == True{} : Bool}) ->
  {mathematical_sum(payees) == True{} : Bool}:
  Equal.trans(Bool, mathematical_sum(payees), Msg.payees_total_share_ok(payees), True{},
    Equal.sym(Bool, Msg.payees_total_share_ok(payees), mathematical_sum(payees), payee_sum_iff(payees)), accepted)

def payee_complete(+payees: +List<Msg.KeyedPayee>, exact: {mathematical_sum(payees) == True{} : Bool}) ->
  {Msg.payees_total_share_ok(payees) == True{} : Bool}:
  Equal.trans(Bool, Msg.payees_total_share_ok(payees), mathematical_sum(payees), True{}, payee_sum_iff(payees), exact)
