import Base
import ../primitives/u64.bend as U64
import ./header_chain.bend as Chain
import ./spv.bend as Spv

# Mainnet GetNextWorkRequired, GetNextEDAWorkRequired and GetNextCashWorkRequired
# from Bitcoin SV Node src/pow.cpp, with mainnet constants from src/chainparams.cpp.
# State is authenticated history: start at genesis, or resume from a state that
# the caller retained from successful verification on the same branch.

type Sample is Data:
  Sample{time: U32, bits: U32, work: Chain.U256}

type State is Data:
  State{tip: Chain.ChainTip, epoch_time: U32, history: +List<Sample>}

type DifficultyError is Data:
  InvalidDifficulty{}
  MissingHistory{}
  InvalidChain{error: Chain.HeaderChainError}

def genesis() -> State:
  State{Chain.genesis_tip(), 1231006505, [Sample{1231006505, 486604799, Chain.genesis_work()}]}

def pow_limit() -> Chain.U256:
  Chain.U256{U64.U64{4294967295, 4294967295}, U64.U64{4294967295, 4294967295}, U64.U64{4294967295, 4294967295}, U64.U64{4294967295, 0}}

def compact_finish(exponent: U32, mantissa: U32, negative_bit: Bool) -> U32:
  match negative_bit:
    case True{}:
      (((exponent + 1) * 16777216) + (mantissa / 256) : U32)
    case False{}:
      ((exponent * 16777216) + mantissa : U32)

def compact_mantissa(exponent: U32, +mantissa: U32) -> U32:
  compact_finish(exponent, mantissa, U32.is_le(8388608, mantissa))

def compact_prefix(exponent: U32, bytes: +List<U32>) -> U32:
  match bytes:
    case a <> b <> c <> _:
      compact_mantissa(exponent, ((a * 65536) + (b * 256) + c : U32))
    case [a, b]:
      compact_mantissa(exponent, ((a * 65536) + (b * 256) : U32))
    case [a]:
      compact_mantissa(exponent, (a * 65536 : U32))
    case Nil{}:
      0

def leading_zero(bytes: +List<U32>) -> Bool:
  match bytes:
    case b <> _:
      U32.is_eq(b, 0)
    case Nil{}:
      False{}

def compact_skip.go(bytes: +List<U32>, exponent: U32, zero: Bool) -> U32:
  match bytes:
    case Nil{}:
      0
    case b <> +rest:
      match zero:
        case True{}:
          compact_skip.go(rest, (exponent - 1 : U32), leading_zero(rest))
        case False{}:
          compact_prefix(exponent, b <> rest)

def compact_skip(exponent: U32, +bytes: +List<U32>) -> U32:
  compact_skip.go(bytes, exponent, leading_zero(bytes))

def compact_capped(+target: Chain.U256, above_limit: Bool) -> U32:
  match above_limit:
    case True{}:
      486604799
    case False{}:
      compact_skip(32, Chain.u256_to_be_bytes(target))

def compact_target(+target: Chain.U256) -> U32:
  compact_capped(target, Chain.gt_u256(target, pow_limit()))

# Small-factor arithmetic. These divisors are at most 1,209,600, so each
# remainder extended with one byte fits in a U32.
def divide_bytes(bytes: +List<U32>, +den: U32, remainder: U32) -> +List<U32>:
  match bytes:
    case Nil{}:
      []
    case byte <> rest:
      +value = ((remainder * 256) + byte : U32)
      (value / den : U32) <> divide_bytes(rest, den, (value % den : U32))

def add_factor(+x: Chain.U256, +acc: Chain.U256, odd: Bool) -> Chain.U256:
  match odd:
    case False{}:
      acc
    case True{}:
      Chain.fst_u256(Chain.add_u256_with_flags(acc, x))

def multiply_small.go(steps: Nat, +x: Chain.U256, +factor: U32, acc: Chain.U256, zero: Bool) -> Chain.U256:
  match steps:
    case 0n:
      acc
    case 1n+k:
      match zero:
        case True{}:
          acc
        case False{}:
          sum = add_factor(x, acc, U32.is_eq(U32.and(factor, 1), 1))
          +half = (factor / 2 : U32)
          multiply_small.go(k, Chain.fst_u256(Chain.shl1_u256(x, 0)), half, sum, U32.is_eq(half, 0))

def multiply_small(x: Chain.U256, +factor: U32, acc: Chain.U256) -> Chain.U256:
  multiply_small.go(32n, x, factor, acc, U32.is_eq(factor, 0))

def scale(x: Chain.U256, factor: U32, den: U32) -> Maybe<Chain.U256>:
  product = multiply_small(x, factor, Chain.u256_zero())
  Chain.u256_from_be_bytes(divide_bytes(Chain.u256_to_be_bytes(product), den, 0))

def clamp_max(+span: U32, +upper: U32, too_high: Bool) -> U32:
  match too_high:
    case True{}:
      upper
    case False{}:
      span

def clamp_min(+span: U32, lower: U32, +upper: U32, too_low: Bool) -> U32:
  match too_low:
    case True{}:
      lower
    case False{}:
      clamp_max(span, upper, U32.is_lt(upper, span))

def elapsed(+last: U32, +first: U32, +lower: U32, upper: U32, backwards: Bool) -> U32:
  match backwards:
    case True{}:
      lower
    case False{}:
      +span = (last - first : U32)
      clamp_min(span, lower, upper, U32.is_lt(span, lower))

def clamped_elapsed(+last: U32, +first: U32, lower: U32, upper: U32) -> U32:
  elapsed(last, first, lower, upper, U32.is_lt(last, first))

def retarget_finish(scaled: Maybe<Chain.U256>) -> Maybe<U32>:
  match scaled:
    case None{}:
      None{}
    case Some{target}:
      Some{compact_target(target)}

def retarget_scale(span: U32, previous: Maybe<Chain.U256>) -> Maybe<U32>:
  match previous:
    case None{}:
      None{}
    case Some{target}:
      retarget_finish(scale(target, span, 1209600))

def retarget(span: U32, target: Maybe<+List<U32>>) -> Maybe<U32>:
  match target:
    case None{}:
      None{}
    case Some{bytes}:
      retarget_scale(span, Chain.u256_from_le_bytes(bytes))

def before_first(time: U32, times: +List<U32>) -> Bool:
  match times:
    case Nil{}:
      True{}
    case first <> _:
      U32.is_lt(time, first)

def insert_time.go(times: +List<U32>, +time: U32, before: Bool) -> +List<U32>:
  match times:
    case Nil{}:
      [time]
    case first <> +rest:
      match before:
        case True{}:
          time <> first <> rest
        case False{}:
          first <> insert_time.go(rest, time, before_first(time, rest))

def insert_time(+time: U32, +times: +List<U32>) -> +List<U32>:
  insert_time.go(times, time, before_first(time, times))

def sorted_times(n: Nat, samples: +List<Sample>, sorted: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      sorted
    case 1n+k:
      match samples:
        case Nil{}:
          sorted
        case Sample{time, _, _} <> rest:
          sorted_times(k, rest, insert_time(time, sorted))

def median_time.pick(times: +List<U32>) -> Maybe<U32>:
  match times:
    case time <> _:
      Some{time}
    case _:
      None{}

def median_time(samples: +List<Sample>) -> Maybe<U32>:
  median_time.pick(List.drop(&2, U32, sorted_times(11n, samples, []), 5n))

def eda_increase(target: Maybe<Chain.U256>) -> Maybe<U32>:
  match target:
    case None{}:
      None{}
    case Some{+value}:
      quarter = Chain.div_u256(value, Chain.U256{U64.U64{4, 0}, Chain.u64_zero(), Chain.u64_zero(), Chain.u64_zero()})
      Some{compact_target(Chain.fst_u256(Chain.add_u256_with_flags(value, quarter)))}

def eda_target(target: Maybe<+List<U32>>) -> Maybe<U32>:
  match target:
    case None{}:
      None{}
    case Some{bytes}:
      eda_increase(Chain.u256_from_le_bytes(bytes))

def eda_elapsed(bits: U32, slow: Bool) -> Maybe<U32>:
  match slow:
    case True{}:
      eda_target(Spv.compact_target(bits))
    case False{}:
      Some{bits}

def eda_compare(bits: U32, last: Maybe<U32>, first: Maybe<U32>) -> Maybe<U32>:
  match last first:
    case Some{+a} Some{+b}:
      eda_elapsed(bits, U32.is_le(b, a) && U32.is_le(43200, (a - b : U32)))
    case _ _:
      None{}

def eda(+bits: U32, +history: +List<Sample>, at_limit: Bool) -> Maybe<U32>:
  match at_limit:
    case True{}:
      Some{bits}
    case False{}:
      eda_compare(bits, median_time(history), median_time(List.drop(&2, Sample, history, 6n)))

# SV Node's suitable-block sorting network compares strictly. Its swaps choose
# the work sample as well as the timestamp, including ties.
def sample_time(s: Sample) -> U32:
  match s:
    case Sample{time, _, _}:
      time

def median_ab_c(+b: Sample, +c: Sample, swap: Bool) -> Sample:
  match swap:
    case True{}:
      c
    case False{}:
      b

def median_after_ab(+b: Sample, +c: Sample) -> Sample:
  median_ab_c(b, c, U32.is_lt(sample_time(c), sample_time(b)))

def median_ab(+a: Sample, +b: Sample, c: Sample, swap: Bool) -> Sample:
  match swap:
    case True{}:
      median_after_ab(a, c)
    case False{}:
      median_after_ab(b, c)

def median_after_ac(+a: Sample, +b: Sample, c: Sample) -> Sample:
  median_ab(a, b, c, U32.is_lt(sample_time(b), sample_time(a)))

def median_ac(+a: Sample, b: Sample, +c: Sample, swap: Bool) -> Sample:
  match swap:
    case True{}:
      median_after_ac(c, b, a)
    case False{}:
      median_after_ac(a, b, c)

def suitable(samples: +List<Sample>) -> Maybe<Sample>:
  match samples:
    case +c <> b <> +a <> _:
      Some{median_ac(a, b, c, U32.is_lt(sample_time(c), sample_time(a)))}
    case _:
      None{}

def cash_target(+work: Chain.U256, nonzero: Bool) -> Maybe<U32>:
  match nonzero:
    case False{}:
      None{}
    case True{}:
      negative = Chain.fst_u256(Chain.sub_u256_with_flags(Chain.u256_zero(), work))
      Some{compact_target(Chain.div_u256(negative, work))}

def cash_scale.result(scaled: Maybe<Chain.U256>) -> Maybe<U32>:
  match scaled:
    case None{}:
      None{}
    case Some{+work}:
      cash_target(work, Chain.is_nonzero_u256(work))

def cash_scale(span: U32, diff: Result<&2, &2, Chain.HeaderChainError, Chain.U256>) -> Maybe<U32>:
  match diff:
    case Fail{_}:
      None{}
    case Done{work}:
      cash_scale.result(scale(work, 600, span))

def cash_work(last: Maybe<Sample>, first: Maybe<Sample>) -> Maybe<U32>:
  match last first:
    case Some{Sample{a, _, high}} Some{Sample{b, _, low}}:
      cash_scale(clamped_elapsed(a, b, 43200, 172800), Chain.sub_u256(high, low))
    case _ _:
      None{}

def cash_difficulty(+history: +List<Sample>) -> Maybe<U32>:
  cash_work(suitable(history), suitable(List.drop(&2, Sample, history, 144n)))

def legacy_difficulty(epoch_time: U32, +history: +List<Sample>, boundary: Bool) -> Maybe<U32>:
  match history:
    case Nil{}:
      None{}
    case Sample{time, +bits, work} <> tail:
      match boundary:
        case True{}:
          retarget(clamped_elapsed(time, epoch_time, 302400, 4838400), Spv.compact_target(bits))
        case False{}:
          eda(bits, Sample{time, bits, work} <> tail, U32.is_eq(bits, 486604799))

def legacy_boundary(height: U64.U64) -> Bool:
  match height:
    case U64.U64{lo, hi}:
      U32.is_eq(hi, 0) && U32.is_eq((lo % 2016 : U32), 2015)

def next_bits_for(height: U64.U64, epoch_time: U32, history: +List<Sample>, cash: Bool) -> Maybe<U32>:
  match cash:
    case True{}:
      cash_difficulty(history)
    case False{}:
      legacy_difficulty(epoch_time, history, legacy_boundary(height))

def next_bits(state: State) -> Maybe<U32>:
  match state:
    case State{Chain.ChainTip{+height, _, _}, epoch_time, history}:
      cash = Chain.cmp_is_ge(U64.cmp_u64(height, U64.U64{504031, 0}))
      next_bits_for(height, epoch_time, history, cash)

def next_epoch_time(time: U32, prior: U32, boundary: Bool) -> U32:
  match boundary:
    case True{}:
      time
    case False{}:
      prior

def extend_result(epoch_time: U32, history: +List<Sample>, time: U32, bits: U32, step: Result<&2, &2, Chain.HeaderChainError, Chain.StepOk>) -> Result<&2, &2, DifficultyError, State>:
  match step:
    case Fail{error}:
      Fail{InvalidChain{error}}
    case Done{Chain.StepOk{Chain.ChainTip{height, id, +work}, _}}:
      Done{State{Chain.ChainTip{height, id, work}, epoch_time, Sample{time, bits, work} <> history}}

def extend_expected(matches: Bool, state: State, header: Spv.BlockHeader) -> Result<&2, &2, DifficultyError, State>:
  match matches:
    case False{}:
      Fail{InvalidDifficulty{}}
    case True{}:
      match state header:
        case State{Chain.ChainTip{+height, id, work}, epoch_time, history} Spv.BlockHeader{version, prev, root, +time, +bits, nonce}:
          new_epoch = next_epoch_time(time, epoch_time, legacy_boundary(height))
          step = Chain.extend_step_trusted(Chain.ChainTip{height, id, work}, Spv.BlockHeader{version, prev, root, time, bits, nonce})
          extend_result(new_epoch, history, time, bits, step)

def extend_header(expected: Maybe<U32>, state: State, header: Spv.BlockHeader) -> Result<&2, &2, DifficultyError, State>:
  match expected:
    case None{}:
      Fail{MissingHistory{}}
    case Some{want}:
      match header:
        case Spv.BlockHeader{version, prev, root, time, +bits, nonce}:
          extend_expected(U32.is_eq(bits, want), state, Spv.BlockHeader{version, prev, root, time, bits, nonce})

def extend_raw(+state: State, parsed: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>) -> Result<&2, &2, DifficultyError, State>:
  match parsed:
    case Fail{error}:
      Fail{InvalidChain{Chain.SpvError{error}}}
    case Done{header}:
      extend_header(next_bits(state), state, header)

def trim_history(current: Result<&2, &2, DifficultyError, State>) -> Result<&2, &2, DifficultyError, State>:
  match current:
    case Fail{error}:
      Fail{error}
    case Done{State{tip, epoch, history}}:
      Done{State{tip, epoch, List.take(&2, Sample, history, 147n)}}

def extend_remaining(headers: +List<+List<U32>>, current: Result<&2, &2, DifficultyError, State>) -> Result<&2, &2, DifficultyError, State>:
  match headers:
    case Nil{}:
      trim_history(current)
    case header <> rest:
      match current:
        case Fail{error}:
          Fail{error}
        case Done{state}:
          extend_remaining(rest, extend_raw(state, Spv.parse_header(header)))

def extend_batch(state: State, headers: +List<+List<U32>>) -> Result<&2, &2, DifficultyError, State>:
  match headers:
    case Nil{}:
      Fail{InvalidChain{Chain.EmptyHeaders{}}}
    case _:
      extend_remaining(headers, Done{state})
