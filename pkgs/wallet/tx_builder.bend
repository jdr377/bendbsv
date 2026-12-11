import Base
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ../transactions/outpoint.bend as Outpoint
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/ef_bytes.bend as EfBytes
import ./coin_select_v1.bend as Candidates
import ./coin_random.bend as Coins

# BRC-221 R13 funding and change. Each source carries the locking script and
# the final unlocking size supplied by its signer. The drafts leave scriptSig
# empty. The fee quote uses the signed raw size, with CompactSize prefixes.
type FundingInput is Data:
  FundingInput{candidate: Candidates.Candidate, locking_script: +List<U32>, unlocking_size: U32, sequence: U32}

type Recipient is Data:
  Recipient{amount: U64.U64, locking_script: +List<U32>}

type BuildPolicy is Data:
  BuildPolicy{version: U32, locktime: U32, sat_per_kb: U32, dust_floor: U64.U64, change_script: Maybe<&2, +List<U32>>, max_attempts: Nat}

type BuildError is Data:
  InvalidRecipient{}
  InvalidSource{}
  InvalidChange{}
  AmountOutOfRange{}
  SizeLimit{}
  SelectionFailed{error: Coins.SelectionError}
  FundingLimit{}
  InvalidDistribution{}
  UnfundedDistribution{}

type Draft is Data:
  Draft{raw: TxBytes.TransactionBytes, extended: EfBytes.ExtendedTransactionBytes, input_total: U64.U64, output_total: U64.U64, fee: U64.U64, signed_size: U32, change: U64.U64}

type OutputPlan is Data:
  OutputPlan{outputs: +List<TxBytes.TxOutBytes>, total: U64.U64, count: U32, bytes: U64.U64}

type InputPlan is Data:
  InputPlan{inputs: +List<EfBytes.EfInputBytes>, count: U32, bytes: U64.U64}

type FundingStep is Data:
  Funded{draft: Draft}
  Retry{target: U64.U64}

def zero() -> U64.U64:
  U64.U64{0, 0}

def word(n: U32) -> U64.U64:
  U64.U64{n, 0}

# Two U32 factors have a product below 2^64. At each step the partial
# product is a subset of that sum, and the shifted factor fits two limbs.
def add_bits(pair: U64.U64 & Bool) -> U64.U64:
  match pair:
    case (v, _):
      v

def add_exact(a: U64.U64, b: U64.U64) -> U64.U64:
  add_bits(U64.add_with_flags(a, b))

def mul32.step(bit: Bool, +scale: U64.U64, acc: U64.U64) -> U64.U64:
  match bit:
    case True{}:
      add_exact(acc, scale)
    case False{}:
      acc

def mul32.go(bits: Nat, +factor: U32, +scale: U64.U64, acc: U64.U64) -> U64.U64:
  match bits:
    case 0n:
      acc
    case 1n+rest:
      mul32.go(rest, U32.shrn(factor, 1n), add_exact(scale, scale), mul32.step(U32.is_eq(U32.and(factor, 1), 1), scale, acc))

def mul32(size: U32, rate: U32) -> U64.U64:
  mul32.go(32n, rate, word(size), zero())

# Long division in base 2^16. Each intermediate is at most 1000*65536-1.
def divided_ceil(lo: U32, hi: U32, round_up: Bool) -> U64.U64:
  add_exact(U64.U64{lo, hi}, word(U64.carry_bit(round_up)))

def ceil_div_1000(n: U64.U64) -> U64.U64:
  match n:
    case U64.U64{+lo, +hi}:
      +a = U32.shrn(hi, 16n)
      +b = (U32.mod(a, 1000) * 65536 + U32.and(hi, 65535) : U32)
      +c = (U32.mod(b, 1000) * 65536 + U32.shrn(lo, 16n) : U32)
      +d = (U32.mod(c, 1000) * 65536 + U32.and(lo, 65535) : U32)
      divided_ceil((U32.div(c, 1000) * 65536 + U32.div(d, 1000) : U32),
        (U32.div(a, 1000) * 65536 + U32.div(b, 1000) : U32), U32.is_ne(U32.mod(d, 1000), 0))

def minimum_fee(signed_size: U32, sat_per_kb: U32) -> U64.U64:
  ceil_div_1000(mul32(signed_size, sat_per_kb))

def compact_width(+n: U32) -> U32:
  (1 + 2 * U64.carry_bit(U32.is_gt(n, 252)) + 2 * U64.carry_bit(U32.is_gt(n, 65535)) : U32)

def script_count(+script: +List<U32>, +n: U32, room: Bool) -> Result<&2, &2, BuildError, U32>:
  match script:
    case Nil{}:
      Done{n}
    case Con{_, rest}:
      match room:
        case False{}:
          Fail{SizeLimit{}}
        case True{}:
          script_count(rest, U32.add(n, 1), U32.is_lt(n, 4294967294))

def field_width(fixed: U32, +script_size: U32) -> U64.U64:
  add_exact(word(fixed), add_exact(word(compact_width(script_size)), word(script_size)))

def size.add_result(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, BuildError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{SizeLimit{}}
    case Done{v}:
      Done{v}

def size.add(a: U64.U64, b: U64.U64) -> Result<&2, &2, BuildError, U64.U64>:
  size.add_result(U64.add(a, b))

def ensure(ok: Bool, e: BuildError) -> Result<&2, &2, BuildError, Unit>:
  match ok:
    case False{}:
      Fail{e}
    case True{}:
      Done{Unit{}}

def amount.check(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, BuildError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{AmountOutOfRange{}}
    case Done{+v}:
      do Result<&2, &2, BuildError, U64.U64>:
        _ : Unit <- ensure(TxBytes.money_in_range(v), AmountOutOfRange{})
        return v

def amount_add(a: U64.U64, b: U64.U64) -> Result<&2, &2, BuildError, U64.U64>:
  amount.check(U64.add(a, b))

def output_append(+r: Recipient, acc: OutputPlan) -> Result<&2, &2, BuildError, OutputPlan>:
  match r:
    case Recipient{amount, script}:
      match acc:
        case OutputPlan{outputs, total, +count, bytes}:
          do Result<&2, &2, BuildError, OutputPlan>:
            _ : Unit <- ensure(Validated.bytes_ok(script), InvalidRecipient{})
            _ : Unit <- ensure(U32.is_ne(count, 4294967295), SizeLimit{})
            value : U64.U64 <- amount_add(total, amount)
            n : U32 <- script_count(script, 0, True{})
            width : U64.U64 <- size.add(bytes, field_width(8, n))
            return OutputPlan{Con{TxBytes.TxOutBytes{U64.to_le_bytes(amount), script}, outputs}, value, U32.add(count, 1), width}

def output_plan.go(+recipients: +List<Recipient>, r: Result<&2, &2, BuildError, OutputPlan>) -> Result<&2, &2, BuildError, OutputPlan>:
  match recipients:
    case Nil{}:
      r
    case Con{h, rest}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{acc}:
          output_plan.go(rest, output_append(h, acc))

def output_plan(+recipients: +List<Recipient>) -> Result<&2, &2, BuildError, OutputPlan>:
  match recipients:
    case Nil{}:
      Fail{InvalidRecipient{}}
    case Con{_, _}:
      output_plan.go(recipients, Done{OutputPlan{Nil{}, zero(), 0, zero()}})

def funding_candidates(+sources: +List<FundingInput>) -> +List<Candidates.Candidate>:
  match sources:
    case Nil{}:
      Nil{}
    case Con{FundingInput{candidate, _, _, _}, rest}:
      Con{candidate, funding_candidates(rest)}

def valid_sources(+sources: +List<FundingInput>) -> Bool:
  match sources:
    case Nil{}:
      True{}
    case Con{FundingInput{Candidates.Cand{txid, vout, amount, _}, script, _, _}, rest}:
      Validated.bytes_ok(script) && TxBytes.money_in_range(amount) &&
        Bool.not(TxBytes.is_null_outpoint(Outpoint.Outpoint{txid, vout})) && valid_sources(rest)

def source_match.pick(eq: Bool, source: FundingInput) -> Maybe<FundingInput>:
  match eq:
    case True{}:
      Some{source}
    case False{}:
      None{}

def source_match(+source: FundingInput, +id: +List<U32>) -> Maybe<FundingInput>:
  match source:
    case FundingInput{candidate, _, _, _}:
      source_match.pick(Candidates.bytes_eq(Candidates.candidate_ser(candidate), id), source)

def source_for(+sources: +List<FundingInput>, +id: +List<U32>, r: Maybe<FundingInput>) -> Result<&2, &2, BuildError, FundingInput>:
  match sources:
    case Nil{}:
      match r:
        case None{}:
          Fail{InvalidSource{}}
        case Some{source}:
          Done{source}
    case Con{h, rest}:
      match r:
        case Some{source}:
          Done{source}
        case None{}:
          source_for(rest, id, source_match(h, id))

def input_add(source: FundingInput, acc: InputPlan) -> Result<&2, &2, BuildError, InputPlan>:
  match source:
    case FundingInput{Candidates.Cand{txid, vout, sats, _}, script, n, seq}:
      match acc:
        case InputPlan{inputs, +count, bytes}:
          do Result<&2, &2, BuildError, InputPlan>:
            _ : Unit <- ensure(U32.is_ne(count, 4294967295), SizeLimit{})
            width : U64.U64 <- size.add(bytes, field_width(40, n))
            return InputPlan{Con{EfBytes.EfInputBytes{Outpoint.Outpoint{txid, vout}, Nil{}, seq, U64.to_le_bytes(sats), script}, inputs}, U32.add(count, 1), width}

def input_step(+sources: +List<FundingInput>, candidate: Candidates.Candidate, acc: InputPlan) -> Result<&2, &2, BuildError, InputPlan>:
  do Result<&2, &2, BuildError, InputPlan>:
    source : FundingInput <- source_for(sources, Candidates.candidate_ser(candidate), None{})
    new_plan : InputPlan <- input_add(source, acc)
    return new_plan

def input_plan.go(+selected: +List<Candidates.Candidate>, +sources: +List<FundingInput>, r: Result<&2, &2, BuildError, InputPlan>) -> Result<&2, &2, BuildError, InputPlan>:
  match selected:
    case Nil{}:
      r
    case Con{h, t}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{acc}:
          input_plan.go(t, sources, input_step(sources, h, acc))

def signed_size.check(lo: U32, fits: Bool) -> Result<&2, &2, BuildError, U32>:
  match fits:
    case True{}:
      Done{lo}
    case False{}:
      Fail{SizeLimit{}}

def signed_size.narrow(n: U64.U64) -> Result<&2, &2, BuildError, U32>:
  match n:
    case U64.U64{lo, hi}:
      signed_size.check(lo, U32.is_eq(hi, 0))

def signed_size(+i: InputPlan, +o: OutputPlan) -> Result<&2, &2, BuildError, U32>:
  match i:
    case InputPlan{_, ni, ib}:
      match o:
        case OutputPlan{_, _, no, ob}:
          do Result<&2, &2, BuildError, U32>:
            body : U64.U64 <- size.add(ib, ob)
            full : U64.U64 <- size.add(body, word((8 + compact_width(ni) + compact_width(no) : U32)))
            n : U32 <- signed_size.narrow(full)
            return n

def draft.ef(version: U32, locktime: U32, inputs: +List<EfBytes.EfInputBytes>, outputs: +List<TxBytes.TxOutBytes>) -> EfBytes.ExtendedTransactionBytes:
  EfBytes.ExtendedTransactionBytes{version, List.reverse(&2, EfBytes.EfInputBytes, inputs), List.reverse(&2, TxBytes.TxOutBytes, outputs), locktime}

def draft.result(+ef: EfBytes.ExtendedTransactionBytes, total: U64.U64, output_total: U64.U64, fee: U64.U64, size: U32, change: U64.U64) -> Draft:
  Draft{EfBytes.to_raw(ef), ef, total, output_total, fee, size, change}

def make_draft_value(i: InputPlan, o: OutputPlan, policy: BuildPolicy, total: U64.U64, fee: U64.U64, size: U32, change: U64.U64) -> Draft:
  match i:
    case InputPlan{inputs, _, _}:
      match o:
        case OutputPlan{outputs, out_total, _, _}:
          match policy:
            case BuildPolicy{version, locktime, _, _, _, _}:
              draft.result(draft.ef(version, locktime, inputs, outputs), total, out_total, fee, size, change)

def make_draft(i: InputPlan, o: OutputPlan, policy: BuildPolicy, total: U64.U64, fee: U64.U64, size: U32, change: U64.U64) -> FundingStep:
  Funded{make_draft_value(i, o, policy, total, fee, size, change)}

def change.threshold(ok: Bool, i: InputPlan, o: OutputPlan, p: BuildPolicy, total: U64.U64, script: +List<U32>, size: U32, fee: U64.U64, fallback: FundingStep, +change: U64.U64) -> Result<&2, &2, BuildError, FundingStep>:
  match ok:
    case False{}:
      Done{fallback}
    case True{}:
      do Result<&2, &2, BuildError, FundingStep>:
        with_change : OutputPlan <- output_append(Recipient{change, script}, o)
        return make_draft(i, with_change, p, total, fee, size, change)

def change.apply(+i: InputPlan, +o: OutputPlan, +p: BuildPolicy, +total: U64.U64, +script: +List<U32>, +size: U32, +fee: U64.U64, +fallback: FundingStep, r: Result<&2, &2, U64.AmountError, U64.U64>, +dust: U64.U64) -> Result<&2, &2, BuildError, FundingStep>:
  match r:
    case Fail{_}:
      Done{fallback}
    case Done{+change}:
      change.threshold(Candidates.cmp_is_le(U64.cmp_u64(dust, change)) && Bool.not(U64.is_zero(change)), i, o, p, total, script, size, fee, fallback, change)

def change.size(+i: InputPlan, +o: OutputPlan, +p: BuildPolicy, +total: U64.U64, +surplus: U64.U64, +script: +List<U32>, +rate: U32, +dust: U64.U64, +fallback: FundingStep) -> Result<&2, &2, BuildError, FundingStep>:
  do Result<&2, &2, BuildError, FundingStep>:
    sized : OutputPlan <- output_append(Recipient{zero(), script}, o)
    +n : U32 <- signed_size(i, sized)
    +fee : U64.U64 = minimum_fee(n, rate)
    decision : FundingStep <- change.apply(i, o, p, total, script, n, fee, fallback, U64.sub(surplus, fee), dust)
    return decision

def change.quote_script(script: Maybe<&2, +List<U32>>, i: InputPlan, o: OutputPlan, p: BuildPolicy, total: U64.U64, surplus: U64.U64, rate: U32, dust: U64.U64, fallback: FundingStep) -> Result<&2, &2, BuildError, FundingStep>:
  match script:
    case None{}:
      Done{fallback}
    case Some{bytes}:
      change.size(i, o, p, total, surplus, bytes, rate, dust, fallback)

def change.quote(+i: InputPlan, +o: OutputPlan, +p: BuildPolicy, +total: U64.U64, +surplus: U64.U64, size: U32) -> Result<&2, &2, BuildError, FundingStep>:
  match p:
    case BuildPolicy{_, _, rate, dust, script, _}:
      +fallback = make_draft(i, o, p, total, surplus, size, zero())
      change.quote_script(script, i, o, p, total, surplus, rate, dust, fallback)

def quote.covered(ok: Bool, i: InputPlan, o: OutputPlan, p: BuildPolicy, total: U64.U64, surplus: U64.U64, size: U32, target: U64.U64) -> Result<&2, &2, BuildError, FundingStep>:
  match ok:
    case False{}:
      Done{Retry{target}}
    case True{}:
      change.quote(i, o, p, total, surplus, size)

def quote.no_change(+i: InputPlan, +o: OutputPlan, +p: BuildPolicy, +total: U64.U64) -> Result<&2, &2, BuildError, FundingStep>:
  match o:
    case OutputPlan{_, out_total, _, _}:
      match p:
        case BuildPolicy{_, _, rate, _, _, _}:
          do Result<&2, &2, BuildError, FundingStep>:
            _ : Unit <- ensure(TxBytes.money_in_range(total), AmountOutOfRange{})
            surplus : U64.U64 <- amount.check(U64.sub(total, out_total))
            +size : U32 <- signed_size(i, o)
            +need : U64.U64 <- amount_add(out_total, minimum_fee(size, rate))
            decision : FundingStep <- quote.covered(Candidates.cmp_is_le(U64.cmp_u64(need, total)), i, o, p, total, surplus, size, need)
            return decision

def evaluate(r: Result<&2, &2, Coins.SelectionError, Coins.Selection>, +sources: +List<FundingInput>, o: OutputPlan, policy: BuildPolicy) -> Result<&2, &2, BuildError, FundingStep>:
  match r:
    case Fail{e}:
      Fail{SelectionFailed{e}}
    case Done{+selection}:
      match selection:
        case Coins.Selection{_, total}:
          do Result<&2, &2, BuildError, FundingStep>:
            i : InputPlan <- input_plan.go(Coins.selected_candidates_canonical(selection), sources, Done{InputPlan{Nil{}, 0, zero()}})
            decision : FundingStep <- quote.no_change(i, o, policy, total)
            return decision

# A retry target is strictly larger than the last selected value. This
# bounds retries by the caller budget even if marginal sizes change.
def fund(fuel: Nat, result: Result<&2, &2, BuildError, FundingStep>, +secret: +List<U32>, +candidates: +List<Candidates.Candidate>, +sources: +List<FundingInput>, +out: OutputPlan, +policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  match fuel:
    case 0n:
      match result:
        case Fail{e}:
          Fail{e}
        case Done{Funded{draft}}:
          Done{draft}
        case Done{Retry{_}}:
          Fail{FundingLimit{}}
    case 1n+rest:
      match result:
        case Fail{e}:
          Fail{e}
        case Done{Funded{draft}}:
          Done{draft}
        case Done{Retry{target}}:
          fund(rest, evaluate(Coins.choose(secret, candidates, target), sources, out, policy), secret, candidates, sources, out, policy)

def initial_target(+amount: U64.U64, is_zero: Bool) -> U64.U64:
  match is_zero:
    case True{}:
      word(1)
    case False{}:
      amount

def start(+out: OutputPlan, +policy: BuildPolicy, +secret: +List<U32>, +sources: +List<FundingInput>) -> Result<&2, &2, BuildError, Draft>:
  match out:
    case OutputPlan{_, total, _, _}:
      match policy:
        case BuildPolicy{_, _, _, _, _, budget}:
          fund(budget, Done{Retry{initial_target(total, U64.is_zero(total))}}, secret, funding_candidates(sources), sources, out, policy)

def valid_change(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{script}:
      Validated.bytes_ok(script)

def valid_policy(policy: BuildPolicy) -> Bool:
  match policy:
    case BuildPolicy{_, _, _, dust, change, _}:
      TxBytes.money_in_range(dust) && valid_change(change)

def build(+secret: +List<U32>, +sources: +List<FundingInput>, +recipients: +List<Recipient>, +policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  do Result<&2, &2, BuildError, Draft>:
    _ : Unit <- ensure(valid_sources(sources), InvalidSource{})
    _ : Unit <- ensure(valid_policy(policy), InvalidChange{})
    outputs : OutputPlan <- output_plan(recipients)
    draft : Draft <- start(outputs, policy, secret, sources)
    return draft

# Wallet distribution spends the complete supplied set. Its outputs use the
# signed-size fee quote, with any split remainder paid to the first outputs.
type Distribution is Data:
  Sweep{}
  Split{}
  Consolidate{}

type DistributionShare is Data:
  DistributionShare{value: U64.U64, remainder: U32}

# Base 2^16 long division with 1 <= count <= 65535. Each intermediate fits U32.
def distribution_share(total: U64.U64, +count: U32) -> DistributionShare:
  match total:
    case U64.U64{+lo, +hi}:
      +a = U32.shrn(hi, 16n)
      +b = (U32.mod(a, count) * 65536 + U32.and(hi, 65535) : U32)
      +c = (U32.mod(b, count) * 65536 + U32.shrn(lo, 16n) : U32)
      +d = (U32.mod(c, count) * 65536 + U32.and(lo, 65535) : U32)
      DistributionShare{U64.U64{(U32.div(c, count) * 65536 + U32.div(d, count) : U32),
        (U32.div(a, count) * 65536 + U32.div(b, count) : U32)}, U32.mod(d, count)}

def distribution_outputs(rows: +List<Recipient>, +share: U64.U64, +extra: U32) -> +List<Recipient>:
  match rows:
    case Nil{}:
      []
    case Recipient{_, script} <> rest:
      +inc = U64.carry_bit(U32.is_ne(extra, 0))
      Recipient{add_exact(share, word(inc)), script} <> distribution_outputs(rest, share, U32.sub(extra, inc))

def destination_scripts(rows: +List<Recipient>) -> Bool:
  match rows:
    case Nil{}:
      True{}
    case Recipient{_, Nil{}} <> _:
      False{}
    case Recipient{value, _} <> rest:
      U64.is_zero(value) && destination_scripts(rest)

def distribution_shape(sources: +List<FundingInput>, outputs: +List<Recipient>, mode: Distribution) -> Bool:
  match sources outputs mode:
    case Con{_, _} Con{_, Nil{}} Sweep{}:
      True{}
    case Con{_, Nil{}} Con{_, Con{_, _}} Split{}:
      True{}
    case Con{_, Con{_, _}} Con{_, Nil{}} Consolidate{}:
      True{}
    case _ _ _:
      False{}

def distribute.shares(share: DistributionShare, outs: +List<Recipient>, i: InputPlan, policy: BuildPolicy, total: U64.U64, fee: U64.U64, size: U32, dust: U64.U64) -> Result<&2, &2, BuildError, Draft>:
  match share:
    case DistributionShare{+value, remainder}:
      do Result<&2, &2, BuildError, Draft>:
        _ : Unit <- ensure(Bool.not(U64.is_zero(value)) && Candidates.cmp_is_le(U64.cmp_u64(dust, value)), UnfundedDistribution{})
        plan : OutputPlan <- output_plan(distribution_outputs(outs, value, remainder))
        return make_draft_value(i, plan, policy, total, fee, size, zero())

def distribute.net(net: Result<&2, &2, U64.AmountError, U64.U64>, outs: +List<Recipient>, count: U32, i: InputPlan, policy: BuildPolicy, total: U64.U64, fee: U64.U64, size: U32, dust: U64.U64) -> Result<&2, &2, BuildError, Draft>:
  match net:
    case Fail{_}:
      Fail{UnfundedDistribution{}}
    case Done{value}:
      distribute.shares(distribution_share(value, count), outs, i, policy, total, fee, size, dust)

def distribute.quote(+i: InputPlan, +o: OutputPlan, +policy: BuildPolicy, +total: U64.U64, outs: +List<Recipient>) -> Result<&2, &2, BuildError, Draft>:
  match o:
    case OutputPlan{_, _, +count, _}:
      match policy:
        case BuildPolicy{_, _, rate, dust, None{}, _}:
          do Result<&2, &2, BuildError, Draft>:
            _ : Unit <- ensure(U32.is_gt(count, 0) && U32.is_le(count, 65535), SizeLimit{})
            +size : U32 <- signed_size(i, o)
            +fee : U64.U64 = minimum_fee(size, rate)
            draft : Draft <- distribute.net(U64.sub(total, fee), outs, count, i, policy, total, fee, size, dust)
            return draft
        case _:
          Fail{InvalidDistribution{}}

def distribute.build(canonical: Candidates.CanonicalCands, sources: +List<FundingInput>, +outputs: +List<Recipient>, policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  match canonical:
    case Candidates.CanonErr{_}:
      Fail{InvalidSource{}}
    case Candidates.CanonOk{groups, +total}:
      do Result<&2, &2, BuildError, Draft>:
        _ : Unit <- ensure(TxBytes.money_in_range(total), AmountOutOfRange{})
        inputs : InputPlan <- input_plan.go(Coins.selected_candidates_canonical(Coins.Selection{groups, total}), sources, Done{InputPlan{[], 0, zero()}})
        shape : OutputPlan <- output_plan(outputs)
        draft : Draft <- distribute.quote(inputs, shape, policy, total, outputs)
        return draft

def distribute(mode: Distribution, +sources: +List<FundingInput>, +outputs: +List<Recipient>, +policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  do Result<&2, &2, BuildError, Draft>:
    _ : Unit <- ensure(distribution_shape(sources, outputs, mode) && destination_scripts(outputs), InvalidDistribution{})
    _ : Unit <- ensure(valid_sources(sources), InvalidSource{})
    _ : Unit <- ensure(valid_policy(policy), InvalidChange{})
    result : Draft <- distribute.build(Candidates.canonical_candidates(funding_candidates(sources)), sources, outputs, policy)
    return result

# A 25-byte P2PKH script and a signer's 107-byte unlocking estimate.
def fixture_script() -> +List<U32>:
  [118, 169, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 136, 172]

def fixture_source() -> FundingInput:
  FundingInput{Candidates.Cand{Coins.brc221_txid_alpha(), 0, word(10000), [1]}, fixture_script(), 107, 4294967295}

def fixture_build(recipient: U32, attempts: Nat) -> Result<&2, &2, BuildError, Draft>:
  build(Coins.brc221_pub_secret(), [fixture_source()], [Recipient{word(recipient), fixture_script()}],
    BuildPolicy{1, 0, 1000, word(546), Some{fixture_script()}, attempts})

def sufficient.balance(r: Result<&2, &2, U64.AmountError, U64.U64>, inputs: U64.U64) -> Bool:
  match r:
    case Fail{_}:
      False{}
    case Done{total}:
      Candidates.u64_is_eq(total, inputs)

def sufficient(result: Result<&2, &2, BuildError, Draft>, rate: U32) -> Bool:
  match result:
    case Fail{_}:
      False{}
    case Done{Draft{_, _, inputs, outputs, +fee, size, _}}:
      sufficient.balance(U64.add(outputs, fee), inputs) &&
        Candidates.cmp_is_le(U64.cmp_u64(minimum_fee(size, rate), fee))

def funding_amounts(result: Result<&2, &2, BuildError, Draft>) -> Maybe<(U64.U64 & U64.U64 & U64.U64 & U64.U64)>:
  match result:
    case Fail{_}:
      None{}
    case Done{Draft{_, _, inputs, outputs, fee, _, change}}:
      Some{(inputs, outputs, fee, change)}
# Explicit inputs stay in caller order. Only supplemental inputs participate
# in BRC-221 selection. Both paths share the signed-size and change quote.
type RequiredFunding is Data:
  RequiredFunding{inputs: InputPlan, total: U64.U64}

def required_plan(+sources: +List<FundingInput>, acc: InputPlan, total: U64.U64) -> Result<&2, &2, BuildError, RequiredFunding>:
  match sources:
    case Nil{}:
      Done{RequiredFunding{acc, total}}
    case +source <> rest:
      match source:
        case FundingInput{Candidates.Cand{_, _, amount, _}, _, _, _}:
          do Result<&2, &2, BuildError, RequiredFunding>:
            next : InputPlan <- input_add(source, acc)
            value : U64.U64 <- amount_add(total, amount)
            result : RequiredFunding <- required_plan(rest, next, value)
            return result

def required_evaluate(selection: Result<&2, &2, Coins.SelectionError, Coins.Selection>, sources: +List<FundingInput>, fixed: InputPlan, base: U64.U64, outputs: OutputPlan, policy: BuildPolicy) -> Result<&2, &2, BuildError, FundingStep>:
  match selection:
    case Fail{error}:
      Fail{SelectionFailed{error}}
    case Done{+chosen}:
      match chosen:
        case Coins.Selection{_, value}:
          do Result<&2, &2, BuildError, FundingStep>:
            total : U64.U64 <- amount_add(base, value)
            plan : InputPlan <- input_plan.go(Coins.selected_candidates_canonical(chosen), sources, Done{fixed})
            decision : FundingStep <- quote.no_change(plan, outputs, policy, total)
            return decision

def required_next(need: Result<&2, &2, U64.AmountError, U64.U64>, secret: +List<U32>, candidates: +List<Candidates.Candidate>, sources: +List<FundingInput>, fixed: InputPlan, base: U64.U64, outputs: OutputPlan, policy: BuildPolicy) -> Result<&2, &2, BuildError, FundingStep>:
  match need:
    case Fail{_}:
      Fail{FundingLimit{}}
    case Done{value}:
      required_evaluate(Coins.choose(secret, candidates, value), sources, fixed, base, outputs, policy)

def required_fund(budget: Nat, result: Result<&2, &2, BuildError, FundingStep>, +secret: +List<U32>, +candidates: +List<Candidates.Candidate>, +sources: +List<FundingInput>, +fixed: InputPlan, +base: U64.U64, +outputs: OutputPlan, +policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  match budget result:
    case _ Fail{error}:
      Fail{error}
    case _ Done{Funded{draft}}:
      Done{draft}
    case 0n Done{Retry{_}}:
      Fail{FundingLimit{}}
    case 1n+rest Done{Retry{target}}:
      next = required_next(U64.sub(target, base), secret, candidates, sources, fixed, base, outputs, policy)
      required_fund(rest, next, secret, candidates, sources, fixed, base, outputs, policy)

def required_covered(covered: Bool, base: U64.U64, plan: InputPlan, outputs: OutputPlan, total: U64.U64, policy: BuildPolicy) -> Result<&2, &2, BuildError, FundingStep>:
  match covered:
    case True{}:
      quote.no_change(plan, outputs, policy, base)
    case False{}:
      Done{Retry{total}}

def required_start(+base: U64.U64, plan: InputPlan, +outputs: OutputPlan, policy: BuildPolicy) -> Result<&2, &2, BuildError, FundingStep>:
  match outputs:
    case OutputPlan{_, +total, _, _}:
      required_covered(Candidates.cmp_is_le(U64.cmp_u64(total, base)), base, plan, outputs, total, policy)

def build_required.fixed(fixed: RequiredFunding, budget: Nat, secret: +List<U32>, +optional: +List<FundingInput>, +outputs: OutputPlan, +policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  match fixed:
    case RequiredFunding{+plan, +base}:
      required_fund(budget, required_start(base, plan, outputs, policy), secret, funding_candidates(optional), optional, plan, base, outputs, policy)

def required_unique(result: Candidates.CanonicalCands) -> Bool:
  match result:
    case Candidates.CanonOk{_, _}:
      True{}
    case Candidates.CanonErr{_}:
      False{}

def build_required(+secret: +List<U32>, +required: +List<FundingInput>, +optional: +List<FundingInput>, +recipients: +List<Recipient>, +policy: BuildPolicy) -> Result<&2, &2, BuildError, Draft>:
  match policy:
    case BuildPolicy{_, _, _, _, _, budget}:
      do Result<&2, &2, BuildError, Draft>:
        +all : +List<FundingInput> = List.append(&2, FundingInput, required, optional)
        _ : Unit <- ensure(valid_sources(all) && required_unique(Candidates.canonical_candidates(funding_candidates(all))), InvalidSource{})
        _ : Unit <- ensure(valid_policy(policy), InvalidChange{})
        outputs : OutputPlan <- output_plan(recipients)
        fixed : RequiredFunding <- required_plan(required, InputPlan{[], 0, zero()}, zero())
        draft : Draft <- build_required.fixed(fixed, budget, secret, optional, outputs, policy)
        return draft
