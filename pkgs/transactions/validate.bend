import Base
import ../primitives/u64.bend as U64
import ./outpoint.bend as Prevout
import ./tx_bytes.bend as TBytes

# ==============================================================================
# Validated spending: outpoints, checked value totals, transaction context
# (bsv-plan-tx-values)
#
# Reference: ReferenceRepos/BRCs/outpoints/0036.md (outpoint identity),
#            ReferenceRepos/ts-stack/packages/sdk/src/transaction/Transaction.ts
#            (requireSatoshiAmount/addSatoshiAmount, getFee,
#            #verifyTransactionInputs, #validateUnminedTransactionStructure,
#            duplicate-outpoint and coinbase-input rejection)
#
# Model:
#   * The caller supplies the transaction in the checked model
#     (TBytes.TransactionBytes) and a source context: the full output arrays
#     of the creating transactions, keyed by source txid (wire/internal byte
#     order, exactly as they appear as prevout txids). Raw inputs carry NO
#     satoshi amount; conservation is only ever proven against the supplied
#     source outputs.
#   * Amounts are exactly-8-byte little-endian lists in the checked model.
#     Sums are two-word U64 values added with carry detection (U64.add_with_flags);
#     an addition that carries rejects as Overflow{}. No amount is ever
#     bridged through unary Nat.
#   * Amounts are nonnegative signed 64-bit values bounded by MAX_MONEY.
#     Both sums also obey the caller's max_total cap. The checked sum's
#     carry check preserves Overflow{} before the monetary cap check.
#   * fee is defined ONLY after nonnegative checked totals are proven: both
#     cap checks and both sum checks pass first, then U64.cmp proves
#     input_total >= output_total, and only then is fee = input - output
#     (U64.sub) computed. Otherwise InsufficientFunds{} is returned and no
#     fee exists.
#   * Coinbase and chain-dependent rules require an explicit mode:
#       SpendMode.Standard{} — every input must spend a supplied source
#         output; coinbase-shaped inputs are rejected as CoinbaseInStandard{}
#         (a zero-txid all-0xFF source may not be smuggled in).
#       SpendMode.Coinbase{} — the transaction must be exactly one input with
#         an all-zero txid and vout 0xFFFFFFFF; input total is defined as
#         zero and fee as zero (a generation transaction pays no fee); value
#         conservation is not enforced; only the output-side caller cap
#         applies.
#     Chain-dependent rules (coinbase maturity height) are NOT enforced: they
#     require a trusted chain context, which this pure validator does not
#     have; the SpendMode parameter is the explicit boundary where one would
#     enter.
#   * Duplicate input spends: the same (txid, vout) prevout consumed twice
#     rejects as DuplicateOutpoint{}.
#   * Error precedence is deterministic:
#       1. Require nonempty inputs and outputs.
#       2. Coinbase-in-standard detection or per-input source resolution
#          (MissingSource / CoinbaseInStandard), resolved in order;
#       3. Source lookup and output-index checks per input, in order.
#       4. Duplicate outpoint detection over the prevout list.
#       5. Checked input and output sums, in that order.
#       6. Conservation and fee.
# ==============================================================================

type SpendMode is Data:
  Standard{}
  Coinbase{}

type SourceOutput is Data:
  SourceOutput{txid: +List<U32>, outputs: +List<TBytes.TxOutBytes>}

type SpendContext is Data:
  SpendContext{input_total: U64.U64, output_total: U64.U64, fee: U64.U64}

type TxValueError is Data:
  EmptyInputs{}
  EmptyOutputs{}
  BadOutpoint{}
  MissingSource{}       # no supplied source for a spent outpoint
  OutOfRangeVout{}      # supplied source exists but vout >= its output count
  DuplicateOutpoint{}   # the same prevout is spent by two inputs
  Overflow{}            # a checked sum carried past 2^64
  PolicyLimit{}         # the caller's max_total cap would be exceeded
  InsufficientFunds{}   # output sum exceeds input sum (conservation fails)
  CoinbaseInStandard{}  # coinbase-shaped input in Standard mode
  BadCoinbaseShape{}    # Coinbase mode requires exactly one coinbase-shaped input
  MalformedAmount{}     # an output satoshi payload was not exactly 8 bytes

# --- byte helpers ---

def bytes_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          bytes_eq(t, t2, acc && U32.is_eq(h, h2))

# A coinbase-shaped prevout: all-zero 32-byte txid and vout 0xFFFFFFFF.
def is_coinbase_prevout(+txid: +List<U32>, vout: U32) -> Bool:
  TBytes.is_null_outpoint(Prevout.Outpoint{txid, vout})

def prevout_is_coinbase(prevout: Prevout.Outpoint) -> Bool:
  match prevout:
    case Prevout.Outpoint{+txid, vout}:
      is_coinbase_prevout(txid, vout)

def outpoints_eq(+a: Prevout.Outpoint, +b: Prevout.Outpoint) -> Bool:
  match a:
    case Prevout.Outpoint{+txid_a, vout_a}:
      match b:
        case Prevout.Outpoint{+txid_b, vout_b}:
          U32.is_eq(vout_a, vout_b) && bytes_eq(txid_a, txid_b, True{})

def input_prevout(i: TBytes.TxInBytes) -> Prevout.Outpoint:
  match i:
    case TBytes.TxInBytes{prevout, script_sig, sequence}:
      prevout

# --- outpoint lookup in the supplied source context ---

def find_source.try_one(+s: SourceOutput, eq: Bool) -> Maybe<SourceOutput>:
  match eq:
    case True{}:
      Some{s}
    case False{}:
      None{}

def find_source.go(+sources: +List<SourceOutput>, +txid: +List<U32>, acc: Maybe<SourceOutput>) -> Maybe<SourceOutput>:
  match sources:
    case Nil{}:
      acc
    case Con{s, rest}:
      match s:
        case SourceOutput{txid2, outputs}:
          match acc:
            case Some{found}:
              Some{found}
            case None{}:
              find_source.go(rest, txid, find_source.try_one(s, bytes_eq(txid, txid2, True{})))

def find_source(+sources: +List<SourceOutput>, +txid: +List<U32>) -> Maybe<SourceOutput>:
  find_source.go(sources, txid, None{})

# Output lookup by vout index. The index walks as a U32 and stops
# exhaustively at 0xFFFFFFFF (the 2^32 index space cannot cycle).
def find_output_at.try_one(+h: TBytes.TxOutBytes, eq: Bool) -> Maybe<TBytes.TxOutBytes>:
  match eq:
    case True{}:
      Some{h}
    case False{}:
      None{}

def find_output_at.go(+xs: +List<TBytes.TxOutBytes>, +target: U32, +idx: U32, acc: Maybe<TBytes.TxOutBytes>) -> Maybe<TBytes.TxOutBytes>:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      match acc:
        case Some{out}:
          Some{out}
        case None{}:
          find_output_at.go(t, target, (idx + 1 : U32), find_output_at.try_one(h, U32.is_eq(idx, target)))

def find_output_at(+xs: +List<TBytes.TxOutBytes>, target: U32, idx: U32) -> Maybe<TBytes.TxOutBytes>:
  find_output_at.go(xs, target, idx, None{})

# --- checked amounts ---

def sat_u64.maybe(m: Maybe<U64.U64>) -> Result<&2, &2, TxValueError, U64.U64>:
  match m:
    case Some{v}:
      Done{v}
    case None{}:
      Fail{MalformedAmount{}}

def sat_u64.len_ok(ok: Bool, out: TBytes.TxOutBytes) -> Result<&2, &2, TxValueError, U64.U64>:
  match ok:
    case False{}:
      Fail{MalformedAmount{}}
    case True{}:
      match out:
        case TBytes.TxOutBytes{+satoshis, script_pubkey}:
          sat_u64.maybe(U64.from_le_bytes(satoshis))

def sat_u64(out: TBytes.TxOutBytes) -> Result<&2, &2, TxValueError, U64.U64>:
  match out:
    case TBytes.TxOutBytes{+satoshis, script_pubkey}:
      sat_u64.len_ok(Nat.is_eq(List.length(&2, U32, satoshis), 8n), out)

# --- checked sums (structural recursion, carry detection) ---

def sum_amounts.roll(pair: (U64.U64 & Bool)) -> Result<&2, &2, TxValueError, U64.U64>:
  match pair:
    case (sum, True{}):
      Fail{Overflow{}}
    case (sum, False{}):
      Done{sum}

def sum_amounts.try_one(+running: U64.U64, m: Result<&2, &2, TxValueError, U64.U64>) -> Result<&2, &2, TxValueError, U64.U64>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      sum_amounts.roll(U64.add_with_flags(running, v))

def sum_amounts.go(+xs: +List<TBytes.TxOutBytes>, +running: U64.U64, acc: Result<&2, &2, TxValueError, U64.U64>) -> Result<&2, &2, TxValueError, U64.U64>:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      match acc:
        case Fail{e}:
          Fail{e}
        case Done{+v}:
          sum_amounts.go(t, v, sum_amounts.try_one(v, sat_u64(h)))

def sum_amounts(+xs: +List<TBytes.TxOutBytes>) -> Result<&2, &2, TxValueError, U64.U64>:
  sum_amounts.go(xs, U64.U64{0, 0}, Done{U64.U64{0, 0}})

# --- caller cap check (explicit monetary/policy limit) ---

def cap_check.go(+sum: U64.U64, ok: Bool) -> Result<&2, &2, TxValueError, U64.U64>:
  match ok:
    case True{}:
      Done{sum}
    case False{}:
      Fail{PolicyLimit{}}

def cap_check(+sum: U64.U64, +max_total: U64.U64) -> Result<&2, &2, TxValueError, U64.U64>:
  cap_check.go(sum, TBytes.money_in_range(sum) && TBytes.at_most(U64.cmp_u64(sum, max_total)))

# --- duplicate outpoint detection ---

def dup_scan.try_one(+prevout: Prevout.Outpoint, +h: TBytes.TxInBytes) -> Bool:
  outpoints_eq(prevout, input_prevout(h))

def dup_scan.one.go(+xs: +List<TBytes.TxInBytes>, +prevout: Prevout.Outpoint, found: Bool) -> Result<&2, &2, TxValueError, Bool>:
  match xs:
    case Nil{}:
      match found:
        case True{}:
          Fail{DuplicateOutpoint{}}
        case False{}:
          Done{True{}}
    case Con{h, t}:
      match found:
        case True{}:
          Fail{DuplicateOutpoint{}}
        case False{}:
          dup_scan.one.go(t, prevout, dup_scan.try_one(prevout, h))

def dup_scan.one(+prevout: Prevout.Outpoint, +xs: +List<TBytes.TxInBytes>) -> Result<&2, &2, TxValueError, Bool>:
  dup_scan.one.go(xs, prevout, False{})

def dup_scan.all.try_one(+h: TBytes.TxInBytes, +t: +List<TBytes.TxInBytes>) -> Result<&2, &2, TxValueError, Bool>:
  dup_scan.one(input_prevout(h), t)

def dup_scan.all.go(+xs: +List<TBytes.TxInBytes>, acc: Result<&2, &2, TxValueError, Bool>) -> Result<&2, &2, TxValueError, Bool>:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      match acc:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          dup_scan.all.go(t, dup_scan.all.try_one(h, t))

def dup_scan.all(+xs: +List<TBytes.TxInBytes>) -> Result<&2, &2, TxValueError, Bool>:
  dup_scan.all.go(xs, Done{True{}})

# --- per-input source resolution (Standard mode semantics) ---

def resolve_input.output(m: Maybe<TBytes.TxOutBytes>) -> Result<&2, &2, TxValueError, TBytes.TxOutBytes>:
  match m:
    case None{}:
      Fail{OutOfRangeVout{}}
    case Some{out}:
      Done{out}

def resolve_input.lookup(m: Maybe<SourceOutput>, vout: U32) -> Result<&2, &2, TxValueError, TBytes.TxOutBytes>:
  match m:
    case None{}:
      Fail{MissingSource{}}
    case Some{src}:
      match src:
        case SourceOutput{txid, outputs}:
          resolve_input.output(find_output_at(outputs, vout, 0))

def resolve_input.standard(+txid: +List<U32>, vout: U32, +sources: +List<SourceOutput>, coinbase: Bool) -> Result<&2, &2, TxValueError, TBytes.TxOutBytes>:
  match coinbase:
    case True{}:
      Fail{CoinbaseInStandard{}}
    case False{}:
      resolve_input.lookup(find_source(sources, txid), vout)

def resolve_input.shape(ok: Bool, +prevout: Prevout.Outpoint, +sources: +List<SourceOutput>) -> Result<&2, &2, TxValueError, TBytes.TxOutBytes>:
  match ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match prevout:
        case Prevout.Outpoint{+txid, vout}:
          resolve_input.standard(txid, vout, sources, is_coinbase_prevout(txid, vout))

def resolve_input(+prevout: Prevout.Outpoint, +sources: +List<SourceOutput>) -> Result<&2, &2, TxValueError, TBytes.TxOutBytes>:
  resolve_input.shape(TBytes.valid_outpoint(prevout), prevout, sources)

def resolve_inputs.go(fuel: Nat, +sources: +List<SourceOutput>, +acc: +List<TBytes.TxOutBytes>, +step: Result<&2, &2, TxValueError, TBytes.TxOutBytes>, +xs: +List<TBytes.TxInBytes>) -> Result<&2, &2, TxValueError, +List<TBytes.TxOutBytes>>:
  match fuel:
    case 0n:
      Done{List.reverse(&2, TBytes.TxOutBytes, acc)}
    case 1n+q:
      match step:
        case Fail{e}:
          Fail{e}
        case Done{out}:
          match xs:
            case Nil{}:
              Done{List.reverse(&2, TBytes.TxOutBytes, out <> acc)}
            case Con{h, t}:
              resolve_inputs.go(q, sources, out <> acc, resolve_input(input_prevout(h), sources), t)

def resolve_inputs(+xs: +List<TBytes.TxInBytes>, +sources: +List<SourceOutput>) -> Result<&2, &2, TxValueError, +List<TBytes.TxOutBytes>>:
  match xs:
    case Nil{}:
      Done{Nil{}}
    case Con{h, t}:
      resolve_inputs.go((List.length(&2, TBytes.TxInBytes, xs) + 1n : Nat), sources, Nil{}, resolve_input(input_prevout(h), sources), t)

# --- Standard-mode validation chain (fee only after nonnegative totals) ---

def validate_standard.fee(+in_total: U64.U64, +out_total: U64.U64, m: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{_}:
      Fail{InsufficientFunds{}}
    case Done{fee}:
      Done{SpendContext{in_total, out_total, fee}}

def validate_standard.conservation(+in_total: U64.U64, +out_total: U64.U64, code: Cmp) -> Result<&2, &2, TxValueError, SpendContext>:
  match code:
    case LT{}:
      Fail{InsufficientFunds{}}
    case _:
      validate_standard.fee(in_total, out_total, U64.sub(in_total, out_total))

def validate_standard.out_cap(m: Result<&2, &2, TxValueError, U64.U64>, +in_total: U64.U64, +out_total: U64.U64, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      validate_standard.conservation(in_total, out_total, U64.cmp_u64(in_total, out_total))

def validate_standard.out_sum(m: Result<&2, &2, TxValueError, U64.U64>, +in_total: U64.U64, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{+out_total}:
      validate_standard.out_cap(cap_check(out_total, max_total), in_total, out_total, max_total)

def validate_standard.in_cap(m: Result<&2, &2, TxValueError, U64.U64>, +outputs: +List<TBytes.TxOutBytes>, +in_total: U64.U64, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      validate_standard.out_sum(sum_amounts(outputs), in_total, max_total)

def validate_standard.in_sum(m: Result<&2, &2, TxValueError, U64.U64>, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{+in_total}:
      validate_standard.in_cap(cap_check(in_total, max_total), outputs, in_total, max_total)

def validate_standard.dup(m: Result<&2, &2, TxValueError, Bool>, +source_outputs: +List<TBytes.TxOutBytes>, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      validate_standard.in_sum(sum_amounts(source_outputs), outputs, max_total)

def validate_standard.resolve(m: Result<&2, &2, TxValueError, +List<TBytes.TxOutBytes>>, +inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{source_outputs}:
      validate_standard.dup(dup_scan.all(inputs), source_outputs, outputs, max_total)

def validate_standard(+inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64, +sources: +List<SourceOutput>) -> Result<&2, &2, TxValueError, SpendContext>:
  validate_standard.resolve(resolve_inputs(inputs, sources), inputs, outputs, max_total)

# --- Coinbase-mode validation (no conservation rule; input total defined as zero) ---

def validate_coinbase.cap(m: Result<&2, &2, TxValueError, U64.U64>, +out_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{SpendContext{U64.U64{0, 0}, out_total, U64.U64{0, 0}}}

def validate_coinbase.out_sum(m: Result<&2, &2, TxValueError, U64.U64>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match m:
    case Fail{e}:
      Fail{e}
    case Done{+out_total}:
      validate_coinbase.cap(cap_check(out_total, max_total), out_total)

def validate_coinbase.check(coinbase: Bool, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match coinbase:
    case True{}:
      validate_coinbase.out_sum(sum_amounts(outputs), max_total)
    case False{}:
      Fail{BadCoinbaseShape{}}

def validate_coinbase.prevout(input: TBytes.TxInBytes, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match input:
    case TBytes.TxInBytes{prevout, script_sig, sequence}:
      validate_coinbase.check(prevout_is_coinbase(prevout) && TBytes.coinbase_script_size(List.length(&2, U32, script_sig)), outputs, max_total)

def validate_coinbase.shape(+inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  match inputs:
    case Nil{}:
      Fail{BadCoinbaseShape{}}
    case Con{i0, Nil{}}:
      validate_coinbase.prevout(i0, outputs, max_total)
    case Con{_, Con{_, _}}:
      Fail{BadCoinbaseShape{}}

def validate_coinbase(+inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, +max_total: U64.U64) -> Result<&2, &2, TxValueError, SpendContext>:
  validate_coinbase.shape(inputs, outputs, max_total)

# --- top-level ---

def validate_spend.mode(mode: SpendMode, +version: U32, +inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, +locktime: U32, +max_total: U64.U64, +sources: +List<SourceOutput>) -> Result<&2, &2, TxValueError, SpendContext>:
  match mode:
    case Standard{}:
      validate_standard(inputs, outputs, max_total, sources)
    case Coinbase{}:
      validate_coinbase(inputs, outputs, max_total)

def validate_spend(tx: TBytes.TransactionBytes, mode: SpendMode, max_total: U64.U64, sources: +List<SourceOutput>) -> Result<&2, &2, TxValueError, SpendContext>:
  match tx:
    case TBytes.TransactionBytes{version, +inputs, +outputs, locktime}:
      match inputs:
        case Nil{}:
          Fail{EmptyInputs{}}
        case Con{_, _}:
          match outputs:
            case Nil{}:
              Fail{EmptyOutputs{}}
            case Con{_, _}:
              validate_spend.mode(mode, version, inputs, outputs, locktime, max_total, sources)
# ==========================================================================
# Fixtures for the law vectors (small; normalizer-friendly)
# ==========================================================================

def txid.a() -> +List<U32>:
  [169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169,
   169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169, 169]

def txid.b() -> +List<U32>:
  [190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190,
   190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190, 190]

def zero.txid() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def big_cap() -> U64.U64:
  TBytes.max_money()

def small_cap() -> U64.U64:
  U64.U64{40, 0}

# A source context with a single 50-satoshi output at (txid.a, 0).
def good.sources() -> +List<SourceOutput>:
  [SourceOutput{txid.a(), [TBytes.TxOutBytes{TBytes.sat8(50, 0), [0]}]}]

def good.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 0}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(30, 0), [0]}],
    0}

# Outputs (60) exceed supplied inputs (50).
def overspend.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 0}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(60, 0), [0]}],
    0}

# The supplied source has only output 0; the spend references vout 7.
def out_of_range.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 7}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(30, 0), [0]}],
    0}

# The same prevout spent twice.
def duplicate.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 0}, [], 4294967295},
     TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 0}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(10, 0), [0]}],
    0}

# Two inputs, each spending a 2^64-1 satoshi source output: the checked input
# sum carries past U64.
def overflow.sources() -> +List<SourceOutput>:
  [SourceOutput{txid.a(), [TBytes.TxOutBytes{[255, 255, 255, 255, 255, 255, 255, 255], []}]},
   SourceOutput{txid.b(), [TBytes.TxOutBytes{[255, 255, 255, 255, 255, 255, 255, 255], []}]}]

def overflow.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 0}, [], 4294967295},
     TBytes.TxInBytes{Prevout.Outpoint{txid.b(), 0}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(30, 0), [0]}],
    0}

# The 45-satoshi output plus the 50-satoshi inputs exceed the caller's 40-satoshi cap.
def policy.sources() -> +List<SourceOutput>:
  good.sources()

def policy.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{txid.a(), 0}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(45, 0), [0]}],
    0}

# A well-formed coinbase transaction (generation): one all-zero prevout with
# vout 0xFFFFFFFF.
def coinbase.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{zero.txid(), 4294967295}, [1, 1], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(625, 0), [0]}],
    0}

# Two inputs: not a well-formed coinbase.
def bad_coinbase.tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1,
    [TBytes.TxInBytes{Prevout.Outpoint{zero.txid(), 4294967295}, [], 4294967295},
     TBytes.TxInBytes{Prevout.Outpoint{zero.txid(), 4294967295}, [], 4294967295}],
    [TBytes.TxOutBytes{TBytes.sat8(625, 0), [0]}],
    0}
