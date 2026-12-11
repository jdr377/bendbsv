import Base
import ./actions100.bend as Actions
import ./nosend177.bend as NoSend
import ../primitives/u64.bend as U64
import ../protocols/onecolor.bend as Color
import ../script/binary.bend as Wire
import ../script/templates.bend as Script
import ../transactions/outpoint.bend as Outpoint
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as Value

# BRC-177 batch dependencies and BRC-207 baseline admission. The host authenticates
# overlay observations. Bind each observation to the exact BEEF outpoint and
# asset. This profile conserves binary 1Color value under a plain fixed deploy.
type Admission is Data:
  Admission{point: Outpoint.Outpoint, asset: Outpoint.Outpoint}

type TransferValue is Data:
  TransferValue{asset: Outpoint.Outpoint, units: U64.U64, satoshis: U64.U64}

type SourceToken is Data:
  SourceToken{point: Outpoint.Outpoint, value: TransferValue}

type InputValues is Data:
  InputValues{points: +List<Outpoint.Outpoint>, values: +List<TransferValue>}

def found(match_point: Bool, asset: Outpoint.Outpoint, rest: Maybe<Outpoint.Outpoint>) -> Maybe<Outpoint.Outpoint>:
  match match_point:
    case True{}: Some{asset}
    case False{}: rest

def listed(+rows: +List<Admission>, +point: Outpoint.Outpoint) -> Maybe<Outpoint.Outpoint>:
  match rows:
    case Nil{}: None{}
    case Admission{at, asset} <> rest:
      found(Actions.outpoint_eq(at, point), asset, listed(rest, point))

def no_admission(row: Maybe<Outpoint.Outpoint>) -> Bool:
  match row:
    case None{}: True{}
    case Some{_}: False{}

def distinct(rows: +List<Admission>) -> Bool:
  match rows:
    case Nil{}: True{}
    case Admission{point, _} <> +rest:
      no_admission(listed(rest, point)) && distinct(rest)

def plain(script: +List<U32>) -> Bool:
  NoSend.lock_ok(Script.recognize_p2pkh_lock_bytes(script))

def p2pkh_tail(result: Result<&2, &2, Wire.ScriptError, Wire.Script>) -> Bool:
  match result:
    case Done{Wire.Script{_ <> _ <> _ <> suffix}}: plain(Wire.encode_script(Wire.Script{suffix}))
    case _: False{}

def recognized(+script: +List<U32>) -> Bool:
  p2pkh_tail(Wire.parse_script(script))

def fixed_coin(coin: Result<&2, &2, Color.OneColorError, Color.CoinParse>, locking: +List<U32>) -> Bool:
  match coin:
    case Done{Color.CoinParse{Color.DeployFixed{_}, None{}}}: recognized(locking)
    case _: False{}

def fixed(result: Result<&2, &2, Value.TxValueError, Tx.TxOutBytes>) -> Bool:
  match result:
    case Done{Tx.TxOutBytes{_, +locking}}: fixed_coin(Color.coin_check(locking), locking)
    case Fail{_}: False{}

def supported_deploy(+asset: Outpoint.Outpoint, sources: +List<Value.SourceOutput>) -> Bool:
  match asset:
    case Outpoint.Outpoint{_, vout}: U32.is_eq(vout, 0) && fixed(Value.resolve_input(asset, sources))

def source_value(coin: Result<&2, &2, Color.OneColorError, Color.CoinParse>, +point: Outpoint.Outpoint,
    sat: U64.U64) -> Maybe<&2, TransferValue>:
  match coin:
    case Done{Color.CoinParse{Color.Value{Color.CoinId{id, vout}, Color.TokenAmount{units}}, None{}}}:
      Some{TransferValue{Outpoint.Outpoint{id, vout}, units, sat}}
    case Done{Color.CoinParse{Color.DeployFixed{Color.TokenAmount{units}}, None{}}}:
      Some{TransferValue{point, units, sat}}
    case _: None{}

def asset_of(row: TransferValue) -> Outpoint.Outpoint:
  match row:
    case TransferValue{asset, _, _}: asset

def required_value(row: Maybe<&2, TransferValue>) -> Result<&2, &2, NoSend.Error, TransferValue>:
  match row:
    case Some{v}: Done{v}
    case None{}: Fail{NoSend.UnsupportedPolicy{}}

def amount(parsed: Maybe<U64.U64>) -> Result<&2, &2, NoSend.Error, U64.U64>:
  match parsed:
    case Some{v}: Done{v}
    case None{}: Fail{NoSend.InvalidTransaction{}}

def declared_asset(+point: Outpoint.Outpoint, result: Result<&2, &2, Value.TxValueError, Tx.TxOutBytes>) ->
    Result<&2, &2, NoSend.Error, SourceToken>:
  match result:
    case Done{Tx.TxOutBytes{sat, +locking}}:
      do Result<&2, &2, NoSend.Error, SourceToken>:
        _ : Unit <- NoSend.require(recognized(locking), NoSend.InvalidTransaction{})
        sats : U64.U64 <- amount(U64.from_le_bytes(sat))
        row : TransferValue <- required_value(source_value(Color.coin_check(locking), point, sats))
        return SourceToken{point, row}
    case Fail{_}: Fail{NoSend.InvalidTransaction{}}

def describe(points: +List<Outpoint.Outpoint>, +sources: +List<Value.SourceOutput>) ->
    Result<&2, &2, NoSend.Error, +List<SourceToken>>:
  match points:
    case Nil{}: Done{[]}
    case +point <> rest:
      do Result<&2, &2, NoSend.Error, +List<SourceToken>>:
        row : SourceToken <- declared_asset(point, Value.resolve_input(point, sources))
        tail : +List<SourceToken> <- describe(rest, sources)
        return row <> tail

def require_admission(row: Maybe<Outpoint.Outpoint>, +asset: Outpoint.Outpoint) -> Result<&2, &2, NoSend.Error, Unit>:
  match row:
    case None{}: Fail{NoSend.InvalidTransaction{}}
    case Some{trusted}: NoSend.require(Actions.outpoint_eq(trusted, asset), NoSend.InvalidTransaction{})

def colored_source(+point: Outpoint.Outpoint, sat: U64.U64, +locking: +List<U32>, evidence: +List<Admission>,
    sources: +List<Value.SourceOutput>) -> Result<&2, &2, NoSend.Error, TransferValue>:
  do Result<&2, &2, NoSend.Error, TransferValue>:
    _ : Unit <- NoSend.require(recognized(locking), NoSend.InvalidTransaction{})
    +value : TransferValue <- required_value(source_value(Color.coin_check(locking), point, sat))
    +asset : Outpoint.Outpoint = asset_of(value)
    _ : Unit <- require_admission(listed(evidence, point), asset)
    _ : Unit <- NoSend.require(supported_deploy(asset, sources), NoSend.UnsupportedPolicy{})
    return value

def input_value(is_plain: Bool, +point: Outpoint.Outpoint, sat: U64.U64, locking: +List<U32>, evidence: +List<Admission>,
    sources: +List<Value.SourceOutput>) -> Result<&2, &2, NoSend.Error, Maybe<&2, TransferValue>>:
  match is_plain:
    case True{}:
      do Result<&2, &2, NoSend.Error, Maybe<&2, TransferValue>>:
        _ : Unit <- NoSend.require(no_admission(listed(evidence, point)), NoSend.InvalidTransaction{})
        return None{}
    case False{}:
      do Result<&2, &2, NoSend.Error, Maybe<&2, TransferValue>>:
        value : TransferValue <- colored_source(point, sat, locking, evidence, sources)
        return Some{value}

def prepend(point: Outpoint.Outpoint, value: Maybe<&2, TransferValue>, tail: InputValues) -> InputValues:
  match value tail:
    case None{} _ : tail
    case Some{v} InputValues{points, values}: InputValues{point <> points, v <> values}

def inputs(points: +List<Outpoint.Outpoint>, prevouts: +List<Tx.TxOutBytes>, +sources: +List<Value.SourceOutput>,
    +evidence: +List<Admission>) -> Result<&2, &2, NoSend.Error, InputValues>:
  match points prevouts:
    case Nil{} Nil{}: Done{InputValues{[], []}}
    case +point <> rest Tx.TxOutBytes{sat, +locking} <> more:
      do Result<&2, &2, NoSend.Error, InputValues>:
        sats : U64.U64 <- amount(U64.from_le_bytes(sat))
        value : Maybe<&2, TransferValue> <- input_value(plain(locking), point, sats, locking, evidence, sources)
        tail : InputValues <- inputs(rest, more, sources, evidence)
        return prepend(point, value, tail)
    case _ _: Fail{NoSend.InvalidTransaction{}}

def output_value(coin: Result<&2, &2, Color.OneColorError, Color.CoinParse>, sat: U64.U64, simple: Bool) ->
    Result<&2, &2, NoSend.Error, TransferValue>:
  match coin simple:
    case Done{Color.CoinParse{Color.Value{Color.CoinId{id, vout}, Color.TokenAmount{units}}, None{}}} True{}:
      Done{TransferValue{Outpoint.Outpoint{id, vout}, units, sat}}
    case _ _: Fail{NoSend.InvalidTransaction{}}

def output(is_plain: Bool, token: Result<&2, &2, NoSend.Error, TransferValue>) ->
    Result<&2, &2, NoSend.Error, Maybe<&2, TransferValue>>:
  match is_plain token:
    case True{} _: Done{None{}}
    case False{} Done{value}: Done{Some{value}}
    case False{} Fail{e}: Fail{e}

def output_prepend(value: Maybe<&2, TransferValue>, rest: +List<TransferValue>) -> +List<TransferValue>:
  match value:
    case Some{v}: v <> rest
    case None{}: rest

def outputs(txs: +List<Tx.TxOutBytes>) -> Result<&2, &2, NoSend.Error, +List<TransferValue>>:
  match txs:
    case Nil{}: Done{[]}
    case Tx.TxOutBytes{sat, +locking} <> rest:
      do Result<&2, &2, NoSend.Error, +List<TransferValue>>:
        sats : U64.U64 <- amount(U64.from_le_bytes(sat))
        value : Maybe<&2, TransferValue> <- output(plain(locking), output_value(Color.coin_check(locking), sats, recognized(locking)))
        tail : +List<TransferValue> <- outputs(rest)
        return output_prepend(value, tail)

type Totals is Data:
  Totals{units: Color.Sum128, carrier: Color.Sum128}

def lift(value: U64.U64) -> Color.Sum128:
  Color.Sum128{value, U64.U64{0, 0}, False{}}

def accumulate(match_asset: Bool, units: U64.U64, sat: U64.U64, totals: Totals) -> Totals:
  match match_asset totals:
    case True{} Totals{u, s}: Totals{Color.sum128_add(u, lift(units)), Color.sum128_add(s, lift(sat))}
    case False{} _: totals

def sum(+asset: Outpoint.Outpoint, values: +List<TransferValue>, acc: Totals) -> Totals:
  match values:
    case Nil{}: acc
    case TransferValue{id, units, sat} <> rest:
      sum(asset, rest, accumulate(Actions.outpoint_eq(id, asset), units, sat, acc))

def total(+asset: Outpoint.Outpoint, values: +List<TransferValue>) -> Totals:
  sum(asset, values, Totals{Color.zero128(), Color.zero128()})

def safe(v: Color.Sum128) -> Bool:
  match v:
    case Color.Sum128{_, _, over}: Bool.not(over)

# Local profile forbids implicit burns and using carrier satoshis as fees.
def exact_and_covered(units: Cmp, carriers: Cmp) -> Bool:
  match units carriers:
    case EQ{} LT{}: True{}
    case EQ{} EQ{}: True{}
    case _ _: False{}

def conserved(before: Totals, after: Totals) -> Bool:
  match before after:
    case Totals{+in_units, +in_sat} Totals{+out_units, +out_sat}:
      safe(in_units) && safe(in_sat) && safe(out_units) && safe(out_sat) &&
        exact_and_covered(Color.cmp128(in_units, out_units), Color.cmp128(in_sat, out_sat))

def balanced(rows: +List<TransferValue>, +ins: +List<TransferValue>, +outs: +List<TransferValue>) -> Bool:
  match rows:
    case Nil{}: True{}
    case TransferValue{+asset, _, _} <> rest:
      conserved(total(asset, ins), total(asset, outs)) && balanced(rest, ins, outs)

def prevouts(resolved: Result<&2, &2, Value.TxValueError, +List<Tx.TxOutBytes>>) ->
    Result<&2, &2, NoSend.Error, +List<Tx.TxOutBytes>>:
  match resolved:
    case Done{rows}: Done{rows}
    case Fail{_}: Fail{NoSend.InvalidTransaction{}}

def transfer_outputs(incoming: InputValues, txouts: +List<Tx.TxOutBytes>) ->
    Result<&2, &2, NoSend.Error, +List<Outpoint.Outpoint>>:
  match incoming:
    case InputValues{allowed, +ins}:
      do Result<&2, &2, NoSend.Error, +List<Outpoint.Outpoint>>:
        +outs : +List<TransferValue> <- outputs(txouts)
        _ : Unit <- NoSend.require(balanced(ins, ins, outs) && balanced(outs, ins, outs), NoSend.InvalidTransaction{})
        return allowed

def transfer(points: +List<Outpoint.Outpoint>, resolved: +List<Tx.TxOutBytes>, txouts: +List<Tx.TxOutBytes>,
    sources: +List<Value.SourceOutput>, evidence: +List<Admission>) -> Result<&2, &2, NoSend.Error, +List<Outpoint.Outpoint>>:
  do Result<&2, &2, NoSend.Error, +List<Outpoint.Outpoint>>:
    incoming : InputValues <- inputs(points, resolved, sources, evidence)
    allowed : +List<Outpoint.Outpoint> <- transfer_outputs(incoming, txouts)
    return allowed
