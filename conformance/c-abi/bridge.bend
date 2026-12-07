import Base
import ../../pkgs/transactions/tx_bytes.bend as Tx

def first_amount.outputs(outputs: +List<Tx.TxOutBytes>) -> Maybe<+List<U32>>:
  match outputs:
    case Nil{}:
      None{}
    case Con{Tx.TxOutBytes{amount, _}, _}:
      Some{amount}

def first_amount(tx: Tx.TransactionBytes) -> Maybe<+List<U32>>:
  match tx:
    case Tx.TransactionBytes{_, _, outputs, _}:
      first_amount.outputs(outputs)

def abi_success(amount: Maybe<+List<U32>>, +id: +List<U32>) -> +List<U32>:
  match amount:
    case Some{bytes}:
      0 <> List.append(&2, U32, id, bytes)
    case None{}:
      [8]

def abi_wire_error(e: Tx.TxWireError) -> +List<U32>:
  match e:
    case Tx.BadByte{}:
      [2]
    case Tx.Truncated{}:
      [3]
    case Tx.Trailing{}:
      [4]
    case Tx.NonMinimal{}:
      [5]
    case Tx.TooLong{}:
      [6]
    case Tx.Unsupported{}:
      [7]

def abi_parsed(r: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> +List<U32>:
  match r:
    case Done{+tx}:
      abi_success(first_amount(tx), Tx.txid(tx))
    case Fail{e}:
      abi_wire_error(e)

def abi_inspect(+raw: +List<U32>) -> +List<U32>:
  abi_parsed(Tx.deserialize_checked(raw))

def emit_keep(result: +List<U32>) -> String:
  match result:
    case Con{code, _}:
      U32.show(code)
    case Nil{}:
      "invalid bridge result"

# Bend 2.0.40 requires an IO root for C emission. The host does not call it.
def main() -> IO(Unit):
  do IO<Unit>:
    IO.print(emit_keep(abi_inspect([0])))
    return Unit{}
