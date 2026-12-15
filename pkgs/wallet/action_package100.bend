import Base
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/beef_wire.bend as BeefWire
import ../transactions/atomic_beef.bend as AtomicBeef
import ../merkle/spv.bend as Spv
import ../transactions/beef_ops.bend as BeefOps

# BRC-100 create/sign result packaging. A partial subject is not spend verification.
def package_atomic(r: Result<&2, &2, AtomicBeef.AtomicError, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match r:
    case Done{+bs}: Some{bs}
    case Fail{_}: None{}

def package_selected(+id: +List<U32>, r: Result<&2, &2, BeefOps.MergeError, BeefWire.BeefV2>) -> Maybe<&2, +List<U32>>:
  match r:
    case Fail{_}: None{}
    case Done{selected}: package_atomic(AtomicBeef.atomic_serialize(id, selected))

def package_parents(+id: +List<U32>, tx: TxBytes.TransactionBytes, view: Spv.ChainView, r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Maybe<&2, +List<U32>>:
  match r:
    case Fail{_}: None{}
    case Done{BeefWire.BeefV2{bumps, records}}:
      all = List.append(&2, BeefWire.BeefV2Record, records, [BeefWire.RawBeefV2{tx, BeefWire.NoBump{}}])
      package_selected(id, BeefOps.extract_roots(BeefWire.BeefV2{bumps, all}, [id], [], view))

def action_package(id: +List<U32>, tx: TxBytes.TransactionBytes, view: Spv.ChainView, parents: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match parents:
    case None{}:
      package_atomic(AtomicBeef.atomic_serialize(id, BeefWire.BeefV2{[], [BeefWire.RawBeefV2{tx, BeefWire.NoBump{}}]}))
    case Some{bytes}:
      package_parents(id, tx, view, BeefWire.deserialize_v2_checked(bytes))
