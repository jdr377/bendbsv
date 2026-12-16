import Base
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/merkle/bump_wire.bend as BumpWire
import ../../../pkgs/merkle/spv.bend as Spv
import ../../../pkgs/transactions/tx_bytes.bend as TBytes
import ../../../pkgs/transactions/beef_wire.bend as BeefWire
import ../../../pkgs/transactions/beef_validate.bend as Graph
import ../../../pkgs/transactions/atomic_beef.bend as Atomic

# Thin conversion-only runner for wave-6 Track F (W6F-F01..F06).
# Each export forwards inputs to the production pure Bend symbols and
# returns their Result unchanged. No policy or expected values here.

def parse_header(+bs: +List<U32>) -> Result<&2, &2, Spv.SpvError, Spv.BlockHeader>:
  Spv.parse_header(bs)

def header_id_of.go(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>) -> Result<&2, &2, Spv.SpvError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{h}:
      Done{Spv.header_id(h)}

def header_id_of(+bs: +List<U32>) -> Result<&2, &2, Spv.SpvError, +List<U32>>:
  header_id_of.go(Spv.parse_header(bs))

def wire1(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>:
  BeefWire.deserialize_checked(bs)

def wire2(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  BeefWire.deserialize_v2_checked(bs)

# Checked V2 reserialization of a wire-parsed package.
def ser_wire2.go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{b}:
      BeefWire.serialize_v2(b)

def ser_wire2(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  ser_wire2.go(BeefWire.deserialize_v2_checked(bs))

# Checked V1 reserialization of a wire-parsed package (Sweep 8 S15).
def ser_wire1.go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{b}:
      BeefWire.serialize_v1(b)

def ser_wire1(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  ser_wire1.go(BeefWire.deserialize_checked(bs))

# --- typed-input serializer lanes (constructed inside Bend, bypassing wire) ---

def minimal_tx() -> TBytes.TransactionBytes:
  TBytes.TransactionBytes{1, Nil{}, Nil{}, 0}

def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def ser_typed_txidonly(+txid: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  BeefWire.serialize_v2(BeefWire.BeefV2{Nil{}, Con{BeefWire.TxidOnlyV2{txid}, Nil{}}})

def dummy_bump() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{100, 0}, 1, Con{Con{BumpWire.Leaf{U64.U64{0, 0}, 2, zeros32()}, Nil{}}, Nil{}}}

def dummy_bumps.go(n: Nat, +acc: +List<BumpWire.Bump>) -> +List<BumpWire.Bump>:
  match n:
    case 0n:
      acc
    case 1n+p:
      dummy_bumps.go(p, Con{dummy_bump(), acc})

def ser_typed_bumpidx(index: Nat, bumps: Nat) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  BeefWire.serialize_v2(BeefWire.BeefV2{dummy_bumps.go(bumps, Nil{}), Con{BeefWire.RawBeefV2{minimal_tx(), BeefWire.BumpAt{index}}, Nil{}}})

def ser_typed_rawscript(+script_byte: U32) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{1, Nil{}, Con{TBytes.TxOutBytes{[0, 0, 0, 0, 0, 0, 0, 0], Con{script_byte, Nil{}}}, Nil{}}, 0}
  BeefWire.serialize_v2(BeefWire.BeefV2{Nil{}, Con{BeefWire.RawBeefV2{tx, BeefWire.NoBump{}}, Nil{}}})

def ser_typed_v1_bumpidx(index: Nat, bumps: Nat) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  BeefWire.serialize_v1(BeefWire.BeefV1{dummy_bumps.go(bumps, Nil{}), Con{BeefWire.BeefTxBytes{minimal_tx(), BeefWire.BumpAt{index}}, Nil{}}})

def ser_typed_v1_rawscript(+script_byte: U32) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{1, Nil{}, Con{TBytes.TxOutBytes{[0, 0, 0, 0, 0, 0, 0, 0], Con{script_byte, Nil{}}}, Nil{}}, 0}
  BeefWire.serialize_v1(BeefWire.BeefV1{Nil{}, Con{BeefWire.BeefTxBytes{tx, BeefWire.NoBump{}}, Nil{}}})

def txidonly_inner(kind: U32) -> BeefWire.BeefV2:
  match kind:
    case 2:
      BeefWire.BeefV2{Nil{}, Con{BeefWire.TxidOnlyV2{List.append(&2, U32, BeefWire.minimal_v2_txid_bytes(), [0])}, Nil{}}}
    case 1:
      BeefWire.BeefV2{Nil{}, Con{BeefWire.TxidOnlyV2{BeefWire.minimal_v2_txid_bytes()}, Nil{}}}
    case _:
      BeefWire.BeefV2{Nil{}, Con{BeefWire.RawBeefV2{minimal_tx(), BeefWire.NoBump{}}, Nil{}}}

def ser_typed_atomic(+subject: +List<U32>, inner_kind: U32) -> Result<&2, &2, Atomic.AtomicError, +List<U32>>:
  Atomic.atomic_serialize(subject, txidonly_inner(inner_kind))

# --- atomic lanes ---

def atomic_parse_lane(+bs: +List<U32>) -> Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>:
  Atomic.atomic_parse(bs)

def atomic_verify_lane(+bs: +List<U32>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>:
  Atomic.verify_atomic(bs, view, known)

# --- graph lanes ---

type JGraphError is Data:
  JWire{error: BeefWire.BeefWireError}
  JGraph{error: Graph.GraphError}

def graph_done(r: Result<&2, &2, Graph.GraphError, Graph.GraphOk>) -> Result<&2, &2, JGraphError, Graph.GraphOk>:
  match r:
    case Fail{e}:
      Fail{JGraph{e}}
    case Done{ok}:
      Done{ok}

def graph1_go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, JGraphError, Graph.GraphOk>:
  match r:
    case Fail{e}:
      Fail{JWire{e}}
    case Done{b}:
      graph_done(Graph.graph_verify_v1(b, view, known))

def graph1(+bs: +List<U32>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, JGraphError, Graph.GraphOk>:
  graph1_go(BeefWire.deserialize_checked(bs), view, known)

def graph2_go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, JGraphError, Graph.GraphOk>:
  match r:
    case Fail{e}:
      Fail{JWire{e}}
    case Done{b}:
      graph_done(Graph.graph_verify(b, view, known))

def graph2(+bs: +List<U32>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, JGraphError, Graph.GraphOk>:
  graph2_go(BeefWire.deserialize_v2_checked(bs), view, known)
