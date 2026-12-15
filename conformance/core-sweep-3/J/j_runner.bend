import Base
import ../../../pkgs/primitives/cursor.bend as Cursor
import ../../../pkgs/merkle/spv.bend as Spv
import ../../../pkgs/transactions/tx_bytes.bend as TBytes
import ../../../pkgs/transactions/beef_wire.bend as BeefWire
import ../../../pkgs/transactions/beef_validate.bend as Graph
import ../../../pkgs/transactions/atomic_beef.bend as Atomic

# Thin conversion-only runner for Track J (W3-J01..J12).
# Each export forwards bytes/view/known inputs to the production pure Bend
# symbols and returns their Result unchanged (graph lanes wrap the wire vs
# graph error sum so the JS driver can decode which layer failed).
# No policy, expected values, or fallback logic live here.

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

def wire1_checked.go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{b}:
      BeefWire.check_bump_indices(b)

def wire1_checked(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV1>:
  wire1_checked.go(BeefWire.deserialize_checked(bs))

def wire2(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  BeefWire.deserialize_v2_checked(bs)

def wire2_checked.go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{b}:
      BeefWire.check_bump_indices_v2(b)

def wire2_checked(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>:
  wire2_checked.go(BeefWire.deserialize_v2_checked(bs))

def wire2_reser_go(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{b}:
      # Syntax-only canonical reserialization lane (J03 byte-order
      # evidence): encode_v2 emits the parsed stream verbatim. Validity
      # gating is serialize_v2's job on production paths.
      Done{BeefWire.encode_v2(b)}

def wire2_reser(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, +List<U32>>:
  wire2_reser_go(BeefWire.deserialize_v2_checked(bs))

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

def atomic(+bs: +List<U32>, +view: Spv.ChainView, +known: +List<+List<U32>>) -> Result<&2, &2, Atomic.AtomicError, Atomic.AtomicOk>:
  Atomic.verify_atomic(bs, view, known)

def tx_exact(+bs: +List<U32>) -> Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>:
  TBytes.deserialize_checked(bs)

def tx_prefix_go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.TxOut>:
  match m:
    case None{}:
      Fail{BeefWire.BadVersion{}}
    case Some{c}:
      BeefWire.parse_tx_prefix(c)

def tx_prefix(+bs: +List<U32>) -> Result<&2, &2, BeefWire.BeefWireError, BeefWire.TxOut>:
  tx_prefix_go(Cursor.new_cursor(bs))
