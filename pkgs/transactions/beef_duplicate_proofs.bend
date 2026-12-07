import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ./tx_bytes.bend as TBytes
import ./beef_validate.bend as GraphValidate
import ./beef_wire.bend as BeefWire
import ../merkle/spv.bend as Spv
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate

# The proof checks the first record and rewrites each second-record guard.
# The verifier and its duplicate-error constructor are the production ones.

def exact_first(+tx: TBytes.TransactionBytes, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView) -> GraphValidate.GraphStep:
  GraphValidate.graph_raw(tx, BeefWire.BumpAt{0n}, Nil{}, Nil{}, bumps, view, Nil{}, 0n, 0n, 0n, False{}, True{})

def unchecked_first(+tx: TBytes.TransactionBytes, +id: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView) -> GraphValidate.GraphStep:
  GraphValidate.graph_raw.checked(False{}, tx, id, BeefWire.BumpAt{0n}, Nil{}, Nil{}, bumps, view, Nil{}, 0n, 0n, 0n, False{}, True{})

def around_bump(+id: +List<U32>, +inputs: +List<TBytes.TxInBytes>, +n_outputs: Nat, outcome: GraphValidate.BumpOutcome) -> GraphValidate.GraphStep:
  GraphValidate.graph_raw.inputs(id, inputs, Nil{}, Nil{}, Nil{}, 0n, 0n, n_outputs, BeefWire.BumpAt{0n}, outcome)

def first_raw_ok(+inputs: +List<TBytes.TxInBytes>, +outputs: +List<TBytes.TxOutBytes>, +v: U32, +lock: U32,
    +id: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
    shape: {TBytes.valid_transaction(TBytes.TransactionBytes{v, inputs, outputs, lock}) == True{} : Bool},
    txid: {Hash.hash256(TBytes.serialize(TBytes.TransactionBytes{v, inputs, outputs, lock})) == id : +List<U32>},
    tracking: {GraphValidate.track_outpoints(inputs, GraphValidate.InputsOk{Nil{}}) == GraphValidate.InputsOk{Nil{}} : GraphValidate.InputsOut},
    bump: {GraphValidate.graph_bump_mode(BeefWire.BumpAt{0n}, id, bumps, view, 0n, False{}, True{}) ==
      GraphValidate.BumpOk{1n, False{}} : GraphValidate.BumpOutcome}) ->
    {exact_first(TBytes.TransactionBytes{v, inputs, outputs, lock}, bumps, view) ==
      GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, List.length(&2, TBytes.TxOutBytes, outputs)}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}:
  +tx : TBytes.TransactionBytes = TBytes.TransactionBytes{v, inputs, outputs, lock}
  +n_outputs = List.length(&2, TBytes.TxOutBytes, outputs)
  %Equal.sym(Bool, TBytes.valid_transaction(tx), True{}, shape) :
    {GraphValidate.graph_raw.id(tx, BeefWire.BumpAt{0n}, Nil{}, Nil{}, bumps, view, Nil{}, 0n, 0n, 0n, False{}, True{}, _) ==
      GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, n_outputs}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}
  %Equal.sym(+List<U32>, Hash.hash256(TBytes.serialize(tx)), id, txid) :
    {unchecked_first(tx, _, bumps, view) == GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, n_outputs}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}
  %Equal.sym(GraphValidate.BumpOutcome, GraphValidate.graph_bump_mode(BeefWire.BumpAt{0n}, id, bumps, view, 0n, False{}, True{}),
    GraphValidate.BumpOk{1n, False{}}, bump) :
    {around_bump(id, inputs, n_outputs, _) == GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, n_outputs}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}
  %Equal.sym(GraphValidate.InputsOut, GraphValidate.track_outpoints(inputs, GraphValidate.InputsOk{Nil{}}), GraphValidate.InputsOk{Nil{}}, tracking) :
    {GraphValidate.graph_raw.finish(id, Nil{}, 0n, 0n, n_outputs, _, GraphValidate.BumpOk{1n, False{}}) ==
      GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, n_outputs}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}
  {==}


def check_second(+tx: TBytes.TransactionBytes, +step: GraphValidate.GraphStep, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView) ->
    Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>:
  GraphValidate.graph.go([BeefWire.RawBeefV2{tx, BeefWire.BumpAt{0n}}], step, bumps, view, Nil{}, Nil{}, True{})

def second_after_shape(+tx: TBytes.TransactionBytes, +seen: +List<GraphValidate.SeenEntry>, +bumps: +List<BumpWire.Bump>,
    +view: Spv.ChainView, shape: Bool) -> Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>:
  GraphValidate.graph.go(Nil{}, GraphValidate.graph_raw.id(tx, BeefWire.BumpAt{0n}, seen, Nil{}, bumps, view, Nil{}, 1n, 1n, 0n, False{}, True{}, shape),
    bumps, view, Nil{}, Nil{}, True{})

def second_after_id(+tx: TBytes.TransactionBytes, +seen: +List<GraphValidate.SeenEntry>, +id: +List<U32>,
    +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, matched: Bool) ->
    Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>:
  GraphValidate.graph.go(Nil{}, GraphValidate.graph_raw.checked(matched, tx, id, BeefWire.BumpAt{0n}, seen, Nil{}, bumps, view, Nil{}, 1n, 1n, 0n, False{}, True{}),
    bumps, view, Nil{}, Nil{}, True{})

def lookup_second(+tx: TBytes.TransactionBytes, +seen: +List<GraphValidate.SeenEntry>, +id: +List<U32>,
    +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView) -> Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>:
  second_after_id(tx, seen, id, bumps, view, GraphValidate.seen_contains(seen, id))

def twice(+tx: TBytes.TransactionBytes, +bumps: +List<BumpWire.Bump>) -> BeefWire.BeefV2:
  +r : BeefWire.BeefV2Record = BeefWire.RawBeefV2{tx, BeefWire.BumpAt{0n}}
  BeefWire.BeefV2{bumps, [r,r]}

def reject_exact_repeat(+tx: TBytes.TransactionBytes, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView, +id: +List<U32>, +n_outputs: Nat,
    prefix: {exact_first(tx, bumps, view) == GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, n_outputs}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep},
    shape: {TBytes.valid_transaction(tx) == True{} : Bool},
    hash: {Hash.hash256(TBytes.serialize(tx)) == id : +List<U32>},
    hit: {GraphValidate.seen_contains([GraphValidate.SeenRaw{id, n_outputs}], id) == True{} : Bool}) ->
    {GraphValidate.graph_verify(twice(tx, bumps), view, Nil{}) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}:
  +seen : +List<GraphValidate.SeenEntry> = [GraphValidate.SeenRaw{id, n_outputs}]
  %Equal.sym(GraphValidate.GraphStep, exact_first(tx, bumps, view), GraphValidate.GraphStepOk{seen, Nil{}, 1n, 1n, 0n, False{}}, prefix) :
    {check_second(tx, _, bumps, view) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}
  %Equal.sym(Bool, TBytes.valid_transaction(tx), True{}, shape) :
    {second_after_shape(tx, seen, bumps, view, _) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}
  %Equal.sym(+List<U32>, Hash.hash256(TBytes.serialize(tx)), id, hash) :
    {lookup_second(tx, seen, _, bumps, view) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}
  %Equal.sym(Bool, GraphValidate.seen_contains(seen, id), True{}, hit) :
    {second_after_id(tx, seen, id, bumps, view, _) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}
  {==}


def verified_bump(+bump: BumpWire.Bump, +view: Spv.ChainView, +id: +List<U32>,
    has: {GraphValidate.bump_has_txid(bump, id) == True{} : Bool},
    +status: Spv.SpvStatus,
    verify: {Spv.spv_verify_pow(bump, view) == Done{status} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>},
    +valid: BumpValidate.ValidateOk,
    validates: {BumpValidate.validate_bump(bump) == Done{valid} : Result<&2,&2,BumpValidate.BumpValidateError,BumpValidate.ValidateOk>},
    successful: {GraphValidate.graph_bump.anchored(view, 0n, False{}, Done{status}) == GraphValidate.BumpOk{1n,False{}} : GraphValidate.BumpOutcome}) ->
    {GraphValidate.graph_bump_mode(BeefWire.BumpAt{0n}, id, [bump], view, 0n, False{}, True{}) ==
      GraphValidate.BumpOk{1n,False{}} : GraphValidate.BumpOutcome}:
  %Equal.sym(Bool, GraphValidate.bump_has_txid(bump,id), True{}, has) :
    {GraphValidate.graph_bump.walk(bump, view, 0n, False{}, True{}, _) == GraphValidate.BumpOk{1n,False{}} : GraphValidate.BumpOutcome}
  %Equal.sym(Result<&2,&2,BumpValidate.BumpValidateError,BumpValidate.ValidateOk>, BumpValidate.validate_bump(bump), Done{valid}, validates) :
    {GraphValidate.graph_bump.verify(bump,view,0n,False{},True{},_) == GraphValidate.BumpOk{1n,False{}} : GraphValidate.BumpOutcome}
  %Equal.sym(Result<&2,&2,Spv.SpvError,Spv.SpvStatus>, Spv.spv_verify_pow(bump,view), Done{status}, verify) :
    {GraphValidate.graph_bump.anchored(view,0n,False{},_) == GraphValidate.BumpOk{1n,False{}} : GraphValidate.BumpOutcome}
  successful
def tx_inputs(+tx: TBytes.TransactionBytes) -> +List<TBytes.TxInBytes>:
  match tx:
    case TBytes.TransactionBytes{_, inputs, _, _}:
      inputs

def tx_outputs(+tx: TBytes.TransactionBytes) -> +List<TBytes.TxOutBytes>:
  match tx:
    case TBytes.TransactionBytes{_, _, outputs, _}:
      outputs

def first_known(+tx: TBytes.TransactionBytes, +id: +List<U32>, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
    shape: {TBytes.valid_transaction(tx) == True{} : Bool},
    txid: {Hash.hash256(TBytes.serialize(tx)) == id : +List<U32>},
    tracking: {GraphValidate.track_outpoints(tx_inputs(tx), GraphValidate.InputsOk{Nil{}}) == GraphValidate.InputsOk{Nil{}} : GraphValidate.InputsOut},
    bump: {GraphValidate.graph_bump_mode(BeefWire.BumpAt{0n}, id, bumps, view, 0n, False{}, True{}) ==
      GraphValidate.BumpOk{1n, False{}} : GraphValidate.BumpOutcome}) ->
    {exact_first(tx, bumps, view) ==
     GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{id, List.length(&2, TBytes.TxOutBytes, tx_outputs(tx))}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}:
  match tx:
    case TBytes.TransactionBytes{v, inputs, outputs, lock}:
      first_raw_ok(inputs, outputs, v, lock, id, bumps, view, shape, txid, tracking, bump)

# Concrete transaction and chain checks supply the premises of the graph proof.
def genesis_txid() -> {Hash.hash256(TBytes.serialize(GraphValidate.fixture_tx_a())) == GraphValidate.txid_a() : +List<U32>}:
  {==}

def genesis_anchor() -> {Spv.spv_verify_pow(Spv.mainnet_genesis_bump(), Spv.mainnet_genesis_view()) ==
    Done{Spv.VerifiedHeaderChain{U64.U64{0, 0}}} : Result<&2, &2, Spv.SpvError, Spv.SpvStatus>}:
  {==}

def genesis_bumps() -> +List<BumpWire.Bump>:
  [Spv.mainnet_genesis_bump()]


def proved_genesis_bump() ->
    {GraphValidate.graph_bump_mode(BeefWire.BumpAt{0n}, GraphValidate.txid_a(), genesis_bumps(), GraphValidate.view_full(), 0n, False{}, True{}) ==
      GraphValidate.BumpOk{1n,False{}} : GraphValidate.BumpOutcome}:
  verified_bump(Spv.mainnet_genesis_bump(), GraphValidate.view_full(), GraphValidate.txid_a(), {==},
    Spv.VerifiedHeaderChain{U64.U64{0, 0}}, genesis_anchor(),
    BumpValidate.ValidateOk{U64.U64{0, 0}, 1, GraphValidate.txid_a()}, {==}, {==})

def genesis_first() ->
    {exact_first(GraphValidate.fixture_tx_a(), genesis_bumps(), GraphValidate.view_full()) ==
     GraphValidate.GraphStepOk{[GraphValidate.SeenRaw{GraphValidate.txid_a(), 1n}], Nil{}, 1n, 1n, 0n, False{}} : GraphValidate.GraphStep}:
  first_known(GraphValidate.fixture_tx_a(), GraphValidate.txid_a(), genesis_bumps(), GraphValidate.view_full(),
      {==}, genesis_txid(), {==}, proved_genesis_bump())

def genesis_pair() ->
    {GraphValidate.graph_verify(twice(GraphValidate.fixture_tx_a(), genesis_bumps()), GraphValidate.view_full(), Nil{}) ==
      Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}:
  reject_exact_repeat(GraphValidate.fixture_tx_a(), genesis_bumps(), GraphValidate.view_full(), GraphValidate.txid_a(), 1n,
    genesis_first(), {==}, genesis_txid(), {==})

# Lift the symbolic record sequence to the exact production fixture.
def same_envelope(+pkg: BeefWire.BeefV2, +tx: TBytes.TransactionBytes, +bumps: +List<BumpWire.Bump>, +view: Spv.ChainView,
    shape: {pkg == twice(tx, bumps) : BeefWire.BeefV2},
    checked: {GraphValidate.graph_verify(twice(tx, bumps), view, Nil{}) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}) ->
    {GraphValidate.graph_verify(pkg, view, Nil{}) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}:
  %Equal.sym(BeefWire.BeefV2, pkg, twice(tx, bumps), shape) :
    {GraphValidate.graph_verify(_, view, Nil{}) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}
  checked

def duplicate_genesis() ->
    {GraphValidate.graph_verify(GraphValidate.v2_dup(), GraphValidate.view_full(), Nil{}) == Fail{GraphValidate.DuplicateTxid{}} : Result<&2, &2, GraphValidate.GraphError, GraphValidate.GraphOk>}:
  same_envelope(GraphValidate.v2_dup(), GraphValidate.fixture_tx_a(), genesis_bumps(), GraphValidate.view_full(), {==}, genesis_pair())
