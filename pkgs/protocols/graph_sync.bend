import Base
import ../primitives/u64.bend as U64
import ./common.bend as Common
import ../merkle/bump_wire.bend as Bump
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as Package
import ../transactions/beef_validate.bend as Graph
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as Value

# ==============================================================================
# BRC-76 / BRC-83 graph synchronization boundaries (bsv-plan-cat-graph-sync)
# References: ReferenceRepos/BRCs/transactions/0076.md (GASP)
#             ReferenceRepos/BRCs/transactions/0083.md (Scalable processing)
#
# WHAT THIS MODULE IS
#   * BRC-76 (GASP — Graph Aware Sync Protocol): the named frontier boundary.
#     Typed Inventory records (outpoint, raw tx presence, proof presence,
#     metadata presence, spent inputs with metadata hashes), and one pure
#     next-step decision:
#       - Unknown{} (Alice lacks the transaction)      -> RequestTransaction{}
#       - Known{}  (Alice has it; metadata matches)     -> NoAction{}
#       - KnownDifferentMetadata{}                        -> RequestMetadata{}
#     scan_inv verifies the raw transaction and output index. A BRC-74 BUMP
#     proves direct inclusion; an Atomic BEEF proves the subject's reachable
#     ancestry and validates spends against parent outputs. Step 6 ignores errors.
#   * BRC-83 (Scalable Transaction Processing): role/context requirements and
#     typed frontier records for an aggregation summary are recorded in
#     planning/requirements/graph-sync.md. BRC-83 is descriptive — it defines
#     roles, trust boundaries and merkle-root/fee aggregation invariants, and
#     specifies no wire format. No wire format is invented here.
#   * Chain selection, transport, Bloom filters and storage are host inputs.
#     A mined-output verdict covers neither metadata nor unspentness.
#   * The GASP reply hierarchy (metadata hash requests, preimage requests)
#     is modeled as presence flags and hashes only, never as bytes computed
#     here.
# ==============================================================================

# ==============================================================================
# BRC-76 (GASP)
# ==============================================================================

type InvOutpoint is Data:
  InvOutpoint{txid: +List<U32>, vout: U32}

type InvSpentInput is Data:
  InvSpentInput{prev: InvOutpoint, metadata_hash: +List<U32>}

type InvProof is Data:
  MinedBump{bytes: +List<U32>}
  AtomicAncestry{bytes: +List<U32>}

type InvRecord is Data:
  InvRecord{outpoint: InvOutpoint, raw_tx: Maybe<&2, +List<U32>>, proof: Maybe<&2, InvProof>, metadata: Maybe<&2, +List<U32>>, spent: +List<InvSpentInput>}

type InvError is Data:
  OutpointTxid{}
  SpentTxid{}
  SpentMetadataHash{}
  MetadataHash{}
  RawTransactionBytes{}
  ProofBytes{}

type InvOk is Data:
  InvOk{}

def inv_error_tag(+e: InvError) -> U32:
  match e:
    case OutpointTxid{}:
      1
    case SpentTxid{}:
      2
    case SpentMetadataHash{}:
      3
    case MetadataHash{}:
      4
    case RawTransactionBytes{}:
      5
    case ProofBytes{}:
      6

# --- shared helpers ---

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def outpoint_ok(o: InvOutpoint) -> Bool:
  match o:
    case InvOutpoint{txid, vout}:
      Common.outpoint_ok(txid, vout)

def metadata_ok(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{bs}:
      Common.hash32_ok(bs)

def spent_input_prev_ok(s: InvSpentInput) -> Bool:
  match s:
    case InvSpentInput{prev, metadata_hash}:
      outpoint_ok(prev)

def spent_input_hash_ok(s: InvSpentInput) -> Bool:
  match s:
    case InvSpentInput{prev, metadata_hash}:
      Common.hash32_ok(metadata_hash)

def spent_prev_ok(+xs: +List<InvSpentInput>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      spent_prev_ok(t, andb(ok, spent_input_prev_ok(h)))

def spent_hash_ok(+xs: +List<InvSpentInput>, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      spent_hash_ok(t, andb(ok, spent_input_hash_ok(h)))



def inv_proof_bytes_ok(proof: Maybe<&2, InvProof>) -> Bool:
  match proof:
    case None{}: True{}
    case Some{MinedBump{bytes}}: Common.bytes_ok(bytes)
    case Some{AtomicAncestry{bytes}}: Common.bytes_ok(bytes)

def inv_proof_bytes_check(ok: Bool) -> Result<&2, &2, InvError, InvOk>:
  match ok:
    case False{}: Fail{ProofBytes{}}
    case True{}: Done{InvOk{}}

def inv_raw_bytes_ok(raw: Maybe<&2, +List<U32>>) -> Bool:
  match raw:
    case None{}: True{}
    case Some{bytes}: Common.bytes_ok(bytes)

def inv_attachment_bytes_ok(raw_ok: Bool, proof: Maybe<&2, InvProof>) -> Result<&2, &2, InvError, InvOk>:
  match raw_ok:
    case False{}: Fail{RawTransactionBytes{}}
    case True{}: inv_proof_bytes_check(inv_proof_bytes_ok(proof))

def inv_ok.meta(meta: Bool) -> Result<&2, &2, InvError, InvOk>:
  match meta:
    case False{}:
      Fail{MetadataHash{}}
    case True{}:
      Done{InvOk{}}

def inv_ok.hash(hash_ok: Bool, meta_ok: Bool) -> Result<&2, &2, InvError, InvOk>:
  match hash_ok:
    case False{}:
      Fail{SpentMetadataHash{}}
    case True{}:
      inv_ok.meta(meta_ok)

def inv_ok.prev(prev_ok: Bool, hash_ok: Bool, meta_ok: Bool) -> Result<&2, &2, InvError, InvOk>:
  match prev_ok:
    case False{}:
      Fail{SpentTxid{}}
    case True{}:
      inv_ok.hash(hash_ok, meta_ok)

def inv_ok.fin(item_ok: Bool, prev_ok: Bool, hash_ok: Bool, meta_ok: Bool) -> Result<&2, &2, InvError, InvOk>:
  match item_ok:
    case False{}:
      Fail{OutpointTxid{}}
    case True{}:
      inv_ok.prev(prev_ok, hash_ok, meta_ok)

def inv_ok(+record: InvRecord) -> Result<&2, &2, InvError, InvOk>:
  match record:
    case InvRecord{outpoint, raw_tx, proof, metadata, spent}:
      +item_ok = outpoint_ok(outpoint)
      +prev_ok = spent_prev_ok(spent, True{})
      +hash_ok = spent_hash_ok(spent, True{})
      +meta_ok = metadata_ok(metadata)
      do Result<&2, &2, InvError, InvOk>:
        _ : InvOk <- inv_ok.fin(item_ok, prev_ok, hash_ok, meta_ok)
        valid : InvOk <- inv_attachment_bytes_ok(inv_raw_bytes_ok(raw_tx), proof)
        return valid

# --- pure next-step decision (BRC-76 §Step 4) ---

type ItemKnowledge is Data:
  Unknown{}
  Known{}
  KnownDifferentMetadata{}

type SyncDecision is Data:
  NoAction{}
  RequestTransaction{}
  RequestMetadata{}

def gasp_decide(+knowledge: ItemKnowledge) -> SyncDecision:
  match knowledge:
    case Unknown{}:
      RequestTransaction{}
    case Known{}:
      NoAction{}
    case KnownDifferentMetadata{}:
      RequestMetadata{}

# BRC-76 Step 4 knowledge derivation from local presence and metadata-hash comparison (bsv-79e9.13).
def gasp_derive_knowledge(has_tx: Bool, metadata_matches: Bool) -> ItemKnowledge:
  match has_tx metadata_matches:
    case False{} _:
      Unknown{}
    case True{} True{}:
      Known{}
    case True{} False{}:
      KnownDifferentMetadata{}

def gasp_next_step(has_tx: Bool, metadata_matches: Bool) -> SyncDecision:
  gasp_decide(gasp_derive_knowledge(has_tx, metadata_matches))

# BRC-76 Step 3 input binding: verify the INV spent-input list matches the actual
# parsed transaction inputs in order (count + prevout txid + prevout vout).
def inv_inputs_match(+ins: +List<Tx.TxInBytes>, +spent: +List<InvSpentInput>) -> Bool:
  match ins spent:
    case Nil{} Nil{}:
      True{}
    case Tx.TxInBytes{Prevout.Outpoint{ptx, pv}, _, _} <> it InvSpentInput{InvOutpoint{stx, sv}, _} <> st:
      andb(andb(Common.bytes_eq(ptx, stx), U32.is_eq(pv, sv)), inv_inputs_match(it, st))
    case _ _:
      False{}

def inv_inputs_bound.parsed(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +spent: +List<InvSpentInput>) -> Bool:
  match tx:
    case Fail{_}:
      False{}
    case Done{Tx.TransactionBytes{_, inputs, _, _}}:
      inv_inputs_match(inputs, spent)

def inv_inputs_bound(+raw: +List<U32>, +spent: +List<InvSpentInput>) -> Bool:
  inv_inputs_bound.parsed(Tx.deserialize_transaction(raw), spent)

def sync_decision_str(d: SyncDecision) -> String:
  match d:
    case NoAction{}:
      "NoAction"
    case RequestTransaction{}:
      "RequestTransaction"
    case RequestMetadata{}:
      "RequestMetadata"

def item_knowledge_str(+k: ItemKnowledge) -> String:
  match k:
    case Unknown{}:
      "Unknown"
    case Known{}:
      "Known"
    case KnownDifferentMetadata{}:
      "KnownDifferentMetadata"

# BRC-76 steps 3 and 6. The local mined-output profile accepts a BRC-74
# attachment. The outpoint txid and the marked leaf use wire byte order.
type ScanOutcome is Data:
  Accepted{}
  Rejected{}

def scan_inv.anchored(checked: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>) -> ScanOutcome:
  match checked:
    case Done{Spv.VerifiedHeaderChain{_}}:
      Accepted{}
    case _:
      Rejected{}

def scan_inv.bound(bound: Bool, bump: Bump.Bump, view: Spv.ChainView) -> ScanOutcome:
  match bound:
    case False{}:
      Rejected{}
    case True{}:
      scan_inv.anchored(Spv.spv_verify_pow(bump, view))

def scan_inv.bump(path: Result<&2, &2, Bump.BumpError, Bump.Bump>, id: +List<U32>, view: Spv.ChainView) -> ScanOutcome:
  match path:
    case Fail{_}:
      Rejected{}
    case Done{+bump}:
      scan_inv.bound(Graph.bump_has_txid(bump, id), bump, view)

def scan_inv.subject(matches: Bool) -> ScanOutcome:
  match matches:
    case True{}:
      Accepted{}
    case False{}:
      Rejected{}

def scan_inv.package(verified: Result<&2, &2, Package.PackageError, Package.PackageResult>, id: +List<U32>) -> ScanOutcome:
  match verified:
    case Done{Package.FullSpvVerified{subject, _}}:
      scan_inv.subject(Common.bytes_eq(id, subject))
    case Fail{_}:
      Rejected{}

def scan_inv.evidence(matches: Bool, proof: InvProof, +id: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> ScanOutcome:
  match matches proof:
    case True{} MinedBump{bytes}:
      scan_inv.bump(Bump.parse_bump(bytes), id, view)
    case True{} AtomicAncestry{bytes}:
      scan_inv.package(Package.verify_atomic_spv(bytes, view, policy), id)
    case False{} _:
      Rejected{}

def scan_inv.output(output: Maybe<Tx.TxOutBytes>, txid: +List<U32>, +id: +List<U32>, proof: InvProof, view: Spv.ChainView, policy: Package.PackagePolicy) -> ScanOutcome:
  match output:
    case None{}:
      Rejected{}
    case Some{_}:
      scan_inv.evidence(Common.bytes_eq(txid, id), proof, id, view, policy)

def scan_inv.parsed(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, point: InvOutpoint, proof: InvProof, view: Spv.ChainView, policy: Package.PackagePolicy) -> ScanOutcome:
  match tx point:
    case Done{Tx.TransactionBytes{version, inputs, +outputs, locktime}} InvOutpoint{id, index}:
      +txid = Tx.txid(Tx.TransactionBytes{version, inputs, outputs, locktime})
      scan_inv.output(Value.find_output_at(outputs, index, 0), txid, id, proof, view, policy)
    case _ _:
      Rejected{}

def scan_inv(point: InvOutpoint, raw: Maybe<&2, +List<U32>>, proof: Maybe<&2, InvProof>, view: Spv.ChainView, policy: Package.PackagePolicy) -> ScanOutcome:
  match raw proof:
    case Some{bytes} Some{attachment}:
      scan_inv.parsed(Tx.deserialize_transaction(bytes), point, attachment, view, policy)
    case _ _:
      Rejected{}

def scan_inv_str(o: ScanOutcome) -> String:
  match o:
    case Accepted{}:
      "Accepted"
    case Rejected{}:
      "Rejected"

# ==============================================================================
# BRC-83 (Scalable Transaction Processing) — typed role/context requirements
#
# BRC-83 is descriptive: it defines PoP edge validators, regional aggregators,
# global aggregation/block assembly and a notifier chain down to end-users. It
# defines no wire format. This module validates a caller-supplied role against
# the caller-supplied context, as the BRC's roles demand. All network, merkle
# and block-template operations are ADAPTER duties (ports below); no wire
# format, subtree format or fee encoding is invented here.
# Requirement table (recorded in planning/requirements/graph-sync.md):
#   PopEdgeValidator:   subtree merkle root + summed fees (miners)
#   RegionalAggregator: subtree merkle root + summed fees (aggregated)
#   GlobalAggregator:   graph consistency + valid PoW header
#   BlockAssembler:     graph consistency + valid PoW header
#   DownstreamNotifier: children notified (merkle/provenance cascade)
# ==============================================================================

type AggregationRole is Data:
  PopEdgeValidator{}
  RegionalAggregator{}
  GlobalAggregator{}
  BlockAssembler{}
  DownstreamNotifier{}

type RoleContext is Data:
  RoleContext{merkle_root_present: Bool, fees_summed: Bool, graph_consistent: Bool, pow_valid: Bool, children_notified: Bool}

type RoleContextError is Data:
  MissingMerkleRoot{}
  MissingFeesSum{}
  MissingGraphConsistency{}
  MissingValidPow{}
  MissingChildNotification{}

type RoleContextOk is Data:
  RoleContextOk{}

def role_context_edge.fees(fees_summed: Bool) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match fees_summed:
    case False{}:
      Fail{MissingFeesSum{}}
    case True{}:
      Done{RoleContextOk{}}

def role_context_edge.merkle(merkle_root_present: Bool, fees_summed: Bool) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match merkle_root_present:
    case False{}:
      Fail{MissingMerkleRoot{}}
    case True{}:
      role_context_edge.fees(fees_summed)

def role_context_graph.pow(pow_valid: Bool) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match pow_valid:
    case False{}:
      Fail{MissingValidPow{}}
    case True{}:
      Done{RoleContextOk{}}

def role_context_graph.consistency(graph_consistent: Bool, pow_valid: Bool) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match graph_consistent:
    case False{}:
      Fail{MissingGraphConsistency{}}
    case True{}:
      role_context_graph.pow(pow_valid)

def role_context_notify.check(children_notified: Bool) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match children_notified:
    case False{}:
      Fail{MissingChildNotification{}}
    case True{}:
      Done{RoleContextOk{}}

def role_context_edge(+ctx: RoleContext) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match ctx:
    case RoleContext{merkle_root_present, fees_summed, graph_consistent, pow_valid, children_notified}:
      role_context_edge.merkle(merkle_root_present, fees_summed)

def role_context_graph(+ctx: RoleContext) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match ctx:
    case RoleContext{merkle_root_present, fees_summed, graph_consistent, pow_valid, children_notified}:
      role_context_graph.consistency(graph_consistent, pow_valid)

def role_context_notify(+ctx: RoleContext) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match ctx:
    case RoleContext{merkle_root_present, fees_summed, graph_consistent, pow_valid, children_notified}:
      role_context_notify.check(children_notified)

def role_context_finish(+role: AggregationRole, +ctx: RoleContext) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  match role:
    case PopEdgeValidator{}:
      role_context_edge(ctx)
    case RegionalAggregator{}:
      role_context_edge(ctx)
    case GlobalAggregator{}:
      role_context_graph(ctx)
    case BlockAssembler{}:
      role_context_graph(ctx)
    case DownstreamNotifier{}:
      role_context_notify(ctx)

def role_context_ok(+role: AggregationRole, +ctx: RoleContext) -> Result<&2, &2, RoleContextError, RoleContextOk>:
  role_context_finish(role, ctx)

# ==============================================================================
# Host ports
# ==============================================================================

type SyncPortAvailability is Data:
  SyncUnavailable{}
  SyncAvailable{}
  SyncUnsupported{}

def network_sync_availability() -> SyncPortAvailability:
  SyncUnavailable{}

def bloom_filter_availability() -> SyncPortAvailability:
  # BRC-76 gives the role of the filter without pinning its wire encoding.
  SyncUnsupported{}

def merkle_verify_availability() -> SyncPortAvailability:
  SyncAvailable{}

def inv_deliver_availability() -> SyncPortAvailability:
  SyncUnavailable{}

def branch_sync_availability() -> SyncPortAvailability:
  SyncUnavailable{}

def sync_port_str(+p: SyncPortAvailability) -> String:
  match p:
    case SyncUnavailable{}:
      "unavailable"
    case SyncAvailable{}:
      "available"
    case SyncUnsupported{}:
      "unsupported"
