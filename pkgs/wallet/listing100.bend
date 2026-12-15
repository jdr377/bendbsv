import Base
import ../merkle/bump_wire.bend as BumpWire
import ../primitives/u64.bend as U64
import ../transactions/tx_bytes.bend as TxBytes
import ../transactions/beef_wire.bend as BeefWire
import ../merkle/spv.bend as Spv
import ./queries100.bend as WQ
import ../transactions/beef_ops.bend as BeefOps
import ./actions100.bend as Actions100

# A listing returns ordinary multi-root BEEF. Bind each row to an
# actual raw output, then retain only the closure of the requested page.
def listing_roots(rows: +List<WQ.OutputRow>) -> +List<+List<U32>>:
  match rows:
    case Nil{}: Nil{}
    case WQ.OutputRow{id, _, _, _, _, _, _} <> t: Con{id, listing_roots(t)}

def listing_amount(sats: U64.U64, output: Maybe<&2, TxBytes.TxOutBytes>) -> Bool:
  match output:
    case None{}: False{}
    case Some{TxBytes.TxOutBytes{amount, _}}: Actions100.bytes_eq(amount, U64.to_le_bytes(sats))

def listing_tx(id: +List<U32>, idx: U32, sats: U64.U64, +tx: TxBytes.TransactionBytes) -> Bool:
  match tx:
    case TxBytes.TransactionBytes{_, _, outs, _}:
      Actions100.bytes_eq(id, TxBytes.txid(tx)) && listing_amount(sats, Actions100.nth_tx_output(outs, idx))

def listing_record(+id: +List<U32>, +idx: U32, +sats: U64.U64, records: +List<BeefWire.BeefV2Record>, found: Bool) -> Bool:
  match records found:
    case _ True{}: True{}
    case Nil{} False{}: False{}
    case BeefWire.TxidOnlyV2{_} <> rest False{}: listing_record(id, idx, sats, rest, False{})
    case BeefWire.RawBeefV2{+tx, _} <> rest False{}:
      listing_record(id, idx, sats, rest, listing_tx(id, idx, sats, tx))

def listing_bound(rows: +List<WQ.OutputRow>, +records: +List<BeefWire.BeefV2Record>) -> Bool:
  match rows:
    case Nil{}: True{}
    case WQ.OutputRow{id, idx, _, _, sats, _, _} <> t:
      listing_record(id, idx, sats, records, False{}) && listing_bound(t, records)

# extract_roots keeps the original proof table. Remove proofs outside
# the requested closure and renumber every retained record before export.
def proof_used(+i: Nat, rows: +List<BeefWire.BeefV2Record>) -> Bool:
  match rows:
    case Nil{}: False{}
    case BeefWire.RawBeefV2{_, BeefWire.BumpAt{idx}} <> t:
      Nat.is_eq(i, idx) || proof_used(i, t)
    case _ <> t: proof_used(i, t)

def take_proof(keep: Bool, proof: BumpWire.Bump, rest: +List<BumpWire.Bump>) -> +List<BumpWire.Bump>:
  match keep:
    case True{}: Con{proof, rest}
    case False{}: rest

def page_proofs(proofs: +List<BumpWire.Bump>, +i: Nat, +rows: +List<BeefWire.BeefV2Record>) -> +List<BumpWire.Bump>:
  match proofs:
    case Nil{}: Nil{}
    case h <> t: take_proof(proof_used(i, rows), h, page_proofs(t, (i + 1n : Nat), rows))

def listing_serialized(r: Result<&2, &2, BeefWire.BeefWireError, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match r:
    case Done{+bs}: Some{bs}
    case Fail{_}: None{}

def listing_remapped(proofs: +List<BumpWire.Bump>, r: Result<&2, &2, BeefOps.MergeError, +List<BeefWire.BeefV2Record>>) -> Maybe<&2, +List<U32>>:
  match r:
    case Fail{_}: None{}
    case Done{+records}: listing_serialized(BeefWire.serialize_v2(BeefWire.BeefV2{proofs, records}))

def listing_compact(+proofs: +List<BumpWire.Bump>, packet: BeefWire.BeefV2) -> Maybe<&2, +List<U32>>:
  match packet:
    case BeefWire.BeefV2{old, records}: listing_remapped(proofs, BeefOps.remap_records(records, old, proofs))

def listing_packet(valid: Bool, +packet: BeefWire.BeefV2) -> Maybe<&2, +List<U32>>:
  match valid:
    case False{}: None{}
    case True{}:
      match packet:
        case BeefWire.BeefV2{proofs, records}: listing_compact(page_proofs(proofs, 0n, records), packet)

def listing_extracted(rows: +List<WQ.OutputRow>, result: Result<&2, &2, BeefOps.MergeError, BeefWire.BeefV2>) -> Maybe<&2, +List<U32>>:
  match result:
    case Fail{_}: None{}
    case Done{+packet}:
      match packet:
        case BeefWire.BeefV2{_, records}:
          listing_packet(listing_bound(rows, records), packet)

def listing_parsed(+rows: +List<WQ.OutputRow>, view: Spv.ChainView, result: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>) -> Maybe<&2, +List<U32>>:
  match result:
    case Fail{_}: None{}
    case Done{packet}: listing_extracted(rows, BeefOps.extract_roots(packet, listing_roots(rows), Nil{}, view))

def page_beef(rows: +List<WQ.OutputRow>, view: Spv.ChainView, bytes: +List<U32>) -> Maybe<&2, +List<U32>>:
  listing_parsed(rows, view, BeefWire.deserialize_v2_checked(bytes))
