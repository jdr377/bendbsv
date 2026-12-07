import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/transactions/tx_bytes.bend as TBytes
import ../pkgs/transactions/beef_validate.bend as BeefValidate
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/bsv21_validate.bend as BV

# ==============================================================================
# Native conformance runner for BSV-21 validity proofs (bsv-plan-bsv21-validity)
# ==============================================================================

def nib_char.pick(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char.pick(n, U32.is_lt(n, 10))

def byte_str(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> t:
      SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), byte_str(t)}}

def u32_dec.go(fuel: Nat, is_zero: Bool, +v: U32, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match is_zero:
        case True{}:
          acc
        case False{}:
          +q = U32.div(v, 10)
          +r = U32.mod(v, 10)
          u32_dec.go(p, U32.is_eq(q, 0), q, SCon{Chr{U32.add(48, r)}, acc})

def u32_str.pick(is_zero: Bool, +v: U32) -> String:
  match is_zero:
    case True{}:
      "0"
    case False{}:
      u32_dec.go(10n, False{}, v, SNil{})

def u32_str(+v: U32) -> String:
  u32_str.pick(U32.is_eq(v, 0), v)

def nat_str(+n: Nat) -> String:
  u32_str(U32.from_nat(n))

def bool_str(b: Bool) -> String:
  match b:
    case True{}:
      "1"
    case False{}:
      "0"

def status_str(s: BeefValidate.GraphStatus) -> String:
  match s:
    case BeefValidate.GraphVerified{}:
      "GraphVerified"
    case BeefValidate.GraphStructural{}:
      "GraphStructural"
    case BeefValidate.GraphUntrustedAnchor{}:
      "GraphUntrustedAnchor"
    case BeefValidate.GraphKnownAssumed{}:
      "GraphKnownAssumed"

def env_str(e: BV.EnvelopeKind) -> String:
  match e:
    case BV.SubjectBeefEnv{_}:
      "Subject"
    case BV.OutpointBeefEnv{_}:
      "Outpoint"
    case BV.BareBeefEnv{}:
      "Bare"

def ver_str(v: BV.BeefVersionKind) -> String:
  match v:
    case BV.BeefV1Kind{}:
      "V1"
    case BV.BeefV2Kind{}:
      "V2"

def kind_str(k: BV.TokenKind) -> String:
  match k:
    case BV.DeployMint{}:
      "DeployMint"
    case BV.DeployAuth{}:
      "DeployAuth"
    case BV.Mint{}:
      "Mint"
    case BV.Auth{}:
      "Auth"
    case BV.Transfer{}:
      "Transfer"
    case BV.Burn{}:
      "Burn"
    case BV.BinaryValue{}:
      "BinaryValue"

def enc_str(e: BV.TokenEncoding) -> String:
  match e:
    case BV.JsonBsv21{}:
      "Json"
    case BV.BinaryOneColor{}:
      "Bin"

def err_str(e: BV.Bsv21ValidError) -> String:
  match e:
    case BV.BadEnvelope{}:
      "BadEnvelope"
    case BV.AtomicBeefForbidden{}:
      "AtomicBeefForbidden"
    case BV.BadBeefWire{_}:
      "BadBeefWire"
    case BV.BeefGraphInvalid{_}:
      "BeefGraphInvalid"
    case BV.UntrustedSpvAnchor{st}:
      "UntrustedSpvAnchor:" ++ status_str(st)
    case BV.MissingSubjectTx{}:
      "MissingSubjectTx"
    case BV.SubjectOutOfRange{}:
      "SubjectOutOfRange"
    case BV.NotBsv21Output{}:
      "NotBsv21Output"
    case BV.InvalidOperation{}:
      "InvalidOperation"
    case BV.DuplicateInput{}:
      "DuplicateInput"
    case BV.CycleDetected{}:
      "CycleDetected"
    case BV.MissingAncestry{}:
      "MissingAncestry"
    case BV.ConservationViolation{}:
      "ConservationViolation"
    case BV.MissingAuthority{}:
      "MissingAuthority"
    case BV.AmountOverflow{}:
      "AmountOverflow"
    case BV.ResourceLimit{}:
      "ResourceLimit"
    case BV.BasketIneligible{}:
      "BasketIneligible"
    case BV.UnverifiedClaimRejected{}:
      "UnverifiedClaimRejected"

def subject_str(s: BV.ProvenSubject) -> String:
  match s:
    case BV.ProvenSubject{_, BV.TokenId{tid, tvout}, kind, U64.U64{lo, hi}, enc}:
      byte_str(tid) ++ "_" ++ u32_str(tvout) ++ ":" ++ kind_str(kind) ++ ":" ++ u32_str(lo) ++ "_" ++ u32_str(hi) ++ ":" ++ enc_str(enc)

def subjects_str(+xs: +List<BV.ProvenSubject>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case h <> Nil{}:
      subject_str(h)
    case h <> t:
      subject_str(h) ++ "," ++ subjects_str(t)

def report_str(r: Result<&2, &2, BV.Bsv21ValidError, BV.ProofReport>) -> String:
  match r:
    case Fail{e}:
      "ERR:" ++ err_str(e)
    case Done{BV.ProofReport{env, ver, status, n_rec, n_anc, _, _, hits, subjects}}:
      "OK:" ++ env_str(env) ++ ":" ++ ver_str(ver) ++ ":" ++ status_str(status) ++ ":" ++ nat_str(n_rec) ++ ":" ++ nat_str(n_anc) ++ ":" ++ bool_str(Nat.is_le(1n, hits)) ++ ":" ++ subjects_str(subjects)

# ==============================================================================
# Binary deserializers for fixture arguments (no JSON in Bend)
# ==============================================================================

def bytes_to_str(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +h <> t:
      SCon{Chr{h}, bytes_to_str(t)}

def le32(+bs: +List<U32>) -> U32:
  BV.le32_scan(bs, 0, 1)

def read_u64_le.go(pair: BV.PairBytes) -> U64.U64:
  match pair:
    case BV.PairBytes{lo_bs, hi_bs}:
      U64.U64{le32(lo_bs), le32(hi_bs)}

def read_u64_le(+bs: +List<U32>) -> U64.U64:
  read_u64_le.go(BV.take_keep(bs, 4n))

type OutIter is Data:
  OutIterNext{rest: +List<U32>, acc: +List<BV.OutpointKey>}

def out_step_v(p2: BV.PairBytes, +txid: +List<U32>, +acc: +List<BV.OutpointKey>) -> OutIter:
  match p2:
    case BV.PairBytes{vout_bs, r2}:
      OutIterNext{r2, Con{BV.OutpointKey{txid, le32(vout_bs)}, acc}}

def out_step_t(p1: BV.PairBytes, +acc: +List<BV.OutpointKey>) -> OutIter:
  match p1:
    case BV.PairBytes{txid, r1}:
      out_step_v(BV.take_keep(r1, 4n), txid, acc)

def parse_outpoints.go(fuel: Nat, it: OutIter) -> +List<BV.OutpointKey>:
  match fuel:
    case 0n:
      match it:
        case OutIterNext{_, acc}:
          List.reverse(&2, BV.OutpointKey, acc)
    case 1n+p:
      match it:
        case OutIterNext{bs, acc}:
          match bs:
            case Nil{}:
              List.reverse(&2, BV.OutpointKey, acc)
            case _:
              parse_outpoints.go(p, out_step_t(BV.take_keep(bs, 32n), acc))

def parse_outpoints(+bs: +List<U32>) -> +List<BV.OutpointKey>:
  parse_outpoints.go(128n, OutIterNext{bs, Nil{}})

type TxidIter is Data:
  TxidIterNext{rest: +List<U32>, acc: +List<+List<U32>>}

def txid_step(p1: BV.PairBytes, +acc: +List<+List<U32>>) -> TxidIter:
  match p1:
    case BV.PairBytes{txid, rest}:
      TxidIterNext{rest, Con{txid, acc}}

def parse_txids.go(fuel: Nat, it: TxidIter) -> +List<+List<U32>>:
  match fuel:
    case 0n:
      match it:
        case TxidIterNext{_, acc}:
          List.reverse(&2, +List<U32>, acc)
    case 1n+p:
      match it:
        case TxidIterNext{bs, acc}:
          match bs:
            case Nil{}:
              List.reverse(&2, +List<U32>, acc)
            case _:
              parse_txids.go(p, txid_step(BV.take_keep(bs, 32n), acc))

def parse_txids(+bs: +List<U32>) -> +List<+List<U32>>:
  parse_txids.go(128n, TxidIterNext{bs, Nil{}})

def parse_one_header.p6(pair: BV.PairBytes, ver: U32, +prev: +List<U32>, +mr: +List<U32>, ts: U32, bits: U32) -> Spv.BlockHeader:
  match pair:
    case BV.PairBytes{nonce_bs, _}:
      Spv.BlockHeader{ver, prev, mr, ts, bits, le32(nonce_bs)}

def parse_one_header.p5(pair: BV.PairBytes, ver: U32, +prev: +List<U32>, +mr: +List<U32>, ts: U32) -> Spv.BlockHeader:
  match pair:
    case BV.PairBytes{bits_bs, r}:
      parse_one_header.p6(BV.take_keep(r, 4n), ver, prev, mr, ts, le32(bits_bs))

def parse_one_header.p4(pair: BV.PairBytes, ver: U32, +prev: +List<U32>, +mr: +List<U32>) -> Spv.BlockHeader:
  match pair:
    case BV.PairBytes{ts_bs, r}:
      parse_one_header.p5(BV.take_keep(r, 4n), ver, prev, mr, le32(ts_bs))

def parse_one_header.p3(pair: BV.PairBytes, ver: U32, +prev: +List<U32>) -> Spv.BlockHeader:
  match pair:
    case BV.PairBytes{mr, r}:
      parse_one_header.p4(BV.take_keep(r, 4n), ver, prev, mr)

def parse_one_header.p2(pair: BV.PairBytes, ver: U32) -> Spv.BlockHeader:
  match pair:
    case BV.PairBytes{prev, r}:
      parse_one_header.p3(BV.take_keep(r, 32n), ver, prev)

def parse_one_header.p1(pair: BV.PairBytes) -> Spv.BlockHeader:
  match pair:
    case BV.PairBytes{ver_bs, r}:
      parse_one_header.p2(BV.take_keep(r, 32n), le32(ver_bs))

def parse_one_header(+bs: +List<U32>) -> Spv.BlockHeader:
  parse_one_header.p1(BV.take_keep(bs, 4n))

type HdrIter is Data:
  HdrIterNext{rest: +List<U32>, acc: +List<Spv.BlockHeader>}

def hdr_step(p1: BV.PairBytes, +acc: +List<Spv.BlockHeader>) -> HdrIter:
  match p1:
    case BV.PairBytes{hdr_bs, rest}:
      HdrIterNext{rest, Con{parse_one_header(hdr_bs), acc}}

def parse_headers.go(fuel: Nat, it: HdrIter) -> +List<Spv.BlockHeader>:
  match fuel:
    case 0n:
      match it:
        case HdrIterNext{_, acc}:
          List.reverse(&2, Spv.BlockHeader, acc)
    case 1n+p:
      match it:
        case HdrIterNext{bs, acc}:
          match bs:
            case Nil{}:
              List.reverse(&2, Spv.BlockHeader, acc)
            case _:
              parse_headers.go(p, hdr_step(BV.take_keep(bs, 80n), acc))

def parse_chain_view.base(pair: BV.PairBytes, +anch: Spv.AnchorOption) -> Spv.ChainView:
  match pair:
    case BV.PairBytes{base_bs, hdrs_bs}:
      Spv.ChainView{anch, read_u64_le(base_bs), parse_headers.go(64n, HdrIterNext{hdrs_bs, Nil{}})}

def parse_chain_view.anch_id(pair: BV.PairBytes, +ah: U64.U64) -> Spv.ChainView:
  match pair:
    case BV.PairBytes{aid, rest}:
      parse_chain_view.base(BV.take_keep(rest, 8n), Spv.Anchor{Spv.TrustedAnchor{ah, aid}})

def parse_chain_view.anch_h(pair: BV.PairBytes) -> Spv.ChainView:
  match pair:
    case BV.PairBytes{ah_bs, rest}:
      parse_chain_view.anch_id(BV.take_keep(rest, 32n), read_u64_le(ah_bs))

def parse_chain_view.flag(has_anch: Bool, +rest: +List<U32>) -> Spv.ChainView:
  match has_anch:
    case True{}:
      parse_chain_view.anch_h(BV.take_keep(rest, 8n))
    case False{}:
      parse_chain_view.base(BV.take_keep(rest, 8n), Spv.NoAnchor{})

def parse_chain_view(+bs: +List<U32>) -> Spv.ChainView:
  match bs:
    case Nil{}:
      Spv.ChainView{Spv.NoAnchor{}, U64.U64{0, 0}, Nil{}}
    case +flag <> rest:
      parse_chain_view.flag(U32.is_eq(flag, 1), rest)

def parse_ctx_from_policy(+view: Spv.ChainView, +known: +List<+List<U32>>, +pol: +List<U32>) -> BV.ProofContext:
  match pol:
    case +req <> rest:
      BV.ProofContext{view, known, U32.is_eq(req, 1), U32.to_nat(le32(rest))}
    case Nil{}:
      BV.ProofContext{view, known, True{}, 1024n}

def parse_status_code(c: U32) -> BeefValidate.GraphStatus:
  match c:
    case 0:
      BeefValidate.GraphVerified{}
    case 1:
      BeefValidate.GraphStructural{}
    case 2:
      BeefValidate.GraphUntrustedAnchor{}
    case _:
      BeefValidate.GraphKnownAssumed{}

def parse_bag_tx(r: Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>, +txid: +List<U32>, +acc: +List<BV.BagEntry>) -> +List<BV.BagEntry>:
  match r:
    case Done{tx}:
      Con{BV.BagRaw{txid, tx}, acc}
    case Fail{_}:
      acc

type BagIter is Data:
  BagIterNext{rest: +List<U32>, acc: +List<BV.BagEntry>}

def bag_step_raw.body(p3: BV.PairBytes, +txid: +List<U32>, +acc: +List<BV.BagEntry>) -> BagIter:
  match p3:
    case BV.PairBytes{tx_bs, rest}:
      BagIterNext{rest, parse_bag_tx(TBytes.deserialize_checked(tx_bs), txid, acc)}

def bag_step_raw.len(p2: BV.PairBytes, +txid: +List<U32>, +acc: +List<BV.BagEntry>) -> BagIter:
  match p2:
    case BV.PairBytes{len_bs, r2}:
      bag_step_raw.body(BV.take_keep(r2, U32.to_nat(le32(len_bs))), txid, acc)

def bag_step_kind(is_raw: Bool, +txid: +List<U32>, +r1: +List<U32>, +acc: +List<BV.BagEntry>) -> BagIter:
  match is_raw:
    case True{}:
      bag_step_raw.len(BV.take_keep(r1, 4n), txid, acc)
    case False{}:
      BagIterNext{r1, Con{BV.BagTxidOnly{txid}, acc}}

def bag_step_id(p1: BV.PairBytes, +tag: U32, +acc: +List<BV.BagEntry>) -> BagIter:
  match p1:
    case BV.PairBytes{txid, r1}:
      bag_step_kind(U32.is_eq(tag, 0), txid, r1, acc)

def parse_bag.go(fuel: Nat, it: BagIter) -> +List<BV.BagEntry>:
  match fuel:
    case 0n:
      match it:
        case BagIterNext{_, acc}:
          List.reverse(&2, BV.BagEntry, acc)
    case 1n+p:
      match it:
        case BagIterNext{bs, acc}:
          match bs:
            case Nil{}:
              List.reverse(&2, BV.BagEntry, acc)
            case +tag <> r0:
              parse_bag.go(p, bag_step_id(BV.take_keep(r0, 32n), tag, acc))

def parse_bag(+bs: +List<U32>) -> +List<BV.BagEntry>:
  parse_bag.go(64n, BagIterNext{bs, Nil{}})

type TagIter is Data:
  TagIterNext{rest: +List<U32>, acc: +List<String>}

def tag_step_body(p2: BV.PairBytes, +acc: +List<String>) -> TagIter:
  match p2:
    case BV.PairBytes{t_bs, rest}:
      TagIterNext{rest, Con{bytes_to_str(t_bs), acc}}

def tag_step_len(p1: BV.PairBytes, +acc: +List<String>) -> TagIter:
  match p1:
    case BV.PairBytes{len_bs, r1}:
      tag_step_body(BV.take_keep(r1, U32.to_nat(le32(len_bs))), acc)

def parse_tags.go(fuel: Nat, it: TagIter) -> +List<String>:
  match fuel:
    case 0n:
      match it:
        case TagIterNext{_, acc}:
          List.reverse(&2, String, acc)
    case 1n+p:
      match it:
        case TagIterNext{bs, acc}:
          match bs:
            case Nil{}:
              List.reverse(&2, String, acc)
            case _:
              parse_tags.go(p, tag_step_len(BV.take_keep(bs, 2n), acc))

def parse_tags(+bs: +List<U32>) -> +List<String>:
  parse_tags.go(64n, TagIterNext{bs, Nil{}})

# ==============================================================================
# Capability dispatch (clean sum type — never a wide multi-bool match!)
# ==============================================================================

type Bsv21Op is Data:
  OpVerifyPacket{}
  OpVerifyTyped{}
  OpVerifyClaim{}
  OpValidateBasket{}
  OpUnknown{}

def parse_op(cap: String) -> Bsv21Op:
  match cap:
    case "bsv21_verify_packet":
      OpVerifyPacket{}
    case "bsv21_verify_typed":
      OpVerifyTyped{}
    case "bsv21_verify_claim":
      OpVerifyClaim{}
    case "bsv21_validate_basket":
      OpValidateBasket{}
    case _:
      OpUnknown{}

def run_verify_packet(+args: +List<+List<U32>>) -> String:
  match args:
    case pkt <> subjs <> view_bs <> known_bs <> pol_bs <> Nil{}:
      +ctx = parse_ctx_from_policy(parse_chain_view(view_bs), parse_txids(known_bs), pol_bs)
      report_str(BV.verify_bsv21_packet(pkt, parse_outpoints(subjs), ctx))
    case _:
      "ERR:BadArgs"

def run_verify_typed.pol(+bag: +List<BV.BagEntry>, +subjs: +List<BV.OutpointKey>, +pol: +List<U32>) -> String:
  match pol:
    case +req <> (+st_code <> max_bs):
      +st = parse_status_code(st_code)
      +gok : BeefValidate.GraphOk = BeefValidate.GraphOk{List.length(&2, BV.BagEntry, bag), 1n, 0n, st}
      +empty_view : Spv.ChainView = Spv.ChainView{Spv.NoAnchor{}, U64.U64{0, 0}, Nil{}}
      +ctx : BV.ProofContext = BV.ProofContext{empty_view, Nil{}, U32.is_eq(req, 1), U32.to_nat(le32(max_bs))}
      report_str(BV.verify_typed_graph(bag, subjs, BV.BareBeefEnv{}, BV.BeefV2Kind{}, gok, ctx))
    case _:
      "ERR:BadArgs"

def run_verify_typed(+args: +List<+List<U32>>) -> String:
  match args:
    case bag_bs <> subjs_bs <> pol_bs <> Nil{}:
      run_verify_typed.pol(parse_bag(bag_bs), parse_outpoints(subjs_bs), pol_bs)
    case _:
      "ERR:BadArgs"

def parse_claim.amt(pair: BV.PairBytes, valid_flag: Bool, +cop: BV.OutpointKey, +ctid: BV.TokenId) -> BV.IndexerClaim:
  match pair:
    case BV.PairBytes{amt_bs, _}:
      BV.IndexerClaim{"indexer", cop, ctid, read_u64_le(amt_bs), valid_flag}

def parse_claim.tid_v(pair: BV.PairBytes, valid_flag: Bool, +cop: BV.OutpointKey, +tid: +List<U32>) -> BV.IndexerClaim:
  match pair:
    case BV.PairBytes{tv_bs, r}:
      parse_claim.amt(BV.take_keep(r, 8n), valid_flag, cop, BV.TokenId{tid, le32(tv_bs)})

def parse_claim.tid(pair: BV.PairBytes, valid_flag: Bool, +cop: BV.OutpointKey) -> BV.IndexerClaim:
  match pair:
    case BV.PairBytes{tid, r}:
      parse_claim.tid_v(BV.take_keep(r, 4n), valid_flag, cop, tid)

def parse_claim.op_v(pair: BV.PairBytes, valid_flag: Bool, +txid: +List<U32>) -> BV.IndexerClaim:
  match pair:
    case BV.PairBytes{v_bs, r}:
      parse_claim.tid(BV.take_keep(r, 32n), valid_flag, BV.OutpointKey{txid, le32(v_bs)})

def parse_claim.op(pair: BV.PairBytes, valid_flag: Bool) -> BV.IndexerClaim:
  match pair:
    case BV.PairBytes{txid, r}:
      parse_claim.op_v(BV.take_keep(r, 4n), valid_flag, txid)

def parse_claim(+bs: +List<U32>) -> BV.IndexerClaim:
  match bs:
    case +vf <> r:
      parse_claim.op(BV.take_keep(r, 32n), U32.is_eq(vf, 1))
    case Nil{}:
      BV.IndexerClaim{"indexer", BV.OutpointKey{Nil{}, 0}, BV.TokenId{Nil{}, 0}, U64.U64{0, 0}, False{}}

def run_verify_claim.mode(is_direct: Bool, +claim: BV.IndexerClaim, +pkt: +List<U32>, +view_bs: +List<U32>, +known_bs: +List<U32>, +pol_bs: +List<U32>) -> String:
  match is_direct:
    case True{}:
      report_str(BV.evaluate_indexer_claim(claim))
    case False{}:
      +ctx = parse_ctx_from_policy(parse_chain_view(view_bs), parse_txids(known_bs), pol_bs)
      report_str(BV.verify_claim_against_packet(claim, pkt, ctx))

def run_verify_claim.go(+mode_bs: +List<U32>, +claim_bs: +List<U32>, +pkt: +List<U32>, +view_bs: +List<U32>, +known_bs: +List<U32>, +pol_bs: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      run_verify_claim.mode(U32.is_eq(m, 0), parse_claim(claim_bs), pkt, view_bs, known_bs, pol_bs)
    case Nil{}:
      "ERR:BadArgs"

def run_verify_claim(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> claim_bs <> pkt <> view_bs <> known_bs <> pol_bs <> Nil{}:
      run_verify_claim.go(mode_bs, claim_bs, pkt, view_bs, known_bs, pol_bs)
    case _:
      "ERR:BadArgs"

def basket_res_str(r: Result<&2, &2, BV.Bsv21ValidError, BV.BasketVerified>) -> String:
  match r:
    case Fail{e}:
      "ERR:" ++ err_str(e)
    case Done{BV.BasketVerified{bname, BV.TokenId{tid, tvout}, U64.U64{lo, hi}}}:
      "BASKET_OK:" ++ bname ++ ":" ++ byte_str(tid) ++ "_" ++ u32_str(tvout) ++ ":" ++ u32_str(lo) ++ "_" ++ u32_str(hi)

def parse_basket_meta.ci(pair: BV.PairBytes, +bname: String, +sats: U64.U64) -> BV.BasketMetadata:
  match pair:
    case BV.PairBytes{ci_bs, tags_bs}:
      BV.BasketMetadata{bname, sats, U32.to_nat(le32(ci_bs)), parse_tags(tags_bs)}

def parse_basket_meta.sats(pair: BV.PairBytes, +bname: String) -> BV.BasketMetadata:
  match pair:
    case BV.PairBytes{sats_bs, r}:
      parse_basket_meta.ci(BV.take_keep(r, 4n), bname, read_u64_le(sats_bs))

def run_basket_after_proof(r: Result<&2, &2, BV.Bsv21ValidError, BV.ProofReport>, +meta: BV.BasketMetadata) -> String:
  match r:
    case Fail{e}:
      "ERR:" ++ err_str(e)
    case Done{BV.ProofReport{_, _, _, _, _, _, _, _, subjects}}:
      match subjects:
        case h <> _:
          basket_res_str(BV.validate_basket_metadata(h, meta))
        case Nil{}:
          "ERR:NotBsv21Output"

def run_validate_basket(+args: +List<+List<U32>>) -> String:
  match args:
    case pkt <> subjs <> view_bs <> pol_bs <> bname_bs <> meta_bs <> Nil{}:
      +ctx = parse_ctx_from_policy(parse_chain_view(view_bs), Nil{}, pol_bs)
      +meta = parse_basket_meta.sats(BV.take_keep(meta_bs, 8n), bytes_to_str(bname_bs))
      run_basket_after_proof(BV.verify_bsv21_packet(pkt, parse_outpoints(subjs), ctx), meta)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# Batch harness (matches scripts/conformance.py protocol)
# ==============================================================================

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect(+id: String, +got: String, evalue: String) -> (String & Bool):
  verdict_go(id, String.eq(got, evalue), "mismatch:" ++ got)

def hex_copy(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case None{}:
      None{}
    case Some{bytes}:
      Some{Common.byte_list_copy(bytes)}

def decode_args.cons(head: Maybe<+List<U32>>, tail: Maybe<+List<+List<U32>>>) -> Maybe<+List<+List<U32>>>:
  match head tail:
    case Some{bytes} Some{rest}:
      Some{bytes <> rest}
    case _ _:
      None{}

def decode_args(+args: +List<String>) -> Maybe<+List<+List<U32>>>:
  match args:
    case Nil{}:
      Some{Nil{}}
    case h <> rest:
      decode_args.cons(hex_copy(Bytes.from_hex(h)), decode_args(rest))

def dispatch(op: Bsv21Op, +args: +List<+List<U32>>, +id: String, +expected: String) -> (String & Bool):
  match op:
    case OpVerifyPacket{}:
      expect(id, run_verify_packet(args), expected)
    case OpVerifyTyped{}:
      expect(id, run_verify_typed(args), expected)
    case OpVerifyClaim{}:
      expect(id, run_verify_claim(args), expected)
    case OpValidateBasket{}:
      expect(id, run_validate_basket(args), expected)
    case OpUnknown{}:
      verdict_go(id, False{}, "unsupported-capability")

def decoded(r: Maybe<+List<+List<U32>>>, op: Bsv21Op, +id: String, +expected: String) -> (String & Bool):
  match r:
    case None{}:
      verdict_go(id, False{}, "bad-hex")
    case Some{args}:
      dispatch(op, args, id, expected)

def run_fields.expect(kind: String, +id: String, cap: String, +args: +List<String>, +expected: String) -> (String & Bool):
  match kind:
    case "value":
      decoded(decode_args(args), parse_op(cap), id, expected)
    case _:
      verdict_go(id, False{}, "unknown-expected-kind")

def run_fields.header(fields: +List<String>, kind: String, +expected: String) -> (String & Bool):
  match fields:
    case id <> cap <> args:
      run_fields.expect(kind, id, cap, args, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case expected <> kind <> tail:
      run_fields.header(List.reverse(&2, String, tail), kind, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(List.reverse(&2, String, split_pipe(line)))

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: bsv21_validate_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: bsv21_validate_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), r => run_file(r))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
