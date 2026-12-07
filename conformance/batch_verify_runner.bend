import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/merkle/bump_wire.bend as BumpWire
import ../pkgs/merkle/bump_validate.bend as BumpValidate
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/transactions/beef_wire.bend as BeefWire
import ../pkgs/transactions/beef_validate.bend as Graph
import ../pkgs/verification/batch.bend as Batch

def nibble_hex(n: U32) -> String:
  match n:
    case 0: "0"
    case 1: "1"
    case 2: "2"
    case 3: "3"
    case 4: "4"
    case 5: "5"
    case 6: "6"
    case 7: "7"
    case 8: "8"
    case 9: "9"
    case 10: "a"
    case 11: "b"
    case 12: "c"
    case 13: "d"
    case 14: "e"
    case _: "f"

def u32_hex8(+v: U32) -> String:
  String.concat([
    nibble_hex(U32.and(U32.shrn(v, 28n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 24n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 20n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 16n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 12n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 8n), 15)),
    nibble_hex(U32.and(U32.shrn(v, 4n), 15)),
    nibble_hex(U32.and(v, 15))
  ])

def nat_str.go(n: Nat) -> String:
  match n:
    case 0n: "0"
    case 1n: "1"
    case 2n: "2"
    case 3n: "3"
    case 4n: "4"
    case 5n: "5"
    case 6n: "6"
    case 7n: "7"
    case 8n: "8"
    case 9n: "9"
    case 10n: "10"
    case 11n: "11"
    case 12n: "12"
    case _: "many"

def spv_err_str(e: Spv.SpvError) -> String:
  match e:
    case Spv.Truncated{}: "Truncated"
    case Spv.Trailing{}: "Trailing"
    case Spv.RootMismatch{}: "RootMismatch"
    case Spv.AnchorMismatch{}: "AnchorMismatch"
    case Spv.BrokenLink{}: "BrokenLink"
    case Spv.UnknownHeight{}: "UnknownHeight"
    case Spv.MalformedHeader{}: "MalformedHeader"
    case Spv.InsufficientWork{}: "InsufficientWork"
    case Spv.Bump{_}: "Bump"

def spv_status_str(s: Spv.SpvStatus) -> String:
  match s:
    case Spv.VerifiedHeaderChain{U64.U64{lo, _}}: String.concat(["V:", u32_hex8(lo)])
    case Spv.UntrustedAnchor{}: "U"

def fmt_spv_item(r: Result<&2, &2, Spv.SpvError, Spv.SpvStatus>) -> String:
  match r:
    case Done{s}: spv_status_str(s)
    case Fail{e}: String.concat(["E:", spv_err_str(e)])

def fmt_spv_list(xs: +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>) -> String:
  match xs:
    case Nil{}: ""
    case Con{h, Nil{}}: fmt_spv_item(h)
    case Con{h, t}: String.concat([fmt_spv_item(h), ",", fmt_spv_list(t)])

def graph_err_str(e: Graph.GraphError) -> String:
  match e:
    case Graph.BadTransaction{}: "BadTransaction"
    case Graph.DuplicateTxid{}: "DuplicateTxid"
    case Graph.ConflictingOutpoint{}: "ConflictingOutpoint"
    case Graph.OutOfRangeVout{}: "OutOfRangeVout"
    case Graph.MissingDependency{}: "MissingDependency"
    case Graph.BumpIndex{}: "BumpIndex"
    case Graph.BumpMissingTxid{}: "BumpMissingTxid"
    case Graph.Bump{_}: "Bump"
    case Graph.Spv{se}: String.concat(["Spv(", spv_err_str(se), ")"])

def graph_status_str(s: Graph.GraphStatus) -> String:
  match s:
    case Graph.GraphKnownAssumed{}: "Known"
    case Graph.GraphStructural{}: "Struct"
    case Graph.GraphUntrustedAnchor{}: "Untrusted"
    case Graph.GraphVerified{}: "Verified"

def fmt_graph_item(r: Result<&2, &2, Graph.GraphError, Graph.GraphOk>) -> String:
  match r:
    case Done{Graph.GraphOk{nr, na, nag, st}}:
      String.concat(["OK:", graph_status_str(st), ":", nat_str.go(nr), ":", nat_str.go(na), ":", nat_str.go(nag)])
    case Fail{e}:
      String.concat(["E:", graph_err_str(e)])

def fmt_graph_list(xs: +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>) -> String:
  match xs:
    case Nil{}: ""
    case Con{h, Nil{}}: fmt_graph_item(h)
    case Con{h, t}: String.concat([fmt_graph_item(h), ",", fmt_graph_list(t)])

# Parse helpers from wire bytes
def parse_headers.one(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, acc: +List<Spv.BlockHeader>) -> Result<&2, &2, Spv.SpvError, +List<Spv.BlockHeader>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{h}: Done{Con{h, acc}}

def parse_headers(xs: +List<+List<U32>>, acc: Result<&2, &2, Spv.SpvError, +List<Spv.BlockHeader>>) -> Result<&2, &2, Spv.SpvError, +List<Spv.BlockHeader>>:
  match xs:
    case Nil{}:
      match acc:
        case Fail{e}: Fail{e}
        case Done{hs}: Done{List.reverse(&2, Spv.BlockHeader, hs)}
    case Con{bs, rest}:
      match acc:
        case Fail{e}: Fail{e}
        case Done{hs}: parse_headers(rest, parse_headers.one(Spv.parse_header(bs), hs))

def parse_bumps.one(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, acc: +List<BumpWire.Bump>) -> Result<&2, &2, String, +List<BumpWire.Bump>>:
  match r:
    case Fail{_}: Fail{"BadBumpWire"}
    case Done{b}: Done{Con{b, acc}}

def parse_bumps(xs: +List<+List<U32>>, acc: Result<&2, &2, String, +List<BumpWire.Bump>>) -> Result<&2, &2, String, +List<BumpWire.Bump>>:
  match xs:
    case Nil{}:
      match acc:
        case Fail{e}: Fail{e}
        case Done{bs}: Done{List.reverse(&2, BumpWire.Bump, bs)}
    case Con{b, rest}:
      match acc:
        case Fail{e}: Fail{e}
        case Done{bs}: parse_bumps(rest, parse_bumps.one(BumpWire.parse_bump(b), bs))

def parse_beefs.one(r: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>, acc: +List<BeefWire.BeefV2>) -> Result<&2, &2, String, +List<BeefWire.BeefV2>>:
  match r:
    case Fail{_}: Fail{"BadBeefWire"}
    case Done{b}: Done{Con{b, acc}}

def parse_beefs(xs: +List<+List<U32>>, acc: Result<&2, &2, String, +List<BeefWire.BeefV2>>) -> Result<&2, &2, String, +List<BeefWire.BeefV2>>:
  match xs:
    case Nil{}:
      match acc:
        case Fail{e}: Fail{e}
        case Done{bs}: Done{List.reverse(&2, BeefWire.BeefV2, bs)}
    case Con{b, rest}:
      match acc:
        case Fail{e}: Fail{e}
        case Done{bs}: parse_beefs(rest, parse_beefs.one(BeefWire.deserialize_v2_checked(b), bs))

def make_anchor(has_anchor: U32, base_lo: U32, anchor_id: +List<U32>) -> Spv.AnchorOption:
  match has_anchor:
    case 0: Spv.NoAnchor{}
    case _: Spv.Anchor{Spv.TrustedAnchor{U64.U64{base_lo, 0}, anchor_id}}

def bool_of(tag: U32) -> Bool:
  match tag:
    case 0: False{}
    case _: True{}

def fmt_bumps_batch_res(r: Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Spv.SpvError, Spv.SpvStatus>>>) -> String:
  match r:
    case Fail{e}: String.concat(["chain_err:", spv_err_str(e)])
    case Done{xs}: String.concat(["ok:", fmt_spv_list(xs)])

def fmt_beefs_batch_res(r: Result<&2, &2, Spv.SpvError, +List<Result<&2, &2, Graph.GraphError, Graph.GraphOk>>>) -> String:
  match r:
    case Fail{e}: String.concat(["chain_err:", spv_err_str(e)])
    case Done{xs}: String.concat(["ok:", fmt_graph_list(xs)])

# Mode: 0 = par, 1 = seq, 2 = naive
def run_bumps_mode(mode: U32, +cfg: Batch.BatchConfig, +view: Spv.ChainView, +bumps: +List<BumpWire.Bump>) -> String:
  match mode:
    case 0:
      fmt_bumps_batch_res(Batch.verify_bumps_batch_par(cfg, view, bumps))
    case 1:
      fmt_bumps_batch_res(Batch.verify_bumps_batch_seq(cfg, view, bumps))
    case _:
      match cfg:
        case Batch.BatchConfig{_, strict_pow}:
          String.concat(["ok:", fmt_spv_list(Batch.verify_bumps_naive_seq(view, strict_pow, bumps))])

def fixture_bumps_batch.go(rh: Result<&2, &2, Spv.SpvError, +List<Spv.BlockHeader>>,
    rb: Result<&2, &2, String, +List<BumpWire.Bump>>,
    +mode: U32, +min_chunk: U32, +strict_tag: U32, +has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>) -> String:
  match rh rb:
    case Fail{e} _: String.concat(["header_err:", spv_err_str(e)])
    case _ Fail{s}: String.concat(["wire_err:", s])
    case Done{hs} Done{bs}:
      run_bumps_mode(
        mode,
        Batch.BatchConfig{U32.to_nat(min_chunk), bool_of(strict_tag)},
        Spv.ChainView{make_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, hs},
        bs)

def fixture_bumps_batch(+mode: U32, +min_chunk: U32, +strict_tag: U32, +has_anchor: U32, +base_lo: U32,
    +anchor_id: +List<U32>, +headers_bs: +List<+List<U32>>, +bumps_bs: +List<+List<U32>>) -> String:
  fixture_bumps_batch.go(
    parse_headers(headers_bs, Done{Nil{}}),
    parse_bumps(bumps_bs, Done{Nil{}}),
    mode, min_chunk, strict_tag, has_anchor, base_lo, anchor_id)

def run_beefs_mode(mode: U32, +cfg: Batch.BatchConfig, +view: Spv.ChainView, +known: +List<+List<U32>>, +beefs: +List<BeefWire.BeefV2>) -> String:
  match mode:
    case 0:
      fmt_beefs_batch_res(Batch.verify_beefs_batch_par(cfg, view, known, beefs))
    case 1:
      fmt_beefs_batch_res(Batch.verify_beefs_batch_seq(cfg, view, known, beefs))
    case _:
      match cfg:
        case Batch.BatchConfig{_, strict_pow}:
          String.concat(["ok:", fmt_graph_list(Batch.verify_beefs_naive_seq(view, known, strict_pow, beefs))])

def fixture_beefs_batch.go(rh: Result<&2, &2, Spv.SpvError, +List<Spv.BlockHeader>>,
    rb: Result<&2, &2, String, +List<BeefWire.BeefV2>>,
    +mode: U32, +min_chunk: U32, +strict_tag: U32, +has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>, +known: +List<+List<U32>>) -> String:
  match rh rb:
    case Fail{e} _: String.concat(["header_err:", spv_err_str(e)])
    case _ Fail{s}: String.concat(["wire_err:", s])
    case Done{hs} Done{bs}:
      run_beefs_mode(
        mode,
        Batch.BatchConfig{U32.to_nat(min_chunk), bool_of(strict_tag)},
        Spv.ChainView{make_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, hs},
        known, bs)

def fixture_beefs_batch(+mode: U32, +min_chunk: U32, +strict_tag: U32, +has_anchor: U32, +base_lo: U32,
    +anchor_id: +List<U32>, +headers_bs: +List<+List<U32>>, +known: +List<+List<U32>>, +beefs_bs: +List<+List<U32>>) -> String:
  fixture_beefs_batch.go(
    parse_headers(headers_bs, Done{Nil{}}),
    parse_beefs(beefs_bs, Done{Nil{}}),
    mode, min_chunk, strict_tag, has_anchor, base_lo, anchor_id, known)

# Shared-ancestor child batch: parse shared ancestor BEEF once, parse child BeefV2s as ChildBeefComponents
def beef_to_child(b: BeefWire.BeefV2) -> Batch.ChildBeefComponent:
  match b:
    case BeefWire.BeefV2{bumps, txs}:
      Batch.ChildBeefComponent{bumps, txs}

def beefs_to_children(bs: +List<BeefWire.BeefV2>) -> +List<Batch.ChildBeefComponent>:
  match bs:
    case Nil{}: Nil{}
    case Con{h, t}: Con{beef_to_child(h), beefs_to_children(t)}

def run_shared_mode(mode: U32, +min_chunk: Nat, +idx: Batch.SharedBeefIndex, +children: +List<Batch.ChildBeefComponent>) -> String:
  match mode:
    case 0:
      String.concat(["ok:", fmt_graph_list(Batch.verify_shared_children_par(min_chunk, idx, children))])
    case _:
      String.concat(["ok:", fmt_graph_list(Batch.verify_shared_children_seq(idx, children))])

def fixture_shared_batch.idx(ri: Result<&2, &2, Graph.GraphError, Batch.SharedBeefIndex>,
    +mode: U32, +min_chunk: Nat, +children: +List<Batch.ChildBeefComponent>) -> String:
  match ri:
    case Fail{e}: String.concat(["shared_err:", graph_err_str(e)])
    case Done{idx}: run_shared_mode(mode, min_chunk, idx, children)

def fixture_shared_batch.ctx(rc: Result<&2, &2, Spv.SpvError, Batch.IndexedChainContext>,
    +mode: U32, +min_chunk: Nat, +known: +List<+List<U32>>, +shared_beef: BeefWire.BeefV2, +children: +List<Batch.ChildBeefComponent>) -> String:
  match rc:
    case Fail{e}: String.concat(["chain_err:", spv_err_str(e)])
    case Done{ctx}:
      fixture_shared_batch.idx(Batch.build_shared_beef_index(ctx, known, shared_beef), mode, min_chunk, children)

def fixture_shared_batch.go(rh: Result<&2, &2, Spv.SpvError, +List<Spv.BlockHeader>>,
    rs: Result<&2, &2, BeefWire.BeefWireError, BeefWire.BeefV2>,
    rc: Result<&2, &2, String, +List<BeefWire.BeefV2>>,
    +mode: U32, +min_chunk: U32, +strict_tag: U32, +has_anchor: U32, +base_lo: U32, +anchor_id: +List<U32>, +known: +List<+List<U32>>) -> String:
  match rh rs rc:
    case Fail{e} _ _: String.concat(["header_err:", spv_err_str(e)])
    case _ Fail{_} _: "wire_err:BadSharedBeef"
    case _ _ Fail{s}: String.concat(["wire_err:", s])
    case Done{hs} Done{sb} Done{cbs}:
      fixture_shared_batch.ctx(
        Batch.index_chain_view(Spv.ChainView{make_anchor(has_anchor, base_lo, anchor_id), U64.U64{base_lo, 0}, hs}, bool_of(strict_tag)),
        mode, U32.to_nat(min_chunk), known, sb, beefs_to_children(cbs))

def fixture_shared_batch(+mode: U32, +min_chunk: U32, +strict_tag: U32, +has_anchor: U32, +base_lo: U32,
    +anchor_id: +List<U32>, +headers_bs: +List<+List<U32>>, +known: +List<+List<U32>>,
    +shared_beef_bs: +List<U32>, +child_beefs_bs: +List<+List<U32>>) -> String:
  fixture_shared_batch.go(
    parse_headers(headers_bs, Done{Nil{}}),
    BeefWire.deserialize_v2_checked(shared_beef_bs),
    parse_beefs(child_beefs_bs, Done{Nil{}}),
    mode, min_chunk, strict_tag, has_anchor, base_lo, anchor_id, known)
