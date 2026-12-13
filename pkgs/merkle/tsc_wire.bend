import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import ./bump_wire.bend as BumpWire
import ./bump_validate.bend as Validate
import ./spv.bend as Spv

# ==============================================================================
# BRC-10/11 TSC Merkle proof format and conversion (bsv-plan-tsc-wire)
#
# Reference: ReferenceRepos/BRCs/transactions/0010.md (BRC-10 reference point),
#            ReferenceRepos/BRCs/transactions/0011.md (BRC-11 height amendment)
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/MerklePath.ts
#               (the BRC-74 reducer the converted paths feed), and
#               packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts
#               (the reference TSC -> BUMP conversion semantics)
#
# Authoritative external source (snapshot): the TSC standard
#   "Merkle proof standardised format", TS 2020.010-31, version 0.5,
#   UID TS 2020.010-31, publication date 09/06/2021, licence Open BSV License,
#   URL https://tsc.bitcoinassociation.net/standards/merkle-proof-standardised-format/
#   (fetched 2026-11-13; page content stable since 2022). BRC-10 points to it
#   for the format; BRC-11 adds targetType 'height'. The binary and JSON
#   example proofs on that page are transcribed verbatim below as fixtures
#   (the page shows a binary example and a separate JSON example; they are
#   different proofs, not the same proof in two serializations).
#
# Binary form (BRC-10, as amended by BRC-11):
#   flags: byte
#   index: varint               (positional index of the tx in the tree)
#   txLength: varint            (only if bit0 == 1)
#   txOrId: byte[32 | txLength]
#   target: byte[32 | 80 | varint]  (per targetType)
#   nodeCount: varint
#   nodes: node[]               (node: type byte, then hash/0 or index(varint))
#
# Flags (bit layout, counted from the least significant bit):
#   bit 0 (0x01)  txOrId is a full transaction (1) or a 32-byte txid (0)
#   bits 1-2      targetType: 0 = block hash (default, 32 bytes) |
#                 1 = block header (80 bytes) | 2 = merkle root (32 bytes) |
#                 3 = height (BRC-11, Bitcoin VarInt target)
#   bit 3 (0x08)  proofType tree — UNSUPPORTED by this module (rejects)
#   bit 4 (0x10)  composite proof — UNSUPPORTED by this module (rejects)
#   bits 5-7      reserved — rejects
#
# Node type bytes:
#   0  hash node, 32 bytes follow
#   1  duplicate node (the working hash is doubled in place)
#   2  index node — RESERVED for an extension format; rejects here
#
# Design notes:
#   * Exact published bytes/JSON anchor both forms; BRC-10 and BRC-11 are
#     distinguishable via the parsed target constructor (TscTarget.Kind),
#     and no other encoding is advertised as TSC.
#   * Indices, offsets, and heights are two-word U64 values; never bridged
#     through unary Nat. The only Nats are tiny loop fuels (<=64 levels).
#   * Duplicate handling follows the same rule as BRC-74: a duplicate marker
#     doubles the working hash in place.
#   * Conversion to the checked compound-path reducer (bump_validate):
#     the TSC path maps onto BUMP levels as follows — level 0 carries the
#     txid leaf (flags 2) plus the sibling from nodes[0] (if any); each
#     subsequent level carries the sibling from nodes[h]; the working node at
#     level h is the node at offset (index >> h); sibling offsets are
#     (index >> h) ^ 1. treeHeight = nodeCount (<=64 enforced at parse).
#     A zero-sibling path at index zero uses the BUMP singleton convention
#     when the TSC target supplies a matching Merkle root.
#     block_height is a caller-supplied value: BRC-11 profiles may pass the
#     proof's own height; for BRC-10 targets the height is NOT part of the
#     format, so callers pass their trusted context height (or any value;
#     the reducer ignores it) — no height is ever invented silently.
#   * A syntactically valid parsed TSC proof is NOT SPV-verified: nothing
#     here checks the target against a block header chain; verification is
#     reduce + caller's trusted header (compose with pkgs/merkle/bump_validate).
#   * to_json emits the compact JSON form (index, txOrId, target,
#     targetType is omitted when 'hash', digests are in display order,
#     raw transaction hex keeps wire order, and '*' stands for a duplicate). JSON
#     emission is an adapter convenience, not a wire interop proof.
# ==============================================================================

type TscNode is Data:
  TscHash{hash: +List<U32>}
  TscDup{}

type TscTarget is Data:
  TscBlockHash{hash: +List<U32>}
  TscBlockHeader{header: +List<U32>}
  TscMerkleRoot{root: +List<U32>}
  TscHeight{height: U64.U64}

type TscProof is Data:
  TscProof{index: U64.U64, full_tx: Bool, tx_or_id: +List<U32>, target: TscTarget, nodes: +List<TscNode>}

type TscWireError is Data:
  Truncated{}
  Trailing{}
  NonMinimal{}
  TooLong{}
  UnsupportedFlag{}     # proofType tree, composite, or reserved bits set
  UnsupportedNodeType{} # node type 2 (extension) or any other reserved type
  ValidateFailed{}      # the converted path did not reduce (as BUMP) cleanly
  EmptyPath{}           # zero nodes: the txid is the root itself
  HeightMismatch{}      # TscHeight disagrees with caller-supplied block height
  Unsupported{}

type NodesOut is Data:
  NodesOut{nodes: +List<TscNode>, rest: Cursor.Cursor}

type NodeOut is Data:
  NodeOut{node: TscNode, rest: Cursor.Cursor}

type NodesStep is Data:
  NodesStepFail{error: TscWireError}
  NodesStep{no: NodeOut}

type CountOut is Data:
  CountOut{count: Nat, rest: Cursor.Cursor}

type Count64Out is Data:
  Count64Out{value: U64.U64, rest: Cursor.Cursor}

# --- error mapping (callees first) ---

def tsc_error_from_cursor(+e: Cursor.ParseError) -> TscWireError:
  match e:
    case Cursor.UnexpectedEof{}:
      Truncated{}
    case Cursor.BadByte{}:
      Truncated{}
    case Cursor.ResourceLimit{}:
      TooLong{}

def tsc_error_from_compact(+e: CompactSize.CompactError) -> TscWireError:
  match e:
    case CompactSize.Truncated{}:
      Truncated{}
    case CompactSize.NonMinimal{}:
      NonMinimal{}
    case CompactSize.ResourceLimit{}:
      TooLong{}

def new_cursor_of.go(b: Bool, bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  match b:
    case True{}:
      Some{Cursor.Cursor{bs}}
    case False{}:
      None{}

def new_cursor_of(+bs: +List<U32>) -> Maybe<Cursor.Cursor>:
  new_cursor_of.go(Validated.bytes_ok(bs), bs)

def read_fixed_u32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, TscWireError, Cursor.CursorU32>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{v}:
      Done{v}

def read_fixed_u32(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, Cursor.CursorU32>:
  read_fixed_u32.go(Cursor.read_u32_le(c))

def read_exact32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}

def read_exact32(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  read_exact32.go(Cursor.read_exact(32, 32, c))

# A two-word U64 varint value (no narrowing to Nat).
def read_count_u64.check(+co: CompactSize.CompactOut) -> Result<&2, &2, TscWireError, Count64Out>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      Done{Count64Out{value, rest}}

def read_count_u64.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, TscWireError, Count64Out>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_compact(e)}
    case Done{co}:
      read_count_u64.check(co)

def read_count_u64(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, Count64Out>:
  read_count_u64.go(CompactSize.decode(c))

# A varint narrowed to a Nat (only after the high word proves zero).
def read_count_nat.narrow.go(hi_is_zero: Bool, +w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, TscWireError, CountOut>:
  match hi_is_zero:
    case True{}:
      match w:
        case U64.U64{lo, hi}:
          Done{CountOut{U32.to_nat(lo), rest}}
    case False{}:
      Fail{TooLong{}}

def read_count_nat.narrow(+w: U64.U64, +rest: Cursor.Cursor) -> Result<&2, &2, TscWireError, CountOut>:
  match w:
    case U64.U64{lo, hi}:
      read_count_nat.narrow.go(U32.is_eq(hi, 0), w, rest)

def read_count_nat.check(+co: CompactSize.CompactOut) -> Result<&2, &2, TscWireError, CountOut>:
  match co:
    case CompactSize.CompactOut{value, rest}:
      read_count_nat.narrow(value, rest)

def read_count_nat.go2(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, TscWireError, CountOut>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_compact(e)}
    case Done{co}:
      read_count_nat.check(co)

def read_count_nat(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, CountOut>:
  read_count_nat.go2(CompactSize.decode(c))
# ==========================================================================
# Flags and top-level parse
# ==========================================================================

type FlagsOut is Data:
  FlagsOut{flags: U32, rest: Cursor.Cursor}

def flags_of(+flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, 248), 0)

def read_flags.check(value: U32, +rest: Cursor.Cursor, ok: Bool) -> Result<&2, &2, TscWireError, FlagsOut>:
  match ok:
    case True{}:
      Done{FlagsOut{value, rest}}
    case False{}:
      Fail{UnsupportedFlag{}}

def read_flags.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, TscWireError, FlagsOut>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{v}:
      match v:
        case Cursor.CursorU32{+value, rest}:
          read_flags.check(value, rest, flags_of(value))

def read_flags(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, FlagsOut>:
  read_flags.go(Cursor.read_byte(c))

def is_full_tx(flags: U32) -> Bool:
  U32.is_eq(U32.and(flags, 1), 1)

def target_type_of(flags: U32) -> U32:
  U32.shrn(U32.and(flags, 6), 1n)

# --- txOrId (32 bytes for a txid; varint-prefixed arbitrary bytes for a full tx) ---



def read_tx_or_id.full.read.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{ex}:
      Done{ex}


def read_tx_or_id.full.read(+rest: Cursor.Cursor, count: Nat) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  read_tx_or_id.full.read.go(Cursor.read_exact(4294967295, U32.from_nat(count), rest))


def read_tx_or_id.full.go(r: Result<&2, &2, TscWireError, CountOut>) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          read_tx_or_id.full.read(rest, count)



def read_tx_or_id.full(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  read_tx_or_id.full.go(read_count_nat(c))



def read_tx_or_id.txid(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  read_exact32(c)

def read_tx_or_id(+c: Cursor.Cursor, full_tx: Bool) -> Result<&2, &2, TscWireError, Cursor.CursorExact>:
  match full_tx:
    case True{}:
      read_tx_or_id.full(c)
    case False{}:
      read_tx_or_id.txid(c)

# --- target forms ---

type TargetOut is Data:
  TargetOut{target: TscTarget, rest: Cursor.Cursor}

def read_target.height.go(r: Result<&2, &2, TscWireError, Count64Out>) -> Result<&2, &2, TscWireError, TargetOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case Count64Out{value, rest}:
          Done{TargetOut{TscHeight{value}, rest}}
def read_target.height(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, TargetOut>:
  read_target.height.go(read_count_u64(c))


def read_target.block_hash.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TscWireError, TargetOut>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          Done{TargetOut{TscBlockHash{bytes}, rest}}

def read_target.block_hash(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, TargetOut>:
  read_target.block_hash.go(Cursor.read_exact(32, 32, c))

def read_target.header.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TscWireError, TargetOut>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          Done{TargetOut{TscBlockHeader{bytes}, rest}}

def read_target.header(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, TargetOut>:
  read_target.header.go(Cursor.read_exact(80, 80, c))

def read_target.merkle_root.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, TscWireError, TargetOut>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          Done{TargetOut{TscMerkleRoot{bytes}, rest}}

def read_target.merkle_root(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, TargetOut>:
  read_target.merkle_root.go(Cursor.read_exact(32, 32, c))

def read_target(+c: Cursor.Cursor, ttype: U32) -> Result<&2, &2, TscWireError, TargetOut>:
  match ttype:
    case 0:
      read_target.block_hash(c)
    case 1:
      read_target.header(c)
    case 2:
      read_target.merkle_root(c)
    case _:
      read_target.height(c)
# ==========================================================================
# Node reading (type 0 = hash + 32B, type 1 = duplicate, type 2 = extension)
# ==========================================================================

def read_node.hash.go(r: Result<&2, &2, TscWireError, Cursor.CursorExact>) -> Result<&2, &2, TscWireError, NodeOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{bytes, rest}:
          Done{NodeOut{TscHash{bytes}, rest}}

def read_node.hash(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, NodeOut>:
  read_node.hash.go(read_exact32(c))

def read_node.dispatch(+rest: Cursor.Cursor, ttype: U32) -> Result<&2, &2, TscWireError, NodeOut>:
  match ttype:
    case 0:
      read_node.hash(rest)
    case 1:
      Done{NodeOut{TscDup{}, rest}}
    case _:
      Fail{UnsupportedNodeType{}}
def read_node.type_byte.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>, +c: Cursor.Cursor) -> Result<&2, &2, TscWireError, NodeOut>:
  match r:
    case Fail{e}:
      Fail{tsc_error_from_cursor(e)}
    case Done{v}:
      match v:
        case Cursor.CursorU32{value, rest2}:
          read_node.dispatch(rest2, value)


def read_node(+c: Cursor.Cursor) -> Result<&2, &2, TscWireError, NodeOut>:
  read_node.type_byte.go(Cursor.read_byte(c), c)

def nodes.step_of(r: Result<&2, &2, TscWireError, NodeOut>) -> NodesStep:
  match r:
    case Fail{e}:
      NodesStepFail{e}
    case Done{no}:
      NodesStep{no}

def nodes.go(fuel: Nat, +c: Cursor.Cursor, +acc: +List<TscNode>, +step: NodesStep) -> Result<&2, &2, TscWireError, NodesOut>:
  match fuel:
    case 0n:
      Done{NodesOut{List.reverse(&2, TscNode, acc), c}}
    case 1n+q:
      match step:
        case NodesStepFail{e}:
          Fail{e}
        case NodesStep{no}:
          match no:
            case NodeOut{node, rest}:
              nodes.go(q, rest, node <> acc, nodes.step_of(read_node(rest)))

def parse_nodes(+c: Cursor.Cursor, count: Nat) -> Result<&2, &2, TscWireError, NodesOut>:
  nodes.go(count, c, Nil{}, nodes.step_of(read_node(c)))

# ==========================================================================
# Top-level TSC parse
# ==========================================================================

def done_proof(+rest: Cursor.Cursor, +index: U64.U64, +full_tx: Bool, +tx_or_id: +List<U32>, +target: TscTarget, +nodes: +List<TscNode>, is_nil: Bool) -> Result<&2, &2, TscWireError, TscProof>:
  match is_nil:
    case True{}:
      Done{TscProof{index, full_tx, tx_or_id, target, nodes}}
    case False{}:
      Fail{Trailing{}}

def finish_proof(+rest: Cursor.Cursor, +index: U64.U64, +full_tx: Bool, +tx_or_id: +List<U32>, +target: TscTarget, +nodes: +List<TscNode>) -> Result<&2, &2, TscWireError, TscProof>:
  done_proof(rest, index, full_tx, tx_or_id, target, nodes, Nat.is_eq(Cursor.remaining(rest), 0n))

def finish_nodes(r: Result<&2, &2, TscWireError, NodesOut>, +index: U64.U64, +full_tx: Bool, +tx_or_id: +List<U32>, +target: TscTarget) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{no}:
      match no:
        case NodesOut{nodes, rest}:
          finish_proof(rest, index, full_tx, tx_or_id, target, nodes)


def nodes_cap.go(+count: Nat, ok: Bool) -> Result<&2, &2, TscWireError, Nat>:
  match ok:
    case True{}:
      Done{count}
    case False{}:
      Fail{TooLong{}}

def step_nodes_cap(r: Result<&2, &2, TscWireError, Nat>, +index: U64.U64, +full_tx: Bool, +tx_or_id: +List<U32>, +target: TscTarget, +rest: Cursor.Cursor) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{count}:
      finish_nodes(parse_nodes(rest, count), index, full_tx, tx_or_id, target)
def nodes_cap(+count: Nat) -> Result<&2, &2, TscWireError, Nat>:
  nodes_cap.go(count, Nat.is_lt(count, 65n))
def step_nodecount(r: Result<&2, &2, TscWireError, CountOut>, +index: U64.U64, +full_tx: Bool, +tx_or_id: +List<U32>, +target: TscTarget) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case CountOut{count, rest}:
          step_nodes_cap(nodes_cap(count), index, full_tx, tx_or_id, target, rest)


def after_target(r: Result<&2, &2, TscWireError, TargetOut>, +index: U64.U64, +full_tx: Bool, +tx_or_id: +List<U32>) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{to}:
      match to:
        case TargetOut{target, rest}:
          step_nodecount(read_count_nat(rest), index, full_tx, tx_or_id, target)

def after_tx_or_id(r: Result<&2, &2, TscWireError, Cursor.CursorExact>, +index: U64.U64, +full_tx: Bool, +flags: U32) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{+bytes, rest}:
          after_target(read_target(rest, target_type_of(flags)), index, full_tx, bytes)

def after_index(r: Result<&2, &2, TscWireError, Count64Out>, +flags: U32) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{co}:
      match co:
        case Count64Out{value, rest}:
          after_tx_or_id(read_tx_or_id(rest, is_full_tx(flags)), value, is_full_tx(flags), flags)

def after_flags(r: Result<&2, &2, TscWireError, FlagsOut>) -> Result<&2, &2, TscWireError, TscProof>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{fo}:
      match fo:
        case FlagsOut{flags, rest}:
          after_index(read_count_u64(rest), flags)

def deserialize_checked.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, TscWireError, TscProof>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{c}:
      after_flags(read_flags(c))

def deserialize_checked(+bs: +List<U32>) -> Result<&2, &2, TscWireError, TscProof>:
  deserialize_checked.go(new_cursor_of(bs))
# ==========================================================================
# Serialization (callees first)
# ==========================================================================

def full_tx_flag(full_tx: Bool) -> U32:
  match full_tx:
    case True{}:
      1
    case False{}:
      0

def target_type_code(t: TscTarget) -> U32:
  match t:
    case TscBlockHash{hash}:
      0
    case TscBlockHeader{header}:
      1
    case TscMerkleRoot{root}:
      2
    case TscHeight{height}:
      3

def flags_for(full_tx: Bool, target: TscTarget) -> U32:
  (target_type_code(target) * 2 + full_tx_flag(full_tx) : U32)

def node_bytes(n: TscNode) -> +List<U32>:
  match n:
    case TscHash{hash}:
      List.append(&2, U32, [0], hash)
    case TscDup{}:
      [1]

def nodes_bytes.go(+xs: +List<TscNode>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      List.append(&2, U32, node_bytes(h), nodes_bytes.go(t))

def target_bytes(t: TscTarget) -> +List<U32>:
  match t:
    case TscBlockHash{hash}:
      hash
    case TscBlockHeader{header}:
      header
    case TscMerkleRoot{root}:
      root
    case TscHeight{height}:
      CompactSize.encode(height)

def tx_or_id_bytes(+tx_or_id: +List<U32>, full_tx: Bool) -> +List<U32>:
  match full_tx:
    case True{}:
      List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, U32, tx_or_id)), 0}), tx_or_id)
    case False{}:
      tx_or_id

# Serializes a TSC proof to its exact binary form.
def serialize(p: TscProof) -> +List<U32>:
  match p:
    case TscProof{+index, +full_tx, +tx_or_id, +target, +nodes}:
      List.append(&2, U32, [flags_for(full_tx, target)],
        List.append(&2, U32, CompactSize.encode(index),
          List.append(&2, U32, tx_or_id_bytes(tx_or_id, full_tx),
            List.append(&2, U32, target_bytes(target),
              List.append(&2, U32, CompactSize.encode(U64.U64{U32.from_nat(List.length(&2, TscNode, nodes)), 0}), nodes_bytes.go(nodes))))))

# ==========================================================================
# Conversion to the checked compound path reducer (bump_validate)
# ==========================================================================

def u64_xor_one.go(+lo: U32, +hi: U32, is_odd: Bool) -> U64.U64:
  match is_odd:
    case True{}:
      U64.U64{(lo - 1 : U32), hi}
    case False{}:
      U64.U64{(lo + 1 : U32), hi}

def u64_xor_one(+x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{lo, hi}:
      u64_xor_one.go(lo, hi, U32.is_eq(U32.and(lo, 1), 1))

def shr1(n: Nat, +x: U64.U64) -> U64.U64:
  match n:
    case 0n:
      x
    case 1n+q:
      shr1(q, Validate.shr1(x))

# The sibling leaf for the node at level h: offset (index >> h) ^ 1.
def node_leaf(+h: Nat, +node: TscNode, +index: U64.U64) -> BumpWire.Leaf:
  match node:
    case TscHash{hash}:
      BumpWire.Leaf{u64_xor_one(shr1(h, index)), 0, hash}
    case TscDup{}:
      BumpWire.Leaf{u64_xor_one(shr1(h, index)), 1, Nil{}}

def txid_leaf(+index: U64.U64, +tx_or_id: +List<U32>) -> BumpWire.Leaf:
  BumpWire.Leaf{index, 2, tx_or_id}

def levels.go(fuel: Nat, +h: Nat, +nodes: +List<TscNode>, +index: U64.U64, +acc: +List<+List<BumpWire.Leaf>>) -> +List<+List<BumpWire.Leaf>>:
  match fuel:
    case 0n:
      List.reverse(&2, +List<BumpWire.Leaf>, acc)
    case 1n+q:
      match nodes:
        case Nil{}:
          List.reverse(&2, +List<BumpWire.Leaf>, acc)
        case Con{n, t}:
          levels.go(q, (h + 1n : Nat), t, index, [node_leaf(h, n, index)] <> acc)

def levels_of(+nodes: +List<TscNode>, +index: U64.U64) -> +List<+List<BumpWire.Leaf>>:
  levels.go((List.length(&2, TscNode, nodes) + 1n : Nat), 1n, nodes, index, Nil{})

# Converts the proof to a compound BUMP: level 0 carries the txid leaf (flags 2)
# plus the sibling from nodes[0]; each later level carries the sibling for
# nodes[h]. Working-node offsets advance as index >> h; sibling offsets are
# (index >> h) ^ 1. block_height is caller-supplied (BRC-11 profiles may pass
# the proof's own height; for BRC-10 the format carries none, so the caller
# passes their trusted context height — or any value; the reducer ignores it).
def target_root.header(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>) -> Maybe<+List<U32>>:
  match r:
    case Fail{_}:
      None{}
    case Done{Spv.BlockHeader{_, _, root, _, _, _}}:
      Some{root}

def target_root(target: TscTarget) -> Maybe<+List<U32>>:
  match target:
    case TscMerkleRoot{root}:
      Some{root}
    case TscBlockHeader{header}:
      target_root.header(Spv.parse_header(header))
    case _:
      None{}

def singleton_bump.check(block_height: U64.U64, txid: +List<U32>, matches: Bool) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match matches:
    case False{}:
      Fail{ValidateFailed{}}
    case True{}:
      Done{BumpWire.Bump{block_height, 1, [[txid_leaf(U64.U64{0, 0}, txid)]]}}

def singleton_bump(block_height: U64.U64, +txid: +List<U32>, index: U64.U64, root: Maybe<+List<U32>>) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match index root:
    case U64.U64{0, 0} Some{expected}:
      singleton_bump.check(block_height, txid, Validate.hash_eq(txid, expected, True{}))
    case _ _:
      Fail{EmptyPath{}}

def to_bump.levels(block_height: U64.U64, txid: +List<U32>, +index: U64.U64, +nodes: +List<TscNode>, target: TscTarget, count: Nat) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match nodes:
    case Nil{}:
      singleton_bump(block_height, txid, index, target_root(target))
    case Con{n0, rest}:
      level0 = BumpWire.sort_level([txid_leaf(index, txid), node_leaf(0n, n0, index)])
      Done{BumpWire.Bump{block_height, U32.from_nat(count), level0 <> levels_of(rest, index)}}

def to_bump.txid(block_height: U64.U64, txid: +List<U32>, index: U64.U64, +nodes: +List<TscNode>, target: TscTarget, cap: Result<&2, &2, TscWireError, Nat>) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match cap:
    case Fail{e}:
      Fail{e}
    case Done{count}:
      to_bump.levels(block_height, txid, index, nodes, target, count)

def transaction_id(full_tx: Bool, bytes: +List<U32>, valid: Bool) -> Maybe<+List<U32>>:
  match full_tx valid:
    case True{} True{}:
      Some{Hash.hash256(bytes)}
    case False{} True{}:
      Some{bytes}
    case _ _:
      None{}

def to_bump.input(block_height: U64.U64, txid: Maybe<+List<U32>>, index: U64.U64, +nodes: +List<TscNode>, target: TscTarget) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match txid:
    case None{}:
      Fail{ValidateFailed{}}
    case Some{hash}:
      to_bump.txid(block_height, hash, index, nodes, target, nodes_cap(List.length(&2, TscNode, nodes)))

def target_height_matches(target: TscTarget, block_height: U64.U64) -> Bool:
  match target:
    case TscHeight{h}:
      Spv.u64_eq(h, block_height)
    case _:
      True{}

def effective_height(target: TscTarget, fallback: U64.U64) -> U64.U64:
  match target:
    case TscHeight{h}:
      h
    case _:
      fallback

def to_bump.height_gate(ok: Bool, block_height: U64.U64, txid: Maybe<+List<U32>>, index: U64.U64, +nodes: +List<TscNode>, target: TscTarget) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match ok:
    case False{}:
      Fail{HeightMismatch{}}
    case True{}:
      to_bump.input(block_height, txid, index, nodes, target)

def to_bump(tsc: TscProof, +block_height: U64.U64) -> Result<&2, &2, TscWireError, BumpWire.Bump>:
  match tsc:
    case TscProof{index, +full_tx, +tx_or_id, +target, nodes}:
      to_bump.height_gate(target_height_matches(target, block_height), block_height,
        transaction_id(full_tx, tx_or_id,
          Validated.bytes_ok(tx_or_id) && (full_tx || Validated.exactly_32(tx_or_id))),
        index, nodes, target)

def reduce_to_root.go(r: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>) -> Result<&2, &2, TscWireError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{ValidateFailed{}}
    case Done{ok}:
      match ok:
        case Validate.ValidateOk{block_height, tree_height, root}:
          Done{root}

def reduce_to_root.step(r: Result<&2, &2, TscWireError, BumpWire.Bump>) -> Result<&2, &2, TscWireError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{b}:
      reduce_to_root.go(Validate.validate_bump(b))

# The proof's Merkle root: converts to a compound BUMP and runs the checked
# BRC-74 reducer. For TscHeight proofs the embedded height is used so root-only
# callers need not repeat it; for legacy targets block_height is carried through.
def reduce_to_root(+tsc: TscProof, block_height: U64.U64) -> Result<&2, &2, TscWireError, +List<U32>>:
  match tsc:
    case TscProof{_, _, _, target, _}:
      reduce_to_root.step(to_bump(tsc, effective_height(target, block_height)))
# ==========================================================================
# JSON emission (compact; an adapter convenience, not a wire-interop proof)
# ==========================================================================

type JsonTarget is Data:
  JsonTarget{value: String, suffix: String}

def hex_reversed(+xs: +List<U32>) -> String:
  BumpWire.hex_lower(Bytes.reverse(xs))

def u64_decimal_hi0.go(+height: U64.U64, is_zero: Bool) -> Result<&2, &2, TscWireError, String>:
  match height:
    case U64.U64{lo, hi}:
      match is_zero:
        case True{}:
          Done{BumpWire.u32_decimal(lo)}
        case False{}:
          Fail{Unsupported{}}

def u64_decimal_hi0(+x: U64.U64) -> Result<&2, &2, TscWireError, String>:
  match x:
    case U64.U64{lo, hi}:
      u64_decimal_hi0.go(x, U32.is_eq(hi, 0))

def json_target.height.go(+height: U64.U64, is_zero: Bool) -> Result<&2, &2, TscWireError, JsonTarget>:
  match height:
    case U64.U64{lo, hi}:
      match is_zero:
        case True{}:
          Done{JsonTarget{BumpWire.u32_decimal(lo), ",\"targetType\":\"height\""}}
        case False{}:
          Fail{Unsupported{}}

def json_target.height(+height: U64.U64) -> Result<&2, &2, TscWireError, JsonTarget>:
  match height:
    case U64.U64{lo, hi}:
      json_target.height.go(height, U32.is_eq(hi, 0))

def json_target(t: TscTarget) -> Result<&2, &2, TscWireError, JsonTarget>:
  match t:
    case TscBlockHash{+hash}:
      Done{JsonTarget{"\"" ++ hex_reversed(hash) ++ "\"", SNil{}}}
    case TscBlockHeader{+header}:
      Done{JsonTarget{"\"" ++ BumpWire.hex_lower(header) ++ "\"", ",\"targetType\":\"header\""}}
    case TscMerkleRoot{+root}:
      Done{JsonTarget{"\"" ++ hex_reversed(root) ++ "\"", ",\"targetType\":\"merkleRoot\""}}
    case TscHeight{+height}:
      json_target.height(height)

def node_json(n: TscNode) -> String:
  match n:
    case TscHash{+hash}:
      "\"" ++ hex_reversed(hash) ++ "\""
    case TscDup{}:
      "\"*\""

def nodes_json.go(+xs: +List<TscNode>, +acc: String, first: Bool) -> String:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      match first:
        case True{}:
          nodes_json.go(t, node_json(h), False{})
        case False{}:
          nodes_json.go(t, acc ++ "," ++ node_json(h), False{})


def nodes_json(+nodes: +List<TscNode>) -> String:
  nodes_json.go(nodes, SNil{}, True{})

def tx_or_id_hex(full_tx: Bool, bytes: +List<U32>) -> String:
  match full_tx:
    case True{}:
      BumpWire.hex_lower(bytes)
    case False{}:
      hex_reversed(bytes)

def to_json.go2(tx_hex: String, +nodes: +List<TscNode>, +t: JsonTarget, i: String) -> String:
  match t:
    case JsonTarget{value, suffix}:
      "{\"index\":" ++ i ++ ",\"txOrId\":\"" ++ tx_hex ++ "\",\"target\":" ++ value ++ suffix ++ ",\"nodes\":[" ++ nodes_json(nodes) ++ "]}"

def to_json.idx(+t: JsonTarget, tx_hex: String, +nodes: +List<TscNode>, r: Result<&2, &2, TscWireError, String>) -> Result<&2, &2, TscWireError, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{i}:
      Done{to_json.go2(tx_hex, nodes, t, i)}

# Emits the compact JSON form. Digests use display byte order, raw
# transactions keep wire order, and a duplicate node is "*". "targetType" is omitted for the
# default 'hash'. Two-word values that do not fit a decimal u64 reject as
# Unsupported{} (the same documented limit as bump_to_json).
def to_json.go(+tsc: TscProof, r: Result<&2, &2, TscWireError, JsonTarget>) -> Result<&2, &2, TscWireError, String>:
  match tsc:
    case TscProof{+index, +full_tx, +tx_or_id, +target, +nodes}:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{t}:
          to_json.idx(t, tx_or_id_hex(full_tx, tx_or_id), nodes, u64_decimal_hi0(index))


def to_json(+tsc: TscProof) -> Result<&2, &2, TscWireError, String>:
  match tsc:
    case TscProof{+index, +full_tx, +tx_or_id, +target, +nodes}:
      to_json.go(tsc, json_target(target))
# ==========================================================================
# Fixtures and law predicates (closed conformance vectors)
#
# published_fixture is the exact binary proof from the TSC standard page
# (TS 2020.010-31 v0.5): flags 00, index 12, a 32-byte txid, targetType 0
# (block hash), five type-0 hash nodes. brc11_fixture is the same proof with
# flags 0x06 and a Bitcoin-VarInt height target (BRC-11, targetType 3,
# height 800000); nodes and target ordering are unchanged, so the computed
# root is identical. The expected roots were computed with an independent
# Python double-SHA256 oracle (.scratch/tsc_oracles.py).
# ==========================================================================

def published_fixture() -> +List<U32>:
  [
   0, 12, 239, 101, 164, 97, 21, 112, 48, 53, 57, 20, 61, 171, 214, 170,
   100, 219, 208, 244, 30, 216, 144, 116, 64, 109, 192, 231, 205, 37, 28, 241,
   239, 255, 105, 241, 123, 68, 207, 233, 194, 162, 50, 133, 22, 143, 224, 80,
   132, 225, 37, 77, 170, 83, 5, 49, 30, 216, 205, 149, 177, 158, 166, 176,
   237, 117, 5, 0, 142, 102, 216, 16, 38, 221, 178, 218, 224, 189, 136, 8,
   38, 50, 121, 15, 198, 146, 27, 41, 156, 167, 152, 8, 139, 239, 83, 37,
   166, 7, 239, 185, 0, 77, 16, 79, 55, 134, 84, 162, 94, 53, 219, 214,
   165, 57, 80, 90, 30, 61, 219, 186, 127, 146, 66, 4, 20, 56, 123, 181,
   177, 47, 193, 193, 15, 0, 71, 37, 129, 162, 10, 4, 60, 238, 85, 237,
   238, 28, 101, 221, 102, 119, 224, 153, 3, 242, 41, 146, 6, 45, 143, 212,
   184, 213, 93, 231, 176, 96, 0, 111, 204, 151, 139, 63, 153, 154, 61, 187,
   133, 166, 174, 85, 237, 192, 109, 217, 163, 8, 85, 160, 48, 180, 80, 32,
   108, 54, 70, 218, 219, 216, 192, 0, 66, 58, 176, 39, 60, 37, 114, 136,
   12, 220, 0, 48, 3, 76, 114, 236, 48, 14, 201, 221, 123, 188, 125, 63,
   148, 138, 157, 65, 179, 98, 30, 57
  ]

def brc11_fixture() -> +List<U32>:
  [
   6, 12, 239, 101, 164, 97, 21, 112, 48, 53, 57, 20, 61, 171, 214, 170,
   100, 219, 208, 244, 30, 216, 144, 116, 64, 109, 192, 231, 205, 37, 28, 241,
   239, 255, 254, 0, 53, 12, 0, 5, 0, 142, 102, 216, 16, 38, 221, 178,
   218, 224, 189, 136, 8, 38, 50, 121, 15, 198, 146, 27, 41, 156, 167, 152,
   8, 139, 239, 83, 37, 166, 7, 239, 185, 0, 77, 16, 79, 55, 134, 84,
   162, 94, 53, 219, 214, 165, 57, 80, 90, 30, 61, 219, 186, 127, 146, 66,
   4, 20, 56, 123, 181, 177, 47, 193, 193, 15, 0, 71, 37, 129, 162, 10,
   4, 60, 238, 85, 237, 238, 28, 101, 221, 102, 119, 224, 153, 3, 242, 41,
   146, 6, 45, 143, 212, 184, 213, 93, 231, 176, 96, 0, 111, 204, 151, 139,
   63, 153, 154, 61, 187, 133, 166, 174, 85, 237, 192, 109, 217, 163, 8, 85,
   160, 48, 180, 80, 32, 108, 54, 70, 218, 219, 216, 192, 0, 66, 58, 176,
   39, 60, 37, 114, 136, 12, 220, 0, 48, 3, 76, 114, 236, 48, 14, 201,
   221, 123, 188, 125, 63, 148, 138, 157, 65, 179, 98, 30, 57
  ]

def dup_fixture() -> +List<U32>:
  [
   4, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 1, 1
  ]

def empty_fixture() -> +List<U32>:
  [
   0, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 0
  ]

def cap_fixture() -> +List<U32>:
  [
   0, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187,
   187, 187, 65
  ]

def take_bytes.go(fuel: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match fuel:
    case 0n:
      List.reverse(&2, U32, acc)
    case 1n+q:
      match xs:
        case Nil{}:
          List.reverse(&2, U32, acc)
        case Con{h, t}:
          take_bytes.go(q, t, h <> acc)

def list_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          acc
        case _:
          False{}
    case Con{h, t}:
      match ys:
        case Nil{}:
          False{}
        case Con{h2, t2}:
          list_eq(t, t2, acc && U32.is_eq(h, h2))




def expected_root() -> +List<U32>:
  [112, 47, 97, 187, 145, 58, 194, 6, 62, 15, 42, 237, 109, 147, 61, 51,
   134, 35, 77, 165, 200, 235, 158, 48, 228, 152, 239, 210, 95, 183, 203, 150]


def dup_expected_root() -> +List<U32>:
  [205, 136, 108, 119, 104, 89, 25, 254, 27, 46, 34, 71, 26, 37, 127, 164,
   119, 150, 221, 54, 30, 238, 213, 31, 67, 85, 232, 232, 66, 3, 82, 87]

















def roundtrip.go(r: Result<&2, &2, TscWireError, TscProof>, +fixture: +List<U32>) -> Bool:
  match r:
    case Done{p}:
      list_eq(serialize(p), fixture, True{})
    case Fail{_}:
      False{}


def example_roundtrip_ok() -> Bool:
  roundtrip.go(deserialize_checked(published_fixture()), published_fixture())


def brc11_roundtrip_ok() -> Bool:
  roundtrip.go(deserialize_checked(brc11_fixture()), brc11_fixture())


def target_kind.classify(t: TscTarget) -> Bool:
  match t:
    case TscBlockHash{hash}:
      True{}
    case _:
      False{}


def target_kind.body(p: TscProof) -> Bool:
  match p:
    case TscProof{index, full_tx, tx_or_id, target, nodes}:
      target_kind.classify(target)



def target_kind.go(r: Result<&2, &2, TscWireError, TscProof>) -> Bool:
  match r:
    case Done{p}:
      target_kind.body(p)
    case Fail{_}:
      False{}



def example_target_hash_ok() -> Bool:
  target_kind.go(deserialize_checked(published_fixture()))


def height_of.value(+height: U64.U64) -> Bool:
  match height:
    case U64.U64{lo, hi}:
      U32.is_eq(lo, 800000) && U32.is_eq(hi, 0)


def height_of.classify(t: TscTarget) -> Bool:
  match t:
    case TscHeight{height}:
      height_of.value(height)
    case _:
      False{}



def height_of.body(p: TscProof) -> Bool:
  match p:
    case TscProof{index, full_tx, tx_or_id, target, nodes}:
      height_of.classify(target)



def height_of.go(r: Result<&2, &2, TscWireError, TscProof>) -> Bool:
  match r:
    case Done{p}:
      height_of.body(p)
    case Fail{_}:
      False{}



def brc11_height_ok() -> Bool:
  height_of.go(deserialize_checked(brc11_fixture()))


def index_of.value(+index: U64.U64) -> Bool:
  match index:
    case U64.U64{lo, hi}:
      U32.is_eq(lo, 12) && U32.is_eq(hi, 0)


def index_of.body(p: TscProof) -> Bool:
  match p:
    case TscProof{index, full_tx, tx_or_id, target, nodes}:
      index_of.value(index)



def index_of.go(r: Result<&2, &2, TscWireError, TscProof>) -> Bool:
  match r:
    case Done{p}:
      index_of.body(p)
    case Fail{_}:
      False{}



def example_index_ok() -> Bool:
  index_of.go(deserialize_checked(published_fixture()))


def node_count.body(p: TscProof) -> Bool:
  match p:
    case TscProof{index, full_tx, tx_or_id, target, nodes}:
      Nat.is_eq(List.length(&2, TscNode, nodes), 5n)


def node_count.go(r: Result<&2, &2, TscWireError, TscProof>) -> Bool:
  match r:
    case Done{p}:
      node_count.body(p)
    case Fail{_}:
      False{}



def example_node_count_ok() -> Bool:
  node_count.go(deserialize_checked(published_fixture()))


def root.go(r: Result<&2, &2, TscWireError, +List<U32>>, +expected: +List<U32>) -> Bool:
  match r:
    case Done{root}:
      list_eq(root, expected, True{})
    case Fail{_}:
      False{}


def reduce.go(r: Result<&2, &2, TscWireError, TscProof>, +expected: +List<U32>) -> Bool:
  match r:
    case Done{p}:
      root.go(reduce_to_root(p, U64.U64{0, 0}), expected)
    case Fail{_}:
      False{}


def example_root_ok() -> Bool:
  reduce.go(deserialize_checked(published_fixture()), expected_root())


def brc11_root_ok() -> Bool:
  reduce.go(deserialize_checked(brc11_fixture()), expected_root())


def take_bytes(n: Nat, +xs: +List<U32>) -> +List<U32>:
  take_bytes.go(n, xs, Nil{})

# The published fixture with bit 3 set in the flags byte (proofType tree).
def fixture_flags_tree() -> +List<U32>:
  List.append(&2, U32, [8], Validated.drop_n(1n, published_fixture()))

# The published fixture with bit 4 set in the flags byte (composite).
def fixture_flags_composite() -> +List<U32>:
  List.append(&2, U32, [16], Validated.drop_n(1n, published_fixture()))

# The published fixture with the first node's type byte set to 0x02
# (extension/reserved — unsupported).
def fixture_node_type2() -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, take_bytes(67n, published_fixture()), [2]), Validated.drop_n(68n, published_fixture()))

# The published fixture minus its last 3 bytes.
def fixture_truncated_sibling() -> +List<U32>:
  take_bytes(229n, published_fixture())

# The published fixture with one trailing byte appended.
def fixture_trailing() -> +List<U32>:
  List.append(&2, U32, published_fixture(), [0])

# A targetType 1 (block header, 80 bytes) proof with only 32 bytes of target
# present (truncated target).
def fixture_truncated_target() -> +List<U32>:
  [2, 0, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170,
   170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187]


def dup_root_ok() -> Bool:
  reduce.go(deserialize_checked(dup_fixture()), dup_expected_root())


# Positional conversion fixture. The hash bytes are pinned from the existing
# BRC-74 same-block merge fixture so the two formats describe the same pair.
def odd_index_fixture() -> TscProof:
  TscProof{U64.U64{1, 0}, False{}, [187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187, 187],
    TscHeight{U64.U64{100, 0}},
    [TscHash{[170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170, 170]}]}

def odd_index_fixture_bump.go(r: Result<&2, &2, TscWireError, BumpWire.Bump>) -> BumpWire.Bump:
  match r:
    case Done{bump}:
      bump
    case Fail{_}:
      BumpWire.Bump{U64.U64{100, 0}, 1, Nil{}}

def odd_index_fixture_bump() -> BumpWire.Bump:
  odd_index_fixture_bump.go(to_bump(odd_index_fixture(), U64.U64{100, 0}))

# ==============================================================================
# Target- and height-bound TSC verification against trusted canonical headers
# (bsv-h1wa.9 / BRC-10 & BRC-11)
#
# Separates pure root computation (reduce_to_root) from trusted chain inclusion:
#   * Checks expected subject txid (when supplied).
#   * Enforces policy on BRC-11 §2 deprecated legacy targets (hash/header/root).
#   * Rejects TscHeight disagreement with caller's claimed_height (HeightMismatch).
#   * Checks self-describing targets (TscMerkleRoot / TscBlockHeader) against the
#     computed root BEFORE chain lookup so malformed/forged proofs never report
#     UnknownChainContext.
#   * Binds the target and computed root to a strictly ordered trusted
#     CanonicalHeader snapshot (verifying header_id == hash256(header) and
#     optional nBits PoW), keeping UnknownChainContext strictly distinct from
#     invalid-proof errors (SubjectMismatch, HeightMismatch, TargetMismatch,
#     RootMismatch, ChainError) and UntrustedChainView.
# ==============================================================================

type TscVerifyPolicy is Data:
  TscVerifyPolicy{allow_legacy_targets: Bool, check_pow: Bool, claimed_height: Maybe<&2, U64.U64>}

type TscVerified is Data:
  TscVerified{height: U64.U64, block_hash: +List<U32>, txid: +List<U32>, merkle_root: +List<U32>}

type TscVerifyError is Data:
  TscWireErr{error: TscWireError}
  TscSubjectMismatch{}
  TscDeprecatedTarget{}
  TscHeightMismatch{}
  TscTargetMismatch{}
  TscRootMismatch{}
  TscUnknownChainContext{}
  TscUntrustedChainView{}
  TscChainError{error: Spv.SpvError}

def is_height_target(t: TscTarget) -> Bool:
  match t:
    case TscHeight{_}:
      True{}
    case _:
      False{}

def header_merkle_root(+h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, _, mr, _, _, _}:
      mr

def header_fields_valid(+h: Spv.BlockHeader) -> Bool:
  match h:
    case Spv.BlockHeader{_, +prev, +mr, _, _, _}:
      Validated.exactly_32(prev) && Validated.bytes_ok(prev)
        && Validated.exactly_32(mr) && Validated.bytes_ok(mr)

def check_canonical_header.id_eq(ok: Bool, +h: Spv.BlockHeader, +hid: +List<U32>) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match ok:
    case False{}:
      Fail{TscChainError{Spv.AnchorMismatch{}}}
    case True{}:
      Done{hid}

def check_canonical_header.pow_res(r: Result<&2, &2, Spv.SpvError, +List<U32>>, +expected_id: +List<U32>, +h: Spv.BlockHeader) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{TscChainError{e}}
    case Done{+hid}:
      check_canonical_header.id_eq(list_eq(hid, expected_id, True{}), h, hid)

def check_canonical_header.plain(valid: Bool, +h: Spv.BlockHeader, +expected_id: +List<U32>) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match valid:
    case False{}:
      Fail{TscChainError{Spv.MalformedHeader{}}}
    case True{}:
      +hid = Spv.header_id(h)
      check_canonical_header.id_eq(list_eq(hid, expected_id, True{}), h, hid)

def check_canonical_header(+entry: Spv.CanonicalHeader, check_pow: Bool) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match entry:
    case Spv.CanonicalHeader{_, +eid, +hdr}:
      match check_pow:
        case True{}:
          check_canonical_header.pow_res(Spv.pow_header_id(hdr), eid, hdr)
        case False{}:
          check_canonical_header.plain(header_fields_valid(hdr), hdr, eid)

def find_by_hash.eq(entries: +List<Spv.CanonicalHeader>, +want: +List<U32>) -> Bool:
  match entries:
    case Nil{}:
      False{}
    case Spv.CanonicalHeader{_, eid, _} <> _:
      list_eq(eid, want, True{})

def find_by_hash.go(entries: +List<Spv.CanonicalHeader>, +want: +List<U32>, eq: Bool) -> Maybe<Spv.CanonicalHeader>:
  match entries eq:
    case row <> _ True{}:
      Some{row}
    case _ <> +rest False{}:
      find_by_hash.go(rest, want, find_by_hash.eq(rest, want))
    case Nil{} _:
      None{}

def find_by_hash(+entries: +List<Spv.CanonicalHeader>, +want: +List<U32>) -> Maybe<Spv.CanonicalHeader>:
  find_by_hash.go(entries, want, find_by_hash.eq(entries, want))

def find_by_root.eq(entries: +List<Spv.CanonicalHeader>, +want: +List<U32>) -> Bool:
  match entries:
    case Nil{}:
      False{}
    case Spv.CanonicalHeader{_, _, hdr} <> _:
      list_eq(header_merkle_root(hdr), want, True{})

def find_by_root.go(entries: +List<Spv.CanonicalHeader>, +want: +List<U32>, eq: Bool) -> Maybe<Spv.CanonicalHeader>:
  match entries eq:
    case row <> _ True{}:
      Some{row}
    case _ <> +rest False{}:
      find_by_root.go(rest, want, find_by_root.eq(rest, want))
    case Nil{} _:
      None{}

def find_by_root(+entries: +List<Spv.CanonicalHeader>, +want: +List<U32>) -> Maybe<Spv.CanonicalHeader>:
  find_by_root.go(entries, want, find_by_root.eq(entries, want))

def verify_root_match(ok: Bool, +height: U64.U64, +hid: +List<U32>, +txid: +List<U32>, +root: +List<U32>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscRootMismatch{}}
    case True{}:
      Done{TscVerified{height, hid, txid, root}}

def verify_entry_root.auth(r: Result<&2, &2, TscVerifyError, +List<U32>>, +height: U64.U64, +hdr: Spv.BlockHeader, +txid: +List<U32>, +root: +List<U32>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+hid}:
      verify_root_match(list_eq(header_merkle_root(hdr), root, True{}), height, hid, txid, root)

def verify_entry_root(+entry: Spv.CanonicalHeader, +txid: +List<U32>, +root: +List<U32>, check_pow: Bool) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match entry:
    case Spv.CanonicalHeader{+eh, +eid, +ehdr}:
      verify_entry_root.auth(check_canonical_header(Spv.CanonicalHeader{eh, eid, ehdr}, check_pow), eh, ehdr, txid, root)

def verify_opt_entry(m: Maybe<Spv.CanonicalHeader>, +txid: +List<U32>, +root: +List<U32>, check_pow: Bool) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match m:
    case None{}:
      Fail{TscUnknownChainContext{}}
    case Some{entry}:
      verify_entry_root(entry, txid, root, check_pow)

def verify_entry_hash_eq(ok: Bool, +entry: Spv.CanonicalHeader, +txid: +List<U32>, +root: +List<U32>, check_pow: Bool) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscTargetMismatch{}}
    case True{}:
      verify_entry_root(entry, txid, root, check_pow)

def verify_hash_at_height(m: Maybe<Spv.CanonicalHeader>, +want_hash: +List<U32>, +txid: +List<U32>, +root: +List<U32>, check_pow: Bool) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match m:
    case None{}:
      Fail{TscUnknownChainContext{}}
    case Some{Spv.CanonicalHeader{+eh, +eid, +ehdr}}:
      verify_entry_hash_eq(list_eq(eid, want_hash, True{}), Spv.CanonicalHeader{eh, eid, ehdr}, txid, root, check_pow)

def verify_header_entry_eq(ok: Bool, +entry: Spv.CanonicalHeader, +txid: +List<U32>, +root: +List<U32>, check_pow: Bool) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscTargetMismatch{}}
    case True{}:
      verify_entry_root(entry, txid, root, check_pow)

def verify_header_entry(m: Maybe<Spv.CanonicalHeader>, +thdr_id: +List<U32>, +thdr_bs: +List<U32>, +txid: +List<U32>, +root: +List<U32>, check_pow: Bool) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match m:
    case None{}:
      Fail{TscUnknownChainContext{}}
    case Some{Spv.CanonicalHeader{+eh, +eid, +ehdr}}:
      verify_header_entry_eq(list_eq(eid, thdr_id, True{}) && list_eq(Spv.header_bytes(ehdr), thdr_bs, True{}),
        Spv.CanonicalHeader{eh, eid, ehdr}, txid, root, check_pow)

def verify_header_target.bind(+thdr_id: +List<U32>, +thdr_bs: +List<U32>, +txid: +List<U32>, +root: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match claimed:
    case Some{ch}:
      verify_header_entry(Spv.canonical_entry(ch, entries), thdr_id, thdr_bs, txid, root, check_pow)
    case None{}:
      verify_header_entry(find_by_hash(entries, thdr_id), thdr_id, thdr_bs, txid, root, check_pow)

def verify_header_target.root_ok(ok: Bool, +thdr: Spv.BlockHeader, +thdr_bs: +List<U32>, +txid: +List<U32>, +root: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscRootMismatch{}}
    case True{}:
      verify_header_target.bind(Spv.header_id(thdr), thdr_bs, txid, root, entries, check_pow, claimed)

def verify_header_target.parsed(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, +thdr_bs: +List<U32>, +txid: +List<U32>, +root: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match r:
    case Fail{_}:
      Fail{TscTargetMismatch{}}
    case Done{+thdr}:
      verify_header_target.root_ok(list_eq(header_merkle_root(thdr), root, True{}), thdr, thdr_bs, txid, root, entries, check_pow, claimed)

def verify_mroot_target.eq(ok: Bool, +txid: +List<U32>, +root: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscTargetMismatch{}}
    case True{}:
      match claimed:
        case Some{ch}:
          verify_opt_entry(Spv.canonical_entry(ch, entries), txid, root, check_pow)
        case None{}:
          verify_opt_entry(find_by_root(entries, root), txid, root, check_pow)

def verify_bhash_target.valid(ok: Bool, +tbh: +List<U32>, +txid: +List<U32>, +root: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscTargetMismatch{}}
    case True{}:
      match claimed:
        case Some{ch}:
          verify_hash_at_height(Spv.canonical_entry(ch, entries), tbh, txid, root, check_pow)
        case None{}:
          verify_opt_entry(find_by_hash(entries, tbh), txid, root, check_pow)

def verify_tsc.bind_target(target: TscTarget, +txid: +List<U32>, +root: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match target:
    case TscHeight{h}:
      verify_opt_entry(Spv.canonical_entry(h, entries), txid, root, check_pow)
    case TscBlockHash{+tbh}:
      verify_bhash_target.valid(Validated.exactly_32(tbh) && Validated.bytes_ok(tbh), tbh, txid, root, entries, check_pow, claimed)
    case TscBlockHeader{+thdr_bs}:
      verify_header_target.parsed(Spv.parse_header(thdr_bs), thdr_bs, txid, root, entries, check_pow, claimed)
    case TscMerkleRoot{+troot}:
      verify_mroot_target.eq(list_eq(troot, root, True{}), txid, root, entries, check_pow, claimed)

def verify_tsc.fold_bump(r: Result<&2, &2, Validate.BumpValidateError, Validate.ValidateOk>) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{TscWireErr{ValidateFailed{}}}
    case Done{Validate.ValidateOk{_, _, root}}:
      Done{root}

def verify_tsc.fold_cap(r: Result<&2, &2, TscWireError, Nat>, +index: U64.U64, +txid: +List<U32>, +n0: TscNode, +rest: +List<TscNode>) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{TscWireErr{e}}
    case Done{count}:
      level0 = BumpWire.sort_level([txid_leaf(index, txid), node_leaf(0n, n0, index)])
      verify_tsc.fold_bump(Validate.validate_bump(BumpWire.Bump{U64.U64{0, 0}, U32.from_nat(count), level0 <> levels_of(rest, index)}))

def verify_tsc.fold_nil(is_zero: Bool, +txid: +List<U32>) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match is_zero:
    case True{}:
      Done{txid}
    case False{}:
      Fail{TscWireErr{EmptyPath{}}}

def verify_tsc.fold(+index: U64.U64, +txid: +List<U32>, +nodes: +List<TscNode>) -> Result<&2, &2, TscVerifyError, +List<U32>>:
  match nodes:
    case Nil{}:
      verify_tsc.fold_nil(Spv.u64_eq(index, U64.U64{0, 0}), txid)
    case Con{n0, rest}:
      verify_tsc.fold_cap(nodes_cap(List.length(&2, TscNode, nodes)), index, txid, n0, rest)

def verify_tsc.rooted(r: Result<&2, &2, TscVerifyError, +List<U32>>, target: TscTarget, +txid: +List<U32>, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+root}:
      verify_tsc.bind_target(target, txid, root, entries, check_pow, claimed)

def verify_tsc.height_ok(ok: Bool, +index: U64.U64, +txid: +List<U32>, +nodes: +List<TscNode>, target: TscTarget, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscHeightMismatch{}}
    case True{}:
      verify_tsc.rooted(verify_tsc.fold(index, txid, nodes), target, txid, entries, check_pow, claimed)

def verify_tsc.check_height(target: TscTarget, claimed: Maybe<&2, U64.U64>) -> Bool:
  match target claimed:
    case TscHeight{h} Some{ch}:
      Spv.u64_eq(h, ch)
    case _ _:
      True{}

def verify_tsc.policy_gate(allowed: Bool, +index: U64.U64, +txid: +List<U32>, +nodes: +List<TscNode>, +target: TscTarget, +entries: +List<Spv.CanonicalHeader>, check_pow: Bool, +claimed: Maybe<&2, U64.U64>) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match allowed:
    case False{}:
      Fail{TscDeprecatedTarget{}}
    case True{}:
      verify_tsc.height_ok(verify_tsc.check_height(target, claimed), index, txid, nodes, target, entries, check_pow, claimed)

def verify_tsc.subject_ok(ok: Bool, +index: U64.U64, +txid: +List<U32>, +nodes: +List<TscNode>, +target: TscTarget, +entries: +List<Spv.CanonicalHeader>, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ok:
    case False{}:
      Fail{TscSubjectMismatch{}}
    case True{}:
      match policy:
        case TscVerifyPolicy{allow_legacy, check_pow, claimed}:
          verify_tsc.policy_gate(allow_legacy || is_height_target(target), index, txid, nodes, target, entries, check_pow, claimed)

def verify_tsc.subject_matches(expected: Maybe<&2, +List<U32>>, +txid: +List<U32>) -> Bool:
  match expected:
    case None{}:
      True{}
    case Some{+exp}:
      Validated.exactly_32(exp) && Validated.bytes_ok(exp) && list_eq(txid, exp, True{})

def verify_tsc.txid(mtx: Maybe<+List<U32>>, expected: Maybe<&2, +List<U32>>, +index: U64.U64, +nodes: +List<TscNode>, +target: TscTarget, +entries: +List<Spv.CanonicalHeader>, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match mtx:
    case None{}:
      Fail{TscWireErr{ValidateFailed{}}}
    case Some{+txid}:
      verify_tsc.subject_ok(verify_tsc.subject_matches(expected, txid), index, txid, nodes, target, entries, policy)

def verify_tsc.ordered(ordered: Bool, proof: TscProof, expected: Maybe<&2, +List<U32>>, +entries: +List<Spv.CanonicalHeader>, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match ordered:
    case False{}:
      Fail{TscUntrustedChainView{}}
    case True{}:
      match proof:
        case TscProof{index, +full_tx, +tx_or_id, target, nodes}:
          verify_tsc.txid(
            transaction_id(full_tx, tx_or_id, Validated.bytes_ok(tx_or_id) && (full_tx || Validated.exactly_32(tx_or_id))),
            expected, index, nodes, target, entries, policy)

def verify_tsc_canonical(proof: TscProof, expected_txid: Maybe<&2, +List<U32>>, +entries: +List<Spv.CanonicalHeader>, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  verify_tsc.ordered(Spv.canonical_ordered(entries, None{}, True{}), proof, expected_txid, entries, policy)

def verify_tsc_view(proof: TscProof, expected_txid: Maybe<&2, +List<U32>>, view: Spv.ChainView, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match view:
    case Spv.CanonicalChainView{entries}:
      verify_tsc_canonical(proof, expected_txid, entries, policy)
    case Spv.ChainView{_, _, _}:
      Fail{TscUntrustedChainView{}}

def verify_tsc_bytes.parsed(r: Result<&2, &2, TscWireError, TscProof>, expected_txid: Maybe<&2, +List<U32>>, +entries: +List<Spv.CanonicalHeader>, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  match r:
    case Fail{e}:
      Fail{TscWireErr{e}}
    case Done{proof}:
      verify_tsc_canonical(proof, expected_txid, entries, policy)

def verify_tsc_bytes_canonical(+bs: +List<U32>, expected_txid: Maybe<&2, +List<U32>>, +entries: +List<Spv.CanonicalHeader>, policy: TscVerifyPolicy) -> Result<&2, &2, TscVerifyError, TscVerified>:
  verify_tsc_bytes.parsed(deserialize_checked(bs), expected_txid, entries, policy)
