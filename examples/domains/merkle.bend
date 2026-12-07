import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/hash.bend as Hash
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/primitives/compactsize.bend as CompactSize
import ../../pkgs/merkle/bump_wire.bend as BumpWire
import ../../pkgs/merkle/bump_validate.bend as BumpValidate
import ../../pkgs/merkle/bump_ops.bend as BumpOps
import ../../pkgs/merkle/stump_wire.bend as StumpWire
import ../../pkgs/merkle/tsc_wire.bend as TscWire
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/tree.bend as MerkleTree
import ../../pkgs/primitives/cursor.bend as Cursor

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def show_cursor_tag(m: Maybe<&1, Cursor.Cursor>) -> String:
  match m:
    case Some{_}:
      "some"
    case None{}:
      "none"

def hi_lo(x1: U32, x2: U32) -> U64.U64:
  U64.U64{x1, x2}

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=bump_validate.hash_pair out=" ++ hex_bs(BumpValidate.hash_pair(Hash.hash256([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Hash.hash256([1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]))) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=bump_ops.hash_in_targets out=" ++ show_bool(BumpOps.hash_in_targets([1], [[2], [1]])) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=bump_wire.cursor out=" ++ show_cursor_tag(BumpWire.new_cursor_of([0])) ++ "\n"), u03 =>
  IO.bind(Unit, Unit, IO.print("case=stump_wire.cursor out=" ++ show_cursor_tag(StumpWire.new_cursor_of([0])) ++ "\n"), u04 =>
  IO.bind(Unit, Unit, IO.print("case=tsc_wire.cursor out=" ++ show_cursor_tag(TscWire.new_cursor_of([0])) ++ "\n"), u05 =>
  IO.bind(Unit, Unit, IO.print("case=spv.u64_inc out=" ++ hex_bs(U64.to_le_bytes(Spv.u64_inc(hi_lo(3, 0)))) ++ "\n"), u06 =>
  IO.bind(Unit, Unit, IO.print("case=tree.single_leaf out=" ++ hex_bs(MerkleTree.root(MerkleTree.combine_trees(MerkleTree.leaves_of([Hash.hash256([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])])))) ++ "\n"), u07 =>
  IO.exit(0))))))))
