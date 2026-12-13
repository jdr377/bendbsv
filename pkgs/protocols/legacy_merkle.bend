import Base
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Validated
import ../primitives/hash.bend as Hash
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ../merkle/spv.bend as Spv

# ==============================================================================
# Legacy Merkle path formats — JSON, binary and compound
# (bsv-plan-cat-legacy-merkle)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/transactions/0058.md   BRC-58 (legacy JSON Merkle Path)
#   ReferenceRepos/BRCs/transactions/0061.md   BRC-61 (Compound Merkle Path, CMP)
#   ReferenceRepos/BRCs/transactions/0071.md   BRC-71 (Merkle Path Binary Format, MPB)
#   ReferenceRepos/ts-stack/packages/sdk/src/transaction/MerklePath.ts
#
# WHAT THIS MODULE IS
#   The named, typed boundary for the three LEGACY path formats — kept
#   strictly DISTINCT from each other and from BUMP (BRC-74, the current
#   standard; nothing here treats a legacy record as BUMP):
#
#     1. BRC-58 — the legacy JSON path object `{ "index": <number>,
#        "path": [<32-byte hash hex>, ...] }`. The txid is NOT part of the
#        object (it is the filename/key), so the typed record carries only
#        `index: U64.U64` and `path: +List<+List<U32>>` (exactly 32-byte
#        hashes). A deterministic JSON emitter (`legacy_path_to_json`) is
#        provided for the roundtrip direction that is meaningful here;
#        JSON *parsing* is the host's (ADAPTER).
#     2. BRC-71 — the binary single-path format: `VarInt index`,
#        `VarInt nLeaves`, then `nLeaves` x 32-byte hash. Full checked parse
#        (`parse_binary_path`) and canonical re-encode
#        (`binary_path_to_bytes`); the published BRC-71 example round-trips
#        byte-identically (law-pinned).
#     3. BRC-61 — the binary Compound Merkle Path format: a 1-byte tree
#        height (max 64), then for each level from the MAXIMUM down to 0:
#        `VarInt nLeaves` followed by `nLeaves` x (`VarInt offset`, 32-byte
#        hash). Full checked parse (`parse_compound_path`), canonical
#        re-encode (`compound_path_to_bytes`), and per-index path derivation
#        (`extract_siblings`/`extract_path`) implementing exactly the
#        published algorithm (sibling offset = (index >> h) ^ 1). The
#        published BRC-61 example round-trips byte-identically (law-pinned);
#        the published derivation answer for the JSON example is pinned by
#        fixture.
#   The checked path model is `BumpWire.Bump` (the BUMP compound-path value
#   consumed by the checked reducer in pkgs/merkle/bump_validate.bend). All
#   three formats convert to it via `legacy_to_bump` / `binary_to_bump` /
#   `compound_to_bump` (the BRC-58 §Use algorithm: level 0 = txid leaf +
#   first sibling; sibling offset = (index >> h) ^ 1).
#
# Endianness: hashes are carried as opaque wire-order bytes, exactly as the
# published formats store them. Nothing on the wire path reverses. JSON
# emission displays hash hex with reversed bytes (the txid display
# convention), matching the sibling modules' JSON emitters; display order is
# an adapter convenience, never a proof input.
#
# WHAT THIS MODULE IS NOT
#   * Root computation (`compute_legacy_merkle_root`) and single-header root
#     checks (`verify_brc58_path_against_header`, `verify_brc71_binary_against_header`,
#     `verify_brc61_compound_against_header`) are NOT full SPV inclusion:
#     they never verify a header chain, trusted anchor, or longest-chain
#     selection (that belongs to `pkgs/merkle/spv.bend` after converting to BUMP).
#   * The BRC-58 "Merkle Proof" envelope (txid + block header + work + height,
#     §Merkle Proof JSON) is NOT modeled: it is a presentation/evidence form,
#     not a path format, and block-header validation is an SPV-boundary duty
#     (DEPENDENCY). BRC-58's object is the `{index, path}` pair only.
#   * The BRC-61 JSON encoding (array position == height ASCENDING) and the
#     BRC-61 binary encoding (height byte, MAXIMUM first) store the same
#     leaves in OPPOSITE level order. The typed `CompoundPath` records the
#     wire order (maximum first); JSON encoding is out of scope here (see
#     ledger A2).
#   * The CMP example's hashes are not re-derived here: the published JSON
#     derivation answer is pinned byte-for-byte by fixture; the binary
#     example round-trips byte-identically.
#   * No JSON parser is included (host-adapter concern; pkgs/protocols/
#     common.bend). The BRC-58 record is built by the host from decoded
#     values; this module validates the decoded record and emits JSON.
#   * Offsets/counts are U64 two-word values; heights are U32; the only Nats
#     are ≤65-iteration fuel counters for bounded recursions.
# ==============================================================================

type LegacyMerkleError is Data:
  BadHash{}             # a hash value is not exactly 32 bytes
  Truncated{}           # input ended before a complete record
  Trailing{}            # bytes remain after a complete record
  NonMinimal{}          # canonical CompactSize violation (a minimally-encoded varint would fit in fewer bytes)
  UnsupportedHeight{}   # BRC-61 height byte exceeds 64 (or any marker outside the defined set)
  EmptyPath{}           # zero-length path where a checked BUMP conversion is requested
  PathTooLong{}         # more than 65 siblings (above any 2^64-leaf tree under the height convention)
  MissingSibling{}      # BRC-61 derivation: no hash for this index at some height
  MissingIndex{}        # BRC-61: "We must include the txid and offset within a block at height 0" — the index is absent at height 0
  TxidMismatch{}        # BRC-61: the height-0 leaf at the txid's index is not the caller's txid
  Unsupported{}         # catch-all for out-of-domain magnitudes (two-word > U32 for treeHeight) and unverifiable indices
  MissingDependency{}   # an explicit dependency is not satisfiable inside this module

# ==============================================================================
# Record types (one per format; never merged)
# ==============================================================================

# BRC-58: {"index": <number>, "path": [<32-byte hash>, ...]}. The txid is the
# object's filename/key and is NOT carried (the host binds it).
type LegacyPath is Data:
  LegacyPath{index: U64.U64, path: +List<+List<U32>>}

# One BRC-61 (compound) leaf: a varint offset and a 32-byte hash.
type CompoundLeaf is Data:
  CompoundLeaf{offset: U64.U64, hash: +List<U32>}

# BRC-61: tree height (max 64) plus the levels in WIRE order (maximum height
# first, as on the wire). This module never re-orders on the wire path.
type CompoundPath is Data:
  CompoundPath{max_height: U32, levels: +List<+List<CompoundLeaf>>}

# BRC-71: index, number of leaves, then the leaves.
type BinaryPath is Data:
  BinaryPath{index: U64.U64, path: +List<+List<U32>>}

# A strict 32-byte read (Cursor.read_exact(32, 32, c)); leaves cannot be short.
type HashOut is Data:
  HashOut{hash: +List<U32>, rest: Cursor.Cursor}

# Leaf list walk for the binary formats. Termination: fuel is the byte
# remaining in the input; every iteration consumes at least 32 bytes.
type BinaryLeavesStep is Data:
  BinaryLeavesDone{next: U64.U64, hash: +List<U32>, acc: +List<+List<U32>>, rest: Cursor.Cursor}
  BinaryLeavesFail{error: LegacyMerkleError}

type BinaryPathOut is Data:
  BinaryPathOut{hashes: +List<+List<U32>>, rest: Cursor.Cursor}

type CompoundLeafOut is Data:
  CompoundLeafOut{leaf: CompoundLeaf, rest: Cursor.Cursor}

type CompoundLeavesStep is Data:
  CompoundLeavesDone{next: U64.U64, leaf: CompoundLeaf, acc: +List<CompoundLeaf>, rest: Cursor.Cursor}
  CompoundLeavesFail{error: LegacyMerkleError}

type CompoundLevelOut is Data:
  CompoundLevelOut{leaves: +List<CompoundLeaf>, rest: Cursor.Cursor}

type SiblingStep is Data:
  SiblingMissing{}
  SiblingFound{hash: +List<U32>}

# ==============================================================================
# 4. Explicit ports with typed unavailable results (never booleans)
# ==============================================================================

type LegacyMerklePort is Data:
  Available{}
  Unavailable{}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def u64_eq.chk(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def is_32(+xs: +List<U32>) -> Bool:
  Validated.exactly_32(xs) && Validated.bytes_ok(xs)

def all_32(+xs: +List<+List<U32>>, acc: Bool) -> Bool:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      all_32(t, acc && is_32(h))

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def u64_shr1(+a: U64.U64) -> U64.U64:
  match a:
    case U64.U64{lo, hi}:
      U64.U64{
        U32.or(U32.shrn(lo, 1n), U32.mul(U32.and(hi, 1), 2147483648)),
        U32.shrn(hi, 1n)
      }

def u64_shr_n(+n: Nat, +x: U64.U64) -> U64.U64:
  match n:
    case 0n:
      x
    case 1n+q:
      u64_shr_n(q, u64_shr1(x))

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

# ==============================================================================
# Checked-model conversion (the BUMP compound path the reducer consumes;
# BRC-58 §Use algorithm: level 0 = txid leaf + first sibling; level h carries
# sibling path[h] at offset (index >> h) ^ 1)
# ==============================================================================

def txid_leaf(+index: U64.U64, +txid: +List<U32>) -> BumpWire.Leaf:
  BumpWire.Leaf{index, 2, txid}

def sibling_leaf(+h: Nat, +index: U64.U64, +hash: +List<U32>) -> BumpWire.Leaf:
  BumpWire.Leaf{u64_xor_one(u64_shr_n(h, index)), 0, hash}

def paths_to_bump.go(+path: +List<+List<U32>>, +h: Nat, +index: U64.U64, +acc: +List<+List<BumpWire.Leaf>>) -> +List<+List<BumpWire.Leaf>>:
  match path:
    case Nil{}:
      acc
    case Con{s, rest}:
      paths_to_bump.go(rest, (h + 1n : Nat), index, List.append(&2, +List<BumpWire.Leaf>, acc, [[sibling_leaf(h, index, s)]]))

def paths_to_bump.gates(+txid_ok: Bool, +nonempty: Bool, +len_ok: Bool) -> Result<&2, &2, LegacyMerkleError, Unit>:
  match txid_ok:
    case False{}:
      Fail{BadHash{}}
    case True{}:
      match nonempty:
        case False{}:
          Fail{EmptyPath{}}
        case True{}:
          match len_ok:
            case True{}:
              Done{Unit{}}
            case False{}:
              Fail{PathTooLong{}}

def paths_to_bump.finish(+r: Result<&2, &2, LegacyMerkleError, Unit>, +index: U64.U64, +txid: +List<U32>, +path: +List<+List<U32>>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match path:
        case Nil{}:
          Fail{EmptyPath{}}
        case Con{s0, rest}:
          Done{BumpWire.Bump{block_height, U32.from_nat(List.length(&2, List<&2, U32>, path)), paths_to_bump.go(rest, 1n, index, [[txid_leaf(index, txid), sibling_leaf(0n, index, s0)]])}}

def paths_to_bump(+index: U64.U64, +txid: +List<U32>, +path: +List<+List<U32>>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  paths_to_bump.finish(
    paths_to_bump.gates(is_32(txid) && all_32(path, True{}), Nat.is_ge(List.length(&2, List<&2, U32>, path), 1n), Nat.is_le(List.length(&2, List<&2, U32>, path), 64n)),
    index, txid, path, block_height)

# ==============================================================================
# 1. BRC-58 — legacy JSON path object boundary
# ==============================================================================

def legacy_path.gates(+ok: Bool, +index: U64.U64, +path: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, LegacyPath>:
  match ok:
    case False{}:
      Fail{BadHash{}}
    case True{}:
      Done{LegacyPath{index, path}}

def legacy_path(+index: U64.U64, +path: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, LegacyPath>:
  legacy_path.gates(all_32(path, True{}), index, path)

def u32_decimal.go(+fuel: Nat, +n: U32, +started: Bool, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+q:
      match n:
        case 0:
          match started:
            case True{}:
              acc
            case False{}:
              SCon{Chr{48}, SNil{}}
        case _:
          u32_decimal.go(q, U32.div(n, 10), True{}, SCon{Chr{U32.add(U32.mod(n, 10), 48)}, acc})

# U32 decimal rendering; at most ten digits. Returns "0" for zero.
def u32_decimal(+n: U32) -> String:
  u32_decimal.go(10n, n, False{}, SNil{})

def u64_to_decimal.hi0(+is_zero: Bool, +lo: U32) -> Result<&2, &2, LegacyMerkleError, String>:
  match is_zero:
    case True{}:
      Done{u32_decimal(lo)}
    case False{}:
      Fail{Unsupported{}}

def u64_to_decimal(+x: U64.U64) -> Result<&2, &2, LegacyMerkleError, String>:
  match x:
    case U64.U64{lo, hi}:
      u64_to_decimal.hi0(U32.is_eq(hi, 0), lo)

def nib.go(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(n, 48)}
    case False{}:
      Chr{U32.add(n, 87)}

def nib(+n: U32) -> Char:
  nib.go(n, U32.is_lt(n, 10))

def byte_hex(+b: U32) -> String:
  SCon{nib(U32.shrn(b, 4n)), SCon{nib(U32.and(b, 15)), SNil{}}}

def hex_lower(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> t:
      byte_hex(h) ++ hex_lower(t)

def hex_reversed(+xs: +List<U32>) -> String:
  hex_lower(Bytes.reverse(xs))

def quoted(+h: +List<U32>) -> String:
  "\"" ++ hex_reversed(h) ++ "\""

def json_path_list.go(+xs: +List<+List<U32>>, +acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case Con{h, rest}:
      match rest:
        case Nil{}:
          acc ++ quoted(h)
        case _:
          json_path_list.go(rest, acc ++ quoted(h) ++ ",")

def json_path_list(+xs: +List<+List<U32>>) -> String:
  json_path_list.go(xs, SNil{})

def legacy_path_to_json.go(+r: Result<&2, &2, LegacyMerkleError, String>, +path: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, String>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{index_text}:
      Done{"{\"index\":" ++ index_text ++ ",\"path\":[" ++ json_path_list(path) ++ "]}"}

# Deterministic JSON emission for the BRC-58 object shape. Display order of
# hash hex is reversed (the txid display convention); `index` must fit U32.
# JSON *parsing* is the host's; this module never parses JSON.
def legacy_path_to_json(+p: LegacyPath) -> Result<&2, &2, LegacyMerkleError, String>:
  match p:
    case LegacyPath{index, +path}:
      legacy_path_to_json.go(u64_to_decimal(index), path)

def legacy_to_bump(+p: LegacyPath, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match p:
    case LegacyPath{index, +path}:
      paths_to_bump(index, txid, path, block_height)

# ==============================================================================
# Shared count helper (no Nat -> U64 converter exists in Base)
# ==============================================================================

def u64_inc.go(+lo: U32, +hi: U32, roll: Bool) -> U64.U64:
  match roll:
    case True{}:
      U64.U64{0, U32.add(hi, 1)}
    case False{}:
      U64.U64{U32.add(lo, 1), hi}

def u64_inc(+x: U64.U64) -> U64.U64:
  match x:
    case U64.U64{lo, hi}:
      u64_inc.go(lo, hi, U32.is_eq(lo, 4294967295))

def u64_len_hashes(+xs: +List<+List<U32>>, +acc: U64.U64) -> U64.U64:
  match xs:
    case Nil{}:
      acc
    case _h <> t:
      u64_len_hashes(t, u64_inc(acc))

def concat_hashes(+xs: +List<+List<U32>>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      List.append(&2, U32, h, concat_hashes(t))

# ==============================================================================
# Varint decode (strict canonical CompactSize; LE wire order)
# ==============================================================================

def varint.from_compact(e: CompactSize.CompactError) -> Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>:
  match e:
    case CompactSize.Truncated{}:
      Fail{Truncated{}}
    case CompactSize.NonMinimal{}:
      Fail{NonMinimal{}}
    case CompactSize.ResourceLimit{}:
      Fail{Unsupported{}}

def varint.to_u64(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>:
  match r:
    case Done{rec}:
      Done{rec}
    case Fail{e}:
      varint.from_compact(e)

def read_varint(c: Cursor.Cursor) -> Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>:
  varint.to_u64(CompactSize.decode(c))

def read_hash_32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, LegacyMerkleError, HashOut>:
  match r:
    case Done{rec}:
      match rec:
        case Cursor.CursorExact{hash, rest2}:
          Done{HashOut{hash, rest2}}
    case Fail{_}:
      Fail{Truncated{}}

def read_hash_32(rest: Cursor.Cursor) -> Result<&2, &2, LegacyMerkleError, HashOut>:
  read_hash_32.go(Cursor.read_exact(32, 32, rest))

def u64_dec.go(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, LegacyMerkleError, U64.U64>:
  match r:
    case Done{v}:
      Done{v}
    case Fail{_}:
      Fail{Unsupported{}}

def u64_dec(x: U64.U64) -> Result<&2, &2, LegacyMerkleError, U64.U64>:
  u64_dec.go(U64.sub(x, U64.U64{1, 0}))

def binary_leaves.hop.dec(r: Result<&2, &2, LegacyMerkleError, U64.U64>, +hash: +List<U32>, +acc: +List<+List<U32>>, +rest: Cursor.Cursor) -> BinaryLeavesStep:
  match r:
    case Done{next}:
      BinaryLeavesDone{next, hash, acc, rest}
    case Fail{e}:
      BinaryLeavesFail{e}

def binary_leaves.hop(r: Result<&2, &2, LegacyMerkleError, HashOut>, remaining: U64.U64, +acc: +List<+List<U32>>) -> BinaryLeavesStep:
  match r:
    case Done{rec}:
      match rec:
        case HashOut{hash, rest}:
          binary_leaves.hop.dec(u64_dec(remaining), hash, acc, rest)
    case Fail{e}:
      BinaryLeavesFail{e}

def binary_leaves.go(fuel: Nat, step: BinaryLeavesStep, +acc: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, BinaryPathOut>:
  match fuel:
    case 0n:
      Fail{Unsupported{}}
    case 1n+q:
      match step:
        case BinaryLeavesDone{next, +hash, +acc2, rest}:
          match next:
            case U64.U64{0, 0}:
              Done{BinaryPathOut{List.reverse(&2, List<&2, U32>, hash <> acc2), rest}}
            case _:
              binary_leaves.go(q, binary_leaves.hop(read_hash_32(rest), next, hash <> acc2), hash <> acc2)
        case BinaryLeavesFail{e}:
          Fail{e}

def binary_leaves(+c: Cursor.Cursor, +remaining: U64.U64, +acc: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, BinaryPathOut>:
  match remaining:
    case U64.U64{0, 0}:
      Done{BinaryPathOut{List.reverse(&2, List<&2, U32>, acc), c}}
    case _:
      binary_leaves.go(Cursor.remaining(c), binary_leaves.hop(read_hash_32(c), remaining, acc), acc)

def binary_path.trailing(remaining: Nat, +index: U64.U64, +hashes: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, BinaryPath>:
  match remaining:
    case 0n:
      Done{BinaryPath{index, hashes}}
    case _:
      Fail{Trailing{}}

def binary_path.after_leaves(+r: Result<&2, &2, LegacyMerkleError, BinaryPathOut>, +index: U64.U64) -> Result<&2, &2, LegacyMerkleError, BinaryPath>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case BinaryPathOut{+hashes, rest}:
          binary_path.trailing(Cursor.remaining(rest), index, hashes)

def binary_path.after_count(+r: Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>, +index: U64.U64) -> Result<&2, &2, LegacyMerkleError, BinaryPath>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{value, rest}:
          binary_path.after_leaves(binary_leaves(rest, value, Nil{}), index)

def binary_path.after_index(+r: Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>) -> Result<&2, &2, LegacyMerkleError, BinaryPath>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{value, rest}:
          binary_path.after_count(read_varint(rest), value)

def parse_binary_path.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, LegacyMerkleError, BinaryPath>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{c}:
      binary_path.after_index(read_varint(c))

def parse_binary_path(+bs: +List<U32>) -> Result<&2, &2, LegacyMerkleError, BinaryPath>:
  parse_binary_path.go(Cursor.new_cursor(bs))

# Canonical re-encode (BRC-71): exactly the inverse of parse_binary_path.
def binary_path_to_bytes(+p: BinaryPath) -> +List<U32>:
  match p:
    case BinaryPath{index, +path}:
      List.append(&2, U32, CompactSize.encode(index), List.append(&2, U32, CompactSize.encode(u64_len_hashes(path, U64.U64{0, 0})), concat_hashes(path)))

def binary_path_roundtrip.go(+r: Result<&2, &2, LegacyMerkleError, BinaryPath>, +bs: +List<U32>) -> Result<&2, &2, LegacyMerkleError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      Done{bytes_eq(binary_path_to_bytes(p), bs)}

# ==============================================================================
# Codec roundtrip checkers (parse -> re-encode -> byte equality)
# ==============================================================================

def binary_path_roundtrip(+bs: +List<U32>) -> Result<&2, &2, LegacyMerkleError, Bool>:
  binary_path_roundtrip.go(parse_binary_path(bs), bs)

def binary_to_bump(+p: BinaryPath, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match p:
    case BinaryPath{index, +path}:
      paths_to_bump(index, txid, path, block_height)

def compound_leaf.after_hash(+r: Result<&2, &2, LegacyMerkleError, HashOut>, +offset: U64.U64) -> Result<&2, &2, LegacyMerkleError, CompoundLeafOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case HashOut{hash, rest2}:
          Done{CompoundLeafOut{CompoundLeaf{offset, hash}, rest2}}

def compound_leaf.after_offset(+r: Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>) -> Result<&2, &2, LegacyMerkleError, CompoundLeafOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{value, rest}:
          compound_leaf.after_hash(read_hash_32(rest), value)

# ==============================================================================
# 3. BRC-61 — Compound Merkle Path (CMP) binary format
# ==============================================================================

def compound_leaf(rest: Cursor.Cursor) -> Result<&2, &2, LegacyMerkleError, CompoundLeafOut>:
  compound_leaf.after_offset(read_varint(rest))

def compound_leaves.hop.dec(r: Result<&2, &2, LegacyMerkleError, U64.U64>, +leaf: CompoundLeaf, +acc: +List<CompoundLeaf>, +rest: Cursor.Cursor) -> CompoundLeavesStep:
  match r:
    case Done{next}:
      CompoundLeavesDone{next, leaf, acc, rest}
    case Fail{e}:
      CompoundLeavesFail{e}

def compound_leaves.hop(r: Result<&2, &2, LegacyMerkleError, CompoundLeafOut>, remaining: U64.U64, +acc: +List<CompoundLeaf>) -> CompoundLeavesStep:
  match r:
    case Done{rec}:
      match rec:
        case CompoundLeafOut{leaf, rest}:
          compound_leaves.hop.dec(u64_dec(remaining), leaf, acc, rest)
    case Fail{e}:
      CompoundLeavesFail{e}

def compound_leaves.go(fuel: Nat, step: CompoundLeavesStep, +acc: +List<CompoundLeaf>) -> Result<&2, &2, LegacyMerkleError, CompoundLevelOut>:
  match fuel:
    case 0n:
      Fail{Unsupported{}}
    case 1n+q:
      match step:
        case CompoundLeavesDone{next, +leaf, +acc2, rest}:
          match next:
            case U64.U64{0, 0}:
              Done{CompoundLevelOut{List.reverse(&2, CompoundLeaf, leaf <> acc2), rest}}
            case _:
              compound_leaves.go(q, compound_leaves.hop(compound_leaf(rest), next, leaf <> acc2), leaf <> acc2)
        case CompoundLeavesFail{e}:
          Fail{e}

def compound_leaves(+c: Cursor.Cursor, +remaining: U64.U64, +acc: +List<CompoundLeaf>) -> Result<&2, &2, LegacyMerkleError, CompoundLevelOut>:
  match remaining:
    case U64.U64{0, 0}:
      Done{CompoundLevelOut{List.reverse(&2, CompoundLeaf, acc), c}}
    case _:
      compound_leaves.go(Cursor.remaining(c), compound_leaves.hop(compound_leaf(c), remaining, acc), acc)

def compound_path.level(+r: Result<&2, &2, LegacyMerkleError, CompactSize.CompactOut>) -> Result<&2, &2, LegacyMerkleError, CompoundLevelOut>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rec}:
      match rec:
        case CompactSize.CompactOut{value, rest}:
          compound_leaves(rest, value, Nil{})

def compound_path.exact(remaining: Nat, +max_height: U32, +levels: +List<+List<CompoundLeaf>>) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  match remaining:
    case 0n:
      Done{CompoundPath{max_height, levels}}
    case _:
      Fail{Trailing{}}

def compound_path.levels.go(+fuel: Nat, +r: Result<&2, &2, LegacyMerkleError, CompoundLevelOut>, +rest: Cursor.Cursor, +acc: +List<+List<CompoundLeaf>>, +max_height: U32) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  match fuel:
    case 0n:
      compound_path.exact(Cursor.remaining(rest), max_height, List.reverse(&2, List<&2, CompoundLeaf>, acc))
    case 1n+q:
      match r:
        case Fail{e}:
          Fail{e}
        case Done{rec}:
          match rec:
            case CompoundLevelOut{+leaves, rest2}:
              compound_path.levels.go(q, compound_path.level(read_varint(rest2)), rest2, List.append(&2, List<&2, CompoundLeaf>, [leaves], acc), max_height)

def compound_path.levels(+max_height: U32, +rest: Cursor.Cursor) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  compound_path.levels.go((U32.to_nat(max_height) + 1n : Nat), compound_path.level(read_varint(rest)), rest, Nil{}, max_height)

def parse_compound_path.height_gate(+ok: Bool, +height: U32, +rest: Cursor.Cursor) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  match ok:
    case True{}:
      compound_path.levels(height, rest)
    case False{}:
      Fail{UnsupportedHeight{}}

def parse_compound_path.height(+r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{rec}:
      match rec:
        case Cursor.CursorU32{height, rest}:
          parse_compound_path.height_gate(U32.is_le(height, 64), height, rest)

def parse_compound_path.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{c}:
      parse_compound_path.height(Cursor.read_byte(c))

def parse_compound_path(+bs: +List<U32>) -> Result<&2, &2, LegacyMerkleError, CompoundPath>:
  parse_compound_path.go(Cursor.new_cursor(bs))

def u64_len_leaves(+xs: +List<CompoundLeaf>, +acc: U64.U64) -> U64.U64:
  match xs:
    case Nil{}:
      acc
    case _h <> t:
      u64_len_leaves(t, u64_inc(acc))

def leaf_bytes(l: CompoundLeaf) -> +List<U32>:
  match l:
    case CompoundLeaf{offset, +hash}:
      List.append(&2, U32, CompactSize.encode(offset), hash)

def leaves_bytes(+xs: +List<CompoundLeaf>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      List.append(&2, U32, leaf_bytes(h), leaves_bytes(t))

def levels_bytes(+xs: +List<+List<CompoundLeaf>>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +lvl <> rest:
      List.append(&2, U32, List.append(&2, U32, CompactSize.encode(u64_len_leaves(lvl, U64.U64{0, 0})), leaves_bytes(lvl)), levels_bytes(rest))

# Canonical re-encode (BRC-61): exactly the inverse of parse_compound_path.
def compound_path_to_bytes(+p: CompoundPath) -> +List<U32>:
  match p:
    case CompoundPath{max_height, +levels}:
      max_height <> levels_bytes(levels)

def compound_path_roundtrip.go(+r: Result<&2, &2, LegacyMerkleError, CompoundPath>, +bs: +List<U32>) -> Result<&2, &2, LegacyMerkleError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{p}:
      Done{bytes_eq(compound_path_to_bytes(p), bs)}

def compound_path_roundtrip(+bs: +List<U32>) -> Result<&2, &2, LegacyMerkleError, Bool>:
  compound_path_roundtrip.go(parse_compound_path(bs), bs)

# --------------------------------------------------------------------------
# Per-index path derivation (BRC-61: sibling offset = (index >> h) ^ 1;
# the published JSON derivation order is TOP level first; this returns the
# list ASCENDING by height, which is the BUMP level order)
# --------------------------------------------------------------------------

def pick_first(have: Maybe<+List<U32>>, +same: Bool, +hash: +List<U32>) -> Maybe<+List<U32>>:
  match have:
    case Some{_}:
      have
    case None{}:
      match same:
        case True{}:
          Some{hash}
        case False{}:
          None{}

def leaf_offset(+l: CompoundLeaf) -> U64.U64:
  match l:
    case CompoundLeaf{offset, _}:
      offset

def leaf_hash(+l: CompoundLeaf) -> +List<U32>:
  match l:
    case CompoundLeaf{_, hash}:
      hash

def compound_sibling_at.go(+leaves: +List<CompoundLeaf>, +target: U64.U64, found: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match leaves:
    case Nil{}:
      found
    case Con{leaf, rest}:
      compound_sibling_at.go(rest, target, pick_first(found, u64_eq(leaf_offset(leaf), target), leaf_hash(leaf)))

def compound_sibling_at(+leaves: +List<CompoundLeaf>, +target: U64.U64) -> Maybe<+List<U32>>:
  compound_sibling_at.go(leaves, target, None{})

def nth_level(+xs: +List<+List<CompoundLeaf>>, +n: Nat) -> Maybe<+List<CompoundLeaf>>:
  match xs:
    case Nil{}:
      None{}
    case Con{h, t}:
      match n:
        case 0n:
          Some{h}
        case 1n+q:
          nth_level(t, q)

def sibling_step(m: Maybe<+List<U32>>) -> SiblingStep:
  match m:
    case None{}:
      SiblingMissing{}
    case Some{hash}:
      SiblingFound{hash}

def head_of(+levels: +List<+List<CompoundLeaf>>) -> +List<CompoundLeaf>:
  match levels:
    case Nil{}:
      Nil{}
    case Con{leaves, _}:
      leaves

def step_next(+h_top: Nat, +rest: +List<+List<CompoundLeaf>>, +index: U64.U64) -> SiblingStep:
  sibling_step(compound_sibling_at(head_of(rest), u64_xor_one(u64_shr_n(Nat.sub(h_top, 1n), index))))

def extract_siblings.go(+fuel: Nat, +step: SiblingStep, +h_top: Nat, +levels: +List<+List<CompoundLeaf>>, +index: U64.U64, +acc: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, +List<+List<U32>>>:
  match fuel:
    case 0n:
      Done{acc}
    case 1n+q:
      match step:
        case SiblingMissing{}:
          Fail{MissingSibling{}}
        case SiblingFound{hash}:
          match levels:
            case Nil{}:
              Fail{Truncated{}}
            case Con{leaves, rest}:
              extract_siblings.go(q, step_next(h_top, rest, index), Nat.sub(h_top, 1n), rest, index, hash <> acc)

def extract_siblings(+cmp: CompoundPath, +index: U64.U64) -> Result<&2, &2, LegacyMerkleError, +List<+List<U32>>>:
  match cmp:
    case CompoundPath{max_height, +levels}:
      extract_siblings.go((U32.to_nat(max_height) + 1n : Nat), sibling_step(compound_sibling_at(head_of(levels), u64_xor_one(u64_shr_n(U32.to_nat(max_height), index)))), U32.to_nat(max_height), levels, index, Nil{})

def extract_path(+cmp: CompoundPath, +index: U64.U64) -> Result<&2, &2, LegacyMerkleError, +List<+List<U32>>>:
  extract_siblings(cmp, index)

def compound_to_bump.build(+r: Result<&2, &2, LegacyMerkleError, +List<+List<U32>>>, +index: U64.U64, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{siblings}:
      paths_to_bump(index, txid, siblings, block_height)

def compound_to_bump.txideq(+same: Bool, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match same:
    case False{}:
      Fail{TxidMismatch{}}
    case True{}:
      compound_to_bump.build(extract_siblings(cmp, index), index, txid, block_height)

# BRC-61 §Specification: "We must include the txid and offset within a
# block at height 0." The caller's txid must equal the height-0 leaf at
# the caller's index; anything else is rejected (MissingIndex{}/TxidMismatch{}).
def compound_to_bump.txidscan(txn: Maybe<+List<U32>>, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match txn:
    case None{}:
      Fail{MissingIndex{}}
    case Some{h}:
      compound_to_bump.txideq(bytes_eq(h, txid), cmp, index, txid, block_height)

def compound_to_bump.lvl0(level0: Maybe<+List<CompoundLeaf>>, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match level0:
    case None{}:
      Fail{Truncated{}}
    case Some{leaves}:
      compound_to_bump.txidscan(compound_sibling_at(leaves, index), cmp, index, txid, block_height)

def compound_to_bump.gates(+txid_ok: Bool, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  match txid_ok:
    case False{}:
      Fail{BadHash{}}
    case True{}:
      match cmp:
        case CompoundPath{max_height, +levels}:
          compound_to_bump.lvl0(nth_level(levels, U32.to_nat(max_height)), cmp, index, txid, block_height)

def compound_to_bump(+cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +block_height: U64.U64) -> Result<&2, &2, LegacyMerkleError, BumpWire.Bump>:
  compound_to_bump.gates(is_32(txid), cmp, index, txid, block_height)

def network_port_availability() -> LegacyMerklePort:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, LegacyMerkleError, Unit>:
  Fail{MissingDependency{}}

# ==============================================================================
# Checked Merkle root computation & header verification (BRC-58 / BRC-61 / BRC-71)
# ==============================================================================

type LegacyVerifyError is Data:
  PathError{error: LegacyMerkleError}
  BadHeader{}           # supplied 80-byte block header is malformed
  InsufficientWork{}    # supplied block header fails compact-target PoW check
  RootMismatch{}        # computed Merkle root does not equal the header's merkle_root

def lm_index_is_odd(+idx: U64.U64) -> Bool:
  match idx:
    case U64.U64{+lo, _}:
      U32.is_eq(U32.and(lo, 1), 1)

def lm_pair_hash(is_odd: Bool, +cur: +List<U32>, +sib: +List<U32>) -> +List<U32>:
  match is_odd:
    case False{}:
      Hash.hash256(List.append(&2, U32, cur, sib))
    case True{}:
      Hash.hash256(List.append(&2, U32, sib, cur))

def lm_step_hash_ok(ok: Bool, +sib: +List<U32>, +cur: +List<U32>, +idx: U64.U64) -> Result<&2, &2, LegacyMerkleError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadHash{}}
    case True{}:
      Done{lm_pair_hash(lm_index_is_odd(idx), cur, sib)}

def lm_step_hash(+sib: +List<U32>, +cur: +List<U32>, +idx: U64.U64) -> Result<&2, &2, LegacyMerkleError, +List<U32>>:
  match sib:
    case Nil{}:
      # BRC-58 "*" duplicate marker: hash cur with itself
      Done{Hash.hash256(List.append(&2, U32, cur, cur))}
    case _ <> _:
      lm_step_hash_ok(is_32(sib), sib, cur, idx)

type LmFoldPend is Data:
  LMNext{path: +List<+List<U32>>, cur: +List<U32>, idx: U64.U64}
  LMStep{r: Result<&2, &2, LegacyMerkleError, +List<U32>>, rest: +List<+List<U32>>, next_idx: U64.U64}

def lm_fold_go(fuel: Nat, pend: LmFoldPend) -> Result<&2, &2, LegacyMerkleError, +List<U32>>:
  match fuel:
    case 0n:
      Fail{PathTooLong{}}
    case 1n+q:
      match pend:
        case LMNext{path, +cur, +idx}:
          match path:
            case Nil{}:
              Done{cur}
            case +sib <> +rest:
              lm_fold_go(q, LMStep{lm_step_hash(sib, cur, idx), rest, u64_shr1(idx)})
        case LMStep{r, rest, next_idx}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{+next_cur}:
              lm_fold_go(q, LMNext{rest, next_cur, next_idx})

def lm_root_len_gate(len_ok: Bool, +plen: Nat, +index: U64.U64, +txid: +List<U32>, +path: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, +List<U32>>:
  match len_ok:
    case False{}:
      Fail{PathTooLong{}}
    case True{}:
      +fuel = Nat.add(Nat.mul(plen, 3n), 4n)
      lm_fold_go(fuel, LMNext{path, txid, index})

def lm_root_gates(ok: Bool, +index: U64.U64, +txid: +List<U32>, +path: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, +List<U32>>:
  match ok:
    case False{}:
      Fail{BadHash{}}
    case True{}:
      +plen = List.length(&2, +List<U32>, path)
      lm_root_len_gate(Nat.is_le(plen, 65n), plen, index, txid, path)

def compute_legacy_merkle_root(+index: U64.U64, +txid: +List<U32>, +path: +List<+List<U32>>) -> Result<&2, &2, LegacyMerkleError, +List<U32>>:
  lm_root_gates(is_32(txid), index, txid, path)

def lm_hdr_mroot(+h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, _, +mr, _, _, _}:
      mr

def lm_root_match_gate(eq: Bool, +blk_hash: +List<U32>) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match eq:
    case True{}:
      Done{blk_hash}
    case False{}:
      Fail{RootMismatch{}}

def lm_hdr_pow_res(r: Result<&2, &2, Spv.SpvError, Unit>, +hdr: Spv.BlockHeader, +computed_root: +List<U32>) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{InsufficientWork{}}
    case Done{_}:
      lm_root_match_gate(bytes_eq(lm_hdr_mroot(hdr), computed_root), Spv.header_id(hdr))

def lm_hdr_pow(+check_pow: Bool, +hdr: Spv.BlockHeader, +computed_root: +List<U32>) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match check_pow:
    case True{}:
      lm_hdr_pow_res(Spv.check_header_pow(hdr), hdr, computed_root)
    case False{}:
      lm_root_match_gate(bytes_eq(lm_hdr_mroot(hdr), computed_root), Spv.header_id(hdr))

def lm_verify_against_hdr_parsed(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, +computed_root: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadHeader{}}
    case Done{+hdr}:
      lm_hdr_pow(check_pow, hdr, computed_root)

def lm_verify_root_against_header(+computed_root: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  lm_verify_against_hdr_parsed(Spv.parse_header(header80), computed_root, check_pow)

def lm_verify_computed_root(r: Result<&2, &2, LegacyMerkleError, +List<U32>>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{PathError{e}}
    case Done{+root}:
      lm_verify_root_against_header(root, header80, check_pow)

def verify_brc58_path_against_header(+p: LegacyPath, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match p:
    case LegacyPath{+idx, +path}:
      lm_verify_computed_root(compute_legacy_merkle_root(idx, txid, path), header80, check_pow)

def lm_verify_brc71_res(r: Result<&2, &2, LegacyMerkleError, BinaryPath>, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{PathError{e}}
    case Done{BinaryPath{+idx, +path}}:
      lm_verify_computed_root(compute_legacy_merkle_root(idx, txid, path), header80, check_pow)

def verify_brc71_binary_against_header(+bin_bytes: +List<U32>, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  lm_verify_brc71_res(parse_binary_path(bin_bytes), txid, header80, check_pow)

def lm_cmp_verify_sibs(r: Result<&2, &2, LegacyMerkleError, +List<+List<U32>>>, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{PathError{e}}
    case Done{+sibs}:
      lm_verify_computed_root(compute_legacy_merkle_root(index, txid, sibs), header80, check_pow)

def lm_cmp_verify_txid_eq(same: Bool, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match same:
    case False{}:
      Fail{PathError{TxidMismatch{}}}
    case True{}:
      lm_cmp_verify_sibs(extract_siblings(cmp, index), index, txid, header80, check_pow)

def lm_cmp_verify_scan(txn: Maybe<+List<U32>>, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match txn:
    case None{}:
      Fail{PathError{MissingIndex{}}}
    case Some{+h}:
      lm_cmp_verify_txid_eq(bytes_eq(h, txid), cmp, index, txid, header80, check_pow)

def lm_cmp_verify_lvl0(level0: Maybe<+List<CompoundLeaf>>, +cmp: CompoundPath, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match level0:
    case None{}:
      Fail{PathError{Truncated{}}}
    case Some{+leaves}:
      lm_cmp_verify_scan(compound_sibling_at(leaves, index), cmp, index, txid, header80, check_pow)

def lm_cmp_verify_parsed(r: Result<&2, &2, LegacyMerkleError, CompoundPath>, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{PathError{e}}
    case Done{+cmp}:
      match cmp:
        case CompoundPath{+mh, +levels}:
          lm_cmp_verify_lvl0(nth_level(levels, U32.to_nat(mh)), cmp, index, txid, header80, check_pow)

def lm_cmp_verify_gate(ok: Bool, +cmp_bytes: +List<U32>, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  match ok:
    case False{}:
      Fail{PathError{BadHash{}}}
    case True{}:
      lm_cmp_verify_parsed(parse_compound_path(cmp_bytes), index, txid, header80, check_pow)

def verify_brc61_compound_against_header(+cmp_bytes: +List<U32>, +index: U64.U64, +txid: +List<U32>, +header80: +List<U32>, +check_pow: Bool) -> Result<&2, &2, LegacyVerifyError, +List<U32>>:
  lm_cmp_verify_gate(is_32(txid), cmp_bytes, index, txid, header80, check_pow)













