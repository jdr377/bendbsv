import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Validated
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate

# ==============================================================================
# BRC-9 / BRC-67 pure SPV verification with an explicit chain trust boundary
# (bsv-plan-spv)
#
# Reference: ReferenceRepos/BRCs/transactions/0009.md (SPV; treats the BRC-8 /
#   mAPI checks as historical) and ReferenceRepos/BRCs/transactions/0067.md
#   (verification steps; the Merkle-path inclusion check is the one this
#   module computes). Chain selection, accumulated work and header acquisition
#   are explicitly NOT performed here.
# Reference TS: ReferenceRepos/ts-stack/packages/sdk/src/transaction/ChainTracker.ts
#   (the chain-tracker boundary: `isValidRootForHeight(root, height)` is an
#   external adapter, never computed here) and MerklePath.ts.
#
# WHAT THIS MODULE IS
#   * Pure, supplied-evidence SPV verification: headers and chain views are
#     supplied BY THE CALLER; nothing is fetched, selected or trusted by this
#     module.
#   * Computes, from the supplied data: (a) txid inclusion and Merkle root
#     via the compound BUMP model (pkgs/merkle/bump_validate.bend — every
#     marked txid must fold to one root, else Fail), (b) header identity
#     (id = double SHA-256 of the 80-byte header), (c) header-chain linkage
#     and the linkage to a caller-supplied trusted anchor, (d) the binding of
#     the bump's computed block height and root to the header at that height.
#
# WHAT THIS MODULE IS NOT (the explicit chain trust boundary)
#   * spv_verify_pow checks each supplied header against the target in its
#     nBits field, including the anchor header. The caller's chain adapter
#     supplies the trusted anchor, expected network difficulty, accumulated
#     work and most-work chain selection. The legacy spv_verify entry point
#     checks linkage and Merkle root binding for previously validated views.
#   * An arbitrary self-consistent root with NO caller-trusted anchor can
#     NEVER yield Verified: spv_verify then returns Done{UntrustedAnchor{}},
#     an explicit report that no consensus/header-chain validation was
#     supplied or performed. It is not an error for malformed input; it is
#     the honest statement that verification is incomplete.
#   * The root binding is byte equality only; NO collision-resistance claim
#     is made or needed for the construction itself.
#
# CAPABILITY OUTPUT (what a caller may rely on)
#   * Done{VerifiedHeaderChain{height}}: the caller supplied a trusted anchor
#     AND the supplied view was linked back to it (identity + prev_hash
#     linkage checked) AND the bump's computed root equals the header at
#     that height. When returned by spv_verify_pow, every supplied header
#     also met its declared nBits target.
#   * Done{UntrustedAnchor{}}: the checkable parts held, or the bump failed
#     (see Fail), but no caller-trusted anchor was supplied; treat as NOT
#     SPV-verified.
#
# Wire facts (Bitcoin block header, 80 bytes): version u32le | prev_hash 32 |
#   merkle_root 32 | time u32le | bits u32le | nonce u32le. Header id is the
#   double SHA-256 of those 80 bytes. Hash lists are 32 bytes, in the same
#   internal (wire) byte order used across this codebase. Heights are
#   two-word U64 values; no protocol magnitude is ever a unary Nat.
# ==============================================================================

type BlockHeader is Data:
  BlockHeader{version: U32, prev_block: +List<U32>, merkle_root: +List<U32>, timestamp: U32, bits: U32, nonce: U32}

type TrustedAnchor is Data:
  TrustedAnchor{height: U64.U64, header_id: +List<U32>}

type AnchorOption is Data:
  NoAnchor{}
  Anchor{anchor: TrustedAnchor}

# Each ID is a trusted observation from the caller's one canonical chain
# snapshot. The accompanying raw header must hash to that ID.
type CanonicalHeader is Data:
  CanonicalHeader{height: U64.U64, header_id: +List<U32>, header: BlockHeader}

type ChainView is Data:
  CanonicalChainView{entries: +List<CanonicalHeader>}
  ChainView{anchor: AnchorOption, base_height: U64.U64, headers: +List<BlockHeader>}

type SpvStatus is Data:
  VerifiedHeaderChain{height: U64.U64}
  UntrustedAnchor{}

type SpvError is Data:
  Truncated{}           # header ran out of bytes before its 80 bytes
  Trailing{}            # bytes remained after a header
  RootMismatch{}        # computed bump root != the header's merkle_root
  AnchorMismatch{}      # anchor height is not base_height, or anchor id != id(headers[0])
  BrokenLink{}          # headers[i].prev_block != id(headers[i-1])
  UnknownHeight{}       # bump block_height is not covered by the supplied view
  MalformedHeader{}    # a header hash field is not exactly 32 bytes
  InsufficientWork{}   # invalid compact target or header id above target
  Bump{error: BumpValidate.BumpValidateError}

# ==========================================================================
# Local two-word helpers (self-contained; same rules as the other modules)
# ==========================================================================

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

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{alo, ahi}:
      match b:
        case U64.U64{blo, bhi}:
          (U32.is_eq(alo, blo) && U32.is_eq(ahi, bhi))

def hash_eq(+xs: +List<U32>, +ys: +List<U32>, acc: Bool) -> Bool:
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
          hash_eq(t, t2, acc && U32.is_eq(h, h2))

# ==========================================================================
# Pure header serialization / parsing / identity
# ==========================================================================

def header_bytes2(+version: U32, +prev_block: +List<U32>, +merkle_root: +List<U32>, timestamp: U32, bits: U32, nonce: U32) -> +List<U32>:
  List.append(&2, U32, Hash.put_u32_le(version),
    List.append(&2, U32, prev_block,
      List.append(&2, U32, merkle_root,
        List.append(&2, U32, Hash.put_u32_le(timestamp),
          List.append(&2, U32, Hash.put_u32_le(bits), Hash.put_u32_le(nonce))))))

def header_bytes(h: BlockHeader) -> +List<U32>:
  match h:
    case BlockHeader{version, prev_block, merkle_root, timestamp, bits, nonce}:
      header_bytes2(version, prev_block, merkle_root, timestamp, bits, nonce)

def header_id(+h: BlockHeader) -> +List<U32>:
  Hash.hash256(header_bytes(h))

# Expand a compact nBits target into exactly 32 little-endian bytes.
# The high byte is the base-256 exponent. Bit 23 is the sign and the
# remaining 23 bits carry the significand. Bitcoin SV node arith_uint256
# SetCompact defines the size and overflow thresholds.
def compact_target.bytes(remaining: Nat, padding: Nat, +mantissa: U32) -> +List<U32>:
  match remaining padding:
    case 0n _:
      Nil{}
    case 1n+n 1n+p:
      0 <> compact_target.bytes(n, p, mantissa)
    case 1n+n 0n:
      U32.and(mantissa, 255) <> compact_target.bytes(n, 0n, U32.shrn(mantissa, 8n))

def compact_target.nonzero(padding: Nat, mantissa: U32, nonzero: Bool) -> Maybe<+List<U32>>:
  match nonzero:
    case False{}:
      None{}
    case True{}:
      Some{compact_target.bytes(32n, padding, mantissa)}

def compact_target.expand(exponent: U32, +mantissa: U32, valid: Bool) -> Maybe<+List<U32>>:
  match exponent valid:
    case _ False{}:
      None{}
    case 0 True{}:
      None{}
    case 1 True{}:
      +word = U32.shrn(mantissa, 16n)
      compact_target.nonzero(0n, word, U32.is_lt(0, word))
    case 2 True{}:
      +word = U32.shrn(mantissa, 8n)
      compact_target.nonzero(0n, word, U32.is_lt(0, word))
    case _ True{}:
      Some{compact_target.bytes(32n, U32.to_nat(U32.sub(exponent, 3)), mantissa)}

def compact_target.valid(+exponent: U32, +mantissa: U32, sign: U32) -> Maybe<+List<U32>>:
  valid = U32.is_eq(sign, 0) && U32.is_lt(0, mantissa) && U32.is_le(exponent, 34)
    && (U32.is_le(exponent, 33) || U32.is_lt(mantissa, 256))
    && (U32.is_le(exponent, 32) || U32.is_lt(mantissa, 65536))
  compact_target.expand(exponent, mantissa, valid)

def compact_target(+bits: U32) -> Maybe<+List<U32>>:
  compact_target.valid(U32.shrn(bits, 24n), U32.and(bits, 8388607), U32.and(bits, 8388608))

# Compare two little-endian magnitudes. Each more significant unequal byte
# supersedes the ordering of all lower bytes, as in a big-endian comparison.
def pow_hash_leq(hash: +List<U32>, target: +List<U32>, lower_leq: Bool) -> Bool:
  match hash target:
    case Nil{} Nil{}:
      lower_leq
    case Con{+a, rest_a} Con{+b, rest_b}:
      pow_hash_leq(rest_a, rest_b, U32.is_lt(a, b) || (U32.is_eq(a, b) && lower_leq))
    case _ _:
      False{}

def pow_header.compare(hash: +List<U32>, passes: Bool) -> Result<&2, &2, SpvError, +List<U32>>:
  match passes:
    case False{}:
      Fail{InsufficientWork{}}
    case True{}:
      Done{hash}

def pow_header.target(+h: BlockHeader, target: Maybe<+List<U32>>) -> Result<&2, &2, SpvError, +List<U32>>:
  match target:
    case None{}:
      Fail{InsufficientWork{}}
    case Some{t}:
      +hash = header_id(h)
      pow_header.compare(hash, pow_hash_leq(hash, t, True{}))

def pow_header.shape(h: BlockHeader, bits: U32, valid: Bool) -> Result<&2, &2, SpvError, +List<U32>>:
  match valid:
    case False{}:
      Fail{MalformedHeader{}}
    case True{}:
      pow_header.target(h, compact_target(bits))

def pow_header_id(+h: BlockHeader) -> Result<&2, &2, SpvError, +List<U32>>:
  match h:
    case BlockHeader{_, +prev, +root, _, bits, _}:
      pow_header.shape(h, bits,
        Validated.exactly_32(prev) && Validated.bytes_ok(prev)
        && Validated.exactly_32(root) && Validated.bytes_ok(root))

def check_header_pow.result(r: Result<&2, &2, SpvError, +List<U32>>) -> Result<&2, &2, SpvError, Unit>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{Unit{}}

def check_header_pow(h: BlockHeader) -> Result<&2, &2, SpvError, Unit>:
  check_header_pow.result(pow_header_id(h))

def spv_u32le.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>) -> Result<&2, &2, SpvError, Cursor.CursorU32>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{v}:
      Done{v}

def spv_u32le(+c: Cursor.Cursor) -> Result<&2, &2, SpvError, Cursor.CursorU32>:
  spv_u32le.go(Cursor.read_u32_le(c))

def spv_exact32.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, SpvError, Cursor.CursorExact>:
  match r:
    case Fail{_}:
      Fail{Truncated{}}
    case Done{ex}:
      Done{ex}

def spv_exact32(+c: Cursor.Cursor) -> Result<&2, &2, SpvError, Cursor.CursorExact>:
  spv_exact32.go(Cursor.read_exact(32, 32, c))

def header_done.finish(version: U32, +prev: +List<U32>, +root: +List<U32>, timestamp: U32, bits: U32, nonce: U32, is_nil: Bool) -> Result<&2, &2, SpvError, BlockHeader>:
  match is_nil:
    case True{}:
      Done{BlockHeader{version, prev, root, timestamp, bits, nonce}}
    case False{}:
      Fail{Trailing{}}

def header_done(version: U32, +prev: +List<U32>, +root: +List<U32>, timestamp: U32, bits: U32, nonce: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SpvError, BlockHeader>:
  header_done.finish(version, prev, root, timestamp, bits, nonce, Nat.is_eq(Cursor.remaining(rest), 0n))

def header_nonce.check(version: U32, +prev: +List<U32>, +root: +List<U32>, timestamp: U32, bits: U32, r: Result<&2, &2, SpvError, Cursor.CursorU32>) -> Result<&2, &2, SpvError, BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{nonce, rest3}:
          header_done(version, prev, root, timestamp, bits, nonce, rest3)

def header_nonce(version: U32, +prev: +List<U32>, +root: +List<U32>, timestamp: U32, bits: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SpvError, BlockHeader>:
  header_nonce.check(version, prev, root, timestamp, bits, spv_u32le(rest))

def header_bits.check(version: U32, +prev: +List<U32>, +root: +List<U32>, timestamp: U32, r: Result<&2, &2, SpvError, Cursor.CursorU32>) -> Result<&2, &2, SpvError, BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{bits, rest2}:
          header_nonce(version, prev, root, timestamp, bits, rest2)

def header_bits(version: U32, +prev: +List<U32>, +root: +List<U32>, timestamp: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SpvError, BlockHeader>:
  header_bits.check(version, prev, root, timestamp, spv_u32le(rest))

def header_ts.go(version: U32, +prev: +List<U32>, +root: +List<U32>, r: Result<&2, &2, SpvError, Cursor.CursorU32>) -> Result<&2, &2, SpvError, BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{timestamp, rest}:
          header_bits(version, prev, root, timestamp, rest)

def header_root.go(version: U32, +prev: +List<U32>, ex: Cursor.CursorExact) -> Result<&2, &2, SpvError, BlockHeader>:
  match ex:
    case Cursor.CursorExact{+root, rest}:
      header_ts.go(version, prev, root, spv_u32le(rest))

def parse_header.root.go(version: U32, +prev: +List<U32>, r: Result<&2, &2, SpvError, Cursor.CursorExact>) -> Result<&2, &2, SpvError, BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      header_root.go(version, prev, ex)

def parse_header.root(version: U32, +prev: +List<U32>, +rest: Cursor.Cursor) -> Result<&2, &2, SpvError, BlockHeader>:
  parse_header.root.go(version, prev, spv_exact32(rest))

def parse_header.prev.go(version: U32, r: Result<&2, &2, SpvError, Cursor.CursorExact>) -> Result<&2, &2, SpvError, BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ex}:
      match ex:
        case Cursor.CursorExact{+prev, rest2}:
          parse_header.root(version, prev, rest2)

def parse_header.prev(version: U32, +rest: Cursor.Cursor) -> Result<&2, &2, SpvError, BlockHeader>:
  parse_header.prev.go(version, spv_exact32(rest))

def parse_header.version.go(r: Result<&2, &2, SpvError, Cursor.CursorU32>) -> Result<&2, &2, SpvError, BlockHeader>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{v}:
      match v:
        case Cursor.CursorU32{version, rest}:
          parse_header.prev(version, rest)

def parse_header.version(+c: Cursor.Cursor) -> Result<&2, &2, SpvError, BlockHeader>:
  parse_header.version.go(spv_u32le(c))

def parse_header.go(m: Maybe<Cursor.Cursor>) -> Result<&2, &2, SpvError, BlockHeader>:
  match m:
    case None{}:
      Fail{Truncated{}}
    case Some{c}:
      parse_header.version(c)

def parse_header(+bs: +List<U32>) -> Result<&2, &2, SpvError, BlockHeader>:
  parse_header.go(Cursor.new_cursor(bs))

# ==========================================================================
# Chain-linkage and root binding (callees first)
# ==========================================================================

# Fold over the supplied headers: every header after the first must point at
# the previous header's id. Empty views reject (no evidence is no evidence).
type SpvStep is Data:
  SpvStep{hash: +List<U32>, eq: Bool}

def spv_link.hdr2(+version: U32, +prev_block: +List<U32>, +merkle_root: +List<U32>, timestamp: U32, bits: U32, nonce: U32, +prev_id: +List<U32>) -> SpvStep:
  +bytes = header_bytes2(version, prev_block, merkle_root, timestamp, bits, nonce)
  SpvStep{Hash.hash256(bytes), hash_eq(prev_block, prev_id, True{})}

def spv_link.hdr(+h: BlockHeader, +prev_id: +List<U32>) -> SpvStep:
  match h:
    case BlockHeader{version, prev_block, merkle_root, timestamp, bits, nonce}:
      spv_link.hdr2(version, prev_block, merkle_root, timestamp, bits, nonce, prev_id)

def spv_link.go(+headers: +List<BlockHeader>, step: SpvStep) -> Result<&2, &2, SpvError, Unit>:
  match headers:
    case Nil{}:
      match step:
        case SpvStep{hash, eq}:
          match eq:
            case True{}:
              Done{Unit{}}
            case False{}:
              Fail{BrokenLink{}}
    case Con{h, t}:
      match step:
        case SpvStep{hash, eq}:
          match eq:
            case True{}:
              spv_link.go(t, spv_link.hdr(h, hash))
            case False{}:
              Fail{BrokenLink{}}

def spv_link.seed2(+t: +List<BlockHeader>, +h: BlockHeader, +id: +List<U32>) -> Result<&2, &2, SpvError, Unit>:
  spv_link.go(t, SpvStep{id, True{}})

def spv_link.seed(+h: BlockHeader, +t: +List<BlockHeader>) -> Result<&2, &2, SpvError, Unit>:
  spv_link.seed2(t, h, header_id(h))

def check_linkage.first(+headers: +List<BlockHeader>) -> Result<&2, &2, SpvError, Unit>:
  match headers:
    case Nil{}:
      Fail{UnknownHeight{}}
    case Con{h, t}:
      spv_link.seed(h, t)

def check_linkage(+headers: +List<BlockHeader>) -> Result<&2, &2, SpvError, Unit>:
  check_linkage.first(headers)

# If the caller supplied a trusted anchor, the view must start at the
# anchor's height and the first header must id to the anchor's claimed id.
# No anchor: this check is intentionally skipped (everything else still runs),
# and the outcome is reported as UntrustedAnchor{}.
def check_anchor.final(ok: Bool) -> Result<&2, &2, SpvError, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{AnchorMismatch{}}

def check_anchor.headers(+anchor_id: +List<U32>, +headers: +List<BlockHeader>) -> Result<&2, &2, SpvError, Bool>:
  match headers:
    case Nil{}:
      Fail{AnchorMismatch{}}
    case Con{h, _}:
      check_anchor.final(hash_eq(anchor_id, header_id(h), True{}))

def check_anchor.heq(+anchor_id: +List<U32>, +headers: +List<BlockHeader>, ok: Bool) -> Result<&2, &2, SpvError, Bool>:
  match ok:
    case True{}:
      check_anchor.headers(anchor_id, headers)
    case False{}:
      Fail{AnchorMismatch{}}

def check_anchor.go(+anchor: TrustedAnchor, +base_height: U64.U64, +headers: +List<BlockHeader>) -> Result<&2, &2, SpvError, Bool>:
  match anchor:
    case TrustedAnchor{height, anchor_id}:
      check_anchor.heq(anchor_id, headers, u64_eq(height, base_height))

def check_anchor(+anchor: TrustedAnchor, +base_height: U64.U64, +headers: +List<BlockHeader>) -> Result<&2, &2, SpvError, Bool>:
  check_anchor.go(anchor, base_height, headers)

def spv_bind.pick(+version: U32, +prev_block: +List<U32>, +merkle_root: +List<U32>, timestamp: U32, bits: U32, nonce: U32, ok: Bool) -> Result<&2, &2, SpvError, BlockHeader>:
  match ok:
    case True{}:
      Done{BlockHeader{version, prev_block, merkle_root, timestamp, bits, nonce}}
    case False{}:
      Fail{RootMismatch{}}

def spv_bind.final(+version: U32, +prev_block: +List<U32>, +merkle_root: +List<U32>, timestamp: U32, bits: U32, nonce: U32, +bump_root: +List<U32>) -> Result<&2, &2, SpvError, BlockHeader>:
  spv_bind.pick(version, prev_block, merkle_root, timestamp, bits, nonce, hash_eq(merkle_root, bump_root, True{}))

def spv_bind.root(+h: BlockHeader, +bump_root: +List<U32>) -> Result<&2, &2, SpvError, BlockHeader>:
  match h:
    case BlockHeader{version, prev_block, merkle_root, timestamp, bits, nonce}:
      spv_bind.final(version, prev_block, merkle_root, timestamp, bits, nonce, bump_root)

def spv_bind.go(+headers: +List<BlockHeader>, pos: U64.U64, +target: U64.U64, +bump_root: +List<U32>, eq: Bool) -> Result<&2, &2, SpvError, BlockHeader>:
  match headers:
    case Nil{}:
      Fail{UnknownHeight{}}
    case Con{h, t}:
      match eq:
        case True{}:
          spv_bind.root(h, bump_root)
        case False{}:
          +next = u64_inc(pos)
          spv_bind.go(t, next, target, bump_root, u64_eq(next, target))

def bind_root(+headers: +List<BlockHeader>, +base_height: U64.U64, +block_height: U64.U64, +bump_root: +List<U32>) -> Result<&2, &2, SpvError, BlockHeader>:
  spv_bind.go(headers, base_height, block_height, bump_root, u64_eq(base_height, block_height))

def spv_out.trusted(+block_height: U64.U64) -> SpvStatus:
  VerifiedHeaderChain{block_height}

def spv_verify.bound(r: Result<&2, &2, SpvError, BlockHeader>, trusted: Bool, +block_height: U64.U64) -> Result<&2, &2, SpvError, SpvStatus>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match trusted:
        case True{}:
          Done{spv_out.trusted(block_height)}
        case False{}:
          Done{UntrustedAnchor{}}

def spv_verify.link_bind.go(+headers: +List<BlockHeader>, +base_height: U64.U64, +block_height: U64.U64, +bump_root: +List<U32>, trusted: Bool, r: Result<&2, &2, SpvError, Unit>) -> Result<&2, &2, SpvError, SpvStatus>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      spv_verify.bound(bind_root(headers, base_height, block_height, bump_root), trusted, block_height)

def spv_verify.link_bind(+headers: +List<BlockHeader>, +base_height: U64.U64, +block_height: U64.U64, +bump_root: +List<U32>, trusted: Bool) -> Result<&2, &2, SpvError, SpvStatus>:
  spv_verify.link_bind.go(headers, base_height, block_height, bump_root, trusted, check_linkage(headers))

def spv_verify.anchored.go(+base_height: U64.U64, +headers: +List<BlockHeader>, +block_height: U64.U64, +bump_root: +List<U32>, r: Result<&2, &2, SpvError, Bool>) -> Result<&2, &2, SpvError, SpvStatus>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      spv_verify.link_bind(headers, base_height, block_height, bump_root, True{})

def spv_verify.anchored(+anchor: TrustedAnchor, +base_height: U64.U64, +headers: +List<BlockHeader>, +block_height: U64.U64, +bump_root: +List<U32>) -> Result<&2, &2, SpvError, SpvStatus>:
  spv_verify.anchored.go(base_height, headers, block_height, bump_root, check_anchor(anchor, base_height, headers))

def spv_verify.anchor(+anchor: AnchorOption, +base_height: U64.U64, +headers: +List<BlockHeader>, +block_height: U64.U64, +bump_root: +List<U32>) -> Result<&2, &2, SpvError, SpvStatus>:
  match anchor:
    case Anchor{a}:
      spv_verify.anchored(a, base_height, headers, block_height, bump_root)
    case NoAnchor{}:
      spv_verify.link_bind(headers, base_height, block_height, bump_root, False{})

# Reuse the validated digest to link the next header. The result for the
# final header is checked before completing the fold.
def spv_pow.next(h: BlockHeader, linked: Bool) -> Result<&2, &2, SpvError, +List<U32>>:
  match linked:
    case False{}:
      Fail{BrokenLink{}}
    case True{}:
      pow_header_id(h)

def spv_pow.link(+h: BlockHeader, previous: +List<U32>) -> Result<&2, &2, SpvError, +List<U32>>:
  match h:
    case BlockHeader{_, prev, _, _, _, _}:
      spv_pow.next(h, hash_eq(prev, previous, True{}))

def spv_pow.tail(headers: +List<BlockHeader>, r: Result<&2, &2, SpvError, +List<U32>>) -> Result<&2, &2, SpvError, Unit>:
  match headers r:
    case _ Fail{e}:
      Fail{e}
    case Nil{} Done{_}:
      Done{Unit{}}
    case Con{h, rest} Done{id}:
      spv_pow.tail(rest, spv_pow.link(h, id))

def spv_pow.bind(headers: +List<BlockHeader>, base: U64.U64, height: U64.U64, root: +List<U32>, tail: +List<BlockHeader>, id: +List<U32>, anchor: Result<&2, &2, SpvError, Bool>) -> Result<&2, &2, SpvError, SpvStatus>:
  match anchor:
    case Fail{e}:
      Fail{e}
    case Done{trusted}:
      spv_verify.link_bind.go(headers, base, height, root, trusted, spv_pow.tail(tail, Done{id}))

def spv_pow.anchor(anchor: AnchorOption, +base: U64.U64, id: +List<U32>) -> Result<&2, &2, SpvError, Bool>:
  match anchor:
    case NoAnchor{}:
      Done{False{}}
    case Anchor{TrustedAnchor{height, expected}}:
      check_anchor.final(u64_eq(height, base) && hash_eq(expected, id, True{}))

def spv_pow.first(anchor: AnchorOption, +base: U64.U64, headers: +List<BlockHeader>, height: U64.U64, root: +List<U32>, tail: +List<BlockHeader>, r: Result<&2, &2, SpvError, +List<U32>>) -> Result<&2, &2, SpvError, SpvStatus>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{+id}:
      spv_pow.bind(headers, base, height, root, tail, id, spv_pow.anchor(anchor, base, id))

def spv_pow.start(anchor: AnchorOption, base: U64.U64, +headers: +List<BlockHeader>, height: U64.U64, root: +List<U32>) -> Result<&2, &2, SpvError, SpvStatus>:
  match headers:
    case Nil{}:
      Fail{UnknownHeight{}}
    case head <> tail:
      spv_pow.first(anchor, base, headers, height, root, tail, pow_header_id(head))

def spv_verify.dispatch(anchor: AnchorOption, base: U64.U64, headers: +List<BlockHeader>, height: U64.U64, root: +List<U32>, check_pow: Bool) -> Result<&2, &2, SpvError, SpvStatus>:
  match check_pow:
    case False{}:
      spv_verify.anchor(anchor, base, headers, height, root)
    case True{}:
      spv_pow.start(anchor, base, headers, height, root)

# Strict height ordering gives each proof height exactly one candidate.
def canonical_increasing(order: Cmp) -> Bool:
  match order:
    case LT{}:
      True{}
    case _:
      False{}

def canonical_after(previous: Maybe<U64.U64>, height: U64.U64) -> Bool:
  match previous:
    case None{}:
      True{}
    case Some{prev}:
      canonical_increasing(U64.cmp_u64(prev, height))

def canonical_ordered(entries: +List<CanonicalHeader>, previous: Maybe<U64.U64>, ordered: Bool) -> Bool:
  match entries ordered:
    case _ False{}:
      False{}
    case Nil{} True{}:
      True{}
    case CanonicalHeader{+height, _, _} <> rest True{}:
      canonical_ordered(rest, Some{height}, canonical_after(previous, height))

def canonical_checked(entries: +List<CanonicalHeader>, ordered: Bool) -> Maybe<ChainView>:
  match ordered:
    case True{}:
      Some{CanonicalChainView{entries}}
    case False{}:
      None{}

def canonical_view(+entries: +List<CanonicalHeader>) -> Maybe<ChainView>:
  canonical_checked(entries, canonical_ordered(entries, None{}, True{}))

def canonical_height(entry: CanonicalHeader) -> U64.U64:
  match entry:
    case CanonicalHeader{height, _, _}:
      height

def canonical_compare_first(height: U64.U64, entries: +List<CanonicalHeader>) -> Cmp:
  match entries:
    case Nil{}:
      LT{}
    case row <> _:
      U64.cmp_u64(height, canonical_height(row))

def canonical_entry.go(+height: U64.U64, entries: +List<CanonicalHeader>, order: Cmp) -> Maybe<CanonicalHeader>:
  match entries order:
    case row <> _ EQ{}:
      Some{row}
    case _ <> +rest GT{}:
      canonical_entry.go(height, rest, canonical_compare_first(height, rest))
    case _ _:
      None{}

def canonical_entry(+height: U64.U64, +entries: +List<CanonicalHeader>) -> Maybe<CanonicalHeader>:
  canonical_entry.go(height, entries, canonical_compare_first(height, entries))

def canonical_bind(entry: Maybe<CanonicalHeader>, root: +List<U32>, check_pow: Bool) -> Result<&2, &2, SpvError, SpvStatus>:
  match entry:
    case None{}:
      Fail{UnknownHeight{}}
    case Some{CanonicalHeader{+height, id, header}}:
      spv_verify.dispatch(Anchor{TrustedAnchor{height, id}}, height, [header], height, root, check_pow)

def spv_verify.bump(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +view: ChainView, check_pow: Bool) -> Result<&2, &2, SpvError, SpvStatus>:
  match r:
    case Fail{e}:
      Fail{Bump{e}}
    case Done{ok}:
      match ok:
        case BumpValidate.ValidateOk{block_height, tree_height, root}:
          match view:
            case ChainView{anchor, base_height, headers}:
              spv_verify.dispatch(anchor, base_height, headers, block_height, root, check_pow)
            case CanonicalChainView{entries}:
              canonical_bind(canonical_entry(block_height, entries), root, check_pow)

# Top-level SPV verification: validate the BUMP (every marked txid folds to
# one root), bind the computed root and height to the supplied view's header,
# check linkage and (if present) the caller-trusted anchor. Returns the
# capability status; see the module header for what is and is not claimed.
def spv_verify(+bump: BumpWire.Bump, +view: ChainView) -> Result<&2, &2, SpvError, SpvStatus>:
  spv_verify.bump(BumpValidate.validate_bump(bump), view, False{})

# Verify the Merkle root and linkage, and check the declared PoW target of
# every supplied header. The chain adapter still establishes network
# difficulty and whether the anchor and continuation are on its best chain.
def spv_verify_pow(+bump: BumpWire.Bump, +view: ChainView) -> Result<&2, &2, SpvError, SpvStatus>:
  spv_verify.bump(BumpValidate.validate_bump(bump), view, True{})

# ==========================================================================
# Fixtures and law predicates (closed conformance vectors)
# ==========================================================================

# A real-shape BUMP: one marked txid (flag 0x02), block height 1001, tree
# height 1. Its proven root is the marked hash itself (single-tx block),
# matching bsv-plan-bump-root's single_tx vector shape.
def fixture_txid() -> +List<U32>:
  [249, 5, 177, 149, 66, 237, 8, 201, 169, 194, 101, 67, 204, 163, 46, 87, 17, 210, 7, 220, 255, 184, 27, 76, 219, 68, 206, 11, 152, 148, 49, 201]

def bump_fixture() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{1001, 0}, 1, [[BumpWire.Leaf{U64.U64{0, 0}, 2, fixture_txid()}]]}

def bump_outside() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{1005, 0}, 1, [[BumpWire.Leaf{U64.U64{0, 0}, 2, fixture_txid()}]]}

def bump_unmarked() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{1001, 0}, 1, [[BumpWire.Leaf{U64.U64{0, 0}, 0, fixture_txid()}]]}

def h1_root() -> +List<U32>:
  [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]

def h2_root_bad() -> +List<U32>:
  [19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19]

def prev_bad() -> +List<U32>:
  [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51]

def anchor_id_bad() -> +List<U32>:
  [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34]

def zeros32() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def h1() -> BlockHeader:
  BlockHeader{1, zeros32(), h1_root(), 1763000000, 504365055, 111}

def h2() -> BlockHeader:
  BlockHeader{1, header_id(h1()), fixture_txid(), 1763000060, 504365055, 222}

def h2_bad_root() -> BlockHeader:
  BlockHeader{1, header_id(h1()), h2_root_bad(), 1763000060, 504365055, 222}

def h2_bad_link() -> BlockHeader:
  BlockHeader{1, prev_bad(), fixture_txid(), 1763000060, 504365055, 222}

def anchor_fixture() -> TrustedAnchor:
  TrustedAnchor{U64.U64{1000, 0}, header_id(h1())}

def anchor_bad_fixture() -> TrustedAnchor:
  TrustedAnchor{U64.U64{1000, 0}, anchor_id_bad()}

def anchor_wrong_height() -> TrustedAnchor:
  TrustedAnchor{U64.U64{999, 0}, header_id(h1())}

def view_full() -> ChainView:
  ChainView{Anchor{anchor_fixture()}, U64.U64{1000, 0}, Con{h1(), Con{h2(), Nil{}}}}

def view_no_anchor() -> ChainView:
  ChainView{NoAnchor{}, U64.U64{1000, 0}, Con{h1(), Con{h2(), Nil{}}}}

def view_bad_root() -> ChainView:
  ChainView{Anchor{anchor_fixture()}, U64.U64{1000, 0}, Con{h1(), Con{h2_bad_root(), Nil{}}}}

def view_bad_link() -> ChainView:
  ChainView{Anchor{anchor_fixture()}, U64.U64{1000, 0}, Con{h1(), Con{h2_bad_link(), Nil{}}}}

def view_bad_anchor() -> ChainView:
  ChainView{Anchor{anchor_bad_fixture()}, U64.U64{1000, 0}, Con{h1(), Con{h2(), Nil{}}}}

def view_anchor_wrong_height() -> ChainView:
  ChainView{Anchor{anchor_wrong_height()}, U64.U64{1000, 0}, Con{h1(), Con{h2(), Nil{}}}}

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

def take_bytes(n: Nat, +xs: +List<U32>) -> +List<U32>:
  take_bytes.go(n, xs, Nil{})

def append1(+xs: +List<U32>, x: U32) -> +List<U32>:
  List.append(&2, U32, xs, Con{x, Nil{}})


# Bitcoin SV mainnet genesis fixture. Header arguments, Merkle root and id:
# https://github.com/bitcoin-sv/bitcoin-sv/blob/master/src/chainparams.cpp
def mainnet_genesis_root() -> +List<U32>:
  [59, 163, 237, 253, 122, 123, 18, 178, 122, 199, 44, 62, 103, 118, 143, 97, 127, 200, 27, 195, 136, 138, 81, 50, 58, 159, 184, 170, 75, 30, 94, 74]

def mainnet_genesis_header() -> BlockHeader:
  BlockHeader{1, zeros32(), mainnet_genesis_root(), 1231006505, 486604799, 2083236893}

def mainnet_genesis_bump() -> BumpWire.Bump:
  BumpWire.Bump{U64.U64{0, 0}, 1, [[BumpWire.Leaf{U64.U64{0, 0}, 2, mainnet_genesis_root()}]]}

def mainnet_genesis_view() -> ChainView:
  ChainView{Anchor{TrustedAnchor{U64.U64{0, 0}, [111, 226, 140, 10, 182, 241, 179, 114, 193, 166, 162, 70, 174, 99, 247, 79, 147, 30, 131, 101, 225, 90, 8, 156, 104, 214, 25, 0, 0, 0, 0, 0]}}, U64.U64{0, 0}, [mainnet_genesis_header()]}
