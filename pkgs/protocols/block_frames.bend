import Base
import ../primitives/cursor.bend as Cursor
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes
import ./common.bend as Common
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../merkle/spv.bend as Spv
import ../merkle/tree.bend as Tree
import ../merkle/bump_wire.bend as BumpWire
import ../merkle/bump_validate.bend as BumpValidate
import ../transactions/tx_bytes.bend as TxBytes

# ==============================================================================
# BRC-143 / BRC-144 / BRC-148 subtree, block and BEEF object-plane frames
# (bsv-plan-cat-block-frames)
# References: ReferenceRepos/BRCs/transactions/0143.md (BRC-143, Subtree Data Frame Format)
#             ReferenceRepos/BRCs/transactions/0144.md (BRC-144, Block Frame Format)
#             ReferenceRepos/BRCs/transactions/0148.md (BRC-148, Multicast Shard Domain Partitioning and the BEEF Object Plane)
#             ReferenceRepos/BRCs/transactions/0139.md (BRC-139, successor block layout reused by the BRC-148 descriptor)
#
# WHAT THIS MODULE IS
#   * BRC-143 subtree push frame (bare object, no multicast header): 32-byte
#     SubtreeMerkleRoot (opaque), NodeCount (uint64 BE; high word must be 0 and
#     low word below the derived 2^21 work cap; NodeCount == 0 rejected), then
#     exactly NodeCount x 32 bytes of ordered node hashes (0xFF x 32 marks the
#     coinbase slot BY VALUE; there is no flag). The frame is self-delimiting:
#     a trailing byte after NodeCount x 32 bytes is rejected as trailing.
#   * BRC-144 block push frame (bare object, no multicast header): 80-byte
#     BlockHeader carried opaque (Version/Timestamp/Bits/Nonce are LE, never
#     range-checked), TransactionCount / SizeInBytes / SubtreeCount (uint64 BE;
#     SubtreeCount bounded by the same derived cap), SubtreeCount x 32 bytes of
#     subtree hashes, the self-delimiting coinbase transaction (parsed through
#     the checked transaction boundary; exact consumption demanded by structure),
#     Height (uint64 BE), CoinbaseBUMPLen (uint64 BE) and exactly that many
#     bytes of CoinbaseBUMP. A byte after the BUMP is rejected as trailing.
#   * BRC-148 object planes: the domain partition of the 16-bit shard-index
#     field (4-bit domain selector in the high nibble; plane base = domain <<
#     12), the BEEF-plane TopicID sharding (BRC-129 top-bits derivation at the
#     plane's own shard-bit width, base added; shard_bits == 0 is the
#     single-group plane and MUST be special-cased), the BEEF version-marker
#     discriminants (0100BEEF / 0200BEEF / 01010101), the plane slot-span and
#     0xF800 range constraints, and the per-domain Domains manifest descriptor
#     section (bus-width DomainCount 1..15, DomainID 0x00-0x0E unique,
#     shard-bit bounds, SlotSpan floor, range and overlap checks over reserved
#     slot ranges, and the per-descriptor Successor block: |succ - sb| <= 1
#     and the range constraint applied to the successor's shard bits).
#   * Content checks are never gates: SubtreeMerkleRoot / subtree hash /
#     block-hash / GenerationID values are carried opaque. The coinbase
#     placeholder is detected by value, never gated.
#   * HashKey == 0 / SeqNum == 0 are unset stamps, not errors (n/a here; no
#     flow fields exist on these wire forms).
#
# WHAT THIS MODULE IS NOT
#   * No proof-of-work validation, no merkle recomputation, no chain rules,
#     no covenant checks, no block-assembly, no BRC-139 manifest quorum /
#     adoption / pinning (the per-domain adoption profile is host policy).
#   * No BEEF structure parsing, no UTXO resolution, no topic election.
#   * External graph availability and delivery (the BRC-149 framed path,
#     fetch, sync) are typed ports and are NOT wired here.
#   * Locating the Domains suffix is a BRC-139 concern (see
#     multicast_control.bend); this module validates only the suffix grammar.
# ==============================================================================

# A closed failure family for the block-frames boundary.

type McBlockFramesError is Data:
  TruncatedHeader{}
  BadPayloadLen{}
  BadSubtreeCount{}
  BadTransaction{}
  BadDomainCount{}
  BadDomainId{}
  BadDomainDup{}
  BadDomainBits{}
  BadDomainSpan{}
  BadDomainRange{}
  BadDomainOverlap{}
  BadSuccessor{}
  TrailingBytes{}
  ResourceLimitExceeded{}
  InvalidByteDomain{}
  HashMismatch{}
  InsufficientWork{}
  BadBump{}
  MerkleMismatch{}

type McU64 is Data:
  McU64{value: U64.U64}

type McCut is Data:
  McCut{head: +List<U32>, rest: +List<U32>}

def mc_block_frames_error_tag(e: McBlockFramesError) -> String:
  match e:
    case TruncatedHeader{}:
      "rejected:truncated"
    case BadPayloadLen{}:
      "rejected:payload-length"
    case BadSubtreeCount{}:
      "rejected:subtree-count"
    case BadTransaction{}:
      "rejected:payload"
    case BadDomainCount{}:
      "rejected:domain-count"
    case BadDomainId{}:
      "rejected:domain-id"
    case BadDomainDup{}:
      "rejected:domain-dup"
    case BadDomainBits{}:
      "rejected:domain-bits"
    case BadDomainSpan{}:
      "rejected:domain-span"
    case BadDomainRange{}:
      "rejected:domain-range"
    case BadDomainOverlap{}:
      "rejected:domain-overlap"
    case BadSuccessor{}:
      "rejected:successor"
    case TrailingBytes{}:
      "rejected:trailing"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case InvalidByteDomain{}:
      "rejected:byte-domain"
    case HashMismatch{}:
      "rejected:hash-mismatch"
    case InsufficientWork{}:
      "rejected:pow"
    case BadBump{}:
      "rejected:bump"
    case MerkleMismatch{}:
      "rejected:merkle-mismatch"

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def bytes_all_zero_go(+bs: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +x <> +rest:
      bytes_all_zero_go(rest, andb(acc, U32.is_eq(x, 0)))

def bytes_all_zero(+bs: +List<U32>) -> Bool:
  bytes_all_zero_go(bs, True{})

def bytes_all_ff_go(+bs: +List<U32>, acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      acc
    case +x <> +rest:
      bytes_all_ff_go(rest, andb(acc, U32.is_eq(x, 255)))

def bytes_all_ff(+bs: +List<U32>) -> Bool:
  bytes_all_ff_go(bs, True{})

def is_coinbase_placeholder(+bs: +List<U32>) -> Bool:
  bytes_all_ff(bs)

def take_nat_go(+h: U32, m: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match m:
    case Some{+t}:
      Some{h <> t}
    case None{}:
      None{}

def take_nat(+n: Nat, +xs: +List<U32>) -> Maybe<+List<U32>>:
  match n:
    case 0n:
      Some{Nil{}}
    case 1n+p:
      match xs:
        case +h <> +t:
          take_nat_go(h, take_nat(p, t))
        case Nil{}:
          None{}

def split_end(+n: Nat, +acc: +List<U32>) -> Result<&2, &2, McBlockFramesError, McCut>:
  match n:
    case 0n:
      Done{McCut{Bytes.reverse(acc), Nil{}}}
    case _:
      Fail{TruncatedHeader{}}

def split_go(+rest: +List<U32>, +n: Nat, +acc: +List<U32>) -> Result<&2, &2, McBlockFramesError, McCut>:
  match rest:
    case Nil{}:
      split_end(n, acc)
    case +h <> +t:
      match n:
        case 0n:
          Done{McCut{Bytes.reverse(acc), h <> t}}
        case 1n+p:
          split_go(t, p, h <> acc)

def split_or_fail(+n: Nat, +bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, McCut>:
  split_go(bs, n, Nil{})

def u64_of_maybe(m: Maybe<U64.U64>) -> Result<&2, &2, McBlockFramesError, McU64>:
  match m:
    case Some{v}:
      Done{McU64{v}}
    case None{}:
      Fail{TruncatedHeader{}}

def u64_of_words(+w: +List<U32>) -> Result<&2, &2, McBlockFramesError, McU64>:
  m = U64.from_be_bytes(w)
  u64_of_maybe(m)

def u64_of_m(m: Maybe<+List<U32>>) -> Result<&2, &2, McBlockFramesError, McU64>:
  match m:
    case Some{+w}:
      u64_of_words(w)
    case None{}:
      Fail{TruncatedHeader{}}

def u64_of_list(m: Maybe<+List<U32>>) -> Result<&2, &2, McBlockFramesError, McU64>:
  u64_of_m(m)

def u64_lo(v: U64.U64) -> U32:
  match v:
    case U64.U64{lo, hi}:
      lo

def u64_hi(v: U64.U64) -> U32:
  match v:
    case U64.U64{lo, hi}:
      hi

def u64_cap_lo(+v: U64.U64, +cap: U32) -> Bool:
  andb(U32.is_eq(u64_hi(v), 0), U32.is_lt(u64_lo(v), cap))

# ==============================================================================
# Shared exact-end and raw-coinbase helpers
# ==============================================================================

# NOTE: u64_of_maybe/u64_of_words/u64_of_m/u64_of_list, u64_lo, u64_hi and
# u64_cap_lo are defined in the shared helpers section above.

def is_zero_nat(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case _:
      False{}

def u32_le(+a: U32, +b: U32) -> Bool:
  or_bool(U32.is_eq(a, b), U32.is_lt(a, b))

def pow2_nat(n: Nat) -> Nat:
  match n:
    case 0n:
      1n
    case 1n+p:
      Nat.mul(2n, pow2_nat(p))

def exact_end(nil_rest: Bool) -> Result<&2, &2, McBlockFramesError, Bool>:
  match nil_rest:
    case True{}:
      Done{True{}}
    case False{}:
      Fail{TrailingBytes{}}

def exact_end_of_list(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  exact_end(is_zero_nat(List.length(&2, U32, bs)))

def raw_coinbase_parse_go(m: Maybe<TxBytes.TransactionPrefix>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match m:
    case Some{pair}:
      match pair:
        case TxBytes.TransactionPrefix{_, +rest}:
          Done{rest}
    case None{}:
      Fail{BadTransaction{}}

def raw_coinbase_parse(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  raw_coinbase_parse_go(TxBytes.parse_prefix(bs))

# ==============================================================================
# BRC-143 — subtree push frame
# ==============================================================================

def subtree_hashes_go(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          exact_end_of_list(rest)

def subtree_hashes(rest: +List<U32>, span: Nat) -> Result<&2, &2, McBlockFramesError, Bool>:
  subtree_hashes_go(split_or_fail(span, rest))

def subtree_nodecount_cap(ok: Bool, +value: U64.U64, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      subtree_hashes(rest, Nat.mul(U32.to_nat(u64_lo(value)), 32n))
    case False{}:
      Fail{BadSubtreeCount{}}

def subtree_nodecount_zero(is_zero: Bool, +value: U64.U64, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match is_zero:
    case True{}:
      Fail{BadSubtreeCount{}}
    case False{}:
      subtree_nodecount_cap(u64_cap_lo(value, 2097152), value, rest)

def subtree_nodecount_go(r: Result<&2, &2, McBlockFramesError, McU64>, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value}:
          subtree_nodecount_zero(is_zero_nat(U32.to_nat(u64_lo(value))), value, rest)

def subtree_nodecount_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +tail}:
          subtree_nodecount_go(u64_of_words(head), tail)

def subtree_nodecount(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  subtree_nodecount_cut(split_or_fail(8n, rest))

def subtree_after_root(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          subtree_nodecount(rest)

def parse_subtree_bytes(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      subtree_after_root(split_or_fail(32n, bs))
    case False{}:
      Fail{InvalidByteDomain{}}

def parse_subtree_frame(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  parse_subtree_bytes(Validated.bytes_ok(bs), bs)

# ==============================================================================
# BRC-144 — block push frame
# ==============================================================================

def block_bump_shortfall(zero_bump: Bool) -> Result<&2, &2, McBlockFramesError, Bool>:
  match zero_bump:
    case True{}:
      Fail{TrailingBytes{}}
    case False{}:
      Fail{BadPayloadLen{}}

def block_bump_exact_go(ok: Bool, zero_bump: Bool) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      Done{True{}}
    case False{}:
      block_bump_shortfall(zero_bump)

def block_bump_exact(+bump_nat: Nat, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  +left = List.length(&2, U32, rest)
  block_bump_exact_go(Nat.is_eq(left, bump_nat), Nat.is_eq(bump_nat, 0n))

def block_bumplen_cap(ok: Bool, +value: U64.U64, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      block_bump_exact(U32.to_nat(u64_lo(value)), rest)
    case False{}:
      Fail{BadSubtreeCount{}}

def block_bumplen_go(r: Result<&2, &2, McBlockFramesError, McU64>, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value}:
          block_bumplen_cap(u64_cap_lo(value, 16777216), value, rest)

def block_bumplen_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +tail}:
          block_bumplen_go(u64_of_words(head), tail)

def block_bumplen(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_bumplen_cut(split_or_fail(8n, rest))

def block_height_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          block_bumplen(rest)

def block_height(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_height_cut(split_or_fail(8n, rest))

def raw_after_coinbase(r: Result<&2, &2, McBlockFramesError, +List<U32>>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rest}:
      block_height(rest)

def block_after_subtrees(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  raw_after_coinbase(raw_coinbase_parse(rest))

def block_subtrees_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          block_after_subtrees(rest)

def block_subtrees(rest: +List<U32>, span: Nat) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_subtrees_cut(split_or_fail(span, rest))

def block_subtreecount_cap(ok: Bool, +value: U64.U64, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      block_subtrees(rest, Nat.mul(U32.to_nat(u64_lo(value)), 32n))
    case False{}:
      Fail{BadSubtreeCount{}}

def block_subtreecount_go(r: Result<&2, &2, McBlockFramesError, McU64>, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ru64}:
      match ru64:
        case McU64{+value}:
          block_subtreecount_cap(u64_cap_lo(value, 2097152), value, rest)

def block_subtreecount_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +tail}:
          block_subtreecount_go(u64_of_words(head), tail)

def block_subtreecount(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_subtreecount_cut(split_or_fail(8n, rest))

def block_counts_skip_go(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          block_subtreecount(rest)

def block_counts_skip(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_counts_skip_go(r)

def block_counts2(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_counts_skip(split_or_fail(8n, rest))

def block_counts_tx_go(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          block_counts2(rest)

def block_counts(rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  block_counts_tx_go(split_or_fail(8n, rest))

def block_after_header(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cut}:
      match cut:
        case McCut{_, +rest}:
          block_counts(rest)

def parse_block_bytes(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      block_after_header(split_or_fail(80n, bs))
    case False{}:
      Fail{InvalidByteDomain{}}

def parse_block_frame(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  parse_block_bytes(Validated.bytes_ok(bs), bs)

# ==============================================================================
# BRC-148 — object planes (domain partition, TopicID sharding, BEEF markers)
# ==============================================================================

def plane_base_of(+domain: U32) -> U32:
  U32.mul(domain, 4096)

def domain_selector_ok(+domain: U32) -> Bool:
  U32.is_lt(domain, 15)

def plane_bits_ok(+shard_bits: U32) -> Bool:
  U32.is_lt(shard_bits, 16)

def plane_mask(+shard_bits: U32) -> U32:
  U32.sub(U32.shln(1, U32.to_nat(shard_bits)), 1)

def plane_group_index_shift(+domain: U32, +shard_bits: U32, +v: U32) -> U32:
  +mask = plane_mask(shard_bits)
  +stripped = U32.shrn(v, U32.to_nat(U32.sub(32, shard_bits)))
  U32.add(plane_base_of(domain), U32.and(stripped, mask))

def plane_group_index_range_gate(+bits_ok: Bool, +domain: U32, +shard_bits: U32, +v: U32) -> U32:
  match bits_ok:
    case True{}:
      plane_group_index_shift(domain, shard_bits, v)
    case False{}:
      0

def plane_group_index_gate(+is_zero_bits: Bool, +bits_ok: Bool, +domain: U32, +shard_bits: U32, +v: U32) -> U32:
  match is_zero_bits:
    case True{}:
      plane_base_of(domain)
    case False{}:
      plane_group_index_range_gate(bits_ok, domain, shard_bits, v)

def plane_group_index_pick(+domain: U32, +shard_bits: U32, +v: U32) -> U32:
  plane_group_index_gate(U32.is_eq(shard_bits, 0), plane_bits_ok(shard_bits), domain, shard_bits, v)

def plane_group_index_words(+domain: U32, +w: +List<U32>, +shard_bits: U32) -> U32:
  match w:
    case [b0, b1, b2, b3]:
      +v = (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3 : U32)
      plane_group_index_pick(domain, shard_bits, v)
    case _:
      0

def plane_group_index_via(+domain: U32, m: Maybe<+List<U32>>, +shard_bits: U32) -> U32:
  match m:
    case Some{+w}:
      plane_group_index_words(domain, w, shard_bits)
    case None{}:
      0

def plane_group_index_bytes(ok: Bool, +domain: U32, +topic: +List<U32>, +shard_bits: U32) -> U32:
  match ok:
    case True{}:
      plane_group_index_via(domain, take_nat(4n, topic), shard_bits)
    case False{}:
      0

def plane_group_index(+domain: U32, +topic: +List<U32>, +shard_bits: U32) -> U32:
  plane_group_index_bytes(Validated.bytes_ok(topic), domain, topic, shard_bits)

# pow2_nat is defined in the shared helpers section above.

def plane_range_go(+too_big: Bool, +domain: U32, +shard_bits: U32) -> Bool:
  match too_big:
    case True{}:
      False{}
    case False{}:
      +lhs = (Nat.mul(U32.to_nat(domain), 4096n) + pow2_nat(U32.to_nat(shard_bits)) : Nat)
      Nat.is_lt(lhs, 63489n)

def plane_range_ok(+domain: U32, +shard_bits: U32) -> Bool:
  plane_range_go(U32.is_lt(15, shard_bits), domain, shard_bits)

def slot_span_big(+missing: Bool) -> Bool:
  match missing:
    case True{}:
      False{}
    case False{}:
      True{}

def slot_span_small(+small_bits: Bool, +shard_bits: U32, +slot_span: U32) -> Bool:
  match small_bits:
    case True{}:
      U32.is_lt(0, slot_span)
    case False{}:
      +required = pow2_nat(U32.to_nat(U32.sub(shard_bits, 12)))
      slot_span_big(Nat.is_lt(U32.to_nat(slot_span), required))

def slot_span_too_big(+too_big: Bool, +shard_bits: U32, +slot_span: U32) -> Bool:
  match too_big:
    case True{}:
      False{}
    case False{}:
      slot_span_small(U32.is_lt(shard_bits, 13), shard_bits, slot_span)

def slot_span_ok(+shard_bits: U32, +slot_span: U32) -> Bool:
  slot_span_too_big(U32.is_lt(15, shard_bits), shard_bits, slot_span)

def successor_shardbits_go(+curr_lt: Bool, +succ: U32, +curr: U32) -> Bool:
  match curr_lt:
    case True{}:
      Nat.is_lt(U32.to_nat(U32.sub(succ, curr)), 2n)
    case False{}:
      Nat.is_lt(U32.to_nat(U32.sub(curr, succ)), 2n)

def successor_shardbits_ok(+succ: U32, +curr: U32) -> Bool:
  successor_shardbits_go(U32.is_lt(curr, succ), succ, curr)

def beef_version_tag(+w: +List<U32>) -> String:
  match w:
    case [1, 0, 190, 239]:
      "beef"
    case [2, 0, 190, 239]:
      "beef-v2"
    case [1, 1, 1, 1]:
      "atomic-beef"
    case _:
      "unknown"

def bc148_beef_marker_decision(+bs: +List<U32>) -> String:
  match bs:
    case +b0 <> +r1:
      match r1:
        case +b1 <> +r2:
          match r2:
            case +b2 <> +r3:
              match r3:
                case +b3 <> +_rest:
                  beef_version_tag([b0, b1, b2, b3])
                case Nil{}:
                  "unknown"
            case Nil{}:
              "unknown"
        case Nil{}:
          "unknown"
    case Nil{}:
      "unknown"

def nib_char_go(+n: U32, lt10: Bool) -> Char:
  match lt10:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char_go(n, U32.is_lt(n, 10))

def hex_nibble(+x: U32) -> Char:
  nib_char(U32.and(x, 15))

def u32_hex8_go(n: Nat, +x: U32, +acc: String) -> String:
  match n:
    case 0n:
      acc
    case 1n+p:
      u32_hex8_go(p, U32.shrn(x, 4n), SCon{hex_nibble(x), acc})

def u32_hex8(x: U32) -> String:
  u32_hex8_go(8n, x, SNil{})

def bc148_plane_index_done(ok: Bool, +domain: U32, +shard_bits: U32, +topic: +List<U32>) -> String:
  match ok:
    case True{}:
      u32_hex8(plane_group_index(domain, topic, shard_bits))
    case False{}:
      "rejected:domain-bits"

def bc148_plane_index_gate(+domain_ok: Bool, +sb_ok: Bool, +domain: U32, +shard_bits: U32, +topic: +List<U32>) -> String:
  match domain_ok:
    case True{}:
      bc148_plane_index_done(sb_ok, domain, shard_bits, topic)
    case False{}:
      "rejected:domain-id"

def bc148_plane_index_decision(+bs: +List<U32>) -> String:
  match bs:
    case +domain <> +r1:
      match r1:
        case +sb <> +topic:
          bc148_plane_index_gate(U32.is_lt(domain, 15), plane_bits_ok(sb), domain, sb, topic)
        case Nil{}:
          "rejected:truncated"
    case Nil{}:
      "rejected:truncated"

def bc148_range_done(ok: Bool) -> String:
  match ok:
    case True{}:
      "range-ok"
    case False{}:
      "range-rejected"

def bc148_range_decision(+bs: +List<U32>) -> String:
  match bs:
    case +domain <> +r1:
      match r1:
        case +sb <> +rest:
          match rest:
            case Nil{}:
              bc148_range_done(plane_range_ok(domain, sb))
            case _:
              "rejected:trailing"
        case Nil{}:
          "rejected:truncated"
    case Nil{}:
      "rejected:truncated"


# ==============================================================================
# BRC-148 — per-domain Domains manifest descriptor section (framing level)
#   Layout: DomainCount (1 byte, 1..15) then DomainCount x descriptors.
#   Descriptor core (24 bytes): DomainID(1) ShardBits(1) SlotSpan(1)
#   DomainFlags(1) Version(1) Reserved(3) GenerationID(16).
#   Successor block (24 bytes, only iff DomainFlags & 0x02):
#   SuccessorGenerationID(16) SuccessorShardBits(1) SuccessorFlags(1)
#   Reserved(2) TransitionEpoch(4).
# ==============================================================================

type DomainOp is Data:
  DomainRecurse{mask: U32, dmask: U32, rest: +List<U32>}
  DomainFail{e: McBlockFramesError}

def u32_not_lt_nat(+is_lt_val: Bool) -> Bool:
  match is_lt_val:
    case True{}:
      False{}
    case False{}:
      True{}

def u32_ge_nat(+v: U32, req: Nat) -> Bool:
  u32_not_lt_nat(Nat.is_lt(U32.to_nat(v), req))

def domains_has_successor(+flags: U32) -> Bool:
  U32.is_lt(0, U32.and(flags, 2))

def domains_successor_gate(ok: Bool, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      DomainRecurse{mask, dmask, rest}
    case False{}:
      DomainFail{BadSuccessor{}}

def domains_successor_check(+succ: U32, +domain: U32, +sb: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  +diff_ok = successor_shardbits_ok(succ, sb)
  +range_ok = plane_range_ok(domain, succ)
  domains_successor_gate(andb(diff_ok, range_ok), mask, dmask, rest)

def domains_successor_head(+head: +List<U32>, +domain: U32, +sb: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match head:
    case [_g0, _g1, _g2, _g3, _g4, _g5, _g6, _g7, _g8, _g9, _g10, _g11, _g12, _g13, _g14, _g15, s16, _s17, _s18, _s19, _s20, _s21, _s22, _s23]:
      domains_successor_check(s16, domain, sb, mask, dmask, rest)
    case _:
      DomainFail{TruncatedHeader{}}

def domains_successor_core(r: Result<&2, &2, McBlockFramesError, McCut>, +domain: U32, +sb: U32, +mask: U32, +dmask: U32) -> DomainOp:
  match r:
    case Fail{e}:
      DomainFail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +tail}:
          domains_successor_head(head, domain, sb, mask, dmask, tail)

def domains_successor_pick(+has_succ: Bool, +domain: U32, +sb: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match has_succ:
    case True{}:
      domains_successor_core(split_or_fail(24n, rest), domain, sb, mask, dmask)
    case False{}:
      DomainRecurse{mask, dmask, rest}

def domains_successor(+domain: U32, +sb: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  domains_successor_pick(domains_has_successor(flags), domain, sb, mask, dmask, rest)

def domains_mask_check(ok: Bool, +slots_mask: U32, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_successor(domain, sb, flags, U32.or(mask, slots_mask), dmask, rest)
    case False{}:
      DomainFail{BadDomainOverlap{}}

def domains_mask_gate(+domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  +slots_mask = U32.shln(U32.sub(U32.shln(1, U32.to_nat(span)), 1), U32.to_nat(domain))
  domains_mask_check(U32.is_eq(U32.and(mask, slots_mask), 0), slots_mask, domain, sb, span, flags, mask, dmask, rest)

def domains_range_check(ok: Bool, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_mask_gate(domain, sb, span, flags, mask, dmask, rest)
    case False{}:
      DomainFail{BadDomainRange{}}

def domains_range_gate(+domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  domains_range_check(plane_range_ok(domain, sb), domain, sb, span, flags, mask, dmask, rest)

def domains_overflow_check(ok: Bool, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_range_gate(domain, sb, span, flags, mask, dmask, rest)
    case False{}:
      DomainFail{BadDomainRange{}}

def domains_overflow_gate(+domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  +total = (U32.to_nat(domain) + U32.to_nat(span) : Nat)
  domains_overflow_check(Nat.is_lt(total, 16n), domain, sb, span, flags, mask, dmask, rest)

def domains_span_check(ok: Bool, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_overflow_gate(domain, sb, span, flags, mask, dmask, rest)
    case False{}:
      DomainFail{BadDomainSpan{}}

def domains_span_small(+small: Bool, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match small:
    case True{}:
      domains_span_check(U32.is_lt(0, span), domain, sb, span, flags, mask, dmask, rest)
    case False{}:
      +required = pow2_nat(U32.to_nat(U32.sub(sb, 12)))
      domains_span_check(u32_ge_nat(span, required), domain, sb, span, flags, mask, dmask, rest)

def domains_span_gate(+domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  +small = U32.is_lt(sb, 13)
  domains_span_small(small, domain, sb, span, flags, mask, dmask, rest)

def domains_bits_check(ok: Bool, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_span_gate(domain, sb, span, flags, mask, dmask, rest)
    case False{}:
      DomainFail{BadDomainBits{}}

def domains_bits_gate(+domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  +sb_ok = plane_bits_ok(sb)
  +dom0_ok = or_bool(U32.is_lt(0, domain), U32.is_lt(sb, 13))
  domains_bits_check(andb(sb_ok, dom0_ok), domain, sb, span, flags, mask, dmask, rest)

def domains_dup_check(ok: Bool, +bit: U32, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_bits_gate(domain, sb, span, flags, mask, U32.or(dmask, bit), rest)
    case False{}:
      DomainFail{BadDomainDup{}}

def domains_dup_gate(+domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  +bit = U32.shln(1, U32.to_nat(domain))
  domains_dup_check(U32.is_eq(U32.and(dmask, bit), 0), bit, domain, sb, span, flags, mask, dmask, rest)

def domains_domain_gate(ok: Bool, +domain: U32, +sb: U32, +span: U32, +flags: U32, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match ok:
    case True{}:
      domains_dup_gate(domain, sb, span, flags, mask, dmask, rest)
    case False{}:
      DomainFail{BadDomainId{}}

def domains_step_head(+head: +List<U32>, +mask: U32, +dmask: U32, rest: +List<U32>) -> DomainOp:
  match head:
    case [b0, b1, b2, b3, _b4, _b5, _b6, _b7, _g0, _g1, _g2, _g3, _g4, _g5, _g6, _g7, _g8, _g9, _g10, _g11, _g12, _g13, _g14, _g15]:
      domains_domain_gate(U32.is_lt(b0, 15), b0, b1, b2, b3, mask, dmask, rest)
    case _:
      DomainFail{TruncatedHeader{}}

def domains_step_core(r: Result<&2, &2, McBlockFramesError, McCut>, +mask: U32, +dmask: U32) -> DomainOp:
  match r:
    case Fail{e}:
      DomainFail{e}
    case Done{cut}:
      match cut:
        case McCut{+head, +tail}:
          domains_step_head(head, mask, dmask, tail)

def domains_step(+bs: +List<U32>, +mask: U32, +dmask: U32) -> DomainOp:
  domains_step_core(split_or_fail(24n, bs), mask, dmask)

def domains_finish_list(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  exact_end_of_list(bs)

def domains_go(fuel: Nat, pending: Maybe<DomainOp>, +bs: +List<U32>, +mask: U32, +dmask: U32) -> Result<&2, &2, McBlockFramesError, Bool>:
  match fuel:
    case 0n:
      domains_finish_list(bs)
    case 1n+p:
      match pending:
        case Some{op}:
          match op:
            case DomainFail{e}:
              Fail{e}
            case DomainRecurse{m2, dm2, rest}:
              domains_go(p, None{}, rest, m2, dm2)
        case None{}:
          domains_go(p, Some{domains_step(bs, mask, dmask)}, bs, mask, dmask)

def domains_count_go(ok: Bool, +dc: U32, rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case True{}:
      # The round trip consumes two units of fuel per descriptor (one to
      # schedule the descriptor read, one to execute it), so the budget is 2x.
      +two_dc = (U32.to_nat(dc) + U32.to_nat(dc) : Nat)
      domains_go(two_dc, None{}, rest, 0, 0)
    case False{}:
      Fail{BadDomainCount{}}

def parse_domains_bytes(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match ok:
    case False{}:
      Fail{InvalidByteDomain{}}
    case True{}:
      match bs:
        case Nil{}:
          Fail{BadDomainCount{}}
        case +dc <> +rest:
          domains_count_go(andb(U32.is_lt(0, dc), U32.is_lt(dc, 16)), dc, rest)

def parse_domains(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  parse_domains_bytes(Validated.bytes_ok(bs), bs)

# ==============================================================================
# Decisions (fixture-facing). Every decision is a pure function of the supplied
# bytes; nothing here proves delivery, existence, inclusion or authenticity.
# ==============================================================================

def mc143_subtree_done(r: Result<&2, &2, McBlockFramesError, Bool>) -> String:
  match r:
    case Fail{e}:
      mc_block_frames_error_tag(e)
    case Done{_}:
      "accepted"

def mc143_subtree_decision(+bs: +List<U32>) -> String:
  mc143_subtree_done(parse_subtree_frame(bs))

def bc144_block_done(r: Result<&2, &2, McBlockFramesError, Bool>) -> String:
  match r:
    case Fail{e}:
      mc_block_frames_error_tag(e)
    case Done{_}:
      "accepted"

def bc144_block_decision(+bs: +List<U32>) -> String:
  bc144_block_done(parse_block_frame(bs))

def bc148_domains_done(r: Result<&2, &2, McBlockFramesError, Bool>) -> String:
  match r:
    case Fail{e}:
      mc_block_frames_error_tag(e)
    case Done{_}:
      "accepted"

def bc148_domains_decision(+bs: +List<U32>) -> String:
  bc148_domains_done(parse_domains(bs))

# ==============================================================================
# Checked cryptographic & Merkle verification (BRC-143 subtree, BRC-144 block)
# ==============================================================================

def bf_bytes_eq_go(+a: +List<U32>, +b: +List<U32>, acc: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      acc
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bf_bytes_eq_go(xt, yt, andb(acc, U32.is_eq(x, y)))

def bf_bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bf_bytes_eq_go(a, b, True{})

def bf_u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  match a:
    case U64.U64{+alo, +ahi}:
      match b:
        case U64.U64{+blo, +bhi}:
          andb(U32.is_eq(alo, blo), U32.is_eq(ahi, bhi))

type Brc143HashesOut is Data:
  Brc143HashesOut{hashes: +List<+List<U32>>, rest: +List<U32>}

type Brc143HashPend is Data:
  B143Start{rem: Nat, bs: +List<U32>}
  B143Cut{r: Result<&2, &2, McBlockFramesError, McCut>, rem: Nat}

def b143_extract_go(fuel: Nat, pend: Brc143HashPend, +acc: +List<+List<U32>>) -> Result<&2, &2, McBlockFramesError, Brc143HashesOut>:
  match fuel:
    case 0n:
      Fail{ResourceLimitExceeded{}}
    case 1n+q:
      match pend:
        case B143Start{rem, +bs}:
          match rem:
            case 0n:
              Done{Brc143HashesOut{acc, bs}}
            case 1n+p:
              b143_extract_go(q, B143Cut{split_or_fail(32n, bs), p}, acc)
        case B143Cut{r, rem}:
          match r:
            case Fail{e}:
              Fail{e}
            case Done{McCut{+h32, +rest}}:
              b143_extract_go(q, B143Start{rem, rest}, List.append(&2, +List<U32>, acc, [h32]))

def b143_root_gate(ok: Bool, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      Done{expected_root}
    case False{}:
      Fail{MerkleMismatch{}}

def b143_tree_check(m: Maybe<Tree.MerkleTree>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadSubtreeCount{}}
    case Some{tree}:
      b143_root_gate(bf_bytes_eq(Tree.root(tree), expected_root), expected_root)

def b143_trailing_check(is_empty: Bool, +hashes: +List<+List<U32>>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match is_empty:
    case True{}:
      b143_tree_check(Tree.tree_from_txids(hashes), expected_root)
    case False{}:
      Fail{TrailingBytes{}}

def b143_hashes_done(r: Result<&2, &2, McBlockFramesError, Brc143HashesOut>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{Brc143HashesOut{+hashes, +rest}}:
      b143_trailing_check(is_zero_nat(List.length(&2, U32, rest)), hashes, expected_root)

def b143_nc_cap(ok: Bool, +n_nat: Nat, +rest: +List<U32>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      +fuel = Nat.add(Nat.mul(n_nat, 3n), 4n)
      b143_hashes_done(b143_extract_go(fuel, B143Start{n_nat, rest}, Nil{}), expected_root)
    case False{}:
      Fail{BadSubtreeCount{}}

def b143_nc_nonzero(is_zero: Bool, +value: U64.U64, +rest: +List<U32>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match is_zero:
    case True{}:
      Fail{BadSubtreeCount{}}
    case False{}:
      b143_nc_cap(u64_cap_lo(value, 2097152), U32.to_nat(u64_lo(value)), rest, expected_root)

def b143_nc_u64(r: Result<&2, &2, McBlockFramesError, McU64>, +rest: +List<U32>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+value}}:
      b143_nc_nonzero(andb(U32.is_eq(u64_hi(value), 0), U32.is_eq(u64_lo(value), 0)), value, rest, expected_root)

def b143_nc_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +expected_root: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +tail}}:
      b143_nc_u64(u64_of_words(head), tail, expected_root)

def b143_root_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+expected_root, +rest}}:
      b143_nc_cut(split_or_fail(8n, rest), expected_root)

def verify_brc143_bytes(ok: Bool, +bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      b143_root_cut(split_or_fail(32n, bs))
    case False{}:
      Fail{InvalidByteDomain{}}

def verify_brc143_subtree_frame(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  verify_brc143_bytes(Validated.bytes_ok(bs), bs)

def b143_cb_ph_cut(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+first32, _}}:
      Done{is_coinbase_placeholder(first32)}

def b143_cb_ph_skip(r: Result<&2, &2, McBlockFramesError, McCut>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +rest}}:
      b143_cb_ph_cut(split_or_fail(32n, rest))

def b143_cb_ph_verified(r: Result<&2, &2, McBlockFramesError, +List<U32>>, +bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      b143_cb_ph_skip(split_or_fail(40n, bs))

def brc143_has_coinbase_placeholder(+bs: +List<U32>) -> Result<&2, &2, McBlockFramesError, Bool>:
  b143_cb_ph_verified(verify_brc143_subtree_frame(bs), bs)

# BRC-144 verified block push frame (header hash, optional PoW, coinbase + BUMP)

def bf_bump_level0_marks(+leaves: +List<BumpWire.Leaf>, +cb_txid: +List<U32>) -> Bool:
  match leaves:
    case Nil{}:
      False{}
    case BumpWire.Leaf{+off, +flags, +h} <> +rest:
      +hit = andb(U64.is_zero(off), andb(U32.is_eq(flags, 2), bf_bytes_eq(h, cb_txid)))
      or_bool(hit, bf_bump_level0_marks(rest, cb_txid))

def bf_bump_marks_coinbase(b: BumpWire.Bump, +cb_txid: +List<U32>) -> Bool:
  match b:
    case BumpWire.Bump{_, _, +levels}:
      match levels:
        case Nil{}:
          False{}
        case +lvl0 <> _:
          bf_bump_level0_marks(lvl0, cb_txid)

def b144_merkle_gate(ok: Bool, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      Done{blk_hash}
    case False{}:
      Fail{MerkleMismatch{}}

def b144_bump_validated(r: Result<&2, &2, BumpValidate.BumpValidateError, BumpValidate.ValidateOk>, +bump: BumpWire.Bump, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadBump{}}
    case Done{BumpValidate.ValidateOk{+bh, _, +root}}:
      +ok = andb(bf_u64_eq(bh, height), andb(bf_bytes_eq(root, mroot), bf_bump_marks_coinbase(bump, cb_txid)))
      b144_merkle_gate(ok, blk_hash)

def b144_bump_parsed(r: Result<&2, &2, BumpWire.BumpError, BumpWire.Bump>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{BadBump{}}
    case Done{+bump}:
      b144_bump_validated(BumpValidate.validate_bump(bump), bump, height, mroot, cb_txid, blk_hash)

def b144_bump_nonempty(is_zero: Bool, +bump_bytes: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match is_zero:
    case True{}:
      Done{blk_hash}
    case False{}:
      b144_bump_parsed(BumpWire.parse_bump(bump_bytes), height, mroot, cb_txid, blk_hash)

def b144_bump_shortfall(zero_bump: Bool) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match zero_bump:
    case True{}:
      Fail{TrailingBytes{}}
    case False{}:
      Fail{BadPayloadLen{}}

def b144_bump_exact_go(ok: Bool, zero_bump: Bool, +rest: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      b144_bump_nonempty(zero_bump, rest, height, mroot, cb_txid, blk_hash)
    case False{}:
      b144_bump_shortfall(zero_bump)

def b144_bump_cap(ok: Bool, +bump_nat: Nat, +rest: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      b144_bump_exact_go(Nat.is_eq(List.length(&2, U32, rest), bump_nat), Nat.is_eq(bump_nat, 0n), rest, height, mroot, cb_txid, blk_hash)
    case False{}:
      Fail{BadSubtreeCount{}}

def b144_bumplen_u64(r: Result<&2, &2, McBlockFramesError, McU64>, +rest: +List<U32>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+val}}:
      b144_bump_cap(u64_cap_lo(val, 16777216), U32.to_nat(u64_lo(val)), rest, height, mroot, cb_txid, blk_hash)

def b144_bumplen_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +height: U64.U64, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +tail}}:
      b144_bumplen_u64(u64_of_words(head), tail, height, mroot, cb_txid, blk_hash)

def b144_height_u64(r: Result<&2, &2, McBlockFramesError, McU64>, +tail: +List<U32>, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+height}}:
      b144_bumplen_cut(split_or_fail(8n, tail), height, mroot, cb_txid, blk_hash)

def b144_height_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +mroot: +List<U32>, +cb_txid: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +tail}}:
      b144_height_u64(u64_of_words(head), tail, mroot, cb_txid, blk_hash)

def b144_cb_go(m: Maybe<TxBytes.TransactionPrefix>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match m:
    case None{}:
      Fail{BadTransaction{}}
    case Some{TxBytes.TransactionPrefix{+cb_tx, +rest}}:
      b144_height_cut(split_or_fail(8n, rest), mroot, TxBytes.txid(cb_tx), blk_hash)

def b144_subtrees_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +rest}}:
      b144_cb_go(TxBytes.parse_prefix(rest), mroot, blk_hash)

def b144_sc_cap(ok: Bool, +m_nat: Nat, +rest: +List<U32>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      b144_subtrees_cut(split_or_fail(Nat.mul(m_nat, 32n), rest), mroot, blk_hash)
    case False{}:
      Fail{BadSubtreeCount{}}

def b144_sc_u64(r: Result<&2, &2, McBlockFramesError, McU64>, +rest: +List<U32>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McU64{+val}}:
      b144_sc_cap(u64_cap_lo(val, 2097152), U32.to_nat(u64_lo(val)), rest, mroot, blk_hash)

def b144_sc_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+head, +tail}}:
      b144_sc_u64(u64_of_words(head), tail, mroot, blk_hash)

def b144_size_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +rest}}:
      b144_sc_cut(split_or_fail(8n, rest), mroot, blk_hash)

def b144_txcnt_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{_, +rest}}:
      b144_size_cut(split_or_fail(8n, rest), mroot, blk_hash)

def bf_hdr_mroot(+h: Spv.BlockHeader) -> +List<U32>:
  match h:
    case Spv.BlockHeader{_, _, +mr, _, _, _}:
      mr

def b144_pow_res(r: Result<&2, &2, Spv.SpvError, Unit>, +rest: +List<U32>, +mroot: +List<U32>, +blk_hash: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Done{_}:
      b144_txcnt_cut(split_or_fail(8n, rest), mroot, blk_hash)
    case Fail{_}:
      Fail{InsufficientWork{}}

def b144_pow_gate(+check_pow: Bool, +hdr: Spv.BlockHeader, +rest: +List<U32>) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match check_pow:
    case True{}:
      b144_pow_res(Spv.check_header_pow(hdr), rest, bf_hdr_mroot(hdr), Spv.header_id(hdr))
    case False{}:
      b144_txcnt_cut(split_or_fail(8n, rest), bf_hdr_mroot(hdr), Spv.header_id(hdr))

def b144_hdr_parsed(r: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, +rest: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{_}:
      Fail{TruncatedHeader{}}
    case Done{+hdr}:
      b144_pow_gate(check_pow, hdr, rest)

def b144_hdr_cut(r: Result<&2, &2, McBlockFramesError, McCut>, +check_pow: Bool) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{McCut{+hdr80, +rest}}:
      b144_hdr_parsed(Spv.parse_header(hdr80), rest, check_pow)

def verify_brc144_bytes(ok: Bool, +bs: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  match ok:
    case True{}:
      b144_hdr_cut(split_or_fail(80n, bs), check_pow)
    case False{}:
      Fail{InvalidByteDomain{}}

def verify_brc144_block_frame(+bs: +List<U32>, +check_pow: Bool) -> Result<&2, &2, McBlockFramesError, +List<U32>>:
  verify_brc144_bytes(Validated.bytes_ok(bs), bs, check_pow)
