import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage

# ==============================================================================
# Offline 1Color payments and atomic-swap transcripts (bsv-plan-cat-offline-swaps)
# References: ReferenceRepos/BRCs/payments/0175.md (BRC-175 1Color Offline Peer-to-Peer Payments)
#             ReferenceRepos/BRCs/payments/0256.md (BRC-256 Cross-Chain Atomic Swaps Between Wallets)
#
# WHAT THIS MODULE IS
#   * Pure, typed validators for the two offline-swap profiles.
#
#   Profile 1 — BRC-175 (1Color offline peer-to-peer payments):
#       - The admission-attestation message
#         `1color-admit:v1:<topic>:<txid>:<outputs>` (topic is
#         `tm_color_<assetId>`; assetId is the canonical
#         `<64 lowercase hex>_<decimal vout>`; txid 64 lowercase hex in
#         display order; outputs are decimal indices without leading zeros,
#         unique, ascending, comma-joined, nonempty). Signature verification is
#         a port; the message payload is pure and checked here.
#       - The payment bundle BINARY encoding (section "Encoding"): version
#         0x01; senderKey as 33-byte compressed secp256k1; CompactSize
#         quantities in minimal form (a non-minimal VarInt MUST fail); str =
#         VarInt byte length + strict UTF-8; bytes = VarInt length + raw
#         bytes; derivationPrefix/derivationSuffix nonempty strict UTF-8
#         without whitespace; assetId canonical; per-walk structural rules
#         (submission txids unique; attestations unique by (txid, signerKey);
#         no txid in both sets; attestation outputs ascending, unique and
#         nonempty); decoder MUST reject trailing bytes.
#       - The attestation record carried by the bundle (txid, ascending unique
#         nonempty output list, DER signature bytes, signerKey) as a standalone
#         decision for the payload fields shared with the bundle walker.
#       - Failure mapping: every structural violation maps to the bundle's
#         `decode_failed` code (section "Payee acceptance", step 1).
#
#   Profile 2 — BRC-256 (cross-chain atomic swaps between wallets):
#       - The offer record (section 1): v:1, maker (compressed hex key), give
#         and get (different assets; "bsv" or a BRC-213 chain id), price.give/
#         price.get (positive decimal strings, base units), minGet ≤ maxGet
#         (positive decimal strings), createdAt/expiresAt (Unix milliseconds;
#         expiresAt > createdAt; at most 24h apart; createdAt at most 5 min
#         after the caller-supplied "now"), nonce (32 bytes hex), messagebox
#         optional (https URL). Signature verification is a port.
#       - The take / agreed-terms record (section 4): v:2, swapId (16-byte
#         hex), taker ≠ maker, pay within offer bounds, `receive` exactly
#         floor(pay × price.give / price.get) — checked EXACTLY by
#         cross-multiplication in an exact decimal-string arithmetic core (no
#         division, no Nat magnitudes) — and fee exactly floor(a × 50 / 10000)
#         with the §8 no-fee rule when below 10 times the caller-supplied
#         claim cost, or null when both are null; `takenAt` at most 5 minutes
#         after the caller-supplied "now"; `t1`/`t2` exactly as derived from
#         `takenAt` (t2 < t1, 48h vs 72h, enforced); lock times implied bound
#         (Unix seconds, at least 500000000) enforced via t1/t2.
#       - Fee record validation for BOTH legs (§8): the fee is on the taker leg
#         iff offer.get is "bsv", else the maker leg; the amount is exactly
#         floor(a × 50 / 10000); when that is less than 10 times the cost of
#         one claim on the fee leg's chain, the fee is absent. `a` is `pay` on
#         the taker leg or `receive` on the maker leg.
#       - accept/decline/funded/secret/abort message records (section 6):
#         typed shape checks (swapId 32 hex, keys 66 lowercase hex, txid 64
#         lowercase hex, leg ∈ {taker, maker}, secret 32 bytes hex, reason
#         codes from the documented decline set, BEEF optional).
#       - Outcome record (section 7): swapped | refunded | declined | expired
#         | missed.
#       - The `receive` derivation arithmetic, the `t1`/`t2` derivation and the
#         `pay + filled ≤ maxGet` bound are exact over decimal strings.
#       - A filled/or cancel check for an offer: `filled ≤ maxGet` (fill
#         report rule), cancel/fill-report message construction (pure,
#         deterministic) — signature verification a port.
#
# WHAT THIS MODULE IS NOT
#   * No DER/ECDSA verification, no SHA-256, no AES-256-GCM, no merkle/SPV, no
#     BEEF parsing, no key derivation, no CompactSize-aware script evaluation,
#     no network, no storage, no clock access (time is injected as parameters,
#     never read here), no UI. Hashing, signing, verification, chain state,
#     burial/depth, settlement and the watchtower are explicit ports with typed
#     Unavailable results.
#   * Parsing any of these records never proves authentication, liveness,
#     validity of a lock, burial depth, or intent. The acceptance protocol's
#     ordering and ack semantics (BRC-175 §Payee acceptance; BRC-256 §4-§7)
#     are host behavior, not this boundary.
#   * No encoding is invented: the bundle encoding is implemented exactly as
#     specified; JSON parsing is a host-adapter duty (see
#     pkgs/protocols/common.bend). Amounts travel as canonical decimal strings
#     (positive integers, base units), never as JSON numbers, and never as
#     unary Nat magnitudes.
#   * `receive` exactness is proven by cross-multiplication (receive × price.get
#     ≤ pay × price.give < (receive + 1) × price.give's complement operand
#     price.get), which is exact for arbitrary magnitudes; it needs no
#     division. See the decimal-string core below.
# ==============================================================================

# A closed failure family for the offline-swaps boundary.
type Attestation is Data:
  Attestation{txid: String, outputs: +List<U32>, signature_hex: String, signer_key: +List<U32>}

type AttsWalk is Data:
  AttsWalk{ok: Bool, txids: +List<String>}

type DecAbsResult is Data:
  DecAbsResult{borrow: Bool, digit: U32}  # borrow into the next column; the resolved digit

type DecMulCarry is Data:
  DecMulCarry{digit: U32, carry: U32}

type DecSubResult is Data:
  DecSubResult{ok: Bool, value: String}

type KeyProbe is Data:
  KeyProbe{len: Nat, parity_ok: Bool}

type OfflineSwapPortAvailability is Data:
  OfflineSwapUnavailable{}
  OfflineSwapAvailable{}

type OfflineSwapsError is Data:
  BadVersion{}            # bundle version byte != 0x01 / JSON record v != expected
  BadKey{}                # compressed identity/signer key malformed
  BadAssetId{}            # assetId not canonical <64 lowercase hex>_<decimal vout>
  BadAmount{}             # amount not a positive canonical decimal string
  BadAsset{}              # asset not "bsv" or an unknown/mismatched asset id
  BadOutpoint{}           # outpoint/txid/vout malformed
  BadMessage{}            # message envelope or field malformed
  BadPrice{}              # price malformed / minGet > maxGet / pay out of bounds
  BadReceive{}            # receive != floor(pay × price.give / price.get)
  BadFee{}                # fee leg/amount inconsistent with section 8
  BadTimes{}              # takenAt/createdAt/expiresAt/t1/t2 rule violation
  BadNonce{}              # nonce/swapId/hash not the specified width or alphabet
  BadSignature{}          # signature absent, undecodable or over the bound
  BadTopic{}              # attestation topic != tm_color_<assetId>
  BadSubmissions{}        # submissions list malformed (duplicate/count/structure)
  BadAttestation{}        # attestation list malformed (duplicate/count/structure)
  BadOutputs{}            # attestation outputs not ascending/unique/nonempty
  BadBundle{}             # payment bundle structural violation (maps to decode_failed)
  BadCanonicalVarint{}    # non-minimal CompactSize encoding (MUST fail)
  BadTrailingBytes{}      # trailing bytes after the record (MUST fail)
  ResourceLimitExceeded{} # a caller work bound refused the input; NOT a protocol opinion
  NothingLeft{}           # the taker receives no more than one claim on the give chain costs (nothing-left)

type ProbeCount is Data:
  ProbeCount{count: U32, over: Bool}

type Step is Data:
  Step{remaining: U32, count: U32, over: Bool}

type Submission is Data:
  Submission{txid: String, off_chain_values: String}

type SubsWalk is Data:
  SubsWalk{ok: Bool, txids: +List<String>}

def andb( +a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def attestation_signature_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def beef_verification_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def braced_u32_eq.go(n: Nat, +s: String, code: U32) -> Bool:
  match n:
    case 0n:
      match s:
        case SCon{Chr{c0}, _}:
          U32.is_eq(c0, code)
        case SNil{}:
          False{}
    case 1n+p:
      match s:
        case SCon{_, rest}:
          braced_u32_eq.go(p, rest, code)
        case SNil{}:
          False{}

def braced_u32_eq(+s: String, n: Nat, code: U32) -> Bool:
  braced_u32_eq.go(n, s, code)

def brc256.fee_a(+get: String, +pay: String, +receive: String) -> String:
  # the a in the fee formula: pay on the taker leg, receive on the maker leg
  match get:
    case "bsv":
      pay
    case _:
      receive

def brc256_cancel_message(+nonce: String) -> String:
  # BRC-256 section 1 cancel: SHA-256 of "handcash swap offer cancel v1\n" + nonce
  "handcash swap offer cancel v1\n" ++ nonce

def brc256_fee_leg_ok(+get: String, +leg: String) -> Bool:
  # the fee is on the taker leg when offer.get is "bsv", else the maker leg
  match get:
    case "bsv":
      String.eq(leg, "taker")
    case _:
      String.eq(leg, "maker")

def brc256_fill_report_message(+nonce: String, +filled: String) -> String:
  # BRC-256 section 1 fill report: SHA-256 of
  # "handcash swap offer filled v1\n" + nonce + "\n" + filled
  "handcash swap offer filled v1\n" ++ nonce ++ "\n" ++ filled

# ==============================================================================
# BRC-175: bundle session context (payee acceptance, step 8)
# ==============================================================================

def burial_check_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def bytes_at_least.go(+bs: +List<U32>, min: U32, count: U32) -> Bool:
  match bs:
    case Nil{}:
      U32.is_le(min, count)
    case +h <> +t:
      bytes_at_least.go(t, min, U32.add(count, 1))

def bytes_at_least(+bs: +List<U32>, min: U32) -> Bool:
  bytes_at_least.go(bs, min, 0)

def bytes_eq.go( +a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> +xa:
      match b:
        case Nil{}:
          False{}
        case +y <> +xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq( +a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def attestation_eq(+a: Attestation, +b: Attestation) -> Bool:
  # uniqueness is by (txid, signerKey); several signers MAY attest one transaction
  match a:
    case Attestation{+txid, +outputs, +signature_hex, +signer_key}:
      match b:
        case Attestation{+txid2, +outputs2, +signature_hex2, +signer_key2}:
          andb(String.eq(txid, txid2), bytes_eq(signer_key, signer_key2))

def cancel_signature_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def carry_of.check( fuel: Nat, +lt: Bool, +p: U32, +c: U32) -> DecMulCarry:
  # p <= 88 here (9*9 + 8-carry); divide p by 10 by bounded subtraction
  match fuel:
    case 0n:
      DecMulCarry{0, 8}
    case 1n+pf:
      match lt:
        case True{}:
          DecMulCarry{p, c}
        case False{}:
          carry_of.check(pf, U32.is_lt(U32.sub(p, 10), 10), U32.sub(p, 10), U32.add(c, 1))

def code_in( +b: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def count_up( +n: Nat) -> Nat:
  match n:
    case 0n:
      1n
    case _:
      (n + 1n : Nat)

# --------------------------------------------------------------------------
# Identity keys (33-byte compressed secp256k1) — byte lists and hex strings
# --------------------------------------------------------------------------

def dec_abs_false1( +lt: Bool, +a: U32, +b: U32) -> DecAbsResult:
  # no borrow into this digit: d = a - b
  match lt:
    case True{}:
      DecAbsResult{True{}, U32.add(U32.sub(10, b), a)}   # digit = 10 - (b - a)
    case False{}:
      DecAbsResult{False{}, U32.sub(a, b)}

def dec_abs_true3( +aeq: Bool, +t: U32) -> DecAbsResult:
  # borrow path, a >= b: d = a - b - 1 (aeq means d == -1, digit 9)
  match aeq:
    case True{}:
      DecAbsResult{True{}, 9}
    case False{}:
      DecAbsResult{False{}, U32.sub(t, 1)}

def dec_abs_true2( +a: U32, +b: U32) -> DecAbsResult:
  +t = U32.sub(a, b)
  +aeq = U32.is_eq(a, b)
  dec_abs_true3(aeq, t)

def dec_abs_true1( +lt: Bool, +a: U32, +b: U32) -> DecAbsResult:
  # borrow into this digit: d = a - b - 1
  match lt:
    case True{}:
      DecAbsResult{True{}, U32.add(a, U32.sub(9, b))}    # digit = 9 + a - b = 10 - (b + 1 - a)
    case False{}:
      dec_abs_true2(a, b)

def dec_abs( +borrow: Bool, +lt: Bool, +a: U32, +b: U32) -> DecAbsResult:
  match borrow:
    case True{}:
      dec_abs_true1(lt, a, b)
    case False{}:
      dec_abs_false1(lt, a, b)

def dec_carry( +s: U32, +lt: Bool) -> U32:
  match lt:
    case True{}:
      0
    case False{}:
      1

def dec_cmp.len3( +le_ba: Bool) -> Cmp:
  match le_ba:
    case True{}:
      EQ{}
    case False{}:
      LT{}

def dec_cmp.lex2( +c: Cmp, +tail: Cmp) -> Cmp:
  match c:
    case EQ{}:
      tail
    case _:
      c

def dec_cmp.lex( +a: String, +b: String) -> Cmp:
  match a:
    case SNil{}:
      EQ{}
    case SCon{Chr{x}, xa}:
      match b:
        case SCon{Chr{y}, xb}:
          dec_cmp.lex2(U64.cmp_u64(U64.U64{x, 0}, U64.U64{y, 0}), dec_cmp.lex(xa, xb))
        case _:
          EQ{}

def dec_cmp.main( +c: Cmp, +a: String, +b: String) -> Cmp:
  match c:
    case EQ{}:
      dec_cmp.lex(a, b)
    case _:
      c

def dec_digit( +s: U32, +lt: Bool) -> U32:
  match lt:
    case True{}:
      s
    case False{}:
      U32.sub(s, 10)

def dec_add.bound( +xs: +List<U32>, +carry: U32, +acc: +List<U32>) -> +List<U32>:
  # remaining digits of the longer side plus final carry into acc (LSB side)
  match xs:
    case Nil{}:
      match carry:
        case 0:
          acc
        case _:
          Con{1, acc}
    case +x0 <> +xt:
      +s = U32.add(x0, carry)
      dec_add.bound(xt, dec_carry(s, U32.is_lt(s, 10)), Con{dec_digit(s, U32.is_lt(s, 10)), acc})

def dec_add.go( +a: +List<U32>, +b: +List<U32>, +carry: U32, +acc: +List<U32>) -> +List<U32>:
  match a:
    case Nil{}:
      dec_add.bound(b, carry, acc)
    case +a0 <> +at:
      match b:
        case Nil{}:
          dec_add.bound(a, carry, acc)
        case +b0 <> +bt:
          +s = U32.add(U32.add(a0, b0), carry)
          dec_add.go(at, bt, dec_carry(s, U32.is_lt(s, 10)), Con{dec_digit(s, U32.is_lt(s, 10)), acc})

def dec_digit_ok( +c: U32) -> Bool:
  code_in(c, 48, 57)

def dec_digits_ok.go( +s: String, +ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = dec_digit_ok(c)
      dec_digits_ok.go(rest, andb(ok, pok))

def dec_digits_ok( +s: String) -> Bool:
  dec_digits_ok.go(s, True{})

def dec_is_zero_str( +s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c}, rest}:
      match c:
        case 48:
          dec_is_zero_str(rest)
        case _:
          False{}

def dec_le.cmp( +c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def dec_lt.cmp( +c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def dec_no_leading_zero( +s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{Chr{c0}, rest}:
      match c0:
        case 48:
          match rest:
            case SNil{}:
              True{}
            case _:
              False{}
        case _:
          True{}

def dec_scale.go( +a: +List<U32>, +d: U32, +st: DecMulCarry, +acc: +List<U32>) -> +List<U32>:
  match a:
    case Nil{}:
      match st:
        case DecMulCarry{digit, carry}:
          match carry:
            case 0:
              Con{digit, acc}
            case _:
              Con{carry, Con{digit, acc}}
    case +h <> +t:
      match st:
        case DecMulCarry{digit, carry}:
          +p = U32.add(U32.mul(h, d), carry)
          dec_scale.go(t, d, carry_of.check(9n, U32.is_lt(p, 10), p, 0), Con{digit, acc})

def dec_shift.go( +n: Nat, +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      dec_shift.go(p, Con{0, xs})

def dec_str_lt.pick_cmp( +c: Cmp, +tail: Bool) -> Bool:
  match c:
    case LT{}:
      True{}
    case EQ{}:
      tail
    case GT{}:
      False{}

def dec_str_lt.go( +a: String, +b: String) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          False{}
        case _:
          True{}
    case SCon{Chr{x}, xa}:
      match b:
        case SCon{Chr{y}, xb}:
          dec_str_lt.pick_cmp(U64.cmp_u64(U64.U64{x, 0}, U64.U64{y, 0}), dec_str_lt.go(xa, xb))
        case _:
          False{}

def dec_str_lt( +a: String, +b: String) -> Bool:
  dec_str_lt.go(a, b)

def dec_to_rev.go( +s: String, +acc: +List<U32>) -> +List<U32>:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, rest}:
      dec_to_rev.go(rest, Con{U32.sub(c, 48), acc})

def dec_to_rev( +s: String) -> +List<U32>:
  dec_to_rev.go(s, Nil{})

def dec_trim_keep( +xs: +List<U32>) -> +List<U32>:
  # MSB-first list: strip leading zeros (a product is never all-zero on this path)
  match xs:
    case Nil{}:
      Nil{}
    case +h <> +t:
      match h:
        case 0:
          dec_trim_keep(t)
        case _:
          Con{h, t}

def digit_to_char( +d: U32) -> U32:
  U32.add(d, 48)

def dec_from_rev.go( +xs: +List<U32>, +acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      dec_from_rev.go(t, SCon{Chr{digit_to_char(h)}, acc})

def dec_from_rev( +xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      "0"
    case _:
      dec_from_rev.go(xs, SNil{})

def fee_claimer_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def fill_report_signature_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def find_slash.go(+s: String, +pos: Nat) -> Nat:
  match s:
    case SNil{}:
      pos
    case SCon{Chr{47}, _}:
      pos
    case SCon{Chr{_}, rest}:
      find_slash.go(rest, (pos + 1n : Nat))

def find_slash(+s: String) -> Nat:
  find_slash.go(s, 0n)

def hex_decode( s: Maybe<&1, List<&1, U32>>) -> Maybe<&2, +List<U32>>:
  match s:
    case Some{bs}:
      Some{Common.byte_list_copy(bs)}
    case None{}:
      None{}

def htlc_script_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def map_stamp_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def messagebox_delivery_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def nat_eq.go( +a: Nat, +b: Nat) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          True{}
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_eq.go(p, q)

def nat_eq( +a: Nat, +b: Nat) -> Bool:
  nat_eq.go(a, b)

def compressed_key_probe( +p: KeyProbe) -> Bool:
  match p:
    case KeyProbe{+len, parity_ok}:
      andb(nat_eq(len, 33n), parity_ok)

def nat_le.go( +a: Nat, +b: Nat, +acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          nat_le.go(p, q, acc)

def nat_le( +a: Nat, +b: Nat) -> Bool:
  nat_le.go(a, b, True{})

def https_url_ok.no_host(+rest_len: Nat, +host_end: Nat) -> Bool:
  match rest_len:
    case 0n:
      False{}
    case _:
      nat_le(1n, host_end)

def notb( +b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def dec_positive_go( +ok: Bool, +s: String) -> Bool:
  match ok:
    case True{}:
      notb(dec_is_zero_str(s))
    case False{}:
      False{}

def dec_str_le( +a: String, +b: String) -> Bool:
  notb(dec_str_lt(b, a))

def offer_signature_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def offline_swap_port_str(+p: OfflineSwapPortAvailability) -> String:
  match p:
    case OfflineSwapUnavailable{}:
      "unavailable"
    case OfflineSwapAvailable{}:
      "available"
def offline_swaps_error_tag( +e: OfflineSwapsError) -> String:
  match e:
    case BadVersion{}:
      "rejected:version"
    case BadKey{}:
      "rejected:key"
    case BadAssetId{}:
      "rejected:asset-id"
    case BadAmount{}:
      "rejected:amount"
    case BadAsset{}:
      "rejected:asset"
    case BadOutpoint{}:
      "rejected:outpoint"
    case BadMessage{}:
      "rejected:message"
    case BadPrice{}:
      "rejected:price"
    case BadReceive{}:
      "rejected:receive"
    case BadFee{}:
      "rejected:fee"
    case BadTimes{}:
      "rejected:times"
    case BadNonce{}:
      "rejected:nonce"
    case BadSignature{}:
      "rejected:signature"
    case BadTopic{}:
      "rejected:topic"
    case BadSubmissions{}:
      "rejected:submissions"
    case BadAttestation{}:
      "rejected:attestation"
    case BadOutputs{}:
      "rejected:outputs"
    case BadBundle{}:
      "rejected:bundle"
    case BadCanonicalVarint{}:
      "rejected:varint"
    case BadTrailingBytes{}:
      "rejected:trailing-bytes"
    case ResourceLimitExceeded{}:
      "rejected:resource-limit"
    case NothingLeft{}:
      "rejected:nothing-left"

def or_bool( +a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def asset_known_ok(+s: String) -> Bool:
  # assets: "bsv", or BRC-213 chain ids ltc/bch/btc/doge
  or_bool(String.eq(s, "bsv"), or_bool(String.eq(s, "ltc"), or_bool(String.eq(s, "bch"), or_bool(String.eq(s, "btc"), String.eq(s, "doge")))))

def brc175.att_seen(+h: Attestation, +acc: +List<Attestation>) -> Bool:
  match acc:
    case Nil{}:
      False{}
    case +x <> +rest:
      or_bool(attestation_eq(h, x), brc175.att_seen(h, rest))

def brc175.atts_unique_go(+xs: +List<Attestation>, +acc: +List<Attestation>, dup: Bool) -> Bool:
  match xs:
    case Nil{}:
      notb(dup)
    case +h <> +t:
      brc175.atts_unique_go(t, Con{h, acc}, or_bool(dup, brc175.att_seen(h, acc)))

# ==============================================================================
# BRC-175: attestation record (standalone decision)
# ==============================================================================

def brc175.str_in_any(+h: String, +t: +List<String>) -> Bool:
  match t:
    case Nil{}:
      False{}
    case +x <> +rest:
      or_bool(String.eq(h, x), brc175.str_in_any(h, rest))

def brc175.str_seen(+h: String, +t: +List<String>) -> Bool:
  match t:
    case Nil{}:
      False{}
    case +x <> +rest:
      or_bool(String.eq(h, x), brc175.str_seen(h, rest))

def brc175.subs_cross_go(+xs: +List<String>, +avoid: +List<String>, cross: Bool) -> Bool:
  # no submission txid may appear among the attestation txids
  match xs:
    case Nil{}:
      notb(cross)
    case +h <> +t:
      brc175.subs_cross_go(t, avoid, or_bool(cross, brc175.str_in_any(h, avoid)))

def brc175.subs_unique_go(+xs: +List<String>, dup: Bool) -> Bool:
  match xs:
    case Nil{}:
      notb(dup)
    case +h <> +t:
      brc175.subs_unique_go(t, or_bool(dup, brc175.str_seen(h, t)))

def decline_reason_ok(+s: String) -> Bool:
  # the documented decline reasons (section 4)
  +m = String.eq(s, "malformed")
  +a = String.eq(s, "offer")
  +b = String.eq(s, "own-offer")
  +c = String.eq(s, "out-of-bounds")
  +d = String.eq(s, "wrong-receive")
  +e = String.eq(s, "wrong-fee")
  +f = String.eq(s, "stale")
  +g = String.eq(s, "wrong-times")
  +h = String.eq(s, "wrong-key")
  +i = String.eq(s, "nothing-left")
  +j = String.eq(s, "sender")
  +k = String.eq(s, "offer-unknown")
  +l = String.eq(s, "offer-cancelled")
  +n = String.eq(s, "offer-filled")
  +o = String.eq(s, "insufficient")
  or_bool(m, or_bool(a, or_bool(b, or_bool(c, or_bool(d, or_bool(e, or_bool(f, or_bool(g, or_bool(h, or_bool(i, or_bool(j, or_bool(k, or_bool(l, or_bool(n, o))))))))))))))

def key_probe.go( +xs: +List<U32>, +acc: Nat, +parity_ok: Bool, +first: Bool) -> KeyProbe:
  match xs:
    case Nil{}:
      KeyProbe{acc, parity_ok}
    case +h <> +t:
      match first:
        case True{}:
          +pk = or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))
          key_probe.go(t, (acc + 1n : Nat), pk, False{})
        case False{}:
          key_probe.go(t, (acc + 1n : Nat), parity_ok, False{})

def compressed_key_bytes_ok( +bs: +List<U32>) -> Bool:
  compressed_key_probe(key_probe.go(bs, 0n, False{}, True{}))

def compressed_key_maybe_ok( m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{bs}:
      compressed_key_bytes_ok(bs)
    case None{}:
      False{}

def leg_ok(+s: String) -> Bool:
  or_bool(String.eq(s, "taker"), String.eq(s, "maker"))

def lower_hex_ok.go( +s: String, +ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = or_bool(code_in(c, 48, 57), code_in(c, 97, 102))
      lower_hex_ok.go(rest, andb(ok, pok))

def lower_hex_ok( +s: String) -> Bool:
  lower_hex_ok.go(s, True{})

def outcome_ok(+s: String) -> Bool:
  # BRC-256 section 7: swapped, refunded, declined, expired, missed
  or_bool(String.eq(s, "swapped"), or_bool(String.eq(s, "refunded"), or_bool(String.eq(s, "declined"), or_bool(String.eq(s, "expired"), String.eq(s, "missed")))))

def output_list_bounded2(+c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      andb(notb(over), U32.is_le(1, count))

def output_lt_go(+xs: +List<U32>, +prev: U32, ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> +t:
      output_lt_go(t, h, andb(ok, U32.is_lt(prev, h)))

def output_list_asc(+xs: +List<U32>) -> Bool:
  # strictly ascending; nonempty input expected
  match xs:
    case Nil{}:
      False{}
    case +h <> +t:
      output_lt_go(t, h, True{})

def over_check_ok(+c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      notb(over)

def per_swap_key_derivation_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def printable_no_ws_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = andb(code_in(c, 33, 126), notb(code_in(c, 0, 32)))
      printable_no_ws_ok.go(rest, andb(ok, pok))

def printable_no_ws_ok(+s: String) -> Bool:
  printable_no_ws_ok.go(s, True{})

def printable_text_ok.go(+s: String, ok: Bool) -> Bool:
  # display text: printable ASCII including space, no control characters
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = code_in(c, 32, 126)
      printable_text_ok.go(rest, andb(ok, pok))

def printable_text_ok(+s: String) -> Bool:
  printable_text_ok.go(s, True{})

def probe_over( +c: ProbeCount) -> Bool:
  match c:
    case ProbeCount{+count, over}:
      notb(over)

def reject( +e: OfflineSwapsError) -> String:
  offline_swaps_error_tag(e)

def brc175.attestation_pick(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadOutputs{})

def brc175.attestation_sig(sg: U32) -> String:
  match sg:
    case 0:
      reject(BadSignature{})
    case 1:
      "accepted"
    case 3:
      reject(ResourceLimitExceeded{})
    case _:
      reject(BadSignature{})

def brc175.bundle_note2(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadBundle{})

def brc175.out_entry_le(+le_ok: Bool, +entry: String) -> String:
  match le_ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadOutputs{})


def brc175.out_entry_have_prev(+le_ok: Bool, +have_prev: Bool, +entry: String) -> String:
  match have_prev:
    case True{}:
      brc175.out_entry_le(le_ok, entry)
    case False{}:
      brc175.out_entry_le(True{}, entry)


def brc175.out_entry_cmp(+canon_ok: Bool, +le_ok: Bool, +have_prev: Bool, +entry: String) -> String:
  match canon_ok:
    case False{}:
      reject(BadOutputs{})
    case True{}:
      brc175.out_entry_have_prev(le_ok, have_prev, entry)


def brc175.outputs_count_ok(+ok: Bool, +n: Nat, +entry: String) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(ResourceLimitExceeded{})

def brc175.outputs_done(+n: Nat, +entry: String) -> String:
  brc175.outputs_count_ok(nat_le(n, 64n), n, entry)

def brc175.outputs_entry_have_prev(+le_ok: Bool, +entry: String, +n: Nat) -> String:
  match le_ok:
    case True{}:
      brc175.outputs_done(n, entry)
    case False{}:
      reject(BadOutputs{})

def brc175.outputs_single2(+ok: Bool, +n: Nat, +entry: String) -> String:
  match ok:
    case True{}:
      brc175.outputs_done(n, entry)
    case False{}:
      reject(BadOutputs{})

def brc175.session_amount3(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessage{})

# ==============================================================================
# Host ports (typed Unavailable, never booleans)
# ==============================================================================

def brc175.session_amount2(+session_amount: String, +amount: String) -> String:
  match session_amount:
    case SNil{}:
      "accepted"
    case _:
      brc175.session_amount3(String.eq(amount, session_amount))

def brc175.session_amount(+amount: String, +session_amount: String) -> String:
  # an empty session amount means the payer chooses; otherwise they must match exactly
  brc175.session_amount2(session_amount, amount)

def brc175.session_prefix2(+ok: Bool, +amount: String, +session_amount: String) -> String:
  match ok:
    case True{}:
      brc175.session_amount(amount, session_amount)
    case False{}:
      reject(BadMessage{})

def brc175.session_prefix(+asset_id: String, +session_asset_id: String, +prefix: String, +suffix: String, +session_prefix: String, +session_suffix: String, +amount: String, +session_amount: String) -> String:
  brc175.session_prefix2(andb(String.eq(asset_id, session_asset_id), andb(String.eq(prefix, session_prefix), String.eq(suffix, session_suffix))), amount, session_amount)

def brc175.session_asset(+ok: Bool, +asset_id: String, +session_asset_id: String, +prefix: String, +suffix: String, +session_prefix: String, +session_suffix: String, +amount: String, +session_amount: String) -> String:
  match ok:
    case True{}:
      brc175.session_prefix(asset_id, session_asset_id, prefix, suffix, session_prefix, session_suffix, amount, session_amount)
    case False{}:
      reject(BadAssetId{})

def brc256.abort_result(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessage{})

def brc256.accept_result(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadKey{})

def brc256.decline_result(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessage{})

def brc256.funded_main2(+ok: Bool, +leg: String) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadOutpoint{})

def brc256.offer_messagebox3(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessage{})

def brc256.outcome_result(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadMessage{})

# --------------------------------------------------------------------------
# Offer cancel / fill report message construction (pure; signatures are ports)
# --------------------------------------------------------------------------

def brc256.secret_result(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadNonce{})

def brc256.take_pubs(+ok: Bool) -> String:
  match ok:
    case True{}:
      "accepted"
    case False{}:
      reject(BadKey{})

def brc256_outcome_decision(+outcome: String) -> String:
  brc256.outcome_result(outcome_ok(outcome))

def rev_list.go( +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      rev_list.go(t, Con{h, acc})

def list_reverse( +xs: +List<U32>) -> +List<U32>:
  rev_list.go(xs, Nil{})

def dec_add( +a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  list_reverse(dec_add.go(a, b, 0, Nil{}))

def dec_list_to_string( +xs: +List<U32>) -> String:
  # xs LSB-first digit list; canonicalizes (strips leading zeros)
  match xs:
    case Nil{}:
      "0"
    case _:
      dec_from_rev(list_reverse(dec_trim_keep(list_reverse(xs))))

def dec_add_str( +sa: String, +sb: String) -> String:
  dec_list_to_string(dec_add(dec_to_rev(sa), dec_to_rev(sb)))

def dec_inc( +s: String) -> String:
  dec_add_str(s, "1")

def dec_scale.finish( +xs: +List<U32>) -> +List<U32>:
  list_reverse(xs)

def dec_scale( +a: +List<U32>, +d: U32) -> +List<U32>:
  match a:
    case Nil{}:
      Nil{}
    case +h <> +t:
      +p = U32.mul(h, d)
      dec_scale.finish(dec_scale.go(t, d, carry_of.check(9n, U32.is_lt(p, 10), p, 0), Nil{}))

def dec_mul.go( +rb: +List<U32>, +ra: +List<U32>, +acc: +List<U32>, +shift: Nat) -> +List<U32>:
  match rb:
    case Nil{}:
      acc
    case +d <> +rt:
      dec_mul.go(rt, ra, dec_add(acc, dec_shift.go(shift, dec_scale(ra, d))), (shift + 1n : Nat))

def dec_mul.zero2( +ok_b: Bool, +ra: +List<U32>, +rb: +List<U32>) -> String:
  match ok_b:
    case True{}:
      "0"
    case False{}:
      dec_list_to_string(dec_mul.go(rb, ra, Nil{}, 0n))

def dec_mul.zero1( +ok_a: Bool, +a: String, +b: String) -> String:
  match ok_a:
    case True{}:
      "0"
    case False{}:
      dec_mul.zero2(String.eq(b, "0"), dec_to_rev(a), dec_to_rev(b))

def dec_mul( +a: String, +b: String) -> String:
  dec_mul.zero1(String.eq(a, "0"), a, b)

# ==============================================================================
# BRC-175: admission-attestation message and attestation record
# ==============================================================================

def dec_sub.go( +a: +List<U32>, +b: +List<U32>, first: Bool, +st: DecAbsResult, +acc: +List<U32>) -> +List<U32>:
  # each column resolves its OWN digit via dec_abs; a column carries the PREVIOUS
  # column's resolved digit forward only when `first` is False, so the seed state
  # never leaks a phantom digit into acc. s >= k is pre-checked by the caller;
  # a surviving borrow in the final column is unreachable and yields the prefix.
  match a:
    case Nil{}:
      match st:
        case DecAbsResult{_, digit}:
          list_reverse(Con{digit, acc})
    case +a0 <> +at:
      match b:
        case Nil{}:
          match first:
            case True{}:
              match st:
                case DecAbsResult{borrow, _}:
                  dec_sub.go(at, Nil{}, False{}, dec_abs(borrow, False{}, a0, 0), acc)
            case False{}:
              match st:
                case DecAbsResult{borrow, digit}:
                  dec_sub.go(at, Nil{}, False{}, dec_abs(borrow, False{}, a0, 0), Con{digit, acc})
        case +b0 <> +bt:
          match first:
            case True{}:
              match st:
                case DecAbsResult{borrow, _}:
                  dec_sub.go(at, bt, False{}, dec_abs(borrow, U32.is_lt(a0, b0), a0, b0), acc)
            case False{}:
              match st:
                case DecAbsResult{borrow, digit}:
                  dec_sub.go(at, bt, False{}, dec_abs(borrow, U32.is_lt(a0, b0), a0, b0), Con{digit, acc})

def dec_sub_small.cmp( +c: Cmp, +s: String, +k: String) -> DecSubResult:
  match c:
    case LT{}:
      DecSubResult{False{}, SNil{}}
    case EQ{}:
      DecSubResult{True{}, "0"}
    case GT{}:
      DecSubResult{True{}, dec_list_to_string(dec_sub.go(dec_to_rev(s), dec_to_rev(k), True{}, DecAbsResult{False{}, 0}, Nil{}))}

def script_evaluation_availability() -> OfflineSwapPortAvailability:
  OfflineSwapAvailable{}

def secret_extraction_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def settlement_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def sig_ok(+sg: U32) -> Bool:
  match sg:
    case 1:
      True{}
    case _:
      False{}

def sig_state.zero(+zero: Bool) -> U32:
  match zero:
    case True{}:
      2
    case False{}:
      1

def sig_state.count(+over: Bool, +count: U32) -> U32:
  match over:
    case True{}:
      3
    case False{}:
      sig_state.zero(U32.is_eq(count, 0))

def signature_probe_count(+c: ProbeCount) -> U32:
  match c:
    case ProbeCount{+count, over}:
      sig_state.count(over, count)

def str_count.go( +s: String, st: Step) -> ProbeCount:
  match s:
    case SNil{}:
      match st:
        case Step{remaining, count, over}:
          ProbeCount{count, over}
    case SCon{_, rest}:
      match st:
        case Step{remaining, count, over}:
          match remaining:
            case 0:
              str_count.go(rest, Step{0, count, True{}})
            case _:
              str_count.go(rest, Step{U32.sub(remaining, 1), U32.add(count, 1), over})

def str_drop(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      s
    case 1n+p:
      match s:
        case SCon{_, rest}:
          str_drop(p, rest)
        case SNil{}:
          SNil{}

def str_len_check_le( +limit: U32, +s: String) -> Bool:
  probe_over(str_count.go(s, Step{limit, 0, False{}}))

def note_ok(+note: String) -> Bool:
  # the note is display-only; bounded work bound; empty means absent
  or_bool(dec_is_zero_str(note), andb(str_len_check_le(4096, note), printable_text_ok(note)))

def brc175.bundle_note(+note: String) -> String:
  brc175.bundle_note2(note_ok(note))

def brc175.bundle_transaction2(+ok: Bool, +note: String) -> String:
  match ok:
    case True{}:
      brc175.bundle_note(note)
    case False{}:
      reject(BadBundle{})

def str_rev.go(+s: String, +acc: String) -> String:
  match s:
    case SNil{}:
      acc
    case SCon{+c, +rest}:
      str_rev.go(rest, SCon{c, acc})

def str_rev(+s: String) -> String:
  str_rev.go(s, SNil{})

def str_take(+n: Nat, +s: String) -> String:
  match n:
    case 0n:
      SNil{}
    case 1n+p:
      match s:
        case SCon{c, rest}:
          SCon{c, str_take(p, rest)}
        case SNil{}:
          SNil{}

def https_prefix_ok(+s: String) -> Bool:
  String.eq(str_take(8n, s), "https://")

def string_len_bytes.go( +s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes( +s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def dec_cmp.len2( +le_ab: Bool, +a: String, +b: String) -> Cmp:
  match le_ab:
    case True{}:
      dec_cmp.len3(nat_le(string_len_bytes(b), string_len_bytes(a)))
    case False{}:
      GT{}

def dec_cmp.len( +a: String, +b: String) -> Cmp:
  dec_cmp.len2(nat_le(string_len_bytes(a), string_len_bytes(b)), a, b)

def dec_cmp( +a: String, +b: String) -> Cmp:
  dec_cmp.main(dec_cmp.len(a, b), a, b)

def dec_le( +a: String, +b: String) -> Bool:
  dec_le.cmp(dec_cmp(a, b))

def brc256.created_not_future(+created_at: String, +now_ms: String) -> Bool:
  # createdAt <= now_ms + 300000
  dec_le(created_at, dec_add_str(now_ms, "300000"))

def brc256.taken_at_ok(+taken_at: String, +now_ms: String) -> Bool:
  # takenAt must be at most 5 minutes after the caller's clock
  dec_le(taken_at, dec_add_str(now_ms, "300000"))

def brc256.window_le_24h2(+delta: DecSubResult) -> Bool:
  match delta:
    case DecSubResult{ok, value}:
      dec_le(value, "86400000")

def dec_lt( +a: String, +b: String) -> Bool:
  dec_lt.cmp(dec_cmp(a, b))

def brc256.t_from4(+value: String, +taken_at: String) -> Bool:
  # t == floor(takenAt/1000) + offset  <=>  (t-offset)*1000 <= takenAt < (t-offset+1)*1000
  andb(dec_le(dec_mul(value, "1000"), taken_at), dec_lt(taken_at, dec_mul(dec_inc(value), "1000")))

def brc256.t_from3(+ok: Bool, +value: String, +taken_at: String) -> Bool:
  match ok:
    case True{}:
      brc256.t_from4(value, taken_at)
    case False{}:
      False{}

def brc256.t_from2(+delta: DecSubResult, +taken_at: String) -> Bool:
  match delta:
    case DecSubResult{ok, value}:
      brc256.t_from3(ok, value, taken_at)

def brc256_fee_amount_ok(+amount: String, +a: String) -> Bool:
  # floor(a * 50 / 10000); cross-multiplied to avoid division:
  #   amount * 10000 <= a * 50 < (amount + 1) * 10000
  andb(dec_le(dec_mul(amount, "10000"), dec_mul(a, "50")), dec_lt(dec_mul(a, "50"), dec_mul(dec_inc(amount), "10000")))

def brc256_fee_null_ok(+fee_amount: String, +a: String, +claim_cost: String) -> Bool:
  # there is no fee when the computed fee is less than 10 times the cost of one claim
  dec_lt(dec_mul(a, "50"), dec_mul(claim_cost, "100000"))

def brc256_receive_ok(+pay: String, +receive: String, +price_give: String, +price_get: String) -> Bool:
  # receive == floor(pay * price.give / price.get)  <=>
  #   receive * price.get <= pay * price.give < (receive + 1) * price.get
  andb(dec_le(dec_mul(receive, price_get), dec_mul(pay, price_give)), dec_lt(dec_mul(pay, price_give), dec_mul(dec_inc(receive), price_get)))

def dec_sub_small( +s: String, +k: String) -> DecSubResult:
  # s and k canonical decimal strings; result s - k (caller pre-checks s >= k)
  dec_sub_small.cmp(dec_cmp(s, k), s, k)

def brc256.t_from_ok(+t: String, +taken_at: String, +offset: String) -> Bool:
  brc256.t_from2(dec_sub_small(t, offset), taken_at)

def brc256.t1_from_taken_at_ok(+t1: String, +taken_at: String) -> Bool:
  # t1 == floor(takenAt/1000) + 259200 (72 hours)
  brc256.t_from_ok(t1, taken_at, "259200")

def brc256.t2_from_taken_at_ok(+t2: String, +taken_at: String) -> Bool:
  # t2 == floor(takenAt/1000) + 172800 (48 hours)
  brc256.t_from_ok(t2, taken_at, "172800")

def brc256.window_le_24h(+created_at: String, +expires_at: String) -> Bool:
  # expiresAt - createdAt <= 86400000; dec_sub_small saturates on underflow but the
  # earlier dec_le check already proved createdAt <= expiresAt
  brc256.window_le_24h2(dec_sub_small(expires_at, created_at))

def https_url_split(+s: String) -> Bool:
  +tail = str_drop(8n, s)
  https_url_ok.no_host(string_len_bytes(tail), find_slash(tail))

def str_at_least( +n: Nat, +s: String) -> Bool:
  nat_le(n, string_len_bytes(s))

def dec_canonical_ok( +s: String) -> Bool:
  andb(str_at_least(1n, s), andb(dec_digits_ok(s), dec_no_leading_zero(s)))

def brc175.out_entry_final(+entry: String, have_prev: Bool, +prev: String) -> String:
  brc175.out_entry_cmp(dec_canonical_ok(entry), dec_le(prev, entry), have_prev, entry)


def brc175.out_entry_check(+entry: String, have_prev: Bool, +prev: String) -> String:
  brc175.out_entry_final(entry, have_prev, prev)


def brc175.out_entry(+acc: String, have_prev: Bool, +prev: String) -> String:
  brc175.out_entry_check(str_rev(acc), have_prev, prev)


def brc175.outputs_single(+n: Nat, +entry: String) -> String:
  # no comma was ever seen: exactly one entry, which must be nonempty and canonical
  match entry:
    case SNil{}:
      reject(BadOutputs{})
    case _:
      brc175.outputs_single2(dec_canonical_ok(entry), n, entry)

def brc175.outputs_final(+ok: Bool, +n: Nat, +entry: String, +have_prev: Bool, +prev: String) -> String:
  match ok:
    case False{}:
      reject(BadOutputs{})
    case True{}:
      match have_prev:
        case True{}:
          brc175.outputs_entry_have_prev(andb(dec_canonical_ok(entry), dec_lt(prev, entry)), entry, n)
        case False{}:
          brc175.outputs_single(n, entry)

def brc175.outputs_walk(+s: String, +acc: String, +prev: String, have_prev: Bool, +count: Nat, ok: Bool) -> String:
  match s:
    case SNil{}:
      brc175.outputs_final(ok, count_up(count), str_rev(acc), have_prev, prev)
    case SCon{Chr{c}, rest}:
      match c:
        case 44:
          match rest:
            case SNil{}:
              reject(BadOutputs{})
            case _:
              match acc:
                case SNil{}:
                  reject(BadOutputs{})
                case _:
                  match prev:
                    case SNil{}:
                      brc175.outputs_walk(rest, SNil{}, str_rev(acc), True{}, count_up(count), andb(ok, dec_canonical_ok(str_rev(acc))))
                    case _:
                      brc175.outputs_walk(rest, SNil{}, str_rev(acc), True{}, count_up(count), andb(ok, andb(dec_canonical_ok(str_rev(acc)), dec_lt(prev, str_rev(acc)))))
        case _:
          brc175.outputs_walk(rest, SCon{Chr{c}, acc}, prev, have_prev, count, andb(ok, dec_digit_ok(c)))

def brc175_outputs_decision(+csv: String) -> String:
  brc175.outputs_walk(csv, SNil{}, "", False{}, 0n, True{})


def brc175.attestation_outputs(+outputs_csv: String) -> String:
  brc175.attestation_pick(String.eq(brc175_outputs_decision(outputs_csv), "accepted"))

def brc175.attestation_asset_ok(+ok: Bool, +outputs_csv: String) -> String:
  match ok:
    case True{}:
      brc175.attestation_outputs(outputs_csv)
    case False{}:
      reject(BadAssetId{})

def brc256.funded_main(+main: String, +leg: String) -> String:
  # the output index may be zero; it is a canonical U32 decimal
  brc256.funded_main2(andb(dec_canonical_ok(main), dec_le(main, "4294967295")), leg)

def brc256.funded_txid2(+ok: Bool, +swap_id_hex: String, +main: String, +leg: String) -> String:
  match ok:
    case True{}:
      brc256.funded_main(main, leg)
    case False{}:
      reject(BadOutpoint{})

def dec_positive_ok( +s: String) -> Bool:
  # canonical and nonzero
  dec_positive_go(dec_canonical_ok(s), s)

def brc256_fee_ok(+get: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +a: String) -> Bool:
  # a consistent fee: either both absent (exact computed fee below 10x claim cost),
  # or (leg, amount) exactly as section 8 prescribes, with the computed fee at or
  # above 10 times the cost of one claim on the fee leg's chain
  match fee_leg:
    case SNil{}:
      andb(dec_is_zero_str(fee_amount), brc256_fee_null_ok(fee_amount, a, claim_cost))
    case _:
      match fee_amount:
        case SNil{}:
          False{}
        case _:
          andb(brc256_fee_leg_ok(get, fee_leg), andb(notb(brc256_fee_null_ok(fee_amount, a, claim_cost)), andb(dec_positive_ok(fee_amount), brc256_fee_amount_ok(fee_amount, a))))

def str_at_least_ok(+s: String, n: Nat) -> Bool:
  nat_le(n, string_len_bytes(s))


def remittance_ok(+s: String) -> Bool:
  # BRC-207 remittance rules: nonempty, strict UTF-8 without whitespace
  andb(str_at_least_ok(s, 1n), andb(str_len_check_le(1024, s), printable_no_ws_ok(s)))

def str_at_most( +n: Nat, +s: String) -> Bool:
  nat_le(string_len_bytes(s), n)

def asset_id_ok(+s: String) -> Bool:
  # BRC-162 canonical: <64 lowercase hex>_<canonical decimal vout, no leading zeros>
  andb(str_at_least_ok(s, 66n), andb(str_at_most(75n, s), andb(lower_hex_ok(str_take(64n, s)), andb(dec_canonical_ok(str_drop(65n, s)), braced_u32_eq(s, 64n, 95)))))

def brc175.attestation_asset(+rest: String, +outputs_csv: String) -> String:
  brc175.attestation_asset_ok(asset_id_ok(rest), outputs_csv)

def brc175.attestation_prefix(+ok: Bool, +rest: String, +outputs_csv: String) -> String:
  match ok:
    case True{}:
      brc175.attestation_asset(rest, outputs_csv)
    case False{}:
      reject(BadTopic{})

def brc175.attestation_topic(+topic: String, +outputs_csv: String) -> String:
  brc175.attestation_prefix(String.eq(str_take(9n, topic), "tm_color_"), str_drop(9n, topic), outputs_csv)

def brc175.attestation_txid(+ok: Bool, +topic: String, +outputs_csv: String) -> String:
  match ok:
    case True{}:
      brc175.attestation_topic(topic, outputs_csv)
    case False{}:
      reject(BadOutpoint{})

def brc175_session_context_decision(+prefix: String, +suffix: String, +asset_id: String, +amount: String, +session_prefix: String, +session_suffix: String, +session_asset_id: String, +session_amount: String) -> String:
  brc175.session_asset(asset_id_ok(asset_id), asset_id, session_asset_id, prefix, suffix, session_prefix, session_suffix, amount, session_amount)

def identity_key_hex_ok( +s: String) -> Bool:
  andb(str_at_least(66n, s), andb(str_at_most(66n, s), andb(lower_hex_ok(s), compressed_key_maybe_ok(hex_decode(Bytes.from_hex(s))))))

def brc256.take_fee2(+ok: Bool, +taker_pub: String, +maker_pub: String) -> String:
  match ok:
    case True{}:
      brc256.take_pubs(andb(identity_key_hex_ok(taker_pub), identity_key_hex_ok(maker_pub)))
    case False{}:
      reject(BadFee{})

def brc256.take_fee_amount(+pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +taker_pub: String, +maker_pub: String) -> String:
  brc256.take_fee2(brc256_fee_ok(get, fee_leg, fee_amount, claim_cost, brc256.fee_a(get, pay, receive)), taker_pub, maker_pub)

def brc256.take_fee(+pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  brc256.take_fee_amount(pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, taker_pub, maker_pub)

def brc256.take_t2(+ok: Bool, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  match ok:
    case True{}:
      brc256.take_fee(pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)
    case False{}:
      reject(BadTimes{})

def brc256.take_t1(+ok: Bool, +t2: String, +taken_at: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  match ok:
    case True{}:
      brc256.take_t2(brc256.t2_from_taken_at_ok(t2, taken_at), pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)
    case False{}:
      reject(BadTimes{})

def brc256.take_taken2(+ok: Bool, +t1: String, +t2: String, +taken_at: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  match ok:
    case True{}:
      brc256.take_t1(brc256.t1_from_taken_at_ok(t1, taken_at), t2, taken_at, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)
    case False{}:
      reject(BadTimes{})

def brc256.take_taken(+taken_at: String, +now_ms: String, +t1: String, +t2: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  brc256.take_taken2(brc256.taken_at_ok(taken_at, now_ms), t1, t2, taken_at, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)

def brc256.take_hash2(+ok: Bool, +t1: String, +t2: String, +taken_at: String, +now_ms: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  match ok:
    case True{}:
      brc256.take_taken(taken_at, now_ms, t1, t2, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)
    case False{}:
      reject(BadNonce{})

def nonce_ok( +s: String) -> Bool:
  andb(str_at_least(64n, s), andb(str_at_most(64n, s), lower_hex_ok(s)))

def sha256_hex_ok( +s: String) -> Bool:
  andb(str_at_least(64n, s), andb(str_at_most(64n, s), lower_hex_ok(s)))

def brc256.take_hash(+hash_hex: String, +t1: String, +t2: String, +taken_at: String, +now_ms: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  brc256.take_hash2(sha256_hex_ok(hash_hex), t1, t2, taken_at, now_ms, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)

def brc256.take_nothing_left(+ok: Bool, +hash_hex: String, +t1: String, +t2: String, +taken_at: String, +now_ms: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +filled: String, +taker_pub: String, +maker_pub: String) -> String:
  # section 4 rule 7: the taker receives more than one claim on give costs,
  # otherwise the swap is a net loss to the taker and MUST be declined
  match ok:
    case True{}:
      brc256.take_hash2(sha256_hex_ok(hash_hex), t1, t2, taken_at, now_ms, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)
    case False{}:
      reject(NothingLeft{})

# ==============================================================================
# Exact decimal-string arithmetic core
#
# Amounts are canonical nonnegative decimal strings (base units). No unary Nat
# ever holds a magnitude; comparisons are by length-then-lexicographic;
# multiplication is schoolbook on LSB-first digit lists with a physical carry;
# the receive rule is verified by cross-multiplication, never by division:
#   receive == floor(pay * G / g)
#   <=>  receive*g <= pay*G < (receive+1)*g
#
# Discipline: every def only matches its own parameters and arm-bound vars;
# Bool/U32 decisions are computed in argument position and matched inside
# leaf defs; no mutual recursion anywhere.
# ==============================================================================

def brc256.take_receive2(+ok: Bool, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.take_nothing_left(dec_lt(claim_cost_give, receive), hash_hex, t1, t2, taken_at, now_ms, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, filled, taker_pub, maker_pub)
    case False{}:
      reject(BadReceive{})

def brc256.take_receive(+pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  brc256.take_receive2(brc256_receive_ok(pay, receive, price_give, price_get), pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)

def brc256.take_pay2(+ok: Bool, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.take_receive(pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)
    case False{}:
      reject(BadPrice{})

def brc256.take_pay(+pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  # pay >= minGet, and pay + filled <= maxGet (the offer's remaining room)
  brc256.take_pay2(andb(dec_positive_ok(pay), andb(dec_le(min_get, pay), dec_le(dec_add_str(pay, filled), max_get))), pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)

def brc256.take_taker2(+ok: Bool, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.take_pay(pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)
    case False{}:
      reject(BadKey{})

def brc256.take_taker(+taker: String, +maker: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  brc256.take_taker2(andb(identity_key_hex_ok(taker), andb(identity_key_hex_ok(maker), notb(String.eq(taker, maker)))), pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)

def brc256.take_swap_id2(+ok: Bool, +taker: String, +maker: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.take_taker(taker, maker, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)
    case False{}:
      reject(BadNonce{})

def swap_id_hex_ok( +s: String) -> Bool:
  andb(str_at_least(32n, s), andb(str_at_most(32n, s), lower_hex_ok(s)))


def brc256.take_swap_id(+swap_id_hex: String, +taker: String, +maker: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  brc256.take_swap_id2(swap_id_hex_ok(swap_id_hex), taker, maker, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)

def brc256.take_version(+ok: Bool, +swap_id_hex: String, +taker: String, +maker: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.take_swap_id(swap_id_hex, taker, maker, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)
    case False{}:
      reject(BadVersion{})

def brc256_abort_decision(+swap_id_hex: String, +reason: String) -> String:
  # the reason is display text sealed in the message; the spec constrains no
  # charset or length for it, so this boundary admits printable ASCII (bounded)
  brc256.abort_result(andb(swap_id_hex_ok(swap_id_hex), andb(str_len_check_le(1024, reason), printable_text_ok(reason))))

def brc256_accept_decision(+swap_id_hex: String, +maker_pub: String) -> String:
  brc256.accept_result(andb(swap_id_hex_ok(swap_id_hex), identity_key_hex_ok(maker_pub)))

def brc256_decline_decision(+swap_id_hex: String, +reason: String) -> String:
  brc256.decline_result(andb(swap_id_hex_ok(swap_id_hex), decline_reason_ok(reason)))

def brc256_secret_decision(+swap_id_hex: String, +secret_hex: String) -> String:
  # the swap id is 16 bytes (32 hex); the secret is the 32-byte preimage (64 hex)
  brc256.secret_result(andb(swap_id_hex_ok(swap_id_hex), nonce_ok(secret_hex)))

def brc256_take_decision(+v: String, +swap_id_hex: String, +taker: String, +maker: String, +pay: String, +receive: String, +fee_leg: String, +fee_amount: String, +claim_cost: String, +claim_cost_give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +filled: String, +taken_at: String, +t1: String, +t2: String, +hash_hex: String, +taker_pub: String, +maker_pub: String, +now_ms: String) -> String:
  # BRC-256 section 4: the agreed terms. pay within the offer's bounds; receive
  # exactly floor(pay * price.give / price.get) by exact cross-multiplication;
  # fee exactly section 8 (present iff the computed fee is at least 10 times the
  # cost of one claim); takenAt at most 5 minutes after the caller's clock;
  # t1/t2 exactly as derived. Signature verification and the makerPub derivation
  # (BRC-42, key ID = nonce) are ports.
  brc256.take_version(String.eq(v, "2"), swap_id_hex, taker, maker, pay, receive, fee_leg, fee_amount, claim_cost, claim_cost_give, get, price_give, price_get, min_get, max_get, filled, taken_at, t1, t2, hash_hex, taker_pub, maker_pub, now_ms)
def swap_secret_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def txid_ok( +s: String) -> Bool:
  andb(str_at_least(64n, s), andb(str_at_most(64n, s), lower_hex_ok(s)))

def brc175_attestation_message_decision(+topic: String, +txid: String, +outputs_csv: String) -> String:
  brc175.attestation_txid(txid_ok(txid), topic, outputs_csv)
def brc256.funded_txid(+swap_id_hex: String, +txid: String, +main: String, +leg: String) -> String:
  brc256.funded_txid2(txid_ok(txid), swap_id_hex, main, leg)

def brc256.funded_leg(+ok: Bool, +swap_id_hex: String, +txid: String, +main: String, +leg: String) -> String:
  match ok:
    case True{}:
      brc256.funded_txid(swap_id_hex, txid, main, leg)
    case False{}:
      reject(BadMessage{})

def brc256.funded_swap_id(+ok: Bool, +swap_id_hex: String, +leg: String, +txid: String, +main: String) -> String:
  match ok:
    case True{}:
      brc256.funded_leg(leg_ok(leg), swap_id_hex, txid, main, leg)
    case False{}:
      reject(BadNonce{})

def brc256_funded_decision(+swap_id_hex: String, +leg: String, +txid: String, +main: String) -> String:
  brc256.funded_swap_id(swap_id_hex_ok(swap_id_hex), swap_id_hex, leg, txid, main)

def submission_ok(+txid: String, +off_chain_values: String) -> Bool:
  # the off-chain values field may be empty for assets without ownership disclosure
  andb(txid_ok(txid), or_bool(dec_is_zero_str(off_chain_values), lower_hex_ok(off_chain_values)))

def brc175.subs_walk(+xs: +List<Submission>, +acc: +List<String>, ok_all: Bool) -> SubsWalk:
  match xs:
    case Nil{}:
      SubsWalk{ok_all, acc}
    case +h <> +t:
      match h:
        case Submission{+txid, +off_chain_values}:
          brc175.subs_walk(t, Con{txid, acc}, andb(ok_all, submission_ok(txid, off_chain_values)))

def u32_count.go( +xs: +List<U32>, st: Step) -> ProbeCount:
  match xs:
    case Nil{}:
      match st:
        case Step{remaining, count, over}:
          ProbeCount{count, over}
    case +h <> +t:
      match st:
        case Step{remaining, count, over}:
          match remaining:
            case 0:
              u32_count.go(t, Step{0, count, True{}})
            case _:
              u32_count.go(t, Step{U32.sub(remaining, 1), U32.add(count, 1), over})

def output_list_bounded(+xs: +List<U32>) -> Bool:
  # <= 64 outputs (caller work bound)
  output_list_bounded2(u32_count.go(xs, Step{64, 0, False{}}))

def output_list_ok(+xs: +List<U32>) -> Bool:
  andb(output_list_asc(xs), output_list_bounded(xs))

def sig_after_decode(+m: Maybe<&2, +List<U32>>) -> U32:
  match m:
    case Some{bs}:
      signature_probe_count(u32_count.go(bs, Step{1024, 0, False{}}))
    case None{}:
      2

def sig_state.check(+lower_ok: Bool, +s: String) -> U32:
  match lower_ok:
    case True{}:
      sig_after_decode(hex_decode(Bytes.from_hex(s)))
    case False{}:
      2

def signature_hex_state(+s: String) -> U32:
  # 0 = missing, 1 = ok, 2 = malformed, 3 = over the bound
  match s:
    case SNil{}:
      0
    case SCon{_, _}:
      sig_state.check(lower_hex_ok(s), s)

def brc175.attestation_pick2(+ok: Bool, +signature_hex: String) -> String:
  match ok:
    case True{}:
      brc175.attestation_sig(signature_hex_state(signature_hex))
    case False{}:
      reject(BadOutputs{})

def brc175.attestation_key2(+ok: Bool, +outputs_csv: String, +signature_hex: String) -> String:
  match ok:
    case True{}:
      brc175.attestation_pick2(String.eq(brc175_outputs_decision(outputs_csv), "accepted"), signature_hex)
    case False{}:
      reject(BadKey{})

def brc175.attestation_key(+bs: +List<U32>, +outputs_csv: String, +signature_hex: String) -> String:
  brc175.attestation_key2(compressed_key_bytes_ok(bs), outputs_csv, signature_hex)

def brc175.attestation_txid2(+ok: Bool, +outputs_csv: String, +signature_hex: String, +signer_key: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.attestation_key(signer_key, outputs_csv, signature_hex)
    case False{}:
      reject(BadOutpoint{})

def brc175_attestation_decision(+txid: String, +outputs_csv: String, +signature_hex: String, +signer_key: +List<U32>) -> String:
  # an attestation is: the txid admitted, the admitted outputs, the
  # DER-encoded signature over `1color-admit:v1:<topic>:<txid>:<outputs>`,
  # the signer identity key. Verification is a port.
  brc175.attestation_txid2(txid_ok(txid), outputs_csv, signature_hex, signer_key)

# ==============================================================================
# BRC-175: the bundle record assembly (structural rules; maps to decode_failed)
# ==============================================================================

def signature_bytes_ok(+s: String) -> Bool:
  # presence/width only; verification is a port
  sig_ok(signature_hex_state(s))

# ==============================================================================
# BRC-175: submissions/attestations cross-validation
# ==============================================================================

def brc175.att_valid(+a: Attestation) -> Bool:
  match a:
    case Attestation{+txid, +outputs, +signature_hex, +signer_key}:
      andb(txid_ok(txid), andb(output_list_ok(outputs), andb(signature_bytes_ok(signature_hex), compressed_key_bytes_ok(signer_key))))

def brc175.atts_walk(+xs: +List<Attestation>, +acc: +List<String>, ok_all: Bool) -> AttsWalk:
  match xs:
    case Nil{}:
      AttsWalk{ok_all, acc}
    case +h <> +t:
      match h:
        case Attestation{+txid, +outputs, +signature_hex, +signer_key}:
          brc175.atts_walk(t, Con{txid, acc}, andb(ok_all, brc175.att_valid(h)))

def transaction_ok(+bs: +List<U32>) -> Bool:
  # the Subject BEEF must be nonempty and bounded (work bound 16 MiB)
  andb(bytes_at_least(bs, 4), over_check_ok(u32_count.go(bs, Step{16777216, 0, False{}})))


# ==============================================================================
# BRC-256: cross-chain atomic swaps - offers (section 1)
# ==============================================================================

def brc175.bundle_transaction(+bs: +List<U32>, +note: String) -> String:
  brc175.bundle_transaction2(transaction_ok(bs), note)

def brc175.bundle_atts_report3(+ok: Bool, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_transaction(transaction, note)
    case False{}:
      reject(BadBundle{})

def brc175.bundle_atts_report2(+ok: Bool, +att_txids: +List<String>, +subs_txids: +List<String>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_atts_report3(brc175.subs_cross_go(subs_txids, att_txids, False{}), note, transaction)
    case False{}:
      reject(BadAttestation{})

def brc175.bundle_atts_report(+report: AttsWalk, +atts_ok: Bool, +subs_txids: +List<String>, +note: String, +transaction: +List<U32>) -> String:
  match report:
    case AttsWalk{ok, txids}:
      brc175.bundle_atts_report2(andb(ok, atts_ok), txids, subs_txids, note, transaction)

def brc175.bundle_atts(+subs_txids: +List<String>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  # several signers MAY attest one transaction; (txid, signerKey) pairs are unique
  brc175.bundle_atts_report(brc175.atts_walk(attestations, Nil{}, True{}), brc175.atts_unique_go(attestations, Nil{}, False{}), subs_txids, note, transaction)

def brc175.bundle_subs_report3(+ok: Bool, +txids: +List<String>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_atts(txids, attestations, note, transaction)
    case False{}:
      reject(BadSubmissions{})

def brc175.bundle_subs_report2(+ok: Bool, +txids: +List<String>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_subs_report3(brc175.subs_unique_go(txids, False{}), txids, attestations, note, transaction)
    case False{}:
      reject(BadSubmissions{})

def brc175.bundle_subs_report(+report: SubsWalk, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match report:
    case SubsWalk{ok, txids}:
      brc175.bundle_subs_report2(ok, txids, attestations, note, transaction)

def brc175.bundle_subs(+submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  brc175.bundle_subs_report(brc175.subs_walk(submissions, Nil{}, True{}), attestations, note, transaction)

def brc175.bundle_asset(+ok: Bool, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_subs(submissions, attestations, note, transaction)
    case False{}:
      reject(BadAssetId{})

def brc175.bundle_suffix(+ok: Bool, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_asset(asset_id_ok(asset_id), submissions, attestations, note, transaction)
    case False{}:
      reject(BadMessage{})

def brc175.bundle_prefix3(+ok: Bool, +derivation_suffix: String, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_suffix(remittance_ok(derivation_suffix), asset_id, submissions, attestations, note, transaction)
    case False{}:
      reject(BadMessage{})

def brc175.bundle_prefix2(+derivation_prefix: String, +derivation_suffix: String, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  brc175.bundle_prefix3(remittance_ok(derivation_prefix), derivation_suffix, asset_id, submissions, attestations, note, transaction)

def brc175.bundle_prefix(+ok: Bool, +derivation_prefix: String, +derivation_suffix: String, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match ok:
    case True{}:
      brc175.bundle_prefix2(derivation_prefix, derivation_suffix, asset_id, submissions, attestations, note, transaction)
    case False{}:
      reject(BadKey{})

def brc175.bundle_sender(+sender_key: +List<U32>, +derivation_prefix: String, +derivation_suffix: String, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  # outputIndex is a U32 at this typed-record boundary; nothing else is defined for it here
  brc175.bundle_prefix(compressed_key_bytes_ok(sender_key), derivation_prefix, derivation_suffix, asset_id, submissions, attestations, note, transaction)

def brc175.bundle_version(+version: U32, +sender_key: +List<U32>, +output_index: U32, +derivation_prefix: String, +derivation_suffix: String, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  match version:
    case 1:
      brc175.bundle_sender(sender_key, derivation_prefix, derivation_suffix, asset_id, submissions, attestations, note, transaction)
    case _:
      reject(BadVersion{})

def brc175_bundle_decision(+version: U32, +sender_key: +List<U32>, +output_index: U32, +derivation_prefix: String, +derivation_suffix: String, +asset_id: String, +submissions: +List<Submission>, +attestations: +List<Attestation>, +note: String, +transaction: +List<U32>) -> String:
  # Structural rules of the BRC-175 payment bundle as a typed record (the
  # CompactSize binary codec is a documented gap; see the ledger). A structural
  # violation maps to the bundle's decode_failed code. Verification of
  # attestation signatures and BEEF internals is a port.
  brc175.bundle_version(version, sender_key, output_index, derivation_prefix, derivation_suffix, asset_id, submissions, attestations, note, transaction)

# ==============================================================================
# BRC-256: cross-chain atomic swaps - the take / agreed terms (section 4, 8)
# ==============================================================================

def unspent_check_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

def url_char_ok(+c: U32) -> Bool:
  andb(notb(code_in(c, 0, 32)), notb(U32.is_eq(c, 127)))

def url_chars_ok.go(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{Chr{c}, rest}:
      +pok = url_char_ok(c)
      url_chars_ok.go(rest, andb(ok, pok))

def url_chars_ok(+s: String) -> Bool:
  url_chars_ok.go(s, True{})

def https_url_ok(+s: String) -> Bool:
  andb(https_prefix_ok(s), andb(str_len_check_le(2048, s), andb(url_chars_ok(s), https_url_split(s))))

def brc256.offer_messagebox2(+messagebox: String, +none_empty: Bool) -> String:
  match messagebox:
    case SNil{}:
      "accepted"
    case SCon{_, _}:
      brc256.offer_messagebox3(https_url_ok(messagebox))

def brc256.offer_messagebox(+messagebox: String) -> String:
  brc256.offer_messagebox2(messagebox, False{})

def brc256.offer_nonce2(+ok: Bool, +messagebox: String) -> String:
  match ok:
    case True{}:
      brc256.offer_messagebox(messagebox)
    case False{}:
      reject(BadNonce{})

def brc256.offer_nonce(+nonce: String, +messagebox: String) -> String:
  brc256.offer_nonce2(nonce_ok(nonce), messagebox)

def brc256.offer_now2(+ok: Bool, +nonce: String, +messagebox: String) -> String:
  match ok:
    case True{}:
      brc256.offer_nonce(nonce, messagebox)
    case False{}:
      reject(BadTimes{})

def brc256.offer_now(+created_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  # createdAt must not be more than 5 minutes after "now"
  brc256.offer_now2(brc256.created_not_future(created_at, now_ms), nonce, messagebox)

def brc256.offer_window2(+ok: Bool, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_now(created_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadTimes{})

def brc256.offer_window(+created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  # window length <= 86400000 ms (24 h); the time is before expiresAt (rule 2)
  brc256.offer_window2(andb(brc256.window_le_24h(created_at, expires_at), dec_lt(now_ms, expires_at)), created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_times4(+ok: Bool, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_window(created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadTimes{})

def brc256.offer_times3(+expires_at: String, +created_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  # expiresAt must be after createdAt and the window must fit in 24 h
  brc256.offer_times4(dec_le(created_at, expires_at), created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_times2(+ok: Bool, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_times3(expires_at, created_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadTimes{})

def brc256.offer_times(+created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  brc256.offer_times2(andb(dec_positive_ok(created_at), dec_positive_ok(expires_at)), created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_bounds2(+ok: Bool, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_times(created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadPrice{})

def brc256.offer_bounds(+min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  brc256.offer_bounds2(andb(dec_positive_ok(min_get), andb(dec_positive_ok(max_get), dec_le(min_get, max_get))), min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_price2(+ok: Bool, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_bounds(min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadPrice{})

def brc256.offer_price(+price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  brc256.offer_price2(andb(dec_positive_ok(price_give), dec_positive_ok(price_get)), price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_distinct2(+ok: Bool, +give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_price(price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadAsset{})

def brc256.offer_distinct(+give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  brc256.offer_distinct2(notb(String.eq(give, get)), give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_get2(+ok: Bool, +give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_distinct(give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadAsset{})

def brc256.offer_get(+give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  brc256.offer_get2(asset_known_ok(get), give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)

def brc256.offer_start(+ok: Bool, +give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_get(give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadAsset{})

def brc256.offer_give_start(+give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  brc256.offer_start(asset_known_ok(give), give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
def brc256.offer_maker(+ok: Bool, +give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_give_start(give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadKey{})

def brc256.offer_version(+ok: Bool, +maker: String, +give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  match ok:
    case True{}:
      brc256.offer_maker(identity_key_hex_ok(maker), give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)
    case False{}:
      reject(BadVersion{})

def brc256_offer_decision(+v: String, +maker: String, +give: String, +get: String, +price_give: String, +price_get: String, +min_get: String, +max_get: String, +created_at: String, +expires_at: String, +nonce: String, +messagebox: String, +now_ms: String) -> String:
  # BRC-256 section 1: offer record shape, exact times/bounds; the signature
  # verification (swap order protocol, [2, "swap order"], key ID = nonce) is a port.
  brc256.offer_version(String.eq(v, "1"), maker, give, get, price_give, price_get, min_get, max_get, created_at, expires_at, nonce, messagebox, now_ms)


# ==============================================================================
# BRC-256: messages (section 6) and outcomes (section 7)
# ==============================================================================

def vout_u32_ok(+s: String) -> Bool:
  dec_le(s, "4294967295")

def watchtower_availability() -> OfflineSwapPortAvailability:
  OfflineSwapUnavailable{}

# ==============================================================================
# Signature probe (presence/width only; verification is a port)
# ==============================================================================


# ==============================================================================
# Real BRC-175 / BRC-256 HTLC Preimages, ECDSA Signatures, Timelock & U64
# Conservation, and BEEF SPV Verification (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def swap_str_bytes(s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, rest}: Con{c, swap_str_bytes(rest)}

def verify_brc175_attestation_signature.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"BRC-175 admission attestation ECDSA signature invalid"}}

def verify_brc175_attestation_signature.gate(ok: Bool, +msg: String, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid BRC-175 attestation message, signature bytes, or signer key"}}
    case True{}: verify_brc175_attestation_signature.sig(Common.verify_der_ecdsa(Hash.sha256(swap_str_bytes(msg)), sig_der, signer_pub, False{}))

def verify_brc175_attestation_signature(+topic: String, +txid: String, +outputs_csv: String, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = String.eq(brc175_attestation_message_decision(topic, txid, outputs_csv), "accepted") && Common.bytes_ok(sig_der) && Common.sec_compressed_ok(signer_pub)
  +msg = String.concat(["1color-admit:v1:", topic, ":", txid, ":", outputs_csv])
  verify_brc175_attestation_signature.gate(ok, msg, sig_der, signer_pub)

def verify_brc175_bundle_beef.res(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Done{_}: Done{Unit{}}
    case Fail{_}: Fail{Common.Invalid{"BRC-175 bundle BEEF SPV verification failed"}}

def verify_brc175_bundle_beef.gate(ok: Bool, +beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"BRC-175 bundle BEEF byte domain invalid"}}
    case True{}: verify_brc175_bundle_beef.res(SpvPackage.verify_beef_spv(beef_bytes, view, policy))

def verify_brc175_bundle_beef(+beef_bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, Common.Diagnostic, Unit>:
  verify_brc175_bundle_beef.gate(Common.bytes_ok(beef_bytes), beef_bytes, view, policy)

def verify_brc256_htlc_preimage.check(ok: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{Common.Invalid{"BRC-256 HTLC preimage SHA-256 or HASH160 mismatch"}}

def verify_brc256_htlc_preimage.gate(ok: Bool, +preimage: +List<U32>, +expected_sha256: +List<U32>, +expected_hash160: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"BRC-256 HTLC preimage or hash commitment domain invalid"}}
    case True{}:
      verify_brc256_htlc_preimage.check(
        Common.bytes_eq(Hash.sha256(preimage), expected_sha256) &&
        Common.bytes_eq(Hash.hash160(preimage), expected_hash160))

def verify_brc256_htlc_preimage(+preimage: +List<U32>, +expected_sha256: +List<U32>, +expected_hash160: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Common.bytes_ok(preimage) && Common.hash32_ok(expected_sha256) && Common.hash20_ok(expected_hash160)
  verify_brc256_htlc_preimage.gate(ok, preimage, expected_sha256, expected_hash160)

def verify_brc256_signed_message.sig(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match r:
    case Fail{e}: Fail{e}
    case Done{True{}}: Done{Unit{}}
    case Done{False{}}: Fail{Common.Invalid{"BRC-256 swap message ECDSA signature invalid"}}

def verify_brc256_signed_message.gate(ok: Bool, +msg: String, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"invalid BRC-256 swap message, signature bytes, or signer key"}}
    case True{}: verify_brc256_signed_message.sig(Common.verify_der_ecdsa(Hash.sha256(swap_str_bytes(msg)), sig_der, signer_pub, False{}))

def verify_brc256_signed_message(+msg: String, +sig_der: +List<U32>, +signer_pub: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Common.bytes_ok(sig_der) && Common.sec_compressed_ok(signer_pub)
  verify_brc256_signed_message.gate(ok, msg, sig_der, signer_pub)

def verify_brc256_timelock_conservation.eq(ok: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{Common.Invalid{"BRC-256 pay + fee != total_locked"}}

def verify_brc256_timelock_conservation.sum(rsum: Result<&2, &2, Common.Diagnostic, U64.U64>, +total_locked: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match rsum:
    case Fail{e}: Fail{e}
    case Done{s}: verify_brc256_timelock_conservation.eq(Common.u64_eq(s, total_locked))

def verify_brc256_timelock_conservation.gate(ok: Bool, +pay: U64.U64, +fee: U64.U64, +total_locked: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"BRC-256 timelock ordering (500000000 <= t2 < t1) violated"}}
    case True{}: verify_brc256_timelock_conservation.sum(Common.u64_add_checked(pay, fee), total_locked)

def verify_brc256_timelock_conservation(+t1_maker: U32, +t2_taker: U32, +pay: U64.U64, +fee: U64.U64, +total_locked: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +ok = Bool.not(U32.is_lt(t2_taker, 500000000)) && U32.is_lt(t2_taker, t1_maker)
  verify_brc256_timelock_conservation.gate(ok, pay, fee, total_locked)
