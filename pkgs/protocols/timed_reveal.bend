import Base
import ../crypto/aes_gcm.bend as AesGcm
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated
import common.bend as Common

# BRC-216 §§3–4, 6.1–10. Pure sealed-record, deadline and release admission.
# The caller supplies block, archive and authenticated holder provisioning data.
# See planning/requirements/timed-reveal.md for the adapter contract.
# --------------------------------------------------------------------------
# Boolean / Nat helpers
# --------------------------------------------------------------------------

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

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def list_len_go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      list_len_go(t, (n + 1n : Nat))

def list_len(+bs: +List<U32>) -> Nat:
  list_len_go(bs, 0n)

def list_cat(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def list_take_go(+xs: +List<U32>, n: Nat, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match n:
        case 0n:
          acc
        case 1n+p:
          list_take_go(t, p, list_cat(acc, [h]))

def list_take(n: Nat, +xs: +List<U32>) -> +List<U32>:
  list_take_go(xs, n, Nil{})

def list_drop_go(+xs: +List<U32>, n: Nat) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      match n:
        case 0n:
          Con{h, t}
        case 1n+p:
          list_drop_go(t, p)

def list_drop(n: Nat, +xs: +List<U32>) -> +List<U32>:
  list_drop_go(xs, n)

def list_slice(start: Nat, len_: Nat, +xs: +List<U32>) -> +List<U32>:
  list_take(len_, list_drop(start, xs))

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, list_len(bs))

# --------------------------------------------------------------------------
# U32 / U64 helpers (magnitudes stay in words, never unary Nat)
# --------------------------------------------------------------------------

def u64_of_u32(x: U32) -> U64.U64:
  U64.U64{x, 0}

def u64_lt.chk(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_lt(a: U64.U64, b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def u64_ge.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case EQ{}:
      True{}
    case _:
      False{}

def u64_ge(a: U64.U64, b: U64.U64) -> Bool:
  u64_ge.chk(U64.cmp_u64(a, b))

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

# The wrapped sum of `U64.add_with_flags`. Callers that use it after the
# schedule bound checks have products below 2^53, so no carry can occur.
def u64_sum(pair: (U64.U64 & Bool)) -> U64.U64:
  match pair:
    case (sum, _):
      sum

def u64_plus(+a: U64.U64, +b: U64.U64) -> U64.U64:
  u64_sum(U64.add_with_flags(a, b))

# `count * step`, by bounded repeated addition. `fuse`/`doc_vout` counts are
# small structural counts (<= 1000). The schedule checks below keep every
# product inside U64 with margin.
def u64_scale(n: Nat, +step: U64.U64, +acc: U64.U64) -> U64.U64:
  match n:
    case 0n:
      acc
    case 1n+p:
      u64_scale(p, step, u64_plus(acc, step))

# --------------------------------------------------------------------------
# Little-endian byte helpers (fixed-width fields; callers check total length)
# --------------------------------------------------------------------------

def byte_at_go(n: Nat, +bs: +List<U32>) -> U32:
  match n:
    case 0n:
      match bs:
        case Nil{}:
          0
        case +h <> _:
          h
    case 1n+p:
      match bs:
        case Nil{}:
          0
        case +_ <> t:
          byte_at_go(p, t)

def byte_at(n: Nat, +bs: +List<U32>) -> U32:
  byte_at_go(n, bs)

def u16_le_at(+n: Nat, +bs: +List<U32>) -> U32:
  U32.or(byte_at(n, bs), U32.shln(byte_at(Nat.add(n, 1n), bs), 8n))

def u32_le_at(+n: Nat, +bs: +List<U32>) -> U32:
  U32.or(
    U32.or(byte_at(n, bs), U32.shln(byte_at(Nat.add(n, 1n), bs), 8n)),
    U32.or(U32.shln(byte_at(Nat.add(n, 2n), bs), 16n),
           U32.shln(byte_at(Nat.add(n, 3n), bs), 24n)))

def u16_le_bytes(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255)]

def u32_le_bytes(+x: U32) -> +List<U32>:
  [U32.and(x, 255),
   U32.and(U32.shrn(x, 8n), 255),
   U32.and(U32.shrn(x, 16n), 255),
   U32.and(U32.shrn(x, 24n), 255)]

def zeros_go(n: Nat, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      zeros_go(p, Con{0, acc})

def zeros(n: Nat) -> +List<U32>:
  zeros_go(n, Nil{})

def all_zero_go(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(U32.is_eq(h, 0), all_zero_go(t))

def all_zero(+bs: +List<U32>) -> Bool:
  all_zero_go(bs)

def vouts_ok_go(+vs: +List<U32>) -> Bool:
  match vs:
    case Nil{}:
      True{}
    case +h <> t:
      andb(U32.is_lt(h, 65536), vouts_ok_go(t))

def pubkey_ok.go(nonempty: Bool, +bs: +List<U32>) -> Bool:
  match nonempty:
    case False{}:
      False{}
    case True{}:
      match bs:
        case Nil{}:
          False{}
        case +h <> _:
          or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def pubkey_ok(+bs: +List<U32>) -> Bool:
  pubkey_ok.go(at_least_n(1n, bs), bs)

# --------------------------------------------------------------------------
# Protocol constants (§1, §4, §6.1, §9)
# --------------------------------------------------------------------------

def confirm_depth() -> U64.U64:
  U64.U64{3, 0}

def tip_ahead() -> U64.U64:
  U64.U64{6, 0}

def height_ceiling() -> U64.U64:
  U64.U64{500000000, 0}

def pointer_plain_len() -> Nat:
  512n

def sealed_pointer_len() -> Nat:
  540n

def watch_spec_len() -> Nat:
  80n

def header_len() -> Nat:
  137n

def max_sig_len() -> Nat:
  72n

def max_doc_length() -> U32:
  1000028

def max_token_len() -> Nat:
  300n

def max_k() -> U32:
  1000

def max_doc_vouts() -> Nat:
  24n

# --------------------------------------------------------------------------
# Typed diagnostics
# --------------------------------------------------------------------------

def check(cond: Bool, +reason: String) -> Maybe<&2, Common.Diagnostic>:
  match cond:
    case True{}:
      None{}
    case False{}:
      Some{Common.Invalid{reason}}

def first_err_go(+xs: +List<Maybe<&2, Common.Diagnostic>>) -> Maybe<&2, Common.Diagnostic>:
  match xs:
    case Nil{}:
      None{}
    case +h <> t:
      match h:
        case Some{e}:
          Some{e}
        case None{}:
          first_err_go(t)

def first_err(+xs: +List<Maybe<&2, Common.Diagnostic>>) -> Maybe<&2, Common.Diagnostic>:
  first_err_go(xs)

# ==============================================================================
# §6.1 Schedule: k range, horizon and the owner-only creation clauses
# ==============================================================================

# §6.1: `first_cutoff + (k - 1) * interval + CONFIRM_DEPTH`.
# U64 value; k >= 1 is checked by the caller before subtraction.
def horizon_last_plus_depth(+first_cutoff: U32, +interval: U32, +k: U32) -> U64.U64:
  +km1 = U32.sub(k, 1)
  u64_plus(
    u64_plus(u64_of_u32(first_cutoff),
             u64_scale(U32.to_nat(km1), u64_of_u32(interval), u64_zero())),
    confirm_depth())

def horizon_ok.go(+first_cutoff: U32, +interval: U32, +k: U32, positive: Bool) -> Bool:
  match positive:
    case False{}:
      False{}
    case True{}:
      u64_lt(horizon_last_plus_depth(first_cutoff, interval, k), height_ceiling())

# §6.1: `1 <= k <= 1000` and the horizon.
def horizon_ok(+first_cutoff: U32, +interval: U32, +k: U32) -> Bool:
  horizon_ok.go(first_cutoff, interval, k, andb(U32.is_lt(0, k), U32.is_lt(k, U32.add(max_k(), 1))))

# §6.1: `1 <= k <= 1000` and the horizon.
def schedule_error(+first_cutoff: U32, +interval: U32, +k: U32) -> Maybe<&2, Common.Diagnostic>:
  first_err([
    check(U32.is_lt(0, k), "schedule-k"),
    check(U32.is_lt(k, U32.add(max_k(), 1)), "schedule-k"),
    check(horizon_ok(first_cutoff, interval, k), "schedule-horizon")
  ])

# §6.1 owner-only creation checks. These are NOT derivable from the sealed
# pointer; a reader cannot check them. The entry point exists so an owner
# build path can enforce them with the exact clauses.
def owner_arming_error(+m: Nat, +n: Nat, +window: U32, +interval: U32,
                       +grace: U32, +first_cutoff: U32) -> Maybe<&2, Common.Diagnostic>:
  first_err([
    check(le_nat(1n, m), "owner-m"),
    check(le_nat(m, n), "owner-m-n"),
    check(le_nat(n, 32n), "owner-n"),
    check(notb(U32.is_lt(window, 7)), "owner-window-min"),
    check(U32.is_lt(window, interval), "owner-window-interval"),
    check(U32.is_lt(grace, 65536), "owner-grace"),
    check(U32.is_lt(window, first_cutoff), "owner-first-cutoff")
  ])

# ==============================================================================
# §4.1 Sealed pointer: pure typed record and fixed 512-byte plaintext codec
# ==============================================================================

type PointerRecord is Data:
  PointerRecord{
    version: U32,
    doc_txid: +List<U32>,
    doc_vouts: +List<U32>,
    doc_length: U32,
    f_txid: +List<U32>,
    f_vout: U32,
    p: +List<U32>,
    k: U32,
    first_cutoff: U32,
    interval: U32,
    token: +List<U32>
  }

def validate_pointer.finish(+p: PointerRecord, +first_cutoff: U32, +interval: U32,
                            +k: U32, +err: Maybe<&2, Common.Diagnostic>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match err:
    case Some{e}:
      Fail{e}
    case None{}:
      Done{p}

def validate_pointer.sched(+p: PointerRecord, +first_cutoff: U32, +interval: U32,
                           +k: U32, +err: Maybe<&2, Common.Diagnostic>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match err:
    case Some{e}:
      Fail{e}
    case None{}:
      validate_pointer.finish(p, first_cutoff, interval, k, schedule_error(first_cutoff, interval, k))

def fixed_bytes(+bytes: +List<U32>, len: Nat) -> Bool:
  andb(Nat.is_eq(list_len(bytes), len), Validated.bytes_ok(bytes))

def byte_range(+bytes: +List<U32>, min: Nat, max: Nat) -> Bool:
  andb(Common.byte_length_in(min, max, bytes), Validated.bytes_ok(bytes))

def validate_pointer(+p: PointerRecord) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match p:
    case PointerRecord{+version, +doc_txid, +doc_vouts, +doc_length, +f_txid,
                       +f_vout, +p_pub, +k, +first_cutoff, +interval, +token}:
      validate_pointer.sched(
        PointerRecord{version, doc_txid, doc_vouts, doc_length, f_txid,
                      f_vout, p_pub, k, first_cutoff, interval, token},
        first_cutoff, interval, k,
        first_err([
          check(U32.is_eq(version, 2), "pointer-version"),
          check(fixed_bytes(doc_txid, 32n), "pointer-doc-txid"),
          check(le_nat(1n, list_len(doc_vouts)), "pointer-doc-vouts"),
          check(le_nat(list_len(doc_vouts), max_doc_vouts()), "pointer-doc-vouts"),
          check(vouts_ok_go(doc_vouts), "pointer-doc-vouts"),
          check(U32.is_lt(28, doc_length), "pointer-doc-length"),
          check(U32.is_lt(doc_length, U32.add(max_doc_length(), 1)), "pointer-doc-length"),
          check(fixed_bytes(f_txid, 32n), "pointer-f-txid"),
          check(fixed_bytes(p_pub, 33n), "pointer-pubkey"),
          check(pubkey_ok(p_pub), "pointer-pubkey"),
          check(byte_range(token, 0n, max_token_len()), "pointer-token-len")
        ]))

def doc_vouts_bytes_go(+vs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match vs:
    case Nil{}:
      acc
    case +h <> t:
      doc_vouts_bytes_go(t, list_cat(acc, u16_le_bytes(h)))

def doc_vouts_bytes(+vs: +List<U32>) -> +List<U32>:
  doc_vouts_bytes_go(vs, Nil{})

def pointer_body(+p: PointerRecord) -> +List<U32>:
  match p:
    case PointerRecord{+version, +doc_txid, +doc_vouts, +doc_length, +f_txid,
                       +f_vout, +p_pub, +k, +first_cutoff, +interval, +token}:
      +a = list_cat([version], doc_txid)
      +b = list_cat(a, [U32.from_nat(list_len(doc_vouts))])
      +c = list_cat(b, doc_vouts_bytes(doc_vouts))
      +d = list_cat(c, u32_le_bytes(doc_length))
      +e = list_cat(d, f_txid)
      +f = list_cat(e, u32_le_bytes(f_vout))
      +g = list_cat(f, p_pub)
      +h = list_cat(g, u16_le_bytes(k))
      +i = list_cat(h, u32_le_bytes(first_cutoff))
      +j = list_cat(i, u32_le_bytes(interval))
      +l = list_cat(j, u16_le_bytes(U32.from_nat(list_len(token))))
      list_cat(l, token)

def pointer_padding_used(+p: PointerRecord) -> Nat:
  match p:
    case PointerRecord{_, _, doc_vouts, _, _, _, _, _, _, _, token}:
      Nat.add(119n, Nat.add(Nat.mul(2n, list_len(doc_vouts)), list_len(token)))

def pointer_padding(+p: PointerRecord) -> +List<U32>:
  zeros(Nat.sub(pointer_plain_len(), pointer_padding_used(p)))

def encode_pointer_go(+r: Result<&2, &2, Common.Diagnostic, PointerRecord>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{valid}:
      Done{list_cat(pointer_body(valid), pointer_padding(valid))}
    case Fail{e}:
      Fail{e}

# §4.1: exact 512-byte pointer plaintext. Field order and widths are fixed.
def encode_pointer_plain(+p: PointerRecord) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  encode_pointer_go(validate_pointer(p))

def doc_vouts_list_go(n: Nat, +off: Nat, +bs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      doc_vouts_list_go(p, Nat.add(off, 2n), bs, list_cat(acc, [u16_le_at(off, bs)]))

def doc_vouts_list(n: U32, off: Nat, +bs: +List<U32>) -> +List<U32>:
  doc_vouts_list_go(U32.to_nat(n), off, bs, Nil{})

def pointer_padding_ok_go(+record: PointerRecord, ok: Bool) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match ok:
    case True{}:
      validate_pointer(record)
    case False{}:
      Fail{Common.Invalid{"pointer-padding"}}

def pointer_length_go(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"pointer-length"}}
    case True{}:
      +n_vouts = byte_at(33n, bs)
      +vouts_start: Nat = 34n
      +after_vouts = Nat.add(vouts_start, Nat.mul(2n, U32.to_nat(n_vouts)))
      +doc_length = u32_le_at(after_vouts, bs)
      +f_txid_start = Nat.add(after_vouts, 4n)
      +f_vout_start = Nat.add(f_txid_start, 32n)
      +p_start = Nat.add(f_vout_start, 4n)
      +k_start = Nat.add(p_start, 33n)
      +first_start = Nat.add(k_start, 2n)
      +interval_start = Nat.add(first_start, 4n)
      +token_len_start = Nat.add(interval_start, 4n)
      +token_start = Nat.add(token_len_start, 2n)
      +token_len = u16_le_at(token_len_start, bs)
      +token_end = Nat.add(token_start, U32.to_nat(token_len))
      +record: PointerRecord = PointerRecord{
        byte_at(0n, bs),
        list_slice(1n, 32n, bs),
        doc_vouts_list(n_vouts, 34n, bs),
        doc_length,
        list_slice(f_txid_start, 32n, bs),
        u32_le_at(f_vout_start, bs),
        list_slice(p_start, 33n, bs),
        u16_le_at(k_start, bs),
        u32_le_at(first_start, bs),
        u32_le_at(interval_start, bs),
        list_slice(token_start, U32.to_nat(token_len), bs)
      }
      pointer_padding_ok_go(record,
        all_zero(list_slice(token_end, Nat.sub(pointer_plain_len(), token_end), bs)))

def decode_pointer_plain(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  pointer_length_go(bs, fixed_bytes(bs, pointer_plain_len()))

# ==============================================================================
# §4.2 Watch spec: pure typed record and fixed 80-byte codec
# ==============================================================================

type WatchSpec is Data:
  WatchSpec{
    f_txid: +List<U32>,
    f_vout: U32,
    p: +List<U32>,
    k: U32,
    first_cutoff: U32,
    interval: U32
  }

def validate_watch_spec.finish(+w: WatchSpec, +first_cutoff: U32, +interval: U32,
                               +k: U32, +err: Maybe<&2, Common.Diagnostic>) -> Result<&2, &2, Common.Diagnostic, WatchSpec>:
  match err:
    case Some{e}:
      Fail{e}
    case None{}:
      Done{w}

def validate_watch_spec.sched(+w: WatchSpec, +first_cutoff: U32, +interval: U32,
                              +k: U32, +err: Maybe<&2, Common.Diagnostic>) -> Result<&2, &2, Common.Diagnostic, WatchSpec>:
  match err:
    case Some{e}:
      Fail{e}
    case None{}:
      validate_watch_spec.finish(w, first_cutoff, interval, k, schedule_error(first_cutoff, interval, k))

def validate_watch_spec(+w: WatchSpec) -> Result<&2, &2, Common.Diagnostic, WatchSpec>:
  match w:
    case WatchSpec{+f_txid, +f_vout, +p_pub, +k, +first_cutoff, +interval}:
      validate_watch_spec.sched(
        WatchSpec{f_txid, f_vout, p_pub, k, first_cutoff, interval},
        first_cutoff, interval, k,
        first_err([
          check(fixed_bytes(f_txid, 32n), "watch-f-txid"),
          check(fixed_bytes(p_pub, 33n), "watch-pubkey"),
          check(pubkey_ok(p_pub), "watch-pubkey")
        ]))

def encode_watch_spec_go(+r: Result<&2, &2, Common.Diagnostic, WatchSpec>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{valid}:
      match valid:
        case WatchSpec{+f_txid, +f_vout, +p_pub, +k, +first_cutoff, +interval}:
          Done{
            list_cat(
              list_cat(
                list_cat(
                  list_cat(
                    list_cat(
                      list_cat([2], f_txid),
                      u32_le_bytes(f_vout)),
                    p_pub),
                  u16_le_bytes(k)),
                u32_le_bytes(first_cutoff)),
              u32_le_bytes(interval))
          }
    case Fail{e}:
      Fail{e}

def encode_watch_spec(+w: WatchSpec) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  encode_watch_spec_go(validate_watch_spec(w))

def watch_len_ok(+bs: +List<U32>) -> Bool:
  andb(fixed_bytes(bs, watch_spec_len()),
       U32.is_eq(byte_at(0n, bs), 2))

def watch_len_go(+bs: +List<U32>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, WatchSpec>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"watch-spec"}}
    case True{}:
      validate_watch_spec(WatchSpec{
        list_slice(1n, 32n, bs),
        u32_le_at(33n, bs),
        list_slice(37n, 33n, bs),
        u16_le_at(70n, bs),
        u32_le_at(72n, bs),
        u32_le_at(76n, bs)
      })

def decode_watch_spec(+bs: +List<U32>) -> Result<&2, &2, Common.Diagnostic, WatchSpec>:
  watch_len_go(bs, watch_len_ok(bs))

# ==============================================================================
# §3 Sealed record: typed root / key_commitment / sealed-pointer boundary
# ==============================================================================

type SealedRecord is Data:
  SealedRecord{root: +List<U32>, key_commitment: +List<U32>, sealed_pointer: +List<U32>}

def valid_result(A: Data, item: A, e: Maybe<&2, Common.Diagnostic>) -> Result<&2, &2, Common.Diagnostic, A>:
  match e:
    case None{}:
      Done{item}
    case Some{err}:
      Fail{err}

def validate_sealed_record(+root: +List<U32>, +key_commitment: +List<U32>, +sealed_pointer: +List<U32>) -> Result<&2, &2, Common.Diagnostic, SealedRecord>:
  valid_result(SealedRecord, SealedRecord{root, key_commitment, sealed_pointer}, first_err([
    check(fixed_bytes(root, 32n), "sealed-root-len"),
    check(fixed_bytes(key_commitment, 32n), "sealed-commitment-len"),
    check(fixed_bytes(sealed_pointer, sealed_pointer_len()), "sealed-pointer-len")
  ]))
# Sections 3.3, 4.1 and 10. A reader supplies a reconstructed data key. The
# signed header and the share paths are checked at their own boundaries.
# Section 4.1 specifies widths but leaves the ordering of the three GCM
# components implicit. An adapter must identify a supported framing.
type PointerFraming is Data:
  NonceCiphertextTag{}
  UnknownPointerFraming{}

def pointer_plaintext(opened: Result<&2, &2, AesGcm.GcmError, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match opened:
    case Fail{_}:
      Fail{Common.Invalid{"pointer-authentication"}}
    case Done{bytes}:
      decode_pointer_plain(bytes)

def open_committed_pointer(matches: Bool, +wire: +List<U32>, +data_key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match matches:
    case False{}:
      Fail{Common.Invalid{"pointer-key-commitment"}}
    case True{}:
      +nonce = List.take(&2, U32, wire, 12n)
      +body = List.drop(&2, U32, wire, 12n)
      +ciphertext = List.take(&2, U32, body, 512n)
      +tag = List.drop(&2, U32, body, 512n)
      +key_domain: +List<U32> = [84, 75, 68, 77, 50, 47, 112, 111, 105, 110, 116, 101, 114] # TKDM2/pointer
      +aad = list_cat(key_domain, [45, 97, 100]) # TKDM2/pointer-ad
      +aes_key = Hash.sha256(list_cat(key_domain, data_key))
      pointer_plaintext(AesGcm.aes_gcm_decrypt(ciphertext, tag, nonce, aes_key, aad))

def open_pointer_record(checked: Result<&2, &2, Common.Diagnostic, SealedRecord>, +data_key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match checked:
    case Fail{err}:
      Fail{err}
    case Done{SealedRecord{root, expected, +wire}}:
      +domain: +List<U32> = [84, 75, 68, 77, 50, 47, 107, 101, 121] # TKDM2/key
      +actual = Hash.sha256(list_cat(domain, list_cat(root, list_cat(data_key, Hash.sha256(wire)))))
      open_committed_pointer(Common.bytes_eq(actual, expected), wire, data_key)

def open_pointer_key(valid: Bool, record: SealedRecord, data_key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match valid:
    case False{}:
      Fail{Common.Invalid{"pointer-data-key"}}
    case True{}:
      match record:
        case SealedRecord{root, commitment, wire}:
          open_pointer_record(validate_sealed_record(root, commitment, wire), data_key)

def open_sealed_pointer(framing: PointerFraming, record: SealedRecord, +data_key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, PointerRecord>:
  match framing:
    case UnknownPointerFraming{}:
      Fail{Common.Unsupported{"sealed-pointer-framing"}}
    case NonceCiphertextTag{}:
      open_pointer_key(fixed_bytes(data_key, 32n), record, data_key)

# ==============================================================================
# §1 / §7 Deadline schedule: cutoff(j) = first_cutoff + j * interval
# ==============================================================================

def cutoff_of.go(+first_cutoff: U32, +interval: U32, +j: U32, in_range: Bool) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match in_range:
    case False{}:
      Fail{Common.Invalid{"schedule-j"}}
    case True{}:
      Done{u64_plus(u64_of_u32(first_cutoff),
                    u64_scale(U32.to_nat(j), u64_of_u32(interval), u64_zero()))}

def cutoff_checked(e: Maybe<&2, Common.Diagnostic>, first: U32, interval: U32, +j: U32, k: U32) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match e:
    case Some{err}:
      Fail{err}
    case None{}:
      cutoff_of.go(first, interval, j, U32.is_lt(j, k))

def cutoff_of(+first_cutoff: U32, +interval: U32, j: U32, +k: U32) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  cutoff_checked(schedule_error(first_cutoff, interval, k), first_cutoff, interval, j, k)
def cutoff_from_pointer(+p: PointerRecord, +j: U32) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match p:
    case PointerRecord{_, _, _, _, _, _, _, +k, +first_cutoff, +interval, _}:
      cutoff_of(first_cutoff, interval, j, k)


# §7. The caller supplies the currently block-proven spend of the next fuse.
# The tip and block height refer to the same accepted chain (§1).
type Heartbeat is Data:
  Heartbeat{version: U32, sequence: U32, block_height: U32}

def depth_reached(+tip: U32, +block_height: U32) -> Bool:
  andb(U32.is_lt(block_height, tip), u64_ge(u64_of_u32(U32.sub(tip, block_height)), confirm_depth()))

def heartbeat_checked(+beat: Heartbeat, e: Maybe<&2, Common.Diagnostic>) -> Result<&2, &2, Common.Diagnostic, Heartbeat>:
  match e:
    case None{}:
      Done{beat}
    case Some{err}:
      Fail{err}

def heartbeat_at(r: Result<&2, &2, Common.Diagnostic, U64.U64>, +tip: U32, +beat: Heartbeat) -> Result<&2, &2, Common.Diagnostic, Heartbeat>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{cutoff}:
      match beat:
        case Heartbeat{+version, +sequence, +height}:
          heartbeat_checked(beat, first_err([
            check(U32.is_eq(version, 1), "heartbeat-version"),
            check(U32.is_eq(sequence, 4294967294), "heartbeat-sequence"),
            check(u64_lt(u64_of_u32(height), cutoff), "heartbeat-cutoff"),
            check(depth_reached(tip, height), "heartbeat-depth")
          ]))

def check_heartbeat(first: U32, interval: U32, k: U32, j: U32, tip: U32, beat: Heartbeat) -> Result<&2, &2, Common.Diagnostic, Heartbeat>:
  heartbeat_at(cutoff_of(first, interval, j, k), tip, beat)

# §8. An adapter verifies header PoW, transaction identity, active-chain
# inclusion and source independence, and resolves unservable listings.
# An unresolved observed spend blocks absence even at sufficient cursor depth.
type SpendObservation is Data:
  NoKnownSpend{}
  PendingSpend{}
  BlockProvenSpend{height: U32}

type ArchivalHistory is Data:
  ArchivalHistory{source: U32, covers_cutoff: Bool, complete_through: U32}

type FuseVerdict is Data:
  Spent{}
  Unspent{}
  Unknown{}

def eligible_history(+tip: U32, +floor_height: U64.U64, h: ArchivalHistory) -> Bool:
  match h:
    case ArchivalHistory{_, covers, +complete}:
      andb(covers, andb(u64_ge(u64_of_u32(complete), floor_height), notb(U32.is_lt(tip, complete))))

def history_source(found: Maybe<&2, U32>, source: U32, eligible: Bool) -> Maybe<&2, U32>:
  match found:
    case Some{id}:
      Some{id}
    case None{}:
      match eligible:
        case True{}:
          Some{source}
        case False{}:
          None{}

def prior_distinct(found: Maybe<&2, U32>, source: U32) -> Bool:
  match found:
    case Some{id}:
      notb(U32.is_eq(id, source))
    case None{}:
      False{}

def quorum_go(+tip: U32, +floor_height: U64.U64, +histories: +List<ArchivalHistory>, +first: Maybe<&2, U32>) -> Bool:
  match histories:
    case Nil{}:
      False{}
    case +h <> t:
      match h:
        case ArchivalHistory{+source, _, _}:
          +eligible = eligible_history(tip, floor_height, h)
          or_bool(andb(eligible, prior_distinct(first, source)),
            quorum_go(tip, floor_height, t, history_source(first, source, eligible)))

def independent_quorum(+tip: U32, +floor_height: U64.U64, +histories: +List<ArchivalHistory>) -> Bool:
  quorum_go(tip, floor_height, histories, None{})
def decide_fuse(ok: Bool, yes: FuseVerdict) -> FuseVerdict:
  match ok:
    case True{}:
      yes
    case False{}:
      Unknown{}

def fuse_at(r: Result<&2, &2, Common.Diagnostic, U64.U64>, +tip: U32, spend: SpendObservation, +histories: +List<ArchivalHistory>) -> FuseVerdict:
  match r:
    case Fail{_}:
      Unknown{}
    case Done{cutoff}:
      match spend:
        case PendingSpend{}:
          Unknown{}
        case BlockProvenSpend{height}:
          decide_fuse(depth_reached(tip, height), Spent{})
        case NoKnownSpend{}:
          +floor_height = u64_plus(cutoff, tip_ahead())
          decide_fuse(andb(u64_ge(u64_of_u32(tip), floor_height),
                           independent_quorum(tip, floor_height, histories)), Unspent{})

def judge_fuse(first: U32, interval: U32, k: U32, j: U32, tip: U32, spend: SpendObservation, +histories: +List<ArchivalHistory>) -> FuseVerdict:
  fuse_at(cutoff_of(first, interval, j, k), tip, spend, histories)

# §9 structural header codec. Admission verifies the signature under the arming key.
type ReleaseHeader is Data:
  ReleaseHeader{root: +List<U32>, key_commitment: +List<U32>, signature: +List<U32>}

def validate_header(+header: ReleaseHeader) -> Result<&2, &2, Common.Diagnostic, ReleaseHeader>:
  match header:
    case ReleaseHeader{root, commitment, sig}:
      valid_result(ReleaseHeader, header, first_err([
        check(fixed_bytes(root, 32n), "header-root"),
        check(fixed_bytes(commitment, 32n), "header-commitment"),
        check(byte_range(sig, 1n, 72n), "header-signature-length")
      ]))

def encode_header_checked(r: Result<&2, &2, Common.Diagnostic, ReleaseHeader>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{header}:
      match header:
        case ReleaseHeader{root, commitment, +signature}:
          +length = list_len(signature)
          Done{list_cat(root, list_cat(commitment, list_cat([U32.from_nat(length)],
            list_cat(signature, zeros(Nat.sub(max_sig_len(), length))))))}

def encode_header(+header: ReleaseHeader) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  encode_header_checked(validate_header(header))

def decode_header_padding(ok: Bool, sig_len: Nat, +bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, ReleaseHeader>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"header-padding-or-length"}}
    case True{}:
      validate_header(ReleaseHeader{list_slice(0n, 32n, bytes), list_slice(32n, 32n, bytes), list_slice(65n, sig_len, bytes)})

def decode_header_checked(+bytes: +List<U32>, ok: Bool) -> Result<&2, &2, Common.Diagnostic, ReleaseHeader>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"header-length-or-byte"}}
    case True{}:
      +sig_len = U32.to_nat(byte_at(64n, bytes))
      +pad_start = Nat.add(65n, sig_len)
      decode_header_padding(andb(le_nat(sig_len, max_sig_len()), all_zero(list_drop(pad_start, bytes))), sig_len, bytes)

def decode_header(+bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, ReleaseHeader>:
  decode_header_checked(bytes, fixed_bytes(bytes, header_len()))

# §§3.1–3.2, 9. The adapter establishes the arming's fuse master public key
# and remembers the hash of the exact sealed pointer provisioned to this holder.
type ArmingEvidence is Data:
  TrustedArming{p_pub: +List<U32>, sealed_pointer_hash: +List<U32>}
  ArmingRejected{}
  ArmingUnavailable{}

type RevealAdmission is Data:
  ReadyToPublish{}

type ReleaseClaims is Data:
  ReleaseClaims{arming: ArmingEvidence, index: U32, share: +List<U32>, path: +List<U32>}

def ordered_children(+child: +List<U32>, +sibling: +List<U32>, right: Bool) -> +List<U32>:
  match right:
    case False{}:
      list_cat(child, sibling)
    case True{}:
      list_cat(sibling, child)

def share_root(levels: Nat, +hash: +List<U32>, +index: U32, +path: +List<U32>) -> +List<U32>:
  match levels:
    case 0n:
      hash
    case 1n+remaining:
      +sibling = list_take(32n, path)
      +children = ordered_children(hash, sibling, U32.is_eq(U32.and(index, 1), 1))
      +parent = Hash.sha256(list_cat([84, 75, 68, 77, 50, 47, 110, 111, 100, 101], children)) # TKDM2/node
      share_root(remaining, parent, U32.shrn(index, 1n), list_drop(32n, path))

def share_path_valid.fold(ok: Bool, +root: +List<U32>, +index: U32, +share: +List<U32>, +path: +List<U32>) -> Bool:
  match ok:
    case False{}:
      False{}
    case True{}:
      +leaf = Hash.sha256(list_cat([84, 75, 68, 77, 50, 47, 108, 101, 97, 102], share)) # TKDM2/leaf
      U32.is_lt(0, byte_at(0n, share)) && Common.bytes_eq(share_root(5n, leaf, index, path), root)

def share_path_valid(+root: +List<U32>, +index: U32, +share: +List<U32>, +path: +List<U32>) -> Bool:
  share_path_valid.fold(U32.is_lt(index, 32) && fixed_bytes(share, 33n) && fixed_bytes(path, 160n), root, index, share, path)

def authorize_signature(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match r:
    case Fail{err}:
      Fail{err}
    case Done{False{}}:
      Fail{Common.UntrustedAnchor{"release-signature"}}
    case Done{True{}}:
      Done{ReadyToPublish{}}

def verify_release_signature.widths(ok: Bool, +root: +List<U32>, +commitment: +List<U32>, +sig: +List<U32>, +key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"release-header-width"}}
    case True{}:
      +domain: +List<U32> = [84, 75, 68, 77, 50, 47, 114, 101, 108, 97, 117, 116, 104] # TKDM2/relauth
      +digest = Hash.sha256(list_cat(domain, list_cat(root, commitment)))
      Common.verify_der_ecdsa(digest, sig, key, True{})

def verify_release_signature(+root: +List<U32>, +commitment: +List<U32>, +sig: +List<U32>, +key: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  verify_release_signature.widths(fixed_bytes(root, 32n) && fixed_bytes(commitment, 32n) && fixed_bytes(key, 33n) && pubkey_ok(key), root, commitment, sig, key)

def authorize_path(ok: Bool, +key: +List<U32>, +root: +List<U32>, +commitment: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"release-share-path"}}
    case True{}:
      authorize_signature(verify_release_signature(root, commitment, sig, key))

def authorize_provisioned(ok: Bool, +key: +List<U32>, +root: +List<U32>, +commitment: +List<U32>, +sig: +List<U32>, index: U32, share: +List<U32>, path: +List<U32>) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match ok:
    case False{}:
      Fail{Common.UntrustedAnchor{"release-provisioning"}}
    case True{}:
      authorize_path(share_path_valid(root, index, share, path), key, root, commitment, sig)

def authorize_bound(+root: +List<U32>, +commitment: +List<U32>, +sig: +List<U32>, +ciphertext: +List<U32>, claims: ReleaseClaims) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match claims:
    case ReleaseClaims{arming, +index, +share, +path}:
      match arming:
        case ArmingUnavailable{}:
          Fail{Common.MissingDependency{"release-arming"}}
        case ArmingRejected{}:
          Fail{Common.UntrustedAnchor{"release-arming"}}
        case TrustedArming{+p_pub, pointer_hash}:
          authorize_provisioned(fixed_bytes(p_pub, 33n) && pubkey_ok(p_pub) && Common.bytes_eq(Hash.sha256(ciphertext), pointer_hash),
                                p_pub, root, commitment, sig, index, share, path)

def authorize_matching_header(bound: Bool, root: +List<U32>, commitment: +List<U32>, sig: +List<U32>, ciphertext: +List<U32>, claims: ReleaseClaims) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match bound:
    case False{}:
      Fail{Common.UntrustedAnchor{"release-header-binding"}}
    case True{}:
      authorize_bound(root, commitment, sig, ciphertext, claims)

def authorize_header(r: Result<&2, &2, Common.Diagnostic, ReleaseHeader>, sealed: SealedRecord, claims: ReleaseClaims) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{ReleaseHeader{+root, +commitment, sig}}:
      match sealed:
        case SealedRecord{sealed_root, sealed_commitment, ciphertext}:
          authorize_matching_header(Common.bytes_eq(root, sealed_root) && Common.bytes_eq(commitment, sealed_commitment),
                                    root, commitment, sig, ciphertext, claims)

def authorize_sealed(r: Result<&2, &2, Common.Diagnostic, SealedRecord>, header: ReleaseHeader, claims: ReleaseClaims) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{sealed}:
      authorize_header(validate_header(header), sealed, claims)

def authorize_release(verdict: FuseVerdict, sealed: SealedRecord, header: ReleaseHeader, claims: ReleaseClaims) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  match verdict:
    case Spent{}:
      Fail{Common.Invalid{"fuse-spent"}}
    case Unknown{}:
      Fail{Common.UntrustedAnchor{"fuse-unknown"}}
    case Unspent{}:
      match sealed:
        case SealedRecord{root, commitment, ciphertext}:
          authorize_sealed(validate_sealed_record(root, commitment, ciphertext), header, claims)

def authorize_at(first: U32, interval: U32, k: U32, j: U32, tip: U32, spend: SpendObservation, +histories: +List<ArchivalHistory>, sealed: SealedRecord, header: ReleaseHeader, claims: ReleaseClaims) -> Result<&2, &2, Common.Diagnostic, RevealAdmission>:
  authorize_release(judge_fuse(first, interval, k, j, tip, spend, histories), sealed, header, claims)

type PublicationPort is Data:
  PublicationUnavailable{}

def publication_port(_admitted: RevealAdmission) -> PublicationPort:
  PublicationUnavailable{}
