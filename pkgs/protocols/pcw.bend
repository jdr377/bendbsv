import Base
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ./common.bend as Common

# ==============================================================================
# BRC-109 — PCW-1 Peer Cash Wallet operations selector, records and payloads
#           (bsv-plan-cat-pcw)
# References: ReferenceRepos/BRCs/wallet/0109.md (PCW-1)
#             §3 policy/invoice records, §14 message frames,
#             §10.8/10.9 receipt proof shapes, §11 log records
#             ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#
# WHAT THIS MODULE IS
#   * Closed typed operation selector for the five PCW-1 message families:
#     policy | invoice | note-meta | receipt | log-event (plus unknown).
#   * Record validators pinning the required fields and their shapes:
#     33-byte SEC1-compressed anchors, 32-byte hashes, U64 amounts >= 1,
#     vmin <= vmax, feerate floor >= 1, nonempty invoice fields.
#   * Typed error outcomes for every rejection.
#
# WHAT THIS MODULE IS NOT
#   * No cryptographic verification (ECDSA/ECDH): typed unavailable port.
#   * No transaction construction/broadcast; BRC-100 execution delegates to
#     the BRC-100 port: typed unavailable port.
#   * No canonical-JSON emission; records only.
#   * No timing/integer semantics of finality beyond field shape.
# ==============================================================================

# --------------------------------------------------------------------------
# Small helpers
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

def u64_lt.chk(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_ge.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case EQ{}:
      True{}
    case _:
      False{}

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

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

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
  match a:
    case 0n:
      match b:
        case 0n:
          acc
        case 1n+_:
          False{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          eq_nat.go(p, q, acc)

# ==============================================================================
# PCW-1 operations selector (§14 message frames)
# ==============================================================================

type PcwOperation is Data:
  PolicyOperation{}
  InvoiceOperation{}
  NoteMetaOperation{}
  ReceiptOperation{}
  LogEventOperation{}
  UnknownOperation{}

def pcw_op_str(+op: PcwOperation) -> String:
  match op:
    case PolicyOperation{}:
      "policy"
    case InvoiceOperation{}:
      "invoice"
    case NoteMetaOperation{}:
      "note-meta"
    case ReceiptOperation{}:
      "receipt"
    case LogEventOperation{}:
      "log-event"
    case UnknownOperation{}:
      "unknown"

def policy_bytes() -> +List<U32>:
  [112, 111, 108, 105, 99, 121]

def invoice_bytes() -> +List<U32>:
  [105, 110, 118, 111, 105, 99, 101]

def notemeta_bytes() -> +List<U32>:
  [110, 111, 116, 101, 45, 109, 101, 116, 97]

def receipt_bytes() -> +List<U32>:
  [114, 101, 99, 101, 105, 112, 116]

def logevent_bytes() -> +List<U32>:
  [108, 111, 103, 45, 101, 118, 101, 110, 116]

def parse_operation.pick5(is_logevent: Bool) -> PcwOperation:
  match is_logevent:
    case True{}:
      LogEventOperation{}
    case False{}:
      UnknownOperation{}

# --------------------------------------------------------------------------
# Payload records
# --------------------------------------------------------------------------

type PolicyRecord is Data:
  PolicyRecord{pk_anchor: +List<U32>, vmin: U64.U64, vmax: U64.U64, feerate_floor: U64.U64, expiry: +List<U32>, sig: +List<U32>}

type InvoiceRecord is Data:
  InvoiceRecord{invoice_number: +List<U32>, terms: +List<U32>, unit: +List<U32>, total: U64.U64, policy_hash: +List<U32>, expiry: Maybe<&2, +List<U32>>, sig: +List<U32>}

type NoteMetaRecord is Data:
  NoteMetaRecord{index: U32, addr_payload: +List<U32>, amount: U64.U64, invoice_hash: +List<U32>, txid: +List<U32>}

type ReceiptRecord is Data:
  ReceiptRecord{invoice_hash: +List<U32>, merkle_root: +List<U32>, leaves_count: U32, sig: Maybe<&2, +List<U32>>}

type LogEventRecord is Data:
  LogEventRecord{event_type: +List<U32>, note_id: +List<U32>, prev_hash: +List<U32>, timestamp: +List<U32>, sig: +List<U32>}

type PcwInput is Data:
  PcwInput{operation: +List<U32>, policy: Maybe<&2, PolicyRecord>, invoice: Maybe<&2, InvoiceRecord>, note_meta: Maybe<&2, NoteMetaRecord>, receipt: Maybe<&2, ReceiptRecord>, log_event: Maybe<&2, LogEventRecord>}

type PcwOutcome is Data:
  PcwDispatch{operation: PcwOperation}
  PcwMalformed{reason: String}
  PcwUnknownOperation{reason: String}

def pcw_outcome_str(+o: PcwOutcome) -> String:
  match o:
    case PcwDispatch{operation}:
      "op-dispatch:" ++ pcw_op_str(operation)
    case PcwMalformed{reason}:
      "error:" ++ reason
    case PcwUnknownOperation{reason}:
      "error:" ++ reason

def sec1_prefix(+h: U32) -> Bool:
  or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3))

def anchor_ok_go(+a: +List<U32>, len_ok: Bool, prefix_ok: Bool) -> Bool:
  andb(len_ok, prefix_ok)

def validate_policy.check3(+feerate_floor: U64.U64, +expiry: +List<U32>, +sig: +List<U32>, feerate_ok: Bool, expiry_okg: Bool, sig_okg: Bool) -> PcwOutcome:
  match feerate_ok:
    case False{}:
      PcwMalformed{"policy-bad-feerate"}
    case True{}:
      match expiry_okg:
        case False{}:
          PcwMalformed{"policy-bad-expiry"}
        case True{}:
          match sig_okg:
            case True{}:
              PcwDispatch{PolicyOperation{}}
            case False{}:
              PcwMalformed{"policy-bad-sig"}

def validate_totals(total_gte_1: Bool, hash32ok: Bool) -> PcwOutcome:
  match total_gte_1:
    case False{}:
      PcwMalformed{"invoice-bad-total"}
    case True{}:
      match hash32ok:
        case True{}:
          PcwDispatch{InvoiceOperation{}}
        case False{}:
          PcwMalformed{"invoice-bad-policy-hash"}

def validate_note_meta.check(index: U32, +addr_payload: +List<U32>, +amount: U64.U64, +invoice_hash: +List<U32>, +txid: +List<U32>, invoice_ok: Bool, txid_ok: Bool, amount_ok: Bool, addr_ok: Bool) -> PcwOutcome:
  match invoice_ok:
    case False{}:
      PcwMalformed{"note-meta-bad-invoice-hash"}
    case True{}:
      match txid_ok:
        case False{}:
          PcwMalformed{"note-meta-bad-txid"}
        case True{}:
          match amount_ok:
            case False{}:
              PcwMalformed{"note-meta-bad-amount"}
            case True{}:
              match addr_ok:
                case True{}:
                  PcwDispatch{NoteMetaOperation{}}
                case False{}:
                  PcwMalformed{"note-meta-bad-addr"}

def validate_receipt.check(+invoice_hash: +List<U32>, +merkle_root: +List<U32>, leaves_count: U32, invoice_ok: Bool, root_ok: Bool) -> PcwOutcome:
  match invoice_ok:
    case False{}:
      PcwMalformed{"receipt-bad-invoice-hash"}
    case True{}:
      match root_ok:
        case False{}:
          PcwMalformed{"receipt-bad-merkle-root"}
        case True{}:
          PcwDispatch{ReceiptOperation{}}

def validate_log_event.check(+event_type: +List<U32>, +note_id: +List<U32>, +prev_hash: +List<U32>, +timestamp: +List<U32>, +sig: +List<U32>, type_ok: Bool, note_ok: Bool, prev_ok: Bool, sig_okg: Bool) -> PcwOutcome:
  match type_ok:
    case False{}:
      PcwMalformed{"log-event-bad-type"}
    case True{}:
      match note_ok:
        case False{}:
          PcwMalformed{"log-event-bad-note-id"}
        case True{}:
          match prev_ok:
            case False{}:
              PcwMalformed{"log-event-bad-prev-hash"}
            case True{}:
              match sig_okg:
                case True{}:
                  PcwDispatch{LogEventOperation{}}
                case False{}:
                  PcwMalformed{"log-event-bad-sig"}

# ==============================================================================
# Top-level dispatch decision
# ==============================================================================

type PcwPortAvailability is Data:
  PcwPortUnavailable{}
  PcwPortAvailable{}

def pcw_execution_availability() -> PcwPortAvailability:
  PcwPortUnavailable{}

def signature_verify_availability() -> PcwPortAvailability:
  PcwPortAvailable{}

def pcw_port_str(+p: PcwPortAvailability) -> String:
  match p:
    case PcwPortUnavailable{}:
      "unavailable"
    case PcwPortAvailable{}:
      "available"

def u64_lt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def u64_ge(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_ge.chk(U64.cmp_u64(a, b))

def u64_two_gu(+a: U64.U64) -> Bool:
  u64_ge(a, U64.U64{1, 0})

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

def at_most_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def eq_len_at(+bs: +List<U32>, n: Nat) -> Bool:
  eq_nat.go(bytes_len(bs), n, True{})

def parse_operation.pick4(is_receipt: Bool, is_logevent: Bool) -> PcwOperation:
  match is_receipt:
    case True{}:
      ReceiptOperation{}
    case False{}:
      parse_operation.pick5(is_logevent)

def sec1_ok(+a: +List<U32>) -> Bool:
  match a:
    case Nil{}:
      False{}
    case +h <> _:
      sec1_prefix(h)

def sig_ok(+s: +List<U32>) -> Bool:
  at_least_n(1n, s)

def expiry_ok(+e: +List<U32>) -> Bool:
  at_least_n(1n, e)

def total_ok_and_hash_ok(+total: U64.U64, +policy_hash: +List<U32>) -> Bool:
  andb(u64_two_gu(total), eq_len_at(policy_hash, 32n))

def amount_one_ok(+a: U64.U64) -> Bool:
  u64_two_gu(a)

def hash32(+h: +List<U32>) -> Bool:
  eq_len_at(h, 32n)

def validate_policy.check2(+vmin: U64.U64, +vmax: U64.U64, +feerate_floor: U64.U64, +expiry: +List<U32>, +sig: +List<U32>, vmin_ok: Bool, vmax_ok: Bool) -> PcwOutcome:
  match vmin_ok:
    case False{}:
      PcwMalformed{"policy-bad-bounds"}
    case True{}:
      match vmax_ok:
        case False{}:
          PcwMalformed{"policy-bad-bounds"}
        case True{}:
          validate_policy.check3(feerate_floor, expiry, sig, u64_two_gu(feerate_floor), expiry_ok(expiry), sig_ok(sig))

def validate_invoice.check(+invoice_number: +List<U32>, +terms: +List<U32>, +unit: +List<U32>, +total: U64.U64, +policy_hash: +List<U32>, +expiry: Maybe<&2, +List<U32>>, +sig: +List<U32>, fields_ok: Bool, unit_ok: Bool, total_ok: Bool, sig_okg: Bool) -> PcwOutcome:
  match fields_ok:
    case False{}:
      PcwMalformed{"invoice-bad-number"}
    case True{}:
      match unit_ok:
        case False{}:
          PcwMalformed{"invoice-bad-unit"}
        case True{}:
          match total_ok:
            case False{}:
              validate_totals(u64_two_gu(total), eq_len_at(policy_hash, 32n))
            case True{}:
              match sig_okg:
                case True{}:
                  PcwDispatch{InvoiceOperation{}}
                case False{}:
                  PcwMalformed{"invoice-bad-sig"}

def validate_note_meta(+n: NoteMetaRecord) -> PcwOutcome:
  match n:
    case NoteMetaRecord{index, addr_payload, amount, invoice_hash, txid}:
      validate_note_meta.check(index, addr_payload, amount, invoice_hash, txid, hash32(invoice_hash), hash32(txid), u64_two_gu(amount), eq_len_at(addr_payload, 21n))

def validate_receipt(+r: ReceiptRecord) -> PcwOutcome:
  match r:
    case ReceiptRecord{invoice_hash, merkle_root, leaves_count, sig}:
      validate_receipt.check(invoice_hash, merkle_root, leaves_count, hash32(invoice_hash), hash32(merkle_root))

def validate_log_event(+l: LogEventRecord) -> PcwOutcome:
  match l:
    case LogEventRecord{event_type, note_id, prev_hash, timestamp, sig}:
      validate_log_event.check(event_type, note_id, prev_hash, timestamp, sig, at_least_n(1n, event_type), hash32(note_id), hash32(prev_hash), sig_ok(sig))

def dispatch_note_meta(note_meta: Maybe<&2, NoteMetaRecord>) -> PcwOutcome:
  match note_meta:
    case Some{r}:
      validate_note_meta(r)
    case None{}:
      PcwMalformed{"note-meta record required for note-meta operation"}

def dispatch_receipt(receipt: Maybe<&2, ReceiptRecord>) -> PcwOutcome:
  match receipt:
    case Some{r}:
      validate_receipt(r)
    case None{}:
      PcwMalformed{"receipt record required for receipt operation"}

def dispatch_log_event(log_event: Maybe<&2, LogEventRecord>) -> PcwOutcome:
  match log_event:
    case Some{r}:
      validate_log_event(r)
    case None{}:
      PcwMalformed{"log-event record required for log-event operation"}

# ==============================================================================
# Host ports (BRC-100 operation execution; signature verification)
# ==============================================================================

def parse_operation.pick3(is_notemeta: Bool, is_receipt: Bool, is_logevent: Bool) -> PcwOperation:
  match is_notemeta:
    case True{}:
      NoteMetaOperation{}
    case False{}:
      parse_operation.pick4(is_receipt, is_logevent)

def anchor_ok(+a: +List<U32>) -> Bool:
  anchor_ok_go(a, eq_len_at(a, 33n), sec1_ok(a))

def validate_policy.check(+pk_anchor: +List<U32>, +vmin: U64.U64, +vmax: U64.U64, +feerate_floor: U64.U64, +expiry: +List<U32>, +sig: +List<U32>, anchor_good: Bool) -> PcwOutcome:
  match anchor_good:
    case False{}:
      PcwMalformed{"policy-bad-anchor"}
    case True{}:
      validate_policy.check2(vmin, vmax, feerate_floor, expiry, sig, u64_two_gu(vmin), u64_ge(vmax, vmin))

def validate_invoice(+r: InvoiceRecord) -> PcwOutcome:
  match r:
    case InvoiceRecord{invoice_number, terms, unit, total, policy_hash, expiry, sig}:
      validate_invoice.check(invoice_number, terms, unit, total, policy_hash, expiry, sig, at_least_n(1n, invoice_number), at_least_n(1n, unit), total_ok_and_hash_ok(total, policy_hash), sig_ok(sig))

def dispatch_invoice(invoice: Maybe<&2, InvoiceRecord>) -> PcwOutcome:
  match invoice:
    case Some{r}:
      validate_invoice(r)
    case None{}:
      PcwMalformed{"invoice record required for invoice operation"}

def parse_operation.pick2(is_invoice: Bool, is_notemeta: Bool, is_receipt: Bool, is_logevent: Bool) -> PcwOperation:
  match is_invoice:
    case True{}:
      InvoiceOperation{}
    case False{}:
      parse_operation.pick3(is_notemeta, is_receipt, is_logevent)

def validate_policy(+p: PolicyRecord) -> PcwOutcome:
  match p:
    case PolicyRecord{pk_anchor, vmin, vmax, feerate_floor, expiry, sig}:
      validate_policy.check(pk_anchor, vmin, vmax, feerate_floor, expiry, sig, anchor_ok(pk_anchor))

def dispatch_policy(policy: Maybe<&2, PolicyRecord>) -> PcwOutcome:
  match policy:
    case Some{p}:
      validate_policy(p)
    case None{}:
      PcwMalformed{"policy record required for policy operation"}

def parse_operation.pick(+s: +List<U32>, is_policy: Bool, is_invoice: Bool, is_notemeta: Bool, is_receipt: Bool, is_logevent: Bool) -> PcwOperation:
  match is_policy:
    case True{}:
      PolicyOperation{}
    case False{}:
      parse_operation.pick2(is_invoice, is_notemeta, is_receipt, is_logevent)

def decide_pcw_dispatch(+op: PcwOperation, policy: Maybe<&2, PolicyRecord>, invoice: Maybe<&2, InvoiceRecord>, note_meta: Maybe<&2, NoteMetaRecord>, receipt: Maybe<&2, ReceiptRecord>, log_event: Maybe<&2, LogEventRecord>) -> PcwOutcome:
  match op:
    case PolicyOperation{}:
      dispatch_policy(policy)
    case InvoiceOperation{}:
      dispatch_invoice(invoice)
    case NoteMetaOperation{}:
      dispatch_note_meta(note_meta)
    case ReceiptOperation{}:
      dispatch_receipt(receipt)
    case LogEventOperation{}:
      dispatch_log_event(log_event)
    case UnknownOperation{}:
      PcwUnknownOperation{"unknown operation"}

def parse_operation(+s: +List<U32>) -> PcwOperation:
  parse_operation.pick(s, bytes_eq(s, policy_bytes()), bytes_eq(s, invoice_bytes()), bytes_eq(s, notemeta_bytes()), bytes_eq(s, receipt_bytes()), bytes_eq(s, logevent_bytes()))

def decide_pcw(+input: PcwInput) -> PcwOutcome:
  match input:
    case PcwInput{operation, policy, invoice, note_meta, receipt, log_event}:
      decide_pcw_dispatch(parse_operation(operation), policy, invoice, note_meta, receipt, log_event)

# ==============================================================================
# Real PCW ECDSA Record Signatures, HTLC Preimages, Sequence/Locktime Monotonicity,
# and Checked U64 Channel Balance Conservation (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def u32_le4(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]

def u64_le8(+v: U64.U64) -> +List<U32>:
  match v:
    case U64.U64{lo, hi}:
      List.append(&2, U32, u32_le4(lo), u32_le4(hi))

def policy_digest(+p: PolicyRecord) -> +List<U32>:
  match p:
    case PolicyRecord{pk_anchor, vmin, vmax, feerate_floor, expiry, _}:
      Hash.sha256(
        List.append(&2, U32, pk_anchor,
          List.append(&2, U32, u64_le8(vmin),
            List.append(&2, U32, u64_le8(vmax),
              List.append(&2, U32, u64_le8(feerate_floor), expiry)))))

def invoice_digest(+inv: InvoiceRecord) -> +List<U32>:
  match inv:
    case InvoiceRecord{num, terms, unit, total, policy_hash, _, _}:
      Hash.sha256(
        List.append(&2, U32, num,
          List.append(&2, U32, terms,
            List.append(&2, U32, unit,
              List.append(&2, U32, u64_le8(total), policy_hash)))))

def log_event_digest(+ev: LogEventRecord) -> +List<U32>:
  match ev:
    case LogEventRecord{et, nid, prev, ts, _}:
      Hash.sha256(
        List.append(&2, U32, et,
          List.append(&2, U32, nid,
            List.append(&2, U32, prev, ts))))

def outcome_is_dispatch(o: PcwOutcome) -> Bool:
  match o:
    case PcwDispatch{_}: True{}
    case _: False{}

def verify_pcw_ecdsa.go(r: Result<&2, &2, Common.Diagnostic, Bool>, +op: PcwOperation) -> PcwOutcome:
  match r:
    case Done{True{}}: PcwDispatch{op}
    case _: PcwMalformed{"ecdsa-signature-invalid"}

def verify_signed_policy.gate(ok: Bool, +dig: +List<U32>, +sig: +List<U32>, +pk: +List<U32>) -> PcwOutcome:
  match ok:
    case False{}: PcwMalformed{"policy-invalid-shape-or-key"}
    case True{}: verify_pcw_ecdsa.go(Common.verify_der_ecdsa(dig, sig, pk, False{}), PolicyOperation{})

def verify_signed_policy(+p: PolicyRecord) -> PcwOutcome:
  match p:
    case PolicyRecord{+pk, +vmin, +vmax, +ff, +exp, +sig}:
      +ok = outcome_is_dispatch(validate_policy(PolicyRecord{pk, vmin, vmax, ff, exp, sig})) && Common.sec_compressed_ok(pk) && Common.bytes_ok(exp) && Common.bytes_ok(sig)
      verify_signed_policy.gate(ok, policy_digest(PolicyRecord{pk, vmin, vmax, ff, exp, sig}), sig, pk)

def verify_signed_invoice.gate(ok: Bool, +dig: +List<U32>, +sig: +List<U32>, +pub: +List<U32>) -> PcwOutcome:
  match ok:
    case False{}: PcwMalformed{"invoice-invalid-shape-or-key"}
    case True{}: verify_pcw_ecdsa.go(Common.verify_der_ecdsa(dig, sig, pub, False{}), InvoiceOperation{})

def verify_signed_invoice(+inv: InvoiceRecord, +issuer_pub: +List<U32>) -> PcwOutcome:
  match inv:
    case InvoiceRecord{+num, +terms, +unit, +total, +ph, +exp, +sig}:
      +ok = outcome_is_dispatch(validate_invoice(InvoiceRecord{num, terms, unit, total, ph, exp, sig})) && Common.bytes_ok(num) && Common.bytes_ok(terms) && Common.bytes_ok(unit) && Common.hash32_ok(ph) && Common.bytes_ok(sig) && Common.sec_compressed_ok(issuer_pub)
      verify_signed_invoice.gate(ok, invoice_digest(InvoiceRecord{num, terms, unit, total, ph, exp, sig}), sig, issuer_pub)

def verify_signed_log_event.gate(ok: Bool, +dig: +List<U32>, +sig: +List<U32>, +pub: +List<U32>) -> PcwOutcome:
  match ok:
    case False{}: PcwMalformed{"log-event-invalid-shape-or-key"}
    case True{}: verify_pcw_ecdsa.go(Common.verify_der_ecdsa(dig, sig, pub, False{}), LogEventOperation{})

def verify_signed_log_event(+ev: LogEventRecord, +signer_pub: +List<U32>) -> PcwOutcome:
  match ev:
    case LogEventRecord{+et, +nid, +prev, +ts, +sig}:
      +ok = outcome_is_dispatch(validate_log_event(LogEventRecord{et, nid, prev, ts, sig})) && Common.bytes_ok(et) && Common.hash32_ok(nid) && Common.hash32_ok(prev) && Common.bytes_ok(ts) && Common.bytes_ok(sig) && Common.sec_compressed_ok(signer_pub)
      verify_signed_log_event.gate(ok, log_event_digest(LogEventRecord{et, nid, prev, ts, sig}), sig, signer_pub)

def channel_state_digest(+next_seq: U32, +next_locktime: U32, +bal_a: U64.U64, +bal_b: U64.U64, +htlc_hash32: +List<U32>) -> +List<U32>:
  Hash.sha256(
    List.append(&2, U32, u32_le4(next_seq),
      List.append(&2, U32, u32_le4(next_locktime),
        List.append(&2, U32, u64_le8(bal_a),
          List.append(&2, U32, u64_le8(bal_b), htlc_hash32)))))

def verify_channel_state_update.sigs(ra: Result<&2, &2, Common.Diagnostic, Bool>, rb: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ra rb:
    case Done{True{}} Done{True{}}: Done{Unit{}}
    case _ _: Fail{Common.Invalid{"channel counterparty ECDSA signature invalid"}}

def verify_channel_state_update.htlc(eq: Bool, +dig: +List<U32>, +pub_a: +List<U32>, +sig_a: +List<U32>, +pub_b: +List<U32>, +sig_b: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match eq:
    case False{}: Fail{Common.Invalid{"HTLC SHA-256 preimage mismatch"}}
    case True{}:
      verify_channel_state_update.sigs(
        Common.verify_der_ecdsa(dig, sig_a, pub_a, False{}),
        Common.verify_der_ecdsa(dig, sig_b, pub_b, False{}))

def verify_channel_state_update.bal_eq(eq: Bool, +htlc_hash32: +List<U32>, +htlc_preimage: +List<U32>, +dig: +List<U32>, +pub_a: +List<U32>, +sig_a: +List<U32>, +pub_b: +List<U32>, +sig_b: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match eq:
    case False{}: Fail{Common.Invalid{"channel balance conservation failed"}}
    case True{}:
      verify_channel_state_update.htlc(Common.bytes_eq(Hash.sha256(htlc_preimage), htlc_hash32), dig, pub_a, sig_a, pub_b, sig_b)

def verify_channel_state_update.sum(rsum: Result<&2, &2, Common.Diagnostic, U64.U64>, +total_cap: U64.U64, +htlc_hash32: +List<U32>, +htlc_preimage: +List<U32>, +dig: +List<U32>, +pub_a: +List<U32>, +sig_a: +List<U32>, +pub_b: +List<U32>, +sig_b: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match rsum:
    case Fail{e}: Fail{e}
    case Done{s}:
      verify_channel_state_update.bal_eq(Common.u64_eq(s, total_cap), htlc_hash32, htlc_preimage, dig, pub_a, sig_a, pub_b, sig_b)

def verify_channel_state_update.gate(ok: Bool, +next_seq: U32, +next_locktime: U32, +bal_a: U64.U64, +bal_b: U64.U64, +total_cap: U64.U64, +htlc_hash32: +List<U32>, +htlc_preimage: +List<U32>, +pub_a: +List<U32>, +sig_a: +List<U32>, +pub_b: +List<U32>, +sig_b: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case False{}: Fail{Common.Invalid{"channel monotonicity, byte domain, or key check failed"}}
    case True{}:
      +dig = channel_state_digest(next_seq, next_locktime, bal_a, bal_b, htlc_hash32)
      verify_channel_state_update.sum(Common.u64_add_checked(bal_a, bal_b), total_cap, htlc_hash32, htlc_preimage, dig, pub_a, sig_a, pub_b, sig_b)

def verify_channel_state_update(+prev_seq: U32, +next_seq: U32, +prev_locktime: U32, +next_locktime: U32,
    +bal_a: U64.U64, +bal_b: U64.U64, +total_cap: U64.U64,
    +htlc_hash32: +List<U32>, +htlc_preimage: +List<U32>,
    +pub_a: +List<U32>, +sig_a: +List<U32>, +pub_b: +List<U32>, +sig_b: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  +seq_mono = U32.is_lt(prev_seq, next_seq)
  +lt_mono = Bool.not(U32.is_lt(next_locktime, prev_locktime))
  +ok = seq_mono && lt_mono && Common.hash32_ok(htlc_hash32) && Common.bytes_ok(htlc_preimage) && Common.sec_compressed_ok(pub_a) && Common.sec_compressed_ok(pub_b) && Common.bytes_ok(sig_a) && Common.bytes_ok(sig_b)
  verify_channel_state_update.gate(ok, next_seq, next_locktime, bal_a, bal_b, total_cap, htlc_hash32, htlc_preimage, pub_a, sig_a, pub_b, sig_b)
