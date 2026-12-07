import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/pcw.bend as Pcw

# Contract-boundary runner for the PCW-1 suite (bsv-plan-cat-pcw).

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

# --- pinned bytes

def anchor_ok() -> +List<U32>:
  [2, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201]

def anchor_bad() -> +List<U32>:
  [4, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201, 201]

def expiry_str() -> +List<U32>:
  [50, 48, 50, 54, 45, 49, 50, 45, 51, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90]

def sig_ok() -> +List<U32>:
  [48, 100, 2]

def hash_32() -> +List<U32>:
  List.replicate(U32, 32n, 201)

def hash_16() -> +List<U32>:
  List.replicate(U32, 16n, 201)

def txid_33() -> +List<U32>:
  List.replicate(U32, 33n, 201)

def hash32_33() -> +List<U32>:
  List.replicate(U32, 33n, 201)

def addr_payload_ok() -> +List<U32>:
  List.replicate(U32, 21n, 0)

def prev_hash_17() -> +List<U32>:
  List.replicate(U32, 17n, 201)

def not_zero_pad() -> List<U32>:
  Nil{}

def policy_ok() -> Pcw.PolicyRecord:
  Pcw.PolicyRecord{anchor_ok(), U64.U64{10, 0}, U64.U64{1000, 0}, U64.U64{1, 0}, expiry_str(), sig_ok()}

def policy_vmin_zero() -> Pcw.PolicyRecord:
  Pcw.PolicyRecord{anchor_ok(), U64.U64{0, 0}, U64.U64{1000, 0}, U64.U64{1, 0}, expiry_str(), sig_ok()}

def policy_vmax_bad() -> Pcw.PolicyRecord:
  Pcw.PolicyRecord{anchor_ok(), U64.U64{1000, 0}, U64.U64{10, 0}, U64.U64{1, 0}, expiry_str(), sig_ok()}

def policy_feerate_zero() -> Pcw.PolicyRecord:
  Pcw.PolicyRecord{anchor_ok(), U64.U64{10, 0}, U64.U64{1000, 0}, U64.U64{0, 0}, expiry_str(), sig_ok()}

def policy_not_signed() -> Pcw.PolicyRecord:
  Pcw.PolicyRecord{anchor_ok(), U64.U64{10, 0}, U64.U64{1000, 0}, U64.U64{1, 0}, expiry_str(), Nil{}}

def invoice_ok() -> Pcw.InvoiceRecord:
  Pcw.InvoiceRecord{[49], [84, 101, 115, 116], [66, 84, 67], U64.U64{1420, 0}, hash_32(), None{}, sig_ok()}

def invoice_zero_total() -> Pcw.InvoiceRecord:
  Pcw.InvoiceRecord{[49], [84, 101, 115, 116], [66, 84, 67], U64.U64{0, 0}, hash_32(), None{}, sig_ok()}

def invoice_bad_hash() -> Pcw.InvoiceRecord:
  Pcw.InvoiceRecord{[49], [84, 101, 115, 116], [66, 84, 67], U64.U64{1420, 0}, hash_16(), None{}, sig_ok()}

def invoice_not_signed() -> Pcw.InvoiceRecord:
  Pcw.InvoiceRecord{[49], [84, 101, 115, 116], [66, 84, 67], U64.U64{1420, 0}, hash_32(), None{}, Nil{}}

def note_meta_ok() -> Pcw.NoteMetaRecord:
  Pcw.NoteMetaRecord{7, addr_payload_ok(), U64.U64{1420, 0}, hash_32(), hash_32()}

def note_meta_bad_hash() -> Pcw.NoteMetaRecord:
  Pcw.NoteMetaRecord{7, addr_payload_ok(), U64.U64{1420, 0}, hash_16(), hash_32()}

def note_meta_bad_amount() -> Pcw.NoteMetaRecord:
  Pcw.NoteMetaRecord{7, addr_payload_ok(), U64.U64{0, 0}, hash_32(), hash_32()}

def note_meta_bad_txid() -> Pcw.NoteMetaRecord:
  Pcw.NoteMetaRecord{7, addr_payload_ok(), U64.U64{1420, 0}, hash_32(), txid_33()}

def receipt_ok() -> Pcw.ReceiptRecord:
  Pcw.ReceiptRecord{hash_32(), hash_32(), 4, None{}}

def receipt_bad_root() -> Pcw.ReceiptRecord:
  Pcw.ReceiptRecord{hash_32(), hash_16(), 4, None{}}

def log_event_ok() -> Pcw.LogEventRecord:
  Pcw.LogEventRecord{[97, 99, 116, 105, 111, 110, 58, 115, 105, 103, 110, 101, 100], hash_32(), hash_32(), expiry_str(), sig_ok()}

def log_event_bad_prev() -> Pcw.LogEventRecord:
  Pcw.LogEventRecord{[97, 99, 116, 105, 111, 110, 58, 115, 105, 103, 110, 101, 100], hash_32(), prev_hash_17(), expiry_str(), sig_ok()}

def policy_op() -> +List<U32>:
  [112, 111, 108, 105, 99, 121]

def invoice_op() -> +List<U32>:
  [105, 110, 118, 111, 105, 99, 101]

def note_meta_op() -> +List<U32>:
  [110, 111, 116, 101, 45, 109, 101, 116, 97]

def receipt_op() -> +List<U32>:
  [114, 101, 99, 101, 105, 112, 116]

def log_event_op() -> +List<U32>:
  [108, 111, 103, 45, 101, 118, 101, 110, 116]

def unknown_op() -> +List<U32>:
  [97, 115, 115, 101, 116, 115]

def mk_input(+op: +List<U32>) -> Pcw.PcwInput:
  Pcw.PcwInput{op, None{}, None{}, None{}, None{}, None{}}

def with_policy(+p: Pcw.PolicyRecord) -> Pcw.PcwInput:
  Pcw.PcwInput{policy_op(), Some{p}, None{}, None{}, None{}, None{}}

def with_invoice(+r: Pcw.InvoiceRecord) -> Pcw.PcwInput:
  Pcw.PcwInput{invoice_op(), None{}, Some{r}, None{}, None{}, None{}}

def with_note_meta(+n: Pcw.NoteMetaRecord) -> Pcw.PcwInput:
  Pcw.PcwInput{note_meta_op(), None{}, None{}, Some{n}, None{}, None{}}

def with_receipt(+r: Pcw.ReceiptRecord) -> Pcw.PcwInput:
  Pcw.PcwInput{receipt_op(), None{}, None{}, None{}, Some{r}, None{}}

def with_log_event(+l: Pcw.LogEventRecord) -> Pcw.PcwInput:
  Pcw.PcwInput{log_event_op(), None{}, None{}, None{}, None{}, Some{l}}

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pick_verdict(+cap: String) -> String:
  match cap:
    case "pcw-policy-ok":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_policy(policy_ok())))
    case "pcw-policy-bad-anchor":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(Pcw.PcwInput{policy_op(), Some{Pcw.PolicyRecord{anchor_bad(), U64.U64{10, 0}, U64.U64{1000, 0}, U64.U64{1, 0}, expiry_str(), sig_ok()}}, None{}, None{}, None{}, None{}}))
    case "pcw-policy-vmin-zero":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_policy(policy_vmin_zero())))
    case "pcw-policy-vmax-lt-vmin":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_policy(policy_vmax_bad())))
    case "pcw-policy-bad-feerate":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_policy(policy_feerate_zero())))
    case "pcw-policy-bad-sig":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_policy(policy_not_signed())))
    case "pcw-invoice-ok":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_invoice(invoice_ok())))
    case "pcw-invoice-zero-total":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_invoice(invoice_zero_total())))
    case "pcw-invoice-policy-hash-short":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_invoice(invoice_bad_hash())))
    case "pcw-invoice-bad-sig":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_invoice(invoice_not_signed())))
    case "pcw-note-meta-ok":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_note_meta(note_meta_ok())))
    case "pcw-note-meta-bad-invoice-hash":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_note_meta(note_meta_bad_hash())))
    case "pcw-note-meta-bad-amount":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_note_meta(note_meta_bad_amount())))
    case "pcw-note-meta-bad-txid":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_note_meta(note_meta_bad_txid())))
    case "pcw-receipt-ok":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_receipt(receipt_ok())))
    case "pcw-receipt-bad-root":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_receipt(receipt_bad_root())))
    case "pcw-log-event-ok":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_log_event(log_event_ok())))
    case "pcw-log-event-bad-prev-hash":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(with_log_event(log_event_bad_prev())))
    case "pcw-unknown-operation":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(mk_input(unknown_op())))
    case "pcw-missing-policy-record":
      Pcw.pcw_outcome_str(Pcw.decide_pcw(mk_input(policy_op())))
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdict(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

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

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: pcw_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: pcw_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
