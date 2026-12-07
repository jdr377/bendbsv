import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/offline_swaps.bend as Swaps

# Contract runner for bsv-plan-cat-offline-swaps fixtures.
#
# Batch line format: <id>|<capability>|<arg0>|<arg1>|...|value|<expected>
# Argument conventions (see fixtures/offline-swaps/generate_contract_fixtures.py):
#   * All String fields cross as hex of their UTF-8 bytes, decoded by hex_to_string.
#     Hex-typed String fields (txids, key ids, signatures, swap ids, nonces,
#     secrets) therefore also arrive as hex-of-string.
#   * Byte-list fields (compressed identity keys, transaction bytes) cross as raw
#     lowercase hex of the BYTES and are decoded by hex_to_bytes.
#   * List fields (submissions, attestations) cross as comma-separated entries;
#     empty text means the empty list. Each submission entry is "txid:offchain"
#     with offchain possibly empty (hex text). Each attestation entry is
#     "txid:outputs_hex:signature_hex:signer_key_hex" where outputs_hex is raw
#     hex of concatenated 4-byte big-endian U32 output indices and signer_key_hex
#     is raw hex of the 33 signer key bytes. Malformed entries decode to records
#     the validators reject; nothing is silently accepted.
#   * U32 fields (bundle version, bundle output index) cross as hex of their
#     ASCII decimal form, parsed by u32_parse_dec.

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{+c, +rest}:
      SCon{c, strip_lf(rest)}

def split_csv_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{44}, rest}:
      split_csv_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_csv_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_csv(+s: String) -> +List<String>:
  match s:
    case SNil{}:
      Nil{}
    case _:
      split_csv_go(s, SNil{}, Nil{})

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def split_colon_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{58}, rest}:
      split_colon_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{+c, +rest}:
      split_colon_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_colon(+s: String) -> +List<String>:
  match s:
    case SNil{}:
      Nil{}
    case _:
      split_colon_go(s, SNil{}, Nil{})

def bytes_to_string_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +h <> +t:
      bytes_to_string_go(t, acc ++ SCon{Chr{h}, SNil{}})

def bytes_to_string(+bs: +List<U32>) -> String:
  bytes_to_string_go(bs, SNil{})

def hex_to_string2(m: Maybe<&1, List<&1, U32>>) -> String:
  match m:
    case Some{bs}:
      bytes_to_string(Common.byte_list_copy(bs))
    case None{}:
      SNil{}

def hex_to_string(+s: String) -> String:
  hex_to_string2(Bytes.from_hex(s))

def hex_to_bytes2(m: Maybe<&1, List<&1, U32>>) -> +List<U32>:
  match m:
    case Some{bs}:
      Common.byte_list_copy(bs)
    case None{}:
      Nil{}

def hex_to_bytes(+s: String) -> +List<U32>:
  hex_to_bytes2(Bytes.from_hex(s))

def u32_parse_dec.go(+s: String, +acc: U32) -> U32:
  match s:
    case SNil{}:
      acc
    case SCon{Chr{c}, rest}:
      u32_parse_dec.go(rest, U32.add(U32.mul(acc, 10), U32.sub(c, 48)))

def u32_parse_dec(+s: String) -> U32:
  u32_parse_dec.go(s, 0)

def be4_u32(b0: U32, b1: U32, b2: U32, b3: U32) -> U32:
  U32.add(U32.add(U32.add(U32.mul(U32.mul(U32.mul(b0, 256), 256), 256),
                          U32.mul(U32.mul(b1, 256), 256)),
                  U32.mul(b2, 256)), b3)

def be4_full(+bs: +List<U32>, food: Nat) -> Bool:
  # true iff the byte count is a multiple of 4 (groups of 4 big-endian words)
  match bs:
    case Nil{}:
      match food:
        case 3n:
          True{}
        case _:
          False{}
    case +_ <> +t:
      match food:
        case 0n:
          be4_full(t, 3n)
        case 1n+p:
          be4_full(t, p)

def list_reverse_u32(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> +t:
      list_reverse_u32(t, Con{h, acc})

def be4_group4(+bs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      list_reverse_u32(acc, Nil{})
    case +b0 <> r1:
      match r1:
        case +b1 <> r2:
          match r2:
            case +b2 <> r3:
              match r3:
                case +b3 <> r4:
                  be4_group4(r4, Con{be4_u32(b0, b1, b2, b3), acc})
                case _:
                  Nil{}
              case _:
                Nil{}
            case _:
              Nil{}
          case _:
            Nil{}
        case _:
          Nil{}

def be4_words2(+bs: +List<U32>, full: Bool) -> +List<U32>:
  match full:
    case True{}:
      be4_group4(bs, Nil{})
    case False{}:
      Nil{}

def be4_words(+bs: +List<U32>) -> +List<U32>:
  # 4-byte big-endian words in wire order, restored to ascending order
  be4_words2(bs, be4_full(bs, 3n))

def parse_submission_entry2(+fields: +List<String>) -> Swaps.Submission:
  match fields:
    case +txid <> +rest:
      match rest:
        case +off <> Nil{}:
          Swaps.Submission{txid, off}
        case _:
          Swaps.Submission{txid, "!"}
    case _:
      Swaps.Submission{"!", "!"}

def parse_submission_entry(+entry: String) -> Swaps.Submission:
  parse_submission_entry2(split_colon(entry))

def parse_submissions_go(+fields: +List<String>, +acc: +List<Swaps.Submission>) -> +List<Swaps.Submission>:
  match fields:
    case Nil{}:
      acc
    case +e <> +rest:
      parse_submissions_go(rest, Con{parse_submission_entry(e), acc})

def parse_submissions_field(+s: String) -> +List<Swaps.Submission>:
  parse_submissions_go(split_csv(s), Nil{})

def parse_attestation_entry2(+fields: +List<String>) -> Swaps.Attestation:
  match fields:
    case +txid <> +r1:
      match r1:
        case +oh <> +r2:
          match r2:
            case +sig <> +r3:
              match r3:
                case +signer <> Nil{}:
                  Swaps.Attestation{txid, be4_words(hex_to_bytes(oh)), sig, hex_to_bytes(signer)}
                case _:
                  Swaps.Attestation{txid, Nil{}, sig, Nil{}}
              case _:
                Swaps.Attestation{txid, Nil{}, "!", Nil{}}
            case _:
              Swaps.Attestation{txid, Nil{}, "!", Nil{}}
          case _:
            Swaps.Attestation{txid, Nil{}, "!", Nil{}}
      case _:
        Swaps.Attestation{"!", Nil{}, "!", Nil{}}

def parse_attestation_entry(+entry: String) -> Swaps.Attestation:
  parse_attestation_entry2(split_colon(entry))

def parse_attestations_go(+fields: +List<String>, +acc: +List<Swaps.Attestation>) -> +List<Swaps.Attestation>:
  match fields:
    case Nil{}:
      acc
    case +e <> +rest:
      parse_attestations_go(rest, Con{parse_attestation_entry(e), acc})

def parse_attestations_field(+s: String) -> +List<Swaps.Attestation>:
  parse_attestations_go(split_csv(s), Nil{})

def nth(+r: +List<String>, i: Nat) -> String:
  match r:
    case Nil{}:
      SNil{}
    case +h <> +t:
      match i:
        case 0n:
          h
        case 1n+p:
          nth(t, p)

def tail_fields(n: Nat, +r: +List<String>) -> +List<String>:
  match n:
    case 0n:
      r
    case 1n+p:
      match r:
        case +_ <> +rest:
          tail_fields(p, rest)
        case _:
          Nil{}

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def simple1.pick(+okv: Bool, +okh: Bool, +got: String, +id: String, +evalue: String) -> (String & Bool):
  # "value": evalue crosses verbatim; "hexvalue": evalue is hex of the expected
  # bytes (used for expected strings that may not carry newlines through the
  # pipe-delimited framing; decoded here before comparison)
  match okv:
    case True{}:
      expect_value(id, got, evalue)
    case False{}:
      match okh:
        case True{}:
          expect_value(id, got, hex_to_string(evalue))
        case False{}:
          verdict_go(id, False{}, "unknown-kind")

def simple1(+id: String, +got: String, +r: +List<String>) -> (String & Bool):
  match r:
    case +ekind <> +r2:
      match r2:
        case +evalue <> Nil{}:
          simple1.pick(String.eq(ekind, "value"), String.eq(ekind, "hexvalue"), got, id, evalue)
        case _:
          verdict_go(id, False{}, "too-many-fields")
    case _:
      verdict_go(id, False{}, "missing-kind")
def rest_fields(+cap: String, +id: String, +r: +List<String>) -> (String & Bool):
  match cap:
    case "attestation-message":
      simple1(id, Swaps.brc175_attestation_message_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n)), hex_to_string(nth(r, 2n))), tail_fields(3n, r))
    case "attestation-record":
      simple1(id, Swaps.brc175_attestation_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n)), hex_to_string(nth(r, 2n)), hex_to_bytes(nth(r, 3n))), tail_fields(4n, r))
    case "outputs":
      simple1(id, Swaps.brc175_outputs_decision(hex_to_string(nth(r, 0n))), tail_fields(1n, r))
    case "bundle":
      simple1(id, Swaps.brc175_bundle_decision(u32_parse_dec(hex_to_string(nth(r, 0n))), hex_to_bytes(nth(r, 1n)), u32_parse_dec(hex_to_string(nth(r, 2n))), hex_to_string(nth(r, 3n)), hex_to_string(nth(r, 4n)), hex_to_string(nth(r, 5n)), parse_submissions_field(hex_to_string(nth(r, 6n))), parse_attestations_field(hex_to_string(nth(r, 7n))), hex_to_string(nth(r, 8n)), hex_to_bytes(nth(r, 9n))), tail_fields(10n, r))
    case "session-context":
      simple1(id, Swaps.brc175_session_context_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n)), hex_to_string(nth(r, 2n)), hex_to_string(nth(r, 3n)), hex_to_string(nth(r, 4n)), hex_to_string(nth(r, 5n)), hex_to_string(nth(r, 6n)), hex_to_string(nth(r, 7n))), tail_fields(8n, r))
    case "offer":
      simple1(id, Swaps.brc256_offer_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n)), hex_to_string(nth(r, 2n)), hex_to_string(nth(r, 3n)), hex_to_string(nth(r, 4n)), hex_to_string(nth(r, 5n)), hex_to_string(nth(r, 6n)), hex_to_string(nth(r, 7n)), hex_to_string(nth(r, 8n)), hex_to_string(nth(r, 9n)), hex_to_string(nth(r, 10n)), hex_to_string(nth(r, 11n)), hex_to_string(nth(r, 12n))), tail_fields(13n, r))
    case "take":
      simple1(id, Swaps.brc256_take_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n)), hex_to_string(nth(r, 2n)), hex_to_string(nth(r, 3n)), hex_to_string(nth(r, 4n)), hex_to_string(nth(r, 5n)), hex_to_string(nth(r, 6n)), hex_to_string(nth(r, 7n)), hex_to_string(nth(r, 8n)), hex_to_string(nth(r, 9n)), hex_to_string(nth(r, 10n)), hex_to_string(nth(r, 11n)), hex_to_string(nth(r, 12n)), hex_to_string(nth(r, 13n)), hex_to_string(nth(r, 14n)), hex_to_string(nth(r, 15n)), hex_to_string(nth(r, 16n)), hex_to_string(nth(r, 17n)), hex_to_string(nth(r, 18n)), hex_to_string(nth(r, 19n)), hex_to_string(nth(r, 20n)), hex_to_string(nth(r, 21n)), hex_to_string(nth(r, 22n))), tail_fields(23n, r))
    case "funded":
      simple1(id, Swaps.brc256_funded_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n)), hex_to_string(nth(r, 2n)), hex_to_string(nth(r, 3n))), tail_fields(4n, r))
    case "accept":
      simple1(id, Swaps.brc256_accept_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n))), tail_fields(2n, r))
    case "decline":
      simple1(id, Swaps.brc256_decline_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n))), tail_fields(2n, r))
    case "secret":
      simple1(id, Swaps.brc256_secret_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n))), tail_fields(2n, r))
    case "abort":
      simple1(id, Swaps.brc256_abort_decision(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n))), tail_fields(2n, r))
    case "outcome":
      simple1(id, Swaps.brc256_outcome_decision(hex_to_string(nth(r, 0n))), tail_fields(1n, r))
    case "cancel-message":
      simple1(id, Swaps.brc256_cancel_message(hex_to_string(nth(r, 0n))), tail_fields(1n, r))
    case "fill-report-message":
      simple1(id, Swaps.brc256_fill_report_message(hex_to_string(nth(r, 0n)), hex_to_string(nth(r, 1n))), tail_fields(2n, r))
    case _:
      verdict_go(id, False{}, "unknown-capability")

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          rest_fields(cap, id, rest)
        case _:
          verdict_go(id, False{}, "missing-capability")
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
      IO.bind(Unit, Unit, IO.print("usage: offline_swaps_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: offline_swaps_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
