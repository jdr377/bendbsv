import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/wallet/coin_random.bend as CR
import ../pkgs/wallet/coin_select_v1.bend as CSv1

# Contract-boundary runner for the coin-stream suite (bsv-plan-coin-stream).
# Fixture lines pipe-delimited: id|capability|value|<expected>

def txid_alpha() -> +List<U32>:
  [200, 225, 249, 233, 143, 75, 107, 181, 8, 52, 34, 206, 165, 66, 172, 57, 51, 239, 48, 141, 187, 13, 176, 197, 5, 94, 244, 106, 135, 175, 195, 96]

def txid_bravo() -> +List<U32>:
  [11, 75, 23, 173, 28, 4, 166, 149, 165, 250, 188, 167, 202, 223, 142, 27, 45, 43, 152, 10, 199, 161, 125, 147, 149, 79, 38, 11, 80, 200, 94, 244]

def txid_charlie() -> +List<U32>:
  [141, 11, 50, 41, 98, 244, 103, 79, 103, 97, 250, 249, 160, 247, 250, 190, 142, 118, 245, 87, 146, 251, 13, 24, 72, 18, 141, 213, 218, 59, 1, 148]

def txid_delta() -> +List<U32>:
  [143, 19, 45, 244, 206, 61, 197, 113, 188, 34, 140, 229, 122, 135, 188, 2, 225, 110, 10, 89, 22, 26, 225, 142, 26, 206, 182, 224, 170, 78, 173, 48]

def txid_echo() -> +List<U32>:
  [2, 9, 0, 151, 31, 29, 141, 225, 44, 200, 38, 190, 108, 221, 191, 197, 218, 164, 159, 95, 159, 77, 119, 112, 96, 128, 8, 167, 181, 201, 22, 185]

def txid_foxtrot() -> +List<U32>:
  [100, 5, 151, 188, 64, 203, 202, 155, 48, 20, 217, 225, 24, 64, 112, 199, 57, 121, 203, 80, 237, 119, 109, 160, 26, 63, 14, 209, 47, 211, 213, 76]

def key_k1() -> +List<U32>:
  [75, 49]

def key_k2() -> +List<U32>:
  [75, 50]

def key_k3() -> +List<U32>:
  [75, 51]

def key_k4() -> +List<U32>:
  [75, 52]

def cand(+txid: +List<U32>, vout: U32, sats: U32, +key: +List<U32>) -> CSv1.Candidate:
  CSv1.Cand{txid, vout, U64.U64{sats, 0}, key}

def cand_alpha() -> CSv1.Candidate:
  cand(txid_alpha(), 0, 3000, key_k1())

def cand_bravo() -> CSv1.Candidate:
  cand(txid_bravo(), 1, 1500, key_k1())

def cand_charlie() -> CSv1.Candidate:
  cand(txid_charlie(), 0, 5200, key_k2())

def cand_delta() -> CSv1.Candidate:
  cand(txid_delta(), 2, 2100, key_k3())

def cand_echo() -> CSv1.Candidate:
  cand(txid_echo(), 0, 2400, key_k3())

def cand_foxtrot() -> CSv1.Candidate:
  cand(txid_foxtrot(), 7, 7000, key_k4())

def six_spec() -> +List<CSv1.Candidate>:
  Con{cand_alpha(), Con{cand_bravo(), Con{cand_charlie(), Con{cand_delta(), Con{cand_echo(), Con{cand_foxtrot(), Nil{}}}}}}}

def six_reversed() -> +List<CSv1.Candidate>:
  Con{cand_foxtrot(), Con{cand_echo(), Con{cand_delta(), Con{cand_charlie(), Con{cand_bravo(), Con{cand_alpha(), Nil{}}}}}}}

def six_shifted() -> +List<CSv1.Candidate>:
  Con{cand_foxtrot(), Con{cand_charlie(), Con{cand_alpha(), Con{cand_delta(), Con{cand_bravo(), Con{cand_echo(), Nil{}}}}}}}

# SHA-256("deterministic coin selection test vector: wallet secret")
def pub_secret() -> +List<U32>:
  [133, 252, 49, 21, 225, 226, 228, 74, 215, 126, 5, 139, 250, 81, 203, 233, 149, 96, 220, 253, 130, 252, 215, 102, 54, 158, 19, 104, 57, 159, 249, 33]

# SHA-256("deterministic coin selection test vector: second wallet secret")
def second_secret() -> +List<U32>:
  [122, 184, 222, 99, 133, 25, 100, 34, 11, 0, 165, 81, 224, 40, 66, 83, 57, 176, 143, 64, 155, 83, 162, 210, 184, 105, 36, 158, 50, 147, 124, 106]

def hex_digit_pick(+d: Nat, b: Bool) -> Char:
  match b:
    case True{}:
      Chr{U32.from_nat(Nat.add(48n, d))}
    case False{}:
      Chr{U32.from_nat(Nat.add(87n, d))}

def hex_digit_fn(+d: Nat) -> Char:
  hex_digit_pick(d, Nat.is_lt(d, 10n))

def hex_digit_nat(+x: U32) -> Char:
  hex_digit_fn(Nat.mod(U32.to_nat(x), 16n))

def nibble_digit_lower(+b: U32, hi: Bool) -> Char:
  match hi:
    case True{}:
      hex_digit_nat(U32.shrn(b, 4n))
    case False{}:
      hex_digit_nat(b)

def byte_hex_fn(+b: U32) -> String:
  SCon{nibble_digit_lower(b, True{}), SCon{nibble_digit_lower(b, False{}), SNil{}}}

def hex2(+xs: +List<U32>) -> String:
  match xs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      byte_hex_fn(h) ++ hex2(t)

def u32_byte(+v: U32, shift: Nat) -> U32:
  U32.and(U32.shrn(v, shift), 255)

def u32_bytes_le(+v: U32) -> +List<U32>:
  [u32_byte(v, 0n), u32_byte(v, 8n), u32_byte(v, 16n), u32_byte(v, 24n)]

def err_str(e: CR.StreamError) -> String:
  CR.error_str(e)

def hex_result_seed(+r: Result<&2, &2, CR.StreamError, +List<U32>>) -> String:
  match r:
    case Done{k}:
      hex2(k)
    case Fail{e}:
      err_str(e)

def ok_or_error(+r: Result<&2, &2, CR.StreamError, CR.Stream>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      err_str(e)

def hex_bytes_result(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>) -> String:
  match r:
    case Done{pair}:
      match pair:
        case CR.StreamRead{bytes, _}:
          hex2(bytes)
    case Fail{e}:
      err_str(e)

def hex_position_result(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>) -> String:
  match r:
    case Done{pair}:
      match pair:
        case CR.StreamRead{_, s}:
          match s:
            case CR.Stream{_, _, _, pos}:
              hex2(U64.to_le_bytes(pos))
    case Fail{e}:
      err_str(e)

def hex_drawn_result(+r: Result<&2, &2, CR.StreamError, CR.StreamDrawn>) -> String:
  match r:
    case Done{d}:
      match d:
        case CR.StreamDrawn{value, _}:
          hex2(u32_bytes_le(value))
    case Fail{e}:
      err_str(e)

def hex_position_result_drawn(+r: Result<&2, &2, CR.StreamError, CR.StreamDrawn>) -> String:
  match r:
    case Done{d}:
      match d:
        case CR.StreamDrawn{_, s}:
          match s:
            case CR.Stream{_, _, _, pos}:
              hex2(U64.to_le_bytes(pos))
    case Fail{e}:
      err_str(e)

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def stream_ok(+r: Result<&2, &2, CR.StreamError, CR.Stream>) -> CR.Stream:
  match r:
    case Done{s}:
      s
    case Fail{_}:
      CR.new_stream(Nil{})

def fresh() -> CR.Stream:
  stream_ok(CR.stream_from_seed(pub_secret(), six_spec()))

def fresh_second() -> CR.Stream:
  stream_ok(CR.stream_from_seed(second_secret(), six_spec()))

# Synthetic typed exhaustion state: block counter already at the U64 limit.
def synthetic_exhausted() -> CR.Stream:
  CR.Stream{[75, 49], U64.U64{4294967295, 4294967295}, Nil{}, U64.U64{0, 0}}

def block0_hex() -> String:
  hex_bytes_result(CR.stream_read(fresh(), 32))

def block1_second_go(+s: CR.Stream) -> String:
  hex_bytes_result(CR.stream_read(s, 32))

def block1_first_done(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>) -> String:
  match r:
    case Done{pair}:
      match pair:
        case CR.StreamRead{_, s}:
          block1_second_go(s)
    case Fail{e}:
      err_str(e)

def block1_hex() -> String:
  block1_first_done(CR.stream_read(fresh(), 32))

def consume_then_read(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>, take: U32) -> Result<&2, &2, CR.StreamError, CR.StreamRead>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{pair}:
      match pair:
        case CR.StreamRead{_, s}:
          CR.stream_read(s, take)

def hex_consume_go(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>, take: U32) -> String:
  hex_bytes_result(consume_then_read(r, take))

def hex_consume(+s: CR.Stream, offset: U32, take: U32) -> String:
  hex_consume_go(CR.stream_read(s, offset), take)

def pos_consume_go(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>, take: U32) -> String:
  hex_position_result(consume_then_read(r, take))

def pos_consume(+s: CR.Stream, offset: U32, take: U32) -> String:
  pos_consume_go(CR.stream_read(s, offset), take)

def draw_consume_go(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>, a: U32, b: U32) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{pair}:
      match pair:
        case CR.StreamRead{_, s}:
          hex_drawn_result(CR.draw(s, a, b))

def draw_consume(+s: CR.Stream, offset: U32, a: U32, b: U32) -> String:
  draw_consume_go(CR.stream_read(s, offset), a, b)

def draw_pos_go(+r: Result<&2, &2, CR.StreamError, CR.StreamRead>, a: U32, b: U32) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{pair}:
      match pair:
        case CR.StreamRead{_, s}:
          hex_position_result_drawn(CR.draw(s, a, b))

def draw_pos(+s: CR.Stream, offset: U32, a: U32, b: U32) -> String:
  draw_pos_go(CR.stream_read(s, offset), a, b)

def pick_verdict(+cap: String) -> String:
  match cap:
    case "coin-stream-seed-spec":
      hex_result_seed(CR.seed_key(pub_secret(), six_spec()))
    case "coin-stream-seed-reversed":
      hex_result_seed(CR.seed_key(pub_secret(), six_reversed()))
    case "coin-stream-seed-shifted":
      hex_result_seed(CR.seed_key(pub_secret(), six_shifted()))
    case "coin-stream-seed-second":
      hex_result_seed(CR.seed_key(second_secret(), six_spec()))
    case "coin-stream-seed-empty":
      CR.seed_key_str(Nil{}, six_spec())
    case "coin-stream-stream-empty":
      ok_or_error(CR.stream_from_seed(Nil{}, six_spec()))
    case "coin-stream-block0":
      block0_hex()
    case "coin-stream-block1":
      block1_hex()
    case "coin-stream-wrap-read":
      hex_consume(fresh(), 30, 4)
    case "coin-stream-read0-4":
      hex_consume(fresh(), 0, 4)
    case "coin-stream-pos-after-read4":
      pos_consume(fresh(), 0, 4)
    case "coin-stream-draw-129-o4":
      draw_consume(fresh(), 4, 0, 129)
    case "coin-stream-draw-129-o4-pos":
      draw_pos(fresh(), 4, 0, 129)
    case "coin-stream-draw-256":
      draw_consume(fresh(), 4, 0, 256)
    case "coin-stream-draw-257":
      draw_consume(fresh(), 4, 0, 257)
    case "coin-stream-span-one":
      hex_drawn_result(CR.draw(fresh(), 5, 6))
    case "coin-stream-second-secret-draw":
      draw_consume(fresh_second(), 4, 0, 129)
    case "coin-stream-read0":
      hex_bytes_result(CR.stream_read(fresh(), 0))
    case "coin-stream-read32":
      hex_bytes_result(CR.stream_read(fresh(), 32))
    case "coin-stream-read32-pos":
      hex_position_result(CR.stream_read(fresh(), 32))
    case "coin-stream-read33":
      hex_bytes_result(CR.stream_read(fresh(), 33))
    case "coin-stream-readmax":
      hex_bytes_result(CR.stream_read(fresh(), 4294967295))
    case "coin-stream-draw-equal":
      hex_drawn_result(CR.draw(fresh(), 5, 5))
    case "coin-stream-draw-reversed":
      hex_drawn_result(CR.draw(fresh(), 6, 5))
    case "coin-stream-counter-exhaustion":
      hex_bytes_result(CR.stream_read(synthetic_exhausted(), 1))
    case _:
      "UNKNOWN-CAPABILITY"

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
      IO.bind(Unit, Unit, IO.print("usage: coin_stream_contract_runner <batch-file>\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: coin_stream_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: coin_stream_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
