import Base
import ../pkgs/protocols/overlay_sync.bend as OS
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the overlay-sync suite (bsv-plan-cat-overlay-sync).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.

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

def rev.go(+xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      rev.go(t, Con{h, acc})

def rev(+xs: +List<U32>, acc: +List<U32>) -> +List<U32>:
  rev.go(xs, acc)

def thirty_two_base.go(+n: Nat, +start: U32, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      rev(acc, Nil{})
    case 1n+p:
      thirty_two_base.go(p, U32.add(start, 1), Con{start, acc})

def thirty_two_base(+start: U32) -> +List<U32>:
  thirty_two_base.go(32n, start, Nil{})

def block_hash() -> +List<U32>:
  thirty_two_base(32)

def basm_root() -> +List<U32>:
  thirty_two_base(192)

def tac() -> +List<U32>:
  thirty_two_base(128)

def txid_ref() -> +List<U32>:
  thirty_two_base(64)

def identity_key() -> +List<U32>:
  Con{2, thirty_two_base(3)}

def thirty_one_base.go(+n: Nat, +start: U32, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      rev(acc, Nil{})
    case 1n+p:
      thirty_one_base.go(p, U32.add(start, 1), Con{start, acc})

def thirty_one_base(+start: U32) -> +List<U32>:
  thirty_one_base.go(31n, start, Nil{})

def identity_key_short() -> +List<U32>:
  thirty_one_base(2)

def identity_key_tiny() -> +List<U32>:
  thirty_one_base(2)

def topic_bytes() -> +List<U32>:
  [116, 109, 95, 98, 97, 115, 109, 95, 116, 101, 115, 116]

def topic_bytes_empty() -> +List<U32>:
  Nil{}

def take_prefix.go(+n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      acc
    case 1n+p:
      match xs:
        case Nil{}:
          acc
        case +h <> t:
          take_prefix.go(p, t, Con{h, acc})

def take_prefix(+xs: +List<U32>, +n: Nat) -> +List<U32>:
  rev(take_prefix.go(n, xs, Nil{}), Nil{})

def drop_five(+bs: +List<U32>) -> +List<U32>:
  take_prefix(bs, (OS.list_len_simple(bs) - 5n : Nat))

def tba_minimal() -> OS.Tba:
  OS.Tba{topic_bytes(), 850000, block_hash(), basm_root(), U64.U64{47, 0}}

def tba_short_hash() -> OS.Tba:
  OS.Tba{topic_bytes(), 850000, thirty_one_base(16), basm_root(), U64.U64{47, 0}}

def tba_short_root() -> OS.Tba:
  OS.Tba{topic_bytes(), 850000, block_hash(), thirty_one_base(32), U64.U64{47, 0}}

def tba_empty_topic() -> OS.Tba:
  OS.Tba{topic_bytes_empty(), 850000, block_hash(), basm_root(), U64.U64{47, 0}}

def tba_root_diff() -> OS.Tba:
  OS.Tba{topic_bytes(), 850000, block_hash(), Con{250, thirty_two_base(193)}, U64.U64{47, 0}}

def tba_height_diff() -> OS.Tba:
  OS.Tba{topic_bytes(), 850001, block_hash(), basm_root(), U64.U64{47, 0}}

def match_str.bool(ok: Bool) -> String:
  match ok:
    case True{}:
      "match"
    case False{}:
      "mismatch"

def match_str(+a: OS.Tba, +b: OS.Tba) -> String:
  match_str.bool(OS.tba_matches(a, b))

def display_roundtrip_str.bool(ok: Bool) -> String:
  match ok:
    case True{}:
      "roundtrip-ok"
    case False{}:
      "roundtrip-fail"

def display_roundtrip_str() -> String:
  display_roundtrip_str.bool(OS.bytes_eq(OS.display_to_internal(OS.internal_to_display(block_hash())), block_hash()))

def error_str(e: OS.SyncError) -> String:
  match e:
    case OS.Truncated{}:
      "Truncated"
    case OS.ExcessBytes{}:
      "ExcessBytes"
    case OS.HashLength{}:
      "HashLength"
    case OS.TopicEncoding{}:
      "TopicEncoding"
    case OS.TokenTag{}:
      "TokenTag"
    case OS.IdentityKeyLength{}:
      "IdentityKeyLength"
    case OS.HostUrlRule{}:
      "HostUrlRule"
    case OS.TopicPrefix{}:
      "TopicPrefix"
    case OS.ServicePrefix{}:
      "ServicePrefix"

def encode_tba_str(r: Result<&2, &2, OS.SyncError, +List<U32>>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def decode_tba_str(r: Result<&2, &2, OS.SyncError, OS.Tba>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def token_str(r: Result<&2, &2, OS.SyncError, OS.ShipTokenOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def ship_token_str(r: Result<&2, &2, OS.SyncError, OS.ShipTokenOk>) -> String:
  token_str(r)

def slap_token_ok() -> OS.SlapToken:
  OS.SlapToken{identity_key(), "https://example.overlay.com", "ls_kvstore"}

def slap_sl_bad() -> OS.SlapToken:
  OS.SlapToken{identity_key(), "https://example.overlay.com", "ts_kvstore"}

def slap_identity_tiny() -> OS.SlapToken:
  OS.SlapToken{thirty_one_base(2), "https://example.overlay.com", "ls_kvstore"}

def slap_host_empty() -> OS.SlapToken:
  OS.SlapToken{identity_key(), "", "ls_kvstore"}

def ship_token_ok_() -> OS.ShipToken:
  OS.ShipToken{identity_key(), "https://example.overlay.com", "tm_example"}

def ship_token_local() -> OS.ShipToken:
  OS.ShipToken{identity_key(), "http://localhost:8080", "tm_example"}

def ship_token_nonlocal() -> OS.ShipToken:
  OS.ShipToken{identity_key(), "http://example.overlay.com", "tm_example"}

def ship_token_ftp() -> OS.ShipToken:
  OS.ShipToken{identity_key(), "ftp://example.overlay.com", "tm_example"}

def ship_token_identity_short() -> OS.ShipToken:
  OS.ShipToken{thirty_one_base(2), "https://example.overlay.com", "tm_example"}

def ship_token_topic_bad() -> OS.ShipToken:
  OS.ShipToken{identity_key(), "https://example.overlay.com", "xt_example"}

def tac_ok() -> OS.TipAnchorResponse:
  OS.TipAnchorResponse{topic_bytes(), 850000, tac()}

def tac_short() -> OS.TipAnchorResponse:
  OS.TipAnchorResponse{topic_bytes(), 850000, thirty_one_base(128)}

def tac_empty_topic() -> OS.TipAnchorResponse:
  OS.TipAnchorResponse{topic_bytes_empty(), 850000, tac()}

def advertiser_ok() -> OS.AdvertiserState:
  OS.AdvertiserState{txid_ref(), "https://example.overlay.com", 0, None{}}

def advertiser_short() -> OS.AdvertiserState:
  OS.AdvertiserState{thirty_one_base(64), "https://example.overlay.com", 0, None{}}

def tip_anchor_str(r: Result<&2, &2, OS.SyncError, OS.TbaOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def advertiser_str(r: Result<&2, &2, OS.SyncError, OS.ShipTokenOk>) -> String:
  token_str(r)

def port_str(+p: OS.SyncPortAvailability) -> String:
  match p:
    case OS.SyncUnavailable{}:
      "unavailable"
    case OS.SyncAvailable{}:
      "available"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def encode_result(r: Result<&2, &2, OS.SyncError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{v}:
      v
    case Fail{_}:
      Nil{}

def tba_encoder_out() -> +List<U32>:
  encode_result(OS.encode_tba(tba_minimal()))

def tba_bytes() -> +List<U32>:
  tba_encoder_out()

def tba_bytes_hex() -> +List<U32>:
  tba_bytes()

def pick_verdict(+cap: String) -> String:
  match cap:
    case "tba-ok-roundtrip":
      encode_tba_str(OS.encode_tba(tba_minimal()))
    case "tba-rej-truncated":
      decode_tba_str(OS.decode_tba(drop_five(tba_bytes_hex())))
    case "tba-rej-empty-topic":
      encode_tba_str(OS.encode_tba(tba_empty_topic()))
    case "tba-rej-hash-length":
      encode_tba_str(OS.encode_tba(tba_short_hash()))
    case "tba-rej-basm-length":
      encode_tba_str(OS.encode_tba(tba_short_root()))
    case "tba-mismatch-root":
      match_str(tba_minimal(), tba_root_diff())
    case "tba-mismatch-height":
      match_str(tba_minimal(), tba_height_diff())
    case "tba-match-ok":
      match_str(tba_minimal(), tba_minimal())
    case "tba-display-roundtrip":
      display_roundtrip_str()
    case "ship-token-ok":
      ship_token_str(OS.ship_token_ok(ship_token_ok_()))
    case "ship-token-rej-identity":
      ship_token_str(OS.ship_token_ok(ship_token_identity_short()))
    case "ship-token-rej-topic-prefix":
      ship_token_str(OS.ship_token_ok(ship_token_topic_bad()))
    case "ship-token-http-local-ok":
      ship_token_str(OS.ship_token_ok(ship_token_local()))
    case "ship-token-rej-scheme":
      ship_token_str(OS.ship_token_ok(ship_token_nonlocal()))
    case "ship-token-rej-scheme-ftp":
      ship_token_str(OS.ship_token_ok(ship_token_ftp()))
    case "slap-token-ok":
      token_str(OS.slap_token_ok(slap_token_ok()))
    case "slap-token-rej-service-prefix":
      token_str(OS.slap_token_ok(slap_sl_bad()))
    case "slap-token-rej-identity":
      token_str(OS.slap_token_ok(slap_identity_tiny()))
    case "slap-token-rej-host-empty":
      token_str(OS.slap_token_ok(slap_host_empty()))
    case "frontier-tip-anchor-ok":
      tip_anchor_str(OS.tip_anchor_response_ok(tac_ok()))
    case "frontier-tip-anchor-rej-tac":
      tip_anchor_str(OS.tip_anchor_response_ok(tac_short()))
    case "frontier-tip-anchor-rej-topic":
      tip_anchor_str(OS.tip_anchor_response_ok(tac_empty_topic()))
    case "advertiser-state-ok":
      advertiser_str(OS.advertiser_state_ok(advertiser_ok()))
    case "advertiser-state-rej-txid":
      advertiser_str(OS.advertiser_state_ok(advertiser_short()))
    case "port-token-admit-available":
      port_str(OS.token_admit_availability())
    case "port-sparse-tree-available":
      port_str(OS.sparse_tree_availability())
    case "port-reconcile-unavailable":
      port_str(OS.reconcile_availability())
    case "port-anchor-verify-available":
      port_str(OS.anchor_verify_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: overlay_sync_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: overlay_sync_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
