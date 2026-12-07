import Base
import ../pkgs/protocols/overlay_adverts.bend as Oadv

# Contract-boundary runner for the overlay-adverts suite (bsv-plan-cat-overlay-adverts).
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

def id_key_ok() -> +List<U32>:
  [3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def id_key_short() -> +List<U32>:
  [3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def id_key_badprefix() -> +List<U32>:
  [4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def tm256() -> String:
  "tm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

def tm257() -> String:
  "tm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

def name_uhrp() -> String:
  "tm_uhrp_files"

def name_perasset() -> String:
  "tm_color_deadbeef_3"

def name_upper() -> String:
  "tm_Uhrp_files"

def name_dollar() -> String:
  "tm_uhrp$files"

def name_double_us() -> String:
  "tm_uhrp__files"

def name_lead_us() -> String:
  "_tm_uhrp_files"

def name_trail_us() -> String:
  "tm_uhrp_files_"

def name_ws() -> String:
  "ws_uhrp"

def name_tm_slap() -> String:
  "tm_slap"

def name_ls_slap() -> String:
  "ls_slap"

# --- BRC-23 CHIP token fixtures ---
def chip_ok_fixture() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CHIP", id_key_ok(), "example.com", "tm_example"}

def chip_wrong_discriminant() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CLAP", id_key_ok(), "example.com", "tm_example"}

def chip_short_key() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CHIP", id_key_short(), "example.com", "tm_example"}

def chip_badprefix_key() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CHIP", id_key_badprefix(), "example.com", "tm_example"}

def chip_empty_domain() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CHIP", id_key_ok(), "", "tm_example"}

def chip_bad_topic() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CHIP", id_key_ok(), "example.com", "tm_bad$topic"}

# --- BRC-25 CLAP token fixtures ---
def clap_ok_fixture() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CLAP", id_key_ok(), "example.com", "ls_slap"}

def clap_wrong_discriminant() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CLAP2", id_key_ok(), "example.com", "ls_slap"}

def clap_tm_service() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CLAP", id_key_ok(), "example.com", "tm_slap"}

def clap_bad_service_char() -> Oadv.AdvertToken:
  Oadv.AdvertToken{"CLAP", id_key_ok(), "example.com", "ls_sla$p"}

# --- BRC-101 base-URL fixtures ---
def url_https() -> String:
  "https://api.example.com"

def url_http_local() -> String:
  "http://127.0.0.1:8080"

def url_composite() -> String:
  "https+bsvauth+smf://example.com"

def url_wss() -> String:
  "wss://example.com"

def url_missing_scheme() -> String:
  "example.com"

def url_no_host() -> String:
  "https://"

def url_space() -> String:
  "https://api .example.com"

# --- BRC-180 manifest fixtures ---
def good_manifest() -> Oadv.OverlaysManifest:
  Oadv.OverlaysManifest{Con{Oadv.ManifestEntry{"tm_example", "https://api.example.com"}, Con{Oadv.ManifestEntry{"ls_example", "https://other.example.net/overlay"}, Nil{}}}}

def dup_manifest() -> Oadv.OverlaysManifest:
  Oadv.OverlaysManifest{Con{Oadv.ManifestEntry{"tm_example", "https://a.example.com"}, Con{Oadv.ManifestEntry{"tm_example", "https://b.example.com"}, Nil{}}}}

def bad_name_manifest() -> Oadv.OverlaysManifest:
  Oadv.OverlaysManifest{Con{Oadv.ManifestEntry{"tm_upper_ABC", "https://api.example.com"}, Nil{}}}

def bad_url_manifest() -> Oadv.OverlaysManifest:
  Oadv.OverlaysManifest{Con{Oadv.ManifestEntry{"tm_example", "https+bsvauth+smf://x.example"}, Nil{}}}

# --- BRC-23/25 discovery query fixtures ---
def chip_query_ok_fixture() -> Oadv.ChipQuery:
  Oadv.ChipQuery{Some{"tm_example"}, None{}}

def chip_query_bad_topic() -> Oadv.ChipQuery:
  Oadv.ChipQuery{Some{"tm_bad$name"}, None{}}

def chip_query_bad_advertiser() -> Oadv.ChipQuery:
  Oadv.ChipQuery{None{}, Some{id_key_short()}}

def clap_query_ok_fixture() -> Oadv.ClapQuery:
  Oadv.ClapQuery{Some{"ls_slap"}, Some{id_key_ok()}}

def clap_query_bad_service() -> Oadv.ClapQuery:
  Oadv.ClapQuery{Some{"xt_slap"}, None{}}

def chip_query_empty() -> Oadv.ChipQuery:
  Oadv.ChipQuery{None{}, None{}}

def error_str(e: Oadv.AdvertError) -> String:
  match e:
    case Oadv.EmptyName{}:
      "EmptyName"
    case Oadv.NameTooLong{}:
      "NameTooLong"
    case Oadv.BadNameChar{}:
      "BadNameChar"
    case Oadv.BadNameDoubleUnderscore{}:
      "BadNameDoubleUnderscore"
    case Oadv.BadNameEdge{}:
      "BadNameEdge"
    case Oadv.WrongPrefix{}:
      "WrongPrefix"
    case Oadv.BadDiscriminant{}:
      "BadDiscriminant"
    case Oadv.BadIdentityKeyLength{}:
      "BadIdentityKeyLength"
    case Oadv.BadIdentityKeyPrefix{}:
      "BadIdentityKeyPrefix"
    case Oadv.BadDomain{}:
      "BadDomain"
    case Oadv.BadBaseUrl{}:
      "BadBaseUrl"
    case Oadv.HttpNotAllowed{}:
      "HttpNotAllowed"
    case Oadv.SchemeComposite{}:
      "SchemeComposite"
    case Oadv.SchemeNotAllowed{}:
      "SchemeNotAllowed"
    case Oadv.DuplicateName{}:
      "DuplicateName"
    case Oadv.BadQuery{}:
      "BadQuery"

def ad_result_str(r: Result<&2, &2, Oadv.AdvertError, Oadv.AdvertOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def port_str(+p: Oadv.AdvertPortAvailability) -> String:
  match p:
    case Oadv.AdvertUnavailable{}:
      "unavailable"
    case Oadv.AdvertAvailable{}:
      "available"

def lookup_str(m: Maybe<&2, String>) -> String:
  match m:
    case Some{u}:
      u
    case None{}:
      "miss"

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
    case "brc87-ok":
      ad_result_str(Oadv.brc87_check(name_uhrp()))
    case "brc87-ok-256":
      ad_result_str(Oadv.brc87_check(tm256()))
    case "brc87-rej-too-long":
      ad_result_str(Oadv.brc87_check(tm257()))
    case "brc87-rej-upper":
      ad_result_str(Oadv.brc87_check(name_upper()))
    case "brc87-rej-dollar":
      ad_result_str(Oadv.brc87_check(name_dollar()))
    case "brc87-rej-double-underscore":
      ad_result_str(Oadv.brc87_check(name_double_us()))
    case "brc87-rej-leading-underscore":
      ad_result_str(Oadv.brc87_check(name_lead_us()))
    case "brc87-rej-trailing-underscore":
      ad_result_str(Oadv.brc87_check(name_trail_us()))
    case "tm-ok":
      ad_result_str(Oadv.tm_name_check(name_uhrp()))
    case "tm-ok-perasset":
      ad_result_str(Oadv.tm_name_check(name_perasset()))
    case "tm-rej-wrong-prefix":
      ad_result_str(Oadv.tm_name_check(name_ws()))
    case "tm-rej-ls-namespace":
      ad_result_str(Oadv.tm_name_check(name_ls_slap()))
    case "ls-ok":
      ad_result_str(Oadv.ls_name_check(name_ls_slap()))
    case "ls-rej-wrong-prefix":
      ad_result_str(Oadv.ls_name_check(name_tm_slap()))
    case "chip-ok":
      ad_result_str(Oadv.chip_token_ok(chip_ok_fixture()))
    case "chip-rej-discriminant":
      ad_result_str(Oadv.chip_token_ok(chip_wrong_discriminant()))
    case "chip-rej-key-length":
      ad_result_str(Oadv.chip_token_ok(chip_short_key()))
    case "chip-rej-key-prefix":
      ad_result_str(Oadv.chip_token_ok(chip_badprefix_key()))
    case "chip-rej-domain-empty":
      ad_result_str(Oadv.chip_token_ok(chip_empty_domain()))
    case "chip-rej-topic-char":
      ad_result_str(Oadv.chip_token_ok(chip_bad_topic()))
    case "clap-ok":
      ad_result_str(Oadv.clap_token_ok(clap_ok_fixture()))
    case "clap-rej-discriminant":
      ad_result_str(Oadv.clap_token_ok(clap_wrong_discriminant()))
    case "clap-rej-service-namespace":
      ad_result_str(Oadv.clap_token_ok(clap_tm_service()))
    case "clap-rej-service-char":
      ad_result_str(Oadv.clap_token_ok(clap_bad_service_char()))
    case "url-ok-https":
      ad_result_str(Oadv.base_url_ok(url_https(), False{}))
    case "url-ok-http-local":
      ad_result_str(Oadv.base_url_ok(url_http_local(), True{}))
    case "url-rej-http":
      ad_result_str(Oadv.base_url_ok(url_http_local(), False{}))
    case "url-rej-composite":
      ad_result_str(Oadv.base_url_ok(url_composite(), False{}))
    case "url-rej-scheme-other":
      ad_result_str(Oadv.base_url_ok(url_wss(), False{}))
    case "url-rej-missing-scheme":
      ad_result_str(Oadv.base_url_ok(url_missing_scheme(), False{}))
    case "url-rej-no-host":
      ad_result_str(Oadv.base_url_ok(url_no_host(), False{}))
    case "url-rej-space":
      ad_result_str(Oadv.base_url_ok(url_space(), False{}))
    case "manifest-ok":
      ad_result_str(Oadv.overlays_manifest_ok(good_manifest(), False{}))
    case "manifest-rej-dup":
      ad_result_str(Oadv.overlays_manifest_ok(dup_manifest(), False{}))
    case "manifest-rej-bad-name":
      ad_result_str(Oadv.overlays_manifest_ok(bad_name_manifest(), False{}))
    case "manifest-rej-bad-url":
      ad_result_str(Oadv.overlays_manifest_ok(bad_url_manifest(), False{}))
    case "manifest-lookup-hit":
      lookup_str(Oadv.manifest_lookup(good_manifest(), "ls_example"))
    case "manifest-lookup-miss":
      lookup_str(Oadv.manifest_lookup(good_manifest(), "ls_missing"))
    case "chip-query-ok":
      ad_result_str(Oadv.chip_query_ok(chip_query_ok_fixture()))
    case "chip-query-rej-topic":
      ad_result_str(Oadv.chip_query_ok(chip_query_bad_topic()))
    case "chip-query-rej-advertiser":
      ad_result_str(Oadv.chip_query_ok(chip_query_bad_advertiser()))
    case "clap-query-ok":
      ad_result_str(Oadv.clap_query_ok(clap_query_ok_fixture()))
    case "clap-query-rej-service":
      ad_result_str(Oadv.clap_query_ok(clap_query_bad_service()))
    case "query-rej-empty":
      ad_result_str(Oadv.chip_query_ok(chip_query_empty()))
    case "port-reachability":
      port_str(Oadv.reachability_availability())
    case "port-trust":
      port_str(Oadv.discovery_trust_availability())
    case "port-manifest-fetch":
      port_str(Oadv.manifest_fetch_availability())
    case "port-identity-link":
      port_str(Oadv.identity_link_availability())
    case "port-signature-verify":
      port_str(Oadv.signature_verify_availability())
    case "port-chip-query-execute":
      port_str(Oadv.chip_query_execute_availability())
    case "port-clap-query-execute":
      port_str(Oadv.clap_query_execute_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: overlay_adverts_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: overlay_adverts_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
