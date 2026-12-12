import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/protocols/hd.bend as Hd

# Contract-boundary runner for the HD suites (bsv-plan-cat-hd).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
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

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- pinned constants ---

def fp_zero() -> +List<U32>:
  [0, 0, 0, 0]

def fp_nonzero() -> +List<U32>:
  [1, 0, 0, 0]

def chain_code() -> +List<U32>:
  [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def chain_code_31() -> +List<U32>:
  [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40]

def scalar_one() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def scalar_n_minus_1() -> +List<U32>:
  [255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 254, 186, 174, 220, 230, 175, 72, 160, 59, 191, 210, 94, 140, 208, 54, 65, 64]

def scalar_n() -> +List<U32>:
  [255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 254, 186, 174, 220, 230, 175, 72, 160, 59, 191, 210, 94, 140, 208, 54, 65, 65]

def scalar_zero() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def private_master_key_data() -> +List<U32>:
  Con{0, scalar_one()}

def pub_master_key_data() -> +List<U32>:
  # compressed SEC encoding of the generator point G's x coordinate
  Con{2, [121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]}

def zero_entropy() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def entropy_20() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]

def entropy_15() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]

def entropy_33() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33]

def abandon12() -> +List<String>:
  Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Nil{}}}}}}}}}}}}}

def zero_vector_12() -> +List<String>:
  Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"about", Nil{}}}}}}}}}}}}}

def brc75_published() -> +List<String>:
  Con{"dial", Con{"tunnel", Con{"valid", Con{"cry", Con{"exhaust", Con{"stand", Con{"match", Con{"purse", Con{"hope", Con{"since", Con{"demand", Con{"palace", Nil{}}}}}}}}}}}}}

def brc75_mutated() -> +List<String>:
  Con{"dial", Con{"tunnel", Con{"valid", Con{"cry", Con{"exhaust", Con{"stand", Con{"match", Con{"purse", Con{"hope", Con{"since", Con{"demand", Con{"abandon", Nil{}}}}}}}}}}}}}

def thirteen_abandon() -> +List<String>:
  Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Nil{}}}}}}}}}}}}}}

def with_unknown_word() -> +List<String>:
  Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"abandon", Con{"notaword", Nil{}}}}}}}}}}}}}

def master_xprv() -> Hd.ExtendedKey:
  Hd.ExtendedKey{76066276, 0, fp_zero(), 0, chain_code(), private_master_key_data()}

def master_xpub() -> Hd.ExtendedKey:
  Hd.ExtendedKey{76067358, 0, fp_zero(), 0, chain_code(), pub_master_key_data()}

def depth_254_xprv() -> Hd.ExtendedKey:
  Hd.ExtendedKey{76066276, 254, fp_zero(), 254, chain_code(), private_master_key_data()}

def depth_254_xpub() -> Hd.ExtendedKey:
  Hd.ExtendedKey{76067358, 254, fp_zero(), 254, chain_code(), pub_master_key_data()}

def result_tag(e: Hd.HdError) -> String:
  match e:
    case Hd.BadVersion{}:
      "BadVersion"
    case Hd.BadDepth{}:
      "BadDepth"
    case Hd.BadFingerprintLength{}:
      "BadFingerprintLength"
    case Hd.BadRootMetadata{}:
      "BadRootMetadata"
    case Hd.BadChainCode{}:
      "BadChainCode"
    case Hd.BadKeyData{}:
      "BadKeyData"
    case Hd.BadPrivateKey{}:
      "BadPrivateKey"
    case Hd.BadPathShape{}:
      "BadPathShape"
    case Hd.BadPathComponent{}:
      "BadPathComponent"
    case Hd.BadPathDepth{}:
      "BadPathDepth"
    case Hd.HardenedFromPublic{}:
      "HardenedFromPublic"
    case Hd.WrongWordCount{}:
      "WrongWordCount"
    case Hd.UnknownWord{}:
      "UnknownWord"
    case Hd.BadChecksum{}:
      "BadChecksum"
    case Hd.BadEntropy{}:
      "BadEntropy"
    case Hd.MissingDependency{}:
      "MissingDependency"

def run_key_res(r: Result<&2, &2, Hd.HdError, Hd.ExtendedKey>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def hd_count(+xs: +List<Hd.DerivationStep>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> t:
      (1n + hd_count(t) : Nat)

def str_of_count(+n: Nat) -> String:
  match n:
    case 0n:
      "0"
    case 1n:
      "1"
    case 2n:
      "2"
    case 3n:
      "3"
    case 4n:
      "4"
    case 5n:
      "5"
    case _:
      "many"


def run_req_res(r: Result<&2, &2, Hd.HdError, +List<Hd.DerivationStep>>) -> String:
  match r:
    case Done{steps}:
      str_of_count(hd_count(steps))
    case Fail{e}:
      result_tag(e)

def run_mnemonic_res(r: Result<&2, &2, Hd.HdError, Hd.MnemonicInput>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def entropy_hex(+bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      ""
    case +byte <> rest:
      Bytes.byte_hex(byte) ++ entropy_hex(rest)

def mnemonic_entropy_hex(r: Result<&2, &2, Hd.HdError, Hd.MnemonicInput>) -> String:
  match r:
    case Done{Hd.MnemonicInput{bytes}}:
      entropy_hex(bytes)
    case Fail{e}:
      result_tag(e)

def run_entropy_res(r: Result<&2, &2, Hd.HdError, +List<U32>>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def u32_str_rev(+fuel: Nat, +n: U32, +is_zero: Bool, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match is_zero:
        case True{}:
          match acc:
            case SNil{}:
              "0"
            case _:
              acc
        case False{}:
          u32_str_rev(p, U32.div(n, 10), U32.is_eq(U32.div(n, 10), 0), SCon{Chr{U32.add(48, U32.mod(n, 10))}, acc})

def u32_str(+n: U32) -> String:
  u32_str_rev(10n, n, U32.is_eq(n, 0), SNil{})

def apostrophe_str(+h: Bool) -> String:
  match h:
    case True{}:
      "'"
    case False{}:
      SNil{}

def components_str_list.go(+xs: +List<Hd.PathComponent>, +acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      match h:
        case Hd.PathComponent{index, hardened}:
          match t:
            case Nil{}:
              components_str_list.go(t, acc ++ u32_str(index) ++ apostrophe_str(hardened))
            case _:
              components_str_list.go(t, acc ++ u32_str(index) ++ apostrophe_str(hardened) ++ SCon{Chr{47}, SNil{}})

def components_str_list(+xs: +List<Hd.PathComponent>) -> String:
  components_str_list.go(xs, SNil{})

def path_or_master(+components: +List<Hd.PathComponent>) -> String:
  match components:
    case Nil{}:
      "m"
    case _:
      "m/" ++ components_str_list(components)

def components_of(+path: Result<&2, &2, Hd.HdError, Hd.DerivationPath>) -> String:
  match path:
    case Done{p}:
      match p:
        case Hd.DerivationPath{components}:
          path_or_master(components)
    case Fail{e}:
      result_tag(e)

def port_go(p: Hd.HdPortAvailability) -> String:
  match p:
    case Hd.Unavailable{}:
      "Unavailable"
    case Hd.Available{}:
      "Available"

def scheme_go(p: Hd.Bip32MasterDerivation) -> String:
  match p:
    case Hd.Bip32MasterDerivation{}:
      "Bip32MasterDerivation"

def scheme_go2(p: Hd.Brc75MasterKey) -> String:
  match p:
    case Hd.Brc75MasterKey{}:
      "Brc75MasterKey"

def comma() -> String:
  SCon{Chr{44}, SNil{}}

def derivation_req(+path: Result<&2, &2, Hd.HdError, Hd.DerivationPath>, +key: Hd.ExtendedKey) -> String:
  match path:
    case Done{p}:
      run_req_res(Hd.derivation_request(key, p))
    case Fail{e}:
      result_tag(e)

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "hd-extended-key-private-master-ok":
      run_key_res(Hd.extended_key(76066276, 0, fp_zero(), 0, chain_code(), Con{0, scalar_one()}))
    case "hd-extended-key-public-master-ok":
      run_key_res(Hd.extended_key(76067358, 0, fp_zero(), 0, chain_code(), pub_master_key_data()))
    case "hd-extended-key-scalar-n-minus-1-ok":
      run_key_res(Hd.extended_key(76066276, 0, fp_zero(), 0, chain_code(), Con{0, scalar_n_minus_1()}))
    case "hd-extended-key-root-metadata-reject":
      run_key_res(Hd.extended_key(76067358, 0, fp_zero(), 1, chain_code(), pub_master_key_data()))
    case "hd-extended-key-root-fingerprint-reject":
      run_key_res(Hd.extended_key(76067358, 0, fp_nonzero(), 0, chain_code(), pub_master_key_data()))
    case "hd-extended-key-bad-version":
      run_key_res(Hd.extended_key(0, 0, fp_zero(), 0, chain_code(), pub_master_key_data()))
    case "hd-extended-key-short-chain-code":
      run_key_res(Hd.extended_key(76067358, 0, fp_zero(), 0, chain_code_31(), pub_master_key_data()))
    case "hd-extended-key-bad-prefix":
      run_key_res(Hd.extended_key(76067358, 0, fp_zero(), 0, chain_code(), Con{4, [121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]}))
    case "hd-extended-key-zero-scalar-reject":
      run_key_res(Hd.extended_key(76066276, 0, fp_zero(), 0, chain_code(), Con{0, scalar_zero()}))
    case "hd-extended-key-scalar-n-reject":
      run_key_res(Hd.extended_key(76066276, 0, fp_zero(), 0, chain_code(), Con{0, scalar_n()}))
    case "hd-extended-key-private-nonzero-first-byte":
      run_key_res(Hd.extended_key(76066276, 0, fp_zero(), 0, chain_code(), Con{2, [121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152]}))
    case "hd-path-master-only-ok":
      components_of(Hd.parse_path("m"))
    case "hd-path-bip32-ok":
      components_of(Hd.parse_path("m/44'/0'/0'/0/0"))
    case "hd-path-hardened-boundary-ok":
      components_of(Hd.parse_path("m/2147483647'"))
    case "hd-path-zero-and-limit":
      components_of(Hd.parse_path("m/0/0'/2147483647/2147483647'"))
    case "hd-path-wrap":
      components_of(Hd.parse_path("m/4294967296"))
    case "hd-path-wrap-hardened":
      components_of(Hd.parse_path("m/4294967296'"))
    case "hd-path-oversized":
      components_of(Hd.parse_path("m/1/99999999999999999999999999999/0"))
    case "hd-path-index-too-big-reject":
      components_of(Hd.parse_path("m/2147483648"))
    case "hd-path-empty-component-reject":
      components_of(Hd.parse_path("m//0"))
    case "hd-path-trailing-slash-reject":
      components_of(Hd.parse_path("m/44'/"))
    case "hd-path-double-apostrophe-reject":
      components_of(Hd.parse_path("m/44''/0"))
    case "hd-path-no-m-reject":
      components_of(Hd.parse_path("n/0"))
    case "hd-derivation-request-hardened-from-public-reject":
      derivation_req(Hd.parse_path("m/0'"), master_xpub())
    case "hd-derivation-request-hardened-from-private-ok":
      derivation_req(Hd.parse_path("m/0'"), master_xprv())
    case "hd-derivation-request-non-hardened-from-public-ok":
      derivation_req(Hd.parse_path("m/0/1"), master_xpub())
    case "hd-derivation-request-depth-exceeded-reject":
      derivation_req(Hd.parse_path("m/0/1"), depth_254_xprv())
    case "hd-mnemonic-zero-ok":
      run_mnemonic_res(Hd.mnemonic_input(zero_vector_12()))
    case "hd-mnemonic-brc75-published-ok":
      run_mnemonic_res(Hd.mnemonic_input(brc75_published()))
    case "hd-mnemonic-zero-exact-entropy":
      mnemonic_entropy_hex(Hd.mnemonic_input(zero_vector_12()))
    case "hd-mnemonic-brc75-exact-entropy":
      mnemonic_entropy_hex(Hd.mnemonic_input(brc75_published()))
    case "hd-mnemonic-wrong-checksum":
      run_mnemonic_res(Hd.mnemonic_input(brc75_mutated()))
    case "hd-mnemonic-all-abandon-rejected":
      run_mnemonic_res(Hd.mnemonic_input(abandon12()))
    case "hd-mnemonic-wrong-word-count":
      run_mnemonic_res(Hd.mnemonic_input(thirteen_abandon()))
    case "hd-mnemonic-unknown-word":
      run_mnemonic_res(Hd.mnemonic_input(with_unknown_word()))
    case "hd-entropy-16-ok":
      run_entropy_res(Hd.entropy_input(zero_entropy()))
    case "hd-entropy-20-ok":
      run_entropy_res(Hd.entropy_input(entropy_20()))
    case "hd-entropy-15-reject":
      run_entropy_res(Hd.entropy_input(entropy_15()))
    case "hd-entropy-33-reject":
      run_entropy_res(Hd.entropy_input(entropy_33()))
    case "hd-bip32-scheme-marker":
      scheme_go(Hd.bip32_master_scheme())
    case "hd-brc75-scheme-marker":
      scheme_go2(Hd.brc75_master_scheme())
    case "hd-port-bip32-kdf-unavailable":
      port_go(Hd.bip32_kdf_derivation_availability())
    case "hd-port-brc75-kdf-unavailable":
      port_go(Hd.brc75_kdf_derivation_availability())
    case "hd-port-child-derivation-unavailable":
      port_go(Hd.child_derivation_availability())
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
                  expect_value(id, pick_verdicts(cap), value)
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
      IO.bind(Unit, Unit, IO.print("usage: hd_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: hd_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
