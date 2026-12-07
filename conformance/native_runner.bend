import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/protocols/common.bend as Common

# ==============================================================================
# Retained native-backend fixture runner (bsv-plan-native-fixtures)
#
# Minimal end-to-end exercise of the Bend native backend on a single
# transform: prints the lowercase hex SHA-256 of one hex-encoded input
# argument. It deliberately stays tiny so it compiles fast and runs in
# milliseconds. Its job is backend acceptance: the compiled binary must
# start and run under the repository's bounded runner with the pinned
# toolchain. (2026-11-16)
#
# Bend 2.0.40 native binaries reserve a fixed multi-GiB VIRTUAL address
# span at startup (measured: a 45 KB hello binary fails under an 8192 MiB
# RLIMIT_AS and runs under 12288 MiB; resident RSS stays ~10 MiB). See
# toolchain/patches/README.md for the measured calibration table and the
# decision that --mem-mb 12288 stays the native fixture setting.
#
# Runtime options are passed via +RTS ... -RTS after the program path; a
# +RTS block flag is parsed by the runtime, program arguments follow
# -RTS. With no +RTS block the runtime defaults to the host CPU count,
# which needs proportionally more reservation for lane-heavy binaries.
# The pinned invocation used by scripts/conformance.py and
# scripts/native_fixture_build.ps1 is:
#   native_runner +RTS --threads 1 -RTS <hex-arg>
#
# Output contract: one line, the 64-char lowercase hex digest, newline.
# Exit code: 0 on success; 2 on usage/hex failure.
# ==============================================================================

def hex_nib.small(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

# lowercase hex emission only

def hex_nib(+n: U32) -> Char:
  hex_nib.small(n, U32.is_lt(n, 10))

def hex_str_go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case +b <> +t:
      hex_str_go(t, acc ++ SCon{hex_nib(U32.shrn(b, 4n)), SCon{hex_nib(U32.mod(b, 16)), SNil{}}})

def sha256_hex.go(m: Maybe<List<U32>>) -> Maybe<String>:
  match m:
    case Some{bs}:
      Some{hex_str_go(Hash.sha256(Common.byte_list_copy(bs)), SNil{})}
    case None{}:
      None{}

def sha256_hex(+input: String) -> Maybe<String>:
  sha256_hex.go(Bytes.from_hex(input))

def run_hex.go(m: Maybe<String>) -> IO(Unit):
  match m:
    case Some{hex}:
      IO.bind(Unit, Unit, IO.print(hex ++ "\n"), u => IO.exit(0))
    case None{}:
      IO.bind(Unit, Unit, IO.print("bad hex\n"), u => IO.exit(2))

def run_hex(+line: String) -> IO(Unit):
  run_hex.go(sha256_hex(line))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: native_runner <hex>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: native_runner <hex>\n"), u => IO.exit(2))
        case arg <> _:
          run_hex(arg)

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
