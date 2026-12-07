import Base
import ../library.bend as Library

# bsv-plan-public-api-v2-cli fresh-caller probe (retained check)
#
# A fresh, external caller that imports ONLY library.bend (no LAWS, no PROOF,
# no fixtures) type-checks the unified v2 public API surface, the versioned
# capability registry, and representative entrypoints across Primitives,
# Crypto, Script, Merkle/SPV, Transactions, Wallet, and Real Protocols.
# Run with `bend --check-only`.

def probe_version() -> U32:
  Library.library_version()

def probe_delivered_1001() -> Maybe<Library.Capability>:
  Library.capability(1001)

def probe_delivered_1004() -> Maybe<Library.Capability>:
  Library.capability(1004)

def probe_delivered_1005() -> Maybe<Library.Capability>:
  Library.capability(1005)

def probe_delivered_1008() -> Maybe<Library.Capability>:
  Library.capability(1008)

def probe_delivered_1() -> Maybe<Library.Capability>:
  Library.capability(1)

def probe_delivered_4() -> Maybe<Library.Capability>:
  Library.capability(4)

def probe_delivered_17() -> Maybe<Library.Capability>:
  Library.capability(17)

def probe_delivered_19() -> Maybe<Library.Capability>:
  Library.capability(19)

def probe_delivered_21() -> Maybe<Library.Capability>:
  Library.capability(21)

def probe_delivered_24() -> Maybe<Library.Capability>:
  Library.capability(24)

def probe_delivered_26() -> Maybe<Library.Capability>:
  Library.capability(26)

def probe_delivered_29() -> Maybe<Library.Capability>:
  Library.capability(29)

def probe_delivered_30() -> Maybe<Library.Capability>:
  Library.capability(30)

def probe_scope_shape() -> Library.Scope:
  Library.Scope{1, 1, 1, 1}

def probe_diagnostic() -> Library.LibraryDiagnostic:
  Library.unsupported("fresh caller: probe")

def probe_example_hmac() -> +List<U32>:
  Library.example_hmac()

def probe_example_sighash_flag() -> U32:
  Library.example_sighash_flag()

def probe_example_sighash_legacy() -> U32:
  _ = Library.example_sighash_legacy()
  1

def probe_example_checked_txid() -> U32:
  _ = Library.example_tx_txid()
  1

def probe_example_baskets() -> String:
  Library.example_baskets_normalize()

def probe_example_interface100() -> Nat:
  Library.example_interface_method_count()

def probe_example_spv_package() -> U32:
  _ = Library.example_spv_unanchored()
  1

def probe_example_messages() -> U32:
  _ = Library.example_messages_parse()
  1

def probe_example_certificates() -> U32:
  _ = Library.example_certificates_parse()
  1

def probe_example_asm_encode() -> U32:
  _ = Library.example_asm_encode()
  1

def probe_example_asm_decode() -> U32:
  _ = Library.example_asm_decode()
  1

def kernel_of(+s: Library.Scope) -> U32:
  match s:
    case Library.Scope{codec, validation, proof, kernel}:
      kernel

def capability_kernel(c: Library.Capability) -> U32:
  match c:
    case Library.Capability{code, brc, name, scope, delivered, note}:
      kernel_of(scope)

def registry_kernel_sum(caps: +List<Library.Capability>) -> U32:
  match caps:
    case Nil{}:
      0
    case +h <> +t:
      U32.add(capability_kernel(h), registry_kernel_sum(t))

def probe_registry() -> U32:
  registry_kernel_sum(Library.capabilities())
