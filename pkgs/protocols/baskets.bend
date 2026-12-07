import Base
import ./common.bend as Common
import ../wallet/amounts.bend as Amounts
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize

# ==============================================================================
# Basket records, BRC-66 removal/deletion and BRC-112 balance queries
# (bsv-plan-cat-baskets)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/wallet/0046.md   BRC-46 (Output Baskets; basket naming)
#   ReferenceRepos/BRCs/wallet/0066.md   BRC-66 (Output Basket Removal and Certificate Deletion)
#   ReferenceRepos/BRCs/wallet/0112.md   BRC-112 (Balance Baskets)
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#
# WHAT THIS MODULE IS
#   The named, typed boundary for three basket-adjacent record families:
#     1. BRC-66 records — Output Basket Removal Request/Response and
#        Certificate Deletion Request/Response. The two identity selectors
#        stay SEPARATE (outpoint: 32-byte txid + vout + basket name
#        vs certifier SEC key + serialNumber + certificateType), and the two
#        result shapes stay SEPARATE (BasketRemovalResult{removed} vs
#        CertificateDeletionResult{deleted}).
#     2. BRC-112 query grammar — one dispatcher over the caller-supplied
#        basket string:
#          "balance <target>"            -> OrdinaryBalance{target}
#            (ordinary balance query; the lower-case prefix and a single
#            space are required by BRC-112)
#          "balance p ⟨module⟩ ⟨basket⟩" -> Fail{BalancePrefixForbidden{}}
#            (BRC-112: never allowed, must be rejected)
#          "p ⟨module⟩ balance ⟨basket⟩" -> ModuleBalance{module, basket}
#            (may be implemented at module discretion; support is supplied
#            by the wallet through ModuleProfile, default Unsupported)
#          anything else                 -> OrdinaryListing{basket}
#            (normalized BRC-46 name)
#        Tracked-basket identifiers beginning with the lowercase "balance "
#        prefix (after BRC-46 normalization) are rejected everywhere in this
#        module (BalancePrefixForbidden{}): such a name is indistinguishable
#        from a balance query for the remainder.
#     3. BRC-112 results — ListOutputsResult{total_outputs: U64, outputs}
#        (ordinary listing, carries the outputs) and BalanceResult
#        (outputs ALWAYS empty, no BEEF, total_satoshis: U64). Balance
#        results carry no outputs field by construction; an ordinary empty
#        listing carries zero outputs with total_outputs 0 (legal).
#
# NUMERIC WIRE CONTRACT (BRC-112 §Module Balance Representation)
#   * The nonnegative aggregate (`totalOutputs`) is a **number** at the API
#     and JSON boundaries: exact through 2^53 on JavaScript, may round
#     above, JSON has no uint64 ceiling. This module carries the total as
#     checked two-word U64 and never truncates to a single limb.
#   * In the BRC-100 binary response, `totalOutputs` is the numeric VarInt
#     of any `listOutputs` result. This module exposes `total_varint`
#     (CompactSize encode) so the encoding boundary is testable; a numeric
#     value >= 2^64 does not fit the VarInt and MUST be answered with an
#     error. U64 overflow is exactly that case and is reported as
#     BalanceOverflow{}, never wrapped or saturated.
#   * Compute sums exactly: this module reuses Amounts.sum_wide (checked
#     two-word arithmetic with typed overflow detection). Empty baskets sum
#     to U64{0, 0} and are NOT an error.
#   * Unsupported module profiles, incapable adapters or exceeded resource
#     limits MUST produce explicit errors, never partial balances: modeled
#     as UnsupportedModuleProfile{} (supplied profile) and BalanceOverflow{}.
#
# WHAT THIS MODULE IS NOT
#   * No storage, no network, no permission system. BRC-66's wallet removes
#     /deletes; BRC-112's wallet aggregates across storage — both are
#     ADAPTER duties. This module validates records and query grammar only.
#   * No certificate signature or content validation (that is the
#     certificates contract family); the certificate deletion selector is
#     shape-checked only (33-byte SEC prefix, 32-byte serial, 32-byte type).
#   * No BRC-66 legacy BRC-56 framing and no BRC-112 module semantics: the
#     module profile is a typed value the host adapter supplies.
#   * No lowercasing/whitespace normalization BEYOND the BRC-46 rule already
#     checked in Amounts.normalize_brc46_name (leading/trailing whitespace
#     consumed; internal spacing kept; ASCII A-Z lowered). Nothing here was
#     invented.
# ==============================================================================

type BasketsError is Data:
  BadBasketName{}           # after BRC-46 normalization: empty, >300 UTF-8 bytes, or "p " prefix (BRC-46/BRC-99)
  BalancePrefixForbidden{}  # normalized name (or query remainder) begins with lowercase "balance ", or the query form is "balance p …" (BRC-112)
  BadOutpoint{}             # txid not exactly 32 bytes (vout travels as U32)
  BadCertifier{}            # certifier not a 33-byte compressed SEC key (02/03 prefix)
  BadSerialNumber{}         # certificate serial not exactly 32 bytes
  BadCertificateType{}      # certificate type not exactly 32 bytes
  BadOutput{}               # an output record is malformed (txid not 32 bytes)
  UnsupportedModuleProfile{}   # supplied module profile is unsupported; explicit error, never a partial balance
  BalanceOverflow{}         # aggregate exceeds the supported VarInt/U64 limit (>= 2^64), or checked add overflowed
  BadModuleQuery{}          # "p <module> balance <basket>" does not tokenize as exactly four nonempty tokens
  BadBalanceQuery{}         # caller used the ordinary-balance entry on a non-"balance "-prefixed input
  MissingDependency{}

type BasketRemovalRequest is Data:
  BasketRemovalRequest{txid: +List<U32>, vout: U32, basket: String}

type CertificateDeletionRequest is Data:
  CertificateDeletionRequest{certifier: +List<U32>, serial_number: +List<U32>, certificate_type: +List<U32>}

# BRC-66 responses: the two success shapes stay separate by construction.
type BasketRemovalResult is Data:
  BasketRemovalResult{removed: Bool}

type CertificateDeletionResult is Data:
  CertificateDeletionResult{deleted: Bool}

type BasketOutput is Data:
  BasketOutput{txid: +List<U32>, vout: U32, satoshis: U64.U64}

type ListOutputsResult is Data:
  ListOutputsResult{total_outputs: U64.U64, outputs: +List<BasketOutput>}

# BRC-112 balance result: no outputs, no BEEF, numeric total.
type BalanceResult is Data:
  BalanceResult{total_satoshis: U64.U64}

# The BRC-112 query dispatcher's outcome.
type QueryKind is Data:
  OrdinaryListing{basket: String}
  OrdinaryBalance{basket: String}
  ModuleBalance{module: String, basket: String}

# The wallet's supplied module-profile decision (ADAPTER input, not a fact
# this module can establish).
type ModuleProfile is Data:
  SupportedModule{module: String}     # host declares support for this module's balance profile
  UnsupportedModule{module: String}   # host declares no support; queries MUST fail explicitly

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def exactly(+n: Nat, +xs: +List<U32>) -> Bool:
  Nat.is_eq(List.length(&2, U32, xs), n)

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{x}, t}:
      x <> codepoints(t)

def starts_with_go(+bs: +List<U32>, +prefix: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      match prefix:
        case Nil{}:
          True{}
        case +p <> pt:
          False{}
    case +b <> t:
      match prefix:
        case Nil{}:
          True{}
        case +p <> pt:
          U32.is_eq(b, p) && starts_with_go(t, pt)

def starts_with(+bs: +List<U32>, +prefix: +List<U32>) -> Bool:
  starts_with_go(bs, prefix)

def starts_balance(+s: String) -> Bool:
  starts_with(codepoints(s), [98, 97, 108, 97, 110, 99, 101, 32])

def starts_p(+s: String) -> Bool:
  starts_with(codepoints(s), [112, 32])

# Drop the first 8 code points of s (every caller has proven the prefix).
def drop_balance_go(+fuel: Nat, +s: String) -> String:
  match fuel:
    case 0n:
      s
    case 1n+p:
      match s:
        case SCon{_, rest}:
          drop_balance_go(p, rest)
        case SNil{}:
          SNil{}

def drop_balance(+s: String) -> String:
  drop_balance_go(8n, s)

# Split on single spaces (0x20); empty tokens are preserved so malformed
# input is rejected rather than silently re-lexed.
def split_tokens_go(+s: String, +acc: +List<String>, +cur: String) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, acc, [cur])
    case SCon{Chr{32}, rest}:
      split_tokens_go(rest, List.append(&2, String, acc, [cur]), SNil{})
    case SCon{c, rest}:
      split_tokens_go(rest, acc, cur ++ SCon{c, SNil{}})

def split_tokens(+s: String) -> +List<String>:
  split_tokens_go(s, Nil{}, SNil{})

def chars_eq(+c1: Char, +c2: Char) -> Bool:
  match c1 c2:
    case Chr{x} Chr{y}:
      U32.is_eq(x, y)

def string_eq.go(+a: String, +b: String, +eq: Bool) -> Bool:
  match a b:
    case SNil{} SNil{}:
      eq
    case SNil{} _:
      False{}
    case _ SNil{}:
      False{}
    case SCon{c1, t1} SCon{c2, t2}:
      string_eq.go(t1, t2, eq && chars_eq(c1, c2))

def string_eq(+a: String, +b: String) -> Bool:
  string_eq.go(a, b, True{})

def string_len(+s: String) -> Nat:
  match s:
    case SNil{}:
      0n
    case SCon{_, t}:
      (1n + string_len(t) : Nat)

def nonempty_str(+s: String) -> Bool:
  Nat.is_le(1n, string_len(s))

# ==============================================================================
# BRC-46 tracked-basket name boundary (reuses Amounts.normalize_brc46_name /
# valid_brc46_name; a normalized name beginning with "balance " is reserved
# for balance queries and rejected for tracked use)
# ==============================================================================

def tracked_balance_prefix(+s: String) -> Bool:
  starts_balance(Amounts.normalize_brc46_name(s))

def tracked_name.go(+prefixed: Bool, +valid: Bool, +raw: String) -> Result<&2, &2, BasketsError, String>:
  match prefixed:
    case True{}:
      Fail{BalancePrefixForbidden{}}
    case False{}:
      match valid:
        case True{}:
          Done{Amounts.normalize_brc46_name(raw)}
        case False{}:
          Fail{BadBasketName{}}

def tracked_name(+s: String) -> Result<&2, &2, BasketsError, String>:
  tracked_name.go(tracked_balance_prefix(s), Amounts.valid_brc46_name(s), s)

# ==============================================================================
# 1. BRC-66 — Output Basket Removal Request (identity selector A)
# ==============================================================================

def removal_request.go(+txid_ok: Bool, +basket: Result<&2, &2, BasketsError, String>, +txid: +List<U32>, +vout: U32) -> Result<&2, &2, BasketsError, BasketRemovalRequest>:
  match txid_ok:
    case False{}:
      Fail{BadOutpoint{}}
    case True{}:
      match basket:
        case Fail{e}:
          Fail{e}
        case Done{norm}:
          Done{BasketRemovalRequest{txid, vout, norm}}

def removal_request(+txid: +List<U32>, +vout: U32, +basket: String) -> Result<&2, &2, BasketsError, BasketRemovalRequest>:
  removal_request.go(Common.hash32_ok(txid), tracked_name(basket), txid, vout)

def removal_result(+removed: Bool) -> BasketRemovalResult:
  BasketRemovalResult{removed}

# ==============================================================================
# 2. BRC-66 — Certificate Deletion Request (identity selector B)
# ==============================================================================

def certifier_prefix_ok(+sec: +List<U32>) -> Bool:
  match sec:
    case +p <> _:
      U32.is_eq(p, 2) || U32.is_eq(p, 3)
    case Nil{}:
      False{}

def deletion_cert_gate.go(+ok: Bool) -> Result<&2, &2, BasketsError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadCertifier{}}

def deletion_serial_gate.go(+ok: Bool) -> Result<&2, &2, BasketsError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadSerialNumber{}}

def deletion_type_gate.go(+ok: Bool) -> Result<&2, &2, BasketsError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadCertificateType{}}

def deletion_request.go(+c: Result<&2, &2, BasketsError, Unit>, +s: Result<&2, &2, BasketsError, Unit>, +t: Result<&2, &2, BasketsError, Unit>, +certifier: +List<U32>, +serial_number: +List<U32>, +certificate_type: +List<U32>) -> Result<&2, &2, BasketsError, CertificateDeletionRequest>:
  match c:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match s:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match t:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              Done{CertificateDeletionRequest{certifier, serial_number, certificate_type}}

def deletion_request(+certifier: +List<U32>, +serial_number: +List<U32>, +certificate_type: +List<U32>) -> Result<&2, &2, BasketsError, CertificateDeletionRequest>:
  deletion_request.go(
    deletion_cert_gate.go(exactly(33n, certifier) && certifier_prefix_ok(certifier) && Common.bytes_ok(certifier)),
    deletion_serial_gate.go(Common.hash32_ok(serial_number)),
    deletion_type_gate.go(Common.hash32_ok(certificate_type)),
    certifier, serial_number, certificate_type)

def deletion_result(+deleted: Bool) -> CertificateDeletionResult:
  CertificateDeletionResult{deleted}

# ==============================================================================
# 3. BRC-112 — ordinary listing results
# ==============================================================================

def output_gate.go(+txid_ok: Bool) -> Result<&2, &2, BasketsError, Unit>:
  match txid_ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadOutput{}}

def basket_output.go(+g: Result<&2, &2, BasketsError, Unit>, +txid: +List<U32>, +vout: U32, +satoshis: U64.U64) -> Result<&2, &2, BasketsError, BasketOutput>:
  match g:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{BasketOutput{txid, vout, satoshis}}

def basket_output(+txid: +List<U32>, +vout: U32, +satoshis: U64.U64) -> Result<&2, &2, BasketsError, BasketOutput>:
  basket_output.go(output_gate.go(Common.hash32_ok(txid)), txid, vout, satoshis)

def outputs_ok(+outputs: +List<BasketOutput>) -> Bool:
  match outputs:
    case Nil{}:
      True{}
    case +h <> t:
      match h:
        case BasketOutput{txid, +vout, +satoshis}:
          Common.hash32_ok(txid) && outputs_ok(t)

def list_outputs_result.go(+outputs_okb: Bool, +outputs: +List<BasketOutput>, +total_outputs: U64.U64) -> Result<&2, &2, BasketsError, ListOutputsResult>:
  match outputs_okb:
    case True{}:
      Done{ListOutputsResult{total_outputs, outputs}}
    case False{}:
      Fail{BadOutput{}}

def list_outputs_result(+total_outputs: U64.U64, +outputs: +List<BasketOutput>) -> Result<&2, &2, BasketsError, ListOutputsResult>:
  list_outputs_result.go(outputs_ok(outputs), outputs, total_outputs)

# ==============================================================================
# 4. BRC-112 — query grammar and balance results
# ==============================================================================

def balance_target.go(+nonempty: Bool, +p_prefixed: Bool, +valid: Bool, +remainder: String) -> Result<&2, &2, BasketsError, String>:
  match nonempty:
    case False{}:
      Fail{BadBasketName{}}
    case True{}:
      match p_prefixed:
        case True{}:
          Fail{BalancePrefixForbidden{}}
        case False{}:
          match valid:
            case True{}:
              Done{Amounts.normalize_brc46_name(remainder)}
            case False{}:
              Fail{BadBasketName{}}

def balance_target(+remainder: String) -> Result<&2, &2, BasketsError, String>:
  balance_target.go(nonempty_str(remainder), starts_p(Amounts.normalize_brc46_name(remainder)), Amounts.valid_brc46_name(remainder), remainder)

def module_query.check(+ok: Bool, +m: String, +t: String) -> Result<&2, &2, BasketsError, QueryKind>:
  match ok:
    case True{}:
      Done{ModuleBalance{m, t}}
    case False{}:
      Fail{BadModuleQuery{}}

def module_query.go(+tokens: +List<String>) -> Result<&2, &2, BasketsError, QueryKind>:
  match tokens:
    case +p <> +rest:
      match rest:
        case +m <> +rest2:
          match rest2:
            case +bal <> +rest3:
              match rest3:
                case +tgt <> Nil{}:
                  +m_n = Amounts.normalize_brc46_name(m)
                  +t_n = Amounts.normalize_brc46_name(tgt)
                  module_query.check(nonempty_str(m_n) && string_eq(bal, "balance") && nonempty_str(t_n) && notb(starts_balance(t_n)), m_n, t_n)
                case _:
                  Fail{BadModuleQuery{}}
            case _:
              Fail{BadModuleQuery{}}
        case _:
          Fail{BadModuleQuery{}}
    case _:
      Fail{BadModuleQuery{}}

def module_query(+raw: String) -> Result<&2, &2, BasketsError, QueryKind>:
  module_query.go(split_tokens(raw))

def query_kind.balance.go(+t: Result<&2, &2, BasketsError, String>) -> Result<&2, &2, BasketsError, QueryKind>:
  match t:
    case Fail{e}:
      Fail{e}
    case Done{target}:
      Done{OrdinaryBalance{target}}

def query_kind.balance(+remainder: String) -> Result<&2, &2, BasketsError, QueryKind>:
  query_kind.balance.go(balance_target(remainder))

def query_kind.plain.go(+p_prefixed: Bool, +valid: Bool, +norm: String, +raw: String) -> Result<&2, &2, BasketsError, QueryKind>:
  match p_prefixed:
    case True{}:
      module_query(raw)
    case False{}:
      match valid:
        case True{}:
          Done{OrdinaryListing{norm}}
        case False{}:
          Fail{BadBasketName{}}

def query_kind.plain(+raw: String) -> Result<&2, &2, BasketsError, QueryKind>:
  +norm = Amounts.normalize_brc46_name(raw)
  query_kind.plain.go(starts_p(norm), Amounts.valid_brc46_name(raw), norm, raw)

def query_kind.go(+prefixed: Bool, +raw: String) -> Result<&2, &2, BasketsError, QueryKind>:
  match prefixed:
    case True{}:
      query_kind.balance(drop_balance(raw))
    case False{}:
      query_kind.plain(raw)

def query_kind(+raw: String) -> Result<&2, &2, BasketsError, QueryKind>:
  query_kind.go(starts_balance(raw), raw)

# ==============================================================================
# 5. BRC-112 — supported amount limit and the VarInt wire contract
# ==============================================================================

def sum_balance.go(+r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, BasketsError, U64.U64>:
  match r:
    case Done{t}:
      Done{t}
    case Fail{_}:
      Fail{BalanceOverflow{}}

def sum_balance(+candidates: +List<Amounts.WideCandidate>) -> Result<&2, &2, BasketsError, U64.U64>:
  # Empty set sums to U64{0, 0} and is NOT an error (BRC-112: empty balance
  # is reported as a zero numeric total, with no outputs).
  sum_balance.go(Amounts.sum_wide(candidates))

def empty_balance_result() -> BalanceResult:
  BalanceResult{U64.U64{0, 0}}

def balance_result(+total: U64.U64) -> BalanceResult:
  # Outputs are absent by construction; there is no BEEF field (BRC-112).
  BalanceResult{total}

def total_varint(+total: U64.U64) -> +List<U32>:
  # The binary-wire form of totalOutputs is the numeric VarInt of any
  # listOutputs result (BRC-112 §Module Balance Representation). A numeric
  # value >= 2^64 does not fit; sums above U64 are rejected before this
  # point by sum_balance.
  CompactSize.encode(total)

def module_profile_supported(+profile: ModuleProfile) -> Result<&2, &2, BasketsError, String>:
  match profile:
    case SupportedModule{module}:
      Done{module}
    case UnsupportedModule{_}:
      Fail{UnsupportedModuleProfile{}}

# ==============================================================================
# 6. Explicit ports with typed unavailable results
# ==============================================================================

type BasketsPort is Data:
  Available{}
  Unavailable{}

def storage_port_availability() -> BasketsPort:
  Unavailable{}

def permission_port_availability() -> BasketsPort:
  Unavailable{}

def certificate_store_port_availability() -> BasketsPort:
  Unavailable{}

def module_aggregation_port_availability() -> BasketsPort:
  Unavailable{}

def needed_backend_result() -> Result<&2, &2, BasketsError, Unit>:
  Fail{MissingDependency{}}
