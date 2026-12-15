import Base
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Validated
import ../crypto/brc43_contract.bend as Brc43
import ../crypto/brc42_limb.bend as Brc42
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as Prevout
import ../script/templates.bend as Templates
import ./common.bend as Common
import ./overlay_sessions.bend as Sessions
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage
import ../transactions/atomic_beef.bend as Atomic
import ../transactions/beef_wire.bend as Wire
import ../transactions/beef_validate.bend as Graph
import ./private_remittance.bend as Remittance

# ==============================================================================
# BRC-177 / BRC-181 / BRC-204 spend policy boundary (bsv-plan-cat-spend-policy)
# References: ReferenceRepos/BRCs/wallet/0177.md (BRC-177 noSend expiry)
#             ReferenceRepos/BRCs/wallet/0181.md (BRC-181 autonomous spend policy)
#             ReferenceRepos/BRCs/wallet/0204.md (BRC-204 agent allowances)
#
# WHAT THIS MODULE IS
#   * BRC-177 expiry labels `p nosend expiry seconds <d>` / `timestamp <t>` /
#     `blockheight <h>` / `never`, parsed from raw label bytes with canonical
#     base-10 values (1..20 digits, no leading zeros unless the value is "0")
#     and an enforced `duration > 0` for seconds mode.
#   * BRC-177 expiry decision over SUPPLIED time/height: is the protected
#     action's expiry passed at the supplied `now`/`observed_height`?
#   * BRC-181 canonical destination and payout facts derived from typed wallet outputs.
#   * BRC-181 enforcement pipeline over SUPPLIED ledger/policy/origin data,
#     with the normative first-failure-wins order and the normative reason
#     prefixes (frozen -> expiry -> origin binding -> per-tx cap -> allowlist
#     -> per-destination cap -> period cap -> rate limit -> total budget ->
#     circuit breaker). Verdicts ALLOW_AUTO | ESCALATE | REJECT are distinct.
#     The local zero-window validity guards run after frozen/expiry
#     (checks 1-2) and before origin binding, so checks 1-2 keep their
#     documented first-failure reasons on a zero-window PolicyRecord.
#   * BRC-181 S5.3 post-build fee re-check (`decide_spend_post_build`):
#     the five ordered checks over an explicit `FeeKnowledge` sum
#     (UNKNOWN / non-integer -> "fee could not be determined", negative
#     -> "negative fee rejected", fee > signed max_fee -> "fee cap
#     exceeded", then period and budget re-runs with checked U64 sums).
#     A builder reporting no fee (`NoFeeTracking`) is kept distinct
#     from `UnknownFee`; UNKNOWN is never read as 0. `max_fee` is taken
#     from the verified envelope payload (`envelope_max_fee`), never
#     inserted into the signed wire format or defaulted. On refusal the
#     ledger is returned unchanged (release + no debit); on allowance
#     `period_spent`/`spent_total` are debited by total+fee exactly
#     once. Lock, reservation holding, signing and broadcast stay host
#     obligations.
#   * BRC-204 allowance records: allowanceId (>= 16 bytes), lifetime cap as
#     U64 with an exact-limit boundary, expiry after `expiresAt`, swept
#     rejection, payee permitted check against a supplied list.
#   * Amounts are U64 (never Nat), arithmetic is Result-checked, wrap-safe.
#   * Expiry equality is fail-closed: a request is expired AT the deadline.
#
# WHAT THIS MODULE IS NOT
#   * BRC-181 signed policy loading uses a wallet-pinned issuer and account.
#   * No network broadcast, no persistence, no clock reads, no wallet UI.
#   * Signed policy JSON is parsed and canonicalized before ECDSA verification.
# ==============================================================================

# --------------------------------------------------------------------------
# Boolean/Nat helpers (small, in file order)
# --------------------------------------------------------------------------

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool,  +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool,  +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def eq_nat.go(+a: Nat, +b: Nat, +acc: Bool) -> Bool:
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

def eq_nat(+a: Nat, +b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def le_nat.go(+a: Nat, +b: Nat, +acc: Bool) -> Bool:
  match a:
    case 0n:
      acc
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat.go(p, q, acc)

def le_nat(+a: Nat, +b: Nat) -> Bool:
  le_nat.go(a, b, True{})

def gt_nat.go(+a: Nat, +b: Nat, +acc: Bool) -> Bool:
  match a:
    case 0n:
      False{}
    case 1n+p:
      match b:
        case 0n:
          True{}
        case 1n+q:
          gt_nat.go(p, q, acc)

def gt_nat(+a: Nat, +b: Nat) -> Bool:
  gt_nat.go(a, b, False{})

# --------------------------------------------------------------------------
# BRC-181 §§3.1, 3.2 and 5.1: facts from actual createAction outputs
# --------------------------------------------------------------------------

type PolicyScriptInput is Data:
  PolicyRawScript{bytes: +List<U32>}
  PolicyEncodedScript{text: String}

type PolicyOutput is Data:
  PolicyOutput{script: PolicyScriptInput, satoshis: U64.U64}

type PolicyOutputFacts is Data:
  PolicyOutputFacts{payout: U64.U64, destinations: +List<String>}

type PolicyOutputError is Data:
  MalformedPolicyScript{}
  ValueOnDataOutput{}
  TooManyPolicyOutputs{}
  PolicyPayoutOverflow{}

type PolicyOutputKind is Data:
  PolicyDataOutput{}
  PolicyPayingOutput{destination: String}

def policy_hex_push(decoded: Maybe<U32>, +rev: +List<U32>) -> Maybe<+List<U32>>:
  match decoded:
    case Some{byte}:
      Some{byte <> rev}
    case None{}:
      None{}

# Accumulate decoded bytes so large scripts can be decoded on the JS backend.
def policy_hex_decode(+text: String, acc: Maybe<+List<U32>>) -> Maybe<+List<U32>>:
  match text acc:
    case _ None{}:
      None{}
    case SNil{} Some{rev}:
      Some{List.reverse(&2, U32, rev)}
    case SCon{a, SCon{b, rest}} Some{rev}:
      policy_hex_decode(rest, policy_hex_push(Bytes.from_hex.pair_value(a, b), rev))
    case SCon{_, SNil{}} Some{_}:
      None{}

def policy_script_base64(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, PolicyOutputError, +List<U32>>:
  match decoded:
    case Done{bytes}:
      Done{bytes}
    case Fail{_}:
      Fail{MalformedPolicyScript{}}

def policy_script_text(hex: Maybe<+List<U32>>, +text: String) -> Result<&2, &2, PolicyOutputError, +List<U32>>:
  match hex:
    case Some{bytes}:
      Done{bytes}
    case None{}:
      policy_script_base64(Common.b64_decode(text))

def policy_script_raw(valid: Bool, +bytes: +List<U32>) -> Result<&2, &2, PolicyOutputError, +List<U32>>:
  match valid:
    case True{}:
      Done{bytes}
    case False{}:
      Fail{MalformedPolicyScript{}}

def policy_script_bytes(input: PolicyScriptInput) -> Result<&2, &2, PolicyOutputError, +List<U32>>:
  match input:
    case PolicyEncodedScript{+text}:
      policy_script_text(policy_hex_decode(text, Some{[]}), text)
    case PolicyRawScript{+bytes}:
      policy_script_raw(Common.bytes_ok(bytes), bytes)

def policy_script_destination(+bytes: +List<U32>) -> PolicyOutputKind:
  PolicyPayingOutput{"script:" ++ Sessions.hex_encode(Hash.sha256(bytes))}

def policy_destination_p2pkh(lock: Result<&2, &2, Common.Diagnostic, Templates.P2pkhLock>, +bytes: +List<U32>) -> PolicyOutputKind:
  match lock:
    case Done{Templates.P2pkhLock{Templates.Hash160{hash}}}:
      PolicyPayingOutput{"p2pkh:" ++ Sessions.hex_encode(hash)}
    case Fail{_}:
      policy_script_destination(bytes)

def policy_destination_length(p2pkh_length: Bool, +bytes: +List<U32>) -> PolicyOutputKind:
  match p2pkh_length:
    case True{}:
      policy_destination_p2pkh(Templates.recognize_p2pkh_lock_bytes(bytes), bytes)
    case False{}:
      policy_script_destination(bytes)

def policy_destination(+bytes: +List<U32>) -> PolicyOutputKind:
  match bytes:
    case 106 <> _:
      PolicyDataOutput{}
    case 0 <> 106 <> _:
      PolicyDataOutput{}
    case _:
      policy_destination_length(Common.exactly_n(25n, bytes), bytes)

def policy_output_total(total: Result<&2, &2, U64.AmountError, U64.U64>, +destinations: +List<String>) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  match total:
    case Done{payout}:
      Done{PolicyOutputFacts{payout, destinations}}
    case Fail{_}:
      Fail{PolicyPayoutOverflow{}}

def policy_output_data(zero: Bool, +facts: PolicyOutputFacts) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  match zero:
    case True{}:
      Done{facts}
    case False{}:
      Fail{ValueOnDataOutput{}}

def policy_output_step(kind: PolicyOutputKind, satoshis: U64.U64, +facts: PolicyOutputFacts) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  match kind:
    case PolicyDataOutput{}:
      policy_output_data(U64.is_zero(satoshis), facts)
    case PolicyPayingOutput{destination}:
      match facts:
        case PolicyOutputFacts{payout, destinations}:
          policy_output_total(U64.add(payout, satoshis), destination <> destinations)

def policy_output_next(script: Result<&2, &2, PolicyOutputError, +List<U32>>, satoshis: U64.U64, +facts: PolicyOutputFacts) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  match script:
    case Fail{error}:
      Fail{error}
    case Done{bytes}:
      policy_output_step(policy_destination(bytes), satoshis, facts)

def policy_outputs_go(+outputs: +List<PolicyOutput>, acc: Result<&2, &2, PolicyOutputError, PolicyOutputFacts>) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  match outputs acc:
    case _ Fail{error}:
      Fail{error}
    case Nil{} Done{PolicyOutputFacts{payout, rev}}:
      Done{PolicyOutputFacts{payout, List.reverse(&2, String, rev)}}
    case PolicyOutput{script, satoshis} <> rest Done{facts}:
      policy_outputs_go(rest, policy_output_next(policy_script_bytes(script), satoshis, facts))

def policy_outputs_fit(room: Nat, +outputs: +List<PolicyOutput>) -> Bool:
  match room outputs:
    case _ Nil{}:
      True{}
    case 0n _ <> _:
      False{}
    case 1n+left _ <> rest:
      policy_outputs_fit(left, rest)

def policy_outputs_bounded(fits: Bool, +outputs: +List<PolicyOutput>) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  match fits:
    case True{}:
      policy_outputs_go(outputs, Done{PolicyOutputFacts{U64.U64{0, 0}, []}})
    case False{}:
      Fail{TooManyPolicyOutputs{}}

# Check length before decoding any script. The typed caller supplies integral,
# nonnegative U64 amounts. Keep destination order and multiplicity for policy checks.
def parse_policy_outputs(+outputs: +List<PolicyOutput>) -> Result<&2, &2, PolicyOutputError, PolicyOutputFacts>:
  policy_outputs_bounded(policy_outputs_fit(1024n, outputs), outputs)


# --------------------------------------------------------------------------
# U64 comparisons via Base Cmp
# --------------------------------------------------------------------------

def u64_eq.chk(+c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def u64_eq(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_eq.chk(U64.cmp_u64(a, b))

def u64_gt.chk(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def u64_gt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_gt.chk(U64.cmp_u64(a, b))

def u64_ge.chk(+c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case EQ{}:
      True{}
    case LT{}:
      False{}

def u64_ge(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_ge.chk(U64.cmp_u64(a, b))

def u64_lt.chk(+c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def u64_lt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_lt.chk(U64.cmp_u64(a, b))

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def u64_one() -> U64.U64:
  U64.U64{1, 0}

# --------------------------------------------------------------------------
# Checked addition with fail-closed overflow (BRC-181 uses U64 checked math)
# --------------------------------------------------------------------------

def u64_add_ok.go(+a: U64.U64, +b: U64.U64,  r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{v}:
      Some{v}
    case Fail{_}:
      None{}

def u64_add_ok(+a: U64.U64, +b: U64.U64) -> Maybe<&2, U64.U64>:
  u64_add_ok.go(a, b, U64.add(a, b))

def u64_add_or_max.go(+a: U64.U64, +b: U64.U64,  r: Result<&2, &2, U64.AmountError, U64.U64>, +fallback: U64.U64) -> U64.U64:
  match r:
    case Done{v}:
      v
    case Fail{_}:
      fallback

def u64_add_or_max(+a: U64.U64, +b: U64.U64, +fallback: U64.U64) -> U64.U64:
  u64_add_or_max.go(a, b, U64.add(a, b), fallback)

def u64_sub_ok.go(+a: U64.U64, +b: U64.U64,  r: Result<&2, &2, U64.AmountError, U64.U64>) -> Maybe<&2, U64.U64>:
  match r:
    case Done{v}:
      Some{v}
    case Fail{_}:
      None{}

# --------------------------------------------------------------------------
# Byte helpers
# --------------------------------------------------------------------------

def u64_sub_ok(+a: U64.U64, +b: U64.U64) -> Maybe<&2, U64.U64>:
  u64_sub_ok.go(a, b, U64.sub(a, b))

def bytes_eq.go(+a: +List<U32>,  +b: +List<U32>,  +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _ <> _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>,  +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_starts_with.go(+bs: +List<U32>,  +pre: +List<U32>, +acc: Bool) -> Bool:
  match bs:
    case Nil{}:
      match pre:
        case Nil{}:
          acc
        case Con{_, _}:
          False{}
    case +bh <> bt:
      match pre:
        case Nil{}:
          acc
        case Con{+h, t}:
          bytes_starts_with.go(bt, t, andb(acc, U32.is_eq(bh, h)))

def bytes_starts_with(+bs: +List<U32>,  +pre: +List<U32>) -> Bool:
  bytes_starts_with.go(bs, pre, True{})

def at_least_n(+target: Nat,  +bs: +List<U32>) -> Bool:
  le_nat(target, List.length(&2, U32, bs))

def at_most_n(+target: Nat,  +bs: +List<U32>) -> Bool:
  le_nat(List.length(&2, U32, bs), target)

def drop_prefix.go(+n: Nat,  +xs: +List<U32>) -> +List<U32>:
  match n:
    case 0n:
      xs
    case 1n+p:
      match xs:
        case Nil{}:
          Nil{}
        case +_ <> t:
          drop_prefix.go(p, t)

def drop_prefix(+n: Nat,  +xs: +List<U32>) -> +List<U32>:
  drop_prefix.go(n, xs)

# --------------------------------------------------------------------------
# Canonical unsigned decimal parser (BRC-177/BRC-181 canonical form)
# --------------------------------------------------------------------------

type ParseDecError is Data:
  EmptyValue{}
  BadDigit{}
  LeadingZero{}
  TooLarge{}

type ParseDecResult is Data:
  ParseDecOk{value: U64.U64}
  ParseDecFail{error: ParseDecError}

def digit_ok_d(+b: U32) -> Bool:
  andb(andb(le_nat(48n, U32.to_nat(b)), le_nat(U32.to_nat(b), 57n)), True{})

def all_digits_d.go(+xs: +List<U32>, +ok: Bool) -> Bool:
  match xs:
    case Nil{}:
      ok
    case +h <> t:
      all_digits_d.go(t, andb(ok, digit_ok_d(h)))

def all_digits_d(+xs: +List<U32>) -> Bool:
  all_digits_d.go(xs, True{})

def parse_dec.lead2(+xs: +List<U32>, +is_zero: Bool) -> Bool:
  match is_zero:
    case False{}:
      True{}
    case True{}:
      eq_nat(List.length(&2, U32, xs), 1n)

def parse_dec.lead(+f: U32,  +xs: +List<U32>) -> Bool:
  parse_dec.lead2(xs, U32.is_eq(f, 48))

def parse_dec.canonical(+xs: +List<U32>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case +h <> _:
      parse_dec.lead(h, xs)

def u64_add_or_max_digits(+x: U64.U64,  +y: U64.U64) -> U64.U64:
  u64_add_or_max(x, y, U64.U64{4294967295, 4294967295})

def u64_mul_small(+x: U64.U64,  +k: Nat) -> U64.U64:
  match k:
    case 0n:
      u64_zero()
    case 1n:
      x
    case 1n+p:
      u64_add_or_max_digits(x, u64_mul_small(x, p))

def u64_digits.go(+xs: +List<U32>,  +acc: U64.U64) -> U64.U64:
  match xs:
    case Nil{}:
      acc
    case +h <> t:
      u64_digits.go(t, u64_add_or_max_digits(u64_mul_small(acc, 10n), U64.U64{U32.sub(h, 48), 0}))

def u64_mul_ten(+x: U64.U64) -> U64.U64:
  u64_mul_small(x, 10n)

def parse_dec.total(+xs: +List<U32>) -> Bool:
  all_digits_d(xs)

def parse_dec.dispatch4(+xs: +List<U32>, +canonical: Bool) -> ParseDecResult:
  match canonical:
    case False{}:
      ParseDecFail{LeadingZero{}}
    case True{}:
      ParseDecOk{u64_digits.go(xs, u64_zero())}

# --------------------------------------------------------------------------
# BRC-177 — noSend expiry labels and decision
# --------------------------------------------------------------------------

def parse_dec.dispatch3(+xs: +List<U32>, +digits: Bool, +canonical: Bool) -> ParseDecResult:
  match digits:
    case False{}:
      ParseDecFail{BadDigit{}}
    case True{}:
      parse_dec.dispatch4(xs, canonical)

def parse_dec.dispatch2(+xs: +List<U32>, +len_ok: Bool, +digits: Bool, +canonical: Bool) -> ParseDecResult:
  match len_ok:
    case False{}:
      ParseDecFail{TooLarge{}}
    case True{}:
      parse_dec.dispatch3(xs, digits, canonical)

def parse_dec.dispatch(+xs: +List<U32>, +len_ok: Bool, +nonempty: Bool, +digits: Bool, +canonical: Bool) -> ParseDecResult:
  match nonempty:
    case False{}:
      ParseDecFail{EmptyValue{}}
    case True{}:
      parse_dec.dispatch2(xs, len_ok, digits, canonical)

def parse_dec(+xs: +List<U32>) -> ParseDecResult:
  parse_dec.dispatch(xs, at_most_n(18n, xs), at_least_n(1n, xs), all_digits_d(xs), parse_dec.canonical(xs))

type ExpiryMode is Data:
  ExpirySeconds{duration: U64.U64}
  ExpiryTimestamp{at: U64.U64}
  ExpiryBlockheight{height: U64.U64}
  ExpiryNever{}

type ExpiryRecord is Data:
  ExpiryRecord{mode: ExpiryMode, activated_at: U64.U64, now: U64.U64, observed_height: U64.U64}

type ExpiryVerdict is Data:
  Active{}
  Expired{reason: String}

def expiry_seconds.decide.mx1(+now: U64.U64,  +deadline: U64.U64, +mval: Bool) -> ExpiryVerdict:
  match mval:
    case True{}:
      Expired{"expired by seconds duration"}
    case False{}:
      Active{}

def expiry_seconds.decide(+now: U64.U64,  +deadline: U64.U64) -> ExpiryVerdict:
  expiry_seconds.decide.mx1(now, deadline, u64_ge(now, deadline))

def expiry_seconds.checked(+activated_at: U64.U64,  +duration: U64.U64,  +now: U64.U64,  r: Maybe<&2, U64.U64>) -> ExpiryVerdict:
  match r:
    case None{}:
      Expired{"activated_at+duration overflow; fail closed"}
    case Some{deadline}:
      expiry_seconds.decide(now, deadline)

def expiry_seconds(+activated_at: U64.U64,  +duration: U64.U64,  +now: U64.U64) -> ExpiryVerdict:
  expiry_seconds.checked(activated_at, duration, now, u64_add_ok(activated_at, duration))

def expiry_now.mx2(+at: U64.U64,  +now: U64.U64, +mval: Bool) -> ExpiryVerdict:
  match mval:
    case True{}:
      Expired{"expired by absolute timestamp"}
    case False{}:
      Active{}

def expiry_now(+at: U64.U64,  +now: U64.U64) -> ExpiryVerdict:
  expiry_now.mx2(at, now, u64_ge(now, at))

def expiry_height.mx3(+height: U64.U64,  +observed_height: U64.U64, +mval: Bool) -> ExpiryVerdict:
  match mval:
    case True{}:
      Expired{"expired by block height"}
    case False{}:
      Active{}

def expiry_height(+height: U64.U64,  +observed_height: U64.U64) -> ExpiryVerdict:
  expiry_height.mx3(height, observed_height, u64_ge(observed_height, height))

# ---- noSend label parser: `p nosend expiry seconds <d>` / `timestamp <t>` /
# ---- `blockheight <h>` / `never` (exactly one expiry label per root)

def expiry_decision.go(+mode: ExpiryMode,  +activated_at: U64.U64,  +now: U64.U64,  +observed_height: U64.U64) -> ExpiryVerdict:
  match mode:
    case ExpirySeconds{duration}:
      expiry_seconds(activated_at, duration, now)
    case ExpiryTimestamp{at}:
      expiry_now(at, now)
    case ExpiryBlockheight{height}:
      expiry_height(height, observed_height)
    case ExpiryNever{}:
      Active{}

def expiry_decision(+r: ExpiryRecord) -> ExpiryVerdict:
  match r:
    case ExpiryRecord{mode, activated_at, now, observed_height}:
      expiry_decision.go(mode, activated_at, now, observed_height)

type NosendExpiryMode is Data:
  NsSeconds{duration: U64.U64}
  NsTimestamp{at: U64.U64}
  NsBlockHeight{height: U64.U64}
  NsNever{}

type NosendLabelError is Data:
  NosendMissingPrefix{}
  NosendUnknownMode{}
  NosendTooLongValue{}
  NosendBadDigit{}
  NosendLeadingZero{}
  NosendEmptyValue{}
  NosendZeroDuration{}
  NosendTrailing{}

type NosendExpiryResult is Data:
  NosendExpiryOk{mode: NosendExpiryMode}
  NosendExpiryFail{error: NosendLabelError}

def prefix_nosend_expiry() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32]

def parse_nosend_label.map_error(+err: ParseDecError) -> NosendExpiryResult:
  match err:
    case EmptyValue{}:
      NosendExpiryFail{NosendEmptyValue{}}
    case BadDigit{}:
      NosendExpiryFail{NosendBadDigit{}}
    case LeadingZero{}:
      NosendExpiryFail{NosendLeadingZero{}}
    case TooLarge{}:
      NosendExpiryFail{NosendTooLongValue{}}

def eq_u32_kind(+a: U32, +b: U32) -> Bool:
  U32.is_eq(a, b)

def parse_nosend_label.kind2.mx4(+kind: U32, +value: U64.U64, +mval: Bool) -> NosendExpiryResult:
  match mval:
    case True{}:
      NosendExpiryOk{NsTimestamp{value}}
    case False{}:
      NosendExpiryOk{NsBlockHeight{value}}

def parse_nosend_label.kind2(+kind: U32, +value: U64.U64) -> NosendExpiryResult:
  parse_nosend_label.kind2.mx4(kind, value, eq_u32_kind(kind, 2))

def parse_nosend_label.seconds.mx5(+value: U64.U64, +mval: Bool) -> NosendExpiryResult:
  match mval:
    case True{}:
      NosendExpiryFail{NosendZeroDuration{}}
    case False{}:
      NosendExpiryOk{NsSeconds{value}}

def parse_nosend_label.seconds(+value: U64.U64) -> NosendExpiryResult:
  parse_nosend_label.seconds.mx5(value, u64_eq(value, u64_zero()))

# --------------------------------------------------------------------------
# BRC-181 — enforcement pipeline (ordered, first-failure-wins)
# BRC-181 signed policy loading over the exact canonical payload.
type PolicyEnvelopeError is Data:
  PolicyEnvelopeMalformed{}
  PolicyEnvelopeLimit{}
  PolicyEnvelopeUntrustedIssuer{}
  PolicyEnvelopeWrongBinding{}
  PolicyEnvelopeCanonicalMismatch{}
  PolicyEnvelopeInvalidSignature{}

type PolicyTrust is Data:
  PolicyTrust{issuer: +List<U32>, account: U64.U64, origin: String, maximum_depth: U64.U64}

type VerifiedPolicyEnvelope is Data:
  VerifiedPolicyEnvelope{payload: +List<Sessions.PacketMember>, digest: +List<U32>, canonical: +List<U32>}

type PolicyFieldRule is Data:
  PolicyText{}
  PolicyNumber{}
  PolicyPositive{}
  PolicyBoolean{}
  PolicyArray{}

type PolicyField is Data:
  PolicyField{name: String, rule: PolicyFieldRule}

def policy_envelope_require(ok: Bool, error: PolicyEnvelopeError) -> Result<&2, &2, PolicyEnvelopeError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{error}

def policy_envelope_json(~a: Data, parsed: Result<&2, &2, Sessions.PacketJsonError, a>) -> Result<&2, &2, PolicyEnvelopeError, a>:
  match parsed:
    case Done{value}: Done{value}
    case Fail{Sessions.PacketJsonLimit{}}: Fail{PolicyEnvelopeLimit{}}
    case Fail{Sessions.PacketJsonInvalid{}}: Fail{PolicyEnvelopeMalformed{}}

def policy_number_ok(+amount: U64.U64) -> Bool:
  u64_ge(U64.U64{4294967295, 2097151}, amount)

def policy_envelope_value(rule: PolicyFieldRule, value: Sessions.PacketJson) -> Bool:
  match rule value:
    case PolicyNumber{} Sessions.PacketInteger{Sessions.PacketJsonInteger{amount, False{}}}:
      policy_number_ok(amount)
    case PolicyPositive{} Sessions.PacketInteger{Sessions.PacketJsonInteger{+amount, False{}}}:
      policy_number_ok(amount) && Bool.not(U64.is_zero(amount))
    case PolicyText{} Sessions.PacketString{_}: True{}
    case PolicyBoolean{} Sessions.PacketBoolean{_}: True{}
    case PolicyArray{} Sessions.PacketArray{_}: True{}
    case _ _: False{}

def policy_envelope_fields(+schema: +List<PolicyField>, +members: +List<Sessions.PacketMember>) -> Bool:
  match schema members:
    case Nil{} Nil{}: True{}
    case Con{PolicyField{name, rule}, rest} Con{Sessions.PacketMember{key, value}, tail}:
      String.eq(name, key) && policy_envelope_value(rule, value) && policy_envelope_fields(rest, tail)
    case _ _: False{}

def policy_envelope_schema() -> +List<PolicyField>:
  [PolicyField{"account_id", PolicyNumber{}}, PolicyField{"can_create_children", PolicyBoolean{}},
   PolicyField{"cb_burst_per_s", PolicyNumber{}}, PolicyField{"cb_max_new_dests", PolicyNumber{}},
   PolicyField{"child_budget_ceiling", PolicyNumber{}}, PolicyField{"delegation_depth", PolicyNumber{}},
   PolicyField{"dest_allowlist", PolicyArray{}}, PolicyField{"dest_caps", PolicyArray{}},
   PolicyField{"escalate_off_allowlist", PolicyBoolean{}}, PolicyField{"escalate_over_per_tx", PolicyBoolean{}},
   PolicyField{"expiry_epoch", PolicyNumber{}}, PolicyField{"issued_at", PolicyNumber{}},
   PolicyField{"issuer", PolicyText{}}, PolicyField{"max_fee", PolicyNumber{}}, PolicyField{"nonce", PolicyText{}},
   PolicyField{"origin_token", PolicyText{}}, PolicyField{"per_tx_cap", PolicyNumber{}}, PolicyField{"period_cap", PolicyNumber{}},
   PolicyField{"period_window_s", PolicyPositive{}}, PolicyField{"purpose", PolicyText{}},
   PolicyField{"rate_limit", PolicyNumber{}}, PolicyField{"rate_window_s", PolicyPositive{}},
   PolicyField{"total_budget", PolicyNumber{}}, PolicyField{"type", PolicyText{}}]

def policy_hex_size(minimum: Bool, width: Nat, +bytes: +List<U32>) -> Bool:
  match minimum:
    case True{}: Validated.count_at_least(width, bytes)
    case False{}: Common.exactly_n(width, bytes)

def policy_lower_hex_match(decoded: Maybe<+List<U32>>, +text: String, width: Nat, minimum: Bool) -> Bool:
  match decoded:
    case None{}: False{}
    case Some{+bytes}:
      +size_ok = policy_hex_size(minimum, width, bytes)
      size_ok && String.eq(Sessions.hex_encode(bytes), text)

def policy_lower_hex(+text: String, width: Nat, minimum: Bool) -> Bool:
  policy_lower_hex_match(policy_hex_decode(text, Some{[]}), text, width, minimum)

def policy_destination_text(+text: String) -> Bool:
  match text:
    case SCon{Chr{112}, SCon{Chr{50}, SCon{Chr{112}, SCon{Chr{107}, SCon{Chr{104}, SCon{Chr{58}, hex}}}}}}:
      policy_lower_hex(hex, 20n, False{})
    case SCon{Chr{115}, SCon{Chr{99}, SCon{Chr{114}, SCon{Chr{105}, SCon{Chr{112}, SCon{Chr{116}, SCon{Chr{58}, hex}}}}}}}:
      policy_lower_hex(hex, 32n, False{})
    case _: False{}

def policy_array_entry_valid(ok: Bool, key: String, value: Sessions.PacketJson) -> Maybe<&2, Sessions.PacketMember>:
  match ok:
    case True{}: Some{Sessions.PacketMember{key, value}}
    case False{}: None{}

def policy_array_entry(+row: Sessions.PacketJson, cap: Bool) -> Maybe<&2, Sessions.PacketMember>:
  match row cap:
    case Sessions.PacketString{+dest} False{}:
      policy_array_entry_valid(policy_destination_text(dest), dest, row)
    case Sessions.PacketArray{[Sessions.PacketString{+dest}, +amount]} True{}:
      policy_array_entry_valid(policy_destination_text(dest) && policy_envelope_value(PolicyPositive{}, amount), dest, row)
    case _ _: None{}

def policy_array_duplicate(+entries: +List<Sessions.PacketMember>, previous: Maybe<&2, String>) -> Bool:
  match entries previous:
    case Con{Sessions.PacketMember{key, _}, _} Some{prev}: String.eq(key, prev)
    case _ _: False{}

def policy_array_key_le(a: Sessions.PacketMember, b: Sessions.PacketMember) -> Bool:
  Common.lex_le_be(Sessions.json_codepoints(Sessions.packet_json_member_key(a)), Sessions.json_codepoints(Sessions.packet_json_member_key(b)))

def policy_array_values(+entries: +List<Sessions.PacketMember>, +previous: Maybe<&2, String>, +cap: Bool, +rev: +List<Sessions.PacketJson>, duplicate: Bool) -> Result<&2, &2, PolicyEnvelopeError, Sessions.PacketJson>:
  match entries cap duplicate:
    case Nil{} _ _: Done{Sessions.PacketArray{List.reverse(&2, Sessions.PacketJson, rev)}}
    case Con{_, _} True{} True{}: Fail{PolicyEnvelopeMalformed{}}
    case Con{_, +rest} False{} True{}:
      policy_array_values(rest, previous, False{}, rev, policy_array_duplicate(rest, previous))
    case Con{Sessions.PacketMember{+key, value}, +rest} _ False{}:
      policy_array_values(rest, Some{key}, cap, value <> rev, policy_array_duplicate(rest, Some{key}))

def policy_array_accumulate(+rows: +List<Sessions.PacketJson>, width: Nat, +cap: Bool, +acc: +List<Sessions.PacketMember>, entry: Maybe<&2, Sessions.PacketMember>) -> Result<&2, &2, PolicyEnvelopeError, Sessions.PacketJson>:
  match rows width entry:
    case _ _ None{}: Fail{PolicyEnvelopeMalformed{}}
    case Nil{} _ Some{row}:
      policy_array_values(List.sort(~Sessions.PacketMember, ~policy_array_key_le, row <> acc), None{}, cap, [], False{})
    case _ <> _ 0n Some{_}: Fail{PolicyEnvelopeLimit{}}
    case next <> rest 1n+remaining Some{row}:
      policy_array_accumulate(rest, remaining, cap, row <> acc, policy_array_entry(next, cap))

def policy_normalize_array(+rows: +List<Sessions.PacketJson>, +cap: Bool) -> Result<&2, &2, PolicyEnvelopeError, Sessions.PacketJson>:
  match rows:
    case Nil{}: Done{Sessions.PacketArray{[]}}
    case first <> rest: policy_array_accumulate(rest, 1023n, cap, [], policy_array_entry(first, cap))

def policy_normalized_value(key: String, +value: Sessions.PacketJson) -> Result<&2, &2, PolicyEnvelopeError, Sessions.PacketJson>:
  match key value:
    case "dest_allowlist" Sessions.PacketArray{rows}: policy_normalize_array(rows, False{})
    case "dest_caps" Sessions.PacketArray{rows}: policy_normalize_array(rows, True{})
    case _ _: Done{value}

def policy_normalize_fields(+members: +List<Sessions.PacketMember>) -> Result<&2, &2, PolicyEnvelopeError, +List<Sessions.PacketMember>>:
  match members:
    case Nil{}: Done{[]}
    case Sessions.PacketMember{+key, value} <> rest:
      do Result<&2, &2, PolicyEnvelopeError, +List<Sessions.PacketMember>>:
        normalized : Sessions.PacketJson <- policy_normalized_value(key, value)
        tail : +List<Sessions.PacketMember> <- policy_normalize_fields(rest)
        return (Sessions.PacketMember{key, normalized} <> tail)

def policy_unicode_quad(+code: U32) -> String:
  "\\u" ++ Bytes.byte_hex(U32.div(code, 256)) ++ Bytes.byte_hex(U32.mod(code, 256))

def policy_unicode_escape(+code: U32, bmp: Bool) -> String:
  match bmp:
    case True{}: policy_unicode_quad(code)
    case False{}:
      +delta = U32.sub(code, 65536)
      policy_unicode_quad(U32.add(55296, U32.div(delta, 1024))) ++ policy_unicode_quad(U32.add(56320, U32.mod(delta, 1024)))

def policy_ascii_fragment(+code: U32, ascii: Bool) -> String:
  match ascii:
    case True{}: SCon{Chr{code}, SNil{}}
    case False{}: policy_unicode_escape(code, U32.is_lt(code, 65536))

def policy_ascii_json(text: String, acc: String) -> String:
  match text:
    case SNil{}: acc
    case SCon{Chr{+code}, rest}:
      policy_ascii_json(rest, acc ++ policy_ascii_fragment(code, U32.is_lt(code, 127)))

def policy_envelope_fits(+bytes: +List<U32>, +left: U32, room: Bool) -> Bool:
  match bytes room:
    case Nil{} _: True{}
    case _ <> _ False{}: False{}
    case _ <> rest True{}:
      policy_envelope_fits(rest, U32.sub(left, 1), U32.is_gt(left, 1))

def policy_canonical_match(wire_canonical: Maybe<&2, String>, +canonical: +List<U32>) -> Result<&2, &2, PolicyEnvelopeError, Unit>:
  match wire_canonical:
    case None{}: Done{Unit{}}
    case Some{text}: policy_envelope_require(Common.bytes_eq(Sessions.json_codepoints(text), canonical), PolicyEnvelopeCanonicalMismatch{})

def policy_check_canonical(+canonical: +List<U32>, wire_canonical: Maybe<&2, String>) -> Result<&2, &2, PolicyEnvelopeError, Unit>:
  do Result<&2, &2, PolicyEnvelopeError, Unit>:
    _ : Unit <- policy_envelope_require(policy_envelope_fits(canonical, 262144, True{}), PolicyEnvelopeLimit{})
    policy_canonical_match(wire_canonical, canonical)

def policy_envelope_object(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, PolicyEnvelopeError, +List<Sessions.PacketMember>>:
  match value:
    case Some{Sessions.PacketObject{members}}: Done{members}
    case _: Fail{PolicyEnvelopeMalformed{}}

def policy_envelope_string(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, PolicyEnvelopeError, String>:
  match value:
    case Some{Sessions.PacketString{text}}: Done{text}
    case _: Fail{PolicyEnvelopeMalformed{}}

def policy_envelope_number(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, PolicyEnvelopeError, U64.U64>:
  match value:
    case Some{Sessions.PacketInteger{Sessions.PacketJsonInteger{amount, False{}}}}: Done{amount}
    case _: Fail{PolicyEnvelopeMalformed{}}

def policy_child_authority(can_create: Maybe<&2, Sessions.PacketJson>, ceiling: U64.U64, depth: U64.U64, maximum_depth: U64.U64) -> Bool:
  match can_create:
    case Some{Sessions.PacketBoolean{False{}}}: U64.is_zero(ceiling)
    case Some{Sessions.PacketBoolean{True{}}}: u64_lt(depth, maximum_depth)
    case _: False{}

def policy_envelope_der(decoded: Maybe<+List<U32>>) -> Result<&2, &2, PolicyEnvelopeError, +List<U32>>:
  match decoded:
    case Some{bytes}: Done{bytes}
    case None{}: Fail{PolicyEnvelopeInvalidSignature{}}

def policy_envelope_sig_checked(result: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, PolicyEnvelopeError, Unit>:
  match result:
    case Done{True{}}: Done{Unit{}}
    case _: Fail{PolicyEnvelopeInvalidSignature{}}

def policy_verify_fields(+members: +List<Sessions.PacketMember>, +wire_canonical: Maybe<&2, String>, +sig_issuer: String, +sig_text: String, trust: PolicyTrust) -> Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
  match trust:
    case PolicyTrust{+pin, account, +origin, maximum_depth}:
      do Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
        _ : Unit <- policy_envelope_require(policy_envelope_fields(policy_envelope_schema(), members), PolicyEnvelopeMalformed{})
        tag : String <- policy_envelope_string(Sessions.packet_json_member(members, "type"))
        nonce : String <- policy_envelope_string(Sessions.packet_json_member(members, "nonce"))
        _ : Unit <- policy_envelope_require(String.eq(tag, "brc-181/agent-policy/1") && policy_lower_hex(nonce, 8n, True{}), PolicyEnvelopeMalformed{})
        +issuer : String <- policy_envelope_string(Sessions.packet_json_member(members, "issuer"))
        _ : Unit <- policy_envelope_require(Common.sec_compressed_ok(pin) && String.eq(issuer, Sessions.hex_encode(pin)) && String.eq(sig_issuer, issuer), PolicyEnvelopeUntrustedIssuer{})
        bound_account : U64.U64 <- policy_envelope_number(Sessions.packet_json_member(members, "account_id"))
        bound_origin : String <- policy_envelope_string(Sessions.packet_json_member(members, "origin_token"))
        _ : Unit <- policy_envelope_require(u64_eq(account, bound_account) && String.eq(origin, bound_origin) && Bool.not(String.eq(origin, "local-unspecified")), PolicyEnvelopeWrongBinding{})
        depth : U64.U64 <- policy_envelope_number(Sessions.packet_json_member(members, "delegation_depth"))
        ceiling : U64.U64 <- policy_envelope_number(Sessions.packet_json_member(members, "child_budget_ceiling"))
        _ : Unit <- policy_envelope_require(policy_child_authority(Sessions.packet_json_member(members, "can_create_children"), ceiling, depth, maximum_depth), PolicyEnvelopeMalformed{})
        +normalized : +List<Sessions.PacketMember> <- policy_normalize_fields(members)
        json : String <- policy_envelope_json(String, Sessions.packet_json_render_loop(32768n, [Sessions.PacketRenderValue{Sessions.PacketObject{normalized}}], ""))
        +canonical : +List<U32> = Sessions.json_codepoints(policy_ascii_json(json, ""))
        _ : Unit <- policy_check_canonical(canonical, wire_canonical)
        sig : +List<U32> <- policy_envelope_der(policy_hex_decode(sig_text, Some{[]}))
        +digest : +List<U32> = Hash.sha256(canonical)
        _ : Unit <- policy_envelope_sig_checked(Common.verify_der_ecdsa(digest, sig, pin, False{}))
        return VerifiedPolicyEnvelope{normalized, digest, canonical}

def policy_verify_envelope(+fields: +List<Sessions.PacketMember>, +wire_canonical: Maybe<&2, String>, +trust: PolicyTrust) -> Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
  do Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
    payload : +List<Sessions.PacketMember> <- policy_envelope_object(Sessions.packet_json_member(fields, "payload"))
    +sig : +List<Sessions.PacketMember> <- policy_envelope_object(Sessions.packet_json_member(fields, "sig"))
    _ : Unit <- policy_envelope_require(policy_envelope_fields([PolicyField{"alg", PolicyText{}}, PolicyField{"issuer", PolicyText{}}, PolicyField{"signature", PolicyText{}}], sig), PolicyEnvelopeMalformed{})
    alg : String <- policy_envelope_string(Sessions.packet_json_member(sig, "alg"))
    _ : Unit <- policy_envelope_require(String.eq(alg, "ECDSA-SHA256-secp256k1"), PolicyEnvelopeMalformed{})
    issuer : String <- policy_envelope_string(Sessions.packet_json_member(sig, "issuer"))
    signature : String <- policy_envelope_string(Sessions.packet_json_member(sig, "signature"))
    policy_verify_fields(payload, wire_canonical, issuer, signature, trust)

def policy_verify_envelope_members(+fields: +List<Sessions.PacketMember>, +trust: PolicyTrust) -> Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
  match fields:
    case [Sessions.PacketMember{"payload", _}, Sessions.PacketMember{"sig", _}]:
      policy_verify_envelope(fields, None{}, trust)
    case [Sessions.PacketMember{"canonical", Sessions.PacketString{text}}, Sessions.PacketMember{"payload", _}, Sessions.PacketMember{"sig", _}]:
      policy_verify_envelope(fields, Some{text}, trust)
    case _: Fail{PolicyEnvelopeMalformed{}}

# The caller supplies the wallet's pinned issuer, bearer-token binding and account.
def verify_policy_envelope(+wire: +List<U32>, +trust: PolicyTrust) -> Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
  do Result<&2, &2, PolicyEnvelopeError, VerifiedPolicyEnvelope>:
    fields : +List<Sessions.PacketMember> <- policy_envelope_json(+List<Sessions.PacketMember>, Sessions.packet_json_body_utf8(Sessions.PacketBrc192Eviction{}, Common.utf8_decode(wire)))
    policy_verify_envelope_members(fields, trust)


# --------------------------------------------------------------------------

def parse_nosend_label.kind.mx6(+kind: U32, +value: U64.U64, +mval: Bool) -> NosendExpiryResult:
  match mval:
    case True{}:
      parse_nosend_label.seconds(value)
    case False{}:
      parse_nosend_label.kind2(kind, value)

def parse_nosend_label.kind(+kind: U32, +value: U64.U64) -> NosendExpiryResult:
  parse_nosend_label.kind.mx6(kind, value, eq_u32_kind(kind, 1))

def parse_nosend_label.value2(+payload: +List<U32>, +kind: U32, +r: ParseDecResult) -> NosendExpiryResult:
  match r:
    case ParseDecOk{value}:
      parse_nosend_label.kind(kind, value)
    case ParseDecFail{error}:
      parse_nosend_label.map_error(error)

def parse_nosend_label.value(+payload: +List<U32>, +kind: U32) -> NosendExpiryResult:
  parse_nosend_label.value2(payload, kind, parse_dec(payload))

def parse_nosend_label.mode4(+rest: +List<U32>, +is_blockheight: Bool) -> NosendExpiryResult:
  match is_blockheight:
    case True{}:
      parse_nosend_label.value(drop_prefix(12n, rest), 3)
    case False{}:
      NosendExpiryFail{NosendUnknownMode{}}

def parse_nosend_label.mode3(+rest: +List<U32>, +is_timestamp: Bool, +is_blockheight: Bool) -> NosendExpiryResult:
  match is_timestamp:
    case True{}:
      parse_nosend_label.value(drop_prefix(10n, rest), 2)
    case False{}:
      parse_nosend_label.mode4(rest, is_blockheight)

def parse_nosend_label.mode2(+rest: +List<U32>, +is_seconds: Bool, +is_timestamp: Bool, +is_blockheight: Bool) -> NosendExpiryResult:
  match is_seconds:
    case True{}:
      parse_nosend_label.value(drop_prefix(8n, rest), 1)
    case False{}:
      parse_nosend_label.mode3(rest, is_timestamp, is_blockheight)

def parse_nosend_label.mode(+rest: +List<U32>, +is_seconds: Bool, +is_timestamp: Bool, +is_blockheight: Bool, +is_never: Bool) -> NosendExpiryResult:
  match is_never:
    case True{}:
      NosendExpiryOk{NsNever{}}
    case False{}:
      parse_nosend_label.mode2(rest, is_seconds, is_timestamp, is_blockheight)

def parse_nosend_label.head(+bs: +List<U32>, +ok: Bool) -> NosendExpiryResult:
  match ok:
    case False{}:
      NosendExpiryFail{NosendMissingPrefix{}}
    case True{}:
      +rest = drop_prefix(16n, bs)
      parse_nosend_label.mode(rest, bytes_starts_with(rest, [115, 101, 99, 111, 110, 100, 115, 32]), bytes_starts_with(rest, [116, 105, 109, 101, 115, 116, 97, 109, 112, 32]), bytes_starts_with(rest, [98, 108, 111, 99, 107, 104, 101, 105, 103, 104, 116, 32]), bytes_eq(rest, [110, 101, 118, 101, 114]))

def parse_nosend_label(+bs: +List<U32>) -> NosendExpiryResult:
  parse_nosend_label.head(bs, bytes_starts_with(bs, prefix_nosend_expiry()))

type PolicyRecord is Data:
  PolicyRecord{expiry_epoch: U64.U64, per_tx_cap: U64.U64, period_cap: U64.U64, period_window_s: U64.U64, total_budget: U64.U64, rate_limit: U64.U64, dest_caps_min: U64.U64, has_dest_caps: Bool, escalate_over_per_tx: Bool, escalate_off_allowlist: Bool, cb_burst_per_s: U64.U64, cb_max_new_dests: U64.U64}

type LedgerState is Data:
  LedgerState{frozen: Bool, frozen_reason: String, period_spent: U64.U64, spent_total: U64.U64, actions_in_window: U64.U64, distinct_seen_dests: U64.U64, period_new_dests: U64.U64, burst_count: U64.U64}

type SpendRequest is Data:
  SpendRequest{total: U64.U64, now: U64.U64, origin: +List<U32>, expected_origin: +List<U32>, off_allowlist: U64.U64, new_distinct_dests: U64.U64}

type SpendVerdict is Data:
  AllowAuto{reason: String}
  Escalate{reason: String}
  Reject{reason: String}

def local_unspecified() -> +List<U32>:
  [108, 111, 99, 97, 108, 45, 117, 110, 115, 112, 101, 99, 105, 102, 105, 101, 100]

def check_origin(+origin: +List<U32>,  +expected: +List<U32>) -> Bool:
  or_bool(bytes_eq(origin, local_unspecified()), notb(bytes_eq(origin, expected)))

def policy_expiry(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{expiry_epoch, per_tx_cap, period_cap, period_window_s, total_budget, rate_limit, dest_caps_min, has_dest_caps, escalate_over_per_tx, escalate_off_allowlist, cb_burst_per_s, cb_max_new_dests}:
      expiry_epoch

def policy_per_tx(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, per_tx_cap, _, _, _, _, _, _, _, _, _, _}:
      per_tx_cap

def policy_period_cap(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, period_cap, _, _, _, _, _, _, _, _, _}:
      period_cap

def policy_total_budget(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, _, _, total_budget, _, _, _, _, _, _, _}:
      total_budget

def period_window_of(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, _, period_window_s, _, _, _, _, _, _, _, _}:
      period_window_s

def policy_rate_limit(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, _, _, _, rate_limit, _, _, _, _, _, _}:
      rate_limit

def policy_dest_caps_min(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, _, _, _, _, dest_caps_min, _, _, _, _, _}:
      dest_caps_min

def policy_has_dest_caps(+p: PolicyRecord) -> Bool:
  match p:
    case PolicyRecord{_, _, _, _, _, _, _, has_dest_caps, _, _, _, _}:
      has_dest_caps

def policy_escalate_over_per_tx(+p: PolicyRecord) -> Bool:
  match p:
    case PolicyRecord{_, _, _, _, _, _, _, _, escalate_over_per_tx, _, _, _}:
      escalate_over_per_tx

def policy_escalate_off_allowlist(+p: PolicyRecord) -> Bool:
  match p:
    case PolicyRecord{_, _, _, _, _, _, _, _, _, escalate_off_allowlist, _, _}:
      escalate_off_allowlist

def policy_cb_burst(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, _, _, _, _, _, _, _, _, cb_burst_per_s, _}:
      cb_burst_per_s

def policy_cb_max_new_dests(+p: PolicyRecord) -> U64.U64:
  match p:
    case PolicyRecord{_, _, _, _, _, _, _, _, _, _, _, cb_max_new_dests}:
      cb_max_new_dests

def request_now(+r: SpendRequest) -> U64.U64:
  match r:
    case SpendRequest{_, now, _, _, _, _}:
      now

def request_total(+r: SpendRequest) -> U64.U64:
  match r:
    case SpendRequest{total, _, _, _, _, _}:
      total

def request_origin(+r: SpendRequest) -> +List<U32>:
  match r:
    case SpendRequest{_, _, origin, _, _, _}:
      origin

def request_expected_origin(+r: SpendRequest) -> +List<U32>:
  match r:
    case SpendRequest{_, _, _, expected_origin, _, _}:
      expected_origin

def request_off_allowlist(+r: SpendRequest) -> U64.U64:
  match r:
    case SpendRequest{_, _, _, _, off_allowlist, _}:
      off_allowlist

def request_new_dests(+r: SpendRequest) -> U64.U64:
  match r:
    case SpendRequest{_, _, _, _, _, new_distinct_dests}:
      new_distinct_dests

def decide_spend.per_tx2.mx7(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Escalate{"over per-tx cap"}
    case False{}:
      Reject{"over per-tx cap"}

def decide_spend.per_tx2(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.per_tx2.mx7(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, policy_escalate_over_per_tx(policy))

def decide_spend.allowlist2.mx8(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Escalate{"off-allowlist destination(s)"}
    case False{}:
      Reject{"off-allowlist destination(s)"}

def decide_spend.allowlist2(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.allowlist2.mx8(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, policy_escalate_off_allowlist(policy))

def decide_spend.cb_dests4.mx9(+request: SpendRequest, +dests: U64.U64, +cb2: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"circuit breaker: too many new destinations"}
    case False{}:
      AllowAuto{"policy satisfied"}

def decide_spend.cb_dests4(+request: SpendRequest, +dests: U64.U64, +cb2: U64.U64) -> SpendVerdict:
  decide_spend.cb_dests4.mx9(request, dests, cb2, u64_gt(dests, cb2))

def decide_spend.cb_dests3.mx10(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb2: U64.U64,  mval: Maybe<&2, U64.U64>) -> SpendVerdict:
  match mval:
    case Some{dests}:
      decide_spend.cb_dests4(request, dests, cb2)
    case None{}:
      Reject{"circuit breaker: too many new destinations"}

def decide_spend.cb_dests3(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb2: U64.U64) -> SpendVerdict:
  decide_spend.cb_dests3.mx10(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb2, u64_add_ok(period_new_dests, request_new_dests(request)))

def decide_spend.cb_dests2(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb2: U64.U64, +disabled: Bool) -> SpendVerdict:
  match disabled:
    case True{}:
      AllowAuto{"policy satisfied"}
    case False{}:
      decide_spend.cb_dests3(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb2)

def decide_spend.cb_dests.mx11(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +mval: U64.U64) -> SpendVerdict:
  match mval:
    case cb2:
      decide_spend.cb_dests2(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb2, u64_eq(cb2, u64_zero()))

def decide_spend.cb_dests(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64) -> SpendVerdict:
  decide_spend.cb_dests.mx11(request, policy, sum, total_sum, actions_in_window, period_new_dests, policy_cb_max_new_dests(policy))

def decide_spend.cb_burst4.mx12(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb: U64.U64, +burst_with_inflight: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"circuit breaker: burst"}
    case False{}:
      decide_spend.cb_dests(request, policy, sum, total_sum, actions_in_window, period_new_dests)

def decide_spend.cb_burst4(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb: U64.U64, +burst_with_inflight: U64.U64) -> SpendVerdict:
  decide_spend.cb_burst4.mx12(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb, burst_with_inflight, u64_gt(burst_with_inflight, cb))

def decide_spend.cb_burst3.mx13(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb: U64.U64, +burst_count: U64.U64,  mval: Maybe<&2, U64.U64>) -> SpendVerdict:
  match mval:
    case Some{burst_with_inflight}:
      decide_spend.cb_burst4(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb, burst_with_inflight)
    case None{}:
      Reject{"circuit breaker: burst"}

def decide_spend.cb_burst3(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64, +cb: U64.U64, +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.cb_burst3.mx13(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb, burst_count, u64_add_ok(burst_count, u64_one()))

def decide_spend.cb_burst2(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +cb: U64.U64, +disabled: Bool) -> SpendVerdict:
  match disabled:
    case True{}:
      decide_spend.cb_dests(request, policy, sum, total_sum, actions_in_window, period_new_dests)
    case False{}:
      decide_spend.cb_burst3(request, policy, sum, total_sum, actions_in_window, period_new_dests, cb, burst_count)

def decide_spend.cb_burst.mx14(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: U64.U64) -> SpendVerdict:
  match mval:
    case cb:
      decide_spend.cb_burst2(request, policy, sum, total_sum, actions_in_window, period_new_dests, burst_count, cb, u64_eq(cb, u64_zero()))

def decide_spend.cb_burst(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.cb_burst.mx14(request, policy, sum, total_sum, actions_in_window, period_new_dests, burst_count, policy_cb_burst(policy))

def decide_spend.budget2.mx15(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"total budget exhausted"}
    case False{}:
      decide_spend.cb_burst(request, policy, sum, total_sum, actions_in_window, period_new_dests, burst_count)

def decide_spend.budget2(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64, +total_sum: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.budget2.mx15(request, policy, sum, total_sum, actions_in_window, period_new_dests, burst_count, u64_gt(total_sum, policy_total_budget(policy)))

def decide_spend.budget.mx16(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64,  mval: Maybe<&2, U64.U64>) -> SpendVerdict:
  match mval:
    case None{}:
      Reject{"total budget exhausted"}
    case Some{total_sum}:
      decide_spend.budget2(request, policy, sum, total_sum, actions_in_window, period_new_dests, burst_count)

def decide_spend.budget(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.budget.mx16(request, policy, sum, spent_total, actions_in_window, period_new_dests, burst_count, u64_add_ok(spent_total, request_total(request)))

def decide_spend.rate.mx17(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"rate limit exceeded"}
    case False{}:
      decide_spend.budget(request, policy, sum, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.rate(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.rate.mx17(request, policy, sum, spent_total, actions_in_window, period_new_dests, burst_count, u64_ge(actions_in_window, policy_rate_limit(policy)))

def decide_spend.period2.mx18(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"over period cap"}
    case False{}:
      decide_spend.rate(request, policy, sum, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.period2(+request: SpendRequest,  +policy: PolicyRecord, +sum: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.period2.mx18(request, policy, sum, spent_total, actions_in_window, period_new_dests, burst_count, u64_gt(sum, policy_period_cap(policy)))

def decide_spend.period.mx19(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64,  mval: Maybe<&2, U64.U64>) -> SpendVerdict:
  match mval:
    case None{}:
      Reject{"over period cap"}
    case Some{sum}:
      decide_spend.period2(request, policy, sum, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.period(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.period.mx19(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, u64_add_ok(period_spent, request_total(request)))

def decide_spend.dest_caps2.mx20(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"over per-destination cap"}
    case False{}:
      decide_spend.period(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.dest_caps2(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.dest_caps2.mx20(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, u64_gt(request_total(request), policy_dest_caps_min(policy)))

def decide_spend.dest_caps.mx21(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case False{}:
      decide_spend.period(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)
    case True{}:
      decide_spend.dest_caps2(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.dest_caps(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.dest_caps.mx21(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, policy_has_dest_caps(policy))

def decide_spend.allowlist.mx22(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      decide_spend.allowlist2(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)
    case False{}:
      decide_spend.dest_caps(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.allowlist(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.allowlist.mx22(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, u64_gt(request_off_allowlist(request), u64_zero()))

def decide_spend.per_tx.mx23(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      decide_spend.per_tx2(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)
    case False{}:
      decide_spend.allowlist(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.per_tx(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.per_tx.mx23(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, u64_gt(request_total(request), policy_per_tx(policy)))

def decide_spend.origin.mx24(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"origin not bound to this agent policy"}
    case False{}:
      decide_spend.per_tx(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.origin(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.origin.mx24(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, check_origin(request_origin(request), request_expected_origin(request)))

def decide_spend.window_period(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, period_zero: Bool) -> SpendVerdict:
  match period_zero:
    case True{}:
      Reject{"invalid policy: period window is zero"}
    case False{}:
      decide_spend.origin(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count)

def decide_spend.window_rate(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, period_zero: Bool, rate_zero: Bool) -> SpendVerdict:
  match rate_zero:
    case True{}:
      Reject{"invalid policy: rate window is zero"}
    case False{}:
      decide_spend.window_period(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, period_zero)

def decide_spend.window(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, period_zero: Bool, rate_zero: Bool) -> SpendVerdict:
  decide_spend.window_rate(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, period_zero, rate_zero)

def decide_spend.expiry3.mx25(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +now: U64.U64, period_zero: Bool, rate_zero: Bool, +mval: Bool) -> SpendVerdict:
  match mval:
    case True{}:
      Reject{"policy expired"}
    case False{}:
      decide_spend.window(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, period_zero, rate_zero)

def decide_spend.expiry3(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +now: U64.U64, period_zero: Bool, rate_zero: Bool) -> SpendVerdict:
  decide_spend.expiry3.mx25(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, now, period_zero, rate_zero, u64_ge(now, policy_expiry(policy)))

def decide_spend.expiry2(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, period_zero: Bool, rate_zero: Bool, +no_expiry: Bool) -> SpendVerdict:
  match no_expiry:
    case True{}:
      decide_spend.window(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, period_zero, rate_zero)
    case False{}:
      decide_spend.expiry3(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, request_now(request), period_zero, rate_zero)

def decide_spend.expiry(+request: SpendRequest,  +policy: PolicyRecord,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, period_zero: Bool, rate_zero: Bool) -> SpendVerdict:
  decide_spend.expiry2(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, period_zero, rate_zero, u64_eq(policy_expiry(policy), u64_zero()))

def decide_spend.frozen(+request: SpendRequest,  +policy: PolicyRecord, +frozen: Bool,  +frozen_reason: String,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +distinct_seen_dests: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, period_zero: Bool, rate_zero: Bool) -> SpendVerdict:
  match frozen:
    case True{}:
      Reject{"frozen: " ++ frozen_reason}
    case False{}:
      decide_spend.expiry(request, policy, period_spent, spent_total, actions_in_window, period_new_dests, burst_count, period_zero, rate_zero)

# The default-rate-window profile (documented): the caller supplies
# actions_in_window at its own window; this boundary checks only
# the period window axis. The zero-window guards are threaded through
# the frozen/expiry chain (`decide_spend.window*`) so BRC-181 checks
# 1-2 (frozen, expiry) keep their documented first-failure reasons
# before any zero-window validity rejection; rate-zero is reported
# before period-zero, as before, and both precede origin binding.
def decide_spend.guard(+request: SpendRequest,  +policy: PolicyRecord, +frozen: Bool,  +frozen_reason: String,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +distinct_seen_dests: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64) -> SpendVerdict:
  decide_spend.frozen(request, policy, frozen, frozen_reason, period_spent, spent_total, actions_in_window, distinct_seen_dests, period_new_dests, burst_count, u64_eq(period_window_of(policy), u64_zero()), False{})

def decide_spend.guard_rate(+request: SpendRequest,  +policy: PolicyRecord, +frozen: Bool,  +frozen_reason: String,  +period_spent: U64.U64,  +spent_total: U64.U64,  +actions_in_window: U64.U64,  +distinct_seen_dests: U64.U64,  +period_new_dests: U64.U64,  +burst_count: U64.U64, +rate_window_s: U64.U64) -> SpendVerdict:
  decide_spend.frozen(request, policy, frozen, frozen_reason, period_spent, spent_total, actions_in_window, distinct_seen_dests, period_new_dests, burst_count, u64_eq(period_window_of(policy), u64_zero()), u64_eq(rate_window_s, u64_zero()))

def decide_spend(+request: SpendRequest,  +ledger: LedgerState,  +policy: PolicyRecord) -> SpendVerdict:
  match ledger:
    case LedgerState{frozen, frozen_reason, period_spent, spent_total, actions_in_window, distinct_seen_dests, period_new_dests, burst_count}:
      decide_spend.guard(request, policy, frozen, frozen_reason, period_spent, spent_total, actions_in_window, distinct_seen_dests, period_new_dests, burst_count)

# The explicit-rate-window profile: the caller supplies the rate window
# explicitly; both axes are rejected at zero after frozen/expiry
# (checks 1-2) and before origin binding (check 3).
def decide_spend_with_rate_window(+request: SpendRequest,  +ledger: LedgerState,  +policy: PolicyRecord,  +rate_window_s: U64.U64) -> SpendVerdict:
  match ledger:
    case LedgerState{frozen, frozen_reason, period_spent, spent_total, actions_in_window, distinct_seen_dests, period_new_dests, burst_count}:
      decide_spend.guard_rate(request, policy, frozen, frozen_reason, period_spent, spent_total, actions_in_window, distinct_seen_dests, period_new_dests, burst_count, rate_window_s)

def decide_spend_str(+d: SpendVerdict) -> String:
  match d:
    case AllowAuto{reason}:
      "allow-auto:" ++ reason
    case Escalate{reason}:
      "escalate:" ++ reason
    case Reject{reason}:
      "reject:" ++ reason

# --------------------------------------------------------------------------
# BRC-181 S5.3 post-build fee re-check (R019, lines 397-435)
#
# `PolicyRecord` is unchanged: its shape is part of the v2 surface used
# by retained Bend/JS callers and laws. The signed `max_fee` (envelope
# schema field, `policy_envelope_schema`) is instead carried into this
# decision as an explicit argument, extracted from a verified envelope
# by `envelope_max_fee`; no fee field is added to the signed wire
# format and no default substitutes for a missing `max_fee`.
# `period_cap`/`total_budget` stay authoritative in `PolicyRecord`
# (the projection of the same signed payload), so a caller cannot
# widen them through this seam. `FeeKnowledge.NonIntegerFee` /
# `NegativeFee` model the builder-report boundary: the host builder
# report parser maps a fractional/boolean report to `NonIntegerFee`
# and a negative satoshi report to `NegativeFee` without coercion;
# neither value is representable as a U64 here.
# --------------------------------------------------------------------------

type FeeKnowledge is Data:
  NoFeeTracking{}
  KnownFee{fee: U64.U64}
  UnknownFee{}
  NonIntegerFee{}
  NegativeFee{}

type PostBuildDecision is Data:
  PostBuildAllow{verdict: SpendVerdict, ledger: LedgerState}
  PostBuildReject{verdict: SpendVerdict, ledger: LedgerState}

def ledger_period_spent(+l: LedgerState) -> U64.U64:
  match l:
    case LedgerState{_, _, period_spent, _, _, _, _, _}:
      period_spent

def ledger_spent_total(+l: LedgerState) -> U64.U64:
  match l:
    case LedgerState{_, _, _, spent_total, _, _, _, _}:
      spent_total

def ledger_counters_eq.mx(period_ok: Bool, spent_ok: Bool) -> Bool:
  match period_ok spent_ok:
    case True{} True{}:
      True{}
    case _ _:
      False{}

def ledger_counters_eq(+l: LedgerState, +period: U64.U64, +spent: U64.U64) -> Bool:
  ledger_counters_eq.mx(u64_eq(ledger_period_spent(l), period), u64_eq(ledger_spent_total(l), spent))

def envelope_number_field.value(+value: Sessions.PacketJson) -> Maybe<&2, U64.U64>:
  match value:
    case Sessions.PacketInteger{Sessions.PacketJsonInteger{amount, False{}}}:
      Some{amount}
    case _:
      None{}

def envelope_number_field.mx(mval: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, U64.U64>:
  match mval:
    case Some{value}:
      envelope_number_field.value(value)
    case None{}:
      None{}

def envelope_number_field.go(+members: +List<Sessions.PacketMember>, +name: String) -> Maybe<&2, U64.U64>:
  envelope_number_field.mx(Sessions.packet_json_member(members, name))

def envelope_max_fee(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, U64.U64>:
  match envelope:
    case VerifiedPolicyEnvelope{payload, _, _}:
      envelope_number_field.go(payload, "max_fee")

def decide_spend_post_build.allow_debit(+ledger: LedgerState, +psum: U64.U64, +bsum: U64.U64) -> PostBuildDecision:
  match ledger:
    case LedgerState{frozen, frozen_reason, _, _, actions_in_window, distinct_seen_dests, period_new_dests, burst_count}:
      PostBuildAllow{AllowAuto{"policy satisfied"}, LedgerState{frozen, frozen_reason, psum, bsum, actions_in_window, distinct_seen_dests, period_new_dests, burst_count}}

def decide_spend_post_build.budget_cap.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +psum: U64.U64, +bsum: U64.U64, +mval: Bool) -> PostBuildDecision:
  match mval:
    case True{}:
      PostBuildReject{Reject{"total budget exhausted"}, ledger}
    case False{}:
      decide_spend_post_build.allow_debit(ledger, psum, bsum)

def decide_spend_post_build.budget_cap(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +psum: U64.U64, +bsum: U64.U64) -> PostBuildDecision:
  decide_spend_post_build.budget_cap.mx(request, ledger, policy, max_fee, psum, bsum, u64_gt(bsum, policy_total_budget(policy)))

def decide_spend_post_build.budget_fee.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +psum: U64.U64, mval: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match mval:
    case None{}:
      PostBuildReject{Reject{"total budget exhausted"}, ledger}
    case Some{bsum}:
      decide_spend_post_build.budget_cap(request, ledger, policy, max_fee, psum, bsum)

def decide_spend_post_build.budget.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, +psum: U64.U64, mval: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match mval:
    case None{}:
      PostBuildReject{Reject{"total budget exhausted"}, ledger}
    case Some{st}:
      decide_spend_post_build.budget_fee.mx(request, ledger, policy, max_fee, psum, u64_add_ok(st, fee))

def decide_spend_post_build.budget(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, +psum: U64.U64) -> PostBuildDecision:
  decide_spend_post_build.budget.mx(request, ledger, policy, max_fee, fee, psum, u64_add_ok(ledger_spent_total(ledger), request_total(request)))

def decide_spend_post_build.period_cap.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, +psum: U64.U64, +mval: Bool) -> PostBuildDecision:
  match mval:
    case True{}:
      PostBuildReject{Reject{"period cap exceeded"}, ledger}
    case False{}:
      decide_spend_post_build.budget(request, ledger, policy, max_fee, fee, psum)

def decide_spend_post_build.period_cap(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, +psum: U64.U64) -> PostBuildDecision:
  decide_spend_post_build.period_cap.mx(request, ledger, policy, max_fee, fee, psum, u64_gt(psum, policy_period_cap(policy)))

def decide_spend_post_build.period_fee.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, mval: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match mval:
    case None{}:
      PostBuildReject{Reject{"period cap exceeded"}, ledger}
    case Some{psum}:
      decide_spend_post_build.period_cap(request, ledger, policy, max_fee, fee, psum)

def decide_spend_post_build.period.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, mval: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match mval:
    case None{}:
      PostBuildReject{Reject{"period cap exceeded"}, ledger}
    case Some{st}:
      decide_spend_post_build.period_fee.mx(request, ledger, policy, max_fee, fee, u64_add_ok(st, fee))

def decide_spend_post_build.period(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64) -> PostBuildDecision:
  decide_spend_post_build.period.mx(request, ledger, policy, max_fee, fee, u64_add_ok(ledger_period_spent(ledger), request_total(request)))

def decide_spend_post_build.fee_cap.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64, +mval: Bool) -> PostBuildDecision:
  match mval:
    case True{}:
      PostBuildReject{Reject{"fee cap exceeded"}, ledger}
    case False{}:
      decide_spend_post_build.period(request, ledger, policy, max_fee, fee)

def decide_spend_post_build.fee_cap(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +fee: U64.U64) -> PostBuildDecision:
  decide_spend_post_build.fee_cap.mx(request, ledger, policy, max_fee, fee, u64_gt(fee, max_fee))

def decide_spend_post_build.fees(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +knowledge: FeeKnowledge) -> PostBuildDecision:
  match knowledge:
    case NoFeeTracking{}:
      decide_spend_post_build.fee_cap(request, ledger, policy, max_fee, u64_zero())
    case KnownFee{fee}:
      decide_spend_post_build.fee_cap(request, ledger, policy, max_fee, fee)
    case UnknownFee{}:
      PostBuildReject{Reject{"fee could not be determined"}, ledger}
    case NonIntegerFee{}:
      PostBuildReject{Reject{"fee could not be determined"}, ledger}
    case NegativeFee{}:
      PostBuildReject{Reject{"negative fee rejected"}, ledger}

def decide_spend_post_build.pre.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +knowledge: FeeKnowledge, mval: SpendVerdict) -> PostBuildDecision:
  match mval:
    case AllowAuto{_}:
      decide_spend_post_build.fees(request, ledger, policy, max_fee, knowledge)
    case Escalate{reason}:
      PostBuildReject{Escalate{reason}, ledger}
    case Reject{reason}:
      PostBuildReject{Reject{reason}, ledger}

def decide_spend_post_build(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +max_fee: U64.U64, +knowledge: FeeKnowledge) -> PostBuildDecision:
  decide_spend_post_build.pre.mx(request, ledger, policy, max_fee, knowledge, decide_spend(request, ledger, policy))

def decide_spend_post_build_envelope.missing.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, mval: SpendVerdict) -> PostBuildDecision:
  match mval:
    case AllowAuto{_}:
      PostBuildReject{Reject{"fee could not be determined"}, ledger}
    case Escalate{reason}:
      PostBuildReject{Escalate{reason}, ledger}
    case Reject{reason}:
      PostBuildReject{Reject{reason}, ledger}

def decide_spend_post_build_envelope.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +knowledge: FeeKnowledge, mval: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match mval:
    case Some{max_fee}:
      decide_spend_post_build(request, ledger, policy, max_fee, knowledge)
    case None{}:
      decide_spend_post_build_envelope.missing.mx(request, ledger, policy, decide_spend(request, ledger, policy))

def decide_spend_post_build_envelope(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +envelope: VerifiedPolicyEnvelope, +knowledge: FeeKnowledge) -> PostBuildDecision:
  decide_spend_post_build_envelope.mx(request, ledger, policy, knowledge, envelope_max_fee(envelope))

def decide_spend_post_build_str(+d: PostBuildDecision) -> String:
  match d:
    case PostBuildAllow{verdict, _}:
      decide_spend_str(verdict)
    case PostBuildReject{verdict, _}:
      decide_spend_str(verdict)

# BRC-177 prefunding checks for a dedicated output under a supplied policy.
type PrefundingTerms is Data:
  PrefundingTerms{anchor: Prevout.Outpoint, locking_script: +List<U32>, minimum_satoshis: U64.U64}

type PrefundingEvidence is Data:
  PrefundingEvidence{anchor: Prevout.Outpoint, satoshis: U64.U64}

type PrefundingError is Data:
  PrefundingInvalidTerms{}
  PrefundingPackageError{error: SpvPackage.PackageError}
  PrefundingWrongSubject{}
  PrefundingMissingTransaction{}
  PrefundingMissingOutput{}
  PrefundingWrongScript{}
  PrefundingInsufficientValue{}
  PrefundingInvalidAmount{error: Tx.TxWireError}

def prefunding_amount.value(ok: Bool, +anchor: Prevout.Outpoint, +amount: U64.U64) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match ok:
    case False{}:
      Fail{PrefundingInsufficientValue{}}
    case True{}:
      Done{PrefundingEvidence{anchor, amount}}

def prefunding_amount(checked: Result<&2, &2, Tx.TxWireError, U64.U64>, +anchor: Prevout.Outpoint, +minimum: U64.U64) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match checked:
    case Fail{error}:
      Fail{PrefundingInvalidAmount{error}}
    case Done{+amount}:
      prefunding_amount.value(Common.u64_le(minimum, amount), anchor, amount)

def prefunding_lock(matches: Bool, +output: Tx.TxOutBytes, +anchor: Prevout.Outpoint, +minimum: U64.U64) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match matches:
    case False{}:
      Fail{PrefundingWrongScript{}}
    case True{}:
      prefunding_amount(Tx.sat64(output), anchor, minimum)

def prefunding_output(output: Maybe<&2, Tx.TxOutBytes>, +anchor: Prevout.Outpoint, +expected_script: +List<U32>, +minimum: U64.U64) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match output:
    case None{}:
      Fail{PrefundingMissingOutput{}}
    case Some{+found}:
      match found:
        case Tx.TxOutBytes{_, script}:
          prefunding_lock(Common.bytes_eq(script, expected_script), found, anchor, minimum)

def prefunding_transaction(tx: Maybe<&2, Tx.TransactionBytes>, +terms: PrefundingTerms, index: U32) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match tx:
    case None{}:
      Fail{PrefundingMissingTransaction{}}
    case Some{Tx.TransactionBytes{_, _, outputs, _}}:
      match terms:
        case PrefundingTerms{anchor, script, minimum}:
          prefunding_output(Remittance.nth_output.go(outputs, 0, index, None{}), anchor, script, minimum)

def prefunding_subject(same: Bool, +records: +List<Wire.BeefV2Record>, +txid: +List<U32>, index: U32, +terms: PrefundingTerms) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match same:
    case False{}:
      Fail{PrefundingWrongSubject{}}
    case True{}:
      prefunding_transaction(Remittance.find_subject_tx(records, txid), terms, index)

def prefunding_verified(checked: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, +beef: Wire.BeefV2, +terms: PrefundingTerms) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match checked:
    case Fail{error}:
      Fail{PrefundingPackageError{error}}
    case Done{SpvPackage.FullSpvVerified{subject, _}}:
      match beef:
        case Wire.BeefV2{_, records}:
          match terms:
            case PrefundingTerms{anchor, _, _}:
              match anchor:
                case Prevout.Outpoint{txid, index}:
                  prefunding_subject(Common.bytes_eq(subject, txid), records, txid, index, terms)

def prefunding_atomic(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +terms: PrefundingTerms) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match parsed:
    case Fail{error}:
      Fail{PrefundingPackageError{SpvPackage.AtomicFailure{error}}}
    case Done{Atomic.AtomicParts{+subject, +beef}}:
      prefunding_verified(SpvPackage.verify_atomic_wire(Done{Atomic.AtomicParts{subject, beef}}, view, policy), beef, terms)

def prefunding_beef(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +terms: PrefundingTerms) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match parsed:
    case Fail{error}:
      Fail{PrefundingPackageError{SpvPackage.WireFailure{error}}}
    case Done{+beef}:
      prefunding_verified(SpvPackage.verify_beef_v2(beef, view, policy), beef, terms)

def prefunding_project(parsed: Result<&2, &2, Wire.BeefWireError, Wire.BeefV1>) -> Result<&2, &2, Wire.BeefWireError, Wire.BeefV2>:
  match parsed:
    case Fail{error}:
      Fail{error}
    case Done{beef}:
      Done{Graph.project_v1(beef)}

def prefunding_wire(+bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +terms: PrefundingTerms) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match bytes:
    case Con{1, Con{1, Con{1, Con{1, _}}}}:
      prefunding_atomic(Atomic.atomic_parse(bytes), view, policy, terms)
    case Con{1, Con{0, Con{190, Con{239, _}}}}:
      prefunding_beef(prefunding_project(Wire.deserialize_checked(bytes)), view, policy, terms)
    case _:
      prefunding_beef(Wire.deserialize_v2_checked(bytes), view, policy, terms)

def prefunding_terms(ok: Bool, +bytes: +List<U32>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +terms: PrefundingTerms) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match ok:
    case False{}:
      Fail{PrefundingInvalidTerms{}}
    case True{}:
      prefunding_wire(bytes, view, policy, terms)

# The wallet supplies the expected lock and fee-safe minimum. A verified
# output is evidence about the package under this chain view and policy.
def verify_prefunding_evidence(+bytes: +List<U32>, +terms: PrefundingTerms, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, PrefundingError, PrefundingEvidence>:
  match terms:
    case PrefundingTerms{anchor, script, _}:
      match anchor:
        case Prevout.Outpoint{txid, index}:
          prefunding_terms(Common.outpoint_ok(txid, index) && Validated.count_at_least(1n, script) && Common.bytes_ok(script), bytes, view, policy, terms)

# BRC-204 §§3.2–3.4 funding uses the keys already derived for this allowance.
type AllowanceFundingOutput is Data:
  AllowanceFundingOutput{outpoint: Prevout.Outpoint, satoshis: U64.U64}

type AllowanceFundingTerms is Data:
  AllowanceFundingTerms{outputs: +List<AllowanceFundingOutput>, revocation: Prevout.Outpoint, owner_key: +List<U32>, agent_key: +List<U32>}

type AllowanceFundingError is Data:
  AllowanceFundingInvalidTerms{}
  AllowanceFundingPackageError{error: SpvPackage.PackageError}
  AllowanceFundingWrongSubject{}
  AllowanceFundingDuplicateOutput{}
  AllowanceFundingMissingOutput{}
  AllowanceFundingWrongScript{}
  AllowanceFundingWrongAmount{}
  AllowanceFundingOverflow{}

def allowance_funding_amount(checked: Result<&2, &2, Tx.TxWireError, U64.U64>, expected: U64.U64) -> Bool:
  match checked:
    case Done{amount}: u64_eq(amount, expected)
    case Fail{_}: False{}

def allowance_funding_equal(ok: Bool) -> Result<&2, &2, AllowanceFundingError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{AllowanceFundingWrongAmount{}}

def allowance_funding_matches(script_ok: Bool, checked: Result<&2, &2, Tx.TxWireError, U64.U64>, expected: U64.U64) -> Result<&2, &2, AllowanceFundingError, Unit>:
  match script_ok:
    case False{}: Fail{AllowanceFundingWrongScript{}}
    case True{}: allowance_funding_equal(allowance_funding_amount(checked, expected))

def allowance_funding_output(out: Maybe<&2, Tx.TxOutBytes>, +expected: U64.U64, +expected_script: +List<U32>) -> Result<&2, &2, AllowanceFundingError, Unit>:
  match out:
    case None{}: Fail{AllowanceFundingMissingOutput{}}
    case Some{+found}:
      match found:
        case Tx.TxOutBytes{_, script}:
          allowance_funding_matches(Common.bytes_eq(script, expected_script), Tx.sat64(found), expected)

def allowance_funding_lookup(same: Bool, +outputs: +List<Tx.TxOutBytes>, index: U32, +amount: U64.U64, +script: +List<U32>) -> Result<&2, &2, AllowanceFundingError, Unit>:
  match same:
    case False{}: Fail{AllowanceFundingWrongSubject{}}
    case True{}: allowance_funding_output(Remittance.nth_output.go(outputs, 0, index, None{}), amount, script)

def allowance_funding_outpoint(+target: Prevout.Outpoint, +subject: +List<U32>, +outputs: +List<Tx.TxOutBytes>, +amount: U64.U64, +script: +List<U32>) -> Result<&2, &2, AllowanceFundingError, Unit>:
  match target:
    case Prevout.Outpoint{txid, +index}:
      allowance_funding_lookup(Common.bytes_eq(txid, subject), outputs, index, amount, script)

def allowance_funding_le(a: AllowanceFundingOutput, b: AllowanceFundingOutput) -> Bool:
  match a b:
    case AllowanceFundingOutput{Prevout.Outpoint{_, left}, _} AllowanceFundingOutput{Prevout.Outpoint{_, right}, _}:
      U32.is_le(left, right)

def allowance_duplicate_index(previous: Maybe<&2, U32>, index: U32) -> Bool:
  match previous:
    case None{}: False{}
    case Some{left}: U32.is_eq(left, index)

def allowance_funding_add(total: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match total:
    case Done{n}: Done{n}
    case Fail{_}: Fail{AllowanceFundingOverflow{}}

def allowance_funding_unique(duplicate: Bool) -> Result<&2, &2, AllowanceFundingError, Unit>:
  match duplicate:
    case True{}: Fail{AllowanceFundingDuplicateOutput{}}
    case False{}: Done{Unit{}}

def allowance_funding_outputs(+listed: +List<AllowanceFundingOutput>, previous: Maybe<&2, U32>, +revocation: U32, +subject: +List<U32>, +outputs: +List<Tx.TxOutBytes>, +lock: +List<U32>, total: U64.U64) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match listed:
    case []: Done{total}
    case AllowanceFundingOutput{Prevout.Outpoint{txid, +index}, +satoshis} <> rest:
      do Result<&2, &2, AllowanceFundingError, U64.U64>:
        _ : Unit <- allowance_funding_unique(allowance_duplicate_index(previous, index) || U32.is_eq(index, revocation))
        _ : Unit <- allowance_funding_outpoint(Prevout.Outpoint{txid, index}, subject, outputs, satoshis, lock)
        sum : U64.U64 <- allowance_funding_add(U64.add(total, satoshis))
        allowance_funding_outputs(rest, Some{index}, revocation, subject, outputs, lock, sum)

def allowance_funding_transaction(tx: Maybe<&2, Tx.TransactionBytes>, +subject: +List<U32>, terms: AllowanceFundingTerms) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match tx terms:
    case Some{Tx.TransactionBytes{_, _, +outputs, _}} AllowanceFundingTerms{listed, Prevout.Outpoint{txid, +index}, +owner, agent}:
      do Result<&2, &2, AllowanceFundingError, U64.U64>:
        _ : Unit <- allowance_funding_outpoint(Prevout.Outpoint{txid, index}, subject, outputs, U64.U64{1, 0}, List.append(&2, U32, 33 <> owner, [172]))
        +lock : +List<U32> = List.append(&2, U32, 99 <> (33 <> agent), List.append(&2, U32, 172 <> (103 <> (33 <> owner)), [172, 104]))
        allowance_funding_outputs(List.sort(~AllowanceFundingOutput, ~allowance_funding_le, listed), None{}, index, subject, outputs, lock, U64.U64{0, 0})
    case _ _: Fail{AllowanceFundingMissingOutput{}}

def allowance_funding_package(result: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, beef: Wire.BeefV2, terms: AllowanceFundingTerms) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match result beef:
    case Fail{error} _: Fail{AllowanceFundingPackageError{error}}
    case Done{SpvPackage.FullSpvVerified{+subject, _}} Wire.BeefV2{_, records}:
      allowance_funding_transaction(Remittance.find_subject_tx(records, subject), subject, terms)

def allowance_funding_atomic(parsed: Result<&2, &2, Atomic.AtomicError, Atomic.AtomicParts>, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, +terms: AllowanceFundingTerms) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match parsed:
    case Fail{error}: Fail{AllowanceFundingPackageError{SpvPackage.AtomicFailure{error}}}
    case Done{Atomic.AtomicParts{subject, +beef}}:
      allowance_funding_package(SpvPackage.verify_atomic_wire(Done{Atomic.AtomicParts{subject, beef}}, view, policy), beef, terms)

def allowance_funding_wire(ok: Bool, bytes: +List<U32>, +terms: AllowanceFundingTerms, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match ok:
    case False{}: Fail{AllowanceFundingInvalidTerms{}}
    case True{}: allowance_funding_atomic(Atomic.atomic_parse(bytes), view, policy, terms)

def allowance_funding_nonempty(+outputs: +List<AllowanceFundingOutput>) -> Bool:
  match outputs:
    case Nil{}: False{}
    case _ <> _: True{}

def verify_allowance_funding(+bytes: +List<U32>, +terms: AllowanceFundingTerms, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy) -> Result<&2, &2, AllowanceFundingError, U64.U64>:
  match terms:
    case AllowanceFundingTerms{outputs, _, +owner, +agent}:
      allowance_funding_wire(allowance_funding_nonempty(outputs) && Common.sec_compressed_ok(owner) && Common.sec_compressed_ok(agent) && Bool.not(Common.bytes_eq(owner, agent)), bytes, terms, view, policy)


# BRC-177 portable lifecycle evidence. Transaction IDs use wire order in
# the typed records and display order in the signed JSON.
type LifecycleNetwork is Data:
  LifecycleMainnet{}
  LifecycleTestnet{}

type LifecycleMode is Data:
  LifecycleTimestamp{at: U64.U64}
  LifecycleBlockheight{height: U64.U64}
  LifecycleNever{}

type LifecycleStatement is Data:
  LifecycleStatement{network: LifecycleNetwork, root_txid: +List<U32>, anchor: Prevout.Outpoint, mode: LifecycleMode}

type LifecycleError is Data:
  LifecycleInvalidStatement{}
  LifecycleWrongNetwork{}
  LifecycleNoncanonical{}
  LifecycleWrongSigner{}
  LifecycleInvalidRoot{}
  LifecycleWrongRoot{}
  LifecycleMissingAnchor{}
  LifecycleBadSignature{}

def lifecycle_network_text(+net: LifecycleNetwork) -> String:
  match net:
    case LifecycleMainnet{}: "mainnet"
    case LifecycleTestnet{}: "testnet"

def lifecycle_mode_text(+mode: LifecycleMode) -> String:
  match mode:
    case LifecycleTimestamp{at}: "\"timestamp\",\"value\":" ++ Sessions.size_decimal(at)
    case LifecycleBlockheight{height}: "\"blockheight\",\"value\":" ++ Sessions.size_decimal(height)
    case LifecycleNever{}: "\"never\",\"value\":null"

def lifecycle_mode_ok(+mode: LifecycleMode) -> Bool:
  match mode:
    case LifecycleTimestamp{at}: Common.u64_le(at, U64.U64{4294967295, 2097151})
    case LifecycleBlockheight{height}: Common.u64_le(height, U64.U64{4294967295, 2097151})
    case LifecycleNever{}: True{}

def lifecycle_json(net: String, root_id: +List<U32>, anchor_id: +List<U32>, index: U32, mode: LifecycleMode) -> +List<U32>:
  json = "{\"version\":1,\"network\":\"" ++ net ++ "\",\"rootTXID\":\"" ++ Sessions.hex_encode(List.reverse(&2, U32, root_id)) ++ "\",\"anchor\":\"" ++ Sessions.hex_encode(List.reverse(&2, U32, anchor_id)) ++ "." ++ U32.show(index) ++ "\",\"mode\":" ++ lifecycle_mode_text(mode) ++ "}"
  Brc43.codepoints(json)

def lifecycle_message(canonical: +List<U32>) -> +List<U32>:
  List.append(&2, U32, Brc43.codepoints("BRC177-LIFECYCLE-V1\n"), canonical)

def lifecycle_input_matches(+input: Tx.TxInBytes, +txid: +List<U32>, index: U32) -> Bool:
  match input:
    case Tx.TxInBytes{prevout, _, _}:
      match prevout:
        case Prevout.Outpoint{parent, vout}:
          U32.is_eq(vout, index) && Common.bytes_eq(txid, parent)

def lifecycle_has_anchor(+inputs: +List<Tx.TxInBytes>, +txid: +List<U32>, +index: U32, found: Bool) -> Bool:
  match inputs found:
    case _ True{}:
      True{}
    case Nil{} False{}:
      False{}
    case +input <> tail False{}:
      lifecycle_has_anchor(tail, txid, index, lifecycle_input_matches(input, txid, index))

def lifecycle_verified(signature: Result<&2, &2, Common.Diagnostic, Bool>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match signature:
    case Done{True{}}:
      Done{statement}
    case _:
      Fail{LifecycleBadSignature{}}

def lifecycle_key(child: Result<&2, &2, Brc42.Brc42Error, +List<U32>>, +canonical: +List<U32>, +der: +List<U32>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match child:
    case Fail{_}:
      Fail{LifecycleWrongSigner{}}
    case Done{key}:
      +message = lifecycle_message(canonical)
      lifecycle_verified(Common.verify_der_ecdsa(Hash.sha256(message), der, key, False{}), statement)

def lifecycle_anchor(matches: Bool, +signer: +List<U32>, +canonical: +List<U32>, +der: +List<U32>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match matches:
    case False{}:
      Fail{LifecycleMissingAnchor{}}
    case True{}:
      # BRC-43 [2, "p nosend lifecycle"], key ID "1", anyone.
      lifecycle_key(Brc42.brc42_child_public(Brc43.one_priv_bytes(), signer, Brc43.codepoints("2-p nosend lifecycle-1")), canonical, der, statement)

def lifecycle_root_matches(id_matches: Bool, +inputs: +List<Tx.TxInBytes>, +signer: +List<U32>, +canonical: +List<U32>, +der: +List<U32>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match id_matches:
    case False{}:
      Fail{LifecycleWrongRoot{}}
    case True{}:
      match statement:
        case LifecycleStatement{_, _, anchor, _}:
          match anchor:
            case Prevout.Outpoint{txid, index}:
              lifecycle_anchor(lifecycle_has_anchor(inputs, txid, index, False{}), signer, canonical, der, statement)

def lifecycle_root(parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +root: +List<U32>, +signer: +List<U32>, +canonical: +List<U32>, +der: +List<U32>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match parsed:
    case Fail{_}:
      Fail{LifecycleInvalidRoot{}}
    case Done{Tx.TransactionBytes{_, inputs, _, _}}:
      match statement:
        case LifecycleStatement{_, txid, _, _}:
          lifecycle_root_matches(Common.bytes_eq(Hash.hash256(root), txid), inputs, signer, canonical, der, statement)

def lifecycle_evidence(canonical_ok: Bool, signer_ok: Bool, +root: +List<U32>, +signer: +List<U32>, +canonical: +List<U32>, +der: +List<U32>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match canonical_ok signer_ok:
    case False{} _:
      Fail{LifecycleNoncanonical{}}
    case True{} False{}:
      Fail{LifecycleWrongSigner{}}
    case True{} True{}:
      lifecycle_root(Tx.deserialize_checked(root), root, signer, canonical, der, statement)

def lifecycle_statement(fields_ok: Bool, network_ok: Bool, +net: String, +root_id: +List<U32>, +anchor_id: +List<U32>, index: U32, +mode: LifecycleMode, +wire: +List<U32>, +root: +List<U32>, +signer: +List<U32>, +trusted: +List<U32>, +der: +List<U32>, +statement: LifecycleStatement) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match fields_ok network_ok:
    case False{} _:
      Fail{LifecycleInvalidStatement{}}
    case True{} False{}:
      Fail{LifecycleWrongNetwork{}}
    case True{} True{}:
      +canonical = lifecycle_json(net, root_id, anchor_id, index, mode)
      lifecycle_evidence(Common.bytes_eq(wire, canonical), Common.bytes_eq(signer, trusted) && Common.sec_compressed_ok(signer), root, signer, canonical, der, statement)

# The delivery adapter supplies the decoded carrier and the unchanged
# statement bytes, plus the network and the responsible identity it trusts.
def verify_lifecycle_statement(+statement: LifecycleStatement, +statement_wire: +List<U32>, +root: +List<U32>, +signer: +List<U32>, +der: +List<U32>, +expected_network: LifecycleNetwork, +trusted_signer: +List<U32>) -> Result<&2, &2, LifecycleError, LifecycleStatement>:
  match statement:
    case LifecycleStatement{net, root_id, anchor, mode}:
      match anchor:
        case Prevout.Outpoint{anchor_id, index}:
          +network = lifecycle_network_text(net)
          lifecycle_statement(Common.hash32_ok(root_id) && Common.outpoint_ok(anchor_id, index) && lifecycle_mode_ok(mode),
            String.eq(network, lifecycle_network_text(expected_network)), network, root_id, anchor_id, index, mode,
            statement_wire, root, signer, trusted_signer, der, statement)

# --------------------------------------------------------------------------
# BRC-204 — agent allowance records and decisions
# --------------------------------------------------------------------------

type AllowanceRecord is Data:
  AllowanceRecord{allowance_id: +List<U32>, funding_total: U64.U64, spent: U64.U64, expires_at: U64.U64, swept: Bool, permitted_payees: +List<+List<U32>>}

type AllowanceRequest is Data:
  AllowanceRequest{amount: U64.U64, now: U64.U64, payee: +List<U32>}

type AllowanceVerdict is Data:
  AllowanceOk{reason: String}
  AllowanceDenied{reason: String}

def allowance_id_ok(+bs: +List<U32>) -> Bool:
  at_least_n(16n, bs)

def member_bytes(+ys: +List<+List<U32>>,  +target: +List<U32>) -> Bool:
  match ys:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(bytes_eq(h, target), member_bytes(t, target))

def request_now_h(+request: AllowanceRequest) -> U64.U64:
  match request:
    case AllowanceRequest{_, now, _}:
      now

def request_amount_h(+request: AllowanceRequest) -> U64.U64:
  match request:
    case AllowanceRequest{amount, _, _}:
      amount

def request_payee_h(+request: AllowanceRequest) -> +List<U32>:
  match request:
    case AllowanceRequest{_, _, payee}:
      payee

def payee_permitted(+payee: +List<U32>,  +permitted_payees: +List<+List<U32>>) -> Bool:
  match permitted_payees:
    case Nil{}:
      True{}
    case _:
      member_bytes(permitted_payees, payee)

def decide_allowance.budget2.mx26(+sum: U64.U64,  +funding_total: U64.U64, +mval: Bool) -> AllowanceVerdict:
  match mval:
    case True{}:
      AllowanceDenied{"insufficient allowance"}
    case False{}:
      AllowanceOk{"allowance funds available"}

def decide_allowance.budget2(+sum: U64.U64,  +funding_total: U64.U64) -> AllowanceVerdict:
  decide_allowance.budget2.mx26(sum, funding_total, u64_gt(sum, funding_total))

# Sweep decision (owner take-back; allowed any time before it has happened)

def decide_allowance.budget.mx27(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  mval: Maybe<&2, U64.U64>) -> AllowanceVerdict:
  match mval:
    case None{}:
      AllowanceDenied{"insufficient allowance"}
    case Some{sum}:
      decide_allowance.budget2(sum, funding_total)

def decide_allowance.budget(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64) -> AllowanceVerdict:
  decide_allowance.budget.mx27(request, funding_total, spent, u64_add_ok(spent, request_amount_h(request)))

def decide_allowance.payee2(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +permitted_payees: +List<+List<U32>>, +permitted: Bool) -> AllowanceVerdict:
  match permitted:
    case False{}:
      AllowanceDenied{"payee not permitted"}
    case True{}:
      decide_allowance.budget(request, funding_total, spent)

def decide_allowance.payee(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +permitted_payees: +List<+List<U32>>) -> AllowanceVerdict:
  decide_allowance.payee2(request, funding_total, spent, permitted_payees, payee_permitted(request_payee_h(request), permitted_payees))

def decide_allowance.expiry3.mx28(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +expires_at: U64.U64,  +permitted_payees: +List<+List<U32>>, +mval: Bool) -> AllowanceVerdict:
  match mval:
    case True{}:
      AllowanceDenied{"allowance expired"}
    case False{}:
      decide_allowance.payee(request, funding_total, spent, permitted_payees)

def decide_allowance.expiry3(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +expires_at: U64.U64,  +permitted_payees: +List<+List<U32>>) -> AllowanceVerdict:
  decide_allowance.expiry3.mx28(request, funding_total, spent, expires_at, permitted_payees, u64_ge(request_now_h(request), expires_at))

def decide_allowance.expiry2(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +expires_at: U64.U64,  +permitted_payees: +List<+List<U32>>, +no_expiry: Bool) -> AllowanceVerdict:
  match no_expiry:
    case True{}:
      decide_allowance.payee(request, funding_total, spent, permitted_payees)
    case False{}:
      decide_allowance.expiry3(request, funding_total, spent, expires_at, permitted_payees)

def decide_allowance.expiry(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +expires_at: U64.U64,  +permitted_payees: +List<+List<U32>>) -> AllowanceVerdict:
  decide_allowance.expiry2(request, funding_total, spent, expires_at, permitted_payees, u64_eq(expires_at, u64_zero()))

def decide_allowance.swept(+request: AllowanceRequest,  +funding_total: U64.U64,  +spent: U64.U64,  +expires_at: U64.U64, +swept: Bool,  +permitted_payees: +List<+List<U32>>) -> AllowanceVerdict:
  match swept:
    case True{}:
      AllowanceDenied{"allowance revoked"}
    case False{}:
      decide_allowance.expiry(request, funding_total, spent, expires_at, permitted_payees)

def decide_allowance.id(+request: AllowanceRequest,  +allowance_id: +List<U32>,  +funding_total: U64.U64,  +spent: U64.U64,  +expires_at: U64.U64, +swept: Bool,  +permitted_payees: +List<+List<U32>>, +id_ok: Bool) -> AllowanceVerdict:
  match id_ok:
    case False{}:
      AllowanceDenied{"invalid allowance id"}
    case True{}:
      decide_allowance.swept(request, funding_total, spent, expires_at, swept, permitted_payees)

def decide_allowance.go(+request: AllowanceRequest, +allowance_id: +List<U32>, +funding_total: U64.U64, +spent: U64.U64, +expires_at: U64.U64, +swept: Bool, +permitted_payees: +List<+List<U32>>) -> AllowanceVerdict:
  decide_allowance.id(request, allowance_id, funding_total, spent, expires_at, swept, permitted_payees, allowance_id_ok(allowance_id))

def decide_allowance(+request: AllowanceRequest,  +record: AllowanceRecord) -> AllowanceVerdict:
  match record:
    case AllowanceRecord{allowance_id, funding_total, spent, expires_at, swept, permitted_payees}:
      decide_allowance.go(request, allowance_id, funding_total, spent, expires_at, swept, permitted_payees)

type SweepVerdict is Data:
  SweepAllowed{}
  SweepBlocked{reason: String}

def sweep_decision(+record: AllowanceRecord) -> SweepVerdict:
  match record:
    case AllowanceRecord{_, _, _, _, swept, _}:
      match swept:
        case True{}:
          SweepBlocked{"already swept"}
        case False{}:
          SweepAllowed{}

# --------------------------------------------------------------------------
# Ports (clock, ledger storage, chain verification, broadcast, sweep)
# --------------------------------------------------------------------------

type SpendPolicyPortAvailability is Data:
  SpendPolicyUnavailable{}
  SpendPolicyAvailable{}

def clock_availability() -> SpendPolicyPortAvailability:
  SpendPolicyUnavailable{}

def ledger_store_availability() -> SpendPolicyPortAvailability:
  SpendPolicyUnavailable{}

def payment_broadcast_availability() -> SpendPolicyPortAvailability:
  SpendPolicyUnavailable{}

def funding_chain_verify_availability() -> SpendPolicyPortAvailability:
  SpendPolicyAvailable{}

def allowance_sweep_completion_availability() -> SpendPolicyPortAvailability:
  SpendPolicyUnavailable{}

def spend_policy_port_str(+p: SpendPolicyPortAvailability) -> String:
  match p:
    case SpendPolicyUnavailable{}:
      "unavailable"
    case SpendPolicyAvailable{}:
      "available"

# --------------------------------------------------------------------------
# Verdict tag helpers (closed-vector laws; harness eyes)
# --------------------------------------------------------------------------

def expiry_decision_tag(+v: ExpiryVerdict) -> String:
  match v:
    case Active{}:
      "active"
    case Expired{_}:
      "expired"

def allowance_verdict_str(+v: AllowanceVerdict) -> String:
  match v:
    case AllowanceOk{reason}:
      reason
    case AllowanceDenied{reason}:
      reason

def nosend_label_error_str(e: NosendLabelError) -> String:
  match e:
    case NosendMissingPrefix{}:
      "NosendMissingPrefix"
    case NosendUnknownMode{}:
      "NosendUnknownMode"
    case NosendTooLongValue{}:
      "NosendTooLongValue"
    case NosendBadDigit{}:
      "NosendBadDigit"
    case NosendLeadingZero{}:
      "NosendLeadingZero"
    case NosendEmptyValue{}:
      "NosendEmptyValue"
    case NosendZeroDuration{}:
      "NosendZeroDuration"
    case NosendTrailing{}:
      "NosendTrailing"

def nosend_label_str(+r: NosendExpiryResult) -> String:
  match r:
    case NosendExpiryOk{_}:
      "ok"
    case NosendExpiryFail{error}:
      nosend_label_error_str(error)
