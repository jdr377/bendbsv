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

def bool_eq(+a: Bool, +b: Bool) -> Bool:
  match a b:
    case True{} True{}:
      True{}
    case False{} False{}:
      True{}
    case _ _:
      False{}

# Fieldwise equality over all 12 PolicyRecord fields (W5-02 envelope binding).
def policy_record_eq(+a: PolicyRecord, +b: PolicyRecord) -> Bool:
  match a b:
    case PolicyRecord{ae, at, apc, apw, atb, ar, adm, ah, aet, aeo, abb, acd} PolicyRecord{be, bt, bpc, bpw, btb, br, bdm, bh, bet, beo, bbb, bcd}:
      u64_eq(ae, be) && u64_eq(at, bt) && u64_eq(apc, bpc) && u64_eq(apw, bpw) && u64_eq(atb, btb) && u64_eq(ar, br) && u64_eq(adm, bdm) && bool_eq(ah, bh) && bool_eq(aet, bet) && bool_eq(aeo, beo) && u64_eq(abb, bbb) && u64_eq(acd, bcd)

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

# decide_spend_post_build_envelope (W5-02 binding) is defined after
# envelope_policy_record below, where its projection dependency lives.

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

# --------------------------------------------------------------------------
# BRC-181 S9 supersession compare + S6 reservation lifecycle (wave 4)
#
# Bounds (read before use):
#   * The `Maybe` current in `policy_revision_supersession` is the host-
#     supplied durable snapshot. `None` means "no record supplied", never
#     "storage unavailable": this pure type cannot represent a storage
#     failure, so a host whose durable read failed MUST NOT call with `None`;
#     it must refuse to open/load before reaching here. Locking, atomic
#     adoption/persistence, durability, monotonic clock, coin holding,
#     signing and broadcast stay host duties (BRC-181 S6/S7/S9).
#   * `reserve_draft_spend` is the single production entry that both debits
#     and yields a signable (Pending) reservation; it calls the retained
#     bound core `reserve_autonomous_spend`. `signing_authorization` gates
#     signing on frozen state, then seq + exact 32-byte draft commitment.
#     A pre-build `decide_spend` AllowAuto alone never produces a reservation.
#   * `PolicyRecord` stays an explicit argument (its shape is frozen for
#     retained callers/laws) but is now bound inside
#     `decide_spend_post_build_envelope`: the record derived from the
#     verified envelope (`envelope_policy_record` + `envelope_max_fee`) must
#     match it fieldwise, else the reserve refuses with no debit. The
#     envelope passed by a real caller must be one returned by
#     `verify_policy_envelope`; `envelope_with_max_fee` /
#     `envelope_with_policy` below are fixture/example constructions only
#     and prove nothing about authenticity.
#   * Window membership is derivable from `Reservation` entries: each entry
#     carries (seq, now, debit, new_dests, dests, status), so period / rate /
#     burst / seen-destination windows are keyed by seq and rollback removes
#     exactly that seq's contributions. `distinct_seen_dests` is maintained
#     incrementally relative to surviving entries (exact when the lifecycle
#     entries represent the seen set, e.g. a fresh lifecycle ledger; a seeded
#     base count for destinations not represented in `entries` is the host
#     snapshot's own responsibility and is preserved, not recomputed).
# --------------------------------------------------------------------------

type PolicyRevision is Data:
  PolicyRevision{account_id: +List<U32>, origin_token: +List<U32>, issued_at: U64.U64, nonce: +List<U32>, payload_fingerprint: +List<U32>}

type SupersessionDecision is Data:
  InstallFirst{effective: PolicyRevision}
  Supersede{effective: PolicyRevision}
  RefuseInvalidSignature{effective: Maybe<&2, PolicyRevision>}
  RefuseDifferentKey{effective: PolicyRevision}
  RefuseStale{effective: PolicyRevision}
  RefuseReplay{effective: PolicyRevision}
  RefuseReplayConflict{effective: PolicyRevision}

def bytes_head_cmp2(ord: Cmp) -> Cmp:
  match ord:
    case LT{}:
      LT{}
    case EQ{}:
      EQ{}
    case GT{}:
      GT{}

def bytes_head_cmp(+x: U32, +y: U32) -> Cmp:
  bytes_head_cmp2(U32.cmp(x, y))

def bytes_lex_cmp.sticky(+fallback: Cmp, acc: Cmp) -> Cmp:
  match acc:
    case EQ{}:
      fallback
    case GT{}:
      GT{}
    case LT{}:
      LT{}

def bytes_lex_cmp.go(+a: +List<U32>, +b: +List<U32>, acc: Cmp) -> Cmp:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          bytes_lex_cmp.sticky(EQ{}, acc)
        case _ <> _:
          bytes_lex_cmp.sticky(LT{}, acc)
    case +x <> xs:
      match b:
        case Nil{}:
          bytes_lex_cmp.sticky(GT{}, acc)
        case +y <> ys:
          bytes_lex_cmp.go(xs, ys, bytes_lex_cmp.sticky(bytes_head_cmp(x, y), acc))

def bytes_lex_cmp(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  bytes_lex_cmp.go(a, b, EQ{})

def revision_same_key(+cur: PolicyRevision, +cand: PolicyRevision) -> Bool:
  match cur cand:
    case PolicyRevision{+ca, +co, _, _, _} PolicyRevision{+aa, +ao, _, _, _}:
      andb(bytes_eq(ca, aa), bytes_eq(co, ao))

def revision_fingerprint_eq(+cur: PolicyRevision, +cand: PolicyRevision) -> Bool:
  match cur cand:
    case PolicyRevision{_, _, _, _, +cf} PolicyRevision{_, _, _, _, +af}:
      bytes_eq(cf, af)

def revision_order.issued2(+cur_n: +List<U32>, +cand_n: +List<U32>, ord: Cmp) -> Cmp:
  match ord:
    case GT{}:
      GT{}
    case LT{}:
      LT{}
    case EQ{}:
      bytes_lex_cmp(cand_n, cur_n)

def revision_order.issued(+cur_i: U64.U64, +cand_i: U64.U64, +cur_n: +List<U32>, +cand_n: +List<U32>) -> Cmp:
  revision_order.issued2(cur_n, cand_n, U64.cmp_u64(cand_i, cur_i))

def revision_order_of(+cur: PolicyRevision, +cand: PolicyRevision) -> Cmp:
  match cur cand:
    case PolicyRevision{_, _, ci, cn, _} PolicyRevision{_, _, ai, an, _}:
      revision_order.issued(ci, ai, cn, an)

def policy_revision_supersession.eq(+cur: PolicyRevision, +cand: PolicyRevision, +same_fp: Bool) -> SupersessionDecision:
  match same_fp:
    case True{}:
      RefuseReplay{cur}
    case False{}:
      RefuseReplayConflict{cur}

def policy_revision_supersession.order(+cur: PolicyRevision, +cand: PolicyRevision, ord: Cmp) -> SupersessionDecision:
  match ord:
    case GT{}:
      Supersede{cand}
    case LT{}:
      RefuseStale{cur}
    case EQ{}:
      policy_revision_supersession.eq(cur, cand, revision_fingerprint_eq(cur, cand))

def policy_revision_supersession.keyed2(+current: PolicyRevision, +candidate: PolicyRevision, same_key: Bool) -> SupersessionDecision:
  match same_key:
    case False{}:
      RefuseDifferentKey{current}
    case True{}:
      policy_revision_supersession.order(current, candidate, revision_order_of(current, candidate))

def policy_revision_supersession.keyed(+current: PolicyRevision, +candidate: PolicyRevision) -> SupersessionDecision:
  policy_revision_supersession.keyed2(current, candidate, revision_same_key(current, candidate))

def policy_revision_supersession.no_current(+current: Maybe<&2, PolicyRevision>, +candidate: PolicyRevision) -> SupersessionDecision:
  match current:
    case None{}:
      InstallFirst{candidate}
    case Some{cur}:
      policy_revision_supersession.keyed(cur, candidate)

def policy_revision_supersession.sig_ok(+current: Maybe<&2, PolicyRevision>, +candidate: PolicyRevision, +valid: Bool) -> SupersessionDecision:
  match valid:
    case True{}:
      policy_revision_supersession.no_current(current, candidate)
    case False{}:
      RefuseInvalidSignature{current}

def policy_revision_supersession(+current: Maybe<&2, PolicyRevision>, +candidate: PolicyRevision, +signature_valid: Bool) -> SupersessionDecision:
  policy_revision_supersession.sig_ok(current, candidate, signature_valid)

def supersession_outcome_str(+d: SupersessionDecision) -> String:
  match d:
    case InstallFirst{_}:
      "install-first"
    case Supersede{_}:
      "supersede"
    case RefuseInvalidSignature{_}:
      "refuse-invalid-signature"
    case RefuseDifferentKey{_}:
      "refuse-different-key"
    case RefuseStale{_}:
      "refuse-stale"
    case RefuseReplay{_}:
      "refuse-replay"
    case RefuseReplayConflict{_}:
      "refuse-replay-conflict"

# Test-support construction ONLY (never authenticity): builds a synthetic
# VerifiedPolicyEnvelope value carrying the fields the pure decisions read.
# Production callers must pass only the output of verify_policy_envelope.
# envelope_with_max_fee is retained for historical examples; it is incomplete
# as a policy envelope and the W5-02 binding now refuses it in reserve paths.
def envelope_with_max_fee(+max_fee: U64.U64) -> VerifiedPolicyEnvelope:
  VerifiedPolicyEnvelope{[Sessions.PacketMember{"max_fee", Sessions.PacketInteger{Sessions.PacketJsonInteger{max_fee, False{}}}}], [], []}

type PolicyDestCap is Data:
  PolicyDestCap{dest: String, cap: U64.U64}

def codepoints_to_string.go(+bs: +List<U32>, +acc: String) -> String:
  match bs:
    case Nil{}:
      acc
    case Con{+c, rest}:
      codepoints_to_string.go(rest, acc ++ SCon{Chr{c}, SNil{}})

def codepoints_to_string(+bs: +List<U32>) -> String:
  codepoints_to_string.go(bs, "")

def envelope_allowlist_member(+dest: String) -> Sessions.PacketJson:
  Sessions.PacketString{dest}

def envelope_allowlist_values(+dests: +List<String>) -> +List<Sessions.PacketJson>:
  match dests:
    case Nil{}:
      Nil{}
    case Con{+dest, rest}:
      envelope_allowlist_member(dest) <> envelope_allowlist_values(rest)

def envelope_dest_cap_value(+cap: PolicyDestCap) -> Sessions.PacketJson:
  match cap:
    case PolicyDestCap{dest, amount}:
      Sessions.PacketArray{[Sessions.PacketString{dest}, Sessions.PacketInteger{Sessions.PacketJsonInteger{amount, False{}}}]}

def envelope_dest_caps_values(+caps: +List<PolicyDestCap>) -> +List<Sessions.PacketJson>:
  match caps:
    case Nil{}:
      Nil{}
    case Con{+cap, rest}:
      envelope_dest_cap_value(cap) <> envelope_dest_caps_values(rest)

def envelope_number_member(+name: String, +value: U64.U64) -> Sessions.PacketMember:
  Sessions.PacketMember{name, Sessions.PacketInteger{Sessions.PacketJsonInteger{value, False{}}}}

def envelope_bool_member(+name: String, +value: Bool) -> Sessions.PacketMember:
  Sessions.PacketMember{name, Sessions.PacketBoolean{value}}

def envelope_text_member(+name: String, +value: String) -> Sessions.PacketMember:
  Sessions.PacketMember{name, Sessions.PacketString{value}}

# Test-support builder (fixture construction only, never authenticity):
# emits every payload field envelope_policy_record / envelope_max_fee /
# policy_revision_from_envelope read, from the supplied PolicyRecord plus
# max_fee, origin_token (text codepoint bytes), dest_allowlist (canonical
# destination strings) and dest_caps (PolicyDestCap rows). account_id (7),
# issued_at (1752710400) and nonce ("a1b2c3d4e5f60718") are the BRC-181
# Vector A test constants, emitted so revision derivation is representable
# in fixtures; they assert nothing about any real envelope.
def envelope_with_policy(+policy: PolicyRecord, +max_fee: U64.U64, +origin_token: +List<U32>, +dest_allowlist: +List<String>, +dest_caps: +List<PolicyDestCap>) -> VerifiedPolicyEnvelope:
  VerifiedPolicyEnvelope{[
    envelope_number_member("account_id", U64.U64{7, 0}),
    envelope_number_member("cb_burst_per_s", policy_cb_burst(policy)),
    envelope_number_member("cb_max_new_dests", policy_cb_max_new_dests(policy)),
    Sessions.PacketMember{"dest_allowlist", Sessions.PacketArray{envelope_allowlist_values(dest_allowlist)}},
    Sessions.PacketMember{"dest_caps", Sessions.PacketArray{envelope_dest_caps_values(dest_caps)}},
    envelope_bool_member("escalate_off_allowlist", policy_escalate_off_allowlist(policy)),
    envelope_bool_member("escalate_over_per_tx", policy_escalate_over_per_tx(policy)),
    envelope_number_member("expiry_epoch", policy_expiry(policy)),
    envelope_number_member("issued_at", U64.U64{1752710400, 0}),
    envelope_number_member("max_fee", max_fee),
    envelope_text_member("nonce", "a1b2c3d4e5f60718"),
    envelope_text_member("origin_token", codepoints_to_string(origin_token)),
    envelope_number_member("per_tx_cap", policy_per_tx(policy)),
    envelope_number_member("period_cap", policy_period_cap(policy)),
    envelope_number_member("period_window_s", period_window_of(policy)),
    envelope_number_member("rate_limit", policy_rate_limit(policy)),
    envelope_number_member("total_budget", policy_total_budget(policy))], [], []}

def envelope_text_field.value(+value: Sessions.PacketJson) -> Maybe<&2, +List<U32>>:
  match value:
    case Sessions.PacketString{+text}:
      Some{Sessions.json_codepoints(text)}
    case _:
      None{}

def envelope_text_field.mx(mval: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, +List<U32>>:
  match mval:
    case Some{value}:
      envelope_text_field.value(value)
    case None{}:
      None{}

def envelope_text_field.go(+members: +List<Sessions.PacketMember>, +name: String) -> Maybe<&2, +List<U32>>:
  envelope_text_field.mx(Sessions.packet_json_member(members, name))

def policy_revision_from_envelope.issued_ok(issued: Maybe<&2, U64.U64>, nonce: Maybe<&2, +List<U32>>, origin: Maybe<&2, +List<U32>>, +account_id: +List<U32>, +fingerprint: +List<U32>) -> Maybe<&2, PolicyRevision>:
  match issued nonce origin:
    case Some{i} Some{n} Some{o}:
      Some{PolicyRevision{account_id, o, i, n, fingerprint}}
    case _ _ _:
      None{}

# Derives (issued_at, nonce, origin_token) from the verified payload. The
# caller supplies the account_id bytes and payload fingerprint (host encoding
# of the verified account_id number / payload digest); a missing or mistyped
# payload field yields None (fail closed, never a partial revision).
def policy_revision_from_envelope(+envelope: VerifiedPolicyEnvelope, +account_id: +List<U32>, +fingerprint: +List<U32>) -> Maybe<&2, PolicyRevision>:
  match envelope:
    case VerifiedPolicyEnvelope{payload, _, _}:
      policy_revision_from_envelope.issued_ok(envelope_number_field.go(payload, "issued_at"), envelope_text_field.go(payload, "nonce"), envelope_text_field.go(payload, "origin_token"), account_id, fingerprint)

def envelope_bool_field.value(+value: Sessions.PacketJson) -> Maybe<&2, Bool>:
  match value:
    case Sessions.PacketBoolean{b}:
      Some{b}
    case _:
      None{}

def envelope_bool_field.mx(mval: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, Bool>:
  match mval:
    case Some{value}:
      envelope_bool_field.value(value)
    case None{}:
      None{}

def envelope_bool_field.go(+members: +List<Sessions.PacketMember>, +name: String) -> Maybe<&2, Bool>:
  envelope_bool_field.mx(Sessions.packet_json_member(members, name))

type DestCapsProjection is Data:
  DestCapsEmpty{}
  DestCapsPresent{min_cap: U64.U64}
  DestCapsMalformed{}

def u64_min.mx(+a: U64.U64, +b: U64.U64, lt: Bool) -> U64.U64:
  match lt:
    case True{}:
      a
    case False{}:
      b

def u64_min(+a: U64.U64, +b: U64.U64) -> U64.U64:
  u64_min.mx(a, b, u64_lt(a, b))

def string_member(+xs: +List<String>, +target: String) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{head, tail}:
      or_bool(String.eq(head, target), string_member(tail, target))

def envelope_dest_cap_row_valid(+dest: String, +amount: U64.U64, +seen: +List<String>) -> Bool:
  notb(string_member(seen, dest)) && policy_destination_text(dest) && policy_number_ok(amount) && notb(U64.is_zero(amount))

def envelope_dest_caps_min_acc(acc: Maybe<&2, U64.U64>, +amount: U64.U64) -> Maybe<&2, U64.U64>:
  match acc:
    case Some{m}:
      Some{u64_min(m, amount)}
    case None{}:
      Some{amount}

def envelope_dest_caps_seen(+dest: String, +seen: +List<String>, valid: Bool) -> +List<String>:
  match valid:
    case True{}:
      dest <> seen
    case False{}:
      seen

def envelope_dest_caps_acc(+acc: Maybe<&2, U64.U64>, +amount: U64.U64, valid: Bool) -> Maybe<&2, U64.U64>:
  match valid:
    case True{}:
      envelope_dest_caps_min_acc(acc, amount)
    case False{}:
      acc

def envelope_dest_caps_projection.go(+rows: +List<Sessions.PacketJson>, +seen: +List<String>, +acc: Maybe<&2, U64.U64>, bad: Bool) -> DestCapsProjection:
  match rows acc bad:
    case Nil{} Some{m} False{}:
      DestCapsPresent{m}
    case Nil{} None{} False{}:
      DestCapsEmpty{}
    case Nil{} _ True{}:
      DestCapsMalformed{}
    case Sessions.PacketArray{[Sessions.PacketString{+dest}, Sessions.PacketInteger{Sessions.PacketJsonInteger{+amount, False{}}}]} <> rest sofar False{}:
      envelope_dest_caps_projection.go(rest, envelope_dest_caps_seen(dest, seen, envelope_dest_cap_row_valid(dest, amount, seen)), envelope_dest_caps_acc(sofar, amount, envelope_dest_cap_row_valid(dest, amount, seen)), notb(envelope_dest_cap_row_valid(dest, amount, seen)))
    case _ <> _ _ _:
      DestCapsMalformed{}

def envelope_dest_caps_projection.value(+value: Sessions.PacketJson) -> DestCapsProjection:
  match value:
    case Sessions.PacketArray{rows}:
      envelope_dest_caps_projection.go(rows, [], None{}, False{})
    case _:
      DestCapsMalformed{}

def envelope_dest_caps_projection.mx(mval: Maybe<&2, Sessions.PacketJson>) -> DestCapsProjection:
  match mval:
    case Some{value}:
      envelope_dest_caps_projection.value(value)
    case None{}:
      DestCapsMalformed{}

def envelope_dest_caps_projection.go_payload(+members: +List<Sessions.PacketMember>) -> DestCapsProjection:
  envelope_dest_caps_projection.mx(Sessions.packet_json_member(members, "dest_caps"))

# Numeric/boolean projection of a verified envelope into the frozen
# PolicyRecord shape (W5-02). dest_caps rows project to the presence flag
# plus the minimum cap over well-formed rows (canonical destination text,
# positive in-range cap, no duplicate destination); a malformed or missing
# dest_caps member fails closed with None rather than widening. Empty
# dest_caps projects to has_dest_caps=False, dest_caps_min=0. Per-destination
# caps beyond the minimum are not carried by PolicyRecord: decide_spend's
# dest-caps check therefore applies this minimum as a tighten-only bound
# whenever dest_caps is present. dest_allowlist is not a PolicyRecord field
# (reserve_draft_spend derives off_allowlist against it and dest_caps keys).
def envelope_policy_record.parts(exp: Maybe<&2, U64.U64>, per_tx: Maybe<&2, U64.U64>, period_cap: Maybe<&2, U64.U64>, period_window: Maybe<&2, U64.U64>, total_budget: Maybe<&2, U64.U64>, rate: Maybe<&2, U64.U64>, burst: Maybe<&2, U64.U64>, cb_dests: Maybe<&2, U64.U64>, esc_tx: Maybe<&2, Bool>, esc_off: Maybe<&2, Bool>, caps: DestCapsProjection) -> Maybe<&2, PolicyRecord>:
  match exp per_tx period_cap period_window total_budget rate burst cb_dests esc_tx esc_off caps:
    case Some{e} Some{p} Some{pc} Some{pw} Some{tb} Some{r} Some{cb} Some{cd} Some{et} Some{eo} DestCapsEmpty{}:
      Some{PolicyRecord{e, p, pc, pw, tb, r, U64.U64{0, 0}, False{}, et, eo, cb, cd}}
    case Some{e} Some{p} Some{pc} Some{pw} Some{tb} Some{r} Some{cb} Some{cd} Some{et} Some{eo} DestCapsPresent{dm}:
      Some{PolicyRecord{e, p, pc, pw, tb, r, dm, True{}, et, eo, cb, cd}}
    case _ _ _ _ _ _ _ _ _ _ _:
      None{}

def envelope_policy_record.go(+payload: +List<Sessions.PacketMember>) -> Maybe<&2, PolicyRecord>:
  envelope_policy_record.parts(envelope_number_field.go(payload, "expiry_epoch"), envelope_number_field.go(payload, "per_tx_cap"), envelope_number_field.go(payload, "period_cap"), envelope_number_field.go(payload, "period_window_s"), envelope_number_field.go(payload, "total_budget"), envelope_number_field.go(payload, "rate_limit"), envelope_number_field.go(payload, "cb_burst_per_s"), envelope_number_field.go(payload, "cb_max_new_dests"), envelope_bool_field.go(payload, "escalate_over_per_tx"), envelope_bool_field.go(payload, "escalate_off_allowlist"), envelope_dest_caps_projection.go_payload(payload))

def envelope_policy_record(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, PolicyRecord>:
  match envelope:
    case VerifiedPolicyEnvelope{payload, _, _}:
      envelope_policy_record.go(payload)

# W5-02 signed-envelope binding (single enforcement point used by reserve):
# authority is derived from the verified envelope, never from the separately
# supplied record. Order: incomplete (policy projection None, or max_fee
# missing) wins over mismatch, and both win over the S5.2/S5.3 pipeline --
# a supplied record that is not the signed policy has no meaningful pipeline
# verdict. On either refusal the ledger is returned unchanged. Only on an
# exact fieldwise match does the unchanged post-build pipeline run.
def decide_spend_post_build_envelope.incomplete(+ledger: LedgerState) -> PostBuildDecision:
  PostBuildReject{Reject{"signed policy envelope incomplete"}, ledger}

def decide_spend_post_build_envelope.match(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +knowledge: FeeKnowledge, +max_fee: U64.U64, same: Bool) -> PostBuildDecision:
  match same:
    case True{}:
      decide_spend_post_build(request, ledger, policy, max_fee, knowledge)
    case False{}:
      PostBuildReject{Reject{"signed policy envelope mismatch"}, ledger}

def decide_spend_post_build_envelope.bound(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +knowledge: FeeKnowledge, +derived: PolicyRecord, mval: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match mval:
    case None{}:
      decide_spend_post_build_envelope.incomplete(ledger)
    case Some{max_fee}:
      decide_spend_post_build_envelope.match(request, ledger, policy, knowledge, max_fee, policy_record_eq(derived, policy))

def decide_spend_post_build_envelope.mx(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +knowledge: FeeKnowledge, derived: Maybe<&2, PolicyRecord>, +max_fee: Maybe<&2, U64.U64>) -> PostBuildDecision:
  match derived:
    case None{}:
      decide_spend_post_build_envelope.incomplete(ledger)
    case Some{d}:
      decide_spend_post_build_envelope.bound(request, ledger, policy, knowledge, d, max_fee)

def decide_spend_post_build_envelope(+request: SpendRequest, +ledger: LedgerState, +policy: PolicyRecord, +envelope: VerifiedPolicyEnvelope, +knowledge: FeeKnowledge) -> PostBuildDecision:
  decide_spend_post_build_envelope.mx(request, ledger, policy, knowledge, envelope_policy_record(envelope), envelope_max_fee(envelope))

type DurableRevision is Data:
  DurableRevisionUnavailable{}
  DurableRevisionEmpty{}
  DurableRevisionCurrent{revision: PolicyRevision}

type EnvelopeAuthorityRelation is Data:
  AuthorityCandidateMissing{}
  AuthorityUnavailable{}
  AuthorityFirstInstall{}
  AuthorityCurrentEqual{}
  AuthoritySupersede{}
  AuthoritySuperseded{}

def envelope_authority_relation.eq_order(same_fp: Bool) -> EnvelopeAuthorityRelation:
  match same_fp:
    case True{}:
      AuthorityCurrentEqual{}
    case False{}:
      AuthoritySuperseded{}

def envelope_authority_relation.order(+cur: PolicyRevision, +cand: PolicyRevision, ord: Cmp) -> EnvelopeAuthorityRelation:
  match ord:
    case GT{}:
      AuthoritySupersede{}
    case LT{}:
      AuthoritySuperseded{}
    case EQ{}:
      envelope_authority_relation.eq_order(revision_fingerprint_eq(cur, cand))

def envelope_authority_relation.current(+cur: PolicyRevision, +cand: PolicyRevision, same_key: Bool) -> EnvelopeAuthorityRelation:
  match same_key:
    case False{}:
      AuthoritySuperseded{}
    case True{}:
      envelope_authority_relation.order(cur, cand, revision_order_of(cur, cand))

def envelope_authority_relation(+candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision) -> EnvelopeAuthorityRelation:
  match candidate durable:
    case None{} _:
      AuthorityCandidateMissing{}
    case Some{_} DurableRevisionUnavailable{}:
      AuthorityUnavailable{}
    case Some{_} DurableRevisionEmpty{}:
      AuthorityFirstInstall{}
    case Some{cand} DurableRevisionCurrent{cur}:
      envelope_authority_relation.current(cur, cand, revision_same_key(cur, cand))

def envelope_authority_relation_str(+r: EnvelopeAuthorityRelation) -> String:
  match r:
    case AuthorityCandidateMissing{}:
      "authority:candidate-missing"
    case AuthorityUnavailable{}:
      "authority:unavailable"
    case AuthorityFirstInstall{}:
      "authority:first-install"
    case AuthorityCurrentEqual{}:
      "authority:current-equal"
    case AuthoritySupersede{}:
      "authority:supersede"
    case AuthoritySuperseded{}:
      "authority:superseded"

def authority_relation_allows(+r: EnvelopeAuthorityRelation) -> Bool:
  match r:
    case AuthorityFirstInstall{}:
      True{}
    case AuthorityCurrentEqual{}:
      True{}
    case AuthoritySupersede{}:
      True{}
    case _:
      False{}

type ReservationStatus is Data:
  Pending{}
  Settled{}
  RolledBack{}

type Reservation is Data:
  Reservation{seq: U64.U64, debit: U64.U64, txid: +List<U32>, reserved_inputs: +List<Prevout.Outpoint>, dests: +List<+List<U32>>, status: ReservationStatus, now: U64.U64, new_dests: U64.U64}

type LifecycleLedger is Data:
  LifecycleLedger{state: LedgerState, next_seq: U64.U64, entries: +List<Reservation>}

type ReserveOutcome is Data:
  Reserved{verdict: SpendVerdict, reservation: Reservation, ledger: LifecycleLedger}
  ReserveRefused{verdict: SpendVerdict, ledger: LifecycleLedger}
  ReserveRefusedOverflow{ledger: LifecycleLedger}

type SigningEffect is Data:
  SignPermitted{seq: U64.U64}
  ChangedTransactionRefused{}
  SignNotPending{}
  SignAlreadySettled{}
  SignUnknownReservation{}
  SignFrozen{}
  SignPolicyExpired{}
  SignPolicySuperseded{}
  SignAuthorityUnavailable{}

type CommitEffect is Data:
  CommitSettled{}
  CommitAlreadySettled{}
  CommitNotPending{}
  CommitUnknown{}

type RollbackEffect is Data:
  RollbackReCredited{debit: U64.U64}
  RollbackAlreadySettled{}
  RollbackAlreadyRolledBack{}
  RollbackUnknown{}
  RollbackUnderflowRefused{}

def u64_decimal(+v: U64.U64) -> String:
  Sessions.size_decimal(v)

def lifecycle_ledger_of(+state: LedgerState) -> LifecycleLedger:
  LifecycleLedger{state, U64.U64{0, 0}, []}

def lifecycle_state_of(+l: LifecycleLedger) -> LedgerState:
  match l:
    case LifecycleLedger{state, _, _}:
      state

def ledger_actions_in_window(+l: LedgerState) -> U64.U64:
  match l:
    case LedgerState{_, _, _, _, actions, _, _, _}:
      actions

def ledger_distinct_seen_dests(+l: LedgerState) -> U64.U64:
  match l:
    case LedgerState{_, _, _, _, _, distinct, _, _}:
      distinct

def ledger_period_new_dests(+l: LedgerState) -> U64.U64:
  match l:
    case LedgerState{_, _, _, _, _, _, period_new, _}:
      period_new

def ledger_burst_count(+l: LedgerState) -> U64.U64:
  match l:
    case LedgerState{_, _, _, _, _, _, _, burst}:
      burst

def lifecycle_spent_total(+l: LifecycleLedger) -> U64.U64:
  ledger_spent_total(lifecycle_state_of(l))

def lifecycle_period_spent(+l: LifecycleLedger) -> U64.U64:
  ledger_period_spent(lifecycle_state_of(l))

def lifecycle_actions_in_window(+l: LifecycleLedger) -> U64.U64:
  ledger_actions_in_window(lifecycle_state_of(l))

def lifecycle_distinct_seen_dests(+l: LifecycleLedger) -> U64.U64:
  ledger_distinct_seen_dests(lifecycle_state_of(l))

def lifecycle_period_new_dests(+l: LifecycleLedger) -> U64.U64:
  ledger_period_new_dests(lifecycle_state_of(l))

def lifecycle_burst_count(+l: LifecycleLedger) -> U64.U64:
  ledger_burst_count(lifecycle_state_of(l))

def reservation_seq_of(+r: Reservation) -> U64.U64:
  match r:
    case Reservation{seq, _, _, _, _, _, _, _}:
      seq

def reservation_debit_of(+r: Reservation) -> U64.U64:
  match r:
    case Reservation{_, debit, _, _, _, _, _, _}:
      debit

def reservation_txid_of(+r: Reservation) -> +List<U32>:
  match r:
    case Reservation{_, _, txid, _, _, _, _, _}:
      txid

def reservation_inputs_of(+r: Reservation) -> +List<Prevout.Outpoint>:
  match r:
    case Reservation{_, _, _, inputs, _, _, _, _}:
      inputs

def reservation_dests_of(+r: Reservation) -> +List<+List<U32>>:
  match r:
    case Reservation{_, _, _, _, dests, _, _, _}:
      dests

def reservation_new_dests_of(+r: Reservation) -> U64.U64:
  match r:
    case Reservation{_, _, _, _, _, _, _, new_dests}:
      new_dests

def reservation_status_of(+r: Reservation) -> ReservationStatus:
  match r:
    case Reservation{_, _, _, _, _, status, _, _}:
      status

def reservation_survives2(status: ReservationStatus) -> Bool:
  match status:
    case RolledBack{}:
      False{}
    case _:
      True{}

def reservation_survives(+r: Reservation) -> Bool:
  reservation_survives2(reservation_status_of(r))

def reservation_has_dest(+r: Reservation, +target: +List<U32>) -> Bool:
  member_bytes(reservation_dests_of(r), target)

def lifecycle_lookup.pick2(+entry: Reservation, same: Bool) -> Maybe<&2, Reservation>:
  match same:
    case True{}:
      Some{entry}
    case False{}:
      None{}

def lifecycle_lookup.pick(+entry: Reservation, +seq: U64.U64) -> Maybe<&2, Reservation>:
  lifecycle_lookup.pick2(entry, u64_eq(reservation_seq_of(entry), seq))

def lifecycle_lookup.go(+entries: +List<Reservation>, +seq: U64.U64, acc: Maybe<&2, Reservation>) -> Maybe<&2, Reservation>:
  match entries acc:
    case _ Some{r}:
      Some{r}
    case Nil{} None{}:
      None{}
    case +entry <> rest None{}:
      lifecycle_lookup.go(rest, seq, lifecycle_lookup.pick(entry, seq))

def lifecycle_lookup(+entries: +List<Reservation>, +seq: U64.U64) -> Maybe<&2, Reservation>:
  lifecycle_lookup.go(entries, seq, None{})

def lifecycle_with_status(+r: Reservation, +status: ReservationStatus) -> Reservation:
  match r:
    case Reservation{seq, debit, txid, inputs, dests, _, now, new_dests}:
      Reservation{seq, debit, txid, inputs, dests, status, now, new_dests}

def lifecycle_mark.one2(+entry: Reservation, +status: ReservationStatus, same: Bool) -> Reservation:
  match same:
    case True{}:
      lifecycle_with_status(entry, status)
    case False{}:
      entry

def lifecycle_mark.one(+entry: Reservation, +seq: U64.U64, +status: ReservationStatus) -> Reservation:
  lifecycle_mark.one2(entry, status, u64_eq(reservation_seq_of(entry), seq))

def lifecycle_mark.go(+entries: +List<Reservation>, +seq: U64.U64, +status: ReservationStatus) -> +List<Reservation>:
  match entries:
    case Nil{}:
      Nil{}
    case +entry <> rest:
      lifecycle_mark.one(entry, seq, status) <> lifecycle_mark.go(rest, seq, status)

def lifecycle_mark(+entries: +List<Reservation>, +seq: U64.U64, +status: ReservationStatus) -> +List<Reservation>:
  lifecycle_mark.go(entries, seq, status)

def dest_in_entries.match2(+entry: Reservation, +target: +List<U32>, same: Bool) -> Bool:
  match same:
    case True{}:
      False{}
    case False{}:
      andb(reservation_survives(entry), reservation_has_dest(entry, target))

def dest_in_entries.match(+entry: Reservation, +target: +List<U32>, +exclude_seq: U64.U64) -> Bool:
  dest_in_entries.match2(entry, target, u64_eq(reservation_seq_of(entry), exclude_seq))

def dest_in_entries.go(+entries: +List<Reservation>, +target: +List<U32>, +exclude_seq: U64.U64, acc: Bool) -> Bool:
  match entries acc:
    case _ True{}:
      True{}
    case Nil{} False{}:
      False{}
    case +entry <> rest False{}:
      dest_in_entries.go(rest, target, exclude_seq, dest_in_entries.match(entry, target, exclude_seq))

def dest_in_entries(+entries: +List<Reservation>, +target: +List<U32>, +exclude_seq: U64.U64) -> Bool:
  dest_in_entries.go(entries, target, exclude_seq, False{})

def unique_dest_count.inc2(+n: Nat, seen_before: Bool, elsewhere: Bool) -> Nat:
  match seen_before elsewhere:
    case True{} _:
      n
    case False{} True{}:
      n
    case False{} False{}:
      (n + 1n : Nat)

def unique_dest_count.inc(+d: +List<U32>, +seen: +List<+List<U32>>, +entries: +List<Reservation>, +exclude_seq: U64.U64, +n: Nat) -> Nat:
  unique_dest_count.inc2(n, member_bytes(seen, d), dest_in_entries(entries, d, exclude_seq))

def unique_dest_count.go(+todo: +List<+List<U32>>, +seen: +List<+List<U32>>, +entries: +List<Reservation>, +exclude_seq: U64.U64, +n: Nat) -> Nat:
  match todo:
    case Nil{}:
      n
    case +d <> rest:
      unique_dest_count.go(rest, d <> seen, entries, exclude_seq, unique_dest_count.inc(d, seen, entries, exclude_seq, n))

def unique_dest_count(+dests: +List<+List<U32>>, +entries: +List<Reservation>, +exclude_seq: U64.U64) -> Nat:
  unique_dest_count.go(dests, [], entries, exclude_seq, 0n)

def nat_to_u64.go(+n: Nat, +acc: U64.U64) -> U64.U64:
  match n:
    case 0n:
      acc
    case 1n+p:
      nat_to_u64.go(p, u64_add_or_max_digits(acc, u64_one()))

def nat_to_u64(+n: Nat) -> U64.U64:
  nat_to_u64.go(n, u64_zero())

def lifecycle_pending_count.inc2(+n: U64.U64, status: ReservationStatus) -> U64.U64:
  match status:
    case Pending{}:
      u64_add_or_max_digits(n, u64_one())
    case _:
      n

def lifecycle_pending_count.inc(+entry: Reservation, +n: U64.U64) -> U64.U64:
  lifecycle_pending_count.inc2(n, reservation_status_of(entry))

def lifecycle_pending_count.go(+entries: +List<Reservation>, +n: U64.U64) -> U64.U64:
  match entries:
    case Nil{}:
      n
    case +entry <> rest:
      lifecycle_pending_count.go(rest, lifecycle_pending_count.inc(entry, n))

def lifecycle_pending_count(+l: LifecycleLedger) -> U64.U64:
  match l:
    case LifecycleLedger{_, _, entries}:
      lifecycle_pending_count.go(entries, u64_zero())

def effective_fee(+knowledge: FeeKnowledge) -> U64.U64:
  match knowledge:
    case KnownFee{fee}:
      fee
    case _:
      U64.U64{0, 0}

def reserve_allocate.finish(+verdict: SpendVerdict, +frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +actions: U64.U64, +distinct: U64.U64, +period_new: U64.U64, +burst: U64.U64, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64) -> ReserveOutcome:
  +entry : Reservation = Reservation{seq, debit, txid, inputs, dests, Pending{}, request_now(request), request_new_dests(request)}
  +new_state : LedgerState = LedgerState{frozen, frozen_reason, period_spent, spent_total, actions, distinct, period_new, burst}
  +new_ledger : LifecycleLedger = LifecycleLedger{new_state, next_seq, List.append(&2, Reservation, entries, [entry])}
  Reserved{verdict, entry, new_ledger}

def reserve_allocate.distinct_fields(+verdict: SpendVerdict, +frozen: Bool, +frozen_reason: String, +ps: U64.U64, +st: U64.U64, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +debit: U64.U64, +actions: U64.U64, +burst: U64.U64, +period_new: U64.U64, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match mval:
    case Some{distinct}:
      reserve_allocate.finish(verdict, frozen, frozen_reason, ps, st, actions, distinct, period_new, burst, request, txid, inputs, dests, seq, next_seq, entries, debit)
    case None{}:
      ReserveRefusedOverflow{ledger}

def reserve_allocate.distinct(+verdict: SpendVerdict, +state: LedgerState, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +debit: U64.U64, +actions: U64.U64, +burst: U64.U64, +period_new: U64.U64, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match state:
    case LedgerState{frozen, frozen_reason, ps, st, _, _, _, _}:
      reserve_allocate.distinct_fields(verdict, frozen, frozen_reason, ps, st, request, txid, inputs, dests, seq, next_seq, entries, ledger, debit, actions, burst, period_new, mval)

def reserve_allocate.period_new(+verdict: SpendVerdict, +state: LedgerState, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +debit: U64.U64, +actions: U64.U64, +burst: U64.U64, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match mval:
    case Some{period_new}:
      reserve_allocate.distinct(verdict, state, request, txid, inputs, dests, seq, next_seq, entries, ledger, debit, actions, burst, period_new, u64_add_ok(ledger_distinct_seen_dests(state), nat_to_u64(unique_dest_count(dests, entries, seq))))
    case None{}:
      ReserveRefusedOverflow{ledger}

def reserve_allocate.burst(+verdict: SpendVerdict, +state: LedgerState, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +debit: U64.U64, +actions: U64.U64, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match mval:
    case Some{burst}:
      reserve_allocate.period_new(verdict, state, request, txid, inputs, dests, seq, next_seq, entries, ledger, debit, actions, burst, u64_add_ok(ledger_period_new_dests(state), request_new_dests(request)))
    case None{}:
      ReserveRefusedOverflow{ledger}

def reserve_allocate.actions(+verdict: SpendVerdict, +state: LedgerState, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +debit: U64.U64, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match mval:
    case Some{actions}:
      reserve_allocate.burst(verdict, state, request, txid, inputs, dests, seq, next_seq, entries, ledger, debit, actions, u64_add_ok(ledger_burst_count(state), u64_one()))
    case None{}:
      ReserveRefusedOverflow{ledger}

def reserve_allocate.debit(+verdict: SpendVerdict, +state: LedgerState, +request: SpendRequest, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match mval:
    case Some{debit}:
      reserve_allocate.actions(verdict, state, request, txid, inputs, dests, seq, next_seq, entries, ledger, debit, u64_add_ok(ledger_actions_in_window(state), u64_one()))
    case None{}:
      ReserveRefusedOverflow{ledger}

def reserve_allocate.next_seq(+verdict: SpendVerdict, +state: LedgerState, +request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, mval: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match mval:
    case Some{next_seq}:
      reserve_allocate.debit(verdict, state, request, txid, inputs, dests, seq, next_seq, entries, ledger, u64_add_ok(request_total(request), effective_fee(knowledge)))
    case None{}:
      ReserveRefusedOverflow{ledger}

def outpoint_eq(+a: Prevout.Outpoint, +b: Prevout.Outpoint) -> Bool:
  match a b:
    case Prevout.Outpoint{atx, av} Prevout.Outpoint{btx, bv}:
      bytes_eq(atx, btx) && U32.is_eq(av, bv)

def input_in_list(+target: Prevout.Outpoint, +xs: +List<Prevout.Outpoint>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{+head, tail}:
      or_bool(outpoint_eq(target, head), input_in_list(target, tail))

def input_held_by_entry(+entry: Reservation, +target: Prevout.Outpoint) -> Bool:
  andb(reservation_survives(entry), input_in_list(target, reservation_inputs_of(entry)))

def input_in_entries.go(+entries: +List<Reservation>, +target: Prevout.Outpoint, acc: Bool) -> Bool:
  match entries acc:
    case _ True{}:
      True{}
    case Nil{} False{}:
      False{}
    case Con{+entry, rest} False{}:
      input_in_entries.go(rest, target, input_held_by_entry(entry, target))

def input_in_entries(+entries: +List<Reservation>, +target: Prevout.Outpoint) -> Bool:
  input_in_entries.go(entries, target, False{})

def supplied_inputs_duplicate(+inputs: +List<Prevout.Outpoint>) -> Bool:
  match inputs:
    case Nil{}:
      False{}
    case Con{+head, tail}:
      or_bool(input_in_list(head, tail), supplied_inputs_duplicate(tail))

def inputs_all_free(+inputs: +List<Prevout.Outpoint>, +entries: +List<Reservation>) -> Bool:
  match inputs:
    case Nil{}:
      True{}
    case Con{+head, tail}:
      andb(notb(input_in_entries(entries, head)), inputs_all_free(tail, entries))

# W5-04: a supplied input is free only when it is not duplicated within the
# request itself and no surviving (Pending or Settled) entry holds it.
def reserve_inputs_ok(+inputs: +List<Prevout.Outpoint>, +entries: +List<Reservation>) -> Bool:
  andb(notb(supplied_inputs_duplicate(inputs)), inputs_all_free(inputs, entries))

def reserve_autonomous_spend.input_gate(+verdict: SpendVerdict, +new_state: LedgerState, +request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, ok: Bool) -> ReserveOutcome:
  match ok:
    case True{}:
      reserve_allocate.next_seq(verdict, new_state, request, knowledge, txid, inputs, dests, seq, entries, ledger, u64_add_ok(seq, u64_one()))
    case False{}:
      ReserveRefused{Reject{"input already reserved"}, ledger}

def reserve_autonomous_spend.length_gate(+verdict: SpendVerdict, +new_state: LedgerState, +request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, ok: Bool) -> ReserveOutcome:
  match ok:
    case True{}:
      reserve_autonomous_spend.input_gate(verdict, new_state, request, knowledge, txid, inputs, dests, seq, entries, ledger, reserve_inputs_ok(inputs, entries))
    case False{}:
      ReserveRefused{Reject{"draft commitment invalid"}, ledger}

# Shared core for reserve_autonomous_spend and reserve_draft_spend.
# Order (W5-02/W5-03/W5-04): envelope incomplete/mismatch binding inside
# decide_spend_post_build_envelope first, then the S5.2/S5.3 pipeline, then
# the 32-byte draft-commitment length gate, then input-reservation overlap,
# then checked allocation (seq overflow, counter overflow).
def reserve_autonomous_spend.decide(+request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, decision: PostBuildDecision) -> ReserveOutcome:
  match decision:
    case PostBuildAllow{verdict, new_state}:
      reserve_autonomous_spend.length_gate(verdict, new_state, request, knowledge, txid, inputs, dests, seq, entries, ledger, Common.exactly_32(txid))
    case PostBuildReject{verdict, _}:
      ReserveRefused{verdict, ledger}

# W6-A03 (BRC-181 SS5.2 check 6, line 362): dcaps are the caps of the dests
# PRESENT in this request that carry a dest_caps entry; the check rejects
# iff total > min(present dcaps). The PolicyRecord projection carries only
# the global min over all envelope rows, so the reserve core derives the
# present-only min from the same verified envelope rows and the request
# dests, then runs the S5.2/S5.3 pipeline on that effective record. The
# supplied record must still equal the global projection (W5-02 binding);
# only the dest_caps fields of the effective record differ, and both values
# are derived from the verified envelope, never from the caller.
# Present-cap invariant (W9 N05, tractable core; quantified law not written):
# for rows from a verified envelope whose dest_caps projection succeeded
# (envelope_policy_record present, so every row is well-formed), dests any
# list, and every row [dest, cap] with dest present in dests,
# present_dest_caps_of(envelope, dests) = Some{m} with m <= cap; and it is
# None iff no row's dest is present. Proof by induction on rows: the fold
# accumulator starts None (vacuous); present_dest_caps.next lowers it only
# via envelope_dest_caps_min_acc, i.e. u64_min(acc, amount) <= amount and
# <= any earlier bound, and leaves it unchanged for absent dests; the Nil
# case returns the accumulator. Exact unresolved theorem (for LAWS.bend,
# coordinator-owned): forall rows dests, let m = present_dest_caps.go(rows,
# dests, None); (forall row in rows, wellformed(row) /\ present(row.dest,
# dests) -> m = Some{c} /\ c <= row.cap) /\ (m = None <-> no present row).
# The production reserve path is the only caller; the direct
# decide_spend_post_build_envelope helper retains the global-min projection
# (tighten-only), because SpendRequest carries no destination list.
def present_dest_caps.next(acc: Maybe<&2, U64.U64>, +amount: U64.U64, present: Bool) -> Maybe<&2, U64.U64>:
  match present:
    case False{}:
      acc
    case True{}:
      envelope_dest_caps_min_acc(acc, amount)

def present_dest_caps.go(+rows: +List<Sessions.PacketJson>, +dests: +List<+List<U32>>, acc: Maybe<&2, U64.U64>) -> Maybe<&2, U64.U64>:
  match rows acc:
    case Nil{} _:
      acc
    case Sessions.PacketArray{[Sessions.PacketString{+dest}, Sessions.PacketInteger{Sessions.PacketJsonInteger{+amount, False{}}}]} <> rest sofar:
      present_dest_caps.go(rest, dests, present_dest_caps.next(sofar, amount, member_bytes(dests, Sessions.json_codepoints(dest))))
    case _ <> _ _:
      acc

def present_dest_caps.rows_value(+value: Sessions.PacketJson) -> Maybe<&2, +List<Sessions.PacketJson>>:
  match value:
    case Sessions.PacketArray{rows}:
      Some{rows}
    case _:
      None{}

def present_dest_caps.rows_mx(mval: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, +List<Sessions.PacketJson>>:
  match mval:
    case Some{value}:
      present_dest_caps.rows_value(value)
    case None{}:
      None{}

def present_dest_caps.of_rows(rows_m: Maybe<&2, +List<Sessions.PacketJson>>, +dests: +List<+List<U32>>) -> Maybe<&2, U64.U64>:
  match rows_m dests:
    case Some{rows} d:
      present_dest_caps.go(rows, d, None{})
    case None{} _:
      None{}

def present_dest_caps_of(+envelope: VerifiedPolicyEnvelope, +dests: +List<+List<U32>>) -> Maybe<&2, U64.U64>:
  match envelope:
    case VerifiedPolicyEnvelope{payload, _, _}:
      present_dest_caps.of_rows(present_dest_caps.rows_mx(Sessions.packet_json_member(payload, "dest_caps")), dests)

def policy_with_present_caps(+derived: PolicyRecord, present: Maybe<&2, U64.U64>) -> PolicyRecord:
  match derived present:
    case PolicyRecord{e, p, pc, pw, tb, r, _, _, et, eo, cb, cd} Some{m}:
      PolicyRecord{e, p, pc, pw, tb, r, m, True{}, et, eo, cb, cd}
    case PolicyRecord{e, p, pc, pw, tb, r, _, _, et, eo, cb, cd} None{}:
      PolicyRecord{e, p, pc, pw, tb, r, U64.U64{0, 0}, False{}, et, eo, cb, cd}

def reserve_autonomous_spend.bound_match(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +state: LedgerState, +derived: PolicyRecord, +max_fee: U64.U64, same: Bool) -> ReserveOutcome:
  match same:
    case False{}:
      ReserveRefused{Reject{"signed policy envelope mismatch"}, ledger}
    case True{}:
      +effective = policy_with_present_caps(derived, present_dest_caps_of(envelope, dests))
      reserve_autonomous_spend.decide(request, knowledge, txid, inputs, dests, seq, entries, ledger, decide_spend_post_build(request, state, effective, max_fee, knowledge))

def reserve_autonomous_spend.bound(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +state: LedgerState, derived: Maybe<&2, PolicyRecord>, max_fee_m: Maybe<&2, U64.U64>) -> ReserveOutcome:
  match derived max_fee_m:
    case Some{+d} Some{+mf}:
      reserve_autonomous_spend.bound_match(envelope, policy, request, knowledge, txid, inputs, dests, seq, entries, ledger, state, d, mf, policy_record_eq(d, policy))
    case _ _:
      ReserveRefused{Reject{"signed policy envelope incomplete"}, ledger}

# Bound core retained for regression: internally runs the W5-02 envelope
# binding (derived record + max_fee from the verified envelope, never
# caller-supplied; incomplete wins over mismatch, ledger unchanged), then
# the S5.2/S5.3 pipeline on the present-dest effective record (W6-A03),
# the draft-length and input-overlap gates, and checked allocation. On any
# refusal the lifecycle ledger is returned unchanged (provisional release,
# no debit). The single production entry is reserve_draft_spend
# (draft-derived facts + authority gate); this core keeps its signature
# for retained callers/regression fixtures and must not be presented as
# the production path. Direct callers of decide_spend_post_build_envelope
# retain the global-min dest_caps projection (tighten-only); the reserve
# paths above apply normative check 6 over present dests.
def reserve_autonomous_spend(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +request: SpendRequest, +knowledge: FeeKnowledge, +txid: +List<U32>, +inputs: +List<Prevout.Outpoint>, +dests: +List<+List<U32>>, +ledger: LifecycleLedger) -> ReserveOutcome:
  match ledger:
    case LifecycleLedger{state, seq, entries}:
      reserve_autonomous_spend.bound(envelope, policy, request, knowledge, txid, inputs, dests, seq, entries, ledger, state, envelope_policy_record(envelope), envelope_max_fee(envelope))

def reserve_outcome_str(+o: ReserveOutcome) -> String:
  match o:
    case Reserved{verdict, _, _}:
      decide_spend_str(verdict)
    case ReserveRefused{verdict, _}:
      decide_spend_str(verdict)
    case ReserveRefusedOverflow{_}:
      "reject:sequence exhausted"

# W5-03: Reservation.txid is an unsigned-draft SHA-256 commitment, exactly
# 32 bytes. It is never the signed transaction id (which differs after
# signing); commit/rollback are by seq. draft_commitment is that commitment
# over the exact unsigned draft bytes the host built.
def draft_commitment(+draft_bytes: +List<U32>) -> +List<U32>:
  Hash.sha256(draft_bytes)

# --------------------------------------------------------------------------
# T07/T08 (bsv-j64p.265, W9 N04/N05): reserve-path draft correspondence.
#
# Reservation.reserved_inputs feeds the overlap guard (W5-04), the payout/
# destinations feed checks 4-10, and draft_commitment binds the signed
# transaction at signing time. All three must describe the SAME committed
# draft bytes: the bytes are parsed once here (checked BRC-12 parser, already
# imported as Tx) and the parsed inputs/outputs are compared, in order,
# against the builder-reported inputs and the typed-output facts. Order is
# part of the committed bytes (a reordered input list is a different draft
# with a different commitment), so correspondence is ordered, matching
# Actions100.outpoints_match at the createAction boundary. A malformed draft
# (parse failure, trailing bytes, non-minimal compactsize) refuses before any
# commitment is stored; same-value substitution, altered vout, duplicate,
# omission and extra inputs all fail the ordered comparison (a draft that
# itself repeats an outpoint is then refused by the W5-04 duplicate gate).
# The fee report (FeeKnowledge) is NOT derivable from draft bytes alone (that
# needs prior-output amounts, which this entry never receives); it stays a
# builder attestation bounded by the signed max_fee in S5.3 -- see the host
# trust notes at reserve_draft_spend.
# --------------------------------------------------------------------------

type DraftCorrespondence is Data:
  DraftMatches{}
  DraftInputsMismatch{}
  DraftOutputsMismatch{}

def draft_outpoints.go(+inputs: +List<Tx.TxInBytes>, +acc: +List<Prevout.Outpoint>) -> +List<Prevout.Outpoint>:
  match inputs:
    case Nil{}:
      List.reverse(&2, Prevout.Outpoint, acc)
    case Tx.TxInBytes{prevout, _, _} <> rest:
      draft_outpoints.go(rest, Con{prevout, acc})

def inputs_correspond(+draft: +List<Prevout.Outpoint>, +reported: +List<Prevout.Outpoint>) -> Bool:
  match draft reported:
    case Nil{} Nil{}:
      True{}
    case Con{+d, dt} Con{+r, rt}:
      andb(outpoint_eq(d, r), inputs_correspond(dt, rt))
    case _ _:
      False{}

def string_lists_eq.go(+a: +List<String>, +b: +List<String>, eq: Bool) -> Bool:
  match a b eq:
    case Nil{} Nil{} e:
      e
    case Con{+x, xs} Con{+y, ys} e:
      string_lists_eq.go(xs, ys, andb(e, String.eq(x, y)))
    case _ _ _:
      False{}

def string_lists_eq(+a: +List<String>, +b: +List<String>) -> Bool:
  string_lists_eq.go(a, b, True{})

def policy_facts_eq(+a: PolicyOutputFacts, +b: PolicyOutputFacts) -> Bool:
  match a b:
    case PolicyOutputFacts{pa, da} PolicyOutputFacts{pb, db}:
      andb(u64_eq(pa, pb), string_lists_eq(da, db))

# push extends the accumulator only when the amount decoded (head) is Some;
# the match stays on parameters (a match cannot scrutinize a computed value).
def draft_policy_outputs.push(r: Maybe<&1, U64.U64>, +script: +List<U32>, +acc: Maybe<&2, +List<PolicyOutput>>) -> Maybe<&2, +List<PolicyOutput>>:
  match r:
    case None{}:
      None{}
    case Some{v}:
      match acc:
        case None{}:
          None{}
        case Some{xs}:
          Some{Con{PolicyOutput{PolicyRawScript{script}, v}, xs}}

# Recursion always descends on the tail of outs (structural decrease), decoding
# the head into the accumulator in the same step.
def draft_policy_outputs.go(+outs: +List<Tx.TxOutBytes>, +acc: Maybe<&2, +List<PolicyOutput>>, head: Maybe<&2, U64.U64>) -> Maybe<&2, +List<PolicyOutput>>:
  match outs acc head:
    case Nil{} Some{xs} None{}:
      Some{List.reverse(&2, PolicyOutput, xs)}
    case (Tx.TxOutBytes{+sats, +script} <> rest) Some{xs} None{}:
      draft_policy_outputs.go(rest, draft_policy_outputs.push(U64.from_le_bytes(sats), script, Some{xs}), None{})
    case _ _ _:
      None{}

def draft_outputs_match.parsed(parsed: Result<&2, &2, PolicyOutputError, PolicyOutputFacts>, +facts: PolicyOutputFacts) -> Bool:
  match parsed:
    case Fail{_}:
      False{}
    case Done{dfacts}:
      policy_facts_eq(dfacts, facts)

def draft_outputs_match.parsed_list(r: Maybe<&2, +List<PolicyOutput>>, +facts: PolicyOutputFacts) -> Bool:
  match r:
    case None{}:
      False{}
    case Some{plist}:
      draft_outputs_match.parsed(parse_policy_outputs(plist), facts)

def draft_outputs_match(+outs: +List<Tx.TxOutBytes>, +facts: PolicyOutputFacts) -> Bool:
  draft_outputs_match.parsed_list(draft_policy_outputs.go(outs, Some{[]}, None{}), facts)

def draft_correspondence.out(ok: Bool) -> DraftCorrespondence:
  match ok:
    case False{}:
      DraftOutputsMismatch{}
    case True{}:
      DraftMatches{}

def draft_correspondence.check(ok_in: Bool, +outs: +List<Tx.TxOutBytes>, +facts: PolicyOutputFacts) -> DraftCorrespondence:
  match ok_in:
    case False{}:
      DraftInputsMismatch{}
    case True{}:
      draft_correspondence.out(draft_outputs_match(outs, facts))

def draft_correspondence(+tx: Tx.TransactionBytes, +facts: PolicyOutputFacts, +reported: +List<Prevout.Outpoint>) -> DraftCorrespondence:
  match tx:
    case Tx.TransactionBytes{_, +ins, +outs, _}:
      draft_correspondence.check(inputs_correspond(draft_outpoints.go(ins, Nil{}), reported), outs, facts)

def signing_authorization.txid_eq(+r: Reservation, +presented: +List<U32>, +same: Bool) -> SigningEffect:
  match same:
    case True{}:
      SignPermitted{reservation_seq_of(r)}
    case False{}:
      ChangedTransactionRefused{}

def signing_authorization.pending2(+r: Reservation, +presented: +List<U32>, status: ReservationStatus) -> SigningEffect:
  match status:
    case Pending{}:
      # Length gate (W5-03): a non-32-byte presented or stored commitment is
      # a changed transaction, never a permission -- checked together with
      # equality so an identical short pair still refuses.
      signing_authorization.txid_eq(r, presented, Common.exactly_32(presented) && Common.exactly_32(reservation_txid_of(r)) && bytes_eq(reservation_txid_of(r), presented))
    case Settled{}:
      SignAlreadySettled{}
    case RolledBack{}:
      SignNotPending{}

def signing_authorization.pending(+r: Reservation, +presented: +List<U32>) -> SigningEffect:
  signing_authorization.pending2(r, presented, reservation_status_of(r))

def signing_authorization.lookup(found: Maybe<&2, Reservation>, +presented: +List<U32>) -> SigningEffect:
  match found:
    case None{}:
      SignUnknownReservation{}
    case Some{r}:
      signing_authorization.pending(r, presented)

def signing_expired(+now: U64.U64, +expiry_epoch: U64.U64) -> Bool:
  andb(notb(u64_eq(expiry_epoch, u64_zero())), u64_ge(now, expiry_epoch))

def signing_authorization.authority_gate(+entries: +List<Reservation>, +seq: U64.U64, +presented_txid: +List<U32>, relation: EnvelopeAuthorityRelation) -> SigningEffect:
  match relation:
    case AuthorityCandidateMissing{}:
      SignAuthorityUnavailable{}
    case AuthorityUnavailable{}:
      SignAuthorityUnavailable{}
    case AuthoritySuperseded{}:
      SignPolicySuperseded{}
    case _:
      signing_authorization.lookup(lifecycle_lookup(entries, seq), presented_txid)

def signing_authorization.expired_gate(+entries: +List<Reservation>, +seq: U64.U64, +presented_txid: +List<U32>, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision, expired: Bool) -> SigningEffect:
  match expired:
    case True{}:
      SignPolicyExpired{}
    case False{}:
      signing_authorization.authority_gate(entries, seq, presented_txid, envelope_authority_relation(candidate, durable))

def signing_authorization.frozen_gate(+entries: +List<Reservation>, +seq: U64.U64, +presented_txid: +List<U32>, +now: U64.U64, +expiry_epoch: U64.U64, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision, frozen: Bool) -> SigningEffect:
  match frozen:
    case True{}:
      SignFrozen{}
    case False{}:
      signing_authorization.expired_gate(entries, seq, presented_txid, candidate, durable, signing_expired(now, expiry_epoch))

# W5-01 (BRC-181 S9/check 1): frozen is checked BEFORE reservation lookup,
# so a frozen ledger yields SignFrozen for any seq/digest/entries. Settlement
# (commit/rollback) is unchanged and remains available while frozen; there
# is deliberately no unfreeze function in this pure layer.
# W6-A04: the gate also re-checks, in order, clock expiry (SS9 expiry bullet,
# check 2: expired AT expiry_epoch, 0 means no expiry) and durable authority
# (SS9 supersession: candidate must be first-install, current-equal, or a
# strictly greater superseding revision; unavailable durable state and a
# missing candidate refuse). Order: frozen -> expiry -> authority ->
# lookup/status/commitment. now/expiry/candidate/durable are host-supplied
# current inputs, as at reserve time; a denied attempt is pure (no signing
# effect) and the reservation remains rollback-releasable by seq.
#
# T10 (bsv-j64p.265, W9 N07) post-sign replay/rollback ownership. This gate is
# a pure query: calling it twice on the same snapshot permits twice, and it
# does not consume the reservation. Single-use signing cannot be enforced by
# pure Bend alone; it is the explicit host handshake below (modelled in code
# by adopt_signed_reservation* after commit_reservation):
#   1. reserve_draft_spend, then durably save the returned ledger.
#   2. signing_authorization_draft (pure check; presented bytes must parse
#      and hash to the stored commitment). Repeatable only while Pending and
#      only ever for the identical committed bytes.
#   3. adopt_signed_reservation*: re-runs the gate and, only on permission,
#      settles (consumes) the reservation in the returned ledger. The host
#      MUST durably save that ledger BEFORE releasing the signed transaction
#      anywhere (signing output, broadcast, any other process). Adoption is
#      the single durable terminal point: afterwards the gate answers
#      already-settled and rollback answers already-settled, so neither a
#      replayed sign nor a post-sign rollback can proceed.
#   4. Release/broadcast the retained signed bytes. If broadcast is uncertain
#      (0181.md SS7), NEVER roll back: retry broadcast of the retained bytes
#      and reconcile against chain state; rollback is reserved for
#      pre-adoption, pre-release failures (SS7 full undo pre-broadcast).
#   5. A crash before the adoption save loses adoption but the signed bytes
#      were never released, so the host discards them and restarts from the
#      reserved snapshot; a crash after the adoption save keeps the settled
#      ledger and the retained bytes, and broadcast is retried, never
#      re-signed from a stale snapshot.
# The envelope-bound adoption variant derives expiry_epoch and the revision
# candidate from the verified envelope itself, so no caller-selected expiry
# or candidate can bypass checks 2-3. Revoked bearer tokens and the
# one-envelope-one-ledger rule (SS9) remain host duties: the gate takes no
# token input and cannot see a second ledger; the host must re-resolve the
# token and must hold the single ledger durably before calling.
def signing_authorization(+ledger: LifecycleLedger, +seq: U64.U64, +presented_txid: +List<U32>, +now: U64.U64, +expiry_epoch: U64.U64, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision) -> SigningEffect:
  match ledger:
    case LifecycleLedger{LedgerState{frozen, _, _, _, _, _, _, _}, _, entries}:
      signing_authorization.frozen_gate(entries, seq, presented_txid, now, expiry_epoch, candidate, durable, frozen)

# T07: the draft presented at signing must be the same parseable transaction
# that reserve_draft_spend parsed and committed: hash and parse consume the
# identical draft_bytes. Malformed presented bytes refuse as a changed
# transaction, never as a commitment-only match.
def signing_authorization_draft.checked(parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>, +ledger: LifecycleLedger, +seq: U64.U64, +draft_bytes: +List<U32>, +now: U64.U64, +expiry_epoch: U64.U64, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision) -> SigningEffect:
  match parsed:
    case Fail{_}:
      ChangedTransactionRefused{}
    case Done{_}:
      signing_authorization(ledger, seq, draft_commitment(draft_bytes), now, expiry_epoch, candidate, durable)

def signing_authorization_draft(+ledger: LifecycleLedger, +seq: U64.U64, +draft_bytes: +List<U32>, +now: U64.U64, +expiry_epoch: U64.U64, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision) -> SigningEffect:
  signing_authorization_draft.checked(Tx.deserialize_checked(draft_bytes), ledger, seq, draft_bytes, now, expiry_epoch, candidate, durable)

def signing_effect_str(+e: SigningEffect) -> String:
  match e:
    case SignPermitted{_}:
      "sign:permitted"
    case ChangedTransactionRefused{}:
      "sign:changed-transaction-refused"
    case SignNotPending{}:
      "sign:not-pending"
    case SignAlreadySettled{}:
      "sign:already-settled"
    case SignUnknownReservation{}:
      "sign:unknown-reservation"
    case SignFrozen{}:
      "sign:frozen"
    case SignPolicyExpired{}:
      "sign:policy-expired"
    case SignPolicySuperseded{}:
      "sign:policy-superseded"
    case SignAuthorityUnavailable{}:
      "sign:authority-unavailable"

def commit_reservation.status2(+seq: U64.U64, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, status: ReservationStatus) -> (LifecycleLedger & CommitEffect):
  match status:
    case Pending{}:
      (LifecycleLedger{state, next_seq, lifecycle_mark(entries, seq, Settled{})}, CommitSettled{})
    case Settled{}:
      (ledger, CommitAlreadySettled{})
    case RolledBack{}:
      (ledger, CommitNotPending{})

def commit_reservation.status(+seq: U64.U64, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, +r: Reservation) -> (LifecycleLedger & CommitEffect):
  commit_reservation.status2(seq, state, next_seq, entries, ledger, reservation_status_of(r))

def commit_reservation.lookup(+seq: U64.U64, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, +ledger: LifecycleLedger, found: Maybe<&2, Reservation>) -> (LifecycleLedger & CommitEffect):
  match found:
    case None{}:
      (ledger, CommitUnknown{})
    case Some{r}:
      commit_reservation.status(seq, state, next_seq, entries, ledger, r)

def commit_reservation(+ledger: LifecycleLedger, +seq: U64.U64) -> (LifecycleLedger & CommitEffect):
  match ledger:
    case LifecycleLedger{state, next_seq, entries}:
      commit_reservation.lookup(seq, state, next_seq, entries, ledger, lifecycle_lookup(entries, seq))

def commit_effect_str(+e: CommitEffect) -> String:
  match e:
    case CommitSettled{}:
      "commit:settled"
    case CommitAlreadySettled{}:
      "commit:already-settled"
    case CommitNotPending{}:
      "commit:not-pending"
    case CommitUnknown{}:
      "commit:unknown"

# T10 adoption handshake (see the contract at signing_authorization above).
# Adoption composes the pure signing gate with commit_reservation: permitted
# -> settled under the same seq (single-use); refused -> ledger unchanged
# with the signing refusal carried through. It deliberately reuses Settled{}
# rather than a new Signed{} ReservationStatus arm, so no public sum type
# changes; the host-visible distinction is time-ordered (adoption save before
# any release of the signed transaction), not a new pure state.
type AdoptionEffect is Data:
  Adopted{seq: U64.U64}
  AdoptionRefused{effect: SigningEffect}

def adopt_signed_reservation.settled(pair: (LifecycleLedger & CommitEffect), +seq: U64.U64) -> (LifecycleLedger & AdoptionEffect):
  match pair seq:
    case (ledger, CommitSettled{}) s:
      (ledger, Adopted{s})
    case (ledger, CommitAlreadySettled{}) _:
      (ledger, AdoptionRefused{SignAlreadySettled{}})
    case (ledger, CommitNotPending{}) _:
      (ledger, AdoptionRefused{SignNotPending{}})
    case (ledger, CommitUnknown{}) _:
      (ledger, AdoptionRefused{SignUnknownReservation{}})

def adopt_signed_reservation.commit(+ledger: LifecycleLedger, +seq: U64.U64, +effect: SigningEffect) -> (LifecycleLedger & AdoptionEffect):
  match effect:
    case SignPermitted{_}:
      adopt_signed_reservation.settled(commit_reservation(ledger, seq), seq)
    case _:
      (ledger, AdoptionRefused{effect})

def adopt_signed_reservation(+ledger: LifecycleLedger, +seq: U64.U64, +presented_txid: +List<U32>, +now: U64.U64, +expiry_epoch: U64.U64, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision) -> (LifecycleLedger & AdoptionEffect):
  adopt_signed_reservation.commit(ledger, seq, signing_authorization(ledger, seq, presented_txid, now, expiry_epoch, candidate, durable))

def adopt_signed_reservation_draft(+ledger: LifecycleLedger, +seq: U64.U64, +draft_bytes: +List<U32>, +now: U64.U64, +expiry_epoch: U64.U64, +candidate: Maybe<&2, PolicyRevision>, +durable: DurableRevision) -> (LifecycleLedger & AdoptionEffect):
  adopt_signed_reservation.commit(ledger, seq, signing_authorization_draft(ledger, seq, draft_bytes, now, expiry_epoch, candidate, durable))

def adoption_effect_str(+e: AdoptionEffect) -> String:
  match e:
    case Adopted{_}:
      "adopt:adopted"
    case AdoptionRefused{effect}:
      "adopt:refused:" ++ signing_effect_str(effect)

def rollback_reservation.finish(+frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +actions: U64.U64, +distinct: U64.U64, +period_new: U64.U64, +burst: U64.U64, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64) -> (LifecycleLedger & RollbackEffect):
  +new_state : LedgerState = LedgerState{frozen, frozen_reason, period_spent, spent_total, actions, distinct, period_new, burst}
  +new_ledger : LifecycleLedger = LifecycleLedger{new_state, next_seq, lifecycle_mark(entries, seq, RolledBack{})}
  (new_ledger, RollbackReCredited{debit})

def rollback_reservation.sub_distinct(+ledger: LifecycleLedger, +frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +actions: U64.U64, +period_new: U64.U64, +burst: U64.U64, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64, mval: Maybe<&2, U64.U64>) -> (LifecycleLedger & RollbackEffect):
  match mval:
    case Some{distinct}:
      rollback_reservation.finish(frozen, frozen_reason, period_spent, spent_total, actions, distinct, period_new, burst, seq, next_seq, entries, debit)
    case None{}:
      (ledger, RollbackUnderflowRefused{})

def reservation_dests_of_entry2(found: Maybe<&2, Reservation>) -> +List<+List<U32>>:
  match found:
    case Some{r}:
      reservation_dests_of(r)
    case None{}:
      Nil{}

def reservation_dests_of_entry(+entries: +List<Reservation>, +seq: U64.U64) -> +List<+List<U32>>:
  reservation_dests_of_entry2(lifecycle_lookup(entries, seq))

def rollback_reservation.sub_period_new(+ledger: LifecycleLedger, +frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +actions: U64.U64, +burst: U64.U64, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64, +distinct: U64.U64, mval: Maybe<&2, U64.U64>) -> (LifecycleLedger & RollbackEffect):
  match mval:
    case Some{period_new}:
      rollback_reservation.sub_distinct(ledger, frozen, frozen_reason, period_spent, spent_total, actions, period_new, burst, seq, next_seq, entries, debit, u64_sub_ok(distinct, nat_to_u64(unique_dest_count(reservation_dests_of_entry(entries, seq), entries, seq))))
    case None{}:
      (ledger, RollbackUnderflowRefused{})

def rollback_reservation.sub_burst(+ledger: LifecycleLedger, +frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +actions: U64.U64, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64, +entry_new_dests: U64.U64, +distinct: U64.U64, mval: Maybe<&2, U64.U64>) -> (LifecycleLedger & RollbackEffect):
  match mval:
    case Some{burst}:
      rollback_reservation.sub_period_new(ledger, frozen, frozen_reason, period_spent, spent_total, actions, burst, seq, next_seq, entries, debit, distinct, u64_sub_ok(ledger_period_new_dests(lifecycle_state_of(ledger)), entry_new_dests))
    case None{}:
      (ledger, RollbackUnderflowRefused{})

def rollback_reservation.sub_actions(+ledger: LifecycleLedger, +frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64, +entry_new_dests: U64.U64, +distinct: U64.U64, mval: Maybe<&2, U64.U64>) -> (LifecycleLedger & RollbackEffect):
  match mval:
    case Some{actions}:
      rollback_reservation.sub_burst(ledger, frozen, frozen_reason, period_spent, spent_total, actions, seq, next_seq, entries, debit, entry_new_dests, distinct, u64_sub_ok(ledger_burst_count(lifecycle_state_of(ledger)), u64_one()))
    case None{}:
      (ledger, RollbackUnderflowRefused{})

def rollback_reservation.sub_spent(+ledger: LifecycleLedger, +frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64, +entry_new_dests: U64.U64, +distinct: U64.U64, mval: Maybe<&2, U64.U64>) -> (LifecycleLedger & RollbackEffect):
  match mval:
    case Some{spent_total}:
      rollback_reservation.sub_actions(ledger, frozen, frozen_reason, period_spent, spent_total, seq, next_seq, entries, debit, entry_new_dests, distinct, u64_sub_ok(ledger_actions_in_window(lifecycle_state_of(ledger)), u64_one()))
    case None{}:
      (ledger, RollbackUnderflowRefused{})

def rollback_reservation.sub_period(+ledger: LifecycleLedger, +frozen: Bool, +frozen_reason: String, +seq: U64.U64, +next_seq: U64.U64, +entries: +List<Reservation>, +debit: U64.U64, +entry_new_dests: U64.U64, +distinct: U64.U64, mval: Maybe<&2, U64.U64>) -> (LifecycleLedger & RollbackEffect):
  match mval:
    case Some{period_spent}:
      rollback_reservation.sub_spent(ledger, frozen, frozen_reason, period_spent, seq, next_seq, entries, debit, entry_new_dests, distinct, u64_sub_ok(ledger_spent_total(lifecycle_state_of(ledger)), debit))
    case None{}:
      (ledger, RollbackUnderflowRefused{})

def rollback_reservation.recredit(+ledger: LifecycleLedger, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, +r: Reservation) -> (LifecycleLedger & RollbackEffect):
  match state:
    case LedgerState{frozen, frozen_reason, period_spent, _, _, distinct, _, _}:
      rollback_reservation.sub_period(ledger, frozen, frozen_reason, reservation_seq_of(r), next_seq, entries, reservation_debit_of(r), reservation_new_dests_of(r), distinct, u64_sub_ok(period_spent, reservation_debit_of(r)))

def rollback_reservation.status2(+ledger: LifecycleLedger, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, +r: Reservation, status: ReservationStatus) -> (LifecycleLedger & RollbackEffect):
  match status:
    case Pending{}:
      rollback_reservation.recredit(ledger, state, next_seq, entries, r)
    case Settled{}:
      (ledger, RollbackAlreadySettled{})
    case RolledBack{}:
      (ledger, RollbackAlreadyRolledBack{})

def rollback_reservation.status(+ledger: LifecycleLedger, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, +r: Reservation) -> (LifecycleLedger & RollbackEffect):
  rollback_reservation.status2(ledger, state, next_seq, entries, r, reservation_status_of(r))

def rollback_reservation.lookup(+ledger: LifecycleLedger, +state: LedgerState, +next_seq: U64.U64, +entries: +List<Reservation>, found: Maybe<&2, Reservation>) -> (LifecycleLedger & RollbackEffect):
  match found:
    case None{}:
      (ledger, RollbackUnknown{})
    case Some{r}:
      rollback_reservation.status(ledger, state, next_seq, entries, r)

def rollback_reservation(+ledger: LifecycleLedger, +seq: U64.U64) -> (LifecycleLedger & RollbackEffect):
  match ledger:
    case LifecycleLedger{state, next_seq, entries}:
      rollback_reservation.lookup(ledger, state, next_seq, entries, lifecycle_lookup(entries, seq))

def commit_result_ledger(pair: (LifecycleLedger & CommitEffect)) -> LifecycleLedger:
  match pair:
    case (ledger, _):
      ledger

def commit_result_effect(pair: (LifecycleLedger & CommitEffect)) -> CommitEffect:
  match pair:
    case (_, effect):
      effect

def rollback_result_ledger(pair: (LifecycleLedger & RollbackEffect)) -> LifecycleLedger:
  match pair:
    case (ledger, _):
      ledger

def rollback_result_effect(pair: (LifecycleLedger & RollbackEffect)) -> RollbackEffect:
  match pair:
    case (_, effect):
      effect

def rollback_effect_str(+e: RollbackEffect) -> String:
  match e:
    case RollbackReCredited{_}:
      "rollback:re-credited"
    case RollbackAlreadySettled{}:
      "rollback:already-settled"
    case RollbackAlreadyRolledBack{}:
      "rollback:already-rolled-back"
    case RollbackUnknown{}:
      "rollback:unknown"
    case RollbackUnderflowRefused{}:
      "rollback:underflow-refused"

# --------------------------------------------------------------------------
# W5-03 draft-derived production path (supersession gate + derived request)
#
# reserve_draft_spend is the single production entry: it derives payout and
# destinations from the supplied typed outputs, the off-allowlist count and
# expected origin from the verified envelope, and the stored txid as
# draft_commitment(draft_bytes) -- never a caller-supplied digest pair.
# reserve_autonomous_spend above is the retained bound core it calls.
#
# Order: (1) parse_policy_outputs failure => "invalid draft outputs" (one
# stable string for every parse error); (2) authority gate against the
# durable revision (candidate missing => envelope incomplete, unavailable
# durable => authority unavailable, stale/superseded => superseded);
# (3) request derivation (missing origin_token / dest_allowlist / dest_caps
# keys => envelope incomplete); (4) shared core (envelope incomplete/
# mismatch binding, S5.2/S5.3 pipeline, draft-length, input overlap,
# allocation).
#
# Host obligations / trust assumptions (not represented in this pure type):
#   * T07/T08: draft_bytes are parsed in derive and the parsed inputs/outputs
#     must correspond exactly (ordered) to the builder-reported inputs and to
#     the typed-output facts parsed here; draft_commitment in request_stage
#     hashes the identical draft_bytes variable, so no second caller-selected
#     transaction can be reserved or signed. What remains host-attested:
#     (a) knowledge, the builder's fee report for that draft -- a fee is
#     sum(prior outputs) - payout, and this entry receives prior outpoints
#     only, never their amounts, so a builder reporting KnownFee{0} for a
#     fee-bearing draft is bounded only by the signed max_fee check (SS5.3)
#     and by the host, never by a derived quantity here; (b) the amounts and
#     locking scripts of the prior outputs themselves (resolved at
#     createAction/sign time from verified BEEF sources in the wallet engine,
#     which recomputes the fee via SpvPackage.verify_unmined -- that path,
#     not this ledger entry, is where a derived fee exists); (c) that the
#     typed outputs handed to parse_policy_outputs were decoded from the
#     caller's createAction request without substitution before this call.
#   * origin is the bearer-resolved agent_id supplied by the host.
#   * account bytes are U64.to_le_bytes(account_id); the host's durable
#     PolicyRevision account_id must use this same encoding.
#   * DurableRevisionEmpty may be asserted only for a genuine first install;
#     storage failure must be DurableRevisionUnavailable, never Empty.
#   * Atomic lock, durability of ledger + durable revision, monotonic
#     clock, exclusive coin holding and broadcast stay host duties.
# --------------------------------------------------------------------------

def envelope_payload_of(+envelope: VerifiedPolicyEnvelope) -> +List<Sessions.PacketMember>:
  match envelope:
    case VerifiedPolicyEnvelope{payload, _, _}:
      payload

def envelope_digest_of(+envelope: VerifiedPolicyEnvelope) -> +List<U32>:
  match envelope:
    case VerifiedPolicyEnvelope{_, digest, _}:
      digest

def envelope_account_bytes.mx(mval: Maybe<&2, U64.U64>) -> Maybe<&2, +List<U32>>:
  match mval:
    case Some{n}:
      Some{U64.to_le_bytes(n)}
    case None{}:
      None{}

def envelope_account_bytes(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, +List<U32>>:
  envelope_account_bytes.mx(envelope_number_field.go(envelope_payload_of(envelope), "account_id"))

def envelope_revision_candidate.mx(+envelope: VerifiedPolicyEnvelope, mval: Maybe<&2, +List<U32>>) -> Maybe<&2, PolicyRevision>:
  match mval:
    case Some{acct}:
      policy_revision_from_envelope(envelope, acct, envelope_digest_of(envelope))
    case None{}:
      None{}

def envelope_revision_candidate(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, PolicyRevision>:
  envelope_revision_candidate.mx(envelope, envelope_account_bytes(envelope))

def envelope_origin_bytes(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, +List<U32>>:
  envelope_text_field.go(envelope_payload_of(envelope), "origin_token")

def envelope_text_array.go(+rows: +List<Sessions.PacketJson>, +acc: Maybe<&2, +List<String>>) -> Maybe<&2, +List<String>>:
  match rows acc:
    case Nil{} Some{xs}:
      Some{xs}
    case Con{Sessions.PacketString{+text}, rest} Some{xs}:
      envelope_text_array.go(rest, Some{text <> xs})
    case _ _:
      None{}

def envelope_text_array.value(+value: Sessions.PacketJson) -> Maybe<&2, +List<String>>:
  match value:
    case Sessions.PacketArray{rows}:
      envelope_text_array.go(rows, Some{[]})
    case _:
      None{}

def envelope_text_array.mx(mval: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, +List<String>>:
  match mval:
    case Some{value}:
      envelope_text_array.value(value)
    case None{}:
      None{}

def envelope_dest_allowlist_texts(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, +List<String>>:
  envelope_text_array.mx(Sessions.packet_json_member(envelope_payload_of(envelope), "dest_allowlist"))

def envelope_dest_cap_keys.go(+rows: +List<Sessions.PacketJson>, +acc: Maybe<&2, +List<String>>) -> Maybe<&2, +List<String>>:
  match rows acc:
    case Nil{} Some{xs}:
      Some{xs}
    case Con{Sessions.PacketArray{[Sessions.PacketString{+dest}, _]}, rest} Some{xs}:
      envelope_dest_cap_keys.go(rest, Some{dest <> xs})
    case _ _:
      None{}

def envelope_dest_cap_keys.value(+value: Sessions.PacketJson) -> Maybe<&2, +List<String>>:
  match value:
    case Sessions.PacketArray{rows}:
      envelope_dest_cap_keys.go(rows, Some{[]})
    case _:
      None{}

def envelope_dest_cap_keys.mx(mval: Maybe<&2, Sessions.PacketJson>) -> Maybe<&2, +List<String>>:
  match mval:
    case Some{value}:
      envelope_dest_cap_keys.value(value)
    case None{}:
      None{}

def envelope_dest_cap_keys(+envelope: VerifiedPolicyEnvelope) -> Maybe<&2, +List<String>>:
  envelope_dest_cap_keys.mx(Sessions.packet_json_member(envelope_payload_of(envelope), "dest_caps"))

def dest_allowed(+dest: String, +allowlist: +List<String>, +cap_keys: +List<String>) -> Bool:
  or_bool(string_member(allowlist, dest), string_member(cap_keys, dest))

def off_allowlist_count.inc(+dest: String, +allowlist: +List<String>, +cap_keys: +List<String>, +acc: Nat, allowed: Bool) -> Nat:
  match allowed:
    case True{}:
      acc
    case False{}:
      (acc + 1n : Nat)

def off_allowlist_count.go(+dests: +List<String>, +allowlist: +List<String>, +cap_keys: +List<String>, +acc: Nat) -> Nat:
  match dests:
    case Nil{}:
      acc
    case Con{+dest, rest}:
      off_allowlist_count.go(rest, allowlist, cap_keys, off_allowlist_count.inc(dest, allowlist, cap_keys, acc, dest_allowed(dest, allowlist, cap_keys)))

def off_allowlist_count(+dests: +List<String>, +allowlist: +List<String>, +cap_keys: +List<String>) -> Nat:
  off_allowlist_count.go(dests, allowlist, cap_keys, 0n)

def dest_codepoints_list(+dests: +List<String>) -> +List<+List<U32>>:
  match dests:
    case Nil{}:
      Nil{}
    case Con{+dest, rest}:
      Sessions.json_codepoints(dest) <> dest_codepoints_list(rest)

def reserve_draft_spend.refuse(+reason: String, +ledger: LifecycleLedger) -> ReserveOutcome:
  ReserveRefused{Reject{reason}, ledger}

def reserve_draft_spend.gate_refuse(+relation: EnvelopeAuthorityRelation, +ledger: LifecycleLedger) -> ReserveOutcome:
  match relation:
    case AuthorityCandidateMissing{}:
      reserve_draft_spend.refuse("signed policy envelope incomplete", ledger)
    case AuthorityUnavailable{}:
      reserve_draft_spend.refuse("signed policy authority unavailable", ledger)
    case _:
      reserve_draft_spend.refuse("signed policy superseded", ledger)

def reserve_draft_spend.request_stage(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +ledger: LifecycleLedger, +entries: +List<Reservation>, +next_seq: U64.U64, expected_m: Maybe<&2, +List<U32>>, allow_m: Maybe<&2, +List<String>>, keys_m: Maybe<&2, +List<String>>, +facts: PolicyOutputFacts) -> ReserveOutcome:
  match expected_m allow_m keys_m:
    case Some{expected} Some{allowlist} Some{cap_keys}:
      match facts:
        case PolicyOutputFacts{payout, destinations}:
          +dest_bytes : +List<+List<U32>> = dest_codepoints_list(destinations)
          +request : SpendRequest = SpendRequest{payout, now, origin, expected, nat_to_u64(off_allowlist_count(destinations, allowlist, cap_keys)), nat_to_u64(unique_dest_count(dest_bytes, entries, next_seq))}
          reserve_autonomous_spend(envelope, policy, request, knowledge, draft_commitment(draft_bytes), inputs, dest_bytes, ledger)
    case _ _ _:
      reserve_draft_spend.refuse("signed policy envelope incomplete", ledger)

def reserve_draft_spend.derive_checked(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +facts: PolicyOutputFacts, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +ledger: LifecycleLedger, +entries: +List<Reservation>, +next_seq: U64.U64, correspondence: DraftCorrespondence) -> ReserveOutcome:
  match correspondence:
    case DraftInputsMismatch{}:
      reserve_draft_spend.refuse("draft inputs do not match draft bytes", ledger)
    case DraftOutputsMismatch{}:
      reserve_draft_spend.refuse("draft outputs do not match draft bytes", ledger)
    case DraftMatches{}:
      reserve_draft_spend.request_stage(envelope, policy, draft_bytes, inputs, origin, now, knowledge, ledger, entries, next_seq, envelope_origin_bytes(envelope), envelope_dest_allowlist_texts(envelope), envelope_dest_cap_keys(envelope), facts)

def reserve_draft_spend.derive_parsed(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +facts: PolicyOutputFacts, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +ledger: LifecycleLedger, +entries: +List<Reservation>, +next_seq: U64.U64, parsed: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> ReserveOutcome:
  match parsed:
    case Fail{_}:
      reserve_draft_spend.refuse("invalid draft transaction", ledger)
    case Done{+parsed_tx}:
      reserve_draft_spend.derive_checked(envelope, policy, facts, draft_bytes, inputs, origin, now, knowledge, ledger, entries, next_seq, draft_correspondence(parsed_tx, facts, inputs))

def reserve_draft_spend.derive(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +facts: PolicyOutputFacts, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +ledger: LifecycleLedger) -> ReserveOutcome:
  match ledger:
    case LifecycleLedger{_, next_seq, entries}:
      reserve_draft_spend.derive_parsed(envelope, policy, facts, draft_bytes, inputs, origin, now, knowledge, ledger, entries, next_seq, Tx.deserialize_checked(draft_bytes))

def reserve_draft_spend.gate(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +facts: PolicyOutputFacts, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +ledger: LifecycleLedger, +relation: EnvelopeAuthorityRelation, allows: Bool) -> ReserveOutcome:
  match allows:
    case True{}:
      reserve_draft_spend.derive(envelope, policy, facts, draft_bytes, inputs, origin, now, knowledge, ledger)
    case False{}:
      reserve_draft_spend.gate_refuse(relation, ledger)

def reserve_draft_spend.parsed(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +durable: DurableRevision, +ledger: LifecycleLedger, parsed: Result<&2, &2, PolicyOutputError, PolicyOutputFacts>) -> ReserveOutcome:
  match parsed:
    case Fail{_}:
      reserve_draft_spend.refuse("invalid draft outputs", ledger)
    case Done{facts}:
      +relation : EnvelopeAuthorityRelation = envelope_authority_relation(envelope_revision_candidate(envelope), durable)
      reserve_draft_spend.gate(envelope, policy, facts, draft_bytes, inputs, origin, now, knowledge, ledger, relation, authority_relation_allows(relation))

def reserve_draft_spend(+envelope: VerifiedPolicyEnvelope, +policy: PolicyRecord, +outputs: +List<PolicyOutput>, +draft_bytes: +List<U32>, +inputs: +List<Prevout.Outpoint>, +origin: +List<U32>, +now: U64.U64, +knowledge: FeeKnowledge, +durable: DurableRevision, +ledger: LifecycleLedger) -> ReserveOutcome:
  reserve_draft_spend.parsed(envelope, policy, draft_bytes, inputs, origin, now, knowledge, durable, ledger, parse_policy_outputs(outputs))

# T10 envelope-bound adoption: expiry_epoch and the revision candidate are
# derived from the verified envelope (payload expiry_epoch field and
# envelope_revision_candidate), and the presented draft must parse and hash
# to the stored commitment -- no caller-selected expiry, candidate, or digest
# reaches the gate. A missing expiry field refuses as authority-unavailable
# (fail closed, like an incomplete envelope at reserve time).
def adopt_signed_reservation_envelope.expiry(+ledger: LifecycleLedger, +seq: U64.U64, +draft_bytes: +List<U32>, +now: U64.U64, +envelope: VerifiedPolicyEnvelope, +durable: DurableRevision, expiry_m: Maybe<&2, U64.U64>) -> (LifecycleLedger & AdoptionEffect):
  match expiry_m:
    case None{}:
      (ledger, AdoptionRefused{SignAuthorityUnavailable{}})
    case Some{expiry}:
      adopt_signed_reservation_draft(ledger, seq, draft_bytes, now, expiry, envelope_revision_candidate(envelope), durable)

def adopt_signed_reservation_envelope(+ledger: LifecycleLedger, +seq: U64.U64, +draft_bytes: +List<U32>, +now: U64.U64, +envelope: VerifiedPolicyEnvelope, +durable: DurableRevision) -> (LifecycleLedger & AdoptionEffect):
  adopt_signed_reservation_envelope.expiry(ledger, seq, draft_bytes, now, envelope, durable, envelope_number_field.go(envelope_payload_of(envelope), "expiry_epoch"))
