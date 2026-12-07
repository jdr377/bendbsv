import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/spend_policy.bend as SP

# Contract-boundary runner for the spend-policy suite (bsv-plan-cat-spend-policy).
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

# ---- pinned bytes

def manual_freeze() -> String:
  "manual freeze"

def agent_a1() -> +List<U32>:
  [97, 103, 101, 110, 116, 45, 97, 49]

def payee_allowed() -> +List<U32>:
  [100, 101, 97, 100, 98, 101, 101, 102]

def payee_denied() -> +List<U32>:
  [102, 111, 111, 100]

def nosend_seconds() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32, 51, 48, 48]

def nosend_timestamp() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 116, 105, 109, 101, 115, 116, 97, 109, 112, 32, 49, 55, 57, 56, 55, 54, 49, 54, 48, 48]

def nosend_blockheight() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 98, 108, 111, 99, 107, 104, 101, 105, 103, 104, 116, 32, 49, 48, 48, 48, 48, 48, 48]

def nosend_never() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 110, 101, 118, 101, 114]

def nosend_bad_prefix() -> +List<U32>:
  [113, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32, 51, 48, 48]

def nosend_unknown_mode() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 108, 117, 110, 97, 114, 32, 51, 48, 48]

def nosend_zero_duration() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32, 48]

def nosend_leading_zero() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32, 48, 51, 48, 48]

def nosend_empty() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32]

def nosend_bad_digit() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32, 51, 48, 100, 48]

def nosend_too_large() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 115, 101, 99, 111, 110, 100, 115, 32, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57]

def nosend_never_with_value() -> +List<U32>:
  [112, 32, 110, 111, 115, 101, 110, 100, 32, 101, 120, 112, 105, 114, 121, 32, 110, 101, 118, 101, 114, 32, 51, 48, 48]

# ---- policy/ledger literals

def policy_good(+per_tx_cap: U64.U64, +period_cap: U64.U64, +total_budget: U64.U64, +rate_limit: U64.U64, +escalate_over_per_tx: Bool, +escalate_off_allowlist: Bool) -> SP.PolicyRecord:
  SP.PolicyRecord{U64.U64{0, 0}, per_tx_cap, period_cap, U64.U64{3600, 0}, total_budget, rate_limit, U64.U64{0, 0}, False{}, escalate_over_per_tx, escalate_off_allowlist, U64.U64{0, 0}, U64.U64{0, 0}}

def policy_period_zero(+per_tx_cap: U64.U64, +period_cap: U64.U64, +total_budget: U64.U64, +rate_limit: U64.U64) -> SP.PolicyRecord:
  SP.PolicyRecord{U64.U64{0, 0}, per_tx_cap, period_cap, U64.U64{0, 0}, total_budget, rate_limit, U64.U64{0, 0}, False{}, False{}, False{}, U64.U64{0, 0}, U64.U64{0, 0}}

def policy_period_one(+per_tx_cap: U64.U64, +period_cap: U64.U64, +total_budget: U64.U64, +rate_limit: U64.U64) -> SP.PolicyRecord:
  SP.PolicyRecord{U64.U64{0, 0}, per_tx_cap, period_cap, U64.U64{1, 0}, total_budget, rate_limit, U64.U64{0, 0}, False{}, False{}, False{}, U64.U64{0, 0}, U64.U64{0, 0}}


def ledger_good(+frozen: Bool, +frozen_reason: String, +period_spent: U64.U64, +spent_total: U64.U64, +actions_in_window: U64.U64, +period_new_dests: U64.U64, +burst_count: U64.U64) -> SP.LedgerState:
  SP.LedgerState{frozen, frozen_reason, period_spent, spent_total, actions_in_window, U64.U64{0, 0}, period_new_dests, burst_count}

def good_request(+total: U64.U64, +now: U64.U64, +origin: +List<U32>, +expected_origin: +List<U32>, +off_allowlist: U64.U64, +new_distinct_dests: U64.U64) -> SP.SpendRequest:
  SP.SpendRequest{total, now, origin, expected_origin, off_allowlist, new_distinct_dests}

def policy_with_cb(+per_tx_cap: U64.U64, +period_cap: U64.U64, +total_budget: U64.U64, +rate_limit: U64.U64, +escalate_over_per_tx: Bool, +cb_burst: U64.U64, +cb_max_new_dests: U64.U64) -> SP.PolicyRecord:
  SP.PolicyRecord{U64.U64{0, 0}, per_tx_cap, period_cap, U64.U64{3600, 0}, total_budget, rate_limit, U64.U64{0, 0}, False{}, escalate_over_per_tx, False{}, cb_burst, cb_max_new_dests}

def verdict_str(+d: SP.SpendVerdict) -> String:
  match d:
    case SP.AllowAuto{reason}:
      "allow-auto:" ++ reason
    case SP.Escalate{reason}:
      "escalate:" ++ reason
    case SP.Reject{reason}:
      "reject:" ++ reason

def decision_str(+request: SP.SpendRequest, +ledger: SP.LedgerState, +policy: SP.PolicyRecord) -> String:
  verdict_str(SP.decide_spend(request, ledger, policy))

def decision_str_with_rate(+request: SP.SpendRequest, +ledger: SP.LedgerState, +policy: SP.PolicyRecord, +rate_window_s: U64.U64) -> String:
  verdict_str(SP.decide_spend_with_rate_window(request, ledger, policy, rate_window_s))

def allowance_capital_gt_ok(+funding: U64.U64, +spent: U64.U64, +amount: U64.U64) -> String:
  "x"

def allowance_str(+request: SP.AllowanceRequest, +record: SP.AllowanceRecord) -> String:
  SP.allowance_verdict_str(SP.decide_allowance(request, record))

def port_str(+p: SP.SpendPolicyPortAvailability) -> String:
  match p:
    case SP.SpendPolicyUnavailable{}:
      "unavailable"
    case SP.SpendPolicyAvailable{}:
      "available"

def u64_bool_to_string(b: Bool) -> String:
  match b:
    case True{}:
      "t"
    case False{}:
      "f"

def u64_gt.chk(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def u64_gt(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_gt.chk(U64.cmp_u64(a, b))

def u64_zero() -> U64.U64:
  U64.U64{0, 0}

def portable(id: String) -> String:
  id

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
    case "nosend-seconds-ok":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_seconds()))
    case "nosend-timestamp-ok":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_timestamp()))
    case "nosend-blockheight-ok":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_blockheight()))
    case "nosend-never-ok":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_never()))
    case "nosend-bad-prefix":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_bad_prefix()))
    case "nosend-unknown-mode":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_unknown_mode()))
    case "nosend-zero-duration":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_zero_duration()))
    case "nosend-leading-zero":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_leading_zero()))
    case "nosend-empty":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_empty()))
    case "nosend-bad-digit":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_bad_digit()))
    case "nosend-too-large":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_too_large()))
    case "nosend-never-with-value":
      SP.nosend_label_str(SP.parse_nosend_label(nosend_never_with_value()))
    case "expiry-seconds-at-boundary":
      SP.expiry_decision_tag(SP.expiry_decision(SP.ExpiryRecord{SP.ExpirySeconds{U64.U64{300, 0}}, U64.U64{1000, 0}, U64.U64{1300, 0}, U64.U64{0, 0}}))
    case "expiry-seconds-one-before":
      SP.expiry_decision_tag(SP.expiry_decision(SP.ExpiryRecord{SP.ExpirySeconds{U64.U64{300, 0}}, U64.U64{1000, 0}, U64.U64{1299, 0}, U64.U64{0, 0}}))
    case "expiry-blockheight-boundary":
      SP.expiry_decision_tag(SP.expiry_decision(SP.ExpiryRecord{SP.ExpiryBlockheight{U64.U64{1000000, 0}}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1000000, 0}}))
    case "expiry-blockheight-before":
      SP.expiry_decision_tag(SP.expiry_decision(SP.ExpiryRecord{SP.ExpiryBlockheight{U64.U64{1000000, 0}}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{999999, 0}}))
    case "expiry-never":
      SP.expiry_decision_tag(SP.expiry_decision(SP.ExpiryRecord{SP.ExpiryNever{}, U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{0, 0}}))
    case "policy-allow-exact-budget":
      decision_str(good_request(U64.U64{100000, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{200000, 0}, U64.U64{1000000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-budget-over-by-one":
      decision_str(good_request(U64.U64{100001, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{200000, 0}, U64.U64{1000000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-period-cap-exact":
      decision_str(good_request(U64.U64{2000, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{3000, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{10000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-period-cap-over":
      decision_str(good_request(U64.U64{2001, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{3000, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{10000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-per-tx-cap-reject":
      decision_str(good_request(U64.U64{1001, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-per-tx-cap-escalate":
      decision_str(good_request(U64.U64{1001, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, True{}, False{}))
    case "policy-frozen":
      decision_str(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(True{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-rate-limit":
      decision_str(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{3, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, False{}))
    case "policy-circuit-breaker-burst":
      decision_str(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{3, 0}), policy_with_cb(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, U64.U64{3, 0}, U64.U64{0, 0}))
    case "policy-off-allowlist-escalate":
      decision_str(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{1, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_good(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}, False{}, True{}))
    case "policy-zero-period-window":
      decision_str(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_period_zero(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}))
    case "policy-zero-rate-window":
      decision_str_with_rate(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_period_one(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}), U64.U64{0, 0})
    case "policy-lower-boundary-1s":
      decision_str_with_rate(good_request(U64.U64{1, 0}, U64.U64{2000, 0}, agent_a1(), agent_a1(), U64.U64{0, 0}, U64.U64{0, 0}), ledger_good(False{}, manual_freeze(), U64.U64{0, 0}, U64.U64{0, 0}, U64.U64{1, 0}, U64.U64{0, 0}, U64.U64{0, 0}), policy_period_one(U64.U64{1000, 0}, U64.U64{5000, 0}, U64.U64{100000, 0}, U64.U64{3, 0}), U64.U64{1, 0})
    case "allowance-exact-limit":
      allowance_str(SP.AllowanceRequest{U64.U64{9000, 0}, U64.U64{2000, 0}, payee_allowed()}, SP.AllowanceRecord{[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], U64.U64{12500, 0}, U64.U64{3500, 0}, U64.U64{0, 0}, False{}, Con{payee_allowed(), Nil{}}})
    case "allowance-insufficient":
      allowance_str(SP.AllowanceRequest{U64.U64{9001, 0}, U64.U64{2000, 0}, payee_allowed()}, SP.AllowanceRecord{[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], U64.U64{12500, 0}, U64.U64{3500, 0}, U64.U64{0, 0}, False{}, Con{payee_allowed(), Nil{}}})
    case "allowance-expired-at":
      allowance_str(SP.AllowanceRequest{U64.U64{1, 0}, U64.U64{1000, 0}, payee_allowed()}, SP.AllowanceRecord{[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], U64.U64{12500, 0}, U64.U64{3500, 0}, U64.U64{1000, 0}, False{}, Con{payee_allowed(), Nil{}}})
    case "allowance-id-short":
      allowance_str(SP.AllowanceRequest{U64.U64{1, 0}, U64.U64{2000, 0}, payee_allowed()}, SP.AllowanceRecord{[1, 2, 3, 4, 5, 6, 7, 8], U64.U64{12500, 0}, U64.U64{3500, 0}, U64.U64{0, 0}, False{}, Con{payee_allowed(), Nil{}}})
    case "allowance-payee-denied":
      allowance_str(SP.AllowanceRequest{U64.U64{1, 0}, U64.U64{2000, 0}, payee_denied()}, SP.AllowanceRecord{[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], U64.U64{12500, 0}, U64.U64{3500, 0}, U64.U64{0, 0}, False{}, Con{payee_allowed(), Nil{}}})
    case "allowance-swept":
      allowance_str(SP.AllowanceRequest{U64.U64{1, 0}, U64.U64{2000, 0}, payee_allowed()}, SP.AllowanceRecord{[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], U64.U64{12500, 0}, U64.U64{3500, 0}, U64.U64{0, 0}, True{}, Con{payee_allowed(), Nil{}}})
    case "port-payment-broadcast-unavailable":
      port_str(SP.payment_broadcast_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: spend_policy_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: spend_policy_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))
