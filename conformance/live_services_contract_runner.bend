import Base
import ../pkgs/primitives/hash.bend as Hash
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/live_services.bend as Lv

# Contract-boundary runner for the live-services suite (bsv-plan-cat-live-services).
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

def hex32() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]

def hex32_short() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def hex32_alt() -> +List<U32>:
  [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def genesis() -> +List<U32>:
  [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]

def txid_a() -> +List<U32>:
  [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]

def ab_bytes() -> +List<U32>:
  [171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171]

def key_a() -> +List<U32>:
  [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def key_b() -> +List<U32>:
  [2, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51]

def u64_a() -> U64.U64:
  U64.U64{1000000000, 0}

def u64_b() -> U64.U64:
  U64.U64{1000086400, 0}

def u64_max() -> U64.U64:
  U64.U64{4294967295, 4294967295}

def u64_gt_lo() -> U64.U64:
  U64.U64{1000086400, 0}

def chain_fixture() -> Lv.Chain:
  Lv.Chain{"mainnet", genesis()}

def outpoint_fixture() -> Lv.Outpoint:
  Lv.Outpoint{"mainnet", genesis(), txid_a(), 0}

# --- BRC-193 cursor/resume ---------------------------------------------------

def limits_a() -> Lv.LookupLimits:
  Lv.LookupLimits{1024, 10, 100}

def limits_b() -> Lv.LookupLimits:
  Lv.LookupLimits{2048, 5, 200}

def limits_huge() -> Lv.LookupLimits:
  Lv.LookupLimits{99999999, 99999999, 99999999}

def limits_bytes_zero() -> Lv.LookupLimits:
  Lv.LookupLimits{0, 10, 100}

def limits_obs_zero() -> Lv.LookupLimits:
  Lv.LookupLimits{1024, 0, 100}

def limits_wait_zero() -> Lv.LookupLimits:
  Lv.LookupLimits{1024, 10, 0}

def open_fixture() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "request-00000001", "tm_example", [1, 2, 3], None{}, limits_a()}

def open_wait_zero() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "request-00000001", "tm_example", [1, 2, 3], None{}, limits_wait_zero()}

def open_rej_version() -> Lv.LookupOpen:
  Lv.LookupOpen{2, "request-00000001", "tm_example", [1, 2, 3], None{}, limits_a()}

def open_rej_id_short() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "req", "tm_example", [1, 2, 3], None{}, limits_a()}

def open_rej_id_charset() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "bad id!", "tm_example", [1, 2, 3], None{}, limits_a()}

def open_rej_id_long() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "0123456789abcdefg0123456789abcdefg0123456789abcdefg0123456789abcdefg0123456789abcdefg0123456789abcdefg0123456789abcdefg0123456789", "tm_example", [1, 2, 3], None{}, limits_a()}

def open_rej_rules_digest() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "request-00000001", "tm_example", [1, 2, 3], Some{hex32_short()}, limits_a()}

def open_rej_service() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "request-00000001", "", [1, 2, 3], None{}, limits_a()}

def open_rej_limits_bytes() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "request-00000001", "tm_example", [1, 2, 3], None{}, limits_bytes_zero()}

def open_rej_limits_obs() -> Lv.LookupOpen:
  Lv.LookupOpen{1, "request-00000001", "tm_example", [1, 2, 3], None{}, limits_obs_zero()}

def read_fixture() -> Lv.LookupRead:
  Lv.LookupRead{1, "sess-0001", "cursor-0001", limits_a()}

def read_rej_cursor() -> Lv.LookupRead:
  Lv.LookupRead{1, "sess-0001", "", limits_a()}

def read_rej_session() -> Lv.LookupRead:
  Lv.LookupRead{1, "", "cursor-0001", limits_a()}

def read_rej_limits() -> Lv.LookupRead:
  Lv.LookupRead{1, "sess-0001", "cursor-0001", limits_bytes_zero()}

def close_fixture() -> Lv.CloseBody:
  Lv.CloseBody{1, "sess-0001"}

def close_rej_version() -> Lv.CloseBody:
  Lv.CloseBody{2, "sess-0001"}

def group_fixture() -> Lv.GroupRecord:
  Lv.GroupRecord{"group-0001", U64.U64{100, 0}, [[1]]}

def group_fixture_malformed_id() -> Lv.GroupRecord:
  Lv.GroupRecord{"", U64.U64{100, 0}, [[1]]}

def batch_fixture() -> Lv.BatchRecord:
  Lv.BatchRecord{1, "sess-0001", [7, 8], Lv.PhaseSnapshot{}, [group_fixture()], "cursor-0001", True{}, U64.U64{100, 0}, U64.U64{100, 0}, U64.U64{1000, 0}, U64.U64{1150, 0}, limits_a()}

def batch_live_fixture() -> Lv.BatchRecord:
  Lv.BatchRecord{1, "sess-0001", [7, 8], Lv.PhaseLive{}, [group_fixture()], "cursor-0001", False{}, U64.U64{50, 0}, U64.U64{100, 0}, U64.U64{1000, 0}, U64.U64{1150, 0}, limits_a()}

def batch_through_gt() -> Lv.BatchRecord:
  Lv.BatchRecord{1, "sess-0001", [7, 8], Lv.PhaseLive{}, [group_fixture()], "cursor-0001", False{}, U64.U64{100, 0}, U64.U64{50, 0}, U64.U64{1000, 0}, U64.U64{1150, 0}, limits_a()}

def batch_replay_lt() -> Lv.BatchRecord:
  Lv.BatchRecord{1, "sess-0001", [7, 8], Lv.PhaseLive{}, [group_fixture()], "cursor-0001", False{}, U64.U64{100, 0}, U64.U64{100, 0}, U64.U64{1000, 0}, U64.U64{500, 0}, limits_a()}

def batch_cursor_empty() -> Lv.BatchRecord:
  Lv.BatchRecord{1, "sess-0001", [7, 8], Lv.PhaseSnapshot{}, [group_fixture()], "", True{}, U64.U64{100, 0}, U64.U64{100, 0}, U64.U64{1000, 0}, U64.U64{1150, 0}, limits_a()}

def sequence_increasing() -> +List<Lv.GroupRecord>:
  [Lv.GroupRecord{"group-0001", U64.U64{3, 0}, []}, Lv.GroupRecord{"group-0002", U64.U64{5, 0}, []}, Lv.GroupRecord{"group-0003", U64.U64{9, 0}, []}]

def sequence_flat() -> +List<Lv.GroupRecord>:
  [Lv.GroupRecord{"group-0001", U64.U64{3, 0}, []}, Lv.GroupRecord{"group-0002", U64.U64{5, 0}, []}, Lv.GroupRecord{"group-0003", U64.U64{5, 0}, []}]

# --- BRC-199 eviction coordination -------------------------------------------

def evidence_spent() -> Lv.EvictionEvidence:
  Lv.EvidenceSpent{txid_a(), [1, 2, 3]}

def evidence_policy() -> Lv.EvictionEvidence:
  Lv.EvidenceOperatorPolicy{"local operator removal", hex32_alt()}

def evidence_policy_short() -> Lv.EvictionEvidence:
  Lv.EvidenceOperatorPolicy{"local operator removal", hex32_short()}

def original_advertisement_fixture.from_outpoint(outpoint: Lv.Outpoint) -> Lv.AdvertisementEvidence:
  match outpoint:
    case Lv.Outpoint{_, _, txid, index}: Lv.AdvertisementEvidence{txid, index, [111, 112, 113]}

def original_advertisement_fixture() -> Lv.AdvertisementEvidence:
  original_advertisement_fixture.from_outpoint(outpoint_fixture())

def target_a() -> Lv.EvictionTarget:
  Lv.EvictionTarget{"ls_ship", outpoint_fixture(), original_advertisement_fixture(), hex32_alt(), evidence_spent(), None{}}

def target_slap() -> Lv.EvictionTarget:
  Lv.EvictionTarget{"ls_slap", outpoint_fixture(), original_advertisement_fixture(), hex32_alt(), evidence_spent(), None{}}

def target_a_restore() -> Lv.EvictionTarget:
  Lv.EvictionTarget{"ls_ship", outpoint_fixture(), original_advertisement_fixture(), hex32_alt(), evidence_spent(), Some{hex32_alt()}}

def target_digest_short() -> Lv.EvictionTarget:
  Lv.EvictionTarget{"ls_ship", outpoint_fixture(), original_advertisement_fixture(), hex32_short(), evidence_spent(), None{}}

def target_other_service() -> Lv.EvictionTarget:
  Lv.EvictionTarget{"ls_other", outpoint_fixture(), original_advertisement_fixture(), hex32_alt(), evidence_spent(), None{}}

def target_policy_evidence_bad() -> Lv.EvictionTarget:
  Lv.EvictionTarget{"ls_ship", outpoint_fixture(), original_advertisement_fixture(), hex32_alt(), evidence_policy_short(), None{}}

def eviction_request_fixture() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_request_restore() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActRestore{}, [target_a_restore()], "withdrawal honored"}

def eviction_rej_version() -> Lv.EvictionRequest:
  Lv.EvictionRequest{2, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_rej_id_charset() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "bad id!", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_rej_id_short() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "req", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_rej_requester() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", [4, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41], key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_rej_recipient() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), [4, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51], chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_rej_issued_ge() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{1000, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def eviction_rej_lifetime() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{87500, 0}, Lv.ActSuppress{}, [target_a()], "spent on chain"}

def repeat_target(+n: Nat, +acc: +List<Lv.EvictionTarget>, +t: Lv.EvictionTarget) -> +List<Lv.EvictionTarget>:
  match n:
    case 0n:
      acc
    case 1n+p:
      repeat_target(p, Con{t, acc}, t)

def sixty_five_targets() -> +List<Lv.EvictionTarget>:
  repeat_target(65n, Nil{}, target_a())

def eviction_rej_count() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, sixty_five_targets(), "spent on chain"}

def eviction_rej_unsorted() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_slap(), target_a()], "spent on chain"}

def eviction_rej_service() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_other_service()], "spent on chain"}

def eviction_rej_dup() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a(), target_a()], "spent on chain"}

def eviction_rej_digest() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_digest_short()], "spent on chain"}

def eviction_rej_policy_digest() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_policy_evidence_bad()], "spent on chain"}

def eviction_rej_restore_missing() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActRestore{}, [target_a()], "withdrawal honored"}

def eviction_rej_suppress_with_restores() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a_restore()], "spent on chain"}

def eviction_rej_reason() -> Lv.EvictionRequest:
  Lv.EvictionRequest{1, "request-00000001", key_a(), key_b(), chain_fixture(), U64.U64{1000, 0}, U64.U64{81000, 0}, Lv.ActSuppress{}, [target_a()], ""}

def blocker_a() -> Lv.EvictionBlocker:
  Lv.EvictionBlocker{hex32(), hex32_alt()}

def blocker_b() -> Lv.EvictionBlocker:
  Lv.EvictionBlocker{hex32_alt(), hex32()}

def serving_ok() -> Lv.EvictionServing:
  Lv.EvictionServing{Lv.ServingSuppressed{}, U64.U64{7, 0}, [blocker_a(), blocker_b()]}

def outcome_applied() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StApplied{}, "operator-policy", Some{hex32()}, [hex32()], U64.U64{7, 0}, serving_ok()}

def outcome_noop() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StNoOp{}, "basis-already-lifted", None{}, [hex32()], U64.U64{7, 0}, Lv.EvictionServing{Lv.ServingEligible{}, U64.U64{7, 0}, []}}

def outcome_applied_no_decision() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StApplied{}, "operator-policy", None{}, [hex32()], U64.U64{7, 0}, serving_ok()}

def outcome_pending_with_decision() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StPending{}, "under-review", Some{hex32()}, [], U64.U64{7, 0}, serving_ok()}

def outcome_applied_empty_affected() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StApplied{}, "operator-policy", Some{hex32()}, [], U64.U64{7, 0}, serving_ok()}

def outcome_pending_with_affected() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StPending{}, "under-review", None{}, [hex32()], U64.U64{7, 0}, serving_ok()}

def outcome_blockers_unsorted() -> Lv.EvictionOutcome:
  Lv.EvictionOutcome{"ls_ship", outpoint_fixture(), Lv.StApplied{}, "operator-policy", Some{hex32()}, [hex32()], U64.U64{7, 0}, Lv.EvictionServing{Lv.ServingSuppressed{}, U64.U64{7, 0}, [blocker_b(), blocker_a()]}}

def eviction_result_fixture() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_applied()]}

def eviction_result_noop() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_noop()]}

def eviction_result_rej_applied_no_id() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_applied_no_decision()]}

def eviction_result_rej_pending_id() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_pending_with_decision()]}

def eviction_result_rej_applied_empty() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_applied_empty_affected()]}

def eviction_result_rej_pending_affected() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_pending_with_affected()]}

def eviction_result_rej_blockers() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_blockers_unsorted()]}

def eviction_result_rej_version() -> Lv.EvictionResult:
  Lv.EvictionResult{2, hex32(), key_a(), hex32(), U64.U64{1000, 0}, [outcome_applied()]}

def eviction_result_rej_policy_digest() -> Lv.EvictionResult:
  Lv.EvictionResult{1, hex32(), key_a(), hex32_short(), U64.U64{1000, 0}, [outcome_applied()]}

# --- BRC-211 reachability manifest -------------------------------------------

def prio_50() -> Lv.Priority:
  Lv.Priority{U64.U64{50, 0}, False{}}

def prio_100() -> Lv.Priority:
  Lv.Priority{U64.U64{100, 0}, False{}}

def prio_neg_50() -> Lv.Priority:
  Lv.Priority{U64.U64{50, 0}, True{}}

def prio_overflow() -> Lv.Priority:
  Lv.Priority{U64.U64{0, 2097152}, False{}}

def endpoint_onion_low() -> Lv.ReachabilityEndpoint:
  Lv.ReachabilityEndpoint{"onion", "example.onion", prio_50()}

def endpoint_https_high() -> Lv.ReachabilityEndpoint:
  Lv.ReachabilityEndpoint{"https", "example2.com", prio_100()}

def endpoint_neg() -> Lv.ReachabilityEndpoint:
  Lv.ReachabilityEndpoint{"onion", "example.onion", prio_neg_50()}

def endpoint_unknown_kind() -> Lv.ReachabilityEndpoint:
  Lv.ReachabilityEndpoint{"quic", "example.quic", prio_50()}

def endpoint_url_empty() -> Lv.ReachabilityEndpoint:
  Lv.ReachabilityEndpoint{"onion", "", prio_50()}

def endpoint_priority_overflow() -> Lv.ReachabilityEndpoint:
  Lv.ReachabilityEndpoint{"onion", "example.onion", prio_overflow()}

def payload_fixture() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_onion_low(), endpoint_https_high()]}

def payload_negative_priority() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_neg()]}

def payload_higher_version() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{2, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_onion_low()]}

def payload_unknown_kind() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_unknown_kind()]}

def payload_rej_v_zero() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{0, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_onion_low()]}

def payload_rej_v_two() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{2, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_onion_low()]}

def payload_rej_service() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_onion_low()]}

def payload_rej_endpoints() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, []}

def payload_rej_url() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_url_empty()]}

def payload_rej_priority() -> Lv.ReachabilityPayload:
  Lv.ReachabilityPayload{1, "messaging", U64.U64{6, 0}, U64.U64{1000000000, 0}, [endpoint_priority_overflow()]}

def candidate() -> String:
  "abc.deadbeef"

def candidate_no_dot() -> String:
  "nodottoken"

def candidate_nonhex() -> String:
  "abc.zzzzzzzz"

def candidate_odd_hex() -> String:
  "abc.abc"

def candidate_empty_sig() -> String:
  "abc."

def candidate_del() -> String:
  SCon{Chr{97}, SCon{Chr{127}, SCon{Chr{98}, SNil{}}}}

def candidate_ok_() -> String:
  "hello-world-token"

# --- BRC-257 proving service -------------------------------------------------

def proof_lookup_fixture() -> Lv.ProofLookupRequest:
  Lv.ProofLookupRequest{"ls_bnt_step", [hex32(), hex32_alt()]}

def proof_lookup_rej_service() -> Lv.ProofLookupRequest:
  Lv.ProofLookupRequest{"ls_x", [hex32(), hex32_alt()]}

def proof_lookup_rej_txid_short() -> Lv.ProofLookupRequest:
  Lv.ProofLookupRequest{"ls_bnt_step", [hex32_short()]}

def proof_lookup_rej_txids_empty() -> Lv.ProofLookupRequest:
  Lv.ProofLookupRequest{"ls_bnt_step", []}

def ipt_audit_fixture() -> Lv.IptAuditRequest:
  Lv.IptAuditRequest{"ls_ipt_audit", "A1"}

def ipt_audit_rej_service() -> Lv.IptAuditRequest:
  Lv.IptAuditRequest{"ls_x", "A1"}

def ipt_audit_rej_asset() -> Lv.IptAuditRequest:
  Lv.IptAuditRequest{"ls_ipt_audit", ""}

def audit_answer_fail() -> Lv.AuditAnswer:
  Lv.AuditAnswer{"fail", [1, 2, 3]}

def audit_answer_clean() -> Lv.AuditAnswer:
  Lv.AuditAnswer{"clean", [1, 2, 3]}

def audit_answer_rej_context() -> Lv.AuditAnswer:
  Lv.AuditAnswer{"unknown", [1, 2, 3]}

def audit_answer_rej_beef() -> Lv.AuditAnswer:
  Lv.AuditAnswer{"fail", []}

def context_admitted() -> +List<U32>:
  []

def context_proven() -> +List<U32>:
  [10, 98, 110, 116, 45, 115, 116, 101, 112, 45, 49, 1, 2, 3]

def context_rej_length() -> +List<U32>:
  [5, 98, 110, 116, 45]

def context_rej_nonprintable() -> +List<U32>:
  [2, 1, 111]

def context_rej_proof_empty() -> +List<U32>:
  [3, 97, 98, 99]

def claim_link1() -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, [1, 0, 0, 0], hex32_alt()), [1, 0, 0, 0])

def claim_link2() -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, [3, 0, 0, 0], ab_bytes()), [5, 0, 0, 0])

def claim_ok_bytes() -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, hex32(), [2, 0]), List.append(&2, U32, claim_link1(), claim_link2()))

def claim_zero_links() -> +List<U32>:
  List.append(&2, U32, hex32(), [0, 0])

def claim_count_mismatch() -> +List<U32>:
  List.append(&2, U32, hex32(), List.append(&2, U32, [2, 0], claim_link1()))

def claim_links_unsorted() -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, hex32(), [2, 0]), List.append(&2, U32, claim_link2(), claim_link1()))

def claim_trailing_bytes() -> +List<U32>:
  List.append(&2, U32, claim_ok_bytes(), [9, 8, 7, 6])

def claim_short_txid() -> +List<U32>:
  List.append(&2, U32, hex32_short(), List.append(&2, U32, [2, 0], List.append(&2, U32, claim_link1(), claim_link2())))def error_str(e: Lv.LiveError) -> String:
  match e:
    case Lv.BadVersion{}:
      "BadVersion"
    case Lv.BadRequestId{}:
      "BadRequestId"
    case Lv.BadService{}:
      "BadService"
    case Lv.BadQuery{}:
      "BadQuery"
    case Lv.BadRuleDigest{}:
      "BadRuleDigest"
    case Lv.BadLimits{}:
      "BadLimits"
    case Lv.BadSession{}:
      "BadSession"
    case Lv.BadCursor{}:
      "BadCursor"
    case Lv.BadGroup{}:
      "BadGroup"
    case Lv.BadPhase{}:
      "BadPhase"
    case Lv.BadSequence{}:
      "BadSequence"
    case Lv.BadExpires{}:
      "BadExpires"
    case Lv.BadReplay{}:
      "BadReplay"
    case Lv.BadHighWater{}:
      "BadHighWater"
    case Lv.BadOutpoint{}:
      "BadOutpoint"
    case Lv.BadIdentity{}:
      "BadIdentity"
    case Lv.BadRecipient{}:
      "BadRecipient"
    case Lv.BadChain{}:
      "BadChain"
    case Lv.BadIssuedExpires{}:
      "BadIssuedExpires"
    case Lv.BadLifetime{}:
      "BadLifetime"
    case Lv.BadAction{}:
      "BadAction"
    case Lv.BadTargets{}:
      "BadTargets"
    case Lv.BadAdvertisementDigest{}:
      "BadAdvertisementDigest"
    case Lv.BadEvidence{}:
      "BadEvidence"
    case Lv.BadRestores{}:
      "BadRestores"
    case Lv.BadReason{}:
      "BadReason"
    case Lv.BadStatus{}:
      "BadStatus"
    case Lv.BadReasonCode{}:
      "BadReasonCode"
    case Lv.BadDecisionId{}:
      "BadDecisionId"
    case Lv.BadRequestDigest{}:
      "BadRequestDigest"
    case Lv.BadPolicyDigest{}:
      "BadPolicyDigest"
    case Lv.BadBlockers{}:
      "BadBlockers"
    case Lv.BadServingState{}:
      "BadServingState"
    case Lv.BadEndpoints{}:
      "BadEndpoints"
    case Lv.BadKind{}:
      "BadKind"
    case Lv.BadUrl{}:
      "BadUrl"
    case Lv.BadPriority{}:
      "BadPriority"
    case Lv.BadSequenceFloor{}:
      "BadSequenceFloor"
    case Lv.BadTokenShape{}:
      "BadTokenShape"
    case Lv.BadIssuerKey{}:
      "BadIssuerKey"
    case Lv.BadTxid{}:
      "BadTxid"
    case Lv.BadAssetId{}:
      "BadAssetId"
    case Lv.BadClaim{}:
      "BadClaim"
    case Lv.BadProofContext{}:
      "BadProofContext"
    case Lv.BadAuditAnswer{}:
      "BadAuditAnswer"
    case Lv.BadBeef{}:
      "BadBeef"

def ad_result_str(r: Result<&2, &2, Lv.LiveError, Lv.LiveOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def port_str(+p: Lv.LivePortAvailability) -> String:
  match p:
    case Lv.LiveUnsupported{}:
      "unsupported"
    case Lv.LiveAvailable{}:
      "available"

def two_pow_32() -> Nat:
  (4294967295n + 1n : Nat)

def u64_to_nat(+x: U64.U64) -> Nat:
  match x:
    case U64.U64{+lo, +hi}:
      Nat.add(U32.to_nat(lo), Nat.mul(U32.to_nat(hi), two_pow_32()))

def u64_str(+x: U64.U64) -> String:
  Nat.show(u64_to_nat(x))

def limits_str(+l: Lv.LookupLimits) -> String:
  match l:
    case Lv.LookupLimits{mb, mo, w}:
      U32.show(mb) ++ "/" ++ U32.show(mo) ++ "/" ++ U32.show(w)

def deadlines_str(r: Result<&2, &2, Lv.LiveError, Lv.DeadlinePair>) -> String:
  match r:
    case Done{p}:
      match p:
        case Lv.DeadlinePair{ev, rv}:
          u64_str(ev) ++ "/" ++ u64_str(rv)
    case Fail{e}:
      error_str(e)

def proof_answer_str(r: Result<&2, &2, Lv.LiveError, Lv.ProofAnswer>) -> String:
  match r:
    case Done{a}:
      match a:
        case Lv.ProofAnswerAdmitted{}:
          "admitted"
        case Lv.ProofAnswerProven{type_name, _}:
          "proven:" ++ type_name
    case Fail{e}:
      error_str(e)

def port_outcome_str(r: Result<&2, &2, Lv.LiveError, Lv.IssuerKeyResolution>) -> String:
  match r:
    case Done{p}:
      match p:
        case Lv.IssuerKeyResolution{key, conflict}:
          key ++ "/" ++ Bool.show(conflict)
    case Fail{_}:
      "error"

def resolve_str(+pinned: String, +stored: String, dev_build: Bool) -> String:
  port_outcome_str(Done{Lv.resolve_issuer_key(pinned, stored, dev_build)})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")
def token_pick(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "BadTokenShape"

def token_str(+s: String) -> String:
  token_pick(Lv.token_shape_ok(s))

def candidate_bool_str(+s: String) -> String:
  Bool.show(Lv.candidate_ok(s))

def pick_verdict(+cap: String) -> String:
  match cap:
    case "open-ok":
      ad_result_str(Lv.lookup_open_ok(open_fixture()))
    case "open-ok-wait-zero":
      ad_result_str(Lv.lookup_open_ok(open_wait_zero()))
    case "open-rej-version":
      ad_result_str(Lv.lookup_open_ok(open_rej_version()))
    case "open-rej-request-id-short":
      ad_result_str(Lv.lookup_open_ok(open_rej_id_short()))
    case "open-rej-request-id-charset":
      ad_result_str(Lv.lookup_open_ok(open_rej_id_charset()))
    case "open-rej-request-id-long":
      ad_result_str(Lv.lookup_open_ok(open_rej_id_long()))
    case "open-rej-rules-digest":
      ad_result_str(Lv.lookup_open_ok(open_rej_rules_digest()))
    case "open-rej-service-empty":
      ad_result_str(Lv.lookup_open_ok(open_rej_service()))
    case "open-rej-limits-bytes-zero":
      ad_result_str(Lv.lookup_open_ok(open_rej_limits_bytes()))
    case "open-rej-limits-observations-zero":
      ad_result_str(Lv.lookup_open_ok(open_rej_limits_obs()))
    case "read-ok":
      ad_result_str(Lv.lookup_read_ok(read_fixture()))
    case "read-rej-cursor-empty":
      ad_result_str(Lv.lookup_read_ok(read_rej_cursor()))
    case "read-rej-session-empty":
      ad_result_str(Lv.lookup_read_ok(read_rej_session()))
    case "read-rej-limits-bytes-zero":
      ad_result_str(Lv.lookup_read_ok(read_rej_limits()))
    case "close-ok":
      ad_result_str(Lv.close_body_ok(close_fixture()))
    case "close-rej-version":
      ad_result_str(Lv.close_body_ok(close_rej_version()))
    case "limits-min":
      limits_str(Lv.effective_limits(limits_a(), limits_b()))
    case "limits-clamp":
      limits_str(Lv.clamp_profile(limits_huge()))
    case "batch-ok":
      ad_result_str(Lv.batch_ok(batch_fixture()))
    case "batch-ok-live":
      ad_result_str(Lv.batch_ok(batch_live_fixture()))
    case "batch-rej-through-gt-highwater":
      ad_result_str(Lv.batch_ok(batch_through_gt()))
    case "batch-rej-replay-lt-expires":
      ad_result_str(Lv.batch_ok(batch_replay_lt()))
    case "batch-rej-cursor-empty":
      ad_result_str(Lv.batch_ok(batch_cursor_empty()))
    case "batch-deadlines-ok":
      deadlines_str(Lv.batch_deadlines(U64.U64{1000, 0}, U64.U64{100, 0}, U64.U64{50, 0}))
    case "batch-deadlines-overflow":
      deadlines_str(Lv.batch_deadlines(u64_max(), u64_a(), U64.U64{50, 0}))
    case "group-ok":
      ad_result_str(Lv.group_ok(group_fixture()))
    case "sequence-increases-ok":
      Bool.show(Lv.sequence_increases(sequence_increasing()))
    case "sequence-increases-rej":
      Bool.show(Lv.sequence_increases(sequence_flat()))
    case "eviction-request-ok":
      ad_result_str(Lv.eviction_request_ok(eviction_request_fixture()))
    case "eviction-request-ok-restore":
      ad_result_str(Lv.eviction_request_ok(eviction_request_restore()))
    case "eviction-rej-version":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_version()))
    case "eviction-rej-request-id-charset":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_id_charset()))
    case "eviction-rej-request-id-short":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_id_short()))
    case "eviction-rej-requester-key":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_requester()))
    case "eviction-rej-recipient-key":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_recipient()))
    case "eviction-rej-issued-ge-expires":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_issued_ge()))
    case "eviction-rej-lifetime":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_lifetime()))
    case "eviction-rej-targets-count":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_count()))
    case "eviction-rej-targets-unsorted":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_unsorted()))
    case "eviction-rej-target-service":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_service()))
    case "eviction-rej-target-dup":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_dup()))
    case "eviction-rej-advertisement-digest":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_digest()))
    case "eviction-rej-evidence-digest":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_policy_digest()))
    case "eviction-rej-restore-missing":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_restore_missing()))
    case "eviction-rej-suppress-with-restores":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_suppress_with_restores()))
    case "eviction-rej-reason-empty":
      ad_result_str(Lv.eviction_request_ok(eviction_rej_reason()))
    case "eviction-result-ok":
      ad_result_str(Lv.eviction_result_ok(eviction_result_fixture()))
    case "eviction-result-ok-noop":
      ad_result_str(Lv.eviction_result_ok(eviction_result_noop()))
    case "eviction-result-rej-applied-no-decision-id":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_applied_no_id()))
    case "eviction-result-rej-pending-with-decision-id":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_pending_id()))
    case "eviction-result-rej-applied-empty-affected":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_applied_empty()))
    case "eviction-result-rej-pending-with-affected":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_pending_affected()))
    case "eviction-result-rej-blockers-unsorted":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_blockers()))
    case "eviction-result-rej-version":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_version()))
    case "eviction-result-rej-policy-digest":
      ad_result_str(Lv.eviction_result_ok(eviction_result_rej_policy_digest()))
    case "payload-ok":
      ad_result_str(Lv.payload_signer_ok(payload_fixture()))
    case "payload-ok-negative-priority":
      ad_result_str(Lv.payload_signer_ok(payload_negative_priority()))
    case "payload-ok-verifier-higher-version":
      ad_result_str(Lv.payload_verifier_ok(payload_higher_version()))
    case "payload-ok-verifier-unknown-kind":
      ad_result_str(Lv.payload_verifier_ok(payload_unknown_kind()))
    case "payload-rej-v-zero":
      ad_result_str(Lv.payload_verifier_ok(payload_rej_v_zero()))
    case "payload-rej-v-zero-signer":
      ad_result_str(Lv.payload_signer_ok(payload_rej_v_two()))
    case "payload-rej-service-empty":
      ad_result_str(Lv.payload_signer_ok(payload_rej_service()))
    case "payload-rej-endpoints-empty":
      ad_result_str(Lv.payload_signer_ok(payload_rej_endpoints()))
    case "payload-rej-unknown-kind-signer":
      ad_result_str(Lv.payload_signer_ok(payload_unknown_kind()))
    case "payload-rej-url-empty":
      ad_result_str(Lv.payload_signer_ok(payload_rej_url()))
    case "payload-rej-priority-overflow":
      ad_result_str(Lv.payload_signer_ok(payload_rej_priority()))
    case "resolve-pin-match":
      resolve_str("abc", "ABC", False{})
    case "resolve-pin-conflict":
      resolve_str("abc", "xyz", False{})
    case "resolve-pin-empty-stored":
      resolve_str("abc", "", False{})
    case "resolve-no-pin-dev":
      resolve_str("", "xyz", True{})
    case "resolve-no-pin-prod":
      resolve_str("", "xyz", False{})
    case "resolve-pin-trimmed-match":
      resolve_str("  abc  ", "abc", False{})
    case "token-ok":
      token_str(candidate())
    case "token-rej-no-dot":
      token_str(candidate_no_dot())
    case "token-rej-sig-nonhex":
      token_str(candidate_nonhex())
    case "token-rej-sig-odd-length":
      token_str(candidate_odd_hex())
    case "token-rej-empty-sig":
      token_str(candidate_empty_sig())
    case "candidate-ok":
      candidate_bool_str(candidate_ok_())
    case "lookup-ok":
      ad_result_str(Lv.lookup_request_ok(proof_lookup_fixture()))
    case "lookup-rej-service":
      ad_result_str(Lv.lookup_request_ok(proof_lookup_rej_service()))
    case "lookup-rej-txid-short":
      ad_result_str(Lv.lookup_request_ok(proof_lookup_rej_txid_short()))
    case "lookup-rej-txids-empty":
      ad_result_str(Lv.lookup_request_ok(proof_lookup_rej_txids_empty()))
    case "audit-ok":
      ad_result_str(Lv.audit_request_ok(ipt_audit_fixture()))
    case "audit-rej-service":
      ad_result_str(Lv.audit_request_ok(ipt_audit_rej_service()))
    case "audit-rej-asset-empty":
      ad_result_str(Lv.audit_request_ok(ipt_audit_rej_asset()))
    case "audit-answer-ok-fail":
      ad_result_str(Lv.audit_answer_ok(audit_answer_fail()))
    case "audit-answer-ok-clean":
      ad_result_str(Lv.audit_answer_ok(audit_answer_clean()))
    case "audit-answer-rej-context":
      ad_result_str(Lv.audit_answer_ok(audit_answer_rej_context()))
    case "audit-answer-rej-beef-empty":
      ad_result_str(Lv.audit_answer_ok(audit_answer_rej_beef()))
    case "answer-admitted":
      proof_answer_str(Lv.proof_answer(context_admitted()))
    case "answer-proven":
      proof_answer_str(Lv.proof_answer(context_proven()))
    case "answer-rej-type-length":
      proof_answer_str(Lv.proof_answer(context_rej_length()))
    case "answer-rej-type-nonprintable":
      proof_answer_str(Lv.proof_answer(context_rej_nonprintable()))
    case "answer-rej-proof-empty":
      proof_answer_str(Lv.proof_answer(context_rej_proof_empty()))
    case "claim-ok":
      ad_result_str(Lv.bnt_claim_ok(claim_ok_bytes()))
    case "claim-ok-zero-links":
      ad_result_str(Lv.bnt_claim_ok(claim_zero_links()))
    case "claim-rej-count-mismatch":
      ad_result_str(Lv.bnt_claim_ok(claim_count_mismatch()))
    case "claim-rej-links-unsorted":
      ad_result_str(Lv.bnt_claim_ok(claim_links_unsorted()))
    case "claim-rej-trailing-bytes":
      ad_result_str(Lv.bnt_claim_ok(claim_trailing_bytes()))
    case "claim-rej-short-txid":
      ad_result_str(Lv.bnt_claim_ok(claim_short_txid()))
    case "signature-verify-available":
      port_str(Lv.signature_verify_availability())
    case "proof-verify-unsupported":
      port_str(Lv.proof_verify_availability())
    case "beef-verify-available":
      port_str(Lv.beef_verify_availability())
    case _:
      "unsupported-capability"

def run_fields(+fields: +List<String>) -> (String & Bool):
  match fields:
    case +id <> +rest:
      match rest:
        case +cap <> +rest2:
          match rest2:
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
      IO.bind(Unit, Unit, IO.print("usage: live_services_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: live_services_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))


