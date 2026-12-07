import Base
import ../pkgs/protocols/output_knowledge.bend as Ok
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the output-knowledge suite
# (bsv-plan-cat-output-knowledge).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The fixtures pin the pure source-knowledge surface of BRC-192 (section 2
# observations/dedup, section 8 records and gates, section 10.5 membership
# order). See conformance/fixtures/output-knowledge/generate_contract_fixtures.py.

# --- pinned session records ---

def chain_bsv() -> Ok.Chain:
  Ok.Chain{"bsv", [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]}

def chain_bsv2() -> Ok.Chain:
  Ok.Chain{"bsv", [18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18]}

def chain_testnet() -> Ok.Chain:
  Ok.Chain{"bsv-test", [17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17]}

def scope_a() -> Ok.Scope:
  Ok.Scope{chain_bsv(), "host-a", "service-a", [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34], [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51], "partition", "epoch-1"}

def scope_b_provider() -> Ok.Scope:
  Ok.Scope{chain_bsv(), "host-b", "service-a", [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34], [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51], "partition", "epoch-1"}

def scope_b_service() -> Ok.Scope:
  Ok.Scope{chain_bsv(), "host-a", "service-b", [34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34, 34], [51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51, 51], "partition", "epoch-1"}

def partition_a() -> Ok.Partition:
  Ok.Partition{"app", "acct", "access"}

def outpoint_a() -> Ok.Outpoint:
  Ok.Outpoint{chain_bsv(), [68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68], 7}

def outpoint_a2() -> Ok.Outpoint:
  Ok.Outpoint{chain_bsv(), [68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68], 7}

def outpoint_other_genesis() -> Ok.Outpoint:
  Ok.Outpoint{chain_bsv2(), [68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68], 7}

def evidence_a() -> Ok.Evidence:
  Ok.Evidence{[68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68], 7, [1, 2, 3]}

def output_obs() -> Ok.Observation:
  Ok.Observation{"obs-1", scope_a(), Ok.OutputKind{}, Ok.OutputPayload{evidence_a(), None{}}}

def output_obs_b() -> Ok.Observation:
  Ok.Observation{"obs-1", scope_b_service(), Ok.OutputKind{}, Ok.OutputPayload{evidence_a(), None{}}}

def withdraw_obs() -> Ok.Observation:
  Ok.Observation{"obs-2", scope_a(), Ok.WithdrawKind{}, Ok.WithdrawPayload{outpoint_a(), "superseded"}}

def group_output() -> Ok.SourceGroup:
  Ok.SourceGroup{"g-out", U64.U64{1, 0}, [output_obs()]}

def group_output_b() -> Ok.SourceGroup:
  Ok.SourceGroup{"g-out", U64.U64{1, 0}, [output_obs_b()]}

def group_reentry() -> Ok.SourceGroup:
  Ok.SourceGroup{"g-re", U64.U64{3, 0}, [output_obs()]}

def group_withdraw() -> Ok.SourceGroup:
  Ok.SourceGroup{"g-wd", U64.U64{2, 0}, [withdraw_obs()]}

def group_seq3() -> Ok.SourceGroup:
  Ok.SourceGroup{"g-3", U64.U64{3, 0}, [output_obs()]}

def group_seq5() -> Ok.SourceGroup:
  Ok.SourceGroup{"g-5", U64.U64{5, 0}, [output_obs()]}

def source_state() -> Ok.SourceState:
  Ok.SourceState{U64.U64{1, 0}, U64.U64{0, 0}, Nil{}, None{}}

def provenance_a() -> Ok.Provenance:
  Ok.Provenance{partition_a(), U64.U64{1, 0}, "adapter-a", scope_a(), Ok.Brc103{}, "peer-a", U64.U64{1000, 0}}

def batch_ok() -> Ok.SourceBatch:
  Ok.SourceBatch{provenance_a(), [group_output()], Ok.Coverage{scope_a(), Ok.Live{}, Ok.CompleteCoverage{}, None{}, None{}}, None{}}

def batch_bad_provenance() -> Ok.SourceBatch:
  Ok.SourceBatch{Ok.Provenance{partition_a(), U64.U64{1, 0}, "adapter-a", scope_b_provider(), Ok.Brc103{}, "peer-a", U64.U64{1000, 0}}, [group_output()], Ok.Coverage{scope_a(), Ok.Live{}, Ok.CompleteCoverage{}, None{}, None{}}, None{}}

def batch_bad_coverage() -> Ok.SourceBatch:
  Ok.SourceBatch{provenance_a(), [group_output()], Ok.Coverage{scope_b_provider(), Ok.Live{}, Ok.CompleteCoverage{}, None{}, None{}}, None{}}

def batch_bad_observation() -> Ok.SourceBatch:
  Ok.SourceBatch{provenance_a(), [group_output_b()], Ok.Coverage{scope_a(), Ok.Live{}, Ok.CompleteCoverage{}, None{}, None{}}, None{}}

def batch_finite_seq3() -> Ok.SourceBatch:
  Ok.SourceBatch{provenance_a(), [group_seq3()], Ok.Coverage{scope_a(), Ok.Finite{}, Ok.CompleteCoverage{}, None{}, None{}}, None{}}

def batch_out_of_order() -> Ok.SourceBatch:
  Ok.SourceBatch{provenance_a(), [group_seq5(), group_seq3()], Ok.Coverage{scope_a(), Ok.Live{}, Ok.CompleteCoverage{}, None{}, None{}}, None{}}

def store_state_empty() -> Ok.StoreState:
  Ok.StoreState{U64.U64{0, 0}, U64.U64{0, 0}, Nil{}}

def store_state_max() -> Ok.StoreState:
  Ok.StoreState{U64.U64{4294967295, 4294967295}, U64.U64{0, 0}, Nil{}}

def key_a() -> +List<U32>:
  [7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]

def key_b() -> +List<U32>:
  [8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8]

def body_a() -> +List<U32>:
  [9, 9, 9]

def body_b() -> +List<U32>:
  [10, 10]

def pair_1_9() -> Ok.BytePair:
  Ok.BytePair{[1], [9]}

def pair_2_10() -> Ok.BytePair:
  Ok.BytePair{[2], [10]}

def pair_2_9() -> Ok.BytePair:
  Ok.BytePair{[2], [9]}

def pairs_ok() -> +List<Ok.BytePair>:
  [pair_1_9(), pair_2_9(), pair_2_10()]

def pairs_bad() -> +List<Ok.BytePair>:
  [pair_2_9(), pair_1_9()]

def currentness_unspent_source() -> Ok.Currentness:
  Ok.Currentness{[5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], outpoint_a(), Ok.ReportedUnspent{}, "context-1", U64.U64{1, 0}, [13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13], Ok.SourceOrigin{scope_a()}, Nil{}, Some{U64.U64{2000, 0}}}

def currentness_unspent_local() -> Ok.Currentness:
  Ok.Currentness{[5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], outpoint_a(), Ok.ReportedUnspent{}, "context-1", U64.U64{1, 0}, [13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13], Ok.LocalOrigin{}, Nil{}, Some{U64.U64{2000, 0}}}

def currentness_unspent_noexpiry() -> Ok.Currentness:
  Ok.Currentness{[5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], outpoint_a(), Ok.ReportedUnspent{}, "context-1", U64.U64{1, 0}, [13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13], Ok.SourceOrigin{scope_a()}, Nil{}, None{}}

def currentness_spent_noev() -> Ok.Currentness:
  Ok.Currentness{[5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], outpoint_a(), Ok.Spent{}, "context-1", U64.U64{1, 0}, [13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13], Ok.SourceOrigin{scope_a()}, Nil{}, None{}}

def currentness_spent_ev() -> Ok.Currentness:
  Ok.Currentness{[5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], outpoint_a(), Ok.Spent{}, "context-1", U64.U64{1, 0}, [13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13], Ok.SourceOrigin{scope_a()}, [[14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14]], None{}}

def dkey_a() -> Ok.DedupKey:
  Ok.DedupKey{partition_a(), scope_a(), "obs-1"}

def dkey_a2() -> Ok.DedupKey:
  Ok.DedupKey{partition_a(), scope_a(), "obs-1"}

def dkey_b() -> Ok.DedupKey:
  Ok.DedupKey{partition_a(), scope_a(), "obs-2"}

def output_obs2() -> Ok.Observation:
  Ok.Observation{"obs-1", scope_a(), Ok.OutputKind{}, Ok.OutputPayload{Ok.Evidence{[68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68, 68], 8, [9]}, None{}}}

def output_obs3() -> Ok.Observation:
  Ok.Observation{"obs-1", scope_a(), Ok.OutputKind{}, Ok.OutputPayload{evidence_a(), None{}}}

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


def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def ok_result_tag(e: Ok.OutputKnowledgeError) -> String:
  match e:
    case Ok.BadScope{}:
      "BadScope"
    case Ok.OutOfOrder{}:
      "OutOfOrder"
    case Ok.StaleGeneration{}:
      "StaleGeneration"
    case Ok.NoPendingSnapshot{}:
      "NoPendingSnapshot"
    case Ok.WrongKind{}:
      "WrongKind"
    case Ok.MissingDependency{}:
      "MissingDependency"

def run_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def run_unit_res(r: Result<&2, &2, Ok.OutputKnowledgeError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      ok_result_tag(e)

def run_validate_res(r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.SourceBatch>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      ok_result_tag(e)

def run_apply_outcome(+o: Ok.ApplyOutcome) -> String:
  match o:
    case Ok.Applied{}:
      "applied"
    case Ok.StaleReplay{}:
      "stale-replay"

def u64_eqx(+a: U64.U64, +b: U64.U64) -> Bool:
  Ok.u64_eq(a, b)

def revision_check.go(+received: U64.U64, +accepted: U64.U64, +want_r: U64.U64, +want_a: U64.U64) -> Bool:
  u64_eqx(received, want_r) && u64_eqx(accepted, want_a)

def revision_check(+rev: Ok.StoreRevision, +want_r: U64.U64, +want_a: U64.U64) -> Bool:
  match rev:
    case Ok.StoreRevision{received, accepted}:
      revision_check.go(received, accepted, want_r, want_a)

def entries_present.pick(+same: Bool, +present: Bool, +rest: Bool) -> Bool:
  match same:
    case True{}:
      present
    case False{}:
      rest

def entries_present(+entries: +List<Ok.MembershipEntry>, +outpoint: Ok.Outpoint) -> Bool:
  match entries:
    case Nil{}:
      False{}
    case +h <> t:
      match h:
        case Ok.MembershipEntry{h_outpoint, present, _, _, _}:
          entries_present.pick(Ok.outpoint_eq(h_outpoint, outpoint), present, entries_present(t, outpoint))

# --- flows (multi-step pinned transitions) ---

def membership_withdraw_flow.s3(+r2: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r2:
    case Done{res2}:
      match res2:
        case Ok.ApplyResult{st2, _}:
          run_bool(Ok.membership_present(st2, outpoint_a()))
    case Fail{_}:
      "withdraw-step-failed"

def membership_withdraw_flow.s2(+r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r:
    case Done{res}:
      match res:
        case Ok.ApplyResult{st, _}:
          membership_withdraw_flow.s3(Ok.apply_group(st, chain_bsv(), U64.U64{1, 0}, group_withdraw()))
    case Fail{_}:
      "withdraw-step-failed"

def membership_withdraw_flow() -> String:
  membership_withdraw_flow.s2(Ok.apply_group(source_state(), chain_bsv(), U64.U64{1, 0}, group_output()))

def membership_reentry_flow.s4(+r3: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r3:
    case Done{res3}:
      match res3:
        case Ok.ApplyResult{st3, _}:
          run_bool(Ok.membership_present(st3, outpoint_a()))
    case Fail{_}:
      "reentry-step-failed"

def membership_reentry_flow.s3(+r2: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r2:
    case Done{res2}:
      match res2:
        case Ok.ApplyResult{st2, _}:
          membership_reentry_flow.s4(Ok.apply_group(st2, chain_bsv(), U64.U64{1, 0}, group_reentry()))
    case Fail{_}:
      "reentry-step-failed"

def membership_reentry_flow.s2(+r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r:
    case Done{res}:
      match res:
        case Ok.ApplyResult{st, _}:
          membership_reentry_flow.s3(Ok.apply_group(st, chain_bsv(), U64.U64{1, 0}, group_withdraw()))
    case Fail{_}:
      "reentry-step-failed"

def membership_reentry_flow() -> String:
  membership_reentry_flow.s2(Ok.apply_group(source_state(), chain_bsv(), U64.U64{1, 0}, group_output()))

def stale_replay_flow.s3(+r2: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r2:
    case Done{res2}:
      match res2:
        case Ok.ApplyResult{_, outcome}:
          run_apply_outcome(outcome)
    case Fail{_}:
      "stale-step-failed"

def stale_replay_flow.s2(+r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r:
    case Done{res}:
      match res:
        case Ok.ApplyResult{st, _}:
          stale_replay_flow.s3(Ok.apply_group(st, chain_bsv(), U64.U64{1, 0}, group_output()))
    case Fail{_}:
      "stale-step-failed"

def stale_replay_flow() -> String:
  stale_replay_flow.s2(Ok.apply_group(source_state(), chain_bsv(), U64.U64{1, 0}, group_output()))

def generation_fence_flow.go(+r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r:
    case Fail{e}:
      ok_result_tag(e)
    case Done{_}:
      "unexpected-ok"

def generation_fence_flow() -> String:
  generation_fence_flow.go(Ok.apply_group(source_state(), chain_bsv(), U64.U64{0, 0}, group_output()))

def pending_fence_flow.s3(+r2: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r2:
    case Fail{e}:
      ok_result_tag(e)
    case Done{_}:
      "unexpected-ok"

def pending_fence_flow.s2(+r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.SourceState>) -> String:
  match r:
    case Done{st1}:
      pending_fence_flow.s3(Ok.apply_group(st1, chain_bsv(), U64.U64{1, 0}, group_output()))
    case Fail{_}:
      "stage-failed"

def pending_fence_flow() -> String:
  pending_fence_flow.s2(Ok.stage_snapshot(source_state(), U64.U64{2, 0}))

def snapshot_publish_flow.s7(+lo: U32, +hi: U32, +pending: Maybe<&2, Ok.PendingSnapshot>, +present: Bool) -> String:
  match pending:
    case None{}:
      run_bool(U32.is_eq(lo, 2) && U32.is_eq(hi, 0) && present)
    case Some{_}:
      "unexpected-pending"

def snapshot_publish_flow.s6(+generation: U64.U64, +pending: Maybe<&2, Ok.PendingSnapshot>, +present: Bool) -> String:
  match generation:
    case U64.U64{lo, hi}:
      snapshot_publish_flow.s7(lo, hi, pending, present)

def snapshot_publish_flow.s5(+st3: Ok.SourceState) -> String:
  match st3:
    case Ok.SourceState{generation, _, entries, pending}:
      snapshot_publish_flow.s6(generation, pending, entries_present(entries, outpoint_a()))

def snapshot_publish_flow.s4(+r3: Result<&2, &2, Ok.OutputKnowledgeError, Ok.SourceState>) -> String:
  match r3:
    case Done{st3}:
      snapshot_publish_flow.s5(st3)
    case Fail{_}:
      "publish-failed"

def snapshot_publish_flow.s3(+r2: Result<&2, &2, Ok.OutputKnowledgeError, Ok.ApplyResult>) -> String:
  match r2:
    case Done{res}:
      match res:
        case Ok.ApplyResult{st2, _}:
          snapshot_publish_flow.s4(Ok.publish_snapshot(st2))
    case Fail{_}:
      "apply-failed"

def snapshot_publish_flow.s2(+r: Result<&2, &2, Ok.OutputKnowledgeError, Ok.SourceState>) -> String:
  match r:
    case Done{st1}:
      snapshot_publish_flow.s3(Ok.apply_pending_group(st1, chain_bsv(), group_output()))
    case Fail{_}:
      "stage-failed"

def snapshot_publish_flow() -> String:
  snapshot_publish_flow.s2(Ok.stage_snapshot(source_state(), U64.U64{2, 0}))

def store_commit_flow.step(o: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o:
    case (Ok.Committed{rev}, _):
      run_bool(revision_check(rev, U64.U64{1, 0}, U64.U64{0, 0}))
    case _:
      "unexpected-outcome"

def store_commit_flow() -> String:
  store_commit_flow.step(Ok.commit_mutation(store_state_empty(), U64.U64{0, 0}, Ok.ReceiveKind{}, key_a(), body_a()))

def store_accept_flow.step(o: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o:
    case (Ok.Committed{rev}, _):
      run_bool(revision_check(rev, U64.U64{1, 0}, U64.U64{1, 0}))
    case _:
      "unexpected-outcome"

def store_accept_flow() -> String:
  store_accept_flow.step(Ok.commit_mutation(store_state_empty(), U64.U64{0, 0}, Ok.AcceptKind{}, key_a(), body_a()))

def store_replay_flow.step2.entries(+received: U64.U64, +accepted: U64.U64, +entries: +List<Ok.CommitRecord>, +rev: Ok.StoreRevision) -> String:
  match rev:
    case Ok.StoreRevision{received2, accepted2}:
      run_bool(u64_eqx(received, received2) && u64_eqx(accepted, accepted2) && Nat.is_eq(List.length(&2, Ok.CommitRecord, entries), 1n))

def store_replay_flow.step2(o2: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o2:
    case (Ok.Replayed{rev}, st2):
      match st2:
        case Ok.StoreState{received, accepted, entries}:
          store_replay_flow.step2.entries(received, accepted, entries, rev)
    case _:
      "unexpected-second"

def store_replay_flow.step(o1: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o1:
    case (Ok.Committed{_}, st):
      store_replay_flow.step2(Ok.commit_mutation(st, U64.U64{1, 0}, Ok.ReceiveKind{}, key_a(), body_a()))
    case _:
      "first-failed"

def store_replay_flow() -> String:
  store_replay_flow.step(Ok.commit_mutation(store_state_empty(), U64.U64{0, 0}, Ok.ReceiveKind{}, key_a(), body_a()))

def store_equivocation_flow.step2(o2: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o2:
    case (Ok.Equivocation{}, st2):
      match st2:
        case Ok.StoreState{received, _, entries}:
          run_bool(u64_eqx(received, U64.U64{1, 0}) && Nat.is_eq(List.length(&2, Ok.CommitRecord, entries), 1n))
    case _:
      "unexpected-second"

def store_equivocation_flow.step(o1: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o1:
    case (Ok.Committed{_}, st):
      store_equivocation_flow.step2(Ok.commit_mutation(st, U64.U64{1, 0}, Ok.ReceiveKind{}, key_a(), body_b()))
    case _:
      "first-failed"

def store_equivocation_flow() -> String:
  store_equivocation_flow.step(Ok.commit_mutation(store_state_empty(), U64.U64{0, 0}, Ok.ReceiveKind{}, key_a(), body_a()))

def store_conflict_flow.step(o: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o:
    case (Ok.Conflict{}, _):
      "conflict"
    case _:
      "unexpected-outcome"

def store_conflict_flow() -> String:
  store_conflict_flow.step(Ok.commit_mutation(store_state_empty(), U64.U64{7, 0}, Ok.ReceiveKind{}, key_a(), body_a()))

def store_overflow_flow.step(o: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o:
    case (Ok.Limited{}, _):
      "limited"
    case _:
      "unexpected-outcome"

def store_overflow_flow() -> String:
  store_overflow_flow.step(Ok.commit_mutation(store_state_max(), U64.U64{4294967295, 4294967295}, Ok.ReceiveKind{}, key_a(), body_a()))

def store_get_saved_flow.step2(+r: Ok.GetMutationOutcome) -> String:
  match r:
    case Ok.Saved{rev}:
      run_bool(revision_check(rev, U64.U64{1, 0}, U64.U64{0, 0}))
    case _:
      "unexpected-absent"

def store_get_saved_flow.step(o: (Ok.CommitOutcome & Ok.StoreState)) -> String:
  match o:
    case (Ok.Committed{_}, st):
      store_get_saved_flow.step2(Ok.get_mutation(st, key_a()))
    case _:
      "first-failed"

def store_get_saved_flow() -> String:
  store_get_saved_flow.step(Ok.commit_mutation(store_state_empty(), U64.U64{0, 0}, Ok.ReceiveKind{}, key_a(), body_a()))

def store_get_absent_flow.go(+r: Ok.GetMutationOutcome) -> String:
  match r:
    case Ok.Absent{}:
      "ok"
    case _:
      "unexpected-saved"

def store_get_absent_flow() -> String:
  store_get_absent_flow.go(Ok.get_mutation(store_state_empty(), key_b()))

def port_go(p: Ok.OutputKnowledgePort) -> String:
  match p:
    case Ok.Unavailable{}:
      "Unavailable"
    case Ok.Available{}:
      "Available"
def pick_verdicts(+cap: String) -> String:
  match cap:
    case "ok-validate-batch":
      run_validate_res(Ok.validate_batch(scope_a(), batch_ok()))
    case "bad-scope-provenance":
      run_validate_res(Ok.validate_batch(scope_a(), batch_bad_provenance()))
    case "bad-scope-coverage":
      run_validate_res(Ok.validate_batch(scope_a(), batch_bad_coverage()))
    case "bad-scope-observation":
      run_validate_res(Ok.validate_batch(scope_a(), batch_bad_observation()))
    case "finite-nonzero-sequence":
      run_validate_res(Ok.validate_batch(scope_a(), batch_finite_seq3()))
    case "groups-not-ascending":
      run_validate_res(Ok.validate_batch(scope_a(), batch_out_of_order()))
    case "dedup-identical":
      run_bool(Ok.is_equivocation(dkey_a(), output_obs(), dkey_a2(), output_obs3()))
    case "equivocation":
      run_bool(Ok.is_equivocation(dkey_a(), output_obs(), dkey_a2(), output_obs2()))
    case "distinct-key-not-equivocation":
      run_bool(Ok.is_equivocation(dkey_a(), output_obs(), dkey_b(), output_obs2()))
    case "membership-withdraw":
      membership_withdraw_flow()
    case "membership-reentry":
      membership_reentry_flow()
    case "stale-replay":
      stale_replay_flow()
    case "generation-fence":
      generation_fence_flow()
    case "pending-fence":
      pending_fence_flow()
    case "snapshot-publish":
      snapshot_publish_flow()
    case "store-commit-ok":
      store_commit_flow()
    case "store-commit-accept":
      store_accept_flow()
    case "store-replay":
      store_replay_flow()
    case "store-equivocation":
      store_equivocation_flow()
    case "store-conflict":
      store_conflict_flow()
    case "store-overflow":
      store_overflow_flow()
    case "store-get-saved":
      store_get_saved_flow()
    case "store-get-absent":
      store_get_absent_flow()
    case "projector-sorted":
      run_bool(Ok.pairs_sorted(pairs_ok()))
    case "projector-not-sorted":
      run_bool(Ok.pairs_sorted(pairs_bad()))
    case "expired-boundary":
      run_bool(Ok.expired(U64.U64{2000, 0}, U64.U64{2000, 0}))
    case "not-expired":
      run_bool(Ok.expired(U64.U64{1999, 0}, U64.U64{2000, 0}))
    case "unspent-requires-scope-expiry":
      run_bool(Ok.unspent_requires_source_scope(currentness_unspent_source()))
    case "local-unspent-rejected":
      run_bool(Ok.unspent_requires_source_scope(currentness_unspent_local()))
    case "unspent-without-expiry-rejected":
      run_bool(Ok.unspent_requires_source_scope(currentness_unspent_noexpiry()))
    case "spent-without-evidence-rejected":
      run_bool(Ok.spent_requires_evidence(currentness_spent_noev()))
    case "spent-with-evidence-ok":
      run_bool(Ok.spent_requires_evidence(currentness_spent_ev()))
    case "outpoint-eq-same":
      run_bool(Ok.outpoint_eq(outpoint_a(), outpoint_a2()))
    case "outpoint-eq-distinct-genesis":
      run_bool(Ok.outpoint_eq(outpoint_a(), outpoint_other_genesis()))
    case "se-needed-backend":
      run_unit_res(Ok.needed_backend_result())
    case "se-port-unavailable":
      port_go(Ok.storage_port_availability())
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
      IO.bind(Unit, Unit, IO.print("usage: subject_evidence_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: subject_evidence_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

