# Proposed LAWS.bend / PROOF.bend text for wave 6 Track F (bsv-av1e.34).
# INTEGRATOR-OWNED: do not compile this file directly. Aliases must match
# the existing LAWS.bend imports (BeefWireS = beef_wire, AtomicBeef =
# atomic_beef, GraphValidate = beef_validate). Recommended ledger rows
# (planning/LEGACY-LAW-SCOPE.md): ADDED the w6f_* laws below; CORRECTED
# bsv_plan_beef_atomic_missing_subject for the checked atomic_serialize
# result type. No law weakened or retired.
#
# Evidence tiers: closed {==} laws below are single-input evidence
# (AGENTS.md 3.5); the quantified laws are the proof obligations.
# Full-width genuine packages stay in compiled fixtures
# (conformance/core-wave-6/F/fixtures.jsonl), not in laws.

# ---------------------------------------------------------------------------
# Helper predicates to add beside the existing fixtures in
# pkgs/transactions/beef_wire.bend (fixtures section), so the laws below
# stay one-line {==} / quantified statements:
#
# def txidonly32_roundtrip_ok(+xs: +List<U32>) -> Bool:
#   txidonly32_roundtrip_ok.go(xs, serialize_v2(BeefV2{Nil{}, Con{TxidOnlyV2{xs}, Nil{}}}))
# def txidonly32_roundtrip_ok.go(+xs: +List<U32>, r: Result<&2, &2, BeefWireError, +List<U32>>) -> Bool:
#   match r:
#     case Fail{_}:
#       False{}
#     case Done{+bs}:
#       txidonly32_roundtrip_ok.done(deserialize_v2_checked(bs), xs)
# def txidonly32_roundtrip_ok.done(r: Result<&2, &2, BeefWireError, BeefV2>, +xs: +List<U32>) -> Bool:
#   match r:
#     case Fail{_}:
#       False{}
#     case Done{beef}:
#       match beef:
#         case BeefV2{Nil{}, Con{TxidOnlyV2{ys}, Nil{}}}:
#           list_eq(ys, xs, True{})
#         case _:
#           False{}
#
# and in pkgs/transactions/atomic_beef.bend (fixtures section):
#
# def ser_missing_subject.go(r: Result<&2, &2, AtomicError, +List<U32>>) -> Bool:
#   match r:
#     case Fail{_}:
#       False{}
#     case Done{+bs}:
#       ser_missing_subject.done(verify_atomic(bs, view_full(), Nil{}))
# def ser_missing_subject.done(r: Result<&2, &2, AtomicError, AtomicOk>) -> Bool:
#   match r:
#     case Fail{MissingSubject{}}:
#       True{}
#     case _:
#       False{}
# def ser_missing_subject_ok() -> Bool:
#   ser_missing_subject.go(atomic_serialize(txid_m(), v2_missing_subject()))
# ---------------------------------------------------------------------------

# CORRECTED (replaces LAWS.bend bsv_plan_beef_atomic_missing_subject, whose
# statement used the unchecked List-returning atomic_serialize):
# LAW: an absent subject in the BEEF rejects as MissingSubject{} through the
# checked Atomic serializer (BRC-95 error condition 1)
law bsv_plan_beef_atomic_missing_subject:
  {AtomicBeef.ser_missing_subject_ok() == True{} : Bool}

# --- F02: checked V2 serializer (BRC-96 format table, lines 58-61) ---------

# LAW: a typed txid-only record with 31 bytes rejects at serialize_v2 as
# Truncated{} before any bytes are returned (bypasses wire parsing)
law w6f_beef_ser_txidonly_31_truncated:
  {BeefWireS.serialize_v2(BeefWireS.BeefV2{Nil{}, Con{BeefWireS.TxidOnlyV2{BeefWireS.take_bytes(31n, BeefWireS.minimal_v2_txid_bytes())}, Nil{}}}) == Fail{BeefWireS.Truncated{}} : Result<&2, &2, BeefWireS.BeefWireError, +List<U32>>}

# LAW: a typed txid-only record with 33 bytes rejects at serialize_v2 as
# Trailing{} before any bytes are returned
law w6f_beef_ser_txidonly_33_trailing:
  {BeefWireS.serialize_v2(BeefWireS.BeefV2{Nil{}, Con{BeefWireS.TxidOnlyV2{List.append(&2, U32, BeefWireS.minimal_v2_txid_bytes(), [0])}, Nil{}}}) == Fail{BeefWireS.Trailing{}} : Result<&2, &2, BeefWireS.BeefWireError, +List<U32>>}

# LAW: a BumpAt index addressing no BUMP rejects at serialize_v2 as
# BadBumpIndex{} (existing v2_bad_index_beef fixture: idx 0 with no BUMPs)
law w6f_beef_ser_bad_bump_index:
  {BeefWireS.serialize_v2(BeefWireS.v2_bad_index_beef()) == Fail{BeefWireS.BadBumpIndex{}} : Result<&2, &2, BeefWireS.BeefWireError, +List<U32>>}

# LAW (quantified round-trip, bounded structural component): a txid-only
# singleton package round-trips through the checked V2 serializer and the
# checked V2 parser iff the carried txid is a well-formed 32-byte hash.
# Premise is carried by the RHS predicate, not assumed of the input.
law w6f_beef_ser_txidonly_roundtrip_iff:
  for +xs: +List<U32>
  {BeefWireS.txidonly32_roundtrip_ok(xs) == (Validated.exactly_32(xs) && Validated.bytes_ok(xs)) : Bool}

# LAW (quantified terminal-step preservation): the checked record fold
# never drops its terminal step on an empty remainder (Done stays a
# singleton result; Fail stays the failure).
law w6f_beef_ser_records_terminal_done:
  for +bs: +List<U32>
  {BeefWireS.serialize_v2_records.go(Nil{}, 0n, Nil{}, Done{bs}) == Done{Con{bs, Nil{}}} : Result<&2, &2, BeefWireS.BeefWireError, +List<+List<U32>>>}

law w6f_beef_ser_records_terminal_fail:
  for e: BeefWireS.BeefWireError
  {BeefWireS.serialize_v2_records.go(Nil{}, 0n, Nil{}, Fail{e}) == Fail{e} : Result<&2, &2, BeefWireS.BeefWireError, +List<+List<U32>>>}

# --- F03: Atomic subject width and trailing bytes (BRC-95 lines 31-37, 67-69)

# LAW: a typed Atomic subject shorter than 32 bytes rejects as Truncated{}
law w6f_beef_atomic_ser_subject_short:
  {AtomicBeef.atomic_serialize(AtomicBeef.take_bytes(31n, AtomicBeef.txid_m()), AtomicBeef.v2_agreement()) == Fail{AtomicBeef.Truncated{}} : Result<&2, &2, AtomicBeef.AtomicError, +List<U32>>}

# LAW: a typed Atomic subject longer than 32 bytes rejects as Trailing{}
law w6f_beef_atomic_ser_subject_long:
  {AtomicBeef.atomic_serialize(List.append(&2, U32, AtomicBeef.txid_m(), [0]), AtomicBeef.v2_agreement()) == Fail{AtomicBeef.Trailing{}} : Result<&2, &2, AtomicBeef.AtomicError, +List<U32>>}

# LAW: bytes after the inner BEEF stream reject as the Atomic-level
# Trailing{} arm (not Inner{}), making the arm reachable and exact
law w6f_beef_atomic_parse_trailing:
  {AtomicBeef.atomic_parse(List.append(&2, U32, AtomicBeef.atomic_serialize_done_bytes(), [0])) == Fail{AtomicBeef.Trailing{}} : Result<&2, &2, AtomicBeef.AtomicError, AtomicBeef.AtomicParts>}
# (atomic_serialize_done_bytes: integrator fixture helper returning the
# Done bytes of atomic_serialize(txid_m(), v2_agreement()); or restate
# over the ser_missing_subject.go unwrap pattern above.)

# --- F01/F05: CLI graph lane version dispatch is Bend-core behaviour ---
# No new LAWS.bend law proposed for cli/verify_core.bend (the verifier is
# exercised by the compiled CLI fixtures in
# conformance/core-wave-6/F/cli_fixtures.jsonl and the retained
# batch-v-main driver). The underlying graph prefix rule already carries
# bsv_plan_beef_graph_forward_reference; the F01 repair only dispatches
# V1 bytes to graph_verify_v1 (project_v1) instead of the V2 parser.
