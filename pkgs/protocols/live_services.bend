import Base
import ./common.bend as Common
import ./airgap.bend as AirGap
import ./messages_real.bend as Msg
import ./overlay_adverts.bend as Advert
import ./overlay_sessions.bend as Sessions
import ./overlay_sync.bend as Sync
import ./overlay_core.bend as Core
import ./private_remittance.bend as Remittance
import ../transactions/beef_wire.bend as Wire
import ../transactions/outpoint.bend as Prevout
import ../transactions/tx_bytes.bend as Tx
import ../transactions/validate.bend as Value
import ../merkle/spv.bend as Spv
import ../merkle/spv_package.bend as SpvPackage
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated

# ==============================================================================
# BRC-193 / BRC-199 / BRC-211 / BRC-257 live-services boundary
# (bsv-plan-cat-live-services)
# References: ReferenceRepos/BRCs/overlays/0193.md (Incremental Lookup and
#               Resumable Live Results)
#             ReferenceRepos/BRCs/overlays/0199.md (SHIP and SLAP Root-Host
#               Output Eviction Coordination)
#             ReferenceRepos/BRCs/overlays/0211.md (Signed On-Chain
#               Reachability Manifest)
#             ReferenceRepos/BRCs/overlays/0257.md (Proving Service for
#               Bitcoin Native Tokens and 1Sat Ordinals)
#
# WHAT THIS MODULE IS
#   * BRC-193 (Incremental Lookup and Resumable Live Results): the typed
#     boundary for the cursor/resume protocol — Open/Read/Close bodies, the
#     limits object (effective limits are the componentwise minimum, clamped
#     at the profile maxima 4 MiB / 1024 observations / 25000 ms, every limit
#     positive except waitMs), session and cursor identifiers (opaque,
#     nonempty, at most 1024 UTF-8 bytes), the 16–128 ASCII [A-Za-z0-9_-]
#     request ID rule, the Batch/Group records with their phase,
#     snapshotComplete, through/highWater relation (through <= highWater),
#     expiresAt <= replayUntil relation, and the checked arithmetic for
#     expiresAt = T + sessionSeconds and replayUntil = expiresAt +
#     replaySeconds. The live delivery loop itself, long-poll wakeups,
#     storage, reset-required machinery and the reconciliation projection are
#     NOT implemented here (host/store duties).
#   * BRC-199 (SHIP and SLAP Root-Host Output Eviction Coordination): the
#     typed EvictionRequest boundary — version 1, the BRC-193 request-ID
#     rule, requester/recipient identity keys, issuedAt < expiresAt <=
#     issuedAt + 86400 (checked duration), action in {suppress, restore}, 1–64
#     targets strictly sorted by (service, txid, outputIndex) with each
#     service in {ls_ship, ls_slap}, outpoint shape, per-target Hex32
#     advertisementDigest, the three tagged evidence kinds, and
#     `restores` present exactly for `restore` and absent for `suppress`.
#     The typed EvictionResult boundary — requestDigest/policyDigest Hex32,
#     outcomes carrying exactly {actionStatus pending/rejected/applied/no-op},
#     the rule that `decisionId` is present iff actionStatus == applied,
#     `affectedDecisionIds` as Hex32 list, strictly increasing blockers by
#     decisionId, and serving state {suppressed, eligible, unresolved}.
#   * BRC-211 (Signed On-Chain Reachability Manifest): the typed payload
#     boundary — v >= 1 integer, nonempty ASCII service id, seq/updated_at
#     integers within ±(2^53 - 1), one or more endpoints, each with one of
#     the six pinned kinds (bsv/onion/https/ip/ipfs/nostr, ranked) or
#     (verifier side) an unknown kind ranked 99, a nonempty locator and a
#     signed integer priority in the bounded range (modeled as
#     sign × magnitude with magnitude <= 2^53 - 1). Sorting of endpoints by
#     (priority asc, rank asc, url asc), the seq floor rule (seq >= min_seq
#     accepted, seq == min_seq accepted), the issuer-key build-pin rule as a
#     pure decision function (resolve_issuer_key), token split at the last
#     dot, candidate shape (ASCII printable), and the pinned marker script
#     hash as a law over the workspace's sha256. The wire verifier decodes
#     unpadded base64url and JSON, canonicalizes the whole payload, verifies
#     DER secp256k1, then projects endpoints, service and signed sequence.
#   * BRC-257 (Proving Service for Bitcoin Native Tokens and 1Sat Ordinals):
#     the typed lookup-request boundary (service in {ls_bnt_step,
#     ls_ipt_audit, ls_1sat_step}, a nonempty list of 32-byte txids), the
#     u8-length-prefixed ASCII proof-type context parser (`type length ‖
#     type ‖ proof`), the 1Sat claim codec (`txid ‖ count u16 LE ‖
#     vout u32 LE ‖ origin txid ‖ origin vout` links, ascending vout), and
#     the IPT audit answer shapes (fail/clean). The step-proof program,
#     BEEF parsing, and Groth16 verification are ports/GAP.
#
# WHAT THIS MODULE IS NOT
#   * Step lookup replies use checked BEEF and return transaction evidence.
#     Packet signatures, step-proof verification and chain selection have
#     separate boundaries.
#   * Not a JSON engine: no JSON is parsed; records are typed natively.
#     Magic digests are carried opaquely (never recomputed).
#   * Not a clock, not a store, not a network: expiry, retention, reset and
#     reconciliation evaluation are host duties.
# ==============================================================================

# ==============================================================================
# Shared helpers
# ==============================================================================

type LiveError is Data:
  BadVersion{}
  BadRequestId{}
  BadService{}
  BadQuery{}
  BadRuleDigest{}
  BadLimits{}
  BadSession{}
  BadCursor{}
  BadGroup{}
  BadPhase{}
  BadSequence{}
  BadExpires{}
  BadReplay{}
  BadHighWater{}
  BadOutpoint{}
  BadIdentity{}
  BadRecipient{}
  BadChain{}
  BadIssuedExpires{}
  BadLifetime{}
  BadAction{}
  BadTargets{}
  BadAdvertisementDigest{}
  BadEvidence{}
  BadRestores{}
  BadReason{}
  BadStatus{}
  BadReasonCode{}
  BadDecisionId{}
  BadRequestDigest{}
  BadPolicyDigest{}
  BadBlockers{}
  BadServingState{}
  BadEndpoints{}
  BadKind{}
  BadUrl{}
  BadPriority{}
  BadSequenceFloor{}
  BadTokenShape{}
  BadIssuerKey{}
  BadTxid{}
  BadAssetId{}
  BadClaim{}
  BadProofContext{}
  BadAuditAnswer{}
  BadBeef{}

type LiveOk is Data:
  LiveOk{}

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def code_in(+b: U32, +lo: U32, +hi: U32) -> Bool:
  U32.is_lt(U32.sub(b, lo), U32.sub(U32.add(hi, 1), lo))

def exactly_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target) && Nat.is_le(target, List.length(&2, U32, bs))

def list_nonempty(+bs: +List<U32>) -> Bool:
  match bs:
    case Nil{}:
      False{}
    case _:
      True{}

def list_len(+xs: +List<U32>) -> Nat:
  List.length(&2, U32, xs)

def list_len_str(+xs: +List<String>) -> Nat:
  List.length(&2, String, xs)

def list_len_keys(+xs: +List<+List<U32>>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_keys(t) + 1n : Nat)

def snoc(+xs: +List<U32>, +b: U32) -> +List<U32>:
  match xs:
    case Nil{}:
      Con{b, Nil{}}
    case +h <> +t:
      Con{h, snoc(t, b)}

def string_len_bytes.go(+s: String, +acc: Nat) -> Nat:
  match s:
    case SNil{}:
      acc
    case SCon{_, rest}:
      string_len_bytes.go(rest, (acc + 1n : Nat))

def string_len_bytes(+s: String) -> Nat:
  string_len_bytes.go(s, 0n)

def string_nonempty(+s: String) -> Bool:
  Nat.is_le(1n, string_len_bytes(s))

def string_rest_ascii(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 33, 126)
          string_rest_ascii(rest, andb(ok, pok))

def string_printable_nonempty(+s: String) -> Bool:
  andb(string_nonempty(s), string_rest_ascii(s, True{}))

def string_text_rest(+s: String, ok: Bool) -> Bool:
  # free text: space (32) through printable tilde (126); no controls, no DEL
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = code_in(x, 32, 126)
          string_text_rest(rest, andb(ok, pok))

def string_text_nonempty(+s: String) -> Bool:
  andb(string_nonempty(s), string_text_rest(s, True{}))

def at_most_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(List.length(&2, U32, bs), target)

def at_most_n_keys(+target: Nat, +bs: +List<+List<U32>>) -> Bool:
  Nat.is_le(list_len_keys(bs), target)

def at_least_n(+target: Nat, +bs: +List<U32>) -> Bool:
  Nat.is_le(target, List.length(&2, U32, bs))

def cmp_prefer(state: Cmp, c: Cmp) -> Cmp:
  match state:
    case EQ{}:
      c
    case r:
      r

def bytes_cmp.go(+a: +List<U32>, +b: +List<U32>, acc: Cmp) -> Cmp:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          acc
        case _:
          LT{}
    case +x <> xa:
      match b:
        case Nil{}:
          GT{}
        case +y <> xb:
          bytes_cmp.go(xa, xb, cmp_prefer(acc, U32.cmp(x, y)))

def bytes_cmp(+a: +List<U32>, +b: +List<U32>) -> Cmp:
  bytes_cmp.go(a, b, EQ{})

def cmp_is_lt_bool(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case _:
      False{}

def cmp_is_eq_bool(c: Cmp) -> Bool:
  match c:
    case EQ{}:
      True{}
    case _:
      False{}

def cmp_is_gt_bool(c: Cmp) -> Bool:
  match c:
    case GT{}:
      True{}
    case _:
      False{}

def cmp_not_lt(c: Cmp) -> Bool:
  match c:
    case LT{}:
      False{}
    case _:
      True{}

def cmp_not_gt(c: Cmp) -> Bool:
  match c:
    case GT{}:
      False{}
    case _:
      True{}

def byte_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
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
          byte_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  byte_eq.go(a, b, True{})

def u64_ge(x: U64.U64, y: U64.U64) -> Bool:
  cmp_not_lt(U64.cmp_u64(x, y))

def u64_gt(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_gt_bool(U64.cmp_u64(x, y))

def u64_eq(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_eq_bool(U64.cmp_u64(x, y))

def u64_lt(x: U64.U64, y: U64.U64) -> Bool:
  cmp_is_lt_bool(U64.cmp_u64(x, y))

def u64_le(x: U64.U64, y: U64.U64) -> Bool:
  cmp_not_gt(U64.cmp_u64(x, y))

def add_or_err_finish(r: Result<&2, &2, U64.AmountError, U64.U64>, tag: LiveError) -> Result<&2, &2, LiveError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{tag}
    case Done{v}:
      Done{v}

def add_or_err64(x: U64.U64, y: U64.U64, tag: LiveError) -> Result<&2, &2, LiveError, U64.U64>:
  add_or_err_finish(U64.add(x, y), tag)

def sub_or_err_finish(r: Result<&2, &2, U64.AmountError, U64.U64>, tag: LiveError) -> Result<&2, &2, LiveError, U64.U64>:
  match r:
    case Fail{_}:
      Fail{tag}
    case Done{v}:
      Done{v}

def sub_or_err64(x: U64.U64, y: U64.U64, tag: LiveError) -> Result<&2, &2, LiveError, U64.U64>:
  sub_or_err_finish(U64.sub(x, y), tag)

def exp_add_tag(+a: U64.U64, +b: U64.U64, tag: LiveError) -> Result<&2, &2, LiveError, U64.U64>:
  add_or_err64(a, b, tag)

def compressed_key_ok(+k: +List<U32>) -> Bool:
  match k:
    case Nil{}:
      False{}
    case +h <> _:
      andb(exactly_n(33n, k), or_bool(U32.is_eq(h, 2), U32.is_eq(h, 3)))

def hex32_ok(+bs: +List<U32>) -> Bool:
  exactly_n(32n, bs)

# ==============================================================================
# BRC-193 (Incremental Lookup and Resumable Live Results) — cursor/resume
# ==============================================================================

def u32_min_pick(c: Cmp, a: U32, b: U32) -> U32:
  match c:
    case LT{}:
      a
    case EQ{}:
      a
    case GT{}:
      b

def u32_min(+a: U32, +b: U32) -> U32:
  u32_min_pick(U32.cmp(a, b), a, b)

type LookupLimits is Data:
  LookupLimits{max_bytes: U32, max_observations: U32, wait_ms: U32}

def limits_positive_bool(+l: LookupLimits) -> Bool:
  # Every limit is positive except waitMs, which can be zero.
  match l:
    case LookupLimits{max_bytes, max_observations, _}:
      andb(U32.is_lt(0, max_bytes), U32.is_lt(0, max_observations))

def effective_limits(+a: LookupLimits, +b: LookupLimits) -> LookupLimits:
  # Effective limits are the componentwise minimum of the two.
  match a:
    case LookupLimits{a_mb, a_mo, a_w}:
      match b:
        case LookupLimits{b_mb, b_mo, b_w}:
          LookupLimits{u32_min(a_mb, b_mb), u32_min(a_mo, b_mo), u32_min(a_w, b_w)}

def clamp_profile(+l: LookupLimits) -> LookupLimits:
  # BRC-193 §2: the profile maxima are 4 MiB, 1024 observations, 25000 ms.
  effective_limits(l, LookupLimits{4194304, 1024, 25000})

def rule_digest_ok(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{bs}:
      hex32_ok(bs)

def request_id_charset(+s: String, ok: Bool) -> Bool:
  # requestId: 16–128 ASCII letters, digits, '_' or '-'. (The >= 128 bits of
  # entropy is not machine-checkable; short ids are rejected here.)
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          +pok = or_bool(or_bool(code_in(x, 65, 90), code_in(x, 97, 122)), or_bool(or_bool(code_in(x, 48, 57), U32.is_eq(x, 95)), U32.is_eq(x, 45)))
          request_id_charset(rest, andb(ok, pok))

def request_id_ok(+s: String) -> Bool:
  +n = string_len_bytes(s)
  andb(andb(Nat.is_le(16n, n), Nat.is_le(n, 128n)), request_id_charset(s, True{}))

def session_ok(+s: String) -> Bool:
  # Session/cursor identifiers are opaque, unguessable, at most 1024 bytes.
  andb(string_printable_nonempty(s), Nat.is_le(string_len_bytes(s), 1024n))

def cursor_ok(+s: String) -> Bool:
  session_ok(s)

type LookupOpen is Data:
  # `query` is `unknown` in the schema and is carried opaquely (a host digest
  # decides legality); nothing is invented over it.
  LookupOpen{version: U32, request_id: String, service: String, query: +List<U32>, required_rules_digest: Maybe<&2, +List<U32>>, limits: LookupLimits}

def lookup_open_pick(v_ok: Bool, id_ok: Bool, svc_ok: Bool, rd_ok: Bool, lim_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match id_ok:
        case False{}:
          Fail{BadRequestId{}}
        case True{}:
          match svc_ok:
            case False{}:
              Fail{BadService{}}
            case True{}:
              match rd_ok:
                case False{}:
                  Fail{BadRuleDigest{}}
                case True{}:
                  match lim_ok:
                    case False{}:
                      Fail{BadLimits{}}
                    case True{}:
                      Done{LiveOk{}}

def lookup_open_ok(+o: LookupOpen) -> Result<&2, &2, LiveError, LiveOk>:
  match o:
    case LookupOpen{version, request_id, service, _, required_rules_digest, limits}:
      +v_ok = U32.is_eq(version, 1)
      +id_ok = request_id_ok(request_id)
      +svc_ok = string_printable_nonempty(service)
      +rd_ok = rule_digest_ok(required_rules_digest)
      +lim_ok = limits_positive_bool(limits)
      lookup_open_pick(v_ok, id_ok, svc_ok, rd_ok, lim_ok)

type LookupRead is Data:
  LookupRead{version: U32, session: String, cursor: String, limits: LookupLimits}

def lookup_read_pick(v_ok: Bool, s_ok: Bool, c_ok: Bool, lim_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match s_ok:
        case False{}:
          Fail{BadSession{}}
        case True{}:
          match c_ok:
            case False{}:
              Fail{BadCursor{}}
            case True{}:
              match lim_ok:
                case False{}:
                  Fail{BadLimits{}}
                case True{}:
                  Done{LiveOk{}}

def lookup_read_ok(+r: LookupRead) -> Result<&2, &2, LiveError, LiveOk>:
  match r:
    case LookupRead{version, session, cursor, limits}:
      +v_ok = U32.is_eq(version, 1)
      +s_ok = session_ok(session)
      +c_ok = cursor_ok(cursor)
      +lim_ok = limits_positive_bool(limits)
      lookup_read_pick(v_ok, s_ok, c_ok, lim_ok)

type CloseBody is Data:
  CloseBody{version: U32, session: String}

def close_pick(v_ok: Bool, s_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match s_ok:
        case False{}:
          Fail{BadSession{}}
        case True{}:
          Done{LiveOk{}}

type LivePhase is Data:
  PhaseSnapshot{}
  PhaseLive{}

type GroupRecord is Data:
  # BRC-193 §2/§3: snapshot group sequence is W; live groups are delivered in
  # strictly increasing provider log order. Observations are BRC-192 objects;
  # they are carried opaquely here.
  GroupRecord{id: String, sequence: U64.U64, observations: +List<+List<U32>>}

type DeadlinePair is Data:
  DeadlinePair{expires_at: U64.U64, replay_until: U64.U64}

def group_id_ok(+s: String) -> Bool:
  andb(string_printable_nonempty(s), Nat.is_le(string_len_bytes(s), 1024n))

def group_ok_bool(+g: GroupRecord) -> Bool:
  match g:
    case GroupRecord{id, _, _}:
      group_id_ok(id)

def groups_each_ok(+xs: +List<GroupRecord>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(group_ok_bool(h), groups_each_ok(t))

def group_pick(ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match ok:
    case True{}:
      Done{LiveOk{}}
    case False{}:
      Fail{BadGroup{}}

def group_ok(+g: GroupRecord) -> Result<&2, &2, LiveError, LiveOk>:
  match g:
    case GroupRecord{id, _, _}:
      group_pick(group_id_ok(id))

def sequence_seen_ok(seen: Bool, +now: U64.U64, +prev: U64.U64) -> Bool:
  match seen:
    case False{}:
      True{}
    case True{}:
      u64_gt(now, prev)

def sequence_increases_go(+xs: +List<GroupRecord>, +acc: U64.U64, seen: Bool) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      match h:
        case GroupRecord{_, h_seq, _}:
          andb(sequence_seen_ok(seen, h_seq, acc), sequence_increases_go(t, h_seq, True{}))

def sequence_increases(+xs: +List<GroupRecord>) -> Bool:
  sequence_increases_go(xs, U64.U64{0, 0}, False{})

def scope_ok(+bs: +List<U32>) -> Bool:
  # The BRC-192 Scope representation is carried opaquely; a zero-byte scope is
  # degenerate.
  list_nonempty(bs)

def high_water_ok(+through: U64.U64, +high_water: U64.U64) -> Bool:
  # BRC-193 §3/§8: Clients reject ... or through > highWater.
  u64_le(through, high_water)

def replay_deadline_ok(+expires_at: U64.U64, +replay_until: U64.U64) -> Bool:
  u64_le(expires_at, replay_until)

type BatchRecord is Data:
  # BRC-193 §2 `Batch`. `scope` is the BRC-192 Scope, carried opaquely.
  BatchRecord{version: U32, session: String, scope: +List<U32>, phase: LivePhase, groups: +List<GroupRecord>, cursor: String, snapshot_complete: Bool, through: U64.U64, high_water: U64.U64, expires_at: U64.U64, replay_until: U64.U64, limits: LookupLimits}

def batch_pick(v_ok: Bool, s_ok: Bool, sc_ok: Bool, g_ok: Bool, c_ok: Bool, hw_ok: Bool, rp_ok: Bool, lim_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match s_ok:
        case False{}:
          Fail{BadSession{}}
        case True{}:
          match sc_ok:
            case False{}:
              Fail{BadQuery{}}
            case True{}:
              match g_ok:
                case False{}:
                  Fail{BadGroup{}}
                case True{}:
                  match c_ok:
                    case False{}:
                      Fail{BadCursor{}}
                    case True{}:
                      match hw_ok:
                        case False{}:
                          Fail{BadHighWater{}}
                        case True{}:
                          match rp_ok:
                            case False{}:
                              Fail{BadReplay{}}
                            case True{}:
                              match lim_ok:
                                case False{}:
                                  Fail{BadLimits{}}
                                case True{}:
                                  Done{LiveOk{}}

def batch_ok(+b: BatchRecord) -> Result<&2, &2, LiveError, LiveOk>:
  # BRC-193 §2/§3/§8: through <= highWater, expiresAt <= replayUntil, fine limits,
  # session/cursor bounds, groups well-formed. Expiry evaluation is a clock duty.
  match b:
    case BatchRecord{version, session, scope, _, groups, cursor, _, through, high_water, expires_at, replay_until, limits}:
      +v_ok = U32.is_eq(version, 1)
      +s_ok = session_ok(session)
      +sc_ok = scope_ok(scope)
      +g_ok = groups_each_ok(groups)
      +c_ok = cursor_ok(cursor)
      +hw_ok = high_water_ok(through, high_water)
      +rp_ok = replay_deadline_ok(expires_at, replay_until)
      +lim_ok = limits_positive_bool(limits)
      batch_pick(v_ok, s_ok, sc_ok, g_ok, c_ok, hw_ok, rp_ok, lim_ok)

def batch_deadlines_r(+ev: U64.U64, r: Result<&2, &2, LiveError, U64.U64>) -> Result<&2, &2, LiveError, DeadlinePair>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{rv}:
      Done{DeadlinePair{ev, rv}}

def batch_deadlines_e(+e_res: Result<&2, &2, LiveError, U64.U64>, +replay_seconds: U64.U64) -> Result<&2, &2, LiveError, DeadlinePair>:
  match e_res:
    case Fail{e}:
      Fail{e}
    case Done{ev}:
      batch_deadlines_r(ev, exp_add_tag(ev, replay_seconds, BadReplay{}))

def batch_deadlines(+t: U64.U64, +session_seconds: U64.U64, +replay_seconds: U64.U64) -> Result<&2, &2, LiveError, DeadlinePair>:
  # expiresAt = T + sessionSeconds; replayUntil = expiresAt + replaySeconds,
  # checked arithmetic (BRC-193 §8). Deadline properties are frozen at open;
  # this only computes them.
  batch_deadlines_e(exp_add_tag(t, session_seconds, BadExpires{}), replay_seconds)

# ==============================================================================
# BRC-199 (SHIP and SLAP Root-Host Output Eviction Coordination)
# ==============================================================================

type Chain is Data:
  Chain{network: String, genesis_hash: +List<U32>}

type Outpoint is Data:
  Outpoint{network: String, genesis_hash: +List<U32>, txid: +List<U32>, output_index: U32}

def packet_text_ok.encoded(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match encoded:
    case Fail{_}: False{}
    case Done{+bytes}: list_nonempty(bytes) && Nat.is_le(list_len(bytes), 1024n)

def packet_text_ok(+network: String) -> Bool:
  # At most 1024 encoded bytes also implies at most 1024 code points.
  andb(Nat.is_le(string_len_bytes(network), 1024n),
    packet_text_ok.encoded(Common.utf8_encode(Sessions.json_codepoints(network))))

def chain_ok_bool(+c: Chain) -> Bool:
  match c:
    case Chain{network, genesis_hash}:
      andb(packet_text_ok(network), Common.hash32_ok(genesis_hash))

def outpoint_ok_bool(+o: Outpoint) -> Bool:
  match o:
    case Outpoint{network, genesis_hash, txid, _}:
      andb(packet_text_ok(network), andb(Common.hash32_ok(genesis_hash), Common.hash32_ok(txid)))

type EvictionAction is Data:
  ActSuppress{}
  ActRestore{}

# Decoded BRC-192 Evidence. Hashes are in display order and BEEF is raw bytes.
type AdvertisementEvidence is Data:
  AdvertisementEvidence{txid: +List<U32>, output_index: U32, beef: +List<U32>}

def advertisement_selects(+advertisement: AdvertisementEvidence, +outpoint: Outpoint) -> Bool:
  match advertisement outpoint:
    case AdvertisementEvidence{advertised, vout, +beef} Outpoint{_, _, txid, index}:
      andb(Common.bytes_eq(advertised, txid),
        andb(U32.is_eq(vout, index), andb(list_nonempty(beef), Common.bytes_ok(beef))))

type EvictionEvidence is Data:
  EvidenceSpent{txid: +List<U32>, beef: +List<U32>}
  EvidenceOwnerWithdrawal{advertisement: AdvertisementEvidence}
  EvidenceOperatorPolicy{policy: String, detail_digest: +List<U32>}

def evidence_ok_bool(+e: EvictionEvidence, +outpoint: Outpoint) -> Bool:
  match e:
    case EvidenceSpent{txid, beef}:
      andb(Common.hash32_ok(txid), andb(list_nonempty(beef), Common.bytes_ok(beef)))
    case EvidenceOwnerWithdrawal{advertisement}:
      advertisement_selects(advertisement, outpoint)
    case EvidenceOperatorPolicy{policy, detail_digest}:
      andb(packet_text_ok(policy), Common.hash32_ok(detail_digest))

def eviction_service_ok(+s: String) -> Bool:
  or_bool(String.eq(s, "ls_ship"), String.eq(s, "ls_slap"))

def svc_rank_pick(is_ship: Bool) -> U32:
  match is_ship:
    case True{}:
      0
    case False{}:
      1

def svc_rank(+s: String) -> U32:
  svc_rank_pick(String.eq(s, "ls_ship"))

type EvictionTarget is Data:
  # BRC-199 §2/§7: every target includes the exact original SHIP/SLAP output
  # as independently verifiable evidence, plus its Hex32 digest.
  EvictionTarget{service: String, outpoint: Outpoint, advertisement: AdvertisementEvidence, advertisement_digest: +List<U32>, evidence: EvictionEvidence, restores: Maybe<&2, +List<U32>>}

def record_txid_of(+o: Outpoint) -> +List<U32>:
  match o:
    case Outpoint{_, _, txid, _}:
      txid

def record_index_of(+o: Outpoint) -> U32:
  match o:
    case Outpoint{_, _, _, output_index}:
      output_index

def target_txid(+t: EvictionTarget) -> +List<U32>:
  match t:
    case EvictionTarget{_, outpoint, _, _, _, _}:
      record_txid_of(outpoint)

def target_index(+t: EvictionTarget) -> U32:
  match t:
    case EvictionTarget{_, outpoint, _, _, _, _}:
      record_index_of(outpoint)

def target_svc(+t: EvictionTarget) -> String:
  match t:
    case EvictionTarget{service, _, _, _, _, _}:
      service

def target_cmp_fold2(c2: Cmp, +a: EvictionTarget, +b: EvictionTarget) -> Cmp:
  match c2:
    case EQ{}:
      U32.cmp(target_index(a), target_index(b))
    case r:
      r

def target_cmp_fold1(c1: Cmp, +a: EvictionTarget, +b: EvictionTarget) -> Cmp:
  match c1:
    case EQ{}:
      target_cmp_fold2(bytes_cmp(target_txid(a), target_txid(b)), a, b)
    case r:
      r

def target_cmp(+a: EvictionTarget, +b: EvictionTarget) -> Cmp:
  target_cmp_fold1(U32.cmp(svc_rank(target_svc(a)), svc_rank(target_svc(b))), a, b)

def targets_sorted_strict(+xs: +List<EvictionTarget>) -> Bool:
  # Targets are unique and strictly increasing by (service, txid, outputIndex).
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      match t:
        case Nil{}:
          True{}
        case Con{+n, _}:
          andb(cmp_is_lt_bool(target_cmp(h, n)), targets_sorted_strict(t))

def target_ok_bool(+t: EvictionTarget) -> Bool:
  match t:
    case EvictionTarget{service, +outpoint, advertisement, advertisement_digest, evidence, _}:
      andb(eviction_service_ok(service), andb(outpoint_ok_bool(outpoint),
        andb(advertisement_selects(advertisement, outpoint), andb(Common.hash32_ok(advertisement_digest), evidence_ok_bool(evidence, outpoint)))))

def eviction_chain_matches(configured: Chain, outpoint: Outpoint) -> Bool:
  match configured outpoint:
    case Chain{network, genesis} Outpoint{target_network, target_genesis, _, _}:
      andb(String.eq(network, target_network), Common.bytes_eq(genesis, target_genesis))

def targets_each_ok(+xs: +List<EvictionTarget>, +chain: Chain) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Con{+h, t}:
      match h:
        case EvictionTarget{_, outpoint, _, _, _, _}:
          andb(eviction_chain_matches(chain, outpoint), andb(target_ok_bool(h), targets_each_ok(t, chain)))

def target_restores_match(+want: Bool, +r: Maybe<&2, +List<U32>>) -> Bool:
  match want:
    case True{}:
      match r:
        case Some{bs}:
          Common.hash32_ok(bs)
        case None{}:
          False{}
    case False{}:
      match r:
        case None{}:
          True{}
        case Some{_}:
          False{}

def target_restore_ok(+t: EvictionTarget, want_restore: Bool) -> Bool:
  match t:
    case EvictionTarget{_, _, _, _, _, restores}:
      target_restores_match(want_restore, restores)

def targets_restores_ok(+xs: +List<EvictionTarget>, +want_restore: Bool) -> Bool:
  # `restores` is present exactly for restore, absent otherwise — uniformly.
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(target_restore_ok(h, want_restore), targets_restores_ok(t, want_restore))

def list_len_targets(+xs: +List<EvictionTarget>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_targets(t) + 1n : Nat)

def targets_count_ok(+xs: +List<EvictionTarget>) -> Bool:
  andb(Nat.is_le(1n, list_len_targets(xs)), Nat.is_le(list_len_targets(xs), 64n))

def eviction_duration_fits(r: Result<&2, &2, U64.AmountError, U64.U64>, maximum: U64.U64) -> Bool:
  match r:
    case Fail{_}: False{}
    case Done{duration}: u64_le(duration, maximum)

type EvictionRequest is Data:
  EvictionRequest{version: U32, request_id: String, requester: +List<U32>, recipient: +List<U32>, chain: Chain, issued_at: U64.U64, expires_at: U64.U64, action: EvictionAction, targets: +List<EvictionTarget>, reason: String}

def action_is_restore(+a: EvictionAction) -> Bool:
  match a:
    case ActRestore{}:
      True{}
    case ActSuppress{}:
      False{}

def eviction_request_pick(v_ok: Bool, id_ok: Bool, req_ok: Bool, rec_ok: Bool, c_ok: Bool, t_ok: Bool, l_ok: Bool, tg_ok: Bool, order_ok: Bool, ev_ok: Bool, rst_ok: Bool, rsn_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match id_ok:
        case False{}:
          Fail{BadRequestId{}}
        case True{}:
          match req_ok:
            case False{}:
              Fail{BadIdentity{}}
            case True{}:
              match rec_ok:
                case False{}:
                  Fail{BadRecipient{}}
                case True{}:
                  match c_ok:
                    case False{}:
                      Fail{BadChain{}}
                    case True{}:
                      match t_ok:
                        case False{}:
                          Fail{BadIssuedExpires{}}
                        case True{}:
                          match l_ok:
                            case False{}:
                              Fail{BadLifetime{}}
                            case True{}:
                              match tg_ok:
                                case False{}:
                                  Fail{BadTargets{}}
                                case True{}:
                                  match order_ok:
                                    case False{}:
                                      Fail{BadTargets{}}
                                    case True{}:
                                      match ev_ok:
                                        case False{}:
                                          Fail{BadTargets{}}
                                        case True{}:
                                          match rst_ok:
                                            case False{}:
                                              Fail{BadRestores{}}
                                            case True{}:
                                              match rsn_ok:
                                                case False{}:
                                                  Fail{BadReason{}}
                                                case True{}:
                                                  Done{LiveOk{}}

def eviction_request_ok(+r: EvictionRequest) -> Result<&2, &2, LiveError, LiveOk>:
  match r:
    case EvictionRequest{version, request_id, requester, recipient, +chain, issued_at, expires_at, action, targets, reason}:
      +v_ok = U32.is_eq(version, 1)
      +id_ok = request_id_ok(request_id)
      +req_ok = compressed_key_ok(requester)
      +rec_ok = compressed_key_ok(recipient)
      +c_ok = chain_ok_bool(chain)
      +t_ok = u64_lt(issued_at, expires_at)
      +l_ok = eviction_duration_fits(U64.sub(expires_at, issued_at), U64.U64{86400, 0})
      +tg_ok = targets_count_ok(targets)
      +order_ok = targets_sorted_strict(targets)
      +ev_ok = targets_each_ok(targets, chain)
      +rst_ok = targets_restores_ok(targets, action_is_restore(action))
      +rsn_ok = packet_text_ok(reason)
      eviction_request_pick(v_ok, id_ok, req_ok, rec_ok, c_ok, t_ok, l_ok, tg_ok, order_ok, ev_ok, rst_ok, rsn_ok)

type EvictionStatus is Data:
  StPending{}
  StRejected{}
  StApplied{}
  StNoOp{}

type ServingState is Data:
  ServingSuppressed{}
  ServingEligible{}
  ServingUnresolved{}

type EvictionBlocker is Data:
  EvictionBlocker{decision_id: +List<U32>, policy_digest: +List<U32>}

type EvictionServing is Data:
  EvictionServing{state: ServingState, revision: U64.U64, blockers: +List<EvictionBlocker>}

type EvictionOutcome is Data:
  EvictionOutcome{service: String, outpoint: Outpoint, action_status: EvictionStatus, reason_code: String, decision_id: Maybe<&2, +List<U32>>, affected_decision_ids: +List<+List<U32>>, revision: U64.U64, serving: EvictionServing}

type EvictionResult is Data:
  EvictionResult{version: U32, request_digest: +List<U32>, root: +List<U32>, policy_digest: +List<U32>, issued_at: U64.U64, outcomes: +List<EvictionOutcome>}

def none_bytes(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      True{}
    case Some{_}:
      False{}

def some_hex32(+m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case None{}:
      False{}
    case Some{bs}:
      hex32_ok(bs)

def outcome_decision_binding(+status: EvictionStatus, +decision_id: Maybe<&2, +List<U32>>) -> Bool:
  # decisionId is present exactly when actionStatus=applied.
  match status:
    case StApplied{}:
      some_hex32(decision_id)
    case StPending{}:
      none_bytes(decision_id)
    case StRejected{}:
      none_bytes(decision_id)
    case StNoOp{}:
      none_bytes(decision_id)

def hex32_list_each(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(hex32_ok(h), hex32_list_each(t))

def hex32_list_nonempty(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def case_list_empty(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case _:
      False{}

def outcome_affected_binding(+status: EvictionStatus, +affected: +List<+List<U32>>) -> Bool:
  # pending/rejected: empty affectedDecisionIds; applied: nonempty; no-op: any.
  match status:
    case StApplied{}:
      andb(hex32_list_nonempty(affected), hex32_list_each(affected))
    case StPending{}:
      case_list_empty(affected)
    case StRejected{}:
      case_list_empty(affected)
    case StNoOp{}:
      hex32_list_each(affected)

def blocker_ok_bool(+b: EvictionBlocker) -> Bool:
  match b:
    case EvictionBlocker{decision_id, policy_digest}:
      andb(hex32_ok(decision_id), hex32_ok(policy_digest))

def blockers_each_ok(+xs: +List<EvictionBlocker>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(blocker_ok_bool(h), blockers_each_ok(t))

def blocker_cmp_decision(+a: EvictionBlocker, +b: EvictionBlocker) -> Cmp:
  match a:
    case EvictionBlocker{a_id, _}:
      match b:
        case EvictionBlocker{b_id, _}:
          bytes_cmp(a_id, b_id)

def blockers_sorted_strict(+xs: +List<EvictionBlocker>) -> Bool:
  # Blockers are sorted by decisionId.
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      match t:
        case Nil{}:
          True{}
        case Con{+n, _}:
          andb(cmp_is_lt_bool(blocker_cmp_decision(h, n)), blockers_sorted_strict(t))

def serving_ok_bool(+s: EvictionServing) -> Bool:
  match s:
    case EvictionServing{_, _, blockers}:
      andb(blockers_each_ok(blockers), blockers_sorted_strict(blockers))

def outcome_ok_bool(+o: EvictionOutcome) -> Bool:
  match o:
    case EvictionOutcome{service, outpoint, action_status, reason_code, decision_id, affected_decision_ids, _, serving}:
      +s_ok = eviction_service_ok(service)
      +o_ok = outpoint_ok_bool(outpoint)
      +r_ok = string_text_nonempty(reason_code)
      +d_ok = outcome_decision_binding(action_status, decision_id)
      +a_ok = outcome_affected_binding(action_status, affected_decision_ids)
      +v_ok = serving_ok_bool(serving)
      andb(andb(andb(s_ok, o_ok), andb(r_ok, d_ok)), andb(a_ok, v_ok))

def outcomes_each_ok(+xs: +List<EvictionOutcome>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(outcome_ok_bool(h), outcomes_each_ok(t))

def list_len_outcomes(+xs: +List<EvictionOutcome>) -> Nat:
  match xs:
    case Nil{}:
      0n
    case _ <> +t:
      (list_len_outcomes(t) + 1n : Nat)

def outcomes_count_ok(+xs: +List<EvictionOutcome>) -> Bool:
  andb(Nat.is_le(1n, list_len_outcomes(xs)), Nat.is_le(list_len_outcomes(xs), 64n))

def eviction_result_pick(v_ok: Bool, rd_ok: Bool, root_ok: Bool, pd_ok: Bool, out_ok: Bool, cnt_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match rd_ok:
        case False{}:
          Fail{BadRequestDigest{}}
        case True{}:
          match root_ok:
            case False{}:
              Fail{BadIdentity{}}
            case True{}:
              match pd_ok:
                case False{}:
                  Fail{BadPolicyDigest{}}
                case True{}:
                  match out_ok:
                    case False{}:
                      Fail{BadStatus{}}
                    case True{}:
                      match cnt_ok:
                        case False{}:
                          Fail{BadTargets{}}
                        case True{}:
                          Done{LiveOk{}}

def eviction_result_ok(+r: EvictionResult) -> Result<&2, &2, LiveError, LiveOk>:
  match r:
    case EvictionResult{version, request_digest, root, policy_digest, _, outcomes}:
      +v_ok = U32.is_eq(version, 1)
      +rd_ok = hex32_ok(request_digest)
      +root_ok = compressed_key_ok(root)
      +pd_ok = hex32_ok(policy_digest)
      +out_ok = outcomes_each_ok(outcomes)
      +cnt_ok = outcomes_count_ok(outcomes)
      eviction_result_pick(v_ok, rd_ok, root_ok, pd_ok, out_ok, cnt_ok)

# ==============================================================================
# BRC-211 (Signed On-Chain Reachability Manifest)
# ==============================================================================

def two_pow_53_minus_1_lo() -> U32:
  4294967295

def two_pow_53_minus_1_hi() -> U32:
  2097151

type Priority is Data:
  # BRC-211 §2 `priority`: an integer, negative included; the only bound the
  # text gives is ±(2^53 - 1) (compatibility note 1). Modeled as
  # sign × magnitude, magnitude <= 2^53 - 1.
  Priority{magnitude: U64.U64, negative: Bool}

def priority_ok(+p: Priority) -> Bool:
  match p:
    case Priority{magnitude, _}:
      u64_le(magnitude, U64.U64{two_pow_53_minus_1_lo(), two_pow_53_minus_1_hi()})

def cmp_reversed(c: Cmp) -> Cmp:
  match c:
    case LT{}:
      GT{}
    case GT{}:
      LT{}
    case EQ{}:
      EQ{}

def cmp_priority_parts(a_neg: Bool, a_mag: U64.U64, b_neg: Bool, b_mag: U64.U64) -> Cmp:
  match a_neg:
    case True{}:
      match b_neg:
        case True{}:
          cmp_reversed(U64.cmp_u64(a_mag, b_mag))
        case False{}:
          LT{}
    case False{}:
      match b_neg:
        case True{}:
          GT{}
        case False{}:
          U64.cmp_u64(a_mag, b_mag)

def cmp_priority(+a: Priority, +b: Priority) -> Cmp:
  match a:
    case Priority{a_mag, a_neg}:
      match b:
        case Priority{b_mag, b_neg}:
          cmp_priority_parts(a_neg, a_mag, b_neg, b_mag)

type ReachabilityEndpoint is Data:
  ReachabilityEndpoint{kind: String, url: String, priority: Priority}

type ReachabilityPayload is Data:
  # `v` here is any integer >= 1 when verifying (higher versions MAY be
  # additive); a conforming signer writes 1. `seq`/`updated_at` are
  # non-negative U64 in this record used for signer input. The wire verifier
  # projects its signed values from the authenticated JSON representation.
  ReachabilityPayload{v: U32, service: String, seq: U64.U64, updated_at: U64.U64, endpoints: +List<ReachabilityEndpoint>}

def kind_printable_ok(+s: String) -> Bool:
  string_printable_nonempty(s)

def kind_is_bsv(+s: String) -> Bool:
  String.eq(s, "bsv")

def kind_is_onion(+s: String) -> Bool:
  String.eq(s, "onion")

def kind_is_https(+s: String) -> Bool:
  String.eq(s, "https")

def kind_is_ip(+s: String) -> Bool:
  String.eq(s, "ip")

def kind_is_ipfs(+s: String) -> Bool:
  String.eq(s, "ipfs")

def kind_is_nostr(+s: String) -> Bool:
  String.eq(s, "nostr")

def kind_is_known_tree(+s: String) -> Bool:
  or_bool(kind_is_bsv(s), or_bool(kind_is_onion(s), or_bool(kind_is_https(s), or_bool(kind_is_ip(s), or_bool(kind_is_ipfs(s), kind_is_nostr(s))))))

def kind_known_ok(+s: String) -> Bool:
  # Signer side: the closed six (BRC-211 §3).
  kind_is_known_tree(s)

def rank_pick1(+a: Bool) -> U32:
  match a:
    case True{}:
      5
    case False{}:
      99

def rank_pick2(+a: Bool, +b: Bool) -> U32:
  match a:
    case True{}:
      4
    case False{}:
      rank_pick1(b)

def rank_pick3(+a: Bool, +b: Bool, +c: Bool) -> U32:
  match a:
    case True{}:
      3
    case False{}:
      rank_pick2(b, c)

def rank_pick4(+a: Bool, +b: Bool, +c: Bool, +d: Bool) -> U32:
  match a:
    case True{}:
      2
    case False{}:
      rank_pick3(b, c, d)

def rank_pick5(+a: Bool, +b: Bool, +c: Bool, +d: Bool, +e: Bool) -> U32:
  match a:
    case True{}:
      1
    case False{}:
      rank_pick4(b, c, d, e)

def rank_pick6(+a: Bool, +b: Bool, +c: Bool, +d: Bool, +e: Bool, +f: Bool) -> U32:
  match a:
    case True{}:
      0
    case False{}:
      rank_pick5(b, c, d, e, f)

def rank_of_kind(+s: String) -> U32:
  # BRC-211 §3/§10: the six pinned kinds rank 0–5; an unknown kind ranks 99.
  rank_pick6(kind_is_bsv(s), kind_is_onion(s), kind_is_https(s), kind_is_ip(s), kind_is_ipfs(s), kind_is_nostr(s))

def code_of(c: Char) -> U32:
  match c:
    case Chr{x}:
      x

def cmp_chars_codes(c1: Char, c2: Char, state: Cmp) -> Cmp:
  cmp_prefer(state, U32.cmp(code_of(c1), code_of(c2)))

def finish_lt(state: Cmp) -> Cmp:
  match state:
    case EQ{}:
      LT{}
    case r:
      r

def finish_gt(state: Cmp) -> Cmp:
  match state:
    case EQ{}:
      GT{}
    case r:
      r

def string_cmp.go(+a: String, +b: String, +state: Cmp) -> Cmp:
  match a b:
    case SNil{} SNil{}:
      state
    case SNil{} _:
      finish_lt(state)
    case _ SNil{}:
      finish_gt(state)
    case SCon{c1, rest1} SCon{c2, rest2}:
      string_cmp.go(rest1, rest2, cmp_chars_codes(c1, c2, state))

def string_cmp(+a: String, +b: String) -> Cmp:
  string_cmp.go(a, b, EQ{})

def endpoint_cmp_fold2(c2: Cmp, +a_url: String, +b_url: String) -> Cmp:
  match c2:
    case EQ{}:
      string_cmp(a_url, b_url)
    case r:
      r

def endpoint_cmp_fold(c1: Cmp, +a_kind: String, +a_url: String, +b_kind: String, +b_url: String) -> Cmp:
  match c1:
    case EQ{}:
      endpoint_cmp_fold2(U32.cmp(rank_of_kind(a_kind), rank_of_kind(b_kind)), a_url, b_url)
    case r:
      r

def endpoint_cmp(+a: ReachabilityEndpoint, +b: ReachabilityEndpoint) -> Cmp:
  match a:
    case ReachabilityEndpoint{a_kind, a_url, a_prio}:
      match b:
        case ReachabilityEndpoint{b_kind, b_url, b_prio}:
          endpoint_cmp_fold(cmp_priority(a_prio, b_prio), a_kind, a_url, b_kind, b_url)

def insert_joined(is_gt: Bool, +x: ReachabilityEndpoint, +h: ReachabilityEndpoint, +rest_with_x: +List<ReachabilityEndpoint>, +t: +List<ReachabilityEndpoint>) -> +List<ReachabilityEndpoint>:
  match is_gt:
    case True{}:
      Con{h, rest_with_x}
    case False{}:
      Con{x, Con{h, t}}

def insert_endpoint(+x: ReachabilityEndpoint, +xs: +List<ReachabilityEndpoint>) -> +List<ReachabilityEndpoint>:
  match xs:
    case Nil{}:
      Con{x, Nil{}}
    case Con{+h, +t}:
      insert_joined(cmp_is_gt_bool(endpoint_cmp(x, h)), x, h, insert_endpoint(x, t), t)

def endpoints_ordered(+xs: +List<ReachabilityEndpoint>) -> +List<ReachabilityEndpoint>:
  # BRC-211 §10: sort by (priority ascending, rank ascending, url ascending);
  # the listed sorts are stable, so ties keep their emit order.
  match xs:
    case Nil{}:
      Nil{}
    case Con{+h, +t}:
      insert_endpoint(h, endpoints_ordered(t))

def endpoint_kind_check(+s: String, +signer: Bool) -> Bool:
  match signer:
    case True{}:
      kind_known_ok(s)
    case False{}:
      kind_printable_ok(s)

def endpoint_pick(u_ok: Bool, p_ok: Bool, k_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match u_ok:
    case False{}:
      Fail{BadUrl{}}
    case True{}:
      match p_ok:
        case False{}:
          Fail{BadPriority{}}
        case True{}:
          match k_ok:
            case False{}:
              Fail{BadKind{}}
            case True{}:
              Done{LiveOk{}}

def endpoint_combine(r: Result<&2, &2, LiveError, LiveOk>, next: Result<&2, &2, LiveError, LiveOk>) -> Result<&2, &2, LiveError, LiveOk>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      next

def endpoint_ok(+e: ReachabilityEndpoint, +signer: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match e:
    case ReachabilityEndpoint{kind, url, priority}:
      endpoint_pick(string_printable_nonempty(url), priority_ok(priority), endpoint_kind_check(kind, signer))

def endpoints_each_ok(+xs: +List<ReachabilityEndpoint>, +signer: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match xs:
    case Nil{}:
      Done{LiveOk{}}
    case Con{+h, +t}:
      endpoint_combine(endpoint_ok(h, signer), endpoints_each_ok(t, signer))

def reachability_payload_pick(v_ok: Bool, svc_ok: Bool, ep_ok: Bool, endpoints_res: Result<&2, &2, LiveError, LiveOk>) -> Result<&2, &2, LiveError, LiveOk>:
  match v_ok:
    case False{}:
      Fail{BadVersion{}}
    case True{}:
      match svc_ok:
        case False{}:
          Fail{BadService{}}
        case True{}:
          match ep_ok:
            case False{}:
              Fail{BadEndpoints{}}
            case True{}:
              match endpoints_res:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  Done{LiveOk{}}

def list_nonempty_endpoints(+xs: +List<ReachabilityEndpoint>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def endpoints_count_ok(+xs: +List<ReachabilityEndpoint>) -> Bool:
  list_nonempty_endpoints(xs)

def payload_version_check(v: U32, +signer: Bool) -> Bool:
  match signer:
    case True{}:
      U32.is_eq(v, 1)
    case False{}:
      U32.is_lt(0, v)

def payload_pick_common(+p: ReachabilityPayload, +signer: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match p:
    case ReachabilityPayload{v, service, _, _, endpoints}:
      +v_ok = payload_version_check(v, signer)
      +svc_ok = string_printable_nonempty(service)
      +ep_ok = endpoints_count_ok(endpoints)
      +endpoints_res = endpoints_each_ok(endpoints, signer)
      reachability_payload_pick(v_ok, svc_ok, ep_ok, endpoints_res)

def payload_signer_ok(+p: ReachabilityPayload) -> Result<&2, &2, LiveError, LiveOk>:
  # BRC-211 §2 signer rules: v == 1, six known kinds, ASCII service id.
  payload_pick_common(p, True{})

def payload_verifier_ok(+p: ReachabilityPayload) -> Result<&2, &2, LiveError, LiveOk>:
  # BRC-211 §7 verifier rules: v >= 1 (higher versions MAY be additive),
  # unknown kinds rank 99 (accepted), members otherwise read as-is.
  payload_pick_common(p, False{})

def floor_ge(+seq: U64.U64, +min_seq: U64.U64) -> Bool:
  # BRC-211 §8: A seq equal to the floor is accepted (restarted client can
  # read the current manifest); a floor only rises.
  u64_ge(seq, min_seq)

# --- issuer key build-pin decision rule (BRC-211 §11) --------------------------

def string_rev_go(+s: String, +acc: String) -> String:
  match s:
    case SNil{}:
      acc
    case SCon{c, rest}:
      string_rev_go(rest, SCon{c, acc})

def string_rev(+s: String) -> String:
  string_rev_go(s, SNil{})

def skip_ws(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{32}, rest}:
      skip_ws(rest)
    case SCon{Chr{9}, rest}:
      skip_ws(rest)
    case SCon{Chr{10}, rest}:
      skip_ws(rest)
    case SCon{Chr{13}, rest}:
      skip_ws(rest)
    case SCon{c, rest}:
      SCon{c, rest}

def trim_back(+s: String) -> String:
  string_rev(skip_ws(string_rev(s)))

def trim_ascii(+s: String) -> String:
  skip_ws(trim_back(s))

def lower_pick(+is_upper: Bool, +x: U32) -> U32:
  match is_upper:
    case True{}:
      (x + 32 : U32)
    case False{}:
      x

def lower_code(+x: U32) -> U32:
  lower_pick(U32.is_lt(U32.sub(x, 65), 26), x)

def ci_lower_eq(+a: U32, +b: U32) -> Bool:
  U32.is_eq(lower_code(a), lower_code(b))

def ci_char_eq_pick(+eq: Bool, +a: U32, +b: U32) -> Bool:
  match eq:
    case True{}:
      True{}
    case False{}:
      ci_lower_eq(a, b)

def ci_char_eq(+a: U32, +b: U32) -> Bool:
  ci_char_eq_pick(U32.is_eq(a, b), a, b)

def hex_ci_eq(+a: String, +b: String) -> Bool:
  match a b:
    case SNil{} SNil{}:
      True{}
    case SCon{ca, ra} SCon{cb, rb}:
      andb(ci_char_eq(code_of(ca), code_of(cb)), hex_ci_eq(ra, rb))
    case _ _:
      False{}

type IssuerKeyResolution is Data:
  IssuerKeyResolution{key: String, conflict: Bool}

def resolve_no_pin(dev_build: Bool, +s: String) -> IssuerKeyResolution:
  match dev_build:
    case True{}:
      IssuerKeyResolution{s, False{}}
    case False{}:
      IssuerKeyResolution{SNil{}, False{}}

def resolve_pin_s_eq(+s_eq: Bool, +p: String, +s: String) -> IssuerKeyResolution:
  match s_eq:
    case True{}:
      IssuerKeyResolution{p, False{}}
    case False{}:
      IssuerKeyResolution{SNil{}, True{}}

def resolve_pin_present(+s_ne: Bool, +s_eq: Bool, +p: String, +s: String) -> IssuerKeyResolution:
  match s_ne:
    case False{}:
      IssuerKeyResolution{p, False{}}
    case True{}:
      resolve_pin_s_eq(s_eq, p, s)

def resolve_decide(+p_ne: Bool, +s_eq: Bool, +s_ne: Bool, +p: String, +s: String, dev_build: Bool) -> IssuerKeyResolution:
  match p_ne:
    case True{}:
      resolve_pin_present(s_ne, s_eq, p, s)
    case False{}:
      resolve_no_pin(dev_build, s)

def resolve_issuer_key(+pinned: String, +stored: String, dev_build: Bool) -> IssuerKeyResolution:
  # BRC-211 §11 rule: with a build pin, the pin is authoritative and a stored
  # mismatch is a refusal (conflict); without one, a development build honours
  # the stored value and a production build is inert.
  +p = trim_ascii(pinned)
  +s = trim_ascii(stored)
  resolve_decide(string_nonempty(p), hex_ci_eq(s, p), string_nonempty(s), p, s, dev_build)

# --- token shape (BRC-211 §4) -------------------------------------------------

type TokenSplit is Data:
  TokenSplit{payload_part: String, signature_hex: String, has_dot: Bool}

def manifest_previous_separator(seen: Bool) -> String:
  match seen:
    case False{}: SNil{}
    case True{}: "."

def split_last_dot_go(+s: String, +head: String, +tail: String, +seen: Bool) -> TokenSplit:
  match s:
    case SNil{}:
      TokenSplit{head, tail, seen}
    case SCon{c, rest}:
      match c:
        case Chr{46}:
          split_last_dot_go(rest, head ++ manifest_previous_separator(seen) ++ tail, SNil{}, True{})
        case _:
          split_last_dot_go(rest, head, tail ++ SCon{c, SNil{}}, seen)

def token_split(+s: String) -> TokenSplit:
  split_last_dot_go(s, SNil{}, SNil{}, False{})

def is_hex_lower(+x: U32) -> Bool:
  or_bool(code_in(x, 48, 57), code_in(x, 97, 102))

def sig_hex_charset(+s: String, ok: Bool) -> Bool:
  match s:
    case SNil{}:
      ok
    case SCon{c, rest}:
      match c:
        case Chr{x}:
          sig_hex_charset(rest, andb(ok, is_hex_lower(x)))

def even_length(+n: Nat) -> Bool:
  Nat.is_le(Nat.mod(n, 2n), 0n)

def sig_hex_ok(+s: String) -> Bool:
  andb(string_nonempty(s), andb(even_length(string_len_bytes(s)), sig_hex_charset(s, True{})))

def token_shape_pick(+r: TokenSplit) -> Bool:
  match r:
    case TokenSplit{payload_part, signature_hex, has_dot}:
      andb(andb(has_dot, string_printable_nonempty(payload_part)), sig_hex_ok(signature_hex))

def token_shape_ok(+s: String) -> Bool:
  token_shape_pick(token_split(s))

def candidate_ok(+s: String) -> Bool:
  # A candidate that is not valid ASCII MUST be skipped (BRC-211 §9).
  string_printable_nonempty(s)

# --- ports --------------------------------------------------------------------

type LivePortAvailability is Data:
  LiveUnsupported{}
  LiveAvailable{}

def signature_verify_availability() -> LivePortAvailability:
  # Both decoded eviction requests and reachability tokens verify real signatures.
  LiveAvailable{}

def proof_verify_availability() -> LivePortAvailability:
  # BRC-252 §4 and BRC-257 §9 do not yet pin either SP1 verifying key.
  LiveUnsupported{}

def beef_verify_availability() -> LivePortAvailability:
  # BRC-257 proof-service reply transaction evidence uses BRC-24 SPV checks.
  LiveAvailable{}

# ==============================================================================
# BRC-257 (Proving Service for Bitcoin Native Tokens and 1Sat Ordinals)
# ==============================================================================

def proof_service_ok(+s: String) -> Bool:
  or_bool(String.eq(s, "ls_bnt_step"), or_bool(String.eq(s, "ls_ipt_audit"), String.eq(s, "ls_1sat_step")))

def list_nonempty_keys(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _:
      True{}

def txids_each_ok(+xs: +List<+List<U32>>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case +h <> +t:
      andb(Common.hash32_ok(h), txids_each_ok(t))

def txids_ok(+xs: +List<+List<U32>>) -> Bool:
  andb(list_nonempty_keys(xs), txids_each_ok(xs))

type ProofLookupRequest is Data:
  # BRC-257 §4: the lookup query is `{ "txids": [...] }` for ls_bnt_step /
  # ls_1sat_step. The service MAY cap the list; no count bound is invented.
  ProofLookupRequest{service: String, txids: +List<+List<U32>>}

def proof_request_pick(svc_ok: Bool, txids_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match svc_ok:
    case False{}:
      Fail{BadService{}}
    case True{}:
      match txids_ok:
        case False{}:
          Fail{BadTxid{}}
        case True{}:
          Done{LiveOk{}}

def lookup_request_ok(+r: ProofLookupRequest) -> Result<&2, &2, LiveError, LiveOk>:
  match r:
    case ProofLookupRequest{service, txids}:
      proof_request_pick(String.eq(service, "ls_bnt_step") || String.eq(service, "ls_1sat_step"), txids_ok(txids))

type IptAuditRequest is Data:
  # BRC-257 §8: the audit lookup query is `{ "asset": "<asset id>" }` for
  # ls_ipt_audit.
  IptAuditRequest{service: String, asset: String}

def audit_request_pick(svc_ok: Bool, a_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match svc_ok:
    case False{}:
      Fail{BadService{}}
    case True{}:
      match a_ok:
        case False{}:
          Fail{BadAssetId{}}
        case True{}:
          Done{LiveOk{}}

def audit_request_ok(+r: IptAuditRequest) -> Result<&2, &2, LiveError, LiveOk>:
  match r:
    case IptAuditRequest{service, asset}:
      audit_request_pick(String.eq(service, "ls_ipt_audit"), string_printable_nonempty(asset))

type AuditAnswer is Data:
  # BRC-257 §8: the entry's context is exactly `fail` or `clean`.
  AuditAnswer{context: String, beef: +List<U32>}

def audit_context_ok(+s: String) -> Bool:
  or_bool(String.eq(s, "fail"), String.eq(s, "clean"))

def audit_answer_pick(ctx_ok: Bool, beef_ok: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match ctx_ok:
    case False{}:
      Fail{BadAuditAnswer{}}
    case True{}:
      match beef_ok:
        case False{}:
          Fail{BadBeef{}}
        case True{}:
          Done{LiveOk{}}

def audit_answer_ok(+a: AuditAnswer) -> Result<&2, &2, LiveError, LiveOk>:
  match a:
    case AuditAnswer{context, beef}:
      audit_answer_pick(audit_context_ok(context), list_nonempty(beef))

def read_u16_le(+bs: +List<U32>) -> U32:
  match bs:
    case Con{b0, Con{b1, _}}:
      (b0 + b1 * 256 : U32)
    case _:
      0

def read_u32_le(+bs: +List<U32>) -> U32:
  match bs:
    case Con{b0, Con{b1, Con{b2, Con{b3, _}}}}:
      (b0 + b1 * 256 + b2 * 65536 + b3 * 16777216 : U32)
    case _:
      0

def bytes_printable(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> +t:
      bytes_printable(t, andb(ok, code_in(h, 33, 126)))

def string_from_bytes(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +h <> +t:
      SCon{Chr{h}, string_from_bytes(t)}

type ProofAnswer is Data:
  # BRC-257 §4: an entry with a proof is Proven; an entry with empty context
  # is Admitted (not yet proven); absence of the entry is Absent (caller
  # distinguishes it from an empty answer at the output-list level).
  ProofAnswerAdmitted{}
  ProofAnswerProven{type_name: String, proof: +List<U32>}

def proof_context_ok(+tn: Nat, +type_bytes: +List<U32>, +proof: +List<U32>) -> Bool:
  +len_ok = Nat.is_le(list_len(type_bytes), tn) && Nat.is_le(tn, list_len(type_bytes))
  len_ok && list_nonempty(type_bytes) && bytes_printable(type_bytes, True{}) && list_nonempty(proof) && Common.bytes_ok(proof)

def proof_context_verdict(ok: Bool, +type_s: String, +proof: +List<U32>) -> Result<&2, &2, LiveError, ProofAnswer>:
  match ok:
    case True{}:
      Done{ProofAnswerProven{type_s, proof}}
    case False{}:
      Fail{BadProofContext{}}

def take_local(+n: Nat, +bs: +List<&2, U32>) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      match bs:
        case Nil{}:
          Nil{}
        case +h <> +t:
          Con{h, take_local(p, t)}

def drop_local(+n: Nat, +bs: +List<&2, U32>) -> +List<&2, U32>:
  match n:
    case 0n:
      bs
    case 1n+p:
      match bs:
        case Nil{}:
          Nil{}
        case +h <> +t:
          drop_local(p, t)

def copy_list(+bs: +List<&2, U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      Nil{}
    case +h <> +t:
      Con{h, copy_list(t)}

def proof_context_typed(+tn: Nat, +bs: +List<U32>) -> Result<&2, &2, LiveError, ProofAnswer>:
  +type_bytes = take_local(tn, bs)
  +proof = copy_list(drop_local(tn, bs))
  proof_context_verdict(proof_context_ok(tn, type_bytes, proof), string_from_bytes(type_bytes), proof)

def proof_answer.length(ok: Bool, len: U32, rest: +List<U32>) -> Result<&2, &2, LiveError, ProofAnswer>:
  match ok:
    case False{}: Fail{BadProofContext{}}
    case True{}: proof_context_typed(U32.to_nat(len), rest)

def proof_answer(+bs: +List<U32>) -> Result<&2, &2, LiveError, ProofAnswer>:
  # The output-list entry's `context` is `type length (u8) ‖ type (ASCII) ‖
  # proof`. An empty context is the Admitted answer and is not an error.
  match bs:
    case Nil{}:
      Done{ProofAnswerAdmitted{}}
    case Con{+n, rest}:
      proof_answer.length(U32.is_le(n, 255), n, rest)

def bnt_claim_total_ok(+total: Nat, +count: Nat) -> Bool:
  +want = Nat.add(34n, Nat.mul(40n, count))
  andb(Nat.is_le(want, total), Nat.is_le(total, want))

def link_order_ok(+prev: Maybe<&2, U32>, +vout: U32) -> Bool:
  # Links are in strictly ascending vout order.
  match prev:
    case None{}:
      True{}
    case Some{pv}:
      U32.is_lt(pv, vout)

def prev_select(+ok: Bool, +vout: U32, +prev: Maybe<&2, U32>) -> Maybe<&2, U32>:
  match ok:
    case True{}:
      Some{vout}
    case False{}:
      prev

def claim_links_end(failed: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match failed:
    case True{}:
      Fail{BadClaim{}}
    case False{}:
      Done{LiveOk{}}

def parse_claim_links(+bs: +List<U32>, +remaining: Nat, +done: Nat, +prev_vout: Maybe<&2, U32>, +failed: Bool) -> Result<&2, &2, LiveError, LiveOk>:
  match remaining:
    case 0n:
      claim_links_end(failed)
    case 1n+p:
      +off = Nat.add(34n, Nat.mul(40n, done))
      +link_bs = take_local(40n, drop_local(off, bs))
      +vout = read_u32_le(link_bs)
      +ok = link_order_ok(prev_vout, vout)
      parse_claim_links(bs, p, (done + 1n : Nat), prev_select(ok, vout, prev_vout), or_bool(failed, notb(ok)))

def bnt_claim_body_ok(ok: Bool, +bs: +List<U32>, +count: Nat) -> Result<&2, &2, LiveError, LiveOk>:
  match ok:
    case False{}:
      Fail{BadClaim{}}
    case True{}:
      parse_claim_links(bs, count, 0n, None{}, False{})

def bnt_claim_head_ok(ok: Bool, +bs: +List<U32>, +total: Nat) -> Result<&2, &2, LiveError, LiveOk>:
  match ok:
    case False{}:
      Fail{BadClaim{}}
    case True{}:
      +count = U32.to_nat(read_u16_le(drop_local(32n, bs)))
      bnt_claim_body_ok(bnt_claim_total_ok(total, count), bs, count)

def bnt_claim_ok(+bs: +List<U32>) -> Result<&2, &2, LiveError, LiveOk>:
  # BRC-257 §9: `txid (32 bytes, internal order) ‖ count (u16 LE) ‖ link*`
  # where each link is `vout (u32 LE) ‖ origin txid (32 bytes, internal
  # order) ‖ origin vout (u32 LE)`, links in ascending vout order, one per
  # 1-satoshi output. Count must match exactly; no trailing bytes.
  match bs:
    case Nil{}:
      Fail{BadClaim{}}
    case _:
      +total = list_len(bs)
      +min34 = Nat.is_le(34n, total)
      bnt_claim_head_ok(min34, bs, total)

def close_body_ok(+c: CloseBody) -> Result<&2, &2, LiveError, LiveOk>:
  match c:
    case CloseBody{version, session}:
      +v_ok = U32.is_eq(version, 1)
      +s_ok = session_ok(session)
      close_pick(v_ok, s_ok)




# BRC-257 §4. Transaction evidence and step-proof bytes have distinct
# status. Callers cannot use StepProofBytes as verified origin evidence.
type StepContext is Data:
  StepPending{}
  StepProofBytes{type_name: String, proof: +List<U32>}

type StepLookupEntry is Data:
  StepLookupEntry{output: Core.VerifiedLookupOutput, step: StepContext}

type StepLookupError is Data:
  StepLookupRequestInvalid{error: LiveError}
  StepLookupPackageInvalid{error: Core.LookupVerificationError}
  StepLookupUnexpectedTxid{}
  StepLookupDuplicateTxid{}
  StepLookupContextInvalid{error: LiveError}
  StepLookupWrongProofType{}

def step_lookup_context.bytes(ctx: Maybe<&2, +List<U32>>) -> +List<U32>:
  match ctx:
    case None{}: Nil{}
    case Some{bytes}: bytes

def step_lookup_type(+service: String, +name: String) -> Bool:
  (String.eq(service, "ls_bnt_step") && String.eq(name, "bnt-step-1")) ||
  (String.eq(service, "ls_1sat_step") && String.eq(name, "1sat-step-1"))

def step_lookup_proof_type(matches: Bool, framed: Bool, name: String, proof: +List<U32>) -> Result<&2, &2, StepLookupError, StepContext>:
  match matches framed:
    case False{} _: Fail{StepLookupWrongProofType{}}
    case True{} False{}: Fail{StepLookupContextInvalid{BadProofContext{}}}
    case True{} True{}: Done{StepProofBytes{name, proof}}

def step_lookup_proof_framed(+proof: +List<U32>) -> Bool:
  +size = U32.to_nat(read_u16_le(proof))
  Nat.is_le(32n, size) && Nat.is_le(Nat.add(size, 3n), list_len(proof))

def step_lookup_context(parsed: Result<&2, &2, LiveError, ProofAnswer>, service: String) -> Result<&2, &2, StepLookupError, StepContext>:
  match parsed:
    case Fail{error}: Fail{StepLookupContextInvalid{error}}
    case Done{ProofAnswerAdmitted{}}: Done{StepPending{}}
    case Done{ProofAnswerProven{+name, +proof}}:
      step_lookup_proof_type(step_lookup_type(service, name), step_lookup_proof_framed(proof), name, proof)

def step_lookup_txid_in(+hash: +List<U32>, +known: +List<+List<U32>>) -> Bool:
  match known:
    case Nil{}: False{}
    case head <> rest: Common.bytes_eq(hash, head) || step_lookup_txid_in(hash, rest)

def step_lookup_entry.bound(requested: Bool, seen: Bool, context: Maybe<&2, +List<U32>>, service: String) -> Result<&2, &2, StepLookupError, StepContext>:
  match requested seen:
    case False{} _: Fail{StepLookupUnexpectedTxid{}}
    case True{} True{}: Fail{StepLookupDuplicateTxid{}}
    case True{} False{}: step_lookup_context(proof_answer(step_lookup_context.bytes(context)), service)

def step_lookup_entry(+output: Core.VerifiedLookupOutput, requested: +List<+List<U32>>, seen: +List<+List<U32>>, service: String) -> Result<&2, &2, StepLookupError, StepContext>:
  match output:
    case Core.VerifiedLookupOutput{+txid, _, _, context}:
      +display = Bytes.reverse(txid)
      step_lookup_entry.bound(step_lookup_txid_in(display, requested), step_lookup_txid_in(txid, seen), context, service)

def step_lookup_entry.txid(output: Core.VerifiedLookupOutput) -> +List<U32>:
  match output:
    case Core.VerifiedLookupOutput{txid, _, _, _}: txid

def step_lookup_entries(outputs: +List<Core.VerifiedLookupOutput>, +requested: +List<+List<U32>>, +seen: +List<+List<U32>>, +service: String) -> Result<&2, &2, StepLookupError, +List<StepLookupEntry>>:
  match outputs:
    case Nil{}: Done{Nil{}}
    case +entry <> rest:
      do Result<&2, &2, StepLookupError, +List<StepLookupEntry>>:
        step : StepContext <- step_lookup_entry(entry, requested, seen, service)
        others : +List<StepLookupEntry> <- step_lookup_entries(rest, requested, step_lookup_entry.txid(entry) <> seen, service)
        return StepLookupEntry{entry, step} <> others

def verify_step_lookup.outputs(outputs: Result<&2, &2, Core.LookupVerificationError, +List<Core.VerifiedLookupOutput>>, request: ProofLookupRequest) -> Result<&2, &2, StepLookupError, +List<StepLookupEntry>>:
  match outputs request:
    case Fail{error} _: Fail{StepLookupPackageInvalid{error}}
    case Done{entries} ProofLookupRequest{service, txids}: step_lookup_entries(entries, txids, Nil{}, service)

def verify_step_lookup.request(shape: Result<&2, &2, LiveError, LiveOk>, request: ProofLookupRequest, answer: Core.LookupAnswer, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, StepLookupError, +List<StepLookupEntry>>:
  match shape:
    case Fail{error}: Fail{StepLookupRequestInvalid{error}}
    case Done{_}: verify_step_lookup.outputs(Core.verify_lookup_answer(answer, view, policy), request)

# Request IDs are decoded display-order txids. Returned outpoints carry
# their internal transaction order. A compact answer can use Core's decoder.
def verify_step_lookup(+request: ProofLookupRequest, answer: Core.LookupAnswer, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, StepLookupError, +List<StepLookupEntry>>:
  verify_step_lookup.request(lookup_request_ok(request), request, answer, view, policy)

# BRC-199 §§2, 7. This verifies the spent evidence for one target. The
# caller supplies its configured chain, view and transaction policy.
type VerifiedEvictionSpend is Data:
  VerifiedEvictionSpend{spent: Outpoint, spending_txid: +List<U32>}

type EvictionSpendError is Data:
  EvictionSpendChainMismatch{}
  InvalidEvictionSpendTarget{}
  InvalidEvictionSpendTxid{}
  MissingEvictionSpentEvidence{}
  EvictionSpendPackageFailed{error: Core.LookupVerificationError}
  EvictionSpendingTransactionMissing{}
  EvictionTargetNotSpent{}

def eviction_input_matches(+inputs: +List<Tx.TxInBytes>, +txid: +List<U32>, +index: U32) -> Bool:
  match inputs:
    case Nil{}: False{}
    case Tx.TxInBytes{+prevout, _, _} <> rest:
      match prevout:
        case Prevout.Outpoint{parent, vout}:
          (notb(Value.prevout_is_coinbase(prevout)) && Common.bytes_eq(parent, txid) && U32.is_eq(vout, index)) ||
          eviction_input_matches(rest, txid, index)

def eviction_spend.exact(ok: Bool, spent: Outpoint, spender: +List<U32>) -> Result<&2, &2, EvictionSpendError, VerifiedEvictionSpend>:
  match ok:
    case True{}: Done{VerifiedEvictionSpend{spent, spender}}
    case False{}: Fail{EvictionTargetNotSpent{}}

def eviction_spend.transaction(found: Maybe<&2, Tx.TransactionBytes>, +spent: Outpoint, spender: +List<U32>) -> Result<&2, &2, EvictionSpendError, VerifiedEvictionSpend>:
  match found spent:
    case None{} _: Fail{EvictionSpendingTransactionMissing{}}
    case Some{Tx.TransactionBytes{_, inputs, _, _}} Outpoint{_, _, txid, index}:
      eviction_spend.exact(eviction_input_matches(inputs, Bytes.reverse(txid), index), spent, spender)

def eviction_spend.package(verified: Result<&2, &2, Core.LookupVerificationError, Core.LookupPackage>, +spender: +List<U32>, spent: Outpoint) -> Result<&2, &2, EvictionSpendError, VerifiedEvictionSpend>:
  match verified:
    case Fail{error}: Fail{EvictionSpendPackageFailed{error}}
    case Done{Core.LookupPackage{_, records}}:
      eviction_spend.transaction(Remittance.find_subject_tx(records, Bytes.reverse(spender)), spent, spender)

def eviction_spend.id(valid: Bool, spent: Outpoint, spender: +List<U32>, beef: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, EvictionSpendError, VerifiedEvictionSpend>:
  match valid:
    case False{}: Fail{InvalidEvictionSpendTxid{}}
    case True{}: eviction_spend.package(Core.lookup_package(beef, view, policy), spender, spent)

def eviction_spend.check(chain_matches: Bool, outpoint_ok: Bool, service_ok: Bool, digest_ok: Bool, +spent: Outpoint, evidence: EvictionEvidence, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, EvictionSpendError, VerifiedEvictionSpend>:
  match chain_matches outpoint_ok service_ok digest_ok evidence:
    case False{} _ _ _ _: Fail{EvictionSpendChainMismatch{}}
    case True{} False{} _ _ _: Fail{InvalidEvictionSpendTarget{}}
    case True{} True{} False{} _ _: Fail{InvalidEvictionSpendTarget{}}
    case True{} True{} True{} False{} _: Fail{InvalidEvictionSpendTarget{}}
    case True{} True{} True{} True{} EvidenceSpent{+spender, beef}:
      eviction_spend.id(Common.hash32_ok(spender), spent, spender, beef, view, policy)
    case True{} True{} True{} True{} _: Fail{MissingEvictionSpentEvidence{}}

# The BRC-192 txids are supplied in display order. This result establishes
# consumption only. Original advertisement, digest binding and request
# authority also have to validate before the root applies suppression.
def verify_eviction_spend(chain: Chain, target: EvictionTarget, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, EvictionSpendError, VerifiedEvictionSpend>:
  match target:
    case EvictionTarget{service, +spent, _, digest, evidence, _}:
      eviction_spend.check(eviction_chain_matches(chain, spent), outpoint_ok_bool(spent),
        eviction_service_ok(service), Common.hash32_ok(digest), spent, evidence, view, policy)

# BRC-192 section 1 and BRC-199 section 2. The closed digest schema has a
# fixed JCS key order. For string values, escape only JSON-required code points.
def packet_chain_json(chain: Chain) -> String:
  match chain:
    case Chain{network, genesis_hash}:
      "{\"genesisHash\":\"" ++ Sessions.hex_encode(genesis_hash) ++
      "\",\"network\":" ++ Sessions.packet_json_string(network) ++ "}"

def packet_outpoint_json(outpoint: Outpoint) -> String:
  match outpoint:
    case Outpoint{network, genesis_hash, txid, index}:
      "{\"chain\":" ++ packet_chain_json(Chain{network, genesis_hash}) ++
      ",\"outputIndex\":" ++ Sessions.size_decimal(U64.U64{index, 0}) ++
      ",\"txid\":\"" ++ Sessions.hex_encode(txid) ++ "\"}"

def root_advertisement_preimage(service: String, outpoint: Outpoint, locking_script: +List<U32>) -> String:
  "BRC-OUTPUT/1/root-advertisement" ++ SCon{Chr{0}, SNil{}} ++
  "{\"lockingScript\":\"" ++ Common.b64_encode(locking_script) ++
  "\",\"outpoint\":" ++ packet_outpoint_json(outpoint) ++
  ",\"service\":\"" ++ service ++ "\"}"

type VerifiedEvictionAdvertisement is Data:
  VerifiedEvictionAdvertisement{outpoint: Outpoint, output: Tx.TxOutBytes, announcement: Sync.AuthenticatedAnnouncement}

type EvictionAdvertisementError is Data:
  EvictionAdvertisementChainMismatch{}
  InvalidEvictionAdvertisementTarget{}
  EvictionAdvertisementSelectionMismatch{}
  EvictionAdvertisementPackageFailed{error: Core.LookupVerificationError}
  EvictionAdvertisementAtomicSubjectMismatch{}
  EvictionAdvertisementTransactionMissing{}
  EvictionAdvertisementOutputMissing{}
  EvictionAdvertisementDigestMismatch{}
  EvictionAdvertisementInvalidScript{error: Advert.DiscoveryError}
  EvictionAdvertisementOwnerMismatch{}
  EvictionAdvertisementTransactionMismatch{}

type EvictionAdvertisementTransaction is Data:
  EvictionAdvertisementTransaction{raw: +List<U32>, output: Tx.TxOutBytes}

def eviction_advertisement_output(found: Maybe<Tx.TxOutBytes>, tx: Tx.TransactionBytes) -> Result<&2, &2, EvictionAdvertisementError, EvictionAdvertisementTransaction>:
  match found:
    case None{}: Fail{EvictionAdvertisementOutputMissing{}}
    case Some{output}: Done{EvictionAdvertisementTransaction{Tx.serialize(tx), output}}

def eviction_advertisement_transaction(found: Maybe<&2, Tx.TransactionBytes>, index: U32) -> Result<&2, &2, EvictionAdvertisementError, EvictionAdvertisementTransaction>:
  match found:
    case None{}: Fail{EvictionAdvertisementTransactionMissing{}}
    case Some{+tx}:
      match tx:
        case Tx.TransactionBytes{_, _, outputs, _}:
          eviction_advertisement_output(Value.find_output_at(outputs, index, 0), tx)

def eviction_advertisement_package.selected(accepted: Bool, records: +List<Wire.BeefV2Record>, txid: +List<U32>, index: U32) -> Result<&2, &2, EvictionAdvertisementError, EvictionAdvertisementTransaction>:
  match accepted:
    case False{}: Fail{EvictionAdvertisementAtomicSubjectMismatch{}}
    case True{}: eviction_advertisement_transaction(Remittance.find_subject_tx(records, txid), index)

def eviction_advertisement_package(r: Result<&2, &2, Core.LookupVerificationError, Core.LookupPackage>, +wire: +List<U32>, +txid: +List<U32>, +index: U32) -> Result<&2, &2, EvictionAdvertisementError, EvictionAdvertisementTransaction>:
  match r:
    case Fail{error}: Fail{EvictionAdvertisementPackageFailed{error}}
    case Done{Core.LookupPackage{subject, +records}}:
      match wire:
        case Con{1, Con{1, Con{1, Con{1, _}}}}:
          eviction_advertisement_package.selected(Common.bytes_eq(subject, txid), records, txid, index)
        case _:
          eviction_advertisement_transaction(Remittance.find_subject_tx(records, txid), index)

def eviction_advertisement_read(selected: Bool, advert: AdvertisementEvidence, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, EvictionAdvertisementError, EvictionAdvertisementTransaction>:
  match selected advert:
    case False{} _: Fail{EvictionAdvertisementSelectionMismatch{}}
    case True{} AdvertisementEvidence{txid, index, +beef}:
      eviction_advertisement_package(Core.lookup_package(beef, view, policy), beef, Bytes.reverse(txid), index)

def eviction_advertisement_hash(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, digest: +List<U32>) -> Bool:
  match encoded:
    case Fail{_}: False{}
    case Done{preimage}: Common.bytes_eq(Hash.sha256(preimage), digest)

def eviction_advertisement_profile(ship: Bool) -> Advert.DiscoveryKind:
  match ship:
    case True{}: Advert.Ship{}
    case False{}: Advert.Slap{}

def eviction_advertisement_classify(r: Result<&2, &2, Advert.DiscoveryError, Sync.AuthenticatedAnnouncement>) -> Result<&2, &2, EvictionAdvertisementError, Sync.AuthenticatedAnnouncement>:
  match r:
    case Fail{error}: Fail{EvictionAdvertisementInvalidScript{error}}
    case Done{announcement}: Done{announcement}

def eviction_advertisement_verify(digest_matches: Bool, service: String, mode: Advert.DiscoveryVerification, local_http: Bool, output: Tx.TxOutBytes) -> Result<&2, &2, EvictionAdvertisementError, Sync.AuthenticatedAnnouncement>:
  match digest_matches:
    case False{}: Fail{EvictionAdvertisementDigestMismatch{}}
    case True{}:
      eviction_advertisement_classify(Sync.admit_discovery_output(
        eviction_advertisement_profile(String.eq(service, "ls_ship")), mode, local_http, output))

def eviction_advertisement_owner(expected: +List<U32>, announcement: Sync.AuthenticatedAnnouncement) -> Bool:
  match announcement:
    case Sync.AuthenticatedShip{Sync.ShipToken{identity, _, _}}: Common.bytes_eq(expected, identity)
    case Sync.AuthenticatedSlap{Sync.SlapToken{identity, _, _}}: Common.bytes_eq(expected, identity)

def eviction_advertisement_same.bytes(same: Bool) -> Result<&2, &2, EvictionAdvertisementError, Unit>:
  match same:
    case False{}: Fail{EvictionAdvertisementTransactionMismatch{}}
    case True{}: Done{Unit{}}

def eviction_advertisement_same(original: +List<U32>, r: Result<&2, &2, EvictionAdvertisementError, EvictionAdvertisementTransaction>) -> Result<&2, &2, EvictionAdvertisementError, Unit>:
  match r:
    case Fail{error}: Fail{error}
    case Done{EvictionAdvertisementTransaction{raw, _}}:
      eviction_advertisement_same.bytes(Common.bytes_eq(original, raw))

def eviction_advertisement_withdrawal.owner(owner_matches: Bool, +outpoint: Outpoint, +advert: AdvertisementEvidence, raw: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, EvictionAdvertisementError, Unit>:
  match owner_matches:
    case False{}: Fail{EvictionAdvertisementOwnerMismatch{}}
    case True{}:
      eviction_advertisement_same(raw, eviction_advertisement_read(advertisement_selects(advert, outpoint), advert, view, policy))

def eviction_advertisement_withdrawal(evidence: EvictionEvidence, requester: +List<U32>, announcement: Sync.AuthenticatedAnnouncement, outpoint: Outpoint, raw: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy) -> Result<&2, &2, EvictionAdvertisementError, Unit>:
  match evidence:
    case EvidenceOwnerWithdrawal{advert}:
      eviction_advertisement_withdrawal.owner(eviction_advertisement_owner(requester, announcement), outpoint, advert, raw, view, policy)
    case _: Done{Unit{}}

def eviction_advertisement_check(chain_matches: Bool, target_valid: Bool) -> Result<&2, &2, EvictionAdvertisementError, Unit>:
  match chain_matches target_valid:
    case False{} _: Fail{EvictionAdvertisementChainMismatch{}}
    case True{} False{}: Fail{InvalidEvictionAdvertisementTarget{}}
    case True{} True{}: Done{Unit{}}

def eviction_advertisement_accept(selected: EvictionAdvertisementTransaction, +service: String, +outpoint: Outpoint, digest: +List<U32>, evidence: EvictionEvidence, requester: +List<U32>, view: Spv.ChainView, policy: SpvPackage.PackagePolicy, mode: Advert.DiscoveryVerification, local_http: Bool) -> Result<&2, &2, EvictionAdvertisementError, VerifiedEvictionAdvertisement>:
  match selected:
    case EvictionAdvertisementTransaction{raw, +output}:
      match output:
        case Tx.TxOutBytes{_, locking_script}:
          +preimage = Common.utf8_encode(Sessions.json_codepoints(root_advertisement_preimage(service, outpoint, locking_script)))
          do Result<&2, &2, EvictionAdvertisementError, VerifiedEvictionAdvertisement>:
            +announcement : Sync.AuthenticatedAnnouncement <- eviction_advertisement_verify(eviction_advertisement_hash(preimage, digest), service, mode, local_http, output)
            _ : Unit <- eviction_advertisement_withdrawal(evidence, requester, announcement, outpoint, raw, view, policy)
            return VerifiedEvictionAdvertisement{outpoint, output, announcement}

# The chain, view, verification profile and URL policy are local configuration.
# Requester attribution is compared here; the enclosing packet must authenticate it.
def verify_eviction_advertisement(chain: Chain, requester: +List<U32>, target: EvictionTarget, +view: Spv.ChainView, +policy: SpvPackage.PackagePolicy, mode: Advert.DiscoveryVerification, local_http: Bool) -> Result<&2, &2, EvictionAdvertisementError, VerifiedEvictionAdvertisement>:
  match target:
    case EvictionTarget{+service, +outpoint, +advert, +digest, evidence, _}:
      do Result<&2, &2, EvictionAdvertisementError, VerifiedEvictionAdvertisement>:
        _ : Unit <- eviction_advertisement_check(eviction_chain_matches(chain, outpoint),
          andb(eviction_service_ok(service), andb(outpoint_ok_bool(outpoint), Common.hash32_ok(digest))))
        selected : EvictionAdvertisementTransaction <- eviction_advertisement_read(advertisement_selects(advert, outpoint), advert, view, policy)
        accepted : VerifiedEvictionAdvertisement <- eviction_advertisement_accept(selected, service, outpoint, digest, evidence, requester, view, policy, mode, local_http)
        return accepted

# BRC-192 section 1 and BRC-199 section 2. Derive the canonical body from
# the same typed request consumed by policy and evidence verification.
type EvictionRelayGrant is Data:
  EvictionRelayGrant{relay: +List<U32>, requester: +List<U32>}

type EvictionRequestContext is Data:
  EvictionRequestContext{chain: Chain, root: +List<U32>, caller: +List<U32>, relays: +List<EvictionRelayGrant>}

type AuthenticatedEvictionRequest is Data:
  AuthenticatedEvictionRequest{request: EvictionRequest, digest: +List<U32>, signed_wire: +List<U32>}

type EvictionPacketError is Data:
  InvalidEvictionRequest{error: LiveError}
  EvictionPacketChainMismatch{}
  EvictionPacketRecipientMismatch{}
  EvictionPacketCallerMismatch{}
  EvictionPacketSignerMismatch{}
  EvictionPacketVerifierNotAnyone{}
  EvictionPacketMalformed{}
  EvictionPacketResourceLimit{}
  EvictionPacketSignatureFailed{error: Msg.MsgError}

def same_eviction_chain(configured: Chain, requested: Chain) -> Bool:
  match configured requested:
    case Chain{cfg_network, cfg_genesis} Chain{network, genesis}:
      andb(String.eq(cfg_network, network), Common.bytes_eq(cfg_genesis, genesis))

def eviction_relay_allowed(+relays: +List<EvictionRelayGrant>, +caller: +List<U32>, +requester: +List<U32>) -> Bool:
  match relays:
    case Nil{}: False{}
    case EvictionRelayGrant{relay, author} <> rest:
      (Common.bytes_eq(relay, caller) && Common.bytes_eq(author, requester)) ||
        eviction_relay_allowed(rest, caller, requester)

def eviction_packet_roles(chain_matches: Bool, recipient_matches: Bool, caller_matches: Bool) -> Result<&2, &2, EvictionPacketError, Unit>:
  match chain_matches recipient_matches caller_matches:
    case False{} _ _: Fail{EvictionPacketChainMismatch{}}
    case True{} False{} _: Fail{EvictionPacketRecipientMismatch{}}
    case True{} True{} False{}: Fail{EvictionPacketCallerMismatch{}}
    case True{} True{} True{}: Done{Unit{}}

def eviction_packet_context(context: EvictionRequestContext, request: EvictionRequest) -> Result<&2, &2, EvictionPacketError, Unit>:
  match context request:
    case EvictionRequestContext{chain, +root, +caller, relays} EvictionRequest{_, _, +requester, recipient, want_chain, _, _, _, _, _}:
      eviction_packet_roles(same_eviction_chain(chain, want_chain),
        Common.bytes_eq(root, recipient) && Msg.valid_compressed(root),
        Common.bytes_eq(caller, requester) || (Msg.valid_compressed(caller) && eviction_relay_allowed(relays, caller, requester)))

def eviction_packet_shape(r: Result<&2, &2, LiveError, LiveOk>) -> Result<&2, &2, EvictionPacketError, Unit>:
  match r:
    case Fail{error}: Fail{InvalidEvictionRequest{error}}
    case Done{_}: Done{Unit{}}

def eviction_packet_signature_result(r: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> Result<&2, &2, EvictionPacketError, Unit>:
  match r:
    case Fail{error}: Fail{EvictionPacketSignatureFailed{error}}
    case Done{_}: Done{Unit{}}

def eviction_packet_signature_roles(signer_matches: Bool, is_public: Bool, preimage: +List<U32>, env: Msg.SignedEnvelope) -> Result<&2, &2, EvictionPacketError, Unit>:
  match signer_matches is_public:
    case False{} _: Fail{EvictionPacketSignerMismatch{}}
    case True{} False{}: Fail{EvictionPacketVerifierNotAnyone{}}
    case True{} True{}:
      eviction_packet_signature_result(Msg.verify_signed(preimage, env, Nil{}))

def eviction_packet_signature(r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, preimage: +List<U32>, requester: +List<U32>) -> Result<&2, &2, EvictionPacketError, Unit>:
  match r:
    case Fail{error}: Fail{EvictionPacketSignatureFailed{error}}
    case Done{+env}:
      match env:
        case Msg.SignedEnvelope{signer, verifier, _, _}:
          eviction_packet_signature_roles(Common.bytes_eq(signer, requester), Common.bytes_eq(verifier, [0]), preimage, env)

def eviction_wire_chain(chain: Sessions.Chain) -> Chain:
  match chain:
    case Sessions.Chain{network, genesis}: Chain{network, genesis}

def eviction_wire_outpoint(point: Sessions.Outpoint) -> Outpoint:
  match point:
    case Sessions.Outpoint{network, genesis, txid, index}: Outpoint{network, genesis, txid, index}

def eviction_wire_optional_digest(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Sessions.CapabilityError, Maybe<&2, +List<U32>>>:
  match value:
    case None{}: Done{None{}}
    case Some{Sessions.PacketString{text}}:
      do Result<&2, &2, Sessions.CapabilityError, Maybe<&2, +List<U32>>>:
        digest : +List<U32> <- Sessions.document_wire_hex_text(text)
        return Some{digest}
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_request_wire_action(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Sessions.CapabilityError, EvictionAction>:
  match value:
    case Some{Sessions.PacketString{"suppress"}}: Done{ActSuppress{}}
    case Some{Sessions.PacketString{"restore"}}: Done{ActRestore{}}
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_request_wire_advertisement(+fields: +List<Sessions.PacketMember>) -> Result<&2, &2, Sessions.CapabilityError, AdvertisementEvidence>:
  do Result<&2, &2, Sessions.CapabilityError, AdvertisementEvidence>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["txid", "outputIndex", "beef"]), Sessions.CapabilityJsonInvalid{})
    txid : +List<U32> <- Sessions.capability_hex(fields, "txid")
    index : U32 <- Sessions.capability_u32(Sessions.packet_json_member(fields, "outputIndex"))
    beef : +List<U32> <- Sessions.document_wire_base64(Sessions.packet_json_member(fields, "beef"))
    return AdvertisementEvidence{txid, index, beef}

def eviction_request_wire_evidence(kind: String, +fields: +List<Sessions.PacketMember>) -> Result<&2, &2, Sessions.CapabilityError, EvictionEvidence>:
  match kind:
    case "spent":
      do Result<&2, &2, Sessions.CapabilityError, EvictionEvidence>:
        _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["kind", "txid", "beef"]), Sessions.CapabilityJsonInvalid{})
        txid : +List<U32> <- Sessions.capability_hex(fields, "txid")
        beef : +List<U32> <- Sessions.document_wire_base64(Sessions.packet_json_member(fields, "beef"))
        return EvidenceSpent{txid, beef}
    case "owner-withdrawal":
      do Result<&2, &2, Sessions.CapabilityError, EvictionEvidence>:
        _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["kind", "advertisement"]), Sessions.CapabilityJsonInvalid{})
        advertisement_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "advertisement"))
        advertisement : AdvertisementEvidence <- eviction_request_wire_advertisement(advertisement_fields)
        return EvidenceOwnerWithdrawal{advertisement}
    case "operator-policy":
      do Result<&2, &2, Sessions.CapabilityError, EvictionEvidence>:
        _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["kind", "policy", "detailDigest"]), Sessions.CapabilityJsonInvalid{})
        policy : String <- Sessions.capability_text_field(fields, "policy")
        detail : +List<U32> <- Sessions.capability_hex(fields, "detailDigest")
        return EvidenceOperatorPolicy{policy, detail}
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_request_wire_target(+fields: +List<Sessions.PacketMember>) -> Result<&2, &2, Sessions.CapabilityError, EvictionTarget>:
  do Result<&2, &2, Sessions.CapabilityError, EvictionTarget>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["service", "outpoint", "advertisementDigest", "evidence", "advertisement", "restores"]), Sessions.CapabilityJsonInvalid{})
    service : String <- Sessions.capability_text_field(fields, "service")
    point_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "outpoint"))
    point : Sessions.Outpoint <- Sessions.document_wire_outpoint(point_fields)
    digest : +List<U32> <- Sessions.capability_hex(fields, "advertisementDigest")
    advertisement_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "advertisement"))
    advertisement : AdvertisementEvidence <- eviction_request_wire_advertisement(advertisement_fields)
    +evidence_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "evidence"))
    kind : String <- Sessions.capability_text_field(evidence_fields, "kind")
    evidence : EvictionEvidence <- eviction_request_wire_evidence(kind, evidence_fields)
    restores : Maybe<&2, +List<U32>> <- eviction_wire_optional_digest(Sessions.packet_json_member(fields, "restores"))
    return EvictionTarget{service, eviction_wire_outpoint(point), advertisement, digest, evidence, restores}

def eviction_request_wire_targets(items: +List<Sessions.PacketJson>) -> Result<&2, &2, Sessions.CapabilityError, +List<EvictionTarget>>:
  match items:
    case Nil{}: Done{Nil{}}
    case Sessions.PacketObject{fields} <> tail:
      do Result<&2, &2, Sessions.CapabilityError, +List<EvictionTarget>>:
        first : EvictionTarget <- eviction_request_wire_target(fields)
        rest : +List<EvictionTarget> <- eviction_request_wire_targets(tail)
        return first <> rest
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_request_wire_body(+fields: +List<Sessions.PacketMember>) -> Result<&2, &2, Sessions.CapabilityError, EvictionRequest>:
  do Result<&2, &2, Sessions.CapabilityError, EvictionRequest>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["version", "requestId", "requester", "recipient", "chain", "issuedAt", "expiresAt", "action", "targets", "reason"]), Sessions.CapabilityJsonInvalid{})
    version : U32 <- Sessions.capability_u32(Sessions.packet_json_member(fields, "version"))
    id : String <- Sessions.capability_text_field(fields, "requestId")
    requester : +List<U32> <- Sessions.capability_hex(fields, "requester")
    recipient : +List<U32> <- Sessions.capability_hex(fields, "recipient")
    chain_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "chain"))
    chain : Sessions.Chain <- Sessions.capability_chain(chain_fields)
    issued : U64.U64 <- Sessions.capability_u64(fields, "issuedAt")
    expires : U64.U64 <- Sessions.capability_u64(fields, "expiresAt")
    action : EvictionAction <- eviction_request_wire_action(Sessions.packet_json_member(fields, "action"))
    +items : +List<Sessions.PacketJson> <- Sessions.capability_array(Sessions.packet_json_member(fields, "targets"))
    _ : Unit <- Sessions.capability_require(Nat.is_le(List.length(&2, Sessions.PacketJson, items), 64n), Sessions.CapabilityResourceLimit{})
    targets : +List<EvictionTarget> <- eviction_request_wire_targets(items)
    reason : String <- Sessions.capability_text_field(fields, "reason")
    return EvictionRequest{version, id, requester, recipient, eviction_wire_chain(chain), issued, expires, action, targets, reason}

def eviction_request_read(~a: Data, parsed: Result<&2, &2, Sessions.CapabilityError, a>) -> Result<&2, &2, EvictionPacketError, a>:
  match parsed:
    case Done{value}: Done{value}
    case Fail{Sessions.CapabilityResourceLimit{}}: Fail{EvictionPacketResourceLimit{}}
    case Fail{_}: Fail{EvictionPacketMalformed{}}

def eviction_request_bind(context: EvictionRequestContext, +request: EvictionRequest, fields: +List<Sessions.PacketMember>, signature: +List<U32>, wire: +List<U32>) -> Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
  match request:
    case EvictionRequest{_, _, requester, _, _, _, _, _, _, _}:
      do Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
        _ : Unit <- eviction_packet_context(context, request)
        _ : Unit <- eviction_packet_shape(eviction_request_ok(request))
        +preimage : +List<U32> <- eviction_request_read(+List<U32>, Sessions.capability_render(Sessions.PacketObject{fields}, Sessions.capability_prefix("root-eviction-request")))
        _ : Unit <- eviction_packet_signature(Msg.parse_signed(signature), preimage, requester)
        return AuthenticatedEvictionRequest{request, Hash.sha256(preimage), wire}

def eviction_request_packet(packet: Sessions.DocumentWireEnvelope, context: EvictionRequestContext, wire: +List<U32>) -> Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
  match packet:
    case Sessions.DocumentWireEnvelope{+fields, signature}:
      do Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
        request : EvictionRequest <- eviction_request_read(EvictionRequest, eviction_request_wire_body(fields))
        bound : AuthenticatedEvictionRequest <- eviction_request_bind(context, request, fields, signature, wire)
        return bound

def eviction_request_ingress(too_large: Bool, +wire: +List<U32>, context: EvictionRequestContext) -> Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
  match too_large:
    case True{}: Fail{EvictionPacketResourceLimit{}}
    case False{}:
      do Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
        members : +List<Sessions.PacketMember> <- eviction_request_read(+List<Sessions.PacketMember>, Sessions.capability_json_result.r(+List<Sessions.PacketMember>, Sessions.packet_json_body_utf8(Sessions.PacketBrc192Eviction{}, Common.utf8_decode(wire))))
        packet : Sessions.DocumentWireEnvelope <- eviction_request_read(Sessions.DocumentWireEnvelope, Sessions.document_wire_envelope(members))
        bound : AuthenticatedEvictionRequest <- eviction_request_packet(packet, context, wire)
        return bound

# BRC-199 §§2 and 7. The complete HTTP body is bounded before parsing.
# The selected chain, authenticated caller and relay grants come from root policy.
def authenticate_eviction_request(context: EvictionRequestContext, +wire: +List<U32>) -> Result<&2, &2, EvictionPacketError, AuthenticatedEvictionRequest>:
  eviction_request_ingress(Validated.count_at_least(1048577n, wire), wire, context)

# BRC-199 §§3 and 6. This is a root's signed observation. The frozen
# request and policy come from the client's retained authenticated state.
type EvictionResultLimits is Data:
  EvictionResultLimits{max_wire_bytes: U32, max_blockers: U32}

type AuthenticatedEvictionResult is Data:
  AuthenticatedEvictionResult{result: EvictionResult, digest: +List<U32>, signed_wire: +List<U32>}

type EvictionResultError is Data:
  EvictionResultMalformed{}
  EvictionResultLimit{}
  EvictionResultShape{error: LiveError}
  EvictionResultBindingMismatch{}
  EvictionResultOutcomesMismatch{}
  EvictionResultExpiredPending{}
  EvictionResultSignature{error: EvictionPacketError}

def eviction_result_read(~a: Data, r: Result<&2, &2, Sessions.CapabilityError, a>) -> Result<&2, &2, EvictionResultError, a>:
  match r:
    case Done{a}: Done{a}
    case Fail{Sessions.CapabilityResourceLimit{}}: Fail{EvictionResultLimit{}}
    case Fail{_}: Fail{EvictionResultMalformed{}}

def eviction_result_require(ok: Bool, error: EvictionResultError) -> Result<&2, &2, EvictionResultError, Unit>:
  match ok:
    case False{}: Fail{error}
    case True{}: Done{Unit{}}

def eviction_result_wire_status(field: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Sessions.CapabilityError, EvictionStatus>:
  match field:
    case Some{Sessions.PacketString{"pending"}}: Done{StPending{}}
    case Some{Sessions.PacketString{"rejected"}}: Done{StRejected{}}
    case Some{Sessions.PacketString{"applied"}}: Done{StApplied{}}
    case Some{Sessions.PacketString{"no-op"}}: Done{StNoOp{}}
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_result_wire_state(field: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, Sessions.CapabilityError, ServingState>:
  match field:
    case Some{Sessions.PacketString{"suppressed"}}: Done{ServingSuppressed{}}
    case Some{Sessions.PacketString{"eligible"}}: Done{ServingEligible{}}
    case Some{Sessions.PacketString{"unresolved"}}: Done{ServingUnresolved{}}
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_result_wire_blocker(+fields: +List<Sessions.PacketMember>) -> Result<&2, &2, Sessions.CapabilityError, EvictionBlocker>:
  do Result<&2, &2, Sessions.CapabilityError, EvictionBlocker>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["decisionId", "policyDigest"]), Sessions.CapabilityJsonInvalid{})
    decision : +List<U32> <- Sessions.capability_hex(fields, "decisionId")
    policy : +List<U32> <- Sessions.capability_hex(fields, "policyDigest")
    return EvictionBlocker{decision, policy}

def eviction_result_wire_blockers(items: +List<Sessions.PacketJson>) -> Result<&2, &2, Sessions.CapabilityError, +List<EvictionBlocker>>:
  match items:
    case Nil{}: Done{Nil{}}
    case Sessions.PacketObject{fields} <> tail:
      do Result<&2, &2, Sessions.CapabilityError, +List<EvictionBlocker>>:
        first : EvictionBlocker <- eviction_result_wire_blocker(fields)
        rest : +List<EvictionBlocker> <- eviction_result_wire_blockers(tail)
        return first <> rest
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_result_wire_serving(+fields: +List<Sessions.PacketMember>, max_blockers: U32) -> Result<&2, &2, Sessions.CapabilityError, EvictionServing>:
  do Result<&2, &2, Sessions.CapabilityError, EvictionServing>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["state", "revision", "blockers"]), Sessions.CapabilityJsonInvalid{})
    state : ServingState <- eviction_result_wire_state(Sessions.packet_json_member(fields, "state"))
    revision : U64.U64 <- Sessions.capability_u64(fields, "revision")
    +blocker_fields : +List<Sessions.PacketJson> <- Sessions.capability_array(Sessions.packet_json_member(fields, "blockers"))
    +count : Nat = List.length(&2, Sessions.PacketJson, blocker_fields)
    _ : Unit <- Sessions.capability_require(Nat.is_le(count, 4096n) && U32.is_le(U32.from_nat(count), max_blockers), Sessions.CapabilityResourceLimit{})
    blockers : +List<EvictionBlocker> <- eviction_result_wire_blockers(blocker_fields)
    return EvictionServing{state, revision, blockers}

def eviction_result_wire_outcome(+fields: +List<Sessions.PacketMember>, max_blockers: U32) -> Result<&2, &2, Sessions.CapabilityError, EvictionOutcome>:
  do Result<&2, &2, Sessions.CapabilityError, EvictionOutcome>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["service", "outpoint", "actionStatus", "reasonCode", "decisionId", "affectedDecisionIds", "revision", "serving"]), Sessions.CapabilityJsonInvalid{})
    service : String <- Sessions.capability_text_field(fields, "service")
    point_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "outpoint"))
    point : Sessions.Outpoint <- Sessions.document_wire_outpoint(point_fields)
    status : EvictionStatus <- eviction_result_wire_status(Sessions.packet_json_member(fields, "actionStatus"))
    +reason : String <- Sessions.capability_text_field(fields, "reasonCode")
    _ : Unit <- Sessions.capability_require(packet_text_ok(reason), Sessions.CapabilityJsonInvalid{})
    decision : Maybe<&2, +List<U32>> <- eviction_wire_optional_digest(Sessions.packet_json_member(fields, "decisionId"))
    +affected_fields : +List<Sessions.PacketJson> <- Sessions.capability_array(Sessions.packet_json_member(fields, "affectedDecisionIds"))
    _ : Unit <- Sessions.capability_require(Nat.is_le(List.length(&2, Sessions.PacketJson, affected_fields), 1n), Sessions.CapabilityJsonInvalid{})
    affected : +List<+List<U32>> <- Sessions.document_wire_recipients(affected_fields)
    revision : U64.U64 <- Sessions.capability_u64(fields, "revision")
    serving_fields : +List<Sessions.PacketMember> <- Sessions.capability_object(Sessions.packet_json_member(fields, "serving"))
    serving : EvictionServing <- eviction_result_wire_serving(serving_fields, max_blockers)
    return EvictionOutcome{service, eviction_wire_outpoint(point), status, reason, decision, affected, revision, serving}

def eviction_result_wire_outcomes(items: +List<Sessions.PacketJson>, +max_blockers: U32) -> Result<&2, &2, Sessions.CapabilityError, +List<EvictionOutcome>>:
  match items:
    case Nil{}: Done{Nil{}}
    case Sessions.PacketObject{fields} <> tail:
      do Result<&2, &2, Sessions.CapabilityError, +List<EvictionOutcome>>:
        first : EvictionOutcome <- eviction_result_wire_outcome(fields, max_blockers)
        rest : +List<EvictionOutcome> <- eviction_result_wire_outcomes(tail, max_blockers)
        return first <> rest
    case _: Fail{Sessions.CapabilityJsonInvalid{}}

def eviction_result_wire_body(+fields: +List<Sessions.PacketMember>, max_blockers: U32) -> Result<&2, &2, Sessions.CapabilityError, EvictionResult>:
  do Result<&2, &2, Sessions.CapabilityError, EvictionResult>:
    _ : Unit <- Sessions.capability_require(Sessions.capability_closed(fields, ["version", "requestDigest", "root", "policyDigest", "issuedAt", "outcomes"]), Sessions.CapabilityJsonInvalid{})
    version : U32 <- Sessions.capability_u32(Sessions.packet_json_member(fields, "version"))
    request : +List<U32> <- Sessions.capability_hex(fields, "requestDigest")
    root : +List<U32> <- Sessions.capability_hex(fields, "root")
    policy : +List<U32> <- Sessions.capability_hex(fields, "policyDigest")
    time : U64.U64 <- Sessions.capability_u64(fields, "issuedAt")
    +outcomes_fields : +List<Sessions.PacketJson> <- Sessions.capability_array(Sessions.packet_json_member(fields, "outcomes"))
    _ : Unit <- Sessions.capability_require(Nat.is_le(List.length(&2, Sessions.PacketJson, outcomes_fields), 64n), Sessions.CapabilityResourceLimit{})
    outcomes : +List<EvictionOutcome> <- eviction_result_wire_outcomes(outcomes_fields, max_blockers)
    return EvictionResult{version, request, root, policy, time, outcomes}

def eviction_result_same_point(a: Outpoint, b: Outpoint) -> Bool:
  match a b:
    case Outpoint{an, ag, at, ai} Outpoint{bn, bg, bt, bi}:
      String.eq(an, bn) && Common.bytes_eq(ag, bg) && Common.bytes_eq(at, bt) && U32.is_eq(ai, bi)

def eviction_decision_preimage(root: +List<U32>, digest: +List<U32>, service: String, point: Outpoint, revision: U64.U64) -> String:
  Sessions.capability_prefix("root-eviction-decision") ++
    "{\"outpoint\":" ++ packet_outpoint_json(point) ++
    ",\"requestDigest\":\"" ++ Sessions.hex_encode(digest) ++
    "\",\"revision\":\"" ++ Sessions.size_decimal(revision) ++
    "\",\"root\":\"" ++ Sessions.hex_encode(root) ++
    "\",\"service\":" ++ Sessions.packet_json_string(service) ++ "}"

def eviction_decision_hash_matches(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, decision: +List<U32>) -> Bool:
  match encoded:
    case Fail{_}: False{}
    case Done{bytes}: Common.bytes_eq(Hash.sha256(bytes), decision)

def eviction_result_effect(status: EvictionStatus, action: EvictionAction, decision: Maybe<&2, +List<U32>>, restores: Maybe<&2, +List<U32>>, affected: +List<+List<U32>>, id_matches: Bool) -> Bool:
  match status action decision restores affected id_matches:
    case StPending{} _ None{} _ Nil{} _: True{}
    case StRejected{} _ None{} _ Nil{} _: True{}
    case StApplied{} ActSuppress{} Some{new_id} None{} Con{only, Nil{}} True{}: Common.bytes_eq(new_id, only)
    case StApplied{} ActRestore{} Some{_} Some{old_id} Con{only, Nil{}} True{}: Common.bytes_eq(old_id, only)
    case StNoOp{} ActRestore{} None{} Some{old_id} Con{only, Nil{}} _: Common.bytes_eq(old_id, only)
    case _ _ _ _ _ _: False{}

def eviction_result_claimed_id(status: EvictionStatus, decision: Maybe<&2, +List<U32>>, root: +List<U32>, digest: +List<U32>, service: String, point: Outpoint, revision: U64.U64) -> Bool:
  match status decision:
    case StApplied{} Some{id}:
      eviction_decision_hash_matches(Common.utf8_encode(Sessions.json_codepoints(eviction_decision_preimage(root, digest, service, point, revision))), id)
    case _ _: False{}

def eviction_result_serving_consistent(serving: EvictionServing) -> Bool:
  match serving:
    case EvictionServing{ServingEligible{}, _, Nil{}}: True{}
    case EvictionServing{ServingSuppressed{}, _, Con{_, _}}: True{}
    case EvictionServing{ServingUnresolved{}, _, _}: True{}
    case _: False{}

def eviction_result_pending_at_issue(outcomes: +List<EvictionOutcome>) -> Bool:
  match outcomes:
    case Nil{}: False{}
    case EvictionOutcome{_, _, StPending{}, _, _, _, _, _} <> _: True{}
    case _ <> rest: eviction_result_pending_at_issue(rest)

def eviction_result_outcome_matches(target: EvictionTarget, outcome: EvictionOutcome, action: EvictionAction, root: +List<U32>, digest: +List<U32>) -> Bool:
  match target outcome:
    case EvictionTarget{expected_service, expected_point, _, _, _, restores} EvictionOutcome{+service, +point, +status, _, +decision, affected, revision, serving}:
      String.eq(expected_service, service) && eviction_result_same_point(expected_point, point) && eviction_result_serving_consistent(serving) &&
        eviction_result_effect(status, action, decision, restores, affected,
          eviction_result_claimed_id(status, decision, root, digest, service, point, revision))

def eviction_result_targets_match(targets: +List<EvictionTarget>, outcomes: +List<EvictionOutcome>, +action: EvictionAction, +root: +List<U32>, +digest: +List<U32>) -> Bool:
  match targets outcomes:
    case Nil{} Nil{}: True{}
    case target <> target_tail outcome <> outcome_tail:
      eviction_result_outcome_matches(target, outcome, action, root, digest) &&
        eviction_result_targets_match(target_tail, outcome_tail, action, root, digest)
    case _ _: False{}

def eviction_result_shape_gate(shape: Result<&2, &2, LiveError, LiveOk>) -> Result<&2, &2, EvictionResultError, Unit>:
  match shape:
    case Fail{error}: Fail{EvictionResultShape{error}}
    case Done{_}: Done{Unit{}}

def eviction_result_signed_gate(r: Result<&2, &2, EvictionPacketError, Unit>) -> Result<&2, &2, EvictionResultError, Unit>:
  match r:
    case Fail{error}: Fail{EvictionResultSignature{error}}
    case Done{ok}: Done{ok}

def eviction_result_bind(+result: EvictionResult, request: AuthenticatedEvictionRequest, frozen_policy: +List<U32>, fields: +List<Sessions.PacketMember>, signature: +List<U32>, wire: +List<U32>) -> Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
  match result request:
    case EvictionResult{_, +digest, +root, policy, issued, +outcomes} AuthenticatedEvictionRequest{EvictionRequest{_, _, _, recipient, _, _, expiry, action, targets, _}, expected_digest, _}:
      do Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
        _ : Unit <- eviction_result_shape_gate(eviction_result_ok(result))
        _ : Unit <- eviction_result_require(Common.bytes_eq(digest, expected_digest) && Common.bytes_eq(root, recipient) && Common.bytes_eq(policy, frozen_policy), EvictionResultBindingMismatch{})
        _ : Unit <- eviction_result_require(u64_lt(issued, expiry) || notb(eviction_result_pending_at_issue(outcomes)), EvictionResultExpiredPending{})
        _ : Unit <- eviction_result_require(eviction_result_targets_match(targets, outcomes, action, root, digest), EvictionResultOutcomesMismatch{})
        +preimage : +List<U32> <- eviction_result_read(+List<U32>, Sessions.capability_render(Sessions.PacketObject{fields}, Sessions.capability_prefix("root-eviction-result")))
        _ : Unit <- eviction_result_signed_gate(eviction_packet_signature(Msg.parse_signed(signature), preimage, root))
        return AuthenticatedEvictionResult{result, Hash.sha256(preimage), wire}

def eviction_result_packet(packet: Sessions.DocumentWireEnvelope, request: AuthenticatedEvictionRequest, frozen_policy: +List<U32>, max_blockers: U32, wire: +List<U32>) -> Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
  match packet:
    case Sessions.DocumentWireEnvelope{+fields, signature}:
      do Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
        body : EvictionResult <- eviction_result_read(EvictionResult, eviction_result_wire_body(fields, max_blockers))
        bound : AuthenticatedEvictionResult <- eviction_result_bind(body, request, frozen_policy, fields, signature, wire)
        return bound

def eviction_result_ingress(allowed: Bool, +wire: +List<U32>, request: AuthenticatedEvictionRequest, frozen_policy: +List<U32>, max_blockers: U32) -> Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
  match allowed:
    case False{}: Fail{EvictionResultLimit{}}
    case True{}:
      do Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
        members : +List<Sessions.PacketMember> <- eviction_result_read(+List<Sessions.PacketMember>, Sessions.capability_json_result.r(+List<Sessions.PacketMember>, Sessions.packet_json_body_utf8(Sessions.PacketBrc192{}, Common.utf8_decode(wire))))
        packet : Sessions.DocumentWireEnvelope <- eviction_result_read(Sessions.DocumentWireEnvelope, Sessions.document_wire_envelope(members))
        bound : AuthenticatedEvictionResult <- eviction_result_packet(packet, request, frozen_policy, max_blockers, wire)
        return bound

def authenticate_eviction_result(+wire: +List<U32>, request: AuthenticatedEvictionRequest, frozen_policy: +List<U32>, limits: EvictionResultLimits) -> Result<&2, &2, EvictionResultError, AuthenticatedEvictionResult>:
  match limits:
    case EvictionResultLimits{+max_bytes, max_blockers}:
      eviction_result_ingress(notb(Validated.count_at_least(1048577n, wire)) &&
        notb(U32.is_eq(max_bytes, 0)) && Sessions.document_text_fits(wire, False{}, max_bytes),
        wire, request, frozen_policy, max_blockers)

type EvictionRequestWindow is Data:
  EvictionRequestWindow{now: U64.U64, future_allowance: U64.U64, maximum_lifetime: U64.U64}

type EvictionRequestTimeError is Data:
  EvictionRequestExpired{}
  EvictionRequestIssuedInFuture{}
  EvictionRequestLifetimeExceeded{}

def eviction_request_future_fits(r: Result<&2, &2, U64.AmountError, U64.U64>, allowance: U64.U64) -> Bool:
  match r:
    case Fail{_}: True{}
    case Done{ahead}: u64_le(ahead, allowance)

def eviction_request_time(unexpired: Bool, future_ok: Bool, lifetime_ok: Bool) -> Result<&2, &2, EvictionRequestTimeError, Unit>:
  match unexpired future_ok lifetime_ok:
    case False{} _ _: Fail{EvictionRequestExpired{}}
    case True{} False{} _: Fail{EvictionRequestIssuedInFuture{}}
    case True{} True{} False{}: Fail{EvictionRequestLifetimeExceeded{}}
    case True{} True{} True{}: Done{Unit{}}

# Check the clock for new decisions after consulting the durable replay fence.
# Use differences so an issue time near U64 max does not overflow an upper bound.
def check_eviction_request_window(request: AuthenticatedEvictionRequest, window: EvictionRequestWindow) -> Result<&2, &2, EvictionRequestTimeError, Unit>:
  match request window:
    case AuthenticatedEvictionRequest{EvictionRequest{_, _, _, _, _, +issued, +expires, _, _, _}, _, _} EvictionRequestWindow{+now, allowance, maximum}:
      eviction_request_time(u64_lt(now, expires),
        eviction_request_future_fits(U64.sub(issued, now), allowance),
        eviction_duration_fits(U64.sub(expires, issued), maximum))

# BRC-211 verifies the full canonical payload before projection.
type ManifestError is Data:
  NoManifest{}
  MalformedManifest{}
  ManifestResourceLimit{}
  ManifestSignatureInvalid{}
  ManifestIssuerUntrusted{}
  UnsupportedManifestVersion{}
  ManifestRequiresNewerReader{}
  ManifestServiceMismatch{manifest: VerifiedManifest}
  ManifestRollback{manifest: VerifiedManifest}

def manifest_body_utf8(parsed: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>) -> Result<&2, &2, ManifestError, +List<Sessions.PacketMember>>:
  match parsed:
    case Fail{Sessions.PacketJsonInvalid{}}: Fail{MalformedManifest{}}
    case Fail{Sessions.PacketJsonLimit{}}: Fail{ManifestResourceLimit{}}
    case Done{members}: Done{members}

def manifest_body_base64(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, ManifestError, +List<Sessions.PacketMember>>:
  match decoded:
    case Fail{_}: Fail{MalformedManifest{}}
    case Done{bytes}: manifest_body_utf8(Sessions.packet_json_body_utf8(Sessions.PacketBrc211{}, Common.utf8_decode(bytes)))

def manifest_base64_normalize(payload: String, reversed: String) -> String:
  match payload:
    case SNil{}: AirGap.add_pad(string_rev(reversed))
    case SCon{c, rest}:
      manifest_base64_normalize(rest, SCon{AirGap.url_b64_to_common_char(c), reversed})

def manifest_decode_payload(valid_alphabet: Bool, payload: String) -> Result<&2, &2, ManifestError, +List<Sessions.PacketMember>>:
  match valid_alphabet:
    case False{}: Fail{MalformedManifest{}}
    case True{}: manifest_body_base64(Common.b64_decode(manifest_base64_normalize(payload, SNil{})))

def manifest_render_text(rendered: Result<&2, &2, Sessions.PacketJsonError, String>) -> Result<&2, &2, ManifestError, String>:
  match rendered:
    case Fail{Sessions.PacketJsonInvalid{}}: Fail{MalformedManifest{}}
    case Fail{Sessions.PacketJsonLimit{}}: Fail{ManifestResourceLimit{}}
    case Done{text}: Done{text}

def manifest_text(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, ManifestError, String>:
  match value:
    case Some{Sessions.PacketString{text}}: Done{text}
    case _: Fail{MalformedManifest{}}

def manifest_number(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, ManifestError, Priority>:
  match value:
    case Some{Sessions.PacketInteger{Sessions.PacketJsonInteger{magnitude, negative}}}: Done{Priority{magnitude, negative}}
    case _: Fail{MalformedManifest{}}

def manifest_priority(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, ManifestError, Priority>:
  match value:
    case None{}: Done{Priority{U64.U64{100, 0}, False{}}}
    case Some{Sessions.PacketInteger{Sessions.PacketJsonInteger{magnitude, negative}}}: Done{Priority{magnitude, negative}}
    case _: Fail{MalformedManifest{}}

def manifest_endpoint(value: Sessions.PacketJson) -> Result<&2, &2, ManifestError, ReachabilityEndpoint>:
  match value:
    case Sessions.PacketObject{+members}:
      do Result<&2, &2, ManifestError, ReachabilityEndpoint>:
        kind : String <- manifest_text(Sessions.packet_json_member(members, "kind"))
        url : String <- manifest_text(Sessions.packet_json_member(members, "url"))
        priority : Priority <- manifest_priority(Sessions.packet_json_member(members, "priority"))
        return ReachabilityEndpoint{kind, url, priority}
    case _: Fail{MalformedManifest{}}

def manifest_endpoints(items: +List<Sessions.PacketJson>) -> Result<&2, &2, ManifestError, +List<ReachabilityEndpoint>>:
  match items:
    case Nil{}: Done{Nil{}}
    case first <> rest:
      do Result<&2, &2, ManifestError, +List<ReachabilityEndpoint>>:
        head : ReachabilityEndpoint <- manifest_endpoint(first)
        tail : +List<ReachabilityEndpoint> <- manifest_endpoints(rest)
        return head <> tail

def manifest_endpoint_array(field: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, ManifestError, +List<ReachabilityEndpoint>>:
  match field:
    case Some{Sessions.PacketArray{items}}: manifest_endpoints(items)
    case _: Fail{MalformedManifest{}}

type VerifiedManifest is Data:
  VerifiedManifest{version: U64.U64, service: String, seq: Priority, updated_at: Priority, endpoints: +List<ReachabilityEndpoint>, members: +List<Sessions.PacketMember>, digest: +List<U32>}

def manifest_version_positive(positive: Bool, magnitude: U64.U64) -> Result<&2, &2, ManifestError, U64.U64>:
  match positive:
    case True{}: Done{magnitude}
    case False{}: Fail{UnsupportedManifestVersion{}}

def manifest_version(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, ManifestError, U64.U64>:
  match value:
    case Some{Sessions.PacketInteger{Sessions.PacketJsonInteger{+v, False{}}}}: manifest_version_positive(u64_lt(U64.U64{0, 0}, v), v)
    case _: Fail{UnsupportedManifestVersion{}}

def manifest_reader_supported(ok: Bool) -> Result<&2, &2, ManifestError, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{ManifestRequiresNewerReader{}}

def manifest_min_reader(value: Maybe<&2, Sessions.PacketJson>) -> Result<&2, &2, ManifestError, Unit>:
  match value:
    case None{}: Done{Unit{}}
    case Some{Sessions.PacketInteger{Sessions.PacketJsonInteger{v, negative}}}:
      manifest_reader_supported(negative || u64_le(v, U64.U64{1, 0}))
    case _: Fail{ManifestRequiresNewerReader{}}

def manifest_project(+members: +List<Sessions.PacketMember>, digest: +List<U32>) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  do Result<&2, &2, ManifestError, VerifiedManifest>:
    version : U64.U64 <- manifest_version(Sessions.packet_json_member(members, "v"))
    _ : Unit <- manifest_min_reader(Sessions.packet_json_member(members, "min_reader"))
    service : String <- manifest_text(Sessions.packet_json_member(members, "service"))
    seq : Priority <- manifest_number(Sessions.packet_json_member(members, "seq"))
    updated_at : Priority <- manifest_number(Sessions.packet_json_member(members, "updated_at"))
    endpoints : +List<ReachabilityEndpoint> <- manifest_endpoint_array(Sessions.packet_json_member(members, "endpoints"))
    return VerifiedManifest{version, service, seq, updated_at, endpoints, members, digest}

def manifest_service_matches(expected: Maybe<&2, String>, service: String) -> Bool:
  match expected:
    case None{}: True{}
    case Some{s}: String.eq(s, service)

def manifest_floor_matches(floor: Maybe<&2, Priority>, seq: Priority) -> Bool:
  match floor:
    case None{}: True{}
    case Some{minimum}: notb(cmp_is_gt_bool(cmp_priority(minimum, seq)))

def manifest_admit(service_ok: Bool, seq_ok: Bool, manifest: VerifiedManifest) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  match service_ok seq_ok:
    case False{} _: Fail{ManifestServiceMismatch{manifest}}
    case True{} False{}: Fail{ManifestRollback{manifest}}
    case True{} True{}: Done{manifest}

def manifest_require(r: Result<&2, &2, ManifestError, VerifiedManifest>, service: Maybe<&2, String>, floor: Maybe<&2, Priority>) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  match r:
    case Fail{error}: Fail{error}
    case Done{+manifest}:
      match manifest:
        case VerifiedManifest{_, actual, seq, _, _, _, _}:
          manifest_admit(manifest_service_matches(service, actual), manifest_floor_matches(floor, seq), manifest)

def manifest_signature_encoding(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, ManifestError, +List<U32>>:
  match r:
    case Fail{_}: Fail{ManifestSignatureInvalid{}}
    case Done{bytes}: Done{bytes}

def manifest_signature_verdict(r: Result<&2, &2, Common.Diagnostic, Bool>) -> Result<&2, &2, ManifestError, Unit>:
  match r:
    case Done{True{}}: Done{Unit{}}
    case _: Fail{ManifestSignatureInvalid{}}

def manifest_digest(encoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, ManifestError, +List<U32>>:
  match encoded:
    case Fail{_}: Fail{MalformedManifest{}}
    case Done{bytes}: Done{Hash.sha256(bytes)}

def manifest_authenticate(+members: +List<Sessions.PacketMember>, signature: String, key: String) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  do Result<&2, &2, ManifestError, VerifiedManifest>:
    preimage : String <- manifest_render_text(Sessions.packet_json_render_loop(32768n, [Sessions.PacketRenderObject{members, ""}], "bsv-reachability-v1" ++ SCon{Chr{0}, SNil{}} ++ "{"))
    +digest : +List<U32> <- manifest_digest(Common.utf8_encode(Sessions.json_codepoints(preimage)))
    public_key : +List<U32> <- manifest_signature_encoding(Common.hex_decode(key))
    der : +List<U32> <- manifest_signature_encoding(Common.hex_decode(signature))
    _ : Unit <- manifest_signature_verdict(Common.verify_der_ecdsa(digest, der, public_key, True{}))
    result : VerifiedManifest <- manifest_project(members, digest)
    return result

def manifest_signed_body(der_shape: Bool, key_shape: Bool, signature: String, key: String, members: +List<Sessions.PacketMember>) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  match der_shape key_shape:
    case True{} True{}: manifest_authenticate(members, signature, key)
    case _ _: Fail{ManifestSignatureInvalid{}}

def manifest_split_verify(parts: TokenSplit, +key: String) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  match parts:
    case TokenSplit{_, _, False{}}: Fail{NoManifest{}}
    case TokenSplit{SNil{}, _, True{}}: Fail{MalformedManifest{}}
    case TokenSplit{+payload, +signature, True{}}:
      do Result<&2, &2, ManifestError, VerifiedManifest>:
        members : +List<Sessions.PacketMember> <- manifest_decode_payload(AirGap.all_url_b64_mp(payload, True{}), payload)
        verified : VerifiedManifest <- manifest_signed_body(sig_hex_ok(signature), Nat.is_eq(string_len_bytes(key), 66n), signature, key, members)
        return verified

def manifest_token_fits(token: String, fuel: Nat) -> Bool:
  match token fuel:
    case SNil{} _: True{}
    case SCon{_, _} 0n: False{}
    case SCon{_, rest} 1n+p: manifest_token_fits(rest, p)

def manifest_verify_limit(fits: Bool, token: String, key: String, service: Maybe<&2, String>, floor: Maybe<&2, Priority>) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  match fits:
    case False{}: Fail{ManifestResourceLimit{}}
    case True{}: manifest_require(manifest_split_verify(token_split(token), key), service, floor)

# The caller resolves a build pin against local configuration, never a key
# advertised by the source. Limits are local verifier resource policy.
def verify_manifest(+token: String, issuer: IssuerKeyResolution, service: Maybe<&2, String>, floor: Maybe<&2, Priority>) -> Result<&2, &2, ManifestError, VerifiedManifest>:
  match issuer:
    case IssuerKeyResolution{_, True{}}: Fail{ManifestIssuerUntrusted{}}
    case IssuerKeyResolution{SNil{}, False{}}: Fail{ManifestIssuerUntrusted{}}
    case IssuerKeyResolution{key, False{}}:
      manifest_verify_limit(manifest_token_fits(token, 8192n), token, key, service, floor)

def manifest_preference(newer: Bool, candidate: VerifiedManifest, current: VerifiedManifest) -> Maybe<&2, VerifiedManifest>:
  match newer:
    case True{}: Some{candidate}
    case False{}: Some{current}

def manifest_seq(manifest: VerifiedManifest) -> Priority:
  match manifest:
    case VerifiedManifest{_, _, seq, _, _, _, _}: seq

def manifest_keep(r: Result<&2, &2, ManifestError, VerifiedManifest>, +best: Maybe<&2, VerifiedManifest>) -> Maybe<&2, VerifiedManifest>:
  match r best:
    case Fail{_} _: best
    case Done{manifest} None{}: Some{manifest}
    case Done{+manifest} Some{+current}:
      manifest_preference(cmp_is_gt_bool(cmp_priority(manifest_seq(manifest), manifest_seq(current))), manifest, current)

def select_current_manifest.go(tokens: +List<String>, +issuer: IssuerKeyResolution, +service: String, +floor: Maybe<&2, Priority>, best: Maybe<&2, VerifiedManifest>) -> Maybe<&2, VerifiedManifest>:
  match tokens:
    case Nil{}: best
    case token <> rest:
      select_current_manifest.go(rest, issuer, service, floor, manifest_keep(verify_manifest(token, issuer, Some{service}, floor), best))

def select_current_manifest(tokens: +List<String>, issuer: IssuerKeyResolution, service: String, floor: Maybe<&2, Priority>) -> Maybe<&2, VerifiedManifest>:
  select_current_manifest.go(tokens, issuer, service, floor, None{})
