import Base
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/primitives/cursor.bend as Cursor
import ../../pkgs/primitives/compactsize.bend as CompactSize
import ../../pkgs/protocols/certificates_real.bend as Cert
import ../../pkgs/protocols/auth.bend as Auth
import ../../pkgs/protocols/auth_real.bend as AuthReal

# ==============================================================================
# BRC-103 consumer bridge (OP_BRC103 = 73, bsv-av1e.62)
# Pure Bend AST1 stateful codec + sub-op dispatcher over pkgs/protocols/auth_real.bend.
# ==============================================================================

def append(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def varint_u32(+v: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{v, 0})

def varint_nat(+n: Nat) -> +List<U32>:
  varint_u32(U32.from_nat(n))

def framed(+bs: +List<U32>) -> +List<U32>:
  append(varint_nat(List.length(&2, U32, bs)), bs)

def u32_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def u64_le(v: U64.U64) -> +List<U32>:
  match v:
    case U64.U64{lo, hi}:
      append(u32_le(lo), u32_le(hi))

def read_u32_le(a: U32, b: U32, c: U32, d: U32) -> U32:
  U32.or(a, U32.or(U32.shln(b, 8n), U32.or(U32.shln(c, 16n), U32.shln(d, 24n))))

def read_u64_le(bs: +List<U32>) -> Maybe<U64.U64>:
  match bs:
    case [a, b, c, d, e, f, g, h]:
      Some{U64.U64{read_u32_le(a, b, c, d), read_u32_le(e, f, g, h)}}
    case _:
      None{}

def err_code(e: AuthReal.AuthRealError) -> U32:
  match e:
    case AuthReal.InvalidVersion{}: 29
    case AuthReal.InvalidIdentityKey{}: 24
    case AuthReal.IdentityMismatch{}: 25
    case AuthReal.InvalidNonce{}: 29
    case AuthReal.NonceEchoMismatch{}: 25
    case AuthReal.ReplayedNonce{}: 35
    case AuthReal.SessionNotFound{}: 31
    case AuthReal.SessionNotAuthenticated{}: 35
    case AuthReal.SessionExpired{}: 35
    case AuthReal.ClockViolation{}: 35
    case AuthReal.InvalidSignature{}: 25
    case AuthReal.InvalidTranscript{}: 29
    case AuthReal.InvalidCertificate{}: 29
    case AuthReal.UntrustedCertificate{}: 10
    case AuthReal.RevokedCertificate{}: 25
    case AuthReal.UnknownCertificateRevocation{}: 16
    case AuthReal.DisabledRevocationPolicyRequired{}: 16
    case AuthReal.CertificatePolicyMismatch{}: 37
    case AuthReal.CertificateRequired{}: 37
    case AuthReal.InvalidHttpFrame{}: 29
    case AuthReal.ResourceLimit{}: 17
    case AuthReal.CryptoBackendError{}: 24

def bytes_reply(r: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>) -> +List<U32>:
  match r:
    case Done{bs}: 0 <> bs
    case Fail{e}: [err_code(e)]

# --- Bounded cursor readers ---------------------------------------------------

def rd_exact.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorExact>:
  match r:
    case Done{c}: Done{c}
    case Fail{Cursor.ResourceLimit{}}: Fail{AuthReal.ResourceLimit{}}
    case Fail{_}: Fail{AuthReal.InvalidTranscript{}}

def rd_exact(limit: U32, n: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorExact>:
  rd_exact.go(Cursor.read_exact_with_limit(limit, n, cur))

def rd_varint.range(ok: Bool, v: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  match ok:
    case True{}: Done{Cursor.CursorU32{v, rest}}
    case False{}: Fail{AuthReal.ResourceLimit{}}

def rd_varint.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, limit: U32) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  match r:
    case Done{CompactSize.CompactOut{U64.U64{+lo, hi}, rest}}:
      rd_varint.range(U32.is_eq(hi, 0) && U32.is_le(lo, limit), lo, rest)
    case Fail{_}:
      Fail{AuthReal.InvalidTranscript{}}

def rd_varint(limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  rd_varint.go(CompactSize.decode(cur), limit)

def rd_blob.go(limit: U32, c: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorExact>:
  match c:
    case Cursor.CursorU32{n, rest}:
      rd_exact(limit, n, rest)

def rd_blob(+limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorExact>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, Cursor.CursorExact, rd_varint(limit, cur), c => rd_blob.go(limit, c))

def rd_u64.val(m: Maybe<U64.U64>, rest: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU64>:
  match m:
    case Some{v}: Done{Cursor.CursorU64{v, rest}}
    case None{}: Fail{AuthReal.InvalidTranscript{}}

def rd_u64.go(ex: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU64>:
  match ex:
    case Cursor.CursorExact{bs, rest}:
      rd_u64.val(read_u64_le(bs), rest)

def rd_u64(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU64>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, Cursor.CursorU64, rd_exact(8, 8, cur), rd_u64.go)

def rd_u32.go(ex: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  match ex:
    case Cursor.CursorExact{[a, b, c, d], rest}:
      Done{Cursor.CursorU32{read_u32_le(a, b, c, d), rest}}
    case _:
      Fail{AuthReal.InvalidTranscript{}}

def rd_u32(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, Cursor.CursorU32, rd_exact(4, 4, cur), rd_u32.go)

def rd_u8.go(ex: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  match ex:
    case Cursor.CursorExact{[b], rest}:
      Done{Cursor.CursorU32{b, rest}}
    case _:
      Fail{AuthReal.InvalidTranscript{}}

def rd_u8(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, Cursor.CursorU32>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, Cursor.CursorU32, rd_exact(1, 1, cur), rd_u8.go)

def parse_time.s3(now: U64.U64, ttl: U64.U64, c3: Cursor.CursorU64) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.TimePolicy>:
  match c3:
    case Cursor.CursorU64{skew, Cursor.Cursor{Nil{}}}:
      Done{AuthReal.TimePolicy{now, ttl, skew}}
    case _:
      Fail{AuthReal.InvalidTranscript{}}

def parse_time.s2(now: U64.U64, c2: Cursor.CursorU64) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.TimePolicy>:
  match c2:
    case Cursor.CursorU64{ttl, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU64, AuthReal.TimePolicy, rd_u64(rest), c3 => parse_time.s3(now, ttl, c3))

def parse_time.s1(c1: Cursor.CursorU64) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.TimePolicy>:
  match c1:
    case Cursor.CursorU64{now, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU64, AuthReal.TimePolicy, rd_u64(rest), c2 => parse_time.s2(now, c2))

def parse_time(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.TimePolicy>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU64, AuthReal.TimePolicy, rd_u64(Cursor.Cursor{bs}), parse_time.s1)

# --- Fixed-size & length-prefixed list readers --------------------------------

type FixedListOut is Data:
  FixedListOut{items: +List<+List<U32>>, rest: Cursor.Cursor}

def cur_ex_bytes(ex: Cursor.CursorExact) -> +List<U32>:
  match ex:
    case Cursor.CursorExact{bs, _}: bs

def cur_ex_rest(ex: Cursor.CursorExact) -> Cursor.Cursor:
  match ex:
    case Cursor.CursorExact{_, rest}: rest

def rd_fixed_list.loop(fuel: Nat, +width: U32, cur: Cursor.Cursor, acc: +List<+List<U32>>) -> Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
  match fuel:
    case 0n:
      Done{FixedListOut{List.reverse(&2, +List<U32>, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
        +ex : Cursor.CursorExact <- rd_exact(width, width, cur)
        more : FixedListOut <- rd_fixed_list.loop(p, width, cur_ex_rest(ex), cur_ex_bytes(ex) <> acc)
        return more

def rd_fixed_list.go(+width: U32, c: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
  match c:
    case Cursor.CursorU32{count, rest}:
      rd_fixed_list.loop(U32.to_nat(count), width, rest, Nil{})

def rd_fixed_list(max_count: U32, +width: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, FixedListOut, rd_varint(max_count, cur), c => rd_fixed_list.go(width, c))

def rd_blob_list.loop(fuel: Nat, +max_item: U32, cur: Cursor.Cursor, acc: +List<+List<U32>>) -> Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
  match fuel:
    case 0n:
      Done{FixedListOut{List.reverse(&2, +List<U32>, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
        +ex : Cursor.CursorExact <- rd_blob(max_item, cur)
        more : FixedListOut <- rd_blob_list.loop(p, max_item, cur_ex_rest(ex), cur_ex_bytes(ex) <> acc)
        return more

def rd_blob_list.go(+max_item: U32, c: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
  match c:
    case Cursor.CursorU32{count, rest}:
      rd_blob_list.loop(U32.to_nat(count), max_item, rest, Nil{})

def rd_blob_list(max_count: U32, +max_item: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, FixedListOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, FixedListOut, rd_varint(max_count, cur), c => rd_blob_list.go(max_item, c))

def concat_fixed(items: +List<+List<U32>>) -> +List<U32>:
  match items:
    case Nil{}: Nil{}
    case h <> t: append(h, concat_fixed(t))

def enc_fixed_list(+items: +List<+List<U32>>) -> +List<U32>:
  append(varint_nat(List.length(&2, +List<U32>, items)), concat_fixed(items))

def enc_blob_list.go(items: +List<+List<U32>>) -> +List<U32>:
  match items:
    case Nil{}: Nil{}
    case h <> t: append(framed(h), enc_blob_list.go(t))

def enc_blob_list(+items: +List<+List<U32>>) -> +List<U32>:
  append(varint_nat(List.length(&2, +List<U32>, items)), enc_blob_list.go(items))

# --- RevocationView & CertificatePolicy codec ---------------------------------

def rev_state_tag(s: Cert.RevocationOutpointState) -> U32:
  match s:
    case Cert.OutpointUnknown{}: 0
    case Cert.OutpointUnspent{}: 1
    case Cert.OutpointSpent{}: 2

def rev_state_of(tag: U32) -> Result<&2, &2, AuthReal.AuthRealError, Cert.RevocationOutpointState>:
  match tag:
    case 0: Done{Cert.OutpointUnknown{}}
    case 1: Done{Cert.OutpointUnspent{}}
    case 2: Done{Cert.OutpointSpent{}}
    case _: Fail{AuthReal.InvalidTranscript{}}

def enc_obs_list.go(obs: +List<Cert.RevocationObservation>) -> +List<U32>:
  match obs:
    case Nil{}: Nil{}
    case Cert.RevocationObservation{txid, vout, st} <> t:
      append(txid, append(u32_le(vout), rev_state_tag(st) <> enc_obs_list.go(t)))

def enc_rev_view(view: Cert.RevocationView) -> +List<U32>:
  match view:
    case Cert.RevocationView{+obs, +allow}:
      append(append(varint_nat(List.length(&2, Cert.RevocationObservation, obs)), enc_obs_list.go(obs)), enc_fixed_list(allow))

type ObsListOut is Data:
  ObsListOut{obs: +List<Cert.RevocationObservation>, rest: Cursor.Cursor}

type ObsOneOut is Data:
  ObsOneOut{obs: Cert.RevocationObservation, rest: Cursor.Cursor}

def obs_one_val(o: ObsOneOut) -> Cert.RevocationObservation:
  match o:
    case ObsOneOut{obs, _}: obs

def obs_one_rest(o: ObsOneOut) -> Cursor.Cursor:
  match o:
    case ObsOneOut{_, rest}: rest

def rd_one_obs.s3(txid: +List<U32>, vout: U32, c3: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, ObsOneOut>:
  match c3:
    case Cursor.CursorU32{tag, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cert.RevocationOutpointState, ObsOneOut, rev_state_of(tag), st => Done{ObsOneOut{Cert.RevocationObservation{txid, vout, st}, rest}})

def rd_one_obs.s2(txid: +List<U32>, c2: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, ObsOneOut>:
  match c2:
    case Cursor.CursorU32{vout, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, ObsOneOut, rd_u8(rest), c3 => rd_one_obs.s3(txid, vout, c3))

def rd_one_obs.s1(c1: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, ObsOneOut>:
  match c1:
    case Cursor.CursorExact{txid, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, ObsOneOut, rd_u32(rest), c2 => rd_one_obs.s2(txid, c2))

def rd_one_obs(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, ObsOneOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, ObsOneOut, rd_exact(32, 32, cur), rd_one_obs.s1)

def rd_obs_list.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<Cert.RevocationObservation>) -> Result<&2, &2, AuthReal.AuthRealError, ObsListOut>:
  match fuel:
    case 0n:
      Done{ObsListOut{List.reverse(&2, Cert.RevocationObservation, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, ObsListOut>:
        +one : ObsOneOut <- rd_one_obs(cur)
        more : ObsListOut <- rd_obs_list.loop(p, obs_one_rest(one), obs_one_val(one) <> acc)
        return more

type RevViewOut is Data:
  RevViewOut{view: Cert.RevocationView, rest: Cursor.Cursor}

def rd_rev_view.s3(obs: +List<Cert.RevocationObservation>, fl: FixedListOut) -> Result<&2, &2, AuthReal.AuthRealError, RevViewOut>:
  match fl:
    case FixedListOut{allow, rest}:
      Done{RevViewOut{Cert.RevocationView{obs, allow}, rest}}

def rd_rev_view.s2(ol: ObsListOut) -> Result<&2, &2, AuthReal.AuthRealError, RevViewOut>:
  match ol:
    case ObsListOut{obs, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, FixedListOut, RevViewOut, rd_fixed_list(256, 32, rest), fl => rd_rev_view.s3(obs, fl))

def rd_rev_view.s1(c1: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, RevViewOut>:
  match c1:
    case Cursor.CursorU32{ocount, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, ObsListOut, RevViewOut, rd_obs_list.loop(U32.to_nat(ocount), rest, Nil{}), rd_rev_view.s2)

def rd_rev_view(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, RevViewOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, RevViewOut, rd_varint(256, cur), rd_rev_view.s1)

def parse_rev_view_exact.done(out: RevViewOut) -> Result<&2, &2, AuthReal.AuthRealError, Cert.RevocationView>:
  match out:
    case RevViewOut{view, Cursor.Cursor{Nil{}}}: Done{view}
    case _: Fail{AuthReal.InvalidTranscript{}}

def parse_rev_view_exact(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, Cert.RevocationView>:
  match bs:
    case Nil{}: Done{Cert.RevocationView{Nil{}, Nil{}}}
    case _: Result.bind(&2, &2, AuthReal.AuthRealError, RevViewOut, Cert.RevocationView, rd_rev_view(Cursor.Cursor{bs}), parse_rev_view_exact.done)

def enc_req_types.go(ts: +List<AuthReal.RequestedCertType>) -> +List<U32>:
  match ts:
    case Nil{}: Nil{}
    case AuthReal.RequestedCertType{tid, fields} <> t:
      append(tid, append(enc_blob_list(fields), enc_req_types.go(t)))

def enc_policy(pol: AuthReal.CertificatePolicy) -> +List<U32>:
  match pol:
    case AuthReal.CertificatePolicy{+certs, +types, _}:
      append(enc_fixed_list(certs), append(append(varint_nat(List.length(&2, AuthReal.RequestedCertType, types)), enc_req_types.go(types)), enc_rev_view(Cert.RevocationView{Nil{}, Nil{}})))
    case AuthReal.OutpointCertificatePolicy{+certs, +types, view}:
      append(enc_fixed_list(certs), append(append(varint_nat(List.length(&2, AuthReal.RequestedCertType, types)), enc_req_types.go(types)), enc_rev_view(view)))

type ReqTypesOut is Data:
  ReqTypesOut{types: +List<AuthReal.RequestedCertType>, rest: Cursor.Cursor}

type ReqTypeOne is Data:
  ReqTypeOne{item: AuthReal.RequestedCertType, rest: Cursor.Cursor}

def rt_one_val(r: ReqTypeOne) -> AuthReal.RequestedCertType:
  match r:
    case ReqTypeOne{item, _}: item

def rt_one_rest(r: ReqTypeOne) -> Cursor.Cursor:
  match r:
    case ReqTypeOne{_, rest}: rest

def rd_one_req_type.s2(tid: +List<U32>, fl: FixedListOut) -> Result<&2, &2, AuthReal.AuthRealError, ReqTypeOne>:
  match fl:
    case FixedListOut{fields, rest}:
      Done{ReqTypeOne{AuthReal.RequestedCertType{tid, fields}, rest}}

def rd_one_req_type.s1(c1: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, ReqTypeOne>:
  match c1:
    case Cursor.CursorExact{tid, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, FixedListOut, ReqTypeOne, rd_blob_list(128, 64, rest), fl => rd_one_req_type.s2(tid, fl))

def rd_one_req_type(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, ReqTypeOne>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, ReqTypeOne, rd_exact(32, 32, cur), rd_one_req_type.s1)

def rd_req_types.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<AuthReal.RequestedCertType>) -> Result<&2, &2, AuthReal.AuthRealError, ReqTypesOut>:
  match fuel:
    case 0n:
      Done{ReqTypesOut{List.reverse(&2, AuthReal.RequestedCertType, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, ReqTypesOut>:
        +one : ReqTypeOne <- rd_one_req_type(cur)
        more : ReqTypesOut <- rd_req_types.loop(p, rt_one_rest(one), rt_one_val(one) <> acc)
        return more

type PolicyOut is Data:
  PolicyOut{policy: AuthReal.CertificatePolicy, rest: Cursor.Cursor}

def rd_policy.s4(certs: +List<+List<U32>>, types: +List<AuthReal.RequestedCertType>, rv: RevViewOut) -> Result<&2, &2, AuthReal.AuthRealError, PolicyOut>:
  match rv:
    case RevViewOut{view, rest}:
      Done{PolicyOut{AuthReal.OutpointCertificatePolicy{certs, types, view}, rest}}

def rd_policy.s3(certs: +List<+List<U32>>, rt: ReqTypesOut) -> Result<&2, &2, AuthReal.AuthRealError, PolicyOut>:
  match rt:
    case ReqTypesOut{types, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, RevViewOut, PolicyOut, rd_rev_view(rest), rv => rd_policy.s4(certs, types, rv))

def rd_policy.s2(certs: +List<+List<U32>>, c2: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, PolicyOut>:
  match c2:
    case Cursor.CursorU32{tcount, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, ReqTypesOut, PolicyOut, rd_req_types.loop(U32.to_nat(tcount), rest, Nil{}), rt => rd_policy.s3(certs, rt))

def rd_policy.s1(fl: FixedListOut) -> Result<&2, &2, AuthReal.AuthRealError, PolicyOut>:
  match fl:
    case FixedListOut{certs, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, PolicyOut, rd_varint(64, rest), c2 => rd_policy.s2(certs, c2))

def rd_policy(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, PolicyOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, FixedListOut, PolicyOut, rd_fixed_list(64, 33, cur), rd_policy.s1)

def parse_policy_exact.done(po: PolicyOut) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertificatePolicy>:
  match po:
    case PolicyOut{pol, Cursor.Cursor{Nil{}}}: Done{pol}
    case _: Fail{AuthReal.InvalidTranscript{}}

def parse_policy_exact(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertificatePolicy>:
  match bs:
    case Nil{}: Done{AuthReal.empty_cert_policy()}
    case _: Result.bind(&2, &2, AuthReal.AuthRealError, PolicyOut, AuthReal.CertificatePolicy, rd_policy(Cursor.Cursor{bs}), parse_policy_exact.done)

# --- AST1 AuthState codec -----------------------------------------------------

def flag_bit(b: Bool, bit: U32) -> U32:
  match b:
    case True{}: bit
    case False{}: 0

def has_bit(+flags: U32, +bit: U32) -> Bool:
  Bool.not(U32.is_eq(U32.and(flags, bit), 0))

def opt_is_some(m: Maybe<&2, +List<U32>>) -> Bool:
  match m:
    case Some{_}: True{}
    case None{}: False{}

def opt_raw(m: Maybe<&2, +List<U32>>) -> +List<U32>:
  match m:
    case Some{bs}: bs
    case None{}: Nil{}

def enc_session(s: AuthReal.AuthSession) -> +List<U32>:
  match s:
    case AuthReal.AuthSession{sn, +pn, +pk, auth, creq, cval, pol, lu, used}:
      +f0 = flag_bit(opt_is_some(pn), 1)
      +f1 = U32.or(f0, flag_bit(opt_is_some(pk), 2))
      +f2 = U32.or(f1, flag_bit(auth, 4))
      +f3 = U32.or(f2, flag_bit(creq, 8))
      +flags = U32.or(f3, flag_bit(cval, 16))
      append(sn, flags <> append(opt_raw(pn), append(opt_raw(pk), append(u64_le(lu), append(enc_policy(pol), enc_fixed_list(used))))))

def enc_sessions.go(xs: +List<AuthReal.AuthSession>) -> +List<U32>:
  match xs:
    case Nil{}: Nil{}
    case h <> t: append(enc_session(h), enc_sessions.go(t))

def enc_replays.go(xs: +List<AuthReal.ReplayEntry>) -> +List<U32>:
  match xs:
    case Nil{}: Nil{}
    case AuthReal.ReplayEntry{pk, n} <> t:
      append(pk, append(n, enc_replays.go(t)))

def enc_state(st: AuthReal.AuthState) -> +List<U32>:
  match st:
    case AuthReal.AuthState{+sessions, +replays}:
      +s_part = append(varint_nat(List.length(&2, AuthReal.AuthSession, sessions)), enc_sessions.go(sessions))
      +r_part = append(varint_nat(List.length(&2, AuthReal.ReplayEntry, replays)), enc_replays.go(replays))
      append([65, 83, 84, 49], append(s_part, r_part))

type OptBytesOut is Data:
  OptBytesOut{val: Maybe<&2, +List<U32>>, rest: Cursor.Cursor}

def rd_opt_fixed.wrap(ex: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, OptBytesOut>:
  match ex:
    case Cursor.CursorExact{bs, rest}: Done{OptBytesOut{Some{bs}, rest}}

def rd_opt_fixed(present: Bool, +width: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, OptBytesOut>:
  match present:
    case False{}: Done{OptBytesOut{None{}, cur}}
    case True{}: Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, OptBytesOut, rd_exact(width, width, cur), rd_opt_fixed.wrap)

type SessionOut is Data:
  SessionOut{session: AuthReal.AuthSession, rest: Cursor.Cursor}

def rd_session.s7(sn: +List<U32>, +flags: U32, pn: Maybe<&2, +List<U32>>, pk: Maybe<&2, +List<U32>>, lu: U64.U64, pol: AuthReal.CertificatePolicy, fl: FixedListOut) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match fl:
    case FixedListOut{used, rest}:
      Done{SessionOut{AuthReal.AuthSession{sn, pn, pk, has_bit(flags, 4), has_bit(flags, 8), has_bit(flags, 16), pol, lu, used}, rest}}

def rd_session.s6(sn: +List<U32>, +flags: U32, pn: Maybe<&2, +List<U32>>, pk: Maybe<&2, +List<U32>>, lu: U64.U64, po: PolicyOut) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match po:
    case PolicyOut{pol, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, FixedListOut, SessionOut, rd_fixed_list(256, 32, rest), fl => rd_session.s7(sn, flags, pn, pk, lu, pol, fl))

def rd_session.s5(sn: +List<U32>, +flags: U32, pn: Maybe<&2, +List<U32>>, pk: Maybe<&2, +List<U32>>, c5: Cursor.CursorU64) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match c5:
    case Cursor.CursorU64{lu, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, PolicyOut, SessionOut, rd_policy(rest), po => rd_session.s6(sn, flags, pn, pk, lu, po))

def rd_session.s4(sn: +List<U32>, +flags: U32, pn: Maybe<&2, +List<U32>>, o4: OptBytesOut) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match o4:
    case OptBytesOut{pk, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU64, SessionOut, rd_u64(rest), c5 => rd_session.s5(sn, flags, pn, pk, c5))

def rd_session.s3(sn: +List<U32>, +flags: U32, o3: OptBytesOut) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match o3:
    case OptBytesOut{pn, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, OptBytesOut, SessionOut, rd_opt_fixed(has_bit(flags, 2), 33, rest), o4 => rd_session.s4(sn, flags, pn, o4))

def rd_session.s2(sn: +List<U32>, c2: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match c2:
    case Cursor.CursorU32{+flags, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, OptBytesOut, SessionOut, rd_opt_fixed(has_bit(flags, 1), 32, rest), o3 => rd_session.s3(sn, flags, o3))

def rd_session.s1(c1: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  match c1:
    case Cursor.CursorExact{sn, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, SessionOut, rd_u8(rest), c2 => rd_session.s2(sn, c2))

def rd_session(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, SessionOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, SessionOut, rd_exact(32, 32, cur), rd_session.s1)

type SessionsOut is Data:
  SessionsOut{sessions: +List<AuthReal.AuthSession>, rest: Cursor.Cursor}

def sess_out_val(so: SessionOut) -> AuthReal.AuthSession:
  match so:
    case SessionOut{s, _}: s

def sess_out_rest(so: SessionOut) -> Cursor.Cursor:
  match so:
    case SessionOut{_, rest}: rest

def rd_sessions.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<AuthReal.AuthSession>) -> Result<&2, &2, AuthReal.AuthRealError, SessionsOut>:
  match fuel:
    case 0n:
      Done{SessionsOut{List.reverse(&2, AuthReal.AuthSession, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, SessionsOut>:
        +so : SessionOut <- rd_session(cur)
        more : SessionsOut <- rd_sessions.loop(p, sess_out_rest(so), sess_out_val(so) <> acc)
        return more

type ReplaysOut is Data:
  ReplaysOut{replays: +List<AuthReal.ReplayEntry>, rest: Cursor.Cursor}

type ReplayOne is Data:
  ReplayOne{item: AuthReal.ReplayEntry, rest: Cursor.Cursor}

def rep_one_val(r: ReplayOne) -> AuthReal.ReplayEntry:
  match r:
    case ReplayOne{item, _}: item

def rep_one_rest(r: ReplayOne) -> Cursor.Cursor:
  match r:
    case ReplayOne{_, rest}: rest

def rd_one_replay.s2(pk: +List<U32>, c2: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, ReplayOne>:
  match c2:
    case Cursor.CursorExact{n, rest}:
      Done{ReplayOne{AuthReal.ReplayEntry{pk, n}, rest}}

def rd_one_replay.s1(c1: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, ReplayOne>:
  match c1:
    case Cursor.CursorExact{pk, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, ReplayOne, rd_exact(32, 32, rest), c2 => rd_one_replay.s2(pk, c2))

def rd_one_replay(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, ReplayOne>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, ReplayOne, rd_exact(33, 33, cur), rd_one_replay.s1)

def rd_replays.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<AuthReal.ReplayEntry>) -> Result<&2, &2, AuthReal.AuthRealError, ReplaysOut>:
  match fuel:
    case 0n:
      Done{ReplaysOut{List.reverse(&2, AuthReal.ReplayEntry, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, ReplaysOut>:
        +one : ReplayOne <- rd_one_replay(cur)
        more : ReplaysOut <- rd_replays.loop(p, rep_one_rest(one), rep_one_val(one) <> acc)
        return more

def parse_state.s4(sessions: +List<AuthReal.AuthSession>, ro: ReplaysOut) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>:
  match ro:
    case ReplaysOut{replays, Cursor.Cursor{Nil{}}}: Done{AuthReal.AuthState{sessions, replays}}
    case _: Fail{AuthReal.InvalidTranscript{}}

def parse_state.s3(sessions: +List<AuthReal.AuthSession>, c3: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>:
  match c3:
    case Cursor.CursorU32{rcount, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, ReplaysOut, AuthReal.AuthState, rd_replays.loop(U32.to_nat(rcount), rest, Nil{}), ro => parse_state.s4(sessions, ro))

def parse_state.s2(so: SessionsOut) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>:
  match so:
    case SessionsOut{sessions, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, AuthReal.AuthState, rd_varint(256, rest), c3 => parse_state.s3(sessions, c3))

def parse_state.s1(c1: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>:
  match c1:
    case Cursor.CursorU32{scount, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, SessionsOut, AuthReal.AuthState, rd_sessions.loop(U32.to_nat(scount), rest, Nil{}), parse_state.s2)

def parse_state.body(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, AuthReal.AuthState, rd_varint(64, cur), parse_state.s1)

def parse_state(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>:
  match bs:
    case Nil{}:
      Done{AuthReal.empty_state()}
    case 65 <> 83 <> 84 <> 49 <> tail:
      parse_state.body(Cursor.Cursor{tail})
    case _:
      Fail{AuthReal.InvalidTranscript{}}

# --- Certificate bundle & VerifiedCertificate list codecs ---------------------

def decode_one_cert(r: Result<&2, &2, Cert.RevealError, Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthReal.AuthRealError, Cert.CertificateWithKeyring>:
  match r:
    case Done{c}: Done{c}
    case Fail{_}: Fail{AuthReal.InvalidCertificate{}}

def parse_certs.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthReal.AuthRealError, +List<Cert.CertificateWithKeyring>>:
  match fuel:
    case 0n:
      match cur:
        case Cursor.Cursor{Nil{}}:
          Done{List.reverse(&2, Cert.CertificateWithKeyring, acc)}
        case _:
          Fail{AuthReal.InvalidCertificate{}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, +List<Cert.CertificateWithKeyring>>:
        +ex : Cursor.CursorExact <- rd_blob(64512, cur)
        env : Cert.CertificateWithKeyring <- decode_one_cert(Cert.decode_certificate_with_keyring(cur_ex_bytes(ex)))
        more : +List<Cert.CertificateWithKeyring> <- parse_certs.loop(p, cur_ex_rest(ex), env <> acc)
        return more

def parse_certs.go(c: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, +List<Cert.CertificateWithKeyring>>:
  match c:
    case Cursor.CursorU32{count, rest}:
      parse_certs.loop(U32.to_nat(count), rest, Nil{})

def parse_certs(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<Cert.CertificateWithKeyring>>:
  match bs:
    case Nil{}: Done{Nil{}}
    case _: Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, +List<Cert.CertificateWithKeyring>, rd_varint(32, Cursor.Cursor{bs}), parse_certs.go)

def enc_revealed_fields.go(fs: +List<Cert.RevealedField>) -> +List<U32>:
  match fs:
    case Nil{}: Nil{}
    case Cert.RevealedField{name, pt} <> t:
      append(framed(name), append(framed(pt), enc_revealed_fields.go(t)))

def enc_verified_cert.wire(r: Result<&2, &2, Cert.RevealError, +List<U32>>, +rfs: +List<Cert.RevealedField>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  match r:
    case Fail{_}: Fail{AuthReal.InvalidCertificate{}}
    case Done{wire}:
      Done{append(framed(wire), append(varint_nat(List.length(&2, Cert.RevealedField, rfs)), enc_revealed_fields.go(rfs)))}

def enc_verified_cert(vc: AuthReal.VerifiedCertificate) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  match vc:
    case AuthReal.VerifiedCertificate{cert, +rfs}:
      enc_verified_cert.wire(Cert.serialize_certificate_binary(cert), rfs)

def enc_verified_certs.go(vcs: +List<AuthReal.VerifiedCertificate>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  match vcs:
    case Nil{}: Done{Nil{}}
    case h <> t:
      do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
        eh : +List<U32> <- enc_verified_cert(h)
        et : +List<U32> <- enc_verified_certs.go(t)
        return append(eh, et)

def enc_verified_certs(+vcs: +List<AuthReal.VerifiedCertificate>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    body : +List<U32> <- enc_verified_certs.go(vcs)
    return append(varint_nat(List.length(&2, AuthReal.VerifiedCertificate, vcs)), body)

def opt_peer(bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match bs:
    case Nil{}: None{}
    case _: Some{bs}

# --- Sub-op reply encoders ----------------------------------------------------

def enc_start_out(out: AuthReal.HandshakeStartOut) -> +List<U32>:
  match out:
    case AuthReal.HandshakeStartOut{next_st, AuthReal.InitialRequestMsg{ver, lpub, s_nonce, pub_pol}}:
      append(framed(enc_state(next_st)), append(framed(ver), append(lpub, append(s_nonce, framed(enc_policy(pub_pol))))))

def enc_init_req_out(out: AuthReal.InitialRequestOut) -> +List<U32>:
  match out:
    case AuthReal.InitialRequestOut{next_st, AuthReal.InitialResponseMsg{rver, lpub, rn, yn, _, rpol, sig}}:
      append(framed(enc_state(next_st)), append(framed(rver), append(lpub, append(rn, append(yn, append(framed(sig), framed(enc_policy(rpol))))))))

def enc_init_resp_out(out: AuthReal.InitialResponseOut) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  match out:
    case AuthReal.InitialResponseOut{next_st, pp, vcs}:
      do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
        vcs_bs : +List<U32> <- enc_verified_certs(vcs)
        return append(framed(enc_state(next_st)), append(pp, vcs_bs))

def enc_cert_req_send(out: AuthReal.CertRequestSendOut) -> +List<U32>:
  match out:
    case AuthReal.CertRequestSendOut{next_st, AuthReal.CertificateRequestMsg{ver, lpub, m_nonce, i_nonce, y_nonce, pub_pol, sig}}:
      append(framed(enc_state(next_st)), append(framed(ver), append(lpub, append(m_nonce, append(i_nonce, append(y_nonce, append(framed(sig), framed(enc_policy(pub_pol)))))))))

def enc_cert_req_recv(out: AuthReal.CertRequestRecvOut) -> +List<U32>:
  match out:
    case AuthReal.CertRequestRecvOut{next_st, pp, pub_pol}:
      append(framed(enc_state(next_st)), append(pp, framed(enc_policy(pub_pol))))

def enc_cert_resp_send(out: AuthReal.CertResponseSendOut) -> +List<U32>:
  match out:
    case AuthReal.CertResponseSendOut{next_st, AuthReal.CertificateResponseMsg{ver, lpub, m_nonce, i_nonce, y_nonce, _, sig}}:
      append(framed(enc_state(next_st)), append(framed(ver), append(lpub, append(m_nonce, append(i_nonce, append(y_nonce, framed(sig)))))))

def enc_cert_resp_recv(out: AuthReal.CertResponseRecvOut) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  match out:
    case AuthReal.CertResponseRecvOut{next_st, pp, vcs}:
      do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
        vcs_bs : +List<U32> <- enc_verified_certs(vcs)
        return append(framed(enc_state(next_st)), append(pp, vcs_bs))

def enc_gen_send(out: AuthReal.GeneralSendOut) -> +List<U32>:
  match out:
    case AuthReal.GeneralSendOut{next_st, AuthReal.GeneralMsg{ver, lpub, m_nonce, y_nonce, _, sig}}:
      append(framed(enc_state(next_st)), append(framed(ver), append(lpub, append(m_nonce, append(y_nonce, framed(sig))))))

def enc_gen_recv(out: AuthReal.VerifiedGeneral) -> +List<U32>:
  match out:
    case AuthReal.VerifiedGeneral{next_st, pp, verified_payload}:
      append(framed(enc_state(next_st)), append(pp, verified_payload))

# --- Sub-op handlers (0..9) ---------------------------------------------------

def sub_initiate(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, sn: +List<U32>, exp_peer: +List<U32>, pol_bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    pol : AuthReal.CertificatePolicy <- parse_policy_exact(pol_bs)
    out : AuthReal.HandshakeStartOut <- AuthReal.initiate_handshake(st, tm, priv, sn, opt_peer(exp_peer), pol)
    return enc_start_out(out)

def sub_recv_init_req(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, srv_nonce: +List<U32>, ver: +List<U32>, peer_pub: +List<U32>, peer_nonce: +List<U32>, pol_bs: +List<U32>, certs_bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    pol : AuthReal.CertificatePolicy <- parse_policy_exact(pol_bs)
    certs : +List<Cert.CertificateWithKeyring> <- parse_certs(certs_bs)
    req : AuthReal.InitialRequestMsg = AuthReal.InitialRequestMsg{ver, peer_pub, peer_nonce, AuthReal.empty_cert_policy()}
    out : AuthReal.InitialRequestOut <- AuthReal.receive_initial_request(st, tm, priv, srv_nonce, req, pol, certs)
    return enc_init_req_out(out)

def sub_recv_init_resp(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, ver: +List<U32>, peer_pub: +List<U32>, peer_nonce: +List<U32>, your_nonce: +List<U32>, certs_bs: +List<U32>, sig: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    certs : +List<Cert.CertificateWithKeyring> <- parse_certs(certs_bs)
    resp : AuthReal.InitialResponseMsg = AuthReal.InitialResponseMsg{ver, peer_pub, peer_nonce, your_nonce, certs, AuthReal.empty_cert_policy(), sig}
    out : AuthReal.InitialResponseOut <- AuthReal.receive_initial_response(st, tm, priv, resp)
    res : +List<U32> <- enc_init_resp_out(out)
    return res

def sub_send_cert_req(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, sn: +List<U32>, mn: +List<U32>, pol_bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    pol : AuthReal.CertificatePolicy <- parse_policy_exact(pol_bs)
    out : AuthReal.CertRequestSendOut <- AuthReal.send_certificate_request(st, tm, priv, sn, mn, pol)
    return enc_cert_req_send(out)

def sub_recv_cert_req(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, ver: +List<U32>, peer_pub: +List<U32>, mn: +List<U32>, yn: +List<U32>, pol_bs: +List<U32>, sig: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    pol : AuthReal.CertificatePolicy <- parse_policy_exact(pol_bs)
    msg : AuthReal.CertificateRequestMsg = AuthReal.CertificateRequestMsg{ver, peer_pub, mn, Nil{}, yn, pol, sig}
    out : AuthReal.CertRequestRecvOut <- AuthReal.receive_certificate_request(st, tm, priv, msg)
    return enc_cert_req_recv(out)

def sub_send_cert_resp(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, sn: +List<U32>, mn: +List<U32>, certs_bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    certs : +List<Cert.CertificateWithKeyring> <- parse_certs(certs_bs)
    out : AuthReal.CertResponseSendOut <- AuthReal.send_certificate_response(st, tm, priv, sn, mn, certs)
    return enc_cert_resp_send(out)

def sub_recv_cert_resp(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, ver: +List<U32>, peer_pub: +List<U32>, mn: +List<U32>, yn: +List<U32>, certs_bs: +List<U32>, sig: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    certs : +List<Cert.CertificateWithKeyring> <- parse_certs(certs_bs)
    msg : AuthReal.CertificateResponseMsg = AuthReal.CertificateResponseMsg{ver, peer_pub, mn, Nil{}, yn, certs, sig}
    out : AuthReal.CertResponseRecvOut <- AuthReal.receive_certificate_response(st, tm, priv, msg)
    res : +List<U32> <- enc_cert_resp_recv(out)
    return res

def sub_send_general(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, sn: +List<U32>, mn: +List<U32>, payload: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    out : AuthReal.GeneralSendOut <- AuthReal.send_general_message(st, tm, priv, sn, mn, payload)
    return enc_gen_send(out)

def sub_recv_general(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, ver: +List<U32>, peer_pub: +List<U32>, mn: +List<U32>, yn: +List<U32>, payload: +List<U32>, sig: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    msg : AuthReal.GeneralMsg = AuthReal.GeneralMsg{ver, peer_pub, mn, yn, payload, sig}
    out : AuthReal.VerifiedGeneral <- AuthReal.receive_general_message(st, tm, priv, msg)
    return enc_gen_recv(out)

def sub_set_rev_view(st_bs: +List<U32>, sn: +List<U32>, rev_bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    view : Cert.RevocationView <- parse_rev_view_exact(rev_bs)
    next_st : AuthReal.AuthState <- AuthReal.set_session_revocation_view(st, sn, view)
    return framed(enc_state(next_st))

def call_brc103(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0], st, tm, priv, sn, exp_peer, pol]:
      bytes_reply(sub_initiate(st, tm, priv, sn, exp_peer, pol))
    case [[1], st, tm, priv, srv_nonce, ver, peer_pub, peer_nonce, pol, certs]:
      bytes_reply(sub_recv_init_req(st, tm, priv, srv_nonce, ver, peer_pub, peer_nonce, pol, certs))
    case [[2], st, tm, priv, ver, peer_pub, peer_nonce, yn, certs, sig]:
      bytes_reply(sub_recv_init_resp(st, tm, priv, ver, peer_pub, peer_nonce, yn, certs, sig))
    case [[3], st, tm, priv, sn, mn, pol]:
      bytes_reply(sub_send_cert_req(st, tm, priv, sn, mn, pol))
    case [[4], st, tm, priv, ver, peer_pub, mn, yn, pol, sig]:
      bytes_reply(sub_recv_cert_req(st, tm, priv, ver, peer_pub, mn, yn, pol, sig))
    case [[5], st, tm, priv, sn, mn, certs]:
      bytes_reply(sub_send_cert_resp(st, tm, priv, sn, mn, certs))
    case [[6], st, tm, priv, ver, peer_pub, mn, yn, certs, sig]:
      bytes_reply(sub_recv_cert_resp(st, tm, priv, ver, peer_pub, mn, yn, certs, sig))
    case [[7], st, tm, priv, sn, mn, payload]:
      bytes_reply(sub_send_general(st, tm, priv, sn, mn, payload))
    case [[8], st, tm, priv, ver, peer_pub, mn, yn, payload, sig]:
      bytes_reply(sub_recv_general(st, tm, priv, ver, peer_pub, mn, yn, payload, sig))
    case [[9], st, sn, rev]:
      bytes_reply(sub_set_rev_view(st, sn, rev))
    case _:
      [1]

# ==============================================================================
# BRC-104 HTTP transport bridge (OP_BRC104 = 74, bsv-av1e.63)
# Exposes signed HTTP request/response preimage framing, verification, and
# canonical signed-header projection over AST1 AuthState.
# ==============================================================================

type HeaderOneOut is Data:
  HeaderOneOut{hdr: Auth.AuthHeader, rest: Cursor.Cursor}

def hdr_one_val(h: HeaderOneOut) -> Auth.AuthHeader:
  match h:
    case HeaderOneOut{hdr, _}: hdr

def hdr_one_rest(h: HeaderOneOut) -> Cursor.Cursor:
  match h:
    case HeaderOneOut{_, rest}: rest

def rd_one_hdr.val(name: +List<U32>, ex: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, HeaderOneOut>:
  match ex:
    case Cursor.CursorExact{val, rest}: Done{HeaderOneOut{Auth.AuthHeader{name, val}, rest}}

def rd_one_hdr.key(ex: Cursor.CursorExact) -> Result<&2, &2, AuthReal.AuthRealError, HeaderOneOut>:
  match ex:
    case Cursor.CursorExact{name, rest}:
      Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, HeaderOneOut, rd_blob(4096, rest), ex2 => rd_one_hdr.val(name, ex2))

def rd_one_hdr(cur: Cursor.Cursor) -> Result<&2, &2, AuthReal.AuthRealError, HeaderOneOut>:
  Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorExact, HeaderOneOut, rd_blob(64, cur), rd_one_hdr.key)

def rd_headers.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<Auth.AuthHeader>) -> Result<&2, &2, AuthReal.AuthRealError, +List<Auth.AuthHeader>>:
  match fuel:
    case 0n:
      match cur:
        case Cursor.Cursor{Nil{}}: Done{List.reverse(&2, Auth.AuthHeader, acc)}
        case _: Fail{AuthReal.InvalidHttpFrame{}}
    case 1n+p:
      do Result<&2, &2, AuthReal.AuthRealError, +List<Auth.AuthHeader>>:
        +one : HeaderOneOut <- rd_one_hdr(cur)
        more : +List<Auth.AuthHeader> <- rd_headers.loop(p, hdr_one_rest(one), hdr_one_val(one) <> acc)
        return more

def rd_headers.go(c: Cursor.CursorU32) -> Result<&2, &2, AuthReal.AuthRealError, +List<Auth.AuthHeader>>:
  match c:
    case Cursor.CursorU32{count, rest}:
      rd_headers.loop(U32.to_nat(count), rest, Nil{})

def parse_headers(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<Auth.AuthHeader>>:
  match bs:
    case Nil{}: Done{Nil{}}
    case _: Result.bind(&2, &2, AuthReal.AuthRealError, Cursor.CursorU32, +List<Auth.AuthHeader>, rd_varint(256, Cursor.Cursor{bs}), rd_headers.go)

def enc_headers.go(hs: +List<Auth.AuthHeader>) -> +List<U32>:
  match hs:
    case Nil{}: Nil{}
    case Auth.AuthHeader{name, val} <> t:
      append(framed(Auth.lowercase_bytes(name)), append(framed(val), enc_headers.go(t)))

def enc_headers(+hs: +List<Auth.AuthHeader>) -> +List<U32>:
  append(varint_nat(List.length(&2, Auth.AuthHeader, hs)), enc_headers.go(hs))

def opt_from_flag(flag: +List<U32>, bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, Maybe<&2, +List<U32>>>:
  match flag:
    case [0]: Done{None{}}
    case [1]: Done{Some{bs}}
    case _: Fail{AuthReal.InvalidHttpFrame{}}

def parse_status_u32(bs: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, U32>:
  match bs:
    case [a, b, c, d]: Done{read_u32_le(a, b, c, d)}
    case _: Fail{AuthReal.InvalidHttpFrame{}}

def enc_sign_http_req_out(out: AuthReal.SignedHttpRequest, +signed_hdrs: +List<Auth.AuthHeader>) -> +List<U32>:
  match out:
    case AuthReal.SignedHttpRequest{next_st, AuthReal.GeneralMsg{ver, lpub, mn, yn, _, sig}, preimage}:
      append(framed(enc_state(next_st)), append(framed(ver), append(lpub, append(mn, append(yn, append(framed(sig), append(framed(preimage), framed(enc_headers(signed_hdrs)))))))))

def enc_verify_http_req_out(out: AuthReal.AuthenticatedHttpRequest) -> +List<U32>:
  match out:
    case AuthReal.AuthenticatedHttpRequest{next_st, pp, Auth.HttpRequestAuth{_, _, path, _, hdrs, _}}:
      +signed_path = Auth.http_signing_path(path)
      +signed_hdrs = Auth.http_included_headers(hdrs, False{})
      append(framed(enc_state(next_st)), append(pp, append(framed(signed_path), framed(enc_headers(signed_hdrs)))))

def enc_sign_http_resp_out(out: AuthReal.SignedHttpResponse, +signed_hdrs: +List<Auth.AuthHeader>) -> +List<U32>:
  match out:
    case AuthReal.SignedHttpResponse{next_st, AuthReal.GeneralMsg{ver, lpub, mn, yn, _, sig}, preimage}:
      append(framed(enc_state(next_st)), append(framed(ver), append(lpub, append(mn, append(yn, append(framed(sig), append(framed(preimage), framed(enc_headers(signed_hdrs)))))))))

def enc_verify_http_resp_out(out: AuthReal.AuthenticatedHttpResponse) -> +List<U32>:
  match out:
    case AuthReal.AuthenticatedHttpResponse{next_st, pp, Auth.HttpResponseAuth{_, status, hdrs, _}}:
      +signed_hdrs = Auth.http_included_headers(hdrs, True{})
      append(framed(enc_state(next_st)), append(pp, append(u32_le(status), framed(enc_headers(signed_hdrs)))))

def sub_sign_http_req(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, sn: +List<U32>, mn: +List<U32>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>, qf: +List<U32>, qb: +List<U32>, hdrs_bs: +List<U32>, bf: +List<U32>, bb: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    q : Maybe<&2, +List<U32>> <- opt_from_flag(qf, qb)
    +hdrs : +List<Auth.AuthHeader> <- parse_headers(hdrs_bs)
    b : Maybe<&2, +List<U32>> <- opt_from_flag(bf, bb)
    req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{req_id, method, path, q, hdrs, b}
    out : AuthReal.SignedHttpRequest <- AuthReal.sign_http_request(st, tm, priv, sn, mn, req)
    return enc_sign_http_req_out(out, Auth.http_included_headers(hdrs, False{}))

def sub_verify_http_req(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, ver: +List<U32>, pp: +List<U32>, mn: +List<U32>, yn: +List<U32>, sig: +List<U32>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>, qf: +List<U32>, qb: +List<U32>, hdrs_bs: +List<U32>, bf: +List<U32>, bb: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    q : Maybe<&2, +List<U32>> <- opt_from_flag(qf, qb)
    hdrs : +List<Auth.AuthHeader> <- parse_headers(hdrs_bs)
    b : Maybe<&2, +List<U32>> <- opt_from_flag(bf, bb)
    req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{req_id, method, path, q, hdrs, b}
    out : AuthReal.AuthenticatedHttpRequest <- AuthReal.verify_http_request(st, tm, priv, req, ver, pp, mn, yn, sig)
    return enc_verify_http_req_out(out)

def sub_sign_http_resp(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, sn: +List<U32>, mn: +List<U32>, req_id: +List<U32>, status_bs: +List<U32>, hdrs_bs: +List<U32>, bf: +List<U32>, bb: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    status : U32 <- parse_status_u32(status_bs)
    +hdrs : +List<Auth.AuthHeader> <- parse_headers(hdrs_bs)
    b : Maybe<&2, +List<U32>> <- opt_from_flag(bf, bb)
    resp : Auth.HttpResponseAuth = Auth.HttpResponseAuth{req_id, status, hdrs, b}
    out : AuthReal.SignedHttpResponse <- AuthReal.sign_http_response(st, tm, priv, sn, mn, resp)
    return enc_sign_http_resp_out(out, Auth.http_included_headers(hdrs, True{}))

def sub_verify_http_resp(st_bs: +List<U32>, time_bs: +List<U32>, priv: +List<U32>, ver: +List<U32>, pp: +List<U32>, mn: +List<U32>, yn: +List<U32>, sig: +List<U32>, exp_req_id: +List<U32>, req_id: +List<U32>, status_bs: +List<U32>, hdrs_bs: +List<U32>, bf: +List<U32>, bb: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
  do Result<&2, &2, AuthReal.AuthRealError, +List<U32>>:
    st : AuthReal.AuthState <- parse_state(st_bs)
    tm : AuthReal.TimePolicy <- parse_time(time_bs)
    status : U32 <- parse_status_u32(status_bs)
    hdrs : +List<Auth.AuthHeader> <- parse_headers(hdrs_bs)
    b : Maybe<&2, +List<U32>> <- opt_from_flag(bf, bb)
    resp : Auth.HttpResponseAuth = Auth.HttpResponseAuth{req_id, status, hdrs, b}
    out : AuthReal.AuthenticatedHttpResponse <- AuthReal.verify_http_response(st, tm, priv, exp_req_id, resp, ver, pp, mn, yn, sig)
    return enc_verify_http_resp_out(out)

def call_brc104(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0], st, tm, priv, sn, mn, req_id, method, path, qf, qb, hdrs, bf, bb]:
      bytes_reply(sub_sign_http_req(st, tm, priv, sn, mn, req_id, method, path, qf, qb, hdrs, bf, bb))
    case [[1], st, tm, priv, ver, pp, mn, yn, sig, req_id, method, path, qf, qb, hdrs, bf, bb]:
      bytes_reply(sub_verify_http_req(st, tm, priv, ver, pp, mn, yn, sig, req_id, method, path, qf, qb, hdrs, bf, bb))
    case [[2], st, tm, priv, sn, mn, req_id, status_bs, hdrs, bf, bb]:
      bytes_reply(sub_sign_http_resp(st, tm, priv, sn, mn, req_id, status_bs, hdrs, bf, bb))
    case [[3], st, tm, priv, ver, pp, mn, yn, sig, exp_rid, req_id, status_bs, hdrs, bf, bb]:
      bytes_reply(sub_verify_http_resp(st, tm, priv, ver, pp, mn, yn, sig, exp_rid, req_id, status_bs, hdrs, bf, bb))
    case _:
      [1]
