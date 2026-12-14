import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/common.bend as Common
import ../pkgs/protocols/auth.bend as Auth
import ../pkgs/protocols/certificates_real.bend as Cert
import ../pkgs/protocols/auth_real.bend as AuthReal

def nib_char.pick(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char.pick(n, U32.is_lt(n, 10))

def byte_str(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> t:
      SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), byte_str(t)}}

def err_str(e: AuthReal.AuthRealError) -> String:
  match e:
    case AuthReal.InvalidVersion{}:
      "InvalidVersion"
    case AuthReal.InvalidIdentityKey{}:
      "InvalidIdentityKey"
    case AuthReal.IdentityMismatch{}:
      "IdentityMismatch"
    case AuthReal.InvalidNonce{}:
      "InvalidNonce"
    case AuthReal.NonceEchoMismatch{}:
      "NonceEchoMismatch"
    case AuthReal.ReplayedNonce{}:
      "ReplayedNonce"
    case AuthReal.SessionNotFound{}:
      "SessionNotFound"
    case AuthReal.SessionNotAuthenticated{}:
      "SessionNotAuthenticated"
    case AuthReal.SessionExpired{}:
      "SessionExpired"
    case AuthReal.ClockViolation{}:
      "ClockViolation"
    case AuthReal.InvalidSignature{}:
      "InvalidSignature"
    case AuthReal.InvalidTranscript{}:
      "InvalidTranscript"
    case AuthReal.InvalidCertificate{}:
      "InvalidCertificate"
    case AuthReal.UntrustedCertificate{}:
      "UntrustedCertificate"
    case AuthReal.RevokedCertificate{}:
      "RevokedCertificate"
    case AuthReal.UnknownCertificateRevocation{}:
      "UnknownCertificateRevocation"
    case AuthReal.DisabledRevocationPolicyRequired{}:
      "DisabledRevocationPolicyRequired"
    case AuthReal.CertificatePolicyMismatch{}:
      "CertificatePolicyMismatch"
    case AuthReal.CertificateRequired{}:
      "CertificateRequired"
    case AuthReal.InvalidHttpFrame{}:
      "InvalidHttpFrame"
    case AuthReal.ResourceLimit{}:
      "ResourceLimit"
    case AuthReal.CryptoBackendError{}:
      "CryptoBackendError"

def bool_str(b: Bool) -> String:
  match b:
    case True{}:
      "1"
    case False{}:
      "0"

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

def expect(+id: String, +got: String, evalue: String) -> (String & Bool):
  verdict_go(id, String.eq(got, evalue), "mismatch:" ++ got)

def hex_copy(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case None{}:
      None{}
    case Some{bytes}:
      Some{Common.byte_list_copy(bytes)}

def decode_args.cons(head: Maybe<+List<U32>>, tail: Maybe<+List<+List<U32>>>) -> Maybe<+List<+List<U32>>>:
  match head tail:
    case Some{bytes} Some{rest}:
      Some{bytes <> rest}
    case _ _:
      None{}

def decode_args(args: +List<String>) -> Maybe<+List<+List<U32>>>:
  match args:
    case Nil{}:
      Some{Nil{}}
    case head <> tail:
      decode_args.cons(hex_copy(Bytes.from_hex(head)), decode_args(tail))

def opt_bytes(flag: +List<U32>, +bs: +List<U32>) -> Maybe<&2, +List<U32>>:
  match flag:
    case 1 <> Nil{}:
      Some{bs}
    case _:
      None{}

def u16_be(bs: +List<U32>) -> U32:
  match bs:
    case hi <> lo <> Nil{}:
      U32.add(U32.mul(hi, 256), lo)
    case _:
      0

def first_u8(bs: +List<U32>) -> U32:
  match bs:
    case b <> Nil{}:
      b
    case _:
      0

def base_time() -> AuthReal.TimePolicy:
  AuthReal.TimePolicy{U64.U64{1000, 0}, U64.U64{600, 0}, U64.U64{30, 0}}

def expired_time() -> AuthReal.TimePolicy:
  AuthReal.TimePolicy{U64.U64{2000, 0}, U64.U64{600, 0}, U64.U64{30, 0}}

def skew_time() -> AuthReal.TimePolicy:
  AuthReal.TimePolicy{U64.U64{900, 0}, U64.U64{600, 0}, U64.U64{30, 0}}

def flip_first_byte(bs: +List<U32>) -> +List<U32>:
  match bs:
    case Nil{}:
      [1]
    case +h <> t:
      Con{U32.xor(h, 1), t}

def opt_flip_first(m: Maybe<&2, +List<U32>>) -> Maybe<&2, +List<U32>>:
  match m:
    case None{}:
      Some{[1]}
    case Some{bs}:
      Some{flip_first_byte(bs)}

# --- Op 1: BRC-43 for_self agreement ---

def op_for_self.check(same: Bool, +sec: +List<U32>) -> String:
  match same:
    case True{}:
      "MATCH:" ++ byte_str(sec)
    case False{}:
      "MISMATCH"

def op_for_self.go(a: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>, b: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>) -> String:
  match a b:
    case Done{+pa} Done{+pb}:
      op_for_self.check(AuthReal.bytes_eq(pa, pb), pa)
    case Fail{e} _:
      err_str(e)
    case _ Fail{e}:
      err_str(e)

def op_for_self(+a_priv: +List<U32>, +b_priv: +List<U32>, +a_pub: +List<U32>, +b_pub: +List<U32>, +na: +List<U32>, +nb: +List<U32>) -> String:
  op_for_self.go(
    AuthReal.derive_auth_signing_public_key(a_priv, b_pub, na, nb, True{}),
    AuthReal.derive_auth_signing_public_key(b_priv, a_pub, na, nb, False{}))

# --- Ops 2..5: HTTP preimage encode & parse roundtrip ---

def res_bytes(r: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      byte_str(bs)
    case Fail{e}:
      err_str(e)

def op_http_req_rt.parsed(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.ParsedHttpRequest>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.ParsedHttpRequest{id, m, p, q, hdrs, b}}:
      "RT:" ++ res_bytes(AuthReal.encode_http_request_preimage(Auth.HttpRequestAuth{id, m, p, q, hdrs, b}))

def op_http_req_rt.enc(r: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{wire}:
      op_http_req_rt.parsed(AuthReal.parse_http_request_preimage(wire))

def op_http_resp_rt.parsed(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.ParsedHttpResponse>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.ParsedHttpResponse{id, st, hdrs, b}}:
      "RT:" ++ res_bytes(AuthReal.encode_http_response_preimage(Auth.HttpResponseAuth{id, st, hdrs, b}))

def op_http_resp_rt.enc(r: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{wire}:
      op_http_resp_rt.parsed(AuthReal.parse_http_response_preimage(wire))

# --- Op 6: Handshake + replay / wrong-identity / wrong-echo tests ---

def run_handshake_pair.res(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialResponseOut>) -> String:
  match r:
    case Done{AuthReal.InitialResponseOut{_, peer, _}}:
      "OK:" ++ byte_str(peer)
    case Fail{e}:
      err_str(e)

def op_handshake.second(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>, +accepted: AuthReal.AuthState, +a_priv: +List<U32>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.InitialRequestOut{_, +response}}:
      match response:
        case AuthReal.InitialResponseMsg{_, peer, fresh_nonce, challenge, _, _, signature}:
          +preimage = List.append(&2, U32, challenge, fresh_nonce)
          +valid = AuthReal.verify_auth_signature(a_priv, peer, challenge, fresh_nonce, preimage, signature)
          bool_str(valid) ++ ":" ++ run_handshake_pair.res(AuthReal.receive_initial_response(accepted, base_time(), a_priv, response))

def op_handshake.after_ir.accepted(identical: Bool, fresh_nonce: Bool, +st_a2: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +resp: AuthReal.InitialResponseMsg, +sig: +List<U32>) -> String:
  match identical fresh_nonce:
    case True{} _:
      run_handshake_pair.res(AuthReal.receive_initial_response(st_a2, base_time(), a_priv, resp))
    case False{} True{}:
      +req : AuthReal.InitialRequestMsg = AuthReal.InitialRequestMsg{AuthReal.default_version(), a_pub, a_nonce, AuthReal.empty_cert_policy()}
      +second = AuthReal.receive_initial_request(AuthReal.empty_state(), base_time(), b_priv, flip_first_byte(b_nonce), req, AuthReal.empty_cert_policy(), Nil{})
      op_handshake.second(second, st_a2, a_priv)
    case False{} False{}:
      +pre = List.append(&2, U32, a_nonce, b_nonce)
      +self_ok = AuthReal.verify_auth_signature_for_self(b_priv, a_pub, a_nonce, b_nonce, pre, sig)
      "OK:" ++ byte_str(sig) ++ ":" ++ bool_str(self_ok)

def op_handshake.after_ir.check(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialResponseOut>, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +resp: AuthReal.InitialResponseMsg, +sig: +List<U32>, +mode: U32) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.InitialResponseOut{st_a2, _, _}}:
      op_handshake.after_ir.accepted(U32.is_eq(mode, 2), U32.is_eq(mode, 4), st_a2, a_priv, b_priv, a_pub, a_nonce, b_nonce, resp, sig)

def op_handshake.after_ir.bad_echo(is_bad_echo: Bool, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +resp: AuthReal.InitialResponseMsg, +mode: U32) -> String:
  match is_bad_echo resp:
    case True{} AuthReal.InitialResponseMsg{v, pk, in_n, yn, cs, rcs, +sig}:
      +tampered : AuthReal.InitialResponseMsg = AuthReal.InitialResponseMsg{v, pk, in_n, flip_first_byte(yn), cs, rcs, sig}
      run_handshake_pair.res(AuthReal.receive_initial_response(st_a, base_time(), a_priv, tampered))
    case False{} AuthReal.InitialResponseMsg{v, pk, in_n, yn, cs, rcs, +sig}:
      op_handshake.after_ir.check(AuthReal.receive_initial_response(st_a, base_time(), a_priv, resp), a_priv, b_priv, a_pub, a_nonce, b_nonce, resp, sig, mode)

def op_handshake.after_ir(+st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +resp: AuthReal.InitialResponseMsg, +mode: U32) -> String:
  op_handshake.after_ir.bad_echo(U32.is_eq(mode, 3), st_a, a_priv, b_priv, a_pub, a_nonce, b_nonce, resp, mode)

def op_handshake.replay_ir2(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>) -> String:
  match r:
    case Done{_}:
      "UNEXPECTED_OK"
    case Fail{e}:
      err_str(e)

def op_handshake.replay_ir(r_ir: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>, +b_priv: +List<U32>, +b_nonce: +List<U32>, +req: AuthReal.InitialRequestMsg) -> String:
  match r_ir:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.InitialRequestOut{st_b, _}}:
      op_handshake.replay_ir2(AuthReal.receive_initial_request(st_b, base_time(), b_priv, flip_first_byte(b_nonce), req, AuthReal.empty_cert_policy(), Nil{}))

def op_handshake.dispatch(is_replay1: Bool, r_ir: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_pub: +List<U32>, +req: AuthReal.InitialRequestMsg, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +mode: U32) -> String:
  match is_replay1:
    case True{}:
      op_handshake.replay_ir(r_ir, b_priv, b_nonce, req)
    case False{}:
      match r_ir:
        case Fail{e}:
          err_str(e)
        case Done{AuthReal.InitialRequestOut{_, resp}}:
          op_handshake.after_ir(st_a, a_priv, b_priv, a_pub, a_nonce, b_nonce, resp, mode)

def op_handshake.start(r_start: Result<&2, &2, AuthReal.AuthRealError, AuthReal.HandshakeStartOut>, +a_priv: +List<U32>, +b_priv: +List<U32>, +c_priv: +List<U32>, +a_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +signer_is_c: Bool, +mode: U32) -> String:
  match r_start signer_is_c:
    case Fail{e} _:
      err_str(e)
    case Done{AuthReal.HandshakeStartOut{st_a, +req}} True{}:
      op_handshake.dispatch(U32.is_eq(mode, 1), AuthReal.receive_initial_request(AuthReal.empty_state(), base_time(), c_priv, b_nonce, req, AuthReal.empty_cert_policy(), Nil{}), st_a, a_priv, c_priv, a_pub, req, a_nonce, b_nonce, mode)
    case Done{AuthReal.HandshakeStartOut{st_a, +req}} False{}:
      op_handshake.dispatch(U32.is_eq(mode, 1), AuthReal.receive_initial_request(AuthReal.empty_state(), base_time(), b_priv, b_nonce, req, AuthReal.empty_cert_policy(), Nil{}), st_a, a_priv, b_priv, a_pub, req, a_nonce, b_nonce, mode)

def op_handshake.pin_pick(is_zero: Bool, +b_pub: +List<U32>) -> Maybe<&2, +List<U32>>:
  match is_zero:
    case True{}:
      None{}
    case False{}:
      Some{b_pub}

def op_handshake(+a_priv: +List<U32>, +b_priv: +List<U32>, +c_priv: +List<U32>, +a_pub: +List<U32>, +b_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +pin_mode: U32, +mode: U32) -> String:
  +expected_peer = op_handshake.pin_pick(U32.is_eq(pin_mode, 0), b_pub)
  op_handshake.start(
    AuthReal.initiate_handshake(AuthReal.empty_state(), base_time(), a_priv, a_nonce, expected_peer, AuthReal.empty_cert_policy()),
    a_priv, b_priv, c_priv, a_pub, a_nonce, b_nonce, U32.is_eq(pin_mode, 2), mode)

# --- Op 7: Full BRC-104 HTTP request/response flow + tamper/identity/replay/time tests ---

type HandshakePair is Data:
  HandshakePair{st_a: AuthReal.AuthState, st_b: AuthReal.AuthState}

def establish_session.a(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialResponseOut>, st_b: AuthReal.AuthState) -> Result<&2, &2, AuthReal.AuthRealError, HandshakePair>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{AuthReal.InitialResponseOut{st_a2, _, _}}:
      Done{HandshakePair{st_a2, st_b}}

def establish_session.b(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>, st_a: AuthReal.AuthState, +a_priv: +List<U32>) -> Result<&2, &2, AuthReal.AuthRealError, HandshakePair>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{AuthReal.InitialRequestOut{st_b, resp}}:
      establish_session.a(AuthReal.receive_initial_response(st_a, base_time(), a_priv, resp), st_b)

def establish_session.start(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.HandshakeStartOut>, +a_priv: +List<U32>, +b_priv: +List<U32>, +b_nonce: +List<U32>, +server_pol: AuthReal.CertificatePolicy) -> Result<&2, &2, AuthReal.AuthRealError, HandshakePair>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{AuthReal.HandshakeStartOut{st_a, req}}:
      establish_session.b(AuthReal.receive_initial_request(AuthReal.empty_state(), base_time(), b_priv, b_nonce, req, server_pol, Nil{}), st_a, a_priv)

def establish_session(+a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +client_pol: AuthReal.CertificatePolicy, +server_pol: AuthReal.CertificatePolicy) -> Result<&2, &2, AuthReal.AuthRealError, HandshakePair>:
  establish_session.start(
    AuthReal.initiate_handshake(AuthReal.empty_state(), base_time(), a_priv, a_nonce, None{}, client_pol),
    a_priv, b_priv, b_nonce, server_pol)

def auth_req_res(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>) -> String:
  match r:
    case Done{AuthReal.AuthenticatedHttpRequest{_, peer, _}}:
      "OK:" ++ byte_str(peer)
    case Fail{e}:
      err_str(e)

def auth_resp_res(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpResponse>) -> String:
  match r:
    case Done{AuthReal.AuthenticatedHttpResponse{_, peer, _}}:
      "OK:" ++ byte_str(peer)
    case Fail{e}:
      err_str(e)

def op_http_resp_check.mode(bad_status: Bool, bad_reqid: Bool, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +req_id: +List<U32>, +resp_ok: Auth.HttpResponseAuth, +resp_bad_status: Auth.HttpResponseAuth, +v: +List<U32>, +pk: +List<U32>, +mn: +List<U32>, +yn: +List<U32>, +sig: +List<U32>) -> String:
  match bad_status bad_reqid:
    case True{} _:
      auth_resp_res(AuthReal.verify_http_response(st_a, base_time(), a_priv, req_id, resp_bad_status, v, pk, mn, yn, sig))
    case False{} True{}:
      auth_resp_res(AuthReal.verify_http_response(st_a, base_time(), a_priv, flip_first_byte(req_id), resp_ok, v, pk, mn, yn, sig))
    case False{} False{}:
      auth_resp_res(AuthReal.verify_http_response(st_a, base_time(), a_priv, req_id, resp_ok, v, pk, mn, yn, sig))

def op_http_resp_check(r_sign: Result<&2, &2, AuthReal.AuthRealError, AuthReal.SignedHttpResponse>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +req_id: +List<U32>, +tamper: U32, +body: Maybe<&2, +List<U32>>) -> String:
  match r_sign:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.SignedHttpResponse{_, AuthReal.GeneralMsg{v, pk, mn, yn, _, sig}, _}}:
      # Middleware adds Content-Type and Accept to response headers; BRC-104 excludes them!
      +mw_hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{[67, 111, 110, 116, 101, 110, 116, 45, 84, 121, 112, 101], [116, 101, 120, 116, 47, 112, 108, 97, 105, 110]}, Auth.AuthHeader{[65, 99, 99, 101, 112, 116], [42, 47, 42]}, Auth.AuthHeader{[88, 45, 66, 83, 86, 45, 82, 101, 99, 101, 105, 112, 116], [111, 107]}]
      +resp_ok : Auth.HttpResponseAuth = Auth.HttpResponseAuth{req_id, 200, mw_hdrs, body}
      +resp_bad_status : Auth.HttpResponseAuth = Auth.HttpResponseAuth{req_id, 201, mw_hdrs, body}
      op_http_resp_check.mode(U32.is_eq(tamper, 8), U32.is_eq(tamper, 9), st_a, a_priv, req_id, resp_ok, resp_bad_status, v, pk, mn, yn, sig)

def op_http_flow.replay(r_v: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>, +b_priv: +List<U32>, +req: Auth.HttpRequestAuth, +v: +List<U32>, +pk: +List<U32>, +mn: +List<U32>, +yn: +List<U32>, +sig: +List<U32>) -> String:
  match r_v:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.AuthenticatedHttpRequest{st_b2, _, _}}:
      auth_req_res(AuthReal.verify_http_request(st_b2, base_time(), b_priv, req, v, pk, mn, yn, sig))

def op_http_flow.resp_phase(r_v: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +b_nonce: +List<U32>, +resp_nonce: +List<U32>, +req_id: +List<U32>, +tamper: U32) -> String:
  match r_v:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.AuthenticatedHttpRequest{st_b2, _, _}}:
      +body : Maybe<&2, +List<U32>> = Some{[123, 34, 100, 111, 110, 101, 34, 58, 49, 125]}
      +resp_hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{[88, 45, 66, 83, 86, 45, 82, 101, 99, 101, 105, 112, 116], [111, 107]}]
      +resp : Auth.HttpResponseAuth = Auth.HttpResponseAuth{req_id, 200, resp_hdrs, body}
      op_http_resp_check(AuthReal.sign_http_response(st_b2, base_time(), b_priv, b_nonce, resp_nonce, resp), st_a, a_priv, req_id, tamper, body)

def op_http_flow.forge(r_sig: Result<&2, &2, AuthReal.AuthRealError, +List<U32>>, +st_b: AuthReal.AuthState, +b_priv: +List<U32>, +req: Auth.HttpRequestAuth, +v: +List<U32>, +pk: +List<U32>, +mn: +List<U32>, +yn: +List<U32>) -> String:
  match r_sig:
    case Fail{e}:
      err_str(e)
    case Done{forged_sig}:
      auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, forged_sig))

type TamperMode is Data:
  TmClean{}
  TmResp{}
  TmProxyHdr{}
  TmBody{}
  TmPath{}
  TmMethod{}
  TmQuery{}
  TmHeader{}
  TmRespStatus{}
  TmRespReqId{}
  TmWrongId{}
  TmForgeSig{}
  TmReplay{}
  TmExpired{}
  TmSkew{}
  TmBad{}

def tm_pick(eq: Bool, yes: TamperMode, no: TamperMode) -> TamperMode:
  match eq:
    case True{}:
      yes
    case False{}:
      no

def parse_tamper(+t: U32) -> TamperMode:
  tm_pick(U32.is_eq(t, 0), TmClean{},
  tm_pick(U32.is_eq(t, 1), TmResp{},
  tm_pick(U32.is_eq(t, 2), TmProxyHdr{},
  tm_pick(U32.is_eq(t, 3), TmBody{},
  tm_pick(U32.is_eq(t, 4), TmPath{},
  tm_pick(U32.is_eq(t, 5), TmMethod{},
  tm_pick(U32.is_eq(t, 6), TmQuery{},
  tm_pick(U32.is_eq(t, 7), TmHeader{},
  tm_pick(U32.is_eq(t, 8), TmRespStatus{},
  tm_pick(U32.is_eq(t, 9), TmRespReqId{},
  tm_pick(U32.is_eq(t, 10), TmWrongId{},
  tm_pick(U32.is_eq(t, 11), TmForgeSig{},
  tm_pick(U32.is_eq(t, 12), TmReplay{},
  tm_pick(U32.is_eq(t, 13), TmExpired{},
  tm_pick(U32.is_eq(t, 14), TmSkew{}, TmBad{})))))))))))))))

def op_http_flow.apply(+req: Auth.HttpRequestAuth, tm: TamperMode, +st_a: AuthReal.AuthState, +st_b: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +c_priv: +List<U32>, +c_pub: +List<U32>, +b_pub: +List<U32>, +b_nonce: +List<U32>, +resp_nonce: +List<U32>, +v: +List<U32>, +pk: +List<U32>, +mn: +List<U32>, +yn: +List<U32>, +pre: +List<U32>, +sig: +List<U32>, +tamper: U32) -> String:
  match req:
    case Auth.HttpRequestAuth{+rid, +meth, +pth, +qry, +hdrs, +bdy}:
      match tm:
        case TmClean{}:
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig))
        case TmResp{}:
          op_http_flow.resp_phase(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig), st_a, a_priv, b_priv, b_nonce, resp_nonce, rid, tamper)
        case TmProxyHdr{}:
          +extra : +List<Auth.AuthHeader> = List.append(&2, Auth.AuthHeader, hdrs, [Auth.AuthHeader{[65, 99, 99, 101, 112, 116], [42, 47, 42]}, Auth.AuthHeader{[88, 45, 66, 83, 86, 45, 65, 117, 116, 104, 45, 69, 120, 116, 114, 97], [49]}])
          +req2 : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, qry, extra, bdy}
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req2, v, pk, mn, yn, sig))
        case TmBody{}:
          +req3 : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, qry, hdrs, opt_flip_first(bdy)}
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req3, v, pk, mn, yn, sig))
        case TmPath{}:
          +req4 : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, List.append(&2, U32, pth, [122]), qry, hdrs, bdy}
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req4, v, pk, mn, yn, sig))
        case TmMethod{}:
          +req5 : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, [80, 85, 84], pth, qry, hdrs, bdy}
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req5, v, pk, mn, yn, sig))
        case TmQuery{}:
          +req6 : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, Some{[63, 108, 105, 109, 105, 116, 61, 49, 49]}, hdrs, bdy}
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req6, v, pk, mn, yn, sig))
        case TmHeader{}:
          +hdrs7 : +List<Auth.AuthHeader> = [Auth.AuthHeader{[67, 111, 110, 116, 101, 110, 116, 45, 84, 121, 112, 101], [97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 106, 115, 111, 110]}, Auth.AuthHeader{[88, 45, 66, 83, 86, 45, 80, 97, 121, 109, 101, 110, 116], [112, 97, 121, 50]}]
          +req7 : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, qry, hdrs7, bdy}
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req7, v, pk, mn, yn, sig))
        case TmRespStatus{}:
          op_http_flow.resp_phase(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig), st_a, a_priv, b_priv, b_nonce, resp_nonce, rid, tamper)
        case TmRespReqId{}:
          op_http_flow.resp_phase(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig), st_a, a_priv, b_priv, b_nonce, resp_nonce, rid, tamper)
        case TmWrongId{}:
          auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, c_pub, mn, yn, sig))
        case TmForgeSig{}:
          op_http_flow.forge(AuthReal.sign_auth_message(c_priv, b_pub, mn, yn, pre), st_b, b_priv, req, v, pk, mn, yn)
        case TmReplay{}:
          op_http_flow.replay(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig), b_priv, req, v, pk, mn, yn, sig)
        case TmExpired{}:
          auth_req_res(AuthReal.verify_http_request(st_b, expired_time(), b_priv, req, v, pk, mn, yn, sig))
        case TmSkew{}:
          auth_req_res(AuthReal.verify_http_request(st_b, skew_time(), b_priv, req, v, pk, mn, yn, sig))
        case TmBad{}:
          "BAD_MODE"

def op_http_flow.signed(r_sign: Result<&2, &2, AuthReal.AuthRealError, AuthReal.SignedHttpRequest>, +st_b: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +c_priv: +List<U32>, +c_pub: +List<U32>, +b_pub: +List<U32>, +b_nonce: +List<U32>, +resp_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +tamper: U32) -> String:
  match r_sign:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.SignedHttpRequest{st_a2, AuthReal.GeneralMsg{v, pk, mn, yn, _, sig}, pre}}:
      op_http_flow.apply(
        req, parse_tamper(tamper),
        st_a2, st_b, a_priv, b_priv, c_priv, c_pub, b_pub, b_nonce, resp_nonce, v, pk, mn, yn, pre, sig, tamper)

def op_http_flow.sess(r_hs: Result<&2, &2, AuthReal.AuthRealError, HandshakePair>, +a_priv: +List<U32>, +b_priv: +List<U32>, +c_priv: +List<U32>, +c_pub: +List<U32>, +b_pub: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +req_nonce: +List<U32>, +resp_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +tamper: U32) -> String:
  match r_hs:
    case Fail{e}:
      err_str(e)
    case Done{HandshakePair{st_a, st_b}}:
      op_http_flow.signed(
        AuthReal.sign_http_request(st_a, base_time(), a_priv, a_nonce, req_nonce, req),
        st_b, a_priv, b_priv, c_priv, c_pub, b_pub, b_nonce, resp_nonce, req, tamper)

# --- Op 8: Real BRC-52/53 certificate exchange flows ---

def first_revealed(vcs: +List<AuthReal.VerifiedCertificate>) -> String:
  match vcs:
    case AuthReal.VerifiedCertificate{_, Cert.RevealedField{_, pt} <> _} <> _:
      "OK:" ++ byte_str(pt)
    case _:
      "NO_REVEALED_FIELD"

def op_cert_flow.after_http(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>, +vcs: +List<AuthReal.VerifiedCertificate>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{_}:
      first_revealed(vcs)

def op_cert_flow.unlock_http(r_sign: Result<&2, &2, AuthReal.AuthRealError, AuthReal.SignedHttpRequest>, +st_b: AuthReal.AuthState, +b_priv: +List<U32>, +req: Auth.HttpRequestAuth, +vcs: +List<AuthReal.VerifiedCertificate>) -> String:
  match r_sign:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.SignedHttpRequest{_, AuthReal.GeneralMsg{v, pk, mn, yn, _, sig}, _}}:
      op_cert_flow.after_http(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig), vcs)

def op_cert_flow.replay_cr(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertResponseRecvOut>) -> String:
  match r:
    case Done{_}:
      "UNEXPECTED_OK"
    case Fail{e}:
      err_str(e)

def op_cert_flow.refreshed(refreshed: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthState>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +vcs: +List<AuthReal.VerifiedCertificate>) -> String:
  match refreshed:
    case Fail{e}:
      err_str(e)
    case Done{state}:
      op_cert_flow.unlock_http(AuthReal.sign_http_request(st_a, base_time(), a_priv, a_nonce, http_nonce, req), state, b_priv, req, vcs)

def op_cert_flow.after_certificate(replay: Bool, refresh: Bool, +st_a: AuthReal.AuthState, +st_b: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +msg: AuthReal.CertificateResponseMsg, +vcs: +List<AuthReal.VerifiedCertificate>) -> String:
  match replay refresh:
    case True{} _:
      op_cert_flow.replay_cr(AuthReal.receive_certificate_response(st_b, base_time(), b_priv, msg))
    case False{} True{}:
      match msg:
        case AuthReal.CertificateResponseMsg{_, _, _, _, nonce, _, _}:
          +view : Cert.RevocationView = Cert.RevocationView{Nil{}, Nil{}}
          op_cert_flow.refreshed(AuthReal.set_session_revocation_view(st_b, nonce, view), st_a, a_priv, b_priv, a_nonce, http_nonce, req, vcs)
    case False{} False{}:
      op_cert_flow.unlock_http(AuthReal.sign_http_request(st_a, base_time(), a_priv, a_nonce, http_nonce, req), st_b, b_priv, req, vcs)

def op_cert_flow.recv_cr(r_recv: Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertResponseRecvOut>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +msg: AuthReal.CertificateResponseMsg, +mode: U32) -> String:
  match r_recv:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.CertResponseRecvOut{st_b2, _, vcs}}:
      op_cert_flow.after_certificate(U32.is_eq(mode, 11), U32.is_eq(mode, 12), st_a, st_b2, a_priv, b_priv, a_nonce, http_nonce, req, msg, vcs)

def op_cert_flow.sent_cr(r_send: Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertResponseSendOut>, +st_b: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +mode: U32) -> String:
  match r_send:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.CertResponseSendOut{st_a2, +msg}}:
      op_cert_flow.recv_cr(AuthReal.receive_certificate_response(st_b, base_time(), b_priv, msg), st_a2, a_priv, b_priv, a_nonce, http_nonce, req, msg, mode)

def op_cert_flow.mode01.a(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialResponseOut>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.InitialResponseOut{_, _, vcs}}:
      first_revealed(vcs)

def op_cert_flow.mode01.b(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>, +st_verifier: AuthReal.AuthState, +verifier_priv: +List<U32>) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.InitialRequestOut{_, resp}}:
      op_cert_flow.mode01.a(AuthReal.receive_initial_response(st_verifier, base_time(), verifier_priv, resp))

def op_cert_flow.mode01.start(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.HandshakeStartOut>, +subject_priv: +List<U32>, +verifier_priv: +List<U32>, +subj_nonce: +List<U32>, +env: Cert.CertificateWithKeyring) -> String:
  match r:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.HandshakeStartOut{st_verifier, req}}:
      op_cert_flow.mode01.b(
        AuthReal.receive_initial_request(AuthReal.empty_state(), base_time(), subject_priv, subj_nonce, req, AuthReal.empty_cert_policy(), [env]),
        st_verifier, verifier_priv)

def op_cert_flow.mode02.recv_req(r_recv: Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertRequestRecvOut>, +st_b: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +env: Cert.CertificateWithKeyring) -> String:
  match r_recv:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.CertRequestRecvOut{st_a2, _, _}}:
      op_cert_flow.sent_cr(AuthReal.send_certificate_response(st_a2, base_time(), a_priv, a_nonce, cr_nonce, [env]), st_b, a_priv, b_priv, a_nonce, http_nonce, req, 0)

def op_cert_flow.mode02.sent_req(r_send: Result<&2, &2, AuthReal.AuthRealError, AuthReal.CertRequestSendOut>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +env: Cert.CertificateWithKeyring) -> String:
  match r_send:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.CertRequestSendOut{st_b2, msg}}:
      op_cert_flow.mode02.recv_req(AuthReal.receive_certificate_request(st_a, base_time(), a_priv, msg), st_b2, a_priv, b_priv, a_nonce, cr_nonce, http_nonce, req, env)

def op_cert_flow.mode02.first_http(r_v: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>, +st_a: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +creq_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +pol: AuthReal.CertificatePolicy, +env: Cert.CertificateWithKeyring) -> String:
  match r_v:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.AuthenticatedHttpRequest{st_b_auth, _, _}}:
      # Now B's session is authenticated; B sends signed certificateRequest to A!
      op_cert_flow.mode02.sent_req(AuthReal.send_certificate_request(st_b_auth, base_time(), b_priv, b_nonce, creq_nonce, pol), st_a, a_priv, b_priv, a_nonce, cr_nonce, http_nonce, req, env)

def op_cert_flow.mode02.signed_first(r_s: Result<&2, &2, AuthReal.AuthRealError, AuthReal.SignedHttpRequest>, +st_b: AuthReal.AuthState, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +creq_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +pol: AuthReal.CertificatePolicy, +env: Cert.CertificateWithKeyring) -> String:
  match r_s:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.SignedHttpRequest{st_a2, AuthReal.GeneralMsg{v, pk, mn, yn, _, sig}, _}}:
      op_cert_flow.mode02.first_http(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig), st_a2, a_priv, b_priv, a_nonce, b_nonce, creq_nonce, cr_nonce, http_nonce, req, pol, env)

def op_cert_flow.mode02.hs(r_hs: Result<&2, &2, AuthReal.AuthRealError, HandshakePair>, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +creq_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +pol: AuthReal.CertificatePolicy, +env: Cert.CertificateWithKeyring) -> String:
  match r_hs:
    case Fail{e}:
      err_str(e)
    case Done{HandshakePair{st_a, st_b}}:
      op_cert_flow.mode02.signed_first(AuthReal.sign_http_request(st_a, base_time(), a_priv, a_nonce, flip_first_byte(http_nonce), req), st_b, a_priv, b_priv, a_nonce, b_nonce, creq_nonce, cr_nonce, http_nonce, req, pol, env)

def op_cert_flow.mode03.signed(r_s: Result<&2, &2, AuthReal.AuthRealError, AuthReal.SignedHttpRequest>, +st_b: AuthReal.AuthState, +b_priv: +List<U32>, +req: Auth.HttpRequestAuth) -> String:
  match r_s:
    case Fail{e}:
      err_str(e)
    case Done{AuthReal.SignedHttpRequest{_, AuthReal.GeneralMsg{v, pk, mn, yn, _, sig}, _}}:
      auth_req_res(AuthReal.verify_http_request(st_b, base_time(), b_priv, req, v, pk, mn, yn, sig))

def op_cert_flow.hs(r_hs: Result<&2, &2, AuthReal.AuthRealError, HandshakePair>, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +certs: +List<Cert.CertificateWithKeyring>, +is_before_cert: Bool, +mode: U32) -> String:
  match r_hs is_before_cert:
    case Fail{e} _:
      err_str(e)
    case Done{HandshakePair{st_a, st_b}} True{}:
      op_cert_flow.mode03.signed(AuthReal.sign_http_request(st_a, base_time(), a_priv, a_nonce, http_nonce, req), st_b, b_priv, req)
    case Done{HandshakePair{st_a, st_b}} False{}:
      op_cert_flow.sent_cr(AuthReal.send_certificate_response(st_a, base_time(), a_priv, a_nonce, cr_nonce, certs), st_b, a_priv, b_priv, a_nonce, http_nonce, req, mode)

def op_cert_flow.dispatch(is_m1: Bool, is_m2: Bool, is_empty: Bool, +a_priv: +List<U32>, +b_priv: +List<U32>, +a_nonce: +List<U32>, +b_nonce: +List<U32>, +creq_nonce: +List<U32>, +cr_nonce: +List<U32>, +http_nonce: +List<U32>, +req: Auth.HttpRequestAuth, +pol: AuthReal.CertificatePolicy, +env: Cert.CertificateWithKeyring, +is_before_cert: Bool, +mode: U32) -> String:
  match is_m1 is_m2 is_empty:
    case True{} _ _:
      # Mode 1: Client (b_priv = verifier) requests cert in initialRequest; Server (a_priv = subject) attaches cert in initialResponse!
      op_cert_flow.mode01.start(
        AuthReal.initiate_handshake(AuthReal.empty_state(), base_time(), b_priv, b_nonce, None{}, pol),
        a_priv, b_priv, a_nonce, env)
    case False{} True{} _:
      # Mode 2: Dynamic certificateRequest -> certificateResponse after initial auth
      op_cert_flow.mode02.hs(
        establish_session(a_priv, b_priv, a_nonce, b_nonce, AuthReal.empty_cert_policy(), AuthReal.empty_cert_policy()),
        a_priv, b_priv, a_nonce, b_nonce, creq_nonce, cr_nonce, http_nonce, req, pol, env)
    case False{} False{} True{}:
      # Empty cert list in certificateResponse
      op_cert_flow.hs(
        establish_session(a_priv, b_priv, a_nonce, b_nonce, AuthReal.empty_cert_policy(), pol),
        a_priv, b_priv, a_nonce, cr_nonce, http_nonce, req, Nil{}, is_before_cert, mode)
    case False{} False{} False{}:
      op_cert_flow.hs(
        establish_session(a_priv, b_priv, a_nonce, b_nonce, AuthReal.empty_cert_policy(), pol),
        a_priv, b_priv, a_nonce, cr_nonce, http_nonce, req, [env], is_before_cert, mode)

# --- Runner dispatch ---

type Op is Data:
  OpForSelf{}
  OpReqPre{}
  OpRespPre{}
  OpReqRt{}
  OpRespRt{}
  OpHandshake{}
  OpHttpFlow{}
  OpCertFlow{}
  OpUnknown{}

def parse_op(cap: String) -> Op:
  match cap:
    case "brc43-for-self":
      OpForSelf{}
    case "http-req-preimage":
      OpReqPre{}
    case "http-resp-preimage":
      OpRespPre{}
    case "http-req-roundtrip":
      OpReqRt{}
    case "http-resp-roundtrip":
      OpRespRt{}
    case "handshake":
      OpHandshake{}
    case "http-flow":
      OpHttpFlow{}
    case "cert-flow":
      OpCertFlow{}
    case _:
      OpUnknown{}

def fixture_disabled_policy(type_id: +List<U32>) -> +List<+List<U32>>:
  match type_id:
    case Nil{}:
      Nil{}
    case first <> tail:
      [first <> tail]

def fixture_observation_state(spent: Bool, unknown: Bool) -> Cert.RevocationOutpointState:
  match spent unknown:
    case True{} _:
      Cert.OutpointSpent{}
    case False{} True{}:
      Cert.OutpointUnknown{}
    case False{} False{}:
      Cert.OutpointUnspent{}

def fixture_observations(absent: Bool, conflicting: Bool, +txid: +List<U32>, +vout: U32, state: Cert.RevocationOutpointState) -> +List<Cert.RevocationObservation>:
  match absent conflicting:
    case True{} _:
      Nil{}
    case False{} True{}:
      [Cert.RevocationObservation{txid, vout, Cert.OutpointUnspent{}}, Cert.RevocationObservation{txid, vout, Cert.OutpointSpent{}}]
    case False{} False{}:
      [Cert.RevocationObservation{txid, vout, state}]

def fixture_certificate_policy(legacy: Bool, certifier: +List<U32>, type_id: +List<U32>, field: +List<U32>, serial: +List<U32>, view: Cert.RevocationView) -> AuthReal.CertificatePolicy:
  match legacy:
    case True{}:
      AuthReal.CertificatePolicy{[certifier], [AuthReal.RequestedCertType{type_id, [field]}], [serial]}
    case False{}:
      AuthReal.OutpointCertificatePolicy{[certifier], [AuthReal.RequestedCertType{type_id, [field]}], view}

def decoded(parsed: Maybe<+List<+List<U32>>>, op: Op, +id: String, expected: String) -> (String & Bool):
  match parsed op:
    case Some{a_priv <> b_priv <> a_pub <> b_pub <> na <> nb <> Nil{}} OpForSelf{}:
      expect(id, op_for_self(a_priv, b_priv, a_pub, b_pub, na, nb), expected)
    case Some{rid <> meth <> pth <> qf <> qry <> bf <> bdy <> h1n <> h1v <> h2n <> h2v <> h3n <> h3v <> h4n <> h4v <> Nil{}} OpReqPre{}:
      +hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{h1n, h1v}, Auth.AuthHeader{h2n, h2v}, Auth.AuthHeader{h3n, h3v}, Auth.AuthHeader{h4n, h4v}]
      +req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, opt_bytes(qf, qry), hdrs, opt_bytes(bf, bdy)}
      expect(id, res_bytes(AuthReal.encode_http_request_preimage(req)), expected)
    case Some{rid <> st <> bf <> bdy <> h1n <> h1v <> h2n <> h2v <> h3n <> h3v <> Nil{}} OpRespPre{}:
      +hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{h1n, h1v}, Auth.AuthHeader{h2n, h2v}, Auth.AuthHeader{h3n, h3v}]
      +resp : Auth.HttpResponseAuth = Auth.HttpResponseAuth{rid, u16_be(st), hdrs, opt_bytes(bf, bdy)}
      expect(id, res_bytes(AuthReal.encode_http_response_preimage(resp)), expected)
    case Some{rid <> meth <> pth <> qf <> qry <> bf <> bdy <> h1n <> h1v <> h2n <> h2v <> Nil{}} OpReqRt{}:
      +hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{h1n, h1v}, Auth.AuthHeader{h2n, h2v}]
      +req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, opt_bytes(qf, qry), hdrs, opt_bytes(bf, bdy)}
      expect(id, op_http_req_rt.enc(AuthReal.encode_http_request_preimage(req)), expected)
    case Some{rid <> st <> bf <> bdy <> h1n <> h1v <> Nil{}} OpRespRt{}:
      +hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{h1n, h1v}]
      +resp : Auth.HttpResponseAuth = Auth.HttpResponseAuth{rid, u16_be(st), hdrs, opt_bytes(bf, bdy)}
      expect(id, op_http_resp_rt.enc(AuthReal.encode_http_response_preimage(resp)), expected)
    case Some{a_priv <> b_priv <> c_priv <> a_pub <> b_pub <> na <> nb <> pin <> mode <> Nil{}} OpHandshake{}:
      expect(id, op_handshake(a_priv, b_priv, c_priv, a_pub, b_pub, na, nb, first_u8(pin), first_u8(mode)), expected)
    case Some{+a_priv <> +b_priv <> c_priv <> c_pub <> b_pub <> +na <> +nb <> rqn <> rsn <> rid <> meth <> pth <> qf <> qry <> bf <> bdy <> h1n <> h1v <> h2n <> h2v <> tamper <> Nil{}} OpHttpFlow{}:
      +hdrs : +List<Auth.AuthHeader> = [Auth.AuthHeader{h1n, h1v}, Auth.AuthHeader{h2n, h2v}]
      +req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, pth, opt_bytes(qf, qry), hdrs, opt_bytes(bf, bdy)}
      expect(id, op_http_flow.sess(establish_session(a_priv, b_priv, na, nb, AuthReal.empty_cert_policy(), AuthReal.empty_cert_policy()), a_priv, b_priv, c_priv, c_pub, b_pub, na, nb, rqn, rsn, req, first_u8(tamper)), expected)
    case Some{a_priv <> b_priv <> na <> nb <> creq_n <> cr_n <> http_n <> rid <> +tid <> +ser <> subj <> certifier <> txid <> vout <> f1n <> f1v <> f2n <> f2v <> csig <> kname <> kwrap <> pol_certifier <> pol_rev_flag <> pol_field <> mode <> obs_txid <> obs_vout <> disabled_type <> Nil{}} OpCertFlow{}:
      +cert : Cert.Certificate = Cert.Certificate{tid, ser, subj, certifier, txid, first_u8(vout), [Cert.CertField{f1n, f1v}, Cert.CertField{f2n, f2v}], csig}
      +env : Cert.CertificateWithKeyring = Cert.CertificateWithKeyring{cert, [Cert.KeyringEntry{kname, kwrap}]}
      +flag = first_u8(pol_rev_flag)
      +status = fixture_observation_state(U32.is_eq(flag, 1), U32.is_eq(flag, 2))
      +view : Cert.RevocationView = Cert.RevocationView{fixture_observations(U32.is_eq(flag, 3), U32.is_eq(flag, 5), obs_txid, first_u8(obs_vout), status), fixture_disabled_policy(disabled_type)}
      +pol = fixture_certificate_policy(U32.is_eq(flag, 4), pol_certifier, tid, pol_field, ser, view)
      +req : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, [80, 79, 83, 84], [47, 111, 107], None{}, Nil{}, Some{[49]}}
      +m = first_u8(mode)
      expect(id, op_cert_flow.dispatch(U32.is_eq(m, 1), U32.is_eq(m, 2), U32.is_eq(m, 10), a_priv, b_priv, na, nb, creq_n, cr_n, http_n, req, pol, env, U32.is_eq(m, 3), m), expected)
    case _ _:
      verdict_go(id, False{}, "invalid-auth-real-arguments")

def run_fields.expect(kind: String, id: String, cap: String, args: +List<String>, expected: String) -> (String & Bool):
  match kind:
    case "value":
      decoded(decode_args(args), parse_op(cap), id, expected)
    case _:
      verdict_go(id, False{}, "unknown-expected-kind")

def run_fields.header(fields: +List<String>, kind: String, expected: String) -> (String & Bool):
  match fields:
    case id <> cap <> args:
      run_fields.expect(kind, id, cap, args, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case expected <> kind <> tail:
      run_fields.header(List.reverse(&2, String, tail), kind, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(List.reverse(&2, String, split_pipe(line)))

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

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

def run_fixtures(file: File) -> IO(Unit):
  IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
          pair => fixture_loop(65536n, None{}, pair, 0n, 0n))

def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      run_fixtures(f)
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: auth_real_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case Nil{}:
          IO.bind(Unit, Unit, IO.print("usage: auth_real_runner <batch-file>\n"), u => IO.exit(2))
        case path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"), r => run_file(r))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), run_args)
