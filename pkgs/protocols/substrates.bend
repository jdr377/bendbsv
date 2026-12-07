# ==============================================================================
# Wallet communication substrates (BRC-5, BRC-6, BRC-7, BRC-56)
# bsv-plan-cat-substrates
#
# WHAT THIS MODULE IS
#   The contract boundary for the four substrate documents: the HTTP wallet
#   interface (BRC-5), the XDM cross-document wallet bridge (BRC-6), the
#   window.CWI wallet injection (BRC-7) and the unified abstract messaging
#   layer (BRC-56). It implements: method/function names pinned from the
#   current interoperable set, envelope field validators, the shared
#   status:error JSON form, correlation (message id) bindings and
#   origin/session bindings for each substrate.
#
# WHAT THIS MODULE IS NOT
#   No HTTP client/server, no window injection, no message_port events,
#   no JSON encoding (no wire encoding is specified by the BRCs), no
#   authentication, no permission handling. Those stay in host adapters.
#   Parsing an envelope never proves authentication.
#
# String encoding: Bend `String` with exact match on literals; no invented
# wire formats; opaque fields (params, result payloads) are NOT decoded.
# ==============================================================================

import Base

type SubstrateKind is Data:
  SubstrateHttpBinary{}   # BRC-5 substrate 1: binary wallet wire (octet-stream)
  SubstrateHttpJson{}     # BRC-5 substrate 2: JSON wallet API
  SubstrateXdm{}          # BRC-6: parent-page wallet, child applications
  SubstrateWindowCwi{}    # BRC-7: window.CWI browser injection

type OriginBinding is Data:
  OriginBinding{origin: String, present: Bool}

type XdmRequest is Data:
  XdmRequest{ctype: String, is_invocation: Bool, id: String, call: String}

type XdmResponse is Data:
  XdmResponse{ctype: String, is_invocation: Bool, is_trusted: Bool, id: String, status: String, code: String, description: String, result_present: Bool}

type CwiErrorRecord is Data:
  CwiErrorRecord{status: String, code: String, description: String}

type HttpRequestRecord is Data:
  HttpRequestRecord{method: String, content_type: String, route: String, origin_present: Bool}

type SubstrateIoAvailability is Data:
  SubstrateIoUnavailable{}
  SubstrateIoAvailable{}

type CwiErrorCheck is Data:
  ErrorCheckOk{}
  ErrorCheckStatus{}
  ErrorCheckCode{}
  ErrorCheckDescription{}

# --------------------------------------------------------------------------
# String equality helper (exact literal match).
# --------------------------------------------------------------------------

def andb(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      b
    case False{}:
      False{}

def s_eq(+a: String, +b: String) -> Bool:
  match a:
    case SNil{}:
      match b:
        case SNil{}:
          True{}
        case _:
          False{}
    case SCon{Chr{x}, ra}:
      match b:
        case SNil{}:
          False{}
        case SCon{Chr{y}, rb}:
          andb(U32.is_eq(x, y), s_eq(ra, rb))

def or_bool(+a: Bool, +b: Bool) -> Bool:
  match a:
    case True{}:
      True{}
    case False{}:
      b

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

# Wire adapters supply decoded text. Reject values that cannot be encoded
# as Unicode scalar values when a request or reply consumes the string.
def scalar_text_ok(+s: String, ok: Bool) -> Bool:
  match s ok:
    case _ False{}:
      False{}
    case SNil{} True{}:
      True{}
    case SCon{Chr{code}, rest} True{}:
      scalar_text_ok(rest, U32.is_le(code, 1114111) && (U32.is_lt(code, 55296) || U32.is_gt(code, 57343)))

def string_nonempty(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case _:
      scalar_text_ok(s, True{})

# --------------------------------------------------------------------------
# The current interoperable method/function name table (BRC-5 routes, BRC-6
# call values, BRC-7 window functions; pinned from the BRC-5 table and
# BRC-100 method set). Only these 29 names are accepted; historical aliases
# (createCertificate, findCertificates, ninja.findCertificates) are rejected.
# --------------------------------------------------------------------------

def call_name_valid(+s: String) -> Bool:
  match s:
    case "createAction":
      True{}
    case "signAction":
      True{}
    case "abortAction":
      True{}
    case "listActions":
      True{}
    case "internalizeAction":
      True{}
    case "listOutputs":
      True{}
    case "relinquishOutput":
      True{}
    case "getPublicKey":
      True{}
    case "revealCounterpartyKeyLinkage":
      True{}
    case "revealSpecificKeyLinkage":
      True{}
    case "encrypt":
      True{}
    case "decrypt":
      True{}
    case "createHmac":
      True{}
    case "verifyHmac":
      True{}
    case "createSignature":
      True{}
    case "verifySignature":
      True{}
    case "acquireCertificate":
      True{}
    case "listCertificates":
      True{}
    case "proveCertificate":
      True{}
    case "relinquishCertificate":
      True{}
    case "discoverByIdentityKey":
      True{}
    case "discoverByAttributes":
      True{}
    case "isAuthenticated":
      True{}
    case "waitForAuthentication":
      True{}
    case "getHeight":
      True{}
    case "getHeaderForHeight":
      True{}
    case "getNetwork":
      True{}
    case "getVersion":
      True{}
    case _:
      False{}

def cwi_type_ok(+s: String) -> Bool:
  s_eq(s, "CWI")

def content_type_ok(+kind: SubstrateKind, +ct: String) -> Bool:
  match kind:
    case SubstrateHttpBinary{}:
      s_eq(ct, "application/octet-stream")
    case SubstrateHttpJson{}:
      s_eq(ct, "application/json")
    case SubstrateXdm{}:
      False{}
    case SubstrateWindowCwi{}:
      False{}

def window_cwi_name_ok(+s: String) -> Bool:
  call_name_valid(s)

# --------------------------------------------------------------------------
# BRC-56 JSON error form (status "error" + machine-readable "code" +
# human-readable "description"). Extensions may define new codes; this
# check pins the shared shape only.
# --------------------------------------------------------------------------

def error_status_ok(ok: Bool, +code: String, +description: String) -> Bool:
  match ok:
    case True{}:
      andb(string_nonempty(code), string_nonempty(description))
    case False{}:
      False{}

def error_record_ok(+e: CwiErrorRecord) -> Bool:
  match e:
    case CwiErrorRecord{status, code, description}:
      error_status_ok(s_eq(status, "error"), code, description)

def error_check_description(ok: Bool) -> CwiErrorCheck:
  match ok:
    case True{}:
      ErrorCheckOk{}
    case False{}:
      ErrorCheckDescription{}
def error_check_code(ok: Bool, +description: String) -> CwiErrorCheck:
  match ok:
    case True{}:
      error_check_description(string_nonempty(description))
    case False{}:
      ErrorCheckCode{}
def error_check_body(+code: String, +description: String) -> CwiErrorCheck:
  error_check_code(string_nonempty(code), description)
def error_check_status(ok: Bool, +code: String, +description: String) -> CwiErrorCheck:
  match ok:
    case True{}:
      error_check_body(code, description)
    case False{}:
      ErrorCheckStatus{}
def error_check(+e: CwiErrorRecord) -> CwiErrorCheck:
  match e:
    case CwiErrorRecord{status, code, description}:
      error_check_status(s_eq(status, "error"), code, description)

def error_check_str(+c: CwiErrorCheck) -> String:
  match c:
    case ErrorCheckOk{}:
      "ok"
    case ErrorCheckStatus{}:
      "invalid:status"
    case ErrorCheckCode{}:
      "invalid:code"
    case ErrorCheckDescription{}:
      "invalid:description"

# --------------------------------------------------------------------------
# HTTP substrate validation (BRC-5): POST /<BRC-100 methodName>, body framing
# per substrate, Originator only via the Origin header when available.
# --------------------------------------------------------------------------

type HttpRequestFault is Data:
  FaultOk{}
  FaultInvalidMethod{}
  FaultInvalidContentType{}
  FaultInvalidRoute{}

def http_fault_ok(+f: HttpRequestFault) -> Bool:
  match f:
    case FaultOk{}:
      True{}
    case _:
      False{}

def http_fault_str(+f: HttpRequestFault) -> String:
  match f:
    case FaultOk{}:
      "valid"
    case FaultInvalidMethod{}:
      "invalid:method"
    case FaultInvalidContentType{}:
      "invalid:content-type"
    case FaultInvalidRoute{}:
      "invalid:route"

def http_route_pick(ok: Bool) -> HttpRequestFault:
  match ok:
    case True{}:
      FaultOk{}
    case False{}:
      FaultInvalidRoute{}

def http_route_gate(+route: String) -> HttpRequestFault:
  http_route_pick(call_name_valid(route))

def http_ct_pick(ok: Bool, +route: String) -> HttpRequestFault:
  match ok:
    case True{}:
      http_route_gate(route)
    case False{}:
      FaultInvalidContentType{}

def http_ct_gate(+kind: SubstrateKind, +content_type: String, +route: String) -> HttpRequestFault:
  http_ct_pick(content_type_ok(kind, content_type), route)

def http_method_gate(ok: Bool, +kind: SubstrateKind, +content_type: String, +route: String) -> HttpRequestFault:
  match ok:
    case True{}:
      http_ct_gate(kind, content_type, route)
    case False{}:
      FaultInvalidMethod{}

def http_request_validate(+kind: SubstrateKind, +r: HttpRequestRecord) -> HttpRequestFault:
  match r:
    case HttpRequestRecord{method, content_type, route, _}:
      http_method_gate(s_eq(method, "POST"), kind, content_type, route)

def http_request_ok(+kind: SubstrateKind, +r: HttpRequestRecord) -> Bool:
  http_fault_ok(http_request_validate(kind, r))

# --------------------------------------------------------------------------
# XDM envelope validation and binding decision (BRC-6).
# --------------------------------------------------------------------------

type CwiBinding is Data:
  BindingOk{}
  BindingWrongType{}
  BindingInvocationEcho{}
  BindingUntrusted{}
  BindingIdMismatch{}
  BindingExclusive{}
  BindingMalformed{}

def cwi_binding_str(+b: CwiBinding) -> String:
  match b:
    case BindingOk{}:
      "ok"
    case BindingWrongType{}:
      "wrong-type"
    case BindingInvocationEcho{}:
      "echo"
    case BindingUntrusted{}:
      "untrusted"
    case BindingIdMismatch{}:
      "id-mismatch"
    case BindingExclusive{}:
      "exclusive"
    case BindingMalformed{}:
      "malformed"

def xdm_invocation_step(type_ok: Bool, inv_ok: Bool, +id: String, +call: String) -> Bool:
  andb(andb(type_ok, inv_ok), andb(string_nonempty(id), call_name_valid(call)))

def xdm_invocation_ok(+r: XdmRequest) -> Bool:
  match r:
    case XdmRequest{ctype, is_invocation, id, call}:
      xdm_invocation_step(cwi_type_ok(ctype), is_invocation, id, call)

def origin_binding_present(+o: OriginBinding) -> Bool:
  match o:
    case OriginBinding{_, present}:
      present

def binding_not_both(result_present: Bool) -> CwiBinding:
  match result_present:
    case True{}:
      BindingExclusive{}
    case False{}:
      BindingOk{}

def binding_error_ok(ok: Bool, result_present: Bool) -> CwiBinding:
  match ok:
    case True{}:
      binding_not_both(result_present)
    case False{}:
      BindingExclusive{}

def binding_result_ok(result_present: Bool) -> CwiBinding:
  match result_present:
    case True{}:
      BindingOk{}
    case False{}:
      BindingExclusive{}

def binding_payload_kind(is_error: Bool, +code: String, +description: String, result_present: Bool) -> CwiBinding:
  match is_error:
    case True{}:
      binding_error_ok(error_status_ok(True{}, code, description), result_present)
    case False{}:
      binding_result_ok(result_present)

def binding_payload.checked(+status: String, +code: String, +description: String, result_present: Bool, checked: Bool) -> CwiBinding:
  match checked:
    case False{}:
      BindingMalformed{}
    case True{}:
      binding_payload_kind(s_eq(status, "error"), code, description, result_present)

def binding_payload(+status: String, +code: String, +description: String, result_present: Bool) -> CwiBinding:
  binding_payload.checked(status, code, description, result_present, scalar_text_ok(status, True{}) && scalar_text_ok(code, True{}) && scalar_text_ok(description, True{}))

def binding_id_ok(ok: Bool, +status: String, +code: String, +description: String, result_present: Bool) -> CwiBinding:
  match ok:
    case True{}:
      binding_payload(status, code, description, result_present)
    case False{}:
      BindingIdMismatch{}

def binding_id(+id: String, +status: String, +code: String, +description: String, result_present: Bool, +sent_id: String) -> CwiBinding:
  binding_id_ok(string_nonempty(id) && s_eq(id, sent_id), status, code, description, result_present)

def binding_trust(is_trusted: Bool, +id: String, +status: String, +code: String, +description: String, result_present: Bool, +sent_id: String) -> CwiBinding:
  match is_trusted:
    case True{}:
      binding_id(id, status, code, description, result_present, sent_id)
    case False{}:
      BindingUntrusted{}

def binding_echo(is_invocation: Bool, is_trusted: Bool, +id: String, +status: String, +code: String, +description: String, result_present: Bool, +sent_id: String) -> CwiBinding:
  match is_invocation:
    case True{}:
      BindingInvocationEcho{}
    case False{}:
      binding_trust(is_trusted, id, status, code, description, result_present, sent_id)

def binding_type_ok(ok: Bool, is_invocation: Bool, is_trusted: Bool, +id: String, +status: String, +code: String, +description: String, result_present: Bool, +sent_id: String) -> CwiBinding:
  match ok:
    case True{}:
      binding_echo(is_invocation, is_trusted, id, status, code, description, result_present, sent_id)
    case False{}:
      BindingWrongType{}

def binding_type(+ctype: String, is_invocation: Bool, is_trusted: Bool, +id: String, +status: String, +code: String, +description: String, result_present: Bool, +sent_id: String) -> CwiBinding:
  binding_type_ok(cwi_type_ok(ctype), is_invocation, is_trusted, id, status, code, description, result_present, sent_id)

def binding_decide_resp(sent: XdmRequest, +ctype: String, is_invocation: Bool, is_trusted: Bool, +id: String, +status: String, +code: String, +description: String, result_present: Bool) -> CwiBinding:
  match sent:
    case XdmRequest{_, _, sent_id, _}:
      binding_type(ctype, is_invocation, is_trusted, id, status, code, description, result_present, sent_id)

def binding_decide(sent: XdmRequest, resp: XdmResponse) -> CwiBinding:
  match resp:
    case XdmResponse{ctype, is_invocation, is_trusted, id, status, code, description, result_present}:
      binding_decide_resp(sent, ctype, is_invocation, is_trusted, id, status, code, description, result_present)

# --------------------------------------------------------------------------
# Ports: externally performed operations are typed unavailable results.
# --------------------------------------------------------------------------

def substrate_io_availability_str(+p: SubstrateIoAvailability) -> String:
  match p:
    case SubstrateIoUnavailable{}:
      "unavailable"
    case SubstrateIoAvailable{}:
      "available"
