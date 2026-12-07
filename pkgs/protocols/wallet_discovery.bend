import Base
import ./common.bend as Common
import ../primitives/u64.bend as U64

# ==============================================================================
# BRC-185 / BRC-325 — wallet discovery, selection and permission surfaces
#           (bsv-plan-cat-wallet-discovery)
# References: ReferenceRepos/BRCs/wallet/0185.md (BRC-185 Wallet substrate)
#             ReferenceRepos/BRCs/wallet/0325.md (BRC-325 browser permission requests)
#             ReferenceRepos/BRCs/wallet/0100.md (BRC-100 core contract remains mandatory;
#                                                  negotiation of a subset prohibited)
#             ReferenceRepos/ts-stack/packages/sdk/src/wallet/substrates
#
# WHAT THIS MODULE IS
#   * Typed records and validators for the BRC-185 provider descriptor surface
#     (version, name, instanceLabel, vendor, continuityKey, endpoints) and the
#     pure negotiation decision applied at the handshake.
#   * Typed records for the selection request (automatic/ask/explicit).
#   * Typed records for the BRC-325 browser-permission state surface and the
#     pure primer/blocked decision the application MUST make before probing
#     loopback discovery addresses.
#   * Closed endpoint types for HTTP and named adapter-local ones; unknown or
#     out-of-profile types fail closed.
#   * UUIDv4-shaped instance ids and epochs checked structurally (16 bytes;
#     version nibble 4, variant nibble 0b10), never a length guess.
#
# WHAT THIS MODULE IS NOT
#   * Not a URL parser/serializer; origin serialization is an adapter duty.
#   * No signature verification (Ed25519 over the JCS transcript is a typed
#     unavailable port; `signature_verify_availability()` prints "unavailable").
#   * No network/reachability, no storage, no DOM access; reachability and
#     permission reads are typed ports with unavailable results.
#   * No BRC-100 method negotiation; the full 28 methods remain mandatory;
#     additive `getVersion` metadata stays with the caller.
# ==============================================================================

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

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

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, +eq: Bool) -> Bool:
  match a:
    case Nil{}:
      match b:
        case Nil{}:
          eq
        case _:
          False{}
    case +x <> xa:
      match b:
        case Nil{}:
          False{}
        case +y <> xb:
          bytes_eq.go(xa, xb, andb(eq, U32.is_eq(x, y)))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_len.go(+bs: +List<U32>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      bytes_len.go(t, (n + 1n : Nat))

def bytes_len(+bs: +List<U32>) -> Nat:
  bytes_len.go(bs, 0n)

def le_nat(a: Nat, b: Nat) -> Bool:
  match a:
    case 0n:
      True{}
    case 1n+p:
      match b:
        case 0n:
          False{}
        case 1n+q:
          le_nat(p, q)

def at_least_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(t, bytes_len(bs))

def at_most_n(t: Nat, +bs: +List<U32>) -> Bool:
  le_nat(bytes_len(bs), t)

def dot_dash(+c: U32) -> Bool:
  or_bool(U32.is_eq(c, 45), U32.is_eq(c, 46))

def is_az(+c: U32) -> Bool:
  andb(U32.is_ge(c, 97), U32.is_le(c, 122))

def is_digit(+c: U32) -> Bool:
  andb(U32.is_ge(c, 48), U32.is_le(c, 57))

def endpoint_id_ok_go(+id: +List<U32>, at_least: Bool, at_most: Bool, chars_ok: Bool) -> Bool:
  andb(andb(at_least, at_most), chars_ok)

def dot_dash_underscore(+c: U32) -> Bool:
  or_bool(or_bool(U32.is_eq(c, 45), U32.is_eq(c, 46)), U32.is_eq(c, 95))

# --------------------------------------------------------------------------
# UUIDs and vendor helpers
# --------------------------------------------------------------------------

def eq_nat.go(a: Nat, b: Nat, acc: Bool) -> Bool:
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

def vendor_ok_go(+v: +List<U32>, at_least: Bool, at_most: Bool, chars_ok: Bool, dotted: Bool) -> Bool:
  andb(andb(andb(at_least, at_most), chars_ok), dotted)

def has_dot(+v: +List<U32>) -> Bool:
  match v:
    case Nil{}:
      False{}
    case +h <> t:
      or_bool(U32.is_eq(h, 46), has_dot(t))

# --------------------------------------------------------------------------
# Endpoint types (closed)
# --------------------------------------------------------------------------

type EndpointType is Data:
  EpHttpWire{}
  EpHttpJson{}
  EpHttpsJson{}
  EpWindow{}
  EpXdm{}
  EpReactNative{}
  EpHttpsExtensionUri{}
  EpUnknown{}

type EndpointRecord is Data:
  Endpoint{id: +List<U32>, t: EndpointType, address: +List<U32>}

def endpoint_type_ok(+t: EndpointType) -> Bool:
  match t:
    case EpHttpWire{}:
      True{}
    case EpHttpJson{}:
      True{}
    case EpHttpsJson{}:
      True{}
    case EpWindow{}:
      True{}
    case EpXdm{}:
      True{}
    case EpReactNative{}:
      True{}
    case EpHttpsExtensionUri{}:
      True{}
    case _:
      False{}

type HandshakeDescriptor is Data:
  HandshakeDescriptor{version: U32, instance_id: +List<U32>, continuity_key: +List<U32>, origin: +List<U32>, challenge: +List<U32>, name: +List<U32>, instance_label: +List<U32>, vendor: +List<U32>, endpoints: +List<EndpointRecord>, epoch: +List<U32>}

type HandshakeDecision is Data:
  HandshakeMatched{}
  HandshakeMalformed{reason: String}
  HandshakeIncompatible{reason: String}

def handshake_decision_str(+d: HandshakeDecision) -> String:
  match d:
    case HandshakeMatched{}:
      "handshake-matched"
    case HandshakeMalformed{reason}:
      "handshake-malformed:" ++ reason
    case HandshakeIncompatible{reason}:
      "handshake-incompatible:" ++ reason

def version_match(v: U32) -> Bool:
  U32.is_eq(v, 1)

def name_ok(+name: +List<U32>) -> Bool:
  at_least_n(1n, name) && at_most_n(80n, name) && Common.bytes_ok(name)

def instance_label_ok(+label: +List<U32>) -> Bool:
  at_most_n(80n, label) && Common.bytes_ok(label)

def endpoint_problem_inner(+id: +List<U32>, +t: EndpointType, +address: +List<U32>, id_ok: Bool, type_ok: Bool, addr_ok: Bool) -> Maybe<&2, String>:
  match id_ok:
    case False{}:
      Some{"endpoint id"}
    case True{}:
      match type_ok:
        case False{}:
          Some{"endpoint type"}
        case True{}:
          match addr_ok:
            case True{}:
              None{}
            case False{}:
              Some{"endpoint address length"}

def decide_handshake.epoch(+epoch: +List<U32>, epoch_ok: Bool) -> HandshakeDecision:
  match epoch_ok:
    case False{}:
      HandshakeMalformed{"epoch length"}
    case True{}:
      HandshakeMatched{}

# --------------------------------------------------------------------------
# Selection request decision (BRC-185 §2)
# --------------------------------------------------------------------------

type SelectionMode is Data:
  ModeAutomatic{}
  ModeAsk{}
  ModeExplicit{}

type ConnectionRequestRecord is Data:
  ConnReq{application_context: +List<U32>, originator: +List<U32>, mode: SelectionMode, explicit_provider: Maybe<&2, +List<U32>>}

type SelectionDecision is Data:
  SelectionOk{reason: String}
  SelectionMalformed{reason: String}

def selection_decision_str(+d: SelectionDecision) -> String:
  match d:
    case SelectionOk{reason}:
      "selection-ok:" ++ reason
    case SelectionMalformed{reason}:
      "selection-malformed:" ++ reason

def connection_request_ok.go(+application_context: +List<U32>, +originator: +List<U32>) -> Bool:
  at_least_n(1n, application_context) && at_least_n(1n, originator) && Common.bytes_ok(application_context) && Common.bytes_ok(originator)

def provider_nonempty(+provider: +List<U32>) -> Bool:
  at_least_n(1n, provider) && Common.bytes_ok(provider)

def decide_selection.mode.bad(+mode: SelectionMode, +explicit_provider: Maybe<&2, +List<U32>>) -> SelectionDecision:
  SelectionMalformed{"empty application context or originator"}

def decide_selection.mode.ok(+mode: SelectionMode, provider_ok: Bool) -> SelectionDecision:
  match mode:
    case ModeAutomatic{}:
      SelectionOk{"automatic"}
    case ModeAsk{}:
      SelectionOk{"ask"}
    case ModeExplicit{}:
      match provider_ok:
        case True{}:
          SelectionOk{"explicit"}
        case False{}:
          SelectionMalformed{"missing provider in explicit mode"}

# --------------------------------------------------------------------------
# Browser permission state surface (BRC-325)
# --------------------------------------------------------------------------

type BrowserPermissionState is Data:
  PermissionGranted{}
  PermissionPrompt{}
  PermissionDenied{}
  PermissionUnknown{}

type BrowserPermissionRecord is Data:
  BrowserPerm{origin: +List<U32>, state: BrowserPermissionState}

type BrowserPermissionDecision is Data:
  ProbeAllowed{reason: String}
  PrimerRequired{reason: String}
  BlockedReport{}
  UnsupportedPermission{reason: String}

def browser_permission_decision_str(+d: BrowserPermissionDecision) -> String:
  match d:
    case ProbeAllowed{reason}:
      "probe-allowed"
    case PrimerRequired{reason}:
      "primer-required"
    case BlockedReport{}:
      "blocked-report"
    case UnsupportedPermission{reason}:
      "unsupported-permission:" ++ reason

def decide_browser_permission.state(+state: BrowserPermissionState) -> BrowserPermissionDecision:
  match state:
    case PermissionGranted{}:
      ProbeAllowed{"granted; scan is allowed"}
    case PermissionPrompt{}:
      PrimerRequired{"prompt; primer required before any probe"}
    case PermissionDenied{}:
      BlockedReport{}
    case PermissionUnknown{}:
      UnsupportedPermission{"unrecognized browser permission state"}

# --------------------------------------------------------------------------
# Host ports (reachability, permission read, storage, signature verify)
# --------------------------------------------------------------------------

type WalletDiscoveryPortAvailability is Data:
  WalletDiscoveryUnavailable{}
  WalletDiscoveryAvailable{}

def reachability_availability() -> WalletDiscoveryPortAvailability:
  WalletDiscoveryUnavailable{}

def permission_read_availability() -> WalletDiscoveryPortAvailability:
  WalletDiscoveryUnavailable{}

def storage_availability() -> WalletDiscoveryPortAvailability:
  WalletDiscoveryUnavailable{}

def signature_verify_availability() -> WalletDiscoveryPortAvailability:
  WalletDiscoveryUnavailable{}

def wallet_discovery_port_str(+p: WalletDiscoveryPortAvailability) -> String:
  match p:
    case WalletDiscoveryUnavailable{}:
      "unavailable"
    case WalletDiscoveryAvailable{}:
      "available"

def list_len.go(+bs: +List<EndpointRecord>, n: Nat) -> Nat:
  match bs:
    case Nil{}:
      n
    case +_ <> t:
      list_len.go(t, (n + 1n : Nat))

def list_len_ep(+bs: +List<EndpointRecord>) -> Nat:
  list_len.go(bs, 0n)

def lower_or_digit_or_dot_dash_go(+c: U32, +lge_a: Bool, +le_z: Bool, +lge_0: Bool, +le_9: Bool) -> Bool:
  or_bool(or_bool(andb(lge_a, le_z), andb(lge_0, le_9)), dot_dash(c))

def id_char(+c: U32) -> Bool:
  or_bool(or_bool(is_az(c), is_digit(c)), dot_dash_underscore(c))

def eq_nat_len(a: Nat, b: Nat) -> Bool:
  eq_nat.go(a, b, True{})

def connection_request_ok(+req: ConnectionRequestRecord) -> Bool:
  match req:
    case ConnReq{application_context, originator, _, _}:
      connection_request_ok.go(application_context, originator)

def provider_present(+p: Maybe<&2, +List<U32>>) -> Bool:
  match p:
    case None{}:
      False{}
    case Some{provider}:
      provider_nonempty(provider)

def decide_selection.mode(+mode: SelectionMode, +explicit_provider: Maybe<&2, +List<U32>>, req_ok: Bool, provider_ok: Bool) -> SelectionDecision:
  match req_ok:
    case False{}:
      decide_selection.mode.bad(mode, explicit_provider)
    case True{}:
      decide_selection.mode.ok(mode, provider_ok)

def decide_browser_permission.origin(+state: BrowserPermissionState, origin_ok: Bool) -> BrowserPermissionDecision:
  match origin_ok:
    case False{}:
      UnsupportedPermission{"empty origin"}
    case True{}:
      decide_browser_permission.state(state)

def lower_or_digit_or_dot_dash(+c: U32) -> Bool:
  lower_or_digit_or_dot_dash_go(c, U32.is_ge(c, 97), U32.is_le(c, 122), U32.is_ge(c, 48), U32.is_le(c, 57))

def id_chars_ok_go(+id: +List<U32>, ok: Bool) -> Bool:
  match id:
    case Nil{}:
      ok
    case +h <> t:
      id_chars_ok_go(t, andb(ok, id_char(h)))

def decide_selection.provider(+mode: SelectionMode, +explicit_provider: Maybe<&2, +List<U32>>, req_ok: Bool, checked: Bool) -> SelectionDecision:
  match checked:
    case False{}:
      SelectionMalformed{"invalid provider bytes"}
    case True{}:
      decide_selection.mode(mode, explicit_provider, req_ok, provider_present(explicit_provider))

def decide_selection(+req: ConnectionRequestRecord) -> SelectionDecision:
  match req:
    case ConnReq{application_context, originator, mode, explicit_provider}:
      match explicit_provider:
        case None{}:
          decide_selection.mode(mode, explicit_provider, connection_request_ok(req), False{})
        case Some{provider}:
          decide_selection.provider(mode, explicit_provider, connection_request_ok(req), Common.bytes_ok(provider))

def decide_browser_permission.checked(+origin: +List<U32>, +state: BrowserPermissionState, checked: Bool) -> BrowserPermissionDecision:
  match checked:
    case False{}:
      UnsupportedPermission{"invalid origin bytes"}
    case True{}:
      decide_browser_permission.origin(state, at_least_n(1n, origin))

def decide_browser_permission(+req: BrowserPermissionRecord) -> BrowserPermissionDecision:
  match req:
    case BrowserPerm{origin, state}:
      decide_browser_permission.checked(origin, state, Common.bytes_ok(origin))

def all_lower_go(+bs: +List<U32>, ok: Bool) -> Bool:
  match bs:
    case Nil{}:
      ok
    case +h <> t:
      all_lower_go(t, andb(ok, lower_or_digit_or_dot_dash(h)))

def id_chars_ok(+id: +List<U32>) -> Bool:
  id_chars_ok_go(id, True{})

def all_lower(+bs: +List<U32>) -> Bool:
  all_lower_go(bs, True{})

def label_bytes_ok(+label: +List<U32>) -> Bool:
  andb(at_least_n(1n, label), all_lower(label))

def endpoint_id_ok(+id: +List<U32>) -> Bool:
  endpoint_id_ok_go(id, at_least_n(1n, id), at_most_n(64n, id), id_chars_ok(id))

def all_vendor_chars(+v: +List<U32>) -> Bool:
  all_lower(v)

def endpoint_address_ok(+address: +List<U32>) -> Bool:
  at_most_n(2048n, address) && Common.bytes_ok(address)

def endpoint_ok.go(+id: +List<U32>, +t: EndpointType, +address: +List<U32>) -> Bool:
  endpoint_id_ok(id) && endpoint_type_ok(t) && endpoint_address_ok(address)

# fold over all endpoints: true when every one validates

def endpoint_problem(+e: EndpointRecord) -> Maybe<&2, String>:
  match e:
    case Endpoint{id, t, address}:
      endpoint_problem_inner(id, t, address, endpoint_id_ok(id), endpoint_type_ok(t), endpoint_address_ok(address))

def vendor_ok(+v: +List<U32>) -> Bool:
  vendor_ok_go(v, at_least_n(2n, v), at_most_n(253n, v), all_vendor_chars(v), has_dot(v))

def endpoint_ok(+e: EndpointRecord) -> Bool:
  match e:
    case Endpoint{id, t, address}:
      endpoint_ok.go(id, t, address)

def endpoints_all_ok.go(+eps: +List<EndpointRecord>, ok: Bool) -> Bool:
  match eps:
    case Nil{}:
      ok
    case +e <> t:
      endpoints_all_ok.go(t, andb(ok, endpoint_ok(e)))

def endpoints_ok(+eps: +List<EndpointRecord>) -> Bool:
  andb(andb(le_nat(1n, list_len_ep(eps)), le_nat(list_len_ep(eps), 32n)), endpoints_all_ok.go(eps, True{}))

# --------------------------------------------------------------------------
# Connection handshake decision (BRC-185 §§3/4/6)
# --------------------------------------------------------------------------

def vendor_ok2(+vendor: +List<U32>) -> Bool:
  vendor_ok(vendor)

def or_first(+e: EndpointRecord, acc: Maybe<&2, String>) -> Maybe<&2, String>:
  match acc:
    case Some{_}:
      acc
    case None{}:
      endpoint_problem(e)

def first_bad(+eps: +List<EndpointRecord>, acc: Maybe<&2, String>) -> Maybe<&2, String>:
  match eps:
    case Nil{}:
      acc
    case +e <> t:
      first_bad(t, or_first(e, acc))

def endpoint_error.given(fb: Maybe<&2, String>) -> HandshakeDecision:
  match fb:
    case Some{r}:
      HandshakeMalformed{r}
    case None{}:
      HandshakeMalformed{"endpoint type"}

def endpoint_error(+eps: +List<EndpointRecord>) -> HandshakeDecision:
  endpoint_error.given(first_bad(eps, None{}))

def decide_handshake.endpoints.err2(+endpoints: +List<EndpointRecord>, empty: Bool) -> HandshakeDecision:
  match empty:
    case True{}:
      HandshakeMalformed{"endpoint count"}
    case False{}:
      endpoint_error(endpoints)

def decide_handshake.endpoints.err(+endpoints: +List<EndpointRecord>) -> HandshakeDecision:
  decide_handshake.endpoints.err2(endpoints, eq_nat.go(list_len_ep(endpoints), 0n, True{}))

def nth_byte(+bs: +List<U32>, n: Nat) -> U32:
  match bs:
    case Nil{}:
      0
    case +h <> t:
      match n:
        case 0n:
          h
        case 1n+p:
          nth_byte(t, p)

def is_v4_version(+bs: +List<U32>) -> Bool:
  U32.is_eq(U32.and(nth_byte(bs, 6n), 240), 64)

def is_v4_variant(+bs: +List<U32>) -> Bool:
  U32.is_eq(U32.and(nth_byte(bs, 8n), 192), 128)

def is_v4_uuid_go(+bs: +List<U32>, len_ok: Bool) -> Bool:
  andb(andb(len_ok, is_v4_version(bs)), is_v4_variant(bs))

def is_v4_uuid(+bs: +List<U32>) -> Bool:
  is_v4_uuid_go(bs, eq_nat_len(bytes_len(bs), 16n) && Common.bytes_ok(bs))

def decide_handshake.endpoints(+endpoints: +List<EndpointRecord>, +epoch: +List<U32>, endpoints_match: Bool) -> HandshakeDecision:
  match endpoints_match:
    case False{}:
      decide_handshake.endpoints.err(endpoints)
    case True{}:
      decide_handshake.epoch(epoch, is_v4_uuid(epoch))

def decide_handshake.vendor(+vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, vendor_match: Bool) -> HandshakeDecision:
  match vendor_match:
    case False{}:
      HandshakeMalformed{"vendor format"}
    case True{}:
      decide_handshake.endpoints(endpoints, epoch, endpoints_ok(endpoints))

def decide_handshake.label(+instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, label_ok: Bool) -> HandshakeDecision:
  match label_ok:
    case False{}:
      HandshakeMalformed{"instance label length"}
    case True{}:
      decide_handshake.vendor(vendor, endpoints, epoch, vendor_ok(vendor))

def decide_handshake.name(+name: +List<U32>, +instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, name_ok: Bool) -> HandshakeDecision:
  match name_ok:
    case False{}:
      HandshakeMalformed{"name length"}
    case True{}:
      decide_handshake.label(instance_label, vendor, endpoints, epoch, instance_label_ok(instance_label))

def decide_handshake.challenge(+challenge: +List<U32>, +name: +List<U32>, +instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, challenge_ok: Bool) -> HandshakeDecision:
  match challenge_ok:
    case False{}:
      HandshakeMalformed{"challenge length"}
    case True{}:
      decide_handshake.name(name, instance_label, vendor, endpoints, epoch, name_ok(name))

def decide_handshake.origin(+challenge: +List<U32>, +name: +List<U32>, +instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, origin_ok: Bool) -> HandshakeDecision:
  match origin_ok:
    case False{}:
      HandshakeMalformed{"origin empty"}
    case True{}:
      decide_handshake.challenge(challenge, name, instance_label, vendor, endpoints, epoch, Common.hash32_ok(challenge))

def decide_handshake.continuity(+continuity_key: +List<U32>, +origin: +List<U32>, +challenge: +List<U32>, +name: +List<U32>, +instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, continuity_ok: Bool) -> HandshakeDecision:
  match continuity_ok:
    case False{}:
      HandshakeMalformed{"continuity key length"}
    case True{}:
      decide_handshake.origin(challenge, name, instance_label, vendor, endpoints, epoch, at_least_n(1n, origin) && Common.bytes_ok(origin))

def decide_handshake.instance(+instance_id: +List<U32>, +continuity_key: +List<U32>, +origin: +List<U32>, +challenge: +List<U32>, +name: +List<U32>, +instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, instance_ok: Bool) -> HandshakeDecision:
  match instance_ok:
    case False{}:
      HandshakeMalformed{"instance id not v4"}
    case True{}:
      decide_handshake.continuity(continuity_key, origin, challenge, name, instance_label, vendor, endpoints, epoch, Common.hash32_ok(continuity_key))

def decide_handshake.after_version(version: U32, +instance_id: +List<U32>, +continuity_key: +List<U32>, +origin: +List<U32>, +challenge: +List<U32>, +name: +List<U32>, +instance_label: +List<U32>, +vendor: +List<U32>, +endpoints: +List<EndpointRecord>, +epoch: +List<U32>, version_ok: Bool) -> HandshakeDecision:
  match version_ok:
    case False{}:
      HandshakeIncompatible{"incompatible version"}
    case True{}:
      decide_handshake.instance(instance_id, continuity_key, origin, challenge, name, instance_label, vendor, endpoints, epoch, is_v4_uuid(instance_id))

def decide_handshake(+d: HandshakeDescriptor) -> HandshakeDecision:
  match d:
    case HandshakeDescriptor{version, instance_id, continuity_key, origin, challenge, name, instance_label, vendor, endpoints, epoch}:
      decide_handshake.after_version(version, instance_id, continuity_key, origin, challenge, name, instance_label, vendor, endpoints, epoch, version_match(version))
