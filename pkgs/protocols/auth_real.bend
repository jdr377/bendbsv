import Base
import ../primitives/hash.bend as Hash
import ../primitives/u64.bend as U64
import ../primitives/compactsize.bend as CompactSize
import ../primitives/cursor.bend as Cursor
import ../primitives/validated.bend as Validated
import ../crypto/scalar256.bend as Scalar
import ../crypto/public_key.bend as Sec
import ../crypto/brc43_contract.bend as Brc43Contract
import ../crypto/ecdsa_limb.bend as Ecl
import ../crypto/brc42_contract.bend as Bkds
import ../crypto/der.bend as Der
import ./common.bend as Common
import ./auth.bend as Auth
import ./certificates_real.bend as Cert
import ./messages_real.bend as Msg

# ==============================================================================
# BRC-103 / BRC-104 Mutual Authentication Transcript Transitions (bsv-plan-auth-real)
#
# Normative references (pinned BRC text wins over SDK behavior):
#   ReferenceRepos/BRCs/peer-to-peer/0103.md  BRC-103 Mutual Authentication
#   ReferenceRepos/BRCs/peer-to-peer/0104.md  BRC-104 HTTP Transport for BRC-103
#   ReferenceRepos/BRCs/peer-to-peer/0052.md  BRC-52 Identity Certificates
#   ReferenceRepos/BRCs/key-derivation/0043.md BRC-43 Security Levels & Invoices
# Interop references:
#   ReferenceRepos/ts-stack/packages/sdk/src/auth/Peer.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/auth/clients/AuthFetch.ts
#
# DESIGN GUARANTEES:
#   1. Pure state machine: replay cache (AuthState) and time policy (TimePolicy)
#      are explicit caller inputs; every accepted transition atomically records
#      the consumed nonce in the returned AuthState. Persistence, clocks, RNG,
#      and network transport remain adapters.
#   2. No caller-supplied sig_ok or cert_ok booleans: every signature is signed
#      and verified over the real secp256k1/RFC-6979/DER/BRC-43 limb backend
#      using protocolID = [2, "auth message signature"] and
#      Brc43Contract.derive_public_key_with_target (supporting for_self=True and
#      for_self=False). Every certificate exchange runs real BRC-52 signature
#      verification, subject binding, explicit trust/revocation policy checks,
#      requested-type/field allowlist checks, and real BRC-52/53 AES-256-GCM
#      field decryption through CertificatesReal.
#   3. Transport parsing cannot bypass transcript signature checks:
#      parse_http_request_preimage and parse_http_response_preimage return
#      unauthenticated ParsedHttpRequest / ParsedHttpResponse values only.
#      AuthenticatedHttpRequest and AuthenticatedHttpResponse are constructed
#      solely after receive_general_message verifies session identity, time
#      policy, nonce freshness/single-use, ECDSA signature over the exact
#      reconstructed BRC-104 preimage, and certificate validation gates.
#   4. BRC-104 absent-field sentinel (-1): matches the pinned SDK VarInt
#      two's-complement uint64 encoding (0xff followed by 8 bytes of 0xff,
#      i.e. CompactSize(2^64 - 1)).
# ==============================================================================

type AuthRealError is Data:
  InvalidVersion{}
  InvalidIdentityKey{}
  IdentityMismatch{}
  InvalidNonce{}
  NonceEchoMismatch{}
  ReplayedNonce{}
  SessionNotFound{}
  SessionNotAuthenticated{}
  SessionExpired{}
  ClockViolation{}
  InvalidSignature{}
  InvalidTranscript{}
  InvalidCertificate{}
  UntrustedCertificate{}
  RevokedCertificate{}
  UnknownCertificateRevocation{}
  DisabledRevocationPolicyRequired{}
  CertificatePolicyMismatch{}
  CertificateRequired{}
  InvalidHttpFrame{}
  ResourceLimit{}
  CryptoBackendError{}

type TimePolicy is Data:
  TimePolicy{
    now: U64.U64,
    session_ttl: U64.U64,
    max_clock_skew: U64.U64
  }

type RequestedCertType is Data:
  RequestedCertType{
    type_id: +List<U32>,
    fields: +List<+List<U32>>
  }

type CertificatePolicy is Data:
  CertificatePolicy{
    certifiers: +List<+List<U32>>,
    types: +List<RequestedCertType>,
    revoked_serials: +List<+List<U32>>
  }
  OutpointCertificatePolicy{
    certifiers: +List<+List<U32>>,
    types: +List<RequestedCertType>,
    revocation: Cert.RevocationView
  }

type AuthSession is Data:
  AuthSession{
    session_nonce: +List<U32>,
    peer_nonce: Maybe<&2, +List<U32>>,
    peer_identity_key: Maybe<&2, +List<U32>>,
    is_authenticated: Bool,
    certificates_required: Bool,
    certificates_validated: Bool,
    certificate_policy: CertificatePolicy,
    last_update: U64.U64,
    used_message_nonces: +List<+List<U32>>
  }

type ReplayEntry is Data:
  ReplayEntry{
    peer_identity_key: +List<U32>,
    nonce: +List<U32>
  }

type AuthState is Data:
  AuthState{
    sessions: +List<AuthSession>,
    used_initial_nonces: +List<ReplayEntry>
  }

type InitialRequestMsg is Data:
  InitialRequestMsg{
    version: +List<U32>,
    identity_key: +List<U32>,
    initial_nonce: +List<U32>,
    requested_certificates: CertificatePolicy
  }

type InitialResponseMsg is Data:
  InitialResponseMsg{
    version: +List<U32>,
    identity_key: +List<U32>,
    initial_nonce: +List<U32>,
    your_nonce: +List<U32>,
    certificates: +List<Cert.CertificateWithKeyring>,
    requested_certificates: CertificatePolicy,
    signature: +List<U32>
  }

type CertificateRequestMsg is Data:
  CertificateRequestMsg{
    version: +List<U32>,
    identity_key: +List<U32>,
    nonce: +List<U32>,
    initial_nonce: +List<U32>,
    your_nonce: +List<U32>,
    requested_certificates: CertificatePolicy,
    signature: +List<U32>
  }

type CertificateResponseMsg is Data:
  CertificateResponseMsg{
    version: +List<U32>,
    identity_key: +List<U32>,
    nonce: +List<U32>,
    initial_nonce: +List<U32>,
    your_nonce: +List<U32>,
    certificates: +List<Cert.CertificateWithKeyring>,
    signature: +List<U32>
  }

type GeneralMsg is Data:
  GeneralMsg{
    version: +List<U32>,
    identity_key: +List<U32>,
    nonce: +List<U32>,
    your_nonce: +List<U32>,
    payload: +List<U32>,
    signature: +List<U32>
  }

type VerifiedCertificate is Data:
  VerifiedCertificate{
    certificate: Cert.Certificate,
    revealed_fields: +List<Cert.RevealedField>
  }

type HandshakeStartOut is Data:
  HandshakeStartOut{
    state: AuthState,
    message: InitialRequestMsg
  }

type InitialRequestOut is Data:
  InitialRequestOut{
    state: AuthState,
    message: InitialResponseMsg
  }

type InitialResponseOut is Data:
  InitialResponseOut{
    state: AuthState,
    peer_identity_key: +List<U32>,
    verified_certificates: +List<VerifiedCertificate>
  }

type CertRequestSendOut is Data:
  CertRequestSendOut{
    state: AuthState,
    message: CertificateRequestMsg
  }

type CertRequestRecvOut is Data:
  CertRequestRecvOut{
    state: AuthState,
    peer_identity_key: +List<U32>,
    requested_certificates: CertificatePolicy
  }

type CertResponseSendOut is Data:
  CertResponseSendOut{
    state: AuthState,
    message: CertificateResponseMsg
  }

type CertResponseRecvOut is Data:
  CertResponseRecvOut{
    state: AuthState,
    peer_identity_key: +List<U32>,
    verified_certificates: +List<VerifiedCertificate>
  }

type GeneralSendOut is Data:
  GeneralSendOut{
    state: AuthState,
    message: GeneralMsg
  }

type VerifiedGeneral is Data:
  VerifiedGeneral{
    state: AuthState,
    peer_identity_key: +List<U32>,
    payload: +List<U32>
  }

# Unauthenticated parsed HTTP transport frames (parse NEVER authenticates).
type ParsedHttpRequest is Data:
  ParsedHttpRequest{
    request_id: +List<U32>,
    method: +List<U32>,
    path: +List<U32>,
    query: Maybe<&2, +List<U32>>,
    headers: +List<Auth.AuthHeader>,
    body: Maybe<&2, +List<U32>>
  }

type ParsedHttpResponse is Data:
  ParsedHttpResponse{
    request_id: +List<U32>,
    status: U32,
    headers: +List<Auth.AuthHeader>,
    body: Maybe<&2, +List<U32>>
  }

# Authenticated HTTP records (constructed ONLY after verified general transition).
type SignedHttpRequest is Data:
  SignedHttpRequest{
    state: AuthState,
    message: GeneralMsg,
    preimage: +List<U32>
  }

type AuthenticatedHttpRequest is Data:
  AuthenticatedHttpRequest{
    state: AuthState,
    peer_identity_key: +List<U32>,
    request: Auth.HttpRequestAuth
  }

type SignedHttpResponse is Data:
  SignedHttpResponse{
    state: AuthState,
    message: GeneralMsg,
    preimage: +List<U32>
  }

type AuthenticatedHttpResponse is Data:
  AuthenticatedHttpResponse{
    state: AuthState,
    peer_identity_key: +List<U32>,
    response: Auth.HttpResponseAuth
  }

# ==============================================================================
# 1. Shared low-level helpers (exact equality, U64 comparisons, VarInt)
# ==============================================================================

def empty_state() -> AuthState:
  AuthState{Nil{}, Nil{}}

def empty_cert_policy() -> CertificatePolicy:
  CertificatePolicy{Nil{}, Nil{}, Nil{}}

def default_version() -> +List<U32>:
  # "0.1" (BRC-103 §5.1 / ts-stack Peer.ts AUTH_VERSION)
  [48, 46, 49]

def bytes_eq.go(+a: +List<U32>, +b: +List<U32>, eq: Bool) -> Bool:
  match a b:
    case Nil{} Nil{}:
      eq
    case Nil{} _:
      False{}
    case _ Nil{}:
      False{}
    case +x <> xt +y <> yt:
      bytes_eq.go(xt, yt, eq && U32.is_eq(x, y))

def bytes_eq(+a: +List<U32>, +b: +List<U32>) -> Bool:
  bytes_eq.go(a, b, True{})

def bytes_list_contains.go(+haystack: +List<+List<U32>>, +needle: +List<U32>, +found: Bool) -> Bool:
  match haystack:
    case Nil{}:
      found
    case +h <> t:
      bytes_list_contains.go(t, needle, found || bytes_eq(h, needle))

def bytes_list_contains(+haystack: +List<+List<U32>>, +needle: +List<U32>) -> Bool:
  bytes_list_contains.go(haystack, needle, False{})

def replay_entry_matches(entry: ReplayEntry, +peer: +List<U32>, +nonce: +List<U32>) -> Bool:
  match entry:
    case ReplayEntry{ep, en}:
      bytes_eq(ep, peer) && bytes_eq(en, nonce)

def replay_list_contains.go(+haystack: +List<ReplayEntry>, +peer: +List<U32>, +nonce: +List<U32>, +found: Bool) -> Bool:
  match haystack:
    case Nil{}:
      found
    case +e <> t:
      replay_list_contains.go(t, peer, nonce, found || replay_entry_matches(e, peer, nonce))

def replay_list_contains(+haystack: +List<ReplayEntry>, +peer: +List<U32>, +nonce: +List<U32>) -> Bool:
  replay_list_contains.go(haystack, peer, nonce, False{})

def initial_nonce_used(+state: AuthState, +peer: +List<U32>, +nonce: +List<U32>) -> Bool:
  match state:
    case AuthState{_, used}:
      replay_list_contains(used, peer, nonce)

def record_initial_nonce(state: AuthState, +peer: +List<U32>, +nonce: +List<U32>) -> AuthState:
  match state:
    case AuthState{sessions, used}:
      AuthState{sessions, Con{ReplayEntry{peer, nonce}, used}}

def record_session_nonce(session: AuthSession, +nonce: +List<U32>) -> AuthSession:
  match session:
    case AuthSession{sn, pn, pk, auth, creq, cval, pol, lu, used}:
      AuthSession{sn, pn, pk, auth, creq, cval, pol, lu, Con{nonce, used}}

def exactly_bytes(+n: Nat, +bs: +List<U32>) -> Bool:
  Validated.count_at_least(n, bs) && Validated.rest_is_nil(Validated.drop_n(n, bs)) && Validated.bytes_ok(bs)

def version_ok(+version: +List<U32>) -> Bool:
  Validated.count_at_least(1n, version) && Validated.rest_is_nil(Validated.drop_n(32n, version)) && Auth.utf8_printable(version)

def nonce_ok(+nonce: +List<U32>) -> Bool:
  exactly_bytes(32n, nonce)

def valid_identity_key(+key: +List<U32>) -> Bool:
  exactly_bytes(33n, key) && Msg.valid_compressed(key)

def non_empty_list(A: Data, xs: +List<A>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case _ <> _:
      True{}

def u32_varint(+n: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{n, 0})

def nat_varint(+n: Nat) -> +List<U32>:
  u32_varint(U32.from_nat(n))

def varint_minus_one() -> +List<U32>:
  # BRC-104 / ts-stack Writer.varIntNum(-1): CompactSize of 2^64 - 1.
  [255, 255, 255, 255, 255, 255, 255, 255, 255]

def is_minus_one_u64(+v: U64.U64) -> Bool:
  match v:
    case U64.U64{lo, hi}:
      U32.is_eq(lo, 4294967295) && U32.is_eq(hi, 4294967295)

def codepoints(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      Nil{}
    case SCon{Chr{c}, t}:
      Con{c, codepoints(t)}

# ==============================================================================
# 2. Explicit Time Policy (U64, never Nat)
# ==============================================================================

def u64_le.cmp(c: Cmp) -> Bool:
  match c:
    case LT{}:
      True{}
    case EQ{}:
      True{}
    case GT{}:
      False{}

def u64_le(+a: U64.U64, +b: U64.U64) -> Bool:
  u64_le.cmp(U64.cmp_u64(a, b))

def check_time_policy.ttl_ok(ok: Bool) -> Result<&2, &2, AuthRealError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{SessionExpired{}}

def check_time_policy.age(diff: Result<&2, &2, U64.AmountError, U64.U64>, +ttl: U64.U64) -> Result<&2, &2, AuthRealError, Unit>:
  match diff:
    case Fail{_}:
      Fail{ClockViolation{}}
    case Done{age}:
      check_time_policy.ttl_ok(u64_le(age, ttl))

def check_time_policy.skew_ok(ok: Bool) -> Result<&2, &2, AuthRealError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{ClockViolation{}}

def check_time_policy.future(limit: Result<&2, &2, U64.AmountError, U64.U64>, +last_update: U64.U64) -> Result<&2, &2, AuthRealError, Unit>:
  match limit:
    case Fail{_}:
      # now + max_clock_skew overflowed U64, so any U64 last_update <= now + skew.
      Done{Unit{}}
    case Done{upper}:
      check_time_policy.skew_ok(u64_le(last_update, upper))

def check_time_policy.cmp(c: Cmp, +last_update: U64.U64, +now: U64.U64, +ttl: U64.U64, +skew: U64.U64) -> Result<&2, &2, AuthRealError, Unit>:
  match c:
    case LT{}:
      # last_update < now -> check now - last_update <= session_ttl
      check_time_policy.age(U64.sub(now, last_update), ttl)
    case EQ{}:
      Done{Unit{}}
    case GT{}:
      # last_update > now -> allow only within max_clock_skew
      check_time_policy.future(U64.add(now, skew), last_update)

def check_time_policy(+last_update: U64.U64, +policy: TimePolicy) -> Result<&2, &2, AuthRealError, Unit>:
  match policy:
    case TimePolicy{now, ttl, skew}:
      check_time_policy.cmp(U64.cmp_u64(last_update, now), last_update, now, ttl, skew)

# ==============================================================================
# 3. Session table lookup & atomic update
# ==============================================================================

def find_session.pick(found: Maybe<&2, AuthSession>, hit: Bool, +s: AuthSession) -> Maybe<&2, AuthSession>:
  match found hit:
    case Some{prev} _:
      Some{prev}
    case None{} True{}:
      Some{s}
    case None{} False{}:
      None{}

def find_session.go(+sessions: +List<AuthSession>, +session_nonce: +List<U32>, acc: Maybe<&2, AuthSession>) -> Maybe<&2, AuthSession>:
  match sessions:
    case Nil{}:
      acc
    case +s <> t:
      match s:
        case AuthSession{sn, _, _, _, _, _, _, _, _}:
          find_session.go(t, session_nonce, find_session.pick(acc, bytes_eq(sn, session_nonce), s))

def find_session(+sessions: +List<AuthSession>, +session_nonce: +List<U32>) -> Maybe<&2, AuthSession>:
  find_session.go(sessions, session_nonce, None{})

def replace_session.pick(hit: Bool, +s: AuthSession, +updated: AuthSession) -> AuthSession:
  match hit:
    case True{}:
      updated
    case False{}:
      s

def replace_session.finish(replaced: Bool, rev: +List<AuthSession>, +updated: AuthSession) -> +List<AuthSession>:
  match replaced:
    case True{}:
      List.reverse(&2, AuthSession, rev)
    case False{}:
      List.reverse(&2, AuthSession, Con{updated, rev})

def replace_session.go(+sessions: +List<AuthSession>, +session_nonce: +List<U32>, +updated: AuthSession, rev: +List<AuthSession>, +replaced: Bool) -> +List<AuthSession>:
  match sessions:
    case Nil{}:
      replace_session.finish(replaced, rev, updated)
    case +s <> t:
      match s:
        case AuthSession{sn, _, _, _, _, _, _, _, _}:
          +hit = bytes_eq(sn, session_nonce)
          replace_session.go(t, session_nonce, updated, Con{replace_session.pick(hit, s, updated), rev}, replaced || hit)

def replace_session(+sessions: +List<AuthSession>, +session_nonce: +List<U32>, +updated: AuthSession) -> +List<AuthSession>:
  replace_session.go(sessions, session_nonce, updated, Nil{}, False{})

def put_session(state: AuthState, +updated: AuthSession) -> AuthState:
  match state updated:
    case AuthState{sessions, used} AuthSession{sn, _, _, _, _, _, _, _, _}:
      AuthState{replace_session(sessions, sn, updated), used}

def add_session(state: AuthState, +session: AuthSession) -> AuthState:
  match state:
    case AuthState{sessions, used}:
      AuthState{Con{session, sessions}, used}

# ==============================================================================
# 4. BRC-43 / ECDSA real signing & verification for BRC-103 messages
#    protocolID = [2, "auth message signature"]
#    keyID      = "<b64(nonce_a)> <b64(nonce_b)>"
# ==============================================================================

def auth_key_id_string(+nonce_a: +List<U32>, +nonce_b: +List<U32>) -> String:
  Common.b64_encode(nonce_a) ++ " " ++ Common.b64_encode(nonce_b)

def auth_invoice.go(proto: Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, key: Result<&2, &2, Common.Diagnostic, Common.KeyId>) -> Result<&2, &2, AuthRealError, Brc43Contract.Invoice43>:
  match proto key:
    case Done{p} Done{k}:
      Done{Brc43Contract.Invoice43{Brc43Contract.Level2{}, p, k}}
    case _ _:
      Fail{CryptoBackendError{}}

def auth_invoice(+nonce_a: +List<U32>, +nonce_b: +List<U32>) -> Result<&2, &2, AuthRealError, Brc43Contract.Invoice43>:
  auth_invoice.go(Brc43Contract.make_protocol_name("auth message signature"), Brc43Contract.make_key_id(auth_key_id_string(nonce_a, nonce_b)))

def derive_auth_signing_public_key.go(res: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match res:
    case Done{sec}:
      Done{sec}
    case Fail{_}:
      Fail{CryptoBackendError{}}

def derive_auth_signing_public_key.inv(inv: Result<&2, &2, AuthRealError, Brc43Contract.Invoice43>, +local_priv: +List<U32>, +peer_pub: +List<U32>, for_self: Bool) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match inv:
    case Fail{e}:
      Fail{e}
    case Done{invoice}:
      derive_auth_signing_public_key.go(Brc43Contract.derive_public_key_with_target(local_priv, invoice, Brc43Contract.Explicit{peer_pub}, for_self))

# Hardened BRC-43 public derivation with explicit for_self target:
#   for_self = False{} -> peer's child public key (used to verify peer signatures)
#   for_self = True{}  -> local wallet's own child public key (self verification)
def derive_auth_signing_public_key(+local_priv: +List<U32>, +peer_pub: +List<U32>, +nonce_a: +List<U32>, +nonce_b: +List<U32>, for_self: Bool) -> Result<&2, &2, AuthRealError, +List<U32>>:
  derive_auth_signing_public_key.inv(auth_invoice(nonce_a, nonce_b), local_priv, peer_pub, for_self)

def local_identity_pub.go(res: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match res:
    case Done{sec}:
      Done{sec}
    case Fail{_}:
      Fail{InvalidIdentityKey{}}

def local_identity_pub(+local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  local_identity_pub.go(Brc43Contract.pub_from_scalars(Scalar.secret_from_bytes(local_priv)))

def sign_auth_message.der(res: Result<&2, &2, Der.DerError, +List<U32>>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match res:
    case Done{bs}:
      Done{bs}
    case Fail{_}:
      Fail{CryptoBackendError{}}

def sign_auth_message.scalars2(+r: Scalar.Scalar256, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match sm:
    case None{}:
      Fail{CryptoBackendError{}}
    case Some{+s}:
      sign_auth_message.der(Der.der_encode(Der.DerSig{r, s}))

def sign_auth_message.scalars(rm: Maybe<&1, Scalar.Scalar256>, sm: Maybe<&1, Scalar.Scalar256>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match rm:
    case None{}:
      Fail{CryptoBackendError{}}
    case Some{+r}:
      sign_auth_message.scalars2(r, sm)

def sign_auth_message.sig(res: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match res:
    case Fail{_}:
      Fail{CryptoBackendError{}}
    case Done{Ecl.EcdsaSignature{rb, sb}}:
      sign_auth_message.scalars(Scalar.secret_from_bytes(rb), Scalar.secret_from_bytes(sb))

def sign_auth_message.child(master: +List<U32>, res: Result<&2, &2, Common.Diagnostic, Brc43Contract.DerivationResult>, +digest: +List<U32>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match res:
    case Done{Brc43Contract.ChildPrivate{child_priv}}:
      sign_auth_message.sig(Bkds.sign.child(master, digest, child_priv))
    case _:
      Fail{CryptoBackendError{}}

def sign_auth_message.inv(inv: Result<&2, &2, AuthRealError, Brc43Contract.Invoice43>, +local_priv: +List<U32>, +peer_pub: +List<U32>, +data: +List<U32>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match inv:
    case Fail{e}:
      Fail{e}
    case Done{invoice}:
      sign_auth_message.child(local_priv, Brc43Contract.derive_child(local_priv, invoice, Brc43Contract.Explicit{peer_pub}, Brc43Contract.Private{}), Hash.sha256(data))

def sign_auth_message(+local_priv: +List<U32>, +peer_pub: +List<U32>, +nonce_a: +List<U32>, +nonce_b: +List<U32>, +data: +List<U32>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  sign_auth_message.inv(auth_invoice(nonce_a, nonce_b), local_priv, peer_pub, data)

def verify_auth_signature.ecdsa(res: Result<&2, &2, Ecl.EcdsaLimbError, Bool>) -> Bool:
  match res:
    case Done{True{}}:
      True{}
    case _:
      False{}

def verify_auth_signature.pub(pub_res: Result<&2, &2, AuthRealError, +List<U32>>, +digest: +List<U32>, der: Der.DerSignature) -> Bool:
  match pub_res der:
    case Done{child_pub} Der.DerSig{r, s}:
      verify_auth_signature.ecdsa(Ecl.ecdsa_verify(digest, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), child_pub, False{}))
    case _ _:
      False{}

def verify_auth_signature.der(parsed: Result<&2, &2, Der.DerError, Der.DerSignature>, +local_priv: +List<U32>, +peer_pub: +List<U32>, +nonce_a: +List<U32>, +nonce_b: +List<U32>, +data: +List<U32>, for_self: Bool) -> Bool:
  match parsed:
    case Fail{_}:
      False{}
    case Done{der}:
      verify_auth_signature.pub(derive_auth_signing_public_key(local_priv, peer_pub, nonce_a, nonce_b, for_self), Hash.sha256(data), der)

def verify_auth_signature(+local_priv: +List<U32>, +peer_pub: +List<U32>, +nonce_a: +List<U32>, +nonce_b: +List<U32>, +data: +List<U32>, +signature: +List<U32>) -> Bool:
  verify_auth_signature.der(Der.der_parse(signature), local_priv, peer_pub, nonce_a, nonce_b, data, False{})

def verify_auth_signature_for_self(+local_priv: +List<U32>, +peer_pub: +List<U32>, +nonce_a: +List<U32>, +nonce_b: +List<U32>, +data: +List<U32>, +signature: +List<U32>) -> Bool:
  verify_auth_signature.der(Der.der_parse(signature), local_priv, peer_pub, nonce_a, nonce_b, data, True{})

# ==============================================================================
# 5. Canonical Certificate Policy & Certificate Bundle Framing (BRC-52 / BRC-103)
# ==============================================================================

def encode_bytes_list(xs: +List<+List<U32>>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case +h <> t:
      List.append(&2, U32, List.append(&2, U32, nat_varint(List.length(&2, U32, h)), h), encode_bytes_list(t))

def encode_requested_types(xs: +List<RequestedCertType>) -> +List<U32>:
  match xs:
    case Nil{}:
      Nil{}
    case RequestedCertType{+tid, +fields} <> t:
      +head = List.append(&2, U32, List.append(&2, U32, nat_varint(List.length(&2, U32, tid)), tid),
                List.append(&2, U32, nat_varint(List.length(&2, +List<U32>, fields)), encode_bytes_list(fields)))
      List.append(&2, U32, head, encode_requested_types(t))

def certificate_policy_certifiers(policy: CertificatePolicy) -> +List<+List<U32>>:
  match policy:
    case CertificatePolicy{certifiers, _, _}:
      certifiers
    case OutpointCertificatePolicy{certifiers, _, _}:
      certifiers

def certificate_policy_types(policy: CertificatePolicy) -> +List<RequestedCertType>:
  match policy:
    case CertificatePolicy{_, types, _}:
      types
    case OutpointCertificatePolicy{_, types, _}:
      types

def public_certificate_request(+policy: CertificatePolicy) -> CertificatePolicy:
  CertificatePolicy{certificate_policy_certifiers(policy), certificate_policy_types(policy), Nil{}}

def local_certificate_trust(policy: CertificatePolicy) -> Cert.TrustPolicy:
  match policy:
    case CertificatePolicy{certifiers, _, serials}:
      Cert.TrustPolicy{certifiers, serials}
    case OutpointCertificatePolicy{certifiers, _, view}:
      Cert.OutpointTrustPolicy{certifiers, view}

# Supply a fresh, authenticated host view before accepting an exchange. A new
# view invalidates prior certificate authorization for this session.
def set_session_revocation_view.found(found: Maybe<&2, AuthSession>, state: AuthState, view: Cert.RevocationView) -> Result<&2, &2, AuthRealError, AuthState>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{AuthSession{sn, pn, pk, auth, +required, _, +policy, time, used}}:
      +policy_with_view : CertificatePolicy = OutpointCertificatePolicy{certificate_policy_certifiers(policy), certificate_policy_types(policy), view}
      +next : AuthSession = AuthSession{sn, pn, pk, auth, required, Bool.not(required), policy_with_view, time, used}
      Done{put_session(state, next)}

def set_session_revocation_view(+state: AuthState, session_nonce: +List<U32>, view: Cert.RevocationView) -> Result<&2, &2, AuthRealError, AuthState>:
  match state:
    case AuthState{sessions, _}:
      set_session_revocation_view.found(find_session(sessions, session_nonce), state, view)

def encode_certificate_policy(+policy: CertificatePolicy) -> +List<U32>:
  +certifiers = certificate_policy_certifiers(policy)
  +types = certificate_policy_types(policy)
  +c_part = List.append(&2, U32, nat_varint(List.length(&2, +List<U32>, certifiers)), encode_bytes_list(certifiers))
  +t_part = List.append(&2, U32, nat_varint(List.length(&2, RequestedCertType, types)), encode_requested_types(types))
  List.append(&2, U32, c_part, t_part)

def encode_one_cert.res(enc: Result<&2, &2, Cert.RevealError, +List<U32>>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match enc:
    case Fail{_}:
      Fail{InvalidCertificate{}}
    case Done{+wire}:
      Done{List.append(&2, U32, nat_varint(List.length(&2, U32, wire)), wire)}

def encode_one_cert(c: Cert.CertificateWithKeyring) -> Result<&2, &2, AuthRealError, +List<U32>>:
  encode_one_cert.res(Cert.encode_certificate_with_keyring(c))

def encode_cert_bundle.loop(certs: +List<Cert.CertificateWithKeyring>, acc: +List<U32>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match certs:
    case Nil{}:
      Done{acc}
    case c <> rest:
      do Result<&2, &2, AuthRealError, +List<U32>>:
        framed : +List<U32> <- encode_one_cert(c)
        more : +List<U32> <- encode_cert_bundle.loop(rest, List.append(&2, U32, acc, framed))
        return more

def encode_certificate_bundle(+certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, +List<U32>>:
  encode_cert_bundle.loop(certs, nat_varint(List.length(&2, Cert.CertificateWithKeyring, certs)))

# ==============================================================================
# 6. Real BRC-52 / BRC-53 Certificate Exchange Verification (zero cert_ok flags)
# ==============================================================================

def find_requested_fields.pick(acc: Maybe<&2, +List<+List<U32>>>, hit: Bool, +fields: +List<+List<U32>>) -> Maybe<&2, +List<+List<U32>>>:
  match acc hit:
    case Some{prev} _:
      Some{prev}
    case None{} True{}:
      Some{fields}
    case None{} False{}:
      None{}

def find_requested_fields.go(+types: +List<RequestedCertType>, +type_id: +List<U32>, acc: Maybe<&2, +List<+List<U32>>>) -> Maybe<&2, +List<+List<U32>>>:
  match types:
    case Nil{}:
      acc
    case RequestedCertType{tid, fields} <> rest:
      find_requested_fields.go(rest, type_id, find_requested_fields.pick(acc, bytes_eq(tid, type_id), fields))

def find_requested_fields(+types: +List<RequestedCertType>, +type_id: +List<U32>) -> Maybe<&2, +List<+List<U32>>>:
  find_requested_fields.go(types, type_id, None{})

def decrypt_one_entry.reveal(res: Result<&2, &2, Cert.RevealError, Cert.RevealedField>) -> Result<&2, &2, AuthRealError, Cert.RevealedField>:
  match res:
    case Fail{_}:
      Fail{InvalidCertificate{}}
    case Done{field}:
      Done{field}

def decrypt_one_entry.allowed(ok: Bool, +cert: Cert.Certificate, +name: +List<U32>, +wrapped: +List<U32>, +peer_pub: +List<U32>, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, Cert.RevealedField>:
  match ok:
    case False{}:
      Fail{CertificatePolicyMismatch{}}
    case True{}:
      decrypt_one_entry.reveal(Cert.reveal_field_decrypted(cert, name, True{}, wrapped, peer_pub, local_priv, True{}))

def decrypt_disclosed_entries(entries: +List<Cert.KeyringEntry>, +cert: Cert.Certificate, +peer_pub: +List<U32>, +local_priv: +List<U32>, +allowed_fields: +List<+List<U32>>, acc: +List<Cert.RevealedField>) -> Result<&2, &2, AuthRealError, +List<Cert.RevealedField>>:
  match entries:
    case Nil{}:
      Done{List.reverse(&2, Cert.RevealedField, acc)}
    case Cert.KeyringEntry{+name, wrapped} <> rest:
      do Result<&2, &2, AuthRealError, +List<Cert.RevealedField>>:
        field : Cert.RevealedField <- decrypt_one_entry.allowed(bytes_list_contains(allowed_fields, name), cert, name, wrapped, peer_pub, local_priv)
        more : +List<Cert.RevealedField> <- decrypt_disclosed_entries(rest, cert, peer_pub, local_priv, allowed_fields, Con{field, acc})
        return more

def verify_one_cert.decrypted(res: Result<&2, &2, AuthRealError, +List<Cert.RevealedField>>, +cert: Cert.Certificate) -> Result<&2, &2, AuthRealError, VerifiedCertificate>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{fields}:
      Done{VerifiedCertificate{cert, fields}}

def verify_one_cert.fields(non_empty: Bool, allowed: Maybe<&2, +List<+List<U32>>>, +cert: Cert.Certificate, entries: +List<Cert.KeyringEntry>, +peer_pub: +List<U32>, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedCertificate>:
  match non_empty allowed:
    case False{} _:
      Fail{CertificatePolicyMismatch{}}
    case True{} None{}:
      Fail{CertificatePolicyMismatch{}}
    case True{} Some{allowed_fields}:
      verify_one_cert.decrypted(decrypt_disclosed_entries(entries, cert, peer_pub, local_priv, allowed_fields, Nil{}), cert)

def verify_one_cert.trust(status: Cert.TrustStatus, +cert: Cert.Certificate, +type_id: +List<U32>, +entries: +List<Cert.KeyringEntry>, +peer_pub: +List<U32>, +policy: CertificatePolicy, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedCertificate>:
  match status:
    case Cert.Revoked{}:
      Fail{RevokedCertificate{}}
    case Cert.Untrusted{}:
      Fail{UntrustedCertificate{}}
    case Cert.UnknownRevocation{}:
      Fail{UnknownCertificateRevocation{}}
    case Cert.DisabledRevocationPolicyRequired{}:
      Fail{DisabledRevocationPolicyRequired{}}
    case Cert.Trusted{}:
      verify_one_cert.fields(non_empty_list(Cert.KeyringEntry, entries), find_requested_fields(certificate_policy_types(policy), type_id), cert, entries, peer_pub, local_priv)

def verify_one_cert.sig(validity: Cert.SigValidity, +cert: Cert.Certificate, +type_id: +List<U32>, entries: +List<Cert.KeyringEntry>, +peer_pub: +List<U32>, +policy: CertificatePolicy, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedCertificate>:
  match validity:
    case Cert.SigInvalid{}:
      Fail{InvalidCertificate{}}
    case Cert.SigValid{}:
      verify_one_cert.trust(Cert.trust_status(cert, local_certificate_trust(policy)), cert, type_id, entries, peer_pub, policy, local_priv)

def verify_one_cert.subject(matches: Bool, +cert: Cert.Certificate, +type_id: +List<U32>, entries: +List<Cert.KeyringEntry>, +peer_pub: +List<U32>, +policy: CertificatePolicy, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedCertificate>:
  match matches:
    case False{}:
      Fail{IdentityMismatch{}}
    case True{}:
      verify_one_cert.sig(Cert.verify_certificate_signature(cert), cert, type_id, entries, peer_pub, policy, local_priv)

def verify_one_cert(env: Cert.CertificateWithKeyring, +peer_pub: +List<U32>, +policy: CertificatePolicy, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedCertificate>:
  match env:
    case Cert.CertificateWithKeyring{+cert, entries}:
      match cert:
        case Cert.Certificate{type_id, _, subject, _, _, _, _, _}:
          verify_one_cert.subject(bytes_eq(subject, peer_pub), cert, type_id, entries, peer_pub, policy, local_priv)

def verify_cert_list(certs: +List<Cert.CertificateWithKeyring>, +peer_pub: +List<U32>, +policy: CertificatePolicy, +local_priv: +List<U32>, acc: +List<VerifiedCertificate>) -> Result<&2, &2, AuthRealError, +List<VerifiedCertificate>>:
  match certs:
    case Nil{}:
      Done{List.reverse(&2, VerifiedCertificate, acc)}
    case c <> rest:
      do Result<&2, &2, AuthRealError, +List<VerifiedCertificate>>:
        vc : VerifiedCertificate <- verify_one_cert(c, peer_pub, policy, local_priv)
        more : +List<VerifiedCertificate> <- verify_cert_list(rest, peer_pub, policy, local_priv, Con{vc, acc})
        return more

def verify_certificate_exchange(certs: +List<Cert.CertificateWithKeyring>, +peer_pub: +List<U32>, +policy: CertificatePolicy, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, +List<VerifiedCertificate>>:
  match certs:
    case Nil{}:
      Fail{InvalidCertificate{}}
    case _ <> _:
      verify_cert_list(certs, peer_pub, policy, local_priv, Nil{})

def valid_certifiers_list(certifiers: +List<+List<U32>>) -> Bool:
  match certifiers:
    case Nil{}:
      True{}
    case +c <> rest:
      valid_identity_key(c) && valid_certifiers_list(rest)

def policy_certifiers_ok(+policy: CertificatePolicy) -> Bool:
  valid_certifiers_list(certificate_policy_certifiers(policy))

def policy_requires_certs(+policy: CertificatePolicy) -> Bool:
  non_empty_list(+List<U32>, certificate_policy_certifiers(policy))

# ==============================================================================
# 7. BRC-103 Mutual Authentication State Machine Transitions
# ==============================================================================

# --- 7.1 Client initiates handshake (A -> B: initialRequest) ---

def initiate_handshake.expected_ok(ok: Bool, state: AuthState, +time: TimePolicy, +local_pub: +List<U32>, +session_nonce: +List<U32>, expected_peer: Maybe<&2, +List<U32>>, +cert_policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, HandshakeStartOut>:
  match ok time:
    case False{} _:
      Fail{InvalidIdentityKey{}}
    case True{} TimePolicy{now, _, _}:
      +req_certs = policy_requires_certs(cert_policy)
      +sess : AuthSession = AuthSession{session_nonce, None{}, expected_peer, False{}, req_certs, Bool.not(req_certs), cert_policy, now, Nil{}}
      +msg : InitialRequestMsg = InitialRequestMsg{default_version(), local_pub, session_nonce, public_certificate_request(cert_policy)}
      Done{HandshakeStartOut{add_session(state, sess), msg}}

def initiate_handshake.check_expected(expected_peer: Maybe<&2, +List<U32>>) -> Bool:
  match expected_peer:
    case None{}:
      True{}
    case Some{pk}:
      valid_identity_key(pk)

def initiate_handshake.dup(existing: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_pub: +List<U32>, +session_nonce: +List<U32>, +expected_peer: Maybe<&2, +List<U32>>, +cert_policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, HandshakeStartOut>:
  match existing:
    case Some{_}:
      Fail{ReplayedNonce{}}
    case None{}:
      initiate_handshake.expected_ok(initiate_handshake.check_expected(expected_peer) && policy_certifiers_ok(cert_policy), state, time, local_pub, session_nonce, expected_peer, cert_policy)

def initiate_handshake.pub(pub_res: Result<&2, &2, AuthRealError, +List<U32>>, +state: AuthState, +time: TimePolicy, +session_nonce: +List<U32>, expected_peer: Maybe<&2, +List<U32>>, +cert_policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, HandshakeStartOut>:
  match pub_res state:
    case Fail{e} _:
      Fail{e}
    case Done{local_pub} AuthState{sessions, _}:
      initiate_handshake.dup(find_session(sessions, session_nonce), state, time, local_pub, session_nonce, expected_peer, cert_policy)

def initiate_handshake.nonce(ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, expected_peer: Maybe<&2, +List<U32>>, +cert_policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, HandshakeStartOut>:
  match ok:
    case False{}:
      Fail{InvalidNonce{}}
    case True{}:
      initiate_handshake.pub(local_identity_pub(local_priv), state, time, session_nonce, expected_peer, cert_policy)

def initiate_handshake(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, expected_peer: Maybe<&2, +List<U32>>, +cert_policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, HandshakeStartOut>:
  initiate_handshake.nonce(nonce_ok(session_nonce), state, time, local_priv, session_nonce, expected_peer, cert_policy)

# --- 7.2 Server receives initialRequest (B processes A's request, replies initialResponse) ---

def receive_initial_request.signed(sig_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +time: TimePolicy, +local_pub: +List<U32>, +server_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +server_policy: CertificatePolicy, certs_to_send: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialRequestOut>:
  match sig_res time:
    case Fail{e} _:
      Fail{e}
    case Done{sig} TimePolicy{now, _, _}:
      +req_certs = policy_requires_certs(server_policy)
      # Unsigned initialRequest leaves is_authenticated = False{} until peer sends a signed follow-up.
      +sess : AuthSession = AuthSession{server_nonce, Some{peer_nonce}, Some{peer_pub}, False{}, req_certs, Bool.not(req_certs), server_policy, now, Con{peer_nonce, Nil{}}}
      +st1 : AuthState = record_initial_nonce(add_session(state, sess), peer_pub, peer_nonce)
      +resp : InitialResponseMsg = InitialResponseMsg{default_version(), local_pub, server_nonce, peer_nonce, certs_to_send, public_certificate_request(server_policy), sig}
      Done{InitialRequestOut{st1, resp}}

def receive_initial_request.pub(pub_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +server_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +server_policy: CertificatePolicy, certs_to_send: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialRequestOut>:
  match pub_res:
    case Fail{e}:
      Fail{e}
    case Done{local_pub}:
      +preimage = List.append(&2, U32, peer_nonce, server_nonce)
      receive_initial_request.signed(sign_auth_message(local_priv, peer_pub, peer_nonce, server_nonce, preimage), state, time, local_pub, server_nonce, peer_pub, peer_nonce, server_policy, certs_to_send)

def receive_initial_request.replay(replayed: Bool, existing: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +server_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +server_policy: CertificatePolicy, certs_to_send: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialRequestOut>:
  match replayed existing:
    case True{} _:
      Fail{ReplayedNonce{}}
    case False{} Some{_}:
      Fail{ReplayedNonce{}}
    case False{} None{}:
      receive_initial_request.pub(local_identity_pub(local_priv), state, time, local_priv, server_nonce, peer_pub, peer_nonce, server_policy, certs_to_send)

def receive_initial_request.fields(v_ok: Bool, k_ok: Bool, n_ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +server_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +server_policy: CertificatePolicy, certs_to_send: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialRequestOut>:
  match v_ok k_ok n_ok state:
    case False{} _ _ _:
      Fail{InvalidVersion{}}
    case True{} False{} _ _:
      Fail{InvalidIdentityKey{}}
    case True{} True{} False{} _:
      Fail{InvalidNonce{}}
    case True{} True{} True{} AuthState{sessions, _}:
      receive_initial_request.replay(initial_nonce_used(state, peer_pub, peer_nonce), find_session(sessions, server_nonce), state, time, local_priv, server_nonce, peer_pub, peer_nonce, server_policy, certs_to_send)

def receive_initial_request(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +server_nonce: +List<U32>, +req: InitialRequestMsg, +server_policy: CertificatePolicy, certs_to_send: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialRequestOut>:
  match req:
    case InitialRequestMsg{version, peer_pub, peer_nonce, _}:
      receive_initial_request.fields(version_ok(version), valid_identity_key(peer_pub) && policy_certifiers_ok(server_policy), nonce_ok(peer_nonce) && nonce_ok(server_nonce), state, time, local_priv, server_nonce, peer_pub, peer_nonce, server_policy, certs_to_send)

# --- 7.3 Client receives initialResponse (A authenticates B) ---

def receive_initial_response.certs_done(res: Result<&2, &2, AuthRealError, +List<VerifiedCertificate>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +peer_nonce: +List<U32>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match res sess time:
    case Fail{e} _ _:
      Fail{e}
    case Done{vcs} AuthSession{sn, _, _, _, creq, _, pol, _, used} TimePolicy{now, _, _}:
      +next_sess : AuthSession = AuthSession{sn, Some{peer_nonce}, Some{peer_pub}, True{}, creq, True{}, pol, now, Con{peer_nonce, used}}
      Done{InitialResponseOut{put_session(state, next_sess), peer_pub, vcs}}

def receive_initial_response.certs(state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match sess time certs:
    case AuthSession{sn, _, _, _, False{}, cval, pol, _, used} TimePolicy{now, _, _} _:
      +next_sess : AuthSession = AuthSession{sn, Some{peer_nonce}, Some{peer_pub}, True{}, False{}, cval, pol, now, Con{peer_nonce, used}}
      Done{InitialResponseOut{put_session(state, next_sess), peer_pub, Nil{}}}
    case AuthSession{sn, _, _, _, True{}, _, pol, _, used} TimePolicy{now, _, _} Nil{}:
      # Certificates required, none attached yet: transport authenticated, certs still pending!
      +next_sess : AuthSession = AuthSession{sn, Some{peer_nonce}, Some{peer_pub}, True{}, True{}, False{}, pol, now, Con{peer_nonce, used}}
      Done{InitialResponseOut{put_session(state, next_sess), peer_pub, Nil{}}}
    case AuthSession{_, _, _, _, True{}, _, pol, _, _} _ Con{_, _}:
      receive_initial_response.certs_done(verify_certificate_exchange(certs, peer_pub, pol, local_priv), state, sess, time, peer_pub, peer_nonce)

def receive_initial_response.sig(sig_valid: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match sig_valid:
    case False{}:
      Fail{InvalidSignature{}}
    case True{}:
      receive_initial_response.certs(state, sess, time, local_priv, peer_pub, peer_nonce, certs)

def receive_initial_response.replay(replayed: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +sig: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match replayed sess:
    case True{} _:
      Fail{ReplayedNonce{}}
    case False{} AuthSession{sn, _, _, _, _, _, _, _, _}:
      +preimage = List.append(&2, U32, sn, peer_nonce)
      receive_initial_response.sig(verify_auth_signature(local_priv, peer_pub, sn, peer_nonce, preimage, sig), state, sess, time, local_priv, peer_pub, peer_nonce, certs)

def receive_initial_response.pin_matches(expected: Maybe<&2, +List<U32>>, +actual: +List<U32>) -> Bool:
  match expected:
    case None{}:
      True{}
    case Some{pk}:
      bytes_eq(pk, actual)

def receive_initial_response.identity(id_ok: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +sig: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match id_ok sess:
    case False{} _:
      Fail{IdentityMismatch{}}
    case True{} AuthSession{_, _, _, _, _, _, _, _, used}:
      receive_initial_response.replay(bytes_list_contains(used, peer_nonce), state, sess, time, local_priv, peer_pub, peer_nonce, sig, certs)

def receive_initial_response.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +sig: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, _, expected_pk, _, _, _, _, _, _}:
      receive_initial_response.identity(receive_initial_response.pin_matches(expected_pk, peer_pub), state, sess, time, local_priv, peer_pub, peer_nonce, sig, certs)

def receive_initial_response.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +sig: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        # Only the initiator's pending challenge has no assigned peer nonce.
        case AuthSession{_, Some{_}, _, _, _, _, _, _, _}:
          Fail{ReplayedNonce{}}
        case AuthSession{_, None{}, _, _, _, _, _, lu, _}:
          receive_initial_response.time(check_time_policy(lu, time), state, sess, time, local_priv, peer_pub, peer_nonce, sig, certs)

def receive_initial_response.fields(v_ok: Bool, k_ok: Bool, n_ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +your_nonce: +List<U32>, +sig: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match v_ok k_ok n_ok state:
    case False{} _ _ _:
      Fail{InvalidVersion{}}
    case True{} False{} _ _:
      Fail{InvalidIdentityKey{}}
    case True{} True{} False{} _:
      Fail{InvalidNonce{}}
    case True{} True{} True{} AuthState{sessions, _}:
      receive_initial_response.sess(find_session(sessions, your_nonce), state, time, local_priv, peer_pub, peer_nonce, sig, certs)

def receive_initial_response(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +resp: InitialResponseMsg) -> Result<&2, &2, AuthRealError, InitialResponseOut>:
  match resp:
    case InitialResponseMsg{version, peer_pub, peer_nonce, your_nonce, certs, _, sig}:
      receive_initial_response.fields(version_ok(version), valid_identity_key(peer_pub), nonce_ok(peer_nonce) && nonce_ok(your_nonce), state, time, local_priv, peer_pub, peer_nonce, your_nonce, sig, certs)

# --- 7.4 Outbound signed message helpers ---

def require_session_identity(expected: Maybe<&2, +List<U32>>, +claimed: +List<U32>) -> Bool:
  match expected:
    case None{}:
      False{}
    case Some{pk}:
      bytes_eq(pk, claimed)

def send_certificate_request.signed(sig_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_pub: +List<U32>, +msg_nonce: +List<U32>, +peer_nonce: +List<U32>, +policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestSendOut>:
  match sig_res sess time:
    case Fail{e} _ _:
      Fail{e}
    case Done{sig} AuthSession{sn, pn, pk, auth, _, _, _, _, used} TimePolicy{now, _, _}:
      +req_certs = policy_requires_certs(policy)
      +next_sess : AuthSession = AuthSession{sn, pn, pk, auth, req_certs, Bool.not(req_certs), policy, now, used}
      +msg : CertificateRequestMsg = CertificateRequestMsg{default_version(), local_pub, msg_nonce, sn, peer_nonce, public_certificate_request(policy), sig}
      Done{CertRequestSendOut{put_session(state, next_sess), msg}}

def send_certificate_request.pub(pub_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestSendOut>:
  match pub_res:
    case Fail{e}:
      Fail{e}
    case Done{local_pub}:
      +data = encode_certificate_policy(policy)
      send_certificate_request.signed(sign_auth_message(local_priv, peer_pub, msg_nonce, peer_nonce, data), state, sess, time, local_pub, msg_nonce, peer_nonce, policy)

def send_certificate_request.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestSendOut>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, Some{peer_nonce}, Some{peer_pub}, True{}, _, _, _, _, _}:
      send_certificate_request.pub(local_identity_pub(local_priv), state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, policy)
    case Done{_} _:
      Fail{SessionNotAuthenticated{}}

def send_certificate_request.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestSendOut>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        case AuthSession{_, _, _, _, _, _, _, lu, _}:
          send_certificate_request.time(check_time_policy(lu, time), state, sess, time, local_priv, msg_nonce, policy)

def send_certificate_request.ok(ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestSendOut>:
  match ok state:
    case False{} _:
      Fail{InvalidNonce{}}
    case True{} AuthState{sessions, _}:
      send_certificate_request.sess(find_session(sessions, session_nonce), state, time, local_priv, msg_nonce, policy)

def send_certificate_request(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +policy: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestSendOut>:
  send_certificate_request.ok(nonce_ok(session_nonce) && nonce_ok(msg_nonce) && policy_certifiers_ok(policy), state, time, local_priv, session_nonce, msg_nonce, policy)

# --- 7.5 Receive certificateRequest ---

def receive_certificate_request.sig(sig_valid: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match sig_valid sess time:
    case False{} _ _:
      Fail{InvalidSignature{}}
    case True{} AuthSession{sn, pn, pk, _, creq, cval, pol, _, used} TimePolicy{now, _, _}:
      +next_sess : AuthSession = AuthSession{sn, pn, pk, True{}, creq, cval, pol, now, Con{msg_nonce, used}}
      Done{CertRequestRecvOut{put_session(state, next_sess), peer_pub, public_certificate_request(requested)}}

def receive_certificate_request.replay(replayed: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match replayed sess:
    case True{} _:
      Fail{ReplayedNonce{}}
    case False{} AuthSession{sn, _, _, _, _, _, _, _, _}:
      +data = encode_certificate_policy(requested)
      receive_certificate_request.sig(verify_auth_signature(local_priv, peer_pub, msg_nonce, sn, data, sig), state, sess, time, peer_pub, msg_nonce, requested)

def receive_certificate_request.identity(id_ok: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match id_ok sess:
    case False{} _:
      Fail{IdentityMismatch{}}
    case True{} AuthSession{_, _, _, _, _, _, _, _, used}:
      receive_certificate_request.replay(bytes_list_contains(used, msg_nonce), state, sess, time, local_priv, peer_pub, msg_nonce, requested, sig)

def receive_certificate_request.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, _, expected_pk, _, _, _, _, _, _}:
      receive_certificate_request.identity(require_session_identity(expected_pk, peer_pub), state, sess, time, local_priv, peer_pub, msg_nonce, requested, sig)

def receive_certificate_request.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +requested: CertificatePolicy, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        case AuthSession{_, _, _, _, _, _, _, lu, _}:
          receive_certificate_request.time(check_time_policy(lu, time), state, sess, time, local_priv, peer_pub, msg_nonce, requested, sig)

def receive_certificate_request.fields(v_ok: Bool, k_ok: Bool, n_ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +requested: CertificatePolicy, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match v_ok k_ok n_ok state:
    case False{} _ _ _:
      Fail{InvalidVersion{}}
    case True{} False{} _ _:
      Fail{InvalidIdentityKey{}}
    case True{} True{} False{} _:
      Fail{InvalidNonce{}}
    case True{} True{} True{} AuthState{sessions, _}:
      receive_certificate_request.sess(find_session(sessions, your_nonce), state, time, local_priv, peer_pub, msg_nonce, requested, sig)

def receive_certificate_request(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +msg: CertificateRequestMsg) -> Result<&2, &2, AuthRealError, CertRequestRecvOut>:
  match msg:
    case CertificateRequestMsg{version, peer_pub, msg_nonce, _, your_nonce, requested, sig}:
      receive_certificate_request.fields(version_ok(version), valid_identity_key(peer_pub), nonce_ok(msg_nonce) && nonce_ok(your_nonce), state, time, local_priv, peer_pub, msg_nonce, your_nonce, requested, sig)

# --- 7.6 Send & Receive certificateResponse (real BRC-52/53 verification!) ---

def send_certificate_response.signed(sig_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_pub: +List<U32>, +msg_nonce: +List<U32>, +peer_nonce: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  match sig_res sess time:
    case Fail{e} _ _:
      Fail{e}
    case Done{sig} AuthSession{sn, pn, pk, auth, creq, cval, pol, _, used} TimePolicy{now, _, _}:
      +next_sess : AuthSession = AuthSession{sn, pn, pk, auth, creq, cval, pol, now, used}
      +msg : CertificateResponseMsg = CertificateResponseMsg{default_version(), local_pub, msg_nonce, sn, peer_nonce, certs, sig}
      Done{CertResponseSendOut{put_session(state, next_sess), msg}}

def send_certificate_response.encoded(enc: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +local_pub: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  match enc:
    case Fail{e}:
      Fail{e}
    case Done{data}:
      send_certificate_response.signed(sign_auth_message(local_priv, peer_pub, msg_nonce, peer_nonce, data), state, sess, time, local_pub, msg_nonce, peer_nonce, certs)

def send_certificate_response.pub(pub_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  match pub_res:
    case Fail{e}:
      Fail{e}
    case Done{local_pub}:
      send_certificate_response.encoded(encode_certificate_bundle(certs), state, sess, time, local_priv, local_pub, msg_nonce, peer_pub, peer_nonce, certs)

def send_certificate_response.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, Some{peer_nonce}, Some{peer_pub}, True{}, _, _, _, _, _}:
      send_certificate_response.pub(local_identity_pub(local_priv), state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, certs)
    case Done{_} _:
      Fail{SessionNotAuthenticated{}}

def send_certificate_response.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        case AuthSession{_, _, _, _, _, _, _, lu, _}:
          send_certificate_response.time(check_time_policy(lu, time), state, sess, time, local_priv, msg_nonce, certs)

def send_certificate_response.ok(ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  match ok state:
    case False{} _:
      Fail{InvalidNonce{}}
    case True{} AuthState{sessions, _}:
      send_certificate_response.sess(find_session(sessions, session_nonce), state, time, local_priv, msg_nonce, certs)

def send_certificate_response(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseSendOut>:
  send_certificate_response.ok(nonce_ok(session_nonce) && nonce_ok(msg_nonce), state, time, local_priv, session_nonce, msg_nonce, certs)

def receive_certificate_response.verified(res: Result<&2, &2, AuthRealError, +List<VerifiedCertificate>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +msg_nonce: +List<U32>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match res sess time:
    case Fail{e} _ _:
      Fail{e}
    case Done{vcs} AuthSession{sn, pn, pk, _, creq, _, pol, _, used} TimePolicy{now, _, _}:
      +next_sess : AuthSession = AuthSession{sn, pn, pk, True{}, creq, True{}, pol, now, Con{msg_nonce, used}}
      Done{CertResponseRecvOut{put_session(state, next_sess), peer_pub, vcs}}

def receive_certificate_response.sig(sig_valid: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match sig_valid sess:
    case False{} _:
      Fail{InvalidSignature{}}
    case True{} AuthSession{_, _, _, _, _, _, pol, _, _}:
      receive_certificate_response.verified(verify_certificate_exchange(certs, peer_pub, pol, local_priv), state, sess, time, peer_pub, msg_nonce)

def receive_certificate_response.encoded(enc: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +sig: +List<U32>, certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match enc sess:
    case Fail{e} _:
      Fail{e}
    case Done{data} AuthSession{sn, _, _, _, _, _, _, _, _}:
      receive_certificate_response.sig(verify_auth_signature(local_priv, peer_pub, msg_nonce, sn, data, sig), state, sess, time, local_priv, peer_pub, msg_nonce, certs)

def receive_certificate_response.replay(replayed: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +sig: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match replayed:
    case True{}:
      Fail{ReplayedNonce{}}
    case False{}:
      receive_certificate_response.encoded(encode_certificate_bundle(certs), state, sess, time, local_priv, peer_pub, msg_nonce, sig, certs)

def receive_certificate_response.identity(id_ok: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +sig: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match id_ok sess:
    case False{} _:
      Fail{IdentityMismatch{}}
    case True{} AuthSession{_, _, _, _, _, _, _, _, used}:
      receive_certificate_response.replay(bytes_list_contains(used, msg_nonce), state, sess, time, local_priv, peer_pub, msg_nonce, sig, certs)

def receive_certificate_response.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +sig: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, _, expected_pk, _, _, _, _, _, _}:
      receive_certificate_response.identity(require_session_identity(expected_pk, peer_pub), state, sess, time, local_priv, peer_pub, msg_nonce, sig, certs)

def receive_certificate_response.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +sig: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        case AuthSession{_, _, _, _, _, _, _, lu, _}:
          receive_certificate_response.time(check_time_policy(lu, time), state, sess, time, local_priv, peer_pub, msg_nonce, sig, certs)

def receive_certificate_response.fields(v_ok: Bool, k_ok: Bool, n_ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +sig: +List<U32>, +certs: +List<Cert.CertificateWithKeyring>) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match v_ok k_ok n_ok state:
    case False{} _ _ _:
      Fail{InvalidVersion{}}
    case True{} False{} _ _:
      Fail{InvalidIdentityKey{}}
    case True{} True{} False{} _:
      Fail{InvalidNonce{}}
    case True{} True{} True{} AuthState{sessions, _}:
      receive_certificate_response.sess(find_session(sessions, your_nonce), state, time, local_priv, peer_pub, msg_nonce, sig, certs)

def receive_certificate_response(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +msg: CertificateResponseMsg) -> Result<&2, &2, AuthRealError, CertResponseRecvOut>:
  match msg:
    case CertificateResponseMsg{version, peer_pub, msg_nonce, _, your_nonce, certs, sig}:
      receive_certificate_response.fields(version_ok(version), valid_identity_key(peer_pub), nonce_ok(msg_nonce) && nonce_ok(your_nonce), state, time, local_priv, peer_pub, msg_nonce, your_nonce, sig, certs)

# --- 7.7 Send & Receive General Message (BRC-103 §6.5) ---

def send_general_message.signed(sig_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_pub: +List<U32>, +msg_nonce: +List<U32>, +peer_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  match sig_res sess time:
    case Fail{e} _ _:
      Fail{e}
    case Done{sig} AuthSession{sn, pn, pk, auth, creq, cval, pol, _, used} TimePolicy{now, _, _}:
      +next_sess : AuthSession = AuthSession{sn, pn, pk, auth, creq, cval, pol, now, used}
      +msg : GeneralMsg = GeneralMsg{default_version(), local_pub, msg_nonce, peer_nonce, payload, sig}
      Done{GeneralSendOut{put_session(state, next_sess), msg}}

def send_general_message.pub(pub_res: Result<&2, &2, AuthRealError, +List<U32>>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  match pub_res:
    case Fail{e}:
      Fail{e}
    case Done{local_pub}:
      send_general_message.signed(sign_auth_message(local_priv, peer_pub, msg_nonce, peer_nonce, payload), state, sess, time, local_pub, msg_nonce, peer_nonce, payload)

def send_general_message.cert_gate(creq: Bool, cval: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +peer_pub: +List<U32>, +peer_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  match creq cval:
    case True{} False{}:
      Fail{CertificateRequired{}}
    case _ _:
      send_general_message.pub(local_identity_pub(local_priv), state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, payload)

def send_general_message.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, Some{peer_nonce}, Some{peer_pub}, True{}, creq, cval, _, _, _}:
      send_general_message.cert_gate(creq, cval, state, sess, time, local_priv, msg_nonce, peer_pub, peer_nonce, payload)
    case Done{_} _:
      Fail{SessionNotAuthenticated{}}

def send_general_message.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        case AuthSession{_, _, _, _, _, _, _, lu, _}:
          send_general_message.time(check_time_policy(lu, time), state, sess, time, local_priv, msg_nonce, payload)

def send_general_message.ok(ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  match ok state:
    case False{} _:
      Fail{InvalidNonce{}}
    case True{} AuthState{sessions, _}:
      send_general_message.sess(find_session(sessions, session_nonce), state, time, local_priv, msg_nonce, payload)

def send_general_message(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, GeneralSendOut>:
  send_general_message.ok(nonce_ok(session_nonce) && nonce_ok(msg_nonce) && Validated.bytes_ok(payload), state, time, local_priv, session_nonce, msg_nonce, payload)

def receive_general_message.cert_gate(creq: Bool, cval: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match creq cval sess time:
    case True{} False{} _ _:
      Fail{CertificateRequired{}}
    case _ _ AuthSession{sn, pn, pk, _, _, _, pol, _, used} TimePolicy{now, _, _}:
      +next_sess : AuthSession = AuthSession{sn, pn, pk, True{}, creq, cval, pol, now, Con{msg_nonce, used}}
      Done{VerifiedGeneral{put_session(state, next_sess), peer_pub, payload}}

def receive_general_message.sig(sig_valid: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match sig_valid sess:
    case False{} _:
      Fail{InvalidSignature{}}
    case True{} AuthSession{_, _, _, _, creq, cval, _, _, _}:
      receive_general_message.cert_gate(creq, cval, state, sess, time, peer_pub, msg_nonce, payload)

def receive_general_message.replay(replayed: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match replayed sess:
    case True{} _:
      Fail{ReplayedNonce{}}
    case False{} AuthSession{sn, _, _, _, _, _, _, _, _}:
      receive_general_message.sig(verify_auth_signature(local_priv, peer_pub, msg_nonce, sn, payload, sig), state, sess, time, peer_pub, msg_nonce, payload)

def receive_general_message.identity(id_ok: Bool, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match id_ok sess:
    case False{} _:
      Fail{IdentityMismatch{}}
    case True{} AuthSession{_, _, _, _, _, _, _, _, used}:
      receive_general_message.replay(bytes_list_contains(used, msg_nonce), state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig)

def receive_general_message.time(t_res: Result<&2, &2, AuthRealError, Unit>, state: AuthState, +sess: AuthSession, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match t_res sess:
    case Fail{e} _:
      Fail{e}
    case Done{_} AuthSession{_, _, expected_pk, _, _, _, _, _, _}:
      receive_general_message.identity(require_session_identity(expected_pk, peer_pub), state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig)

def receive_general_message.sess(found: Maybe<&2, AuthSession>, state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +payload: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match found:
    case None{}:
      Fail{SessionNotFound{}}
    case Some{+sess}:
      match sess:
        case AuthSession{_, _, _, _, _, _, _, lu, _}:
          receive_general_message.time(check_time_policy(lu, time), state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig)

def receive_general_message.fields(v_ok: Bool, k_ok: Bool, n_ok: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +payload: +List<U32>, +sig: +List<U32>) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match v_ok k_ok n_ok state:
    case False{} _ _ _:
      Fail{InvalidVersion{}}
    case True{} False{} _ _:
      Fail{InvalidIdentityKey{}}
    case True{} True{} False{} _:
      Fail{InvalidNonce{}}
    case True{} True{} True{} AuthState{sessions, _}:
      receive_general_message.sess(find_session(sessions, your_nonce), state, time, local_priv, peer_pub, msg_nonce, payload, sig)

def receive_general_message(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +msg: GeneralMsg) -> Result<&2, &2, AuthRealError, VerifiedGeneral>:
  match msg:
    case GeneralMsg{version, peer_pub, msg_nonce, your_nonce, payload, sig}:
      receive_general_message.fields(version_ok(version), valid_identity_key(peer_pub), nonce_ok(msg_nonce) && nonce_ok(your_nonce) && Validated.bytes_ok(payload), state, time, local_priv, peer_pub, msg_nonce, your_nonce, payload, sig)

# Optional BRC-77 signed inner payload verification on top of a VerifiedGeneral
def verify_general_brc77_envelope.verified(res: Result<&2, &2, Msg.MsgError, Msg.AuthenticatedSigned>) -> Result<&2, &2, AuthRealError, Msg.AuthenticatedSigned>:
  match res:
    case Done{auth_signed}:
      Done{auth_signed}
    case Fail{_}:
      Fail{InvalidSignature{}}

def verify_general_brc77_envelope.parsed(parsed: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, +inner_message: +List<U32>, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, Msg.AuthenticatedSigned>:
  match parsed:
    case Fail{_}:
      Fail{InvalidTranscript{}}
    case Done{env}:
      verify_general_brc77_envelope.verified(Msg.verify_signed(inner_message, env, local_priv))

def verify_general_brc77_envelope(vg: VerifiedGeneral, +inner_message: +List<U32>, +local_priv: +List<U32>) -> Result<&2, &2, AuthRealError, Msg.AuthenticatedSigned>:
  match vg:
    case VerifiedGeneral{_, _, payload}:
      verify_general_brc77_envelope.parsed(Msg.parse_signed(payload), inner_message, local_priv)

# ==============================================================================
# 8. BRC-104 HTTP Request & Response Preimage Codec (BRC-104 §§6.3, 6.7, 6.8, 6.9)
# ==============================================================================

def encode_len_prefixed(+bs: +List<U32>) -> +List<U32>:
  List.append(&2, U32, nat_varint(List.length(&2, U32, bs)), bs)

def encode_optional_bytes(m: Maybe<&2, +List<U32>>) -> +List<U32>:
  match m:
    case None{}:
      varint_minus_one()
    case Some{Nil{}}:
      varint_minus_one()
    case Some{+bs}:
      encode_len_prefixed(bs)

def encode_http_headers.loop(headers: +List<Auth.AuthHeader>) -> +List<U32>:
  match headers:
    case Nil{}:
      Nil{}
    case Auth.AuthHeader{name, val} <> rest:
      +lname = Auth.lowercase_bytes(name)
      +pair = List.append(&2, U32, encode_len_prefixed(lname), encode_len_prefixed(val))
      List.append(&2, U32, pair, encode_http_headers.loop(rest))

def encode_http_headers(+headers: +List<Auth.AuthHeader>, serving: Bool) -> +List<U32>:
  +included = Auth.http_included_headers(headers, serving)
  List.append(&2, U32, nat_varint(List.length(&2, Auth.AuthHeader, included)), encode_http_headers.loop(included))

def query_valid(q: Maybe<&2, +List<U32>>) -> Bool:
  match q:
    case None{}:
      True{}
    case Some{Nil{}}:
      True{}
    case Some{+first <> rest}:
      # BRC-104 §6.7.2: query string includes leading '?' (63).
      +bs : +List<U32> = Con{first, rest}
      U32.is_eq(first, 63) && Auth.http_query_ok(bs) && Validated.bytes_ok(bs)

def body_valid(b: Maybe<&2, +List<U32>>) -> Bool:
  match b:
    case None{}:
      True{}
    case Some{bs}:
      Validated.bytes_ok(bs)

def encode_http_request_preimage.go(ok: Bool, +req: Auth.HttpRequestAuth) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match ok req:
    case False{} _:
      Fail{InvalidHttpFrame{}}
    case True{} Auth.HttpRequestAuth{req_id, method, path, query, headers, body}:
      +p1 = List.append(&2, U32, req_id, encode_len_prefixed(method))
      +p2 = List.append(&2, U32, p1, encode_len_prefixed(Auth.http_signing_path(path)))
      +p3 = List.append(&2, U32, p2, encode_optional_bytes(query))
      +p4 = List.append(&2, U32, p3, encode_http_headers(headers, False{}))
      Done{List.append(&2, U32, p4, encode_optional_bytes(body))}

def encode_http_request_preimage(+req: Auth.HttpRequestAuth) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match req:
    case Auth.HttpRequestAuth{req_id, method, path, query, headers, body}:
      +ok = Auth.http_request_id_ok(req_id) && Validated.bytes_ok(req_id) && Auth.http_method_ok(method) && Auth.http_path_ok(path) && Validated.bytes_ok(path) && query_valid(query) && Auth.headers_no_dupes(headers) && Auth.headers_all_ok(headers) && body_valid(body)
      encode_http_request_preimage.go(ok, req)

def encode_http_response_preimage.go(ok: Bool, +resp: Auth.HttpResponseAuth) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match ok resp:
    case False{} _:
      Fail{InvalidHttpFrame{}}
    case True{} Auth.HttpResponseAuth{req_id, status, headers, body}:
      +p1 = List.append(&2, U32, req_id, u32_varint(status))
      +p2 = List.append(&2, U32, p1, encode_http_headers(headers, True{}))
      Done{List.append(&2, U32, p2, encode_optional_bytes(body))}

def encode_http_response_preimage(+resp: Auth.HttpResponseAuth) -> Result<&2, &2, AuthRealError, +List<U32>>:
  match resp:
    case Auth.HttpResponseAuth{req_id, status, headers, body}:
      +ok = Auth.http_request_id_ok(req_id) && Validated.bytes_ok(req_id) && Auth.http_status_ok(status) && Auth.headers_no_dupes(headers) && Auth.headers_all_ok(headers) && body_valid(body)
      encode_http_response_preimage.go(ok, resp)

# --- Unauthenticated BRC-104 preimage parsing (strict bounded cursor) ---

type ParsedOptBytes is Data:
  ParsedOptBytes{value: Maybe<&2, +List<U32>>, rest: Cursor.Cursor}

type ParsedHeaders is Data:
  ParsedHeaders{headers: +List<Auth.AuthHeader>, rest: Cursor.Cursor}

def read_varint_u64.go(res: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>) -> Result<&2, &2, AuthRealError, Cursor.CursorU64>:
  match res:
    case Done{CompactSize.CompactOut{v, rest}}:
      Done{Cursor.CursorU64{v, rest}}
    case Fail{_}:
      Fail{InvalidHttpFrame{}}

def read_varint_u64(cur: Cursor.Cursor) -> Result<&2, &2, AuthRealError, Cursor.CursorU64>:
  read_varint_u64.go(CompactSize.decode(cur))

def read_exact_u32.go(res: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, AuthRealError, Cursor.CursorExact>:
  match res:
    case Done{c}:
      Done{c}
    case Fail{Cursor.ResourceLimit{}}:
      Fail{ResourceLimit{}}
    case Fail{_}:
      Fail{InvalidHttpFrame{}}

def read_exact_u32(+n: U32, +limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthRealError, Cursor.CursorExact>:
  read_exact_u32.go(Cursor.read_exact(limit, n, cur))

def read_len_prefixed_u32.check(ok: Bool, hi_zero: Bool, +n: U32, +limit: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthRealError, Cursor.CursorExact>:
  match ok hi_zero:
    case False{} _:
      Fail{ResourceLimit{}}
    case True{} False{}:
      Fail{ResourceLimit{}}
    case True{} True{}:
      read_exact_u32(n, limit, rest)

def read_len_prefixed_u32.v(res: Result<&2, &2, AuthRealError, Cursor.CursorU64>, +limit: U32) -> Result<&2, &2, AuthRealError, Cursor.CursorExact>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorU64{U64.U64{+lo, hi}, rest}}:
      read_len_prefixed_u32.check(U32.is_le(lo, limit), U32.is_eq(hi, 0), lo, limit, rest)

def read_len_prefixed_u32(+limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthRealError, Cursor.CursorExact>:
  read_len_prefixed_u32.v(read_varint_u64(cur), limit)

def read_opt_bytes.exact(res: Result<&2, &2, AuthRealError, Cursor.CursorExact>) -> Result<&2, &2, AuthRealError, ParsedOptBytes>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{bs, rest}}:
      Done{ParsedOptBytes{Some{bs}, rest}}

def read_opt_bytes.check(is_m1: Bool, hi_zero: Bool, ok: Bool, +lo: U32, +limit: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedOptBytes>:
  match is_m1 hi_zero ok:
    case True{} _ _:
      Done{ParsedOptBytes{None{}, rest}}
    case False{} False{} _:
      Fail{ResourceLimit{}}
    case False{} True{} False{}:
      Fail{ResourceLimit{}}
    case False{} True{} True{}:
      read_opt_bytes.exact(read_exact_u32(lo, limit, rest))

def read_opt_bytes.v(res: Result<&2, &2, AuthRealError, Cursor.CursorU64>, +limit: U32) -> Result<&2, &2, AuthRealError, ParsedOptBytes>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorU64{+v, rest}}:
      match v:
        case U64.U64{+lo, hi}:
          read_opt_bytes.check(is_minus_one_u64(v), U32.is_eq(hi, 0), U32.is_le(lo, limit), lo, limit, rest)

def read_opt_bytes(+limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedOptBytes>:
  read_opt_bytes.v(read_varint_u64(cur), limit)

type ParsedOneHeader is Data:
  ParsedOneHeader{header: Auth.AuthHeader, rest: Cursor.Cursor}

def read_one_header.val(res: Result<&2, &2, AuthRealError, Cursor.CursorExact>, +name: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedOneHeader>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{val, rest}}:
      Done{ParsedOneHeader{Auth.AuthHeader{name, val}, rest}}

def read_one_header.key(res: Result<&2, &2, AuthRealError, Cursor.CursorExact>) -> Result<&2, &2, AuthRealError, ParsedOneHeader>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{name, rest}}:
      read_one_header.val(read_len_prefixed_u32(4096, rest), name)

def read_one_header(cur: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedOneHeader>:
  read_one_header.key(read_len_prefixed_u32(64, cur))

def parsed_one_header.hdr(one: ParsedOneHeader) -> Auth.AuthHeader:
  match one:
    case ParsedOneHeader{hdr, _}:
      hdr

def parsed_one_header.rest(one: ParsedOneHeader) -> Cursor.Cursor:
  match one:
    case ParsedOneHeader{_, rest}:
      rest

def read_headers.loop(fuel: Nat, cur: Cursor.Cursor, acc: +List<Auth.AuthHeader>) -> Result<&2, &2, AuthRealError, ParsedHeaders>:
  match fuel:
    case 0n:
      Done{ParsedHeaders{List.reverse(&2, Auth.AuthHeader, acc), cur}}
    case 1n+p:
      do Result<&2, &2, AuthRealError, ParsedHeaders>:
        +one : ParsedOneHeader <- read_one_header(cur)
        more : ParsedHeaders <- read_headers.loop(p, parsed_one_header.rest(one), Con{parsed_one_header.hdr(one), acc})
        return more

def read_headers.count(hi_zero: Bool, ok: Bool, +count: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedHeaders>:
  match hi_zero ok:
    case False{} _:
      Fail{ResourceLimit{}}
    case True{} False{}:
      Fail{ResourceLimit{}}
    case True{} True{}:
      read_headers.loop(U32.to_nat(count), rest, Nil{})

def read_headers.v(res: Result<&2, &2, AuthRealError, Cursor.CursorU64>) -> Result<&2, &2, AuthRealError, ParsedHeaders>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorU64{U64.U64{+lo, hi}, rest}}:
      # Bounded header count cap: 512 (matches AuthFetch MAX_AUTH_RESPONSE_HEADERS).
      read_headers.count(U32.is_eq(hi, 0), U32.is_le(lo, 512), lo, rest)

def read_headers(cur: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedHeaders>:
  read_headers.v(read_varint_u64(cur))

def parse_http_request_preimage.finish(body_res: Result<&2, &2, AuthRealError, ParsedOptBytes>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>, query: Maybe<&2, +List<U32>>, headers: +List<Auth.AuthHeader>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  match body_res:
    case Fail{e}:
      Fail{e}
    case Done{ParsedOptBytes{body, Cursor.Cursor{Nil{}}}}:
      Done{ParsedHttpRequest{req_id, method, path, query, headers, body}}
    case Done{_}:
      Fail{InvalidHttpFrame{}}

def parse_http_request_preimage.hdrs(hdrs_res: Result<&2, &2, AuthRealError, ParsedHeaders>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>, query: Maybe<&2, +List<U32>>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  match hdrs_res:
    case Fail{e}:
      Fail{e}
    case Done{ParsedHeaders{headers, rest}}:
      parse_http_request_preimage.finish(read_opt_bytes(16777216, rest), req_id, method, path, query, headers)

def parse_http_request_preimage.query(q_res: Result<&2, &2, AuthRealError, ParsedOptBytes>, req_id: +List<U32>, method: +List<U32>, path: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  match q_res:
    case Fail{e}:
      Fail{e}
    case Done{ParsedOptBytes{query, rest}}:
      parse_http_request_preimage.hdrs(read_headers(rest), req_id, method, path, query)

def parse_http_request_preimage.path(p_res: Result<&2, &2, AuthRealError, Cursor.CursorExact>, req_id: +List<U32>, method: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  match p_res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{path, rest}}:
      parse_http_request_preimage.query(read_opt_bytes(2048, rest), req_id, method, path)

def parse_http_request_preimage.method(m_res: Result<&2, &2, AuthRealError, Cursor.CursorExact>, req_id: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  match m_res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{method, rest}}:
      parse_http_request_preimage.path(read_len_prefixed_u32(2048, rest), req_id, method)

def parse_http_request_preimage.id(id_res: Result<&2, &2, AuthRealError, Cursor.CursorExact>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  match id_res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{req_id, rest}}:
      parse_http_request_preimage.method(read_len_prefixed_u32(32, rest), req_id)

def parse_http_request_preimage(+wire: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedHttpRequest>:
  parse_http_request_preimage.id(read_exact_u32(32, 32, Cursor.Cursor{wire}))

def parse_http_response_preimage.finish(body_res: Result<&2, &2, AuthRealError, ParsedOptBytes>, req_id: +List<U32>, status: U32, headers: +List<Auth.AuthHeader>) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:
  match body_res:
    case Fail{e}:
      Fail{e}
    case Done{ParsedOptBytes{body, Cursor.Cursor{Nil{}}}}:
      Done{ParsedHttpResponse{req_id, status, headers, body}}
    case Done{_}:
      Fail{InvalidHttpFrame{}}

def parse_http_response_preimage.hdrs(hdrs_res: Result<&2, &2, AuthRealError, ParsedHeaders>, req_id: +List<U32>, status: U32) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:
  match hdrs_res:
    case Fail{e}:
      Fail{e}
    case Done{ParsedHeaders{headers, rest}}:
      parse_http_response_preimage.finish(read_opt_bytes(16777216, rest), req_id, status, headers)

def parse_http_response_preimage.status_ok(ok: Bool, req_id: +List<U32>, status: U32, rest: Cursor.Cursor) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:
  match ok:
    case False{}:
      Fail{InvalidHttpFrame{}}
    case True{}:
      parse_http_response_preimage.hdrs(read_headers(rest), req_id, status)

def parse_http_response_preimage.status(st_res: Result<&2, &2, AuthRealError, Cursor.CursorU64>, req_id: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:
  match st_res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorU64{U64.U64{+lo, hi}, rest}}:
      parse_http_response_preimage.status_ok(U32.is_eq(hi, 0) && Auth.http_status_ok(lo), req_id, lo, rest)

def parse_http_response_preimage.id(id_res: Result<&2, &2, AuthRealError, Cursor.CursorExact>) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:
  match id_res:
    case Fail{e}:
      Fail{e}
    case Done{Cursor.CursorExact{req_id, rest}}:
      parse_http_response_preimage.status(read_varint_u64(rest), req_id)

def parse_http_response_preimage(+wire: +List<U32>) -> Result<&2, &2, AuthRealError, ParsedHttpResponse>:
  parse_http_response_preimage.id(read_exact_u32(32, 32, Cursor.Cursor{wire}))

# ==============================================================================
# 9. Authenticated BRC-104 HTTP Request & Response Transitions
#    Transport parsing can NEVER bypass transcript signature verification.
# ==============================================================================

def sign_http_request.sent(res: Result<&2, &2, AuthRealError, GeneralSendOut>, +preimage: +List<U32>) -> Result<&2, &2, AuthRealError, SignedHttpRequest>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{GeneralSendOut{next_state, msg}}:
      Done{SignedHttpRequest{next_state, msg, preimage}}

def sign_http_request.pre(pre: Result<&2, &2, AuthRealError, +List<U32>>, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>) -> Result<&2, &2, AuthRealError, SignedHttpRequest>:
  match pre:
    case Fail{e}:
      Fail{e}
    case Done{+preimage}:
      sign_http_request.sent(send_general_message(state, time, local_priv, session_nonce, msg_nonce, preimage), preimage)

def sign_http_request(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +req: Auth.HttpRequestAuth) -> Result<&2, &2, AuthRealError, SignedHttpRequest>:
  sign_http_request.pre(encode_http_request_preimage(req), state, time, local_priv, session_nonce, msg_nonce)

def verify_http_request.verified(res: Result<&2, &2, AuthRealError, VerifiedGeneral>, +req: Auth.HttpRequestAuth) -> Result<&2, &2, AuthRealError, AuthenticatedHttpRequest>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{VerifiedGeneral{next_state, peer_pub, _}}:
      Done{AuthenticatedHttpRequest{next_state, peer_pub, req}}

def verify_http_request.pre(pre: Result<&2, &2, AuthRealError, +List<U32>>, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +req: Auth.HttpRequestAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpRequest>:
  match pre:
    case Fail{e}:
      Fail{e}
    case Done{preimage}:
      verify_http_request.verified(receive_general_message(state, time, local_priv, GeneralMsg{version, peer_pub, msg_nonce, your_nonce, preimage, signature}), req)

# Verifies an HTTP request by reconstructing the exact BRC-104 preimage from the
# received method/path/query/headers/body and running receive_general_message.
# Any altered byte in any signed component causes Fail{InvalidSignature{}}.
def verify_http_request(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +req: Auth.HttpRequestAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpRequest>:
  verify_http_request.pre(encode_http_request_preimage(req), state, time, local_priv, req, version, peer_pub, msg_nonce, your_nonce, signature)

def sign_http_response.sent(res: Result<&2, &2, AuthRealError, GeneralSendOut>, +preimage: +List<U32>) -> Result<&2, &2, AuthRealError, SignedHttpResponse>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{GeneralSendOut{next_state, msg}}:
      Done{SignedHttpResponse{next_state, msg, preimage}}

def sign_http_response.pre(pre: Result<&2, &2, AuthRealError, +List<U32>>, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>) -> Result<&2, &2, AuthRealError, SignedHttpResponse>:
  match pre:
    case Fail{e}:
      Fail{e}
    case Done{+preimage}:
      sign_http_response.sent(send_general_message(state, time, local_priv, session_nonce, msg_nonce, preimage), preimage)

def sign_http_response(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +session_nonce: +List<U32>, +msg_nonce: +List<U32>, +resp: Auth.HttpResponseAuth) -> Result<&2, &2, AuthRealError, SignedHttpResponse>:
  sign_http_response.pre(encode_http_response_preimage(resp), state, time, local_priv, session_nonce, msg_nonce)

def verify_http_response.verified(res: Result<&2, &2, AuthRealError, VerifiedGeneral>, +resp: Auth.HttpResponseAuth) -> Result<&2, &2, AuthRealError, AuthenticatedHttpResponse>:
  match res:
    case Fail{e}:
      Fail{e}
    case Done{VerifiedGeneral{next_state, peer_pub, _}}:
      Done{AuthenticatedHttpResponse{next_state, peer_pub, resp}}

def verify_http_response.pre(pre: Result<&2, &2, AuthRealError, +List<U32>>, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +resp: Auth.HttpResponseAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpResponse>:
  match pre:
    case Fail{e}:
      Fail{e}
    case Done{preimage}:
      verify_http_response.verified(receive_general_message(state, time, local_priv, GeneralMsg{version, peer_pub, msg_nonce, your_nonce, preimage, signature}), resp)

def verify_http_response.req_id(matches: Bool, +state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +resp: Auth.HttpResponseAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpResponse>:
  match matches:
    case False{}:
      Fail{InvalidTranscript{}}
    case True{}:
      verify_http_response.pre(encode_http_response_preimage(resp), state, time, local_priv, resp, version, peer_pub, msg_nonce, your_nonce, signature)

def verify_http_response(+state: AuthState, +time: TimePolicy, +local_priv: +List<U32>, +expected_request_id: +List<U32>, +resp: Auth.HttpResponseAuth, +version: +List<U32>, +peer_pub: +List<U32>, +msg_nonce: +List<U32>, +your_nonce: +List<U32>, +signature: +List<U32>) -> Result<&2, &2, AuthRealError, AuthenticatedHttpResponse>:
  match resp:
    case Auth.HttpResponseAuth{req_id, _, _, _}:
      verify_http_response.req_id(bytes_eq(req_id, expected_request_id), state, time, local_priv, resp, version, peer_pub, msg_nonce, your_nonce, signature)
